//! DN-Zerlegung (RFC 4514): OU-Kette eines Nutzer-DNs und normalisierte DNs.
//!
//! Format einer DN: `CN=Max,OU=Vertrieb,DC=firma,DC=local` – Blatt (Nutzer) zuerst,
//! Wurzel zuletzt. Werte können `\,`, `\+`, `\"`, `\\` und `\HH` (Hex-Bytes) enthalten;
//! nur unescapete `,`/`+` trennen Komponenten, nur unescapetes `=` trennt Typ und Wert.
//! Normalisiert = Typ und Wert klein, Leerzeichen um `=`/`,` weg, Werte neu escapet –
//! so lassen sich DNs aus Verzeichnis und Admin-Eingabe sicher vergleichen.

/// Eine DN-Komponente (RDN-Teil): Typ kleingeschrieben, Wert unescapet und getrimmt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rdn {
    pub typ: String,
    pub value: String,
}

/// Rohe Komponententexte (mit Escapes) an unescapetem `,` oder `+` zerlegt.
fn split_components(dn: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = dn.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            ',' | '+' => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// DN-Wert unescapen: `\c` → c, `\HH` → Byte (UTF-8-Verlustfrei rückgebaut), dann trimmen.
fn unescape_value(raw: &str) -> String {
    let mut bytes: Vec<u8> = Vec::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let Some(n1) = chars.next() else { break };
            if n1.is_ascii_hexdigit()
                && let Some(n2) = chars.peek().copied().filter(|x| x.is_ascii_hexdigit())
            {
                chars.next();
                if let Ok(b) = u8::from_str_radix(&format!("{n1}{n2}"), 16) {
                    bytes.push(b);
                    continue;
                }
            }
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(n1.encode_utf8(&mut buf).as_bytes());
        } else {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    String::from_utf8_lossy(&bytes).trim().to_string()
}

/// DN in Komponenten zerlegen (Blatt zuerst). Komponenten ohne `=` bekommen einen leeren Typ.
pub fn parse_dn(dn: &str) -> Vec<Rdn> {
    split_components(dn)
        .into_iter()
        .filter_map(|raw| {
            let mut eq_at: Option<usize> = None;
            let mut esc = false;
            for (i, c) in raw.char_indices() {
                if esc {
                    esc = false;
                    continue;
                }
                if c == '\\' {
                    esc = true;
                    continue;
                }
                if c == '=' {
                    eq_at = Some(i);
                    break;
                }
            }
            match eq_at {
                Some(i) => {
                    let typ = raw[..i].trim().to_lowercase();
                    let value = unescape_value(&raw[i + 1..]);
                    (!typ.is_empty()).then_some(Rdn { typ, value })
                }
                None => {
                    let value = unescape_value(&raw);
                    (!value.is_empty()).then_some(Rdn { typ: String::new(), value })
                }
            }
        })
        .collect()
}

/// Wert für die Normalform escapene (Sonderzeichen, führendes `#`, führende/letzte Leerzeichen).
fn escape_value(v: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = v.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => {
                out.push('\\');
                out.push(*c);
            }
            '#' if i == 0 => {
                out.push('\\');
                out.push('#');
            }
            ' ' if i == 0 || i + 1 == chars.len() => out.push_str("\\ "),
            _ => out.push(*c),
        }
    }
    out
}

fn rdn_text(r: &Rdn) -> String {
    let v = escape_value(&r.value.to_lowercase());
    if r.typ.is_empty() {
        v
    } else {
        format!("{}={v}", r.typ)
    }
}

/// DN normalisieren: Typ/Wert klein, Abstände weg, Werte escapet (für Vergleiche und `ext_key`).
/// Reine Namen ohne `=` kommen klein und getrimmt zurück.
pub fn normalize_dn(dn: &str) -> String {
    parse_dn(dn).iter().map(rdn_text).collect::<Vec<_>>().join(",")
}

/// Alle OU-Vorfahren eines DNs, blattnah zuerst: (normalisierter OU-DN, Klartextname der OU).
/// Nur `OU=`-Komponenten zählen – `CN=Users`, `DC=…` usw. sind keine Abteilungsebenen.
pub fn ou_ancestors(dn: &str) -> Vec<(String, String)> {
    let comps = parse_dn(dn);
    let mut out: Vec<(String, String)> = Vec::new();
    for i in 0..comps.len() {
        if comps[i].typ == "ou" {
            let norm = comps[i..].iter().map(rdn_text).collect::<Vec<_>>().join(",");
            out.push((norm, comps[i].value.clone()));
        }
    }
    out
}

/// Normalisierte OU-DNs (Vorfahren) eines DNs, blattnah zuerst – als zusätzliche „Gruppen“.
pub fn ancestor_dns(dn: &str) -> Vec<String> {
    ou_ancestors(dn).into_iter().map(|(d, _)| d).collect()
}

/// OU-Kette unterhalb einer Wurzel-DN, oberste zuerst: (normalisierter OU-DN, Klartextname).
/// `root` leer/None = alle OU-Ebenen; die Wurzel selbst wird nie Teil der Kette.
/// Liegt der DN nicht unter der Wurzel, ist die Kette leer.
pub fn chain_below_root(dn: &str, root: Option<&str>) -> Vec<(String, String)> {
    let mut anc = ou_ancestors(dn);
    if let Some(r) = root.map(str::trim).filter(|s| !s.is_empty()) {
        let root_norm = normalize_dn(r);
        if !root_norm.is_empty() {
            let full = normalize_dn(dn);
            if full != root_norm && !full.ends_with(&format!(",{root_norm}")) {
                return Vec::new();
            }
            anc.retain(|(norm, _)| norm != &root_norm && norm.ends_with(&format!(",{root_norm}")));
        }
    }
    anc.reverse();
    anc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_case() {
        let a = ou_ancestors("CN=Max\\, M,OU=Innen\\+Dienst,OU=Vertrieb,DC=X,DC=local");
        assert_eq!(a.len(), 2, "{a:?}");
        assert_eq!(a[0], ("ou=innen\\+dienst,ou=vertrieb,dc=x,dc=local".into(), "Innen+Dienst".into()));
        assert_eq!(a[1].1, "Vertrieb");
        assert_eq!(normalize_dn("OU = Vertrieb , DC = Firma"), "ou=vertrieb,dc=firma");
        assert_eq!(normalize_dn("LLM Users"), "llm users");
    }

    #[test]
    fn chain_cut() {
        let c = chain_below_root("CN=x,OU=A,OU=B,DC=y,DC=z", Some("OU=B,DC=y,DC=z"));
        assert_eq!(c, vec![("ou=a,ou=b,dc=y,dc=z".into(), "A".into())]);
        assert!(chain_below_root("CN=x,OU=A,DC=y,DC=z", Some("OU=B,DC=y,DC=z")).is_empty());
    }
}
