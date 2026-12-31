//! Englische Fassung der Laufzeit-Meldungen aus Rust (API-Fehler, Formular-Meldungen, Routing-Notizen, Labels).
//!
//! Die Meldungen entstehen weiter auf Deutsch: ein Teil der Logik wertet Meldungstexte aus (z. B. Rate-Limit oder
//! Monatslimit), und gespeicherte Notizen (`usage.route_note`) bleiben so in einer Sprache. Übersetzt wird erst bei
//! der Ausgabe an einen englischsprachigen Client – JSON-Antworten in [`crate::ui::i18n::lang_layer`], Seiten über
//! den Template-Filter `tmsg`. Katalog: `src/ui/messages_en.json` mit Paaren `[de, en]`; ein drittes Feld `1`
//! markiert Rust-Formatstrings (`{}`, `{name}`, `{:.2}` …), die zu Mustern werden.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

enum Piece {
    Lit(String),
    Arg(usize),
}

struct Pat {
    re: Regex,
    en: Vec<Piece>,
    /// längster fester Textteil der deutschen Vorlage (schneller Vorfilter vor dem Regex)
    key: String,
}

struct Catalog {
    exact: HashMap<String, String>,
    pats: Vec<Pat>,
    /// Vorfilter über die festen Textteile aller Muster: liefert in einem Durchlauf die Kandidaten
    keys: regex::RegexSet,
}

static CAT: LazyLock<Catalog> = LazyLock::new(|| load(include_str!("messages_en.json")));

/// Platzhalter-Token einer Rust-Formatvorlage: `None` = fester Text, `Some(name)` = Platzhalter
/// (`""` positional, `"0"` indiziert, sonst benannt).
fn tokens(f: &str) -> Vec<(Option<String>, String)> {
    let mut out: Vec<(Option<String>, String)> = Vec::new();
    let mut lit = String::new();
    let b = f.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if f[i..].starts_with("{{") {
            lit.push('{');
            i += 2;
        } else if f[i..].starts_with("}}") {
            lit.push('}');
            i += 2;
        } else if b[i] == b'{' {
            let Some(end) = f[i..].find('}') else {
                lit.push_str(&f[i..]);
                break;
            };
            if !lit.is_empty() {
                out.push((None, std::mem::take(&mut lit)));
            }
            let inner = &f[i + 1..i + end];
            let name = inner.split(':').next().unwrap_or("").trim().to_string();
            out.push((Some(name), String::new()));
            i += end + 1;
        } else {
            let ch = f[i..].chars().next().unwrap_or(' ');
            lit.push(ch);
            i += ch.len_utf8();
        }
    }
    if !lit.is_empty() {
        out.push((None, lit));
    }
    out
}

fn compile(de: &str, en: &str) -> Option<Pat> {
    let dt = tokens(de);
    let mut re = String::from("(?s)^");
    let mut names: Vec<String> = Vec::new(); // Fanggruppe i ↔ Platzhaltername (positional: "#k")
    let mut pos = 0usize;
    let mut key = String::new();
    for (ph, lit) in &dt {
        match ph {
            None => {
                re.push_str(&regex::escape(lit));
                if lit.chars().count() > key.chars().count() {
                    key = lit.clone();
                }
            }
            Some(n) => {
                re.push_str("(.*?)");
                if n.is_empty() {
                    names.push(format!("#{pos}"));
                    pos += 1;
                } else {
                    names.push(n.clone());
                }
            }
        }
    }
    re.push('$');
    if names.is_empty() {
        return None;
    }
    let mut pieces = Vec::new();
    let mut epos = 0usize;
    for (ph, lit) in tokens(en) {
        match ph {
            None => pieces.push(Piece::Lit(lit)),
            Some(n) => {
                let want = if n.is_empty() {
                    let w = format!("#{epos}");
                    epos += 1;
                    w
                } else if n.chars().all(|c| c.is_ascii_digit()) {
                    format!("#{n}")
                } else {
                    n
                };
                let idx = names.iter().position(|x| *x == want)?;
                pieces.push(Piece::Arg(idx + 1));
            }
        }
    }
    Some(Pat { re: Regex::new(&re).ok()?, en: pieces, key })
}

/// Trenner, mit denen Teilstücke im Code angehängt werden („ · nur {}“, „. Günstiger, aber …“).
const LEADS: &[&str] = &[". ", " · ", " – ", "; ", ": ", " | ", ", "];

/// Eintrag plus Varianten ohne Leerraum bzw. ohne führenden Trenner – so greifen angehängte Teilstücke auch
/// mitten in zusammengesetzten Meldungen.
fn variants<'a>(de: &'a str, en: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut out = vec![(de, en)];
    if de.trim() != de && !de.trim().is_empty() {
        out.push((de.trim(), en.trim()));
    }
    for sep in LEADS {
        if de.len() > sep.len() + 2
            && let (Some(d), Some(e)) = (de.strip_prefix(sep), en.strip_prefix(sep))
        {
            out.push((d.trim(), e.trim()));
        }
    }
    out
}

fn load(src: &str) -> Catalog {
    let v: Value = serde_json::from_str(src).unwrap_or(Value::Null);
    let mut exact = HashMap::new();
    let mut pats = Vec::new();
    for e in v.get("messages").and_then(Value::as_array).into_iter().flatten() {
        let (Some(de), Some(en)) = (e.get(0).and_then(Value::as_str), e.get(1).and_then(Value::as_str)) else { continue };
        let fmt = e.get(2).and_then(Value::as_i64) == Some(1);
        for (d, t) in variants(de, en) {
            if fmt && let Some(p) = compile(d, t) {
                pats.push(p);
                continue;
            }
            exact.entry(d.to_string()).or_insert_with(|| t.to_string());
        }
    }
    // spezifische (lange feste Teile) zuerst, damit "{} nicht gefunden" nicht vor "Modell {} nicht gefunden" greift
    pats.sort_by_key(|p| std::cmp::Reverse(p.key.chars().count()));
    let keys = regex::RegexSet::new(pats.iter().map(|p| regex::escape(&p.key))).unwrap_or_else(|_| regex::RegexSet::empty());
    Catalog { exact, pats, keys }
}

/// Verschachtelungstiefe für zusammengesetzte Meldungen (Fallback-Notiz → ursprüngliche Notiz → Cache-Zusatz …).
const MAX_DEPTH: u8 = 8;

const SEPS: &[&str] = &["\n", " · ", " – ", "; ", ": ", " | ", " (", ". "];

/// Höchstens so viele Trennstellen werden bei zusammengesetzten Meldungen durchprobiert.
const MAX_CUTS: usize = 40;

type Memo<'a> = HashMap<&'a str, Option<(String, usize)>>;

/// Beste englische Fassung von `s` samt Abdeckung (Anzahl Zeichen, die der Katalog erklärt). Zusammengesetzte
/// Meldungen werden an allen Trennstellen zerlegt; es gewinnt die Zerlegung mit der größten Abdeckung, damit ein
/// halb passendes Teilstück keine bessere Gesamtübersetzung verdrängt.
fn best<'a>(s: &'a str, depth: u8, memo: &mut Memo<'a>) -> Option<(String, usize)> {
    if let Some(r) = memo.get(s) {
        return r.clone();
    }
    memo.insert(s, None); // schützt vor Zyklen
    let c = &*CAT;
    let mut res = c.exact.get(s).map(|en| (en.clone(), s.len()));
    if res.is_none() {
        let cand = c.keys.matches(s);
        for (i, p) in c.pats.iter().enumerate() {
            if !cand.matched(i) {
                continue;
            }
            let Some(cap) = p.re.captures(s) else { continue };
            let caps: usize = (1..cap.len()).filter_map(|k| cap.get(k)).map(|m| m.len()).sum();
            let mut cov = s.len().saturating_sub(caps);
            let mut out = String::new();
            for pc in &p.en {
                match pc {
                    Piece::Lit(l) => out.push_str(l),
                    Piece::Arg(k) => {
                        let v: &'a str = cap.get(*k).map(|m| m.as_str()).unwrap_or("");
                        match (depth < MAX_DEPTH && !v.is_empty()).then(|| best(v, depth + 1, memo)).flatten() {
                            Some((x, xc)) => {
                                out.push_str(&x);
                                cov += xc;
                            }
                            None => out.push_str(v),
                        }
                    }
                }
            }
            res = Some((out, cov));
            break;
        }
    }
    if res.is_none() {
        let t = s.trim();
        if t.len() != s.len()
            && !t.is_empty()
            && let Some((en, cov)) = best(t, depth, memo)
        {
            let lead = &s[..s.len() - s.trim_start().len()];
            let trail = &s[s.trim_end().len()..];
            res = Some((format!("{lead}{en}{trail}"), cov));
        }
    }
    if res.is_none() && s.len() > 2 && s.ends_with(')') && s.matches('(').count() < s.matches(')').count() {
        // „… (passt nicht zum Request)“ zerlegt an „ (“: überzählige schließende Klammer abtrennen
        res = best(&s[..s.len() - 1], depth, memo).map(|(en, cov)| (format!("{en})"), cov));
    }
    if res.is_none() && depth < MAX_DEPTH {
        let mut cand: Option<(String, usize)> = None;
        let mut cuts = 0usize;
        'outer: for sep in SEPS {
            for (i, _) in s.match_indices(sep) {
                cuts += 1;
                if cuts > MAX_CUTS {
                    break 'outer;
                }
                let (a, b) = (&s[..i], &s[i + sep.len()..]);
                if a.is_empty() || b.is_empty() {
                    continue;
                }
                let ra = best(a, depth + 1, memo);
                let rb = best(b, depth + 1, memo);
                let cov = ra.as_ref().map_or(0, |x| x.1) + rb.as_ref().map_or(0, |x| x.1);
                if cov > 0 && cand.as_ref().is_none_or(|c| cov > c.1) {
                    let ea = ra.map_or_else(|| a.to_string(), |x| x.0);
                    let eb = rb.map_or_else(|| b.to_string(), |x| x.0);
                    cand = Some((format!("{ea}{sep}{eb}"), cov));
                }
            }
        }
        res = cand;
    }
    memo.insert(s, res.clone());
    res
}

fn find(s: &str) -> Option<String> {
    let mut memo: Memo = HashMap::new();
    best(s, 0, &mut memo).filter(|(_, cov)| *cov > 0).map(|(en, _)| en)
}

/// Englische Fassung einer deutschen Laufzeit-Meldung (unabhängig von der Request-Sprache); `None` = unbekannt.
pub fn to_en(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > 4000 {
        return None;
    }
    find(s)
}

/// Für die Template-Ausgabe: nur mehrwortige Texte (Meldungen, Notizen, Labels mit Leerzeichen). Einzelne Wörter
/// können interne Werte sein (`<option value="…">`) und bleiben unangetastet – die übersetzt ihre Quelle selbst.
pub fn output_en(s: &str) -> Option<String> {
    if s.len() < 5 || s.len() > 600 || !s.contains(' ') || !s.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    to_en(s)
}

/// Meldung in der Sprache des laufenden Requests (Deutsch bleibt unverändert).
pub fn msg(s: &str) -> Cow<'_, str> {
    if crate::ui::i18n::is_en()
        && let Some(en) = to_en(s)
    {
        return Cow::Owned(en);
    }
    Cow::Borrowed(s)
}

/// Schlüssel in JSON-Antworten, deren Text-Werte Meldungen sind.
const MSG_KEYS: &[&str] = &["message", "detail", "error_description", "msg", "error", "warning", "hint", "note", "label"];

/// Übersetzt Meldungsfelder in einem JSON-Wert (rekursiv); `true` = etwas geändert.
pub fn json_to_en(v: &mut Value) -> bool {
    let mut changed = false;
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if let Value::String(s) = x {
                    if MSG_KEYS.contains(&k.as_str())
                        && let Some(en) = to_en(s)
                    {
                        *s = en;
                        changed = true;
                    }
                } else {
                    changed |= json_to_en(x);
                }
            }
        }
        Value::Array(a) => {
            for x in a.iter_mut() {
                changed |= json_to_en(x);
            }
        }
        _ => {}
    }
    changed
}

/// Anzahl der Katalog-Einträge (exakt, Muster) – für Tests und den Selbsttest.
pub fn catalog_size() -> (usize, usize) {
    (CAT.exact.len(), CAT.pats.len())
}

#[cfg(test)]
mod file_tests {
    /// Beim Zusammenführen entstand einmal eine zweite Liste; JSON nimmt dann stillschweigend nur die letzte.
    #[test]
    fn messages_file_has_one_list_without_duplicates() {
        let raw = include_str!("messages_en.json");
        assert_eq!(raw.matches("\"messages\":").count(), 1);
        let v: serde_json::Value = serde_json::from_str(raw).expect("JSON");
        let mut seen = std::collections::HashSet::new();
        for m in v["messages"].as_array().expect("Liste") {
            assert!(seen.insert(m[0].as_str().expect("Text")), "doppelt: {}", m[0]);
        }
    }
}
