//! Admin-Formular → Konfiguration (`parse_form`) inkl. Validierung und CA-PEM-Prüfung.
use serde_json::{Map, Value, json};

use super::{Form, Idp, presets};

/// PEM-Zertifikate aus einem PEM-Text (nur CERTIFICATE-Blöcke) → DER-Rohbytes.
pub fn pem_certs(pem: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    let mut out = Vec::new();
    let mut rest = pem;
    while rest.contains("-----BEGIN CERTIFICATE-----") {
        let Some(b) = rest.find("-----BEGIN CERTIFICATE-----") else { break };
        let after = &rest[b + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(e) = after.find("-----END CERTIFICATE-----") else { break };
        let body: String = after[..e].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) && !der.is_empty() {
            out.push(der);
        }
        rest = &after[e + "-----END CERTIFICATE-----".len()..];
    }
    out
}

/// Eigene CA prüfen: muss mindestens ein Zertifikat enthalten und als Vertrauensanker parsbar sein.
pub fn validate_ca_pem(pem: &str) -> Result<(), String> {
    if pem.trim().is_empty() {
        return Ok(());
    }
    if pem.len() > 20 * 1024 {
        return Err("Eigene CA ist zu groß (höchstens 20 KB)".into());
    }
    let certs = pem_certs(pem);
    if certs.is_empty() {
        return Err("Eigene CA enthält kein gültiges Zertifikat (PEM)".into());
    }
    let mut store = rustls::RootCertStore::empty();
    for c in &certs {
        store
            .add(rustls::pki_types::CertificateDer::from(c.clone()))
            .map_err(|_| "Eigene CA konnte nicht gelesen werden".to_string())?;
    }
    Ok(())
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn balanced_filter(s: &str) -> bool {
    let mut depth: i32 = 0;
    let mut esc = false;
    for c in s.chars() {
        if esc {
            esc = false;
            continue;
        }
        match c {
            '\\' => esc = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            '\0' => return false,
            _ => {}
        }
    }
    depth == 0 && !esc
}

fn attr_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 60
        && b[0].is_ascii_alphabetic()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b';')
}

fn fget<'a>(f: &'a Form, k: &str) -> Option<&'a str> {
    f.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

fn cfg_get(m: &Map<String, Value>, k: &str) -> String {
    match m.get(k) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn cfg_bool_get(m: &Map<String, Value>, k: &str) -> bool {
    match m.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => matches!(s.as_str(), "1" | "true" | "on" | "yes"),
        _ => false,
    }
}

/// Admin-Formular → (config-JSON, neues Bind-Passwort oder None = unverändert, Some("") = entfernen).
/// Felder mit Präfix `ldap_`; fehlende Textfelder fallen auf den aktuellen Stand bzw. die Vorlage zurück,
/// fehlende Kontrollkästchen gelten als aus (HTML-Verhalten).
pub fn parse_form(f: &Form, cur: Option<&Idp>) -> Result<(Value, Option<String>), String> {
    let preset = presets::defaults("ldap", cur.map(|c| c.preset.as_str()).unwrap_or("generic"));
    let curm: &Map<String, Value> = match cur {
        Some(c) => &c.config,
        None => &preset,
    };
    let merged = |k: &str| -> String {
        match fget(f, &format!("ldap_{k}")) {
            Some(v) => v.trim().to_string(),
            None => {
                let s = cfg_get(curm, k);
                if s.is_empty() && cur.is_some() { cfg_get(&preset, k) } else { s }
            }
        }
    };
    let check = |k: &str| -> bool {
        match fget(f, &format!("ldap_{k}")) {
            Some(v) => !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "off" | "no"),
            None => cfg_bool_get(curm, k),
        }
    };
    // Kontrollkästchen: im Formular abwesend = nicht angehakt. Nur wenn das Formular
    // überhaupt LDAP-Felder enthält (Teilformulare), sonst aktuellen Stand behalten.
    let has_fields = f.iter().any(|(n, _)| n.starts_with("ldap_"));
    let check_form = |k: &str| -> bool {
        if has_fields && fget(f, &format!("ldap_{k}")).is_none() { false } else { check(k) }
    };

    let url = merged("url");
    let starttls = check_form("starttls");
    let allow_plain = check_form("allow_plain");
    // URL prüfen
    if url.is_empty() || url.len() > 500 || url.chars().any(|c| c.is_control()) {
        return Err("Server-URL fehlt oder ist zu lang".into());
    }
    let parsed = url::Url::parse(&url).map_err(|_| "Server-URL ist ungültig".to_string())?;
    let scheme = parsed.scheme().to_lowercase();
    if scheme != "ldap" && scheme != "ldaps" {
        return Err("Server-URL muss mit ldap:// oder ldaps:// beginnen".into());
    }
    let host = parsed.host_str().unwrap_or("").trim();
    if host.is_empty() {
        return Err("Server-URL ohne Host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Server-URL ohne Zugangsdaten (Bind-DN und Passwort unten eintragen)".into());
    }
    if !(parsed.path().is_empty() || parsed.path() == "/") || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Server-URL nur mit Schema, Host und Port".into());
    }
    if scheme == "ldap" && !starttls && !allow_plain && !is_loopback_host(host) {
        return Err("Unverschlüsseltes ldap:// ohne StartTLS nur mit Haken „Unverschlüsselt erlauben“ oder für localhost – Passwörter werden sonst im Klartext übertragen".into());
    }

    let base_dn = merged("base_dn");
    if base_dn.is_empty() || base_dn.len() > 500 || base_dn.chars().any(|c| c.is_control()) {
        return Err("Basis-DN (base_dn) fehlt oder ist ungültig".into());
    }
    let bind_dn = merged("bind_dn");
    if bind_dn.len() > 500 || bind_dn.chars().any(|c| c.is_control()) {
        return Err("Bind-DN ist ungültig".into());
    }
    let bind_template = merged("bind_template");
    if bind_template.len() > 500 || bind_template.chars().any(|c| c.is_control()) {
        return Err("Bind-Vorlage ist ungültig".into());
    }
    if bind_dn.trim().is_empty() && !bind_template.contains("{u}") {
        return Err("Entweder Bind-DN (Service-Bind) oder Bind-Vorlage mit {u} eintragen".into());
    }
    if !bind_template.is_empty() && !bind_template.contains("{u}") {
        return Err("Bind-Vorlage muss {u} enthalten".into());
    }
    let group_base_dn = merged("group_base_dn");
    if group_base_dn.len() > 500 || group_base_dn.chars().any(|c| c.is_control()) {
        return Err("Gruppen-Basis-DN ist ungültig".into());
    }
    let ou_root = merged("ou_root");
    if ou_root.len() > 500 || ou_root.chars().any(|c| c.is_control()) {
        return Err("OU-Wurzel ist ungültig".into());
    }

    let user_filter = merged("user_filter");
    if user_filter.is_empty() || user_filter.len() > 500 || !user_filter.contains("{u}") {
        return Err("Nutzer-Filter muss {u} enthalten (z. B. (uid={u}))".into());
    }
    let uf = user_filter.trim();
    if !uf.starts_with('(') || !uf.ends_with(')') || !balanced_filter(uf) {
        return Err("Nutzer-Filter hat unausgewogene Klammern".into());
    }

    let attr_subject = merged("attr_subject");
    let attr_email = merged("attr_email");
    let attr_email_fallback = merged("attr_email_fallback");
    let attr_name = merged("attr_name");
    let attr_dept = merged("attr_dept");
    let attr_groups = merged("attr_groups");
    for (label, v, required) in [
        ("Subject-Attribut", attr_subject.as_str(), true),
        ("E-Mail-Attribut", attr_email.as_str(), false),
        ("E-Mail-Ersatz", attr_email_fallback.as_str(), false),
        ("Name-Attribut", attr_name.as_str(), false),
        ("Abteilungs-Attribut", attr_dept.as_str(), false),
        ("Gruppen-Attribut", attr_groups.as_str(), false),
    ] {
        if (!v.is_empty() || required) && !attr_name_ok(v) {
            return Err(format!("{label}: nur Buchstaben, Ziffern, - und ; (max. 60 Zeichen)"));
        }
    }
    let group_name_raw = merged("group_name").to_lowercase();
    let group_name = if group_name_raw.is_empty() { "cn".to_string() } else { group_name_raw };
    if group_name != "cn" && group_name != "dn" {
        return Err("Gruppenname nur „cn“ oder „dn“".into());
    }

    let timeout_s: i64 = match fget(f, "ldap_timeout_s") {
        Some(v) if !v.trim().is_empty() => v.trim().parse().map_err(|_| "Timeout ist keine Zahl".to_string())?,
        _ => cur.map(|c| c.cfg_i64("timeout_s", 10)).unwrap_or(10),
    };
    if !(2..=60).contains(&timeout_s) {
        return Err("Timeout nur 2 bis 60 Sekunden".into());
    }
    let sync_minutes: i64 = match fget(f, "ldap_sync_minutes") {
        Some(v) if !v.trim().is_empty() => v.trim().parse().map_err(|_| "Abgleich-Intervall ist keine Zahl".to_string())?,
        _ => cur.map(|c| c.cfg_i64("sync_minutes", 0)).unwrap_or(0),
    };
    if sync_minutes != 0 && !(5..=1440).contains(&sync_minutes) {
        return Err("Abgleich-Intervall: 0 (aus) oder 5 bis 1440 Minuten".into());
    }

    let tls_ca_pem = match fget(f, "ldap_tls_ca_pem") {
        Some(v) => v.to_string(),
        None => cfg_get(curm, "tls_ca_pem"),
    };
    validate_ca_pem(&tls_ca_pem)?;

    let secret: Option<String> = if check_form("bind_password_remove") {
        Some(String::new())
    } else {
        match fget(f, "ldap_bind_password") {
            Some(v) if !v.is_empty() => Some(v.to_string()),
            _ => None,
        }
    };

    Ok((
        json!({
            "url": url, "starttls": starttls, "tls_insecure": check_form("tls_insecure"),
            "tls_ca_pem": tls_ca_pem, "allow_plain": allow_plain,
            "bind_dn": bind_dn, "bind_template": bind_template, "base_dn": base_dn,
            "user_filter": user_filter, "group_base_dn": group_base_dn,
            "nested_groups": check_form("nested_groups"), "group_name": group_name,
            "attr_subject": attr_subject, "attr_email": attr_email,
            "attr_email_fallback": attr_email_fallback, "attr_name": attr_name,
            "attr_dept": attr_dept, "attr_groups": attr_groups,
            "dept_from_ou": check_form("dept_from_ou"), "ou_root": ou_root,
            "ad_disabled_check": check_form("ad_disabled_check"),
            "timeout_s": timeout_s, "sync_minutes": sync_minutes,
        }),
        secret,
    ))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_roundtrip() {
        let pem = "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certs(pem), vec![vec![0x30u8]]);
        assert!(pem_certs("kein pem").is_empty());
    }

    #[test]
    fn ca_validation() {
        assert!(validate_ca_pem("").is_ok());
        assert!(validate_ca_pem("kein pem").is_err());
        assert!(validate_ca_pem("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----").is_err());
    }

    #[test]
    fn filter_balance() {
        assert!(balanced_filter("(&(a=b)(c=d))"));
        assert!(balanced_filter(r"(a=\28x\29)"));
        assert!(!balanced_filter("(&(a=b)"));
        assert!(!balanced_filter("(a=b))"));
    }

    #[test]
    fn attr_names() {
        assert!(attr_name_ok("sAMAccountName"));
        assert!(attr_name_ok("memberOf;lang-de"));
        assert!(!attr_name_ok("memberOf;1.2.840"), "keine Punkte (OID-Optionen laufen über die verschachtelte Suche)");
        assert!(!attr_name_ok("1uid"));
        assert!(!attr_name_ok("uid x"));
        assert!(!attr_name_ok(""));
    }

    #[test]
    fn ldap_fields_template_renders_for_b1() {
        use std::collections::BTreeMap;

        use serde_json::json;

        let mut ctx: BTreeMap<String, minijinja::Value> = BTreeMap::new();
        let mv = crate::ui::json_value;
        ctx.insert(
            "i".into(),
            mv(json!({
                "id": 7, "secret_set": true,
                "config": {
                    "url": "ldaps://dc.example.local:636", "starttls": false, "tls_insecure": false,
                    "tls_ca_pem": "", "allow_plain": false, "bind_dn": "CN=svc,DC=x", "bind_template": "",
                    "base_dn": "DC=x", "user_filter": "(&(objectClass=user)(uid={u}))", "group_base_dn": "",
                    "nested_groups": true, "group_name": "cn", "attr_subject": "objectGUID",
                    "attr_email": "mail", "attr_email_fallback": "", "attr_name": "displayName",
                    "attr_dept": "", "attr_groups": "memberOf", "ad_disabled_check": true,
                    "timeout_s": 10, "sync_minutes": 60
                }
            })),
        );
        ctx.insert("csrf".into(), mv(json!("tok")));
        ctx.insert("ldap_status".into(), mv(json!({"ts": 1.0, "ts_text": "16.12.2026 10:00", "ok": true, "n": 3, "deact": 1, "err": ""})));
        let html = crate::ui::render_str("ext/idp/_ldap_fields.html", ctx).expect("template rendert");
        assert!(html.contains("name=\"ldap_url\""), "URL-Feld");
        assert!(html.contains("name=\"ldap_bind_password\""), "Bind-Passwortfeld");
        assert!(html.contains("formaction=\"/admin/idp/7/ldap-sync\""), "Sync-Knopf: {html}");
        assert!(html.contains("Letzter Abgleich"), "Status");
        assert!(!html.contains("<form"), "kein eigenes form im Partial");
    }
}
