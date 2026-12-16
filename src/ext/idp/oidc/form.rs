//! Admin-Formular → OIDC-Config (Feldnamen mit Präfix `oidc_`, Geheimnis getrennt).
use serde_json::{Map, Value};

use super::super::Idp;
use super::disc::url_ok;

pub type Form = [(String, String)];

/// Letzter Wert eines Feldes (wie `form.get`).
fn fget<'a>(f: &'a Form, k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}
fn fstr(f: &Form, k: &str) -> String { fget(f, k).unwrap_or("").to_string() }

fn claim_ok(s: &str) -> bool {
    s.len() <= 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-'))
}

fn json_str(m: &mut Map<String, Value>, k: &str, v: &str) {
    if v.is_empty() {
        m.insert(k.into(), Value::String(String::new()));
    } else {
        m.insert(k.into(), Value::String(v.to_string()));
    }
}

/// (config-JSON ohne Geheimnis, Some(neues Secret) | Some("") = entfernen | None = unverändert).
pub fn parse_form(f: &Form, cur: Option<&Idp>) -> Result<(Value, Option<String>), String> {
    let g = |k: &str| fstr(f, k);
    let issuer_raw = g("oidc_issuer");
    let issuer = issuer_raw.trim().trim_end_matches('/').to_string();
    if issuer.is_empty() {
        return Err("Issuer-URL fehlt".into());
    }
    if issuer.len() > 300 || !url_ok(&issuer) {
        return Err("Issuer-URL muss mit https:// beginnen (http nur für 127.0.0.1/localhost)".into());
    }
    if issuer.contains(char::is_whitespace) || issuer.contains('\\') {
        return Err("Issuer-URL ist ungültig".into());
    }
    let client_id: String = g("oidc_client_id").trim().chars().take(300).collect();
    if client_id.is_empty() {
        return Err("Client-ID fehlt".into());
    }
    if client_id.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Client-ID ist ungültig".into());
    }
    let scopes_raw = g("oidc_scopes");
    let scopes: String = scopes_raw.trim().to_string();
    if scopes.is_empty() || scopes.len() > 300 {
        return Err("Scopes fehlen oder sind zu lang (höchstens 300 Zeichen)".into());
    }
    if !scopes.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | ' ' | '-')) {
        return Err("Scopes: nur Buchstaben, Zahlen und _ . : / Leerzeichen - erlaubt".into());
    }
    if !scopes.split_whitespace().any(|s| s == "openid") {
        return Err("Scopes müssen „openid“ enthalten".into());
    }

    let dummy = Idp {
        id: 0, slug: String::new(), kind: "oidc".into(), preset: "generic".into(), label: String::new(), enabled: false,
        config: Map::new(), secret_enc: String::new(), scim_token_hash: String::new(), autocreate: true,
        link_by_email: false, trust_unverified: false, domains: String::new(), required_groups: vec![],
        sync_groups: true, dept_attr: false, dept_autocreate: false, key_max_age_days: 0, position: 0,
    };
    let base: &Idp = cur.unwrap_or(&dummy);

    let mut m = Map::new();
    // Bisherige Config behalten (z. B. graph_base aus Tests), dann Formularwerte setzen.
    for (k, v) in base.config.iter() {
        m.insert(k.clone(), v.clone());
    }
    json_str(&mut m, "issuer", &issuer);
    json_str(&mut m, "client_id", &client_id);
    json_str(&mut m, "scopes", &scopes);

    let claims: [(&str, &str, &str, bool); 9] = [
        ("oidc_subject_claim", "subject_claim", "sub", false),
        ("oidc_email_claim", "email_claim", "email", false),
        ("oidc_email_fallback_claim", "email_fallback_claim", "", false),
        ("oidc_name_claim", "name_claim", "name", false),
        ("oidc_groups_claim", "groups_claim", "groups", false),
        ("oidc_roles_claim", "roles_claim", "", false),
        ("oidc_dept_claim", "dept_claim", "department", false),
        ("oidc_dn_claim", "dn_claim", "", false),
        ("oidc_graph_base", "graph_base", "", true),
    ];
    for (field, key, def, _is_graph) in claims {
        let present = fget(f, field).is_some();
        let val = if present {
            let v = fstr(f, field).trim().to_string();
            if v.chars().count() > 80 && key != "graph_base" {
                return Err(format!("Claim „{key}“: höchstens 80 Zeichen"));
            }
            if key != "graph_base" && !v.is_empty() && !claim_ok(&v) {
                return Err(format!("Claim „{key}“: nur Buchstaben, Zahlen und _ . : / - erlaubt"));
            }
            v
        } else {
            let existing = base.cfg_str(key);
            if existing.is_empty() { def.to_string() } else { existing }
        };
        if key == "graph_base" {
            if !val.is_empty() {
                if val.len() > 200 || !url_ok(val.trim_end_matches('/')) {
                    return Err("Graph-Basis-URL muss mit https:// beginnen (http nur für Loopback)".into());
                }
                json_str(&mut m, key, val.trim_end_matches('/'));
                continue;
            }
            // kein Eintrag = Standard
            m.remove(key);
            continue;
        }
        json_str(&mut m, key, &val);
    }
    // graph_overage: Checkbox vorhanden → Wert aus dem Formular, sonst Bestand.
    if fget(f, "oidc_graph_overage").is_some() || f.iter().any(|(k, _)| k == "oidc_graph_overage") {
        let on = fget(f, "oidc_graph_overage").is_some_and(|v| matches!(v, "1" | "on" | "true"));
        m.insert("graph_overage".into(), Value::Bool(on));
    } else if !m.contains_key("graph_overage") {
        m.insert("graph_overage".into(), Value::Bool(false));
    }
    // graph_dn / dept_from_ou: Checkboxen (vorhanden = Formular gilt, sonst Bestand behalten).
    for (field, key) in [("oidc_graph_dn", "graph_dn"), ("dept_from_ou", "dept_from_ou")] {
        if fget(f, field).is_some() || f.iter().any(|(k, _)| k == field) {
            let on = fget(f, field).is_some_and(|v| matches!(v, "1" | "on" | "true"));
            m.insert(key.into(), Value::Bool(on));
        } else if !m.contains_key(key) {
            m.insert(key.into(), Value::Bool(false));
        }
    }
    // ou_root: Textfeld (vorhanden = Formularwert, sonst Bestand).
    let ou_root = match fget(f, "oidc_ou_root") {
        Some(v) => v.trim().to_string(),
        None => base.cfg_str("ou_root"),
    };
    if ou_root.len() > 500 || ou_root.chars().any(|c| c.is_control()) {
        return Err("OU-Wurzel ist ungültig".into());
    }
    json_str(&mut m, "ou_root", &ou_root);

    let secret: Option<String> = if fget(f, "oidc_clear_secret").is_some_and(|v| v == "1") {
        Some(String::new())
    } else {
        let s = fstr(f, "oidc_client_secret");
        let s = s.trim();
        if s.is_empty() {
            None
        } else if s.chars().count() > 2000 {
            return Err("Client-Secret ist zu lang".into());
        } else {
            Some(s.to_string())
        }
    };
    Ok((Value::Object(m), secret))
}
