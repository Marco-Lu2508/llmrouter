//! Claims (id_token + Userinfo-Ergänzung) → `ExtIdentity`, inkl. Entra-Gruppen-Überlauf über Microsoft Graph.
use serde_json::{Map, Value, json};

use super::super::Idp;
use super::disc::{self, OidcError};
use crate::ext::org::ExtIdentity;

fn sval(m: &Map<String, Value>, k: &str) -> Option<String> {
    match m.get(k) {
        Some(Value::String(s)) => { let t = s.trim(); (!t.is_empty()).then(|| t.to_string()) }
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn claim_str(m: &Map<String, Value>, key: &str) -> Option<String> {
    if key.trim().is_empty() { return None; }
    sval(m, key.trim())
}

fn email_of(m: &Map<String, Value>, idp: &Idp) -> Option<String> {
    claim_str(m, &idp.cfg_str("email_claim")).or_else(|| {
        let fb = idp.cfg_str("email_fallback_claim");
        if fb.is_empty() { None } else { claim_str(m, &fb) }
    })
}

fn verified_of(c: &Map<String, Value>, u: &Map<String, Value>, idp: &Idp) -> Option<bool> {
    let key = "email_verified";
    let pick = |m: &Map<String, Value>| -> Option<bool> {
        match m.get(key) {
            Some(Value::Bool(b)) => Some(*b),
            Some(Value::String(s)) => match s.trim().to_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    };
    let _ = idp;
    pick(c).or_else(|| some_bool(u.get(key)))
}

fn some_bool(v: Option<&Value>) -> Option<bool> {
    match v {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => match s.trim().to_lowercase().as_str() { "true" | "1" => Some(true), "false" | "0" => Some(false), _ => None },
        _ => None,
    }
}

fn groups_of(m: &Map<String, Value>, key: &str) -> Vec<String> {
    if key.trim().is_empty() { return vec![]; }
    match m.get(key.trim()) {
        Some(Value::Array(a)) => {
            let mut out = vec![];
            for x in a.iter().take(600) {
                match x {
                    Value::String(s) => { let t = s.trim(); if !t.is_empty() { out.push(t.to_string()); } }
                    Value::Number(n) => out.push(n.to_string()),
                    _ => {}
                }
            }
            out
        }
        Some(Value::String(s)) => vec![s.trim().to_string()].into_iter().filter(|x| !x.is_empty()).collect(),
        _ => vec![],
    }
}

fn name_of(c: &Map<String, Value>, idp: &Idp) -> Option<String> {
    if let Some(n) = claim_str(c, &idp.cfg_str("name_claim")) { return Some(n); }
    let gn = sval(c, "given_name");
    let fn_ = sval(c, "family_name");
    match (gn, fn_) {
        (Some(g), Some(f)) => Some(format!("{g} {f}")),
        (Some(g), None) => Some(g),
        (None, Some(f)) => Some(f),
        _ => sval(c, "preferred_username").or_else(|| sval(c, "nickname")),
    }
}

fn overage_of(c: &Map<String, Value>) -> bool {
    if c.get("hasgroups").and_then(Value::as_bool) == Some(true) { return true; }
    match c.get("_claim_names") {
        Some(Value::Object(m)) => match m.get("groups") {
            Some(Value::String(s)) => s.trim() == "groups",
            _ => false,
        },
        _ => false,
    }
}

async fn graph_groups(idp: &Idp, access: &str) -> Result<Vec<String>, OidcError> {
    let base = graph_base(idp)?;
    // Loopback (Tests) ist in url_ok erlaubt, auch http.
    let url = format!("{base}/v1.0/me/getMemberObjects");
    let resp = disc::http_client()
        .post(&url)
        .header("authorization", format!("Bearer {access}"))
        .header("content-type", "application/json")
        .json(&json!({"securityEnabledOnly": true}))
        .send().await
        .map_err(|_| OidcError("Microsoft Graph nicht erreichbar".into()))?;
    if resp.status().as_u16() != 200 {
        return Err(OidcError(format!("Microsoft Graph antwortete mit HTTP {}", resp.status().as_u16())));
    }
    let raw = crate::proxy::util::read_limited(resp, 4 * 1024 * 1024).await.map_err(|_| OidcError("Microsoft Graph: Antwort zu groß oder fehlerhaft".into()))?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| OidcError("Microsoft Graph: ungültige Antwort".into()))?;
    let mut out: Vec<String> = vec![];
    if let Some(arr) = v.get("value").and_then(Value::as_array) {
        for x in arr.iter().take(600) {
            if let Some(s) = x.as_str() { let t = s.trim(); if !t.is_empty() { out.push(t.to_string()); } }
        }
    }
    Ok(out)
}

/// Graph-Basis + Host-Prüfung (Access-Token nur an Microsoft-Graph-Hosts, Loopback nur für Tests).
/// Kein neuer SSRF-Vektor: dieselbe Prüfung wie beim Gruppen-Überlauf.
fn graph_base(idp: &Idp) -> Result<String, OidcError> {
    let b = idp.cfg_str("graph_base");
    let base = if b.is_empty() { "https://graph.microsoft.com".to_string() } else { b.trim_end_matches('/').to_string() };
    if !disc::url_ok(&base) { return Err("Graph-Basis-URL ungültig".into()); }
    const GRAPH_HOSTS: &[&str] = &["graph.microsoft.com", "graph.microsoft.us", "dod-graph.microsoft.us", "microsoftgraph.chinacloudapi.cn"];
    let host = url::Url::parse(&base).ok().and_then(|u| u.host_str().map(str::to_lowercase)).unwrap_or_default();
    let test_loopback = cfg!(debug_assertions) && (host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1");
    if !(GRAPH_HOSTS.contains(&host.as_str()) || test_loopback) {
        return Err("Graph-Basis-URL ist kein Microsoft-Graph-Host".into());
    }
    Ok(base)
}

/// Entra hybrid: `onPremisesDistinguishedName` per Graph (`/v1.0/me`). Fehler → None (kein DN, Login geht weiter).
async fn graph_dn(idp: &Idp, access: &str) -> Option<String> {
    let base = graph_base(idp).ok()?;
    let url = format!("{base}/v1.0/me?$select=onPremisesDistinguishedName");
    let resp = disc::http_client()
        .get(&url)
        .header("authorization", format!("Bearer {access}"))
        .header("accept", "application/json")
        .send().await
        .ok()?;
    if resp.status().as_u16() != 200 {
        crate::db::audit("idp_graph_error", json!({"idp": idp.id, "err": format!("Graph-DN HTTP {}", resp.status().as_u16())}), None::<i64>);
        return None;
    }
    let raw = crate::proxy::util::read_limited(resp, 1024 * 1024).await.ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    v.get("onPremisesDistinguishedName").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty() && s.chars().count() <= 1000).map(str::to_string)
}

/// Userinfo nur als Ergänzung (fehlende E-Mail/Gruppen), nur bei gleichem `sub`.
pub async fn userinfo(doc: &Map<String, Value>, access: Option<&str>, want_sub: &str) -> Map<String, Value> {
    let ep = doc.get("userinfo_endpoint").and_then(Value::as_str).unwrap_or("");
    let Some(tok) = access.filter(|a| !a.is_empty()) else { return Map::new() };
    if !disc::url_ok(ep) { return Map::new(); }
    let r = disc::http_client().get(ep).header("authorization", format!("Bearer {tok}")).header("accept", "application/json").send().await;
    let Ok(r) = r else { return Map::new() };
    if r.status().as_u16() != 200 { return Map::new(); }
    let Ok(raw) = crate::proxy::util::read_limited(r, 2 * 1024 * 1024).await else { return Map::new() };
    let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(&raw) else { return Map::new() };
    match m.get("sub").and_then(Value::as_str) {
        Some(s) if s == want_sub => m,
        _ => Map::new(),
    }
}

/// Claims → ExtIdentity. `access` für den Graph-Überlauf (Entra). Fehlertext ist nutzerfähig (Kurzform).
pub async fn ext_identity(idp: &Idp, claims: &Map<String, Value>, ui: &Map<String, Value>, access: Option<&str>) -> Result<ExtIdentity, OidcError> {
    let sub_key = { let k = idp.cfg_str("subject_claim"); if k.is_empty() { "sub".into() } else { k } };
    let subject = claim_str(claims, &sub_key).ok_or_else(|| {
        let need = if sub_key == "sub" { "sub".to_string() } else { format!("{sub_key} (Identitätskennung)") };
        OidcError(format!("… hat keine Kennung ({need}) übermittelt"))
    })?;

    let mut email = email_of(claims, idp);
    if email.is_none() && !ui.is_empty() {
        email = email_of(ui, idp);
        if email.is_none() {
            email = sval(ui, "email").or_else(|| sval(ui, "preferred_username"));
        }
    }
    let verified = verified_of(claims, ui, idp);

    let mut groups = groups_of(claims, &idp.cfg_str("groups_claim"));
    let roles_key = idp.cfg_str("roles_claim");
    if !roles_key.is_empty() {
        for g in groups_of(claims, &roles_key) {
            if !groups.iter().any(|x| x == &g) { groups.push(g); }
        }
    }
    if groups.is_empty() && !ui.is_empty() {
        groups = groups_of(ui, &idp.cfg_str("groups_claim"));
        if !roles_key.is_empty() {
            for g in groups_of(ui, &roles_key) {
                if !groups.iter().any(|x| x == &g) { groups.push(g); }
            }
        }
    }
    // Entra-Überlauf: Token sagt nur „Gruppen zu viele“ → IDs über Graph laden.
    let over = overage_of(claims) || overage_of(ui);
    if over && idp.cfg_bool("graph_overage") {
        match access {
            Some(tok) if !tok.is_empty() => match graph_groups(idp, tok).await {
                Ok(gs) => { if !gs.is_empty() { groups = gs; } }
                Err(e) => {
                    crate::db::audit("idp_graph_error", json!({"idp": idp.id, "err": e.0.chars().take(120).collect::<String>()}), None::<i64>);
                }
            },
            _ => {}
        }
    }

    let department = claim_str(claims, &idp.cfg_str("dept_claim"))
        .or_else(|| if ui.is_empty() { None } else { claim_str(ui, &idp.cfg_str("dept_claim")) });

    // DN des Nutzerobjekts: Claim (`dn_claim`, leer = aus) oder Graph (Entra hybrid).
    let mut dn = claim_str(claims, &idp.cfg_str("dn_claim"))
        .or_else(|| if ui.is_empty() { None } else { claim_str(ui, &idp.cfg_str("dn_claim")) });
    dn = dn.filter(|d| d.contains('=') && d.chars().count() <= 1000);
    if dn.is_none() && idp.cfg_bool("graph_dn")
        && let Some(tok) = access.filter(|a| !a.is_empty())
    {
        dn = graph_dn(idp, tok).await;
    }

    let name = name_of(claims, idp).or_else(|| if ui.is_empty() { None } else { name_of(ui, idp) });

    let mut attrs = Map::new();
    if let Some(pu) = sval(claims, "preferred_username") { attrs.insert("preferred_username".into(), Value::String(pu)); }
    if let Some(t) = sval(claims, "tid") { attrs.insert("tid".into(), Value::String(t)); }
    let _ = subject.len();
    Ok(ExtIdentity {
        via_saml: false,
        subject,
        email,
        email_verified: verified,
        name,
        groups,
        department,
        dn,
        disabled: false,
        attrs,
    })
}
