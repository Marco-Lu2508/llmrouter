//! Erkennung von OAuth-Schutz eines MCP-Servers und Laden der Metadaten (RFC 9728 und RFC 8414/OIDC).
//!
//! Reihenfolge wie in der MCP-Spezifikation (2026-07-28): `resource_metadata` aus `WWW-Authenticate`,
//! sonst die wohlbekannten Adressen zur Endpunktadresse und am Wurzelpfad; danach die Metadaten des
//! Authorization Servers in der vorgeschriebenen Reihenfolge (auch mit Pfad im Issuer). Jede Adresse
//! wird gegen private und Metadaten-Ziele geprüft, bevor sie abgerufen wird.
use serde_json::Value;

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_DOC: usize = 1024 * 1024;

/// Antwort einer Erkennung: Ressource, Issuer und beide Dokumente (geroh) sowie die Challenge-Scopes.
#[derive(Debug, Clone)]
pub struct Discovered {
    pub resource: String,
    pub issuer: String,
    pub resource_doc: serde_json::Value,
    pub as_doc: serde_json::Value,
    pub challenge_scopes: String,
}

pub fn url_ok(u: &str) -> bool {
    // Gleicher SSRF-Schutz wie für Anbieter-Adressen; Loopback nur mit Test-Schalter (Fakes).
    crate::ext::idp::oidc::disc::url_ok(u)
}

pub async fn fetch_json(url: &str) -> Result<Value, String> {
    if !url_ok(url) {
        return Err("MCP-Adresse ist nicht erlaubt".into());
    }
    let parsed = url::Url::parse(url).map_err(|_| "MCP-Adresse ist ungültig".to_string())?;
    crate::net::public::check_url(&parsed).map_err(|e| format!("MCP-Adresse blockiert ({e})"))?;
    let resp = crate::net::public::client()
        .get(parsed.as_str())
        .timeout(TIMEOUT)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|_| "MCP-Server nicht erreichbar".to_string())?;
    let status = resp.status().as_u16();
    let raw = crate::proxy::util::read_limited(resp, MAX_DOC).await.map_err(|_| "Antwort zu groß oder fehlerhaft".to_string())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| format!("Antwort ist kein JSON (HTTP {status})"))?;
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    Ok(v)
}

/// Parameter aus einem `WWW-Authenticate`-Header lesen (`Bearer k="v", k2="v2"`).
pub fn parse_challenge(header: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut chars = header.chars().peekable();
    // Schema bis zum ersten Leerzeichen überspringen.
    for c in chars.by_ref() {
        if c == ' ' || c == '\t' {
            break;
        }
    }
    let mut key = String::new();
    let mut in_q = false;
    let mut esc = false;
    let mut val = String::new();
    let mut state = 0u8; // 0 = Schlüssel, 1 = auf '=' warten, 2 = Wert
    for c in chars {
        match state {
            0 => {
                if c == '=' {
                    state = 2;
                    in_q = false;
                } else if c == ',' || c.is_whitespace() {
                    key.clear();
                } else {
                    key.push(c);
                }
            }
            1 => {}
            _ => {
                if esc {
                    val.push(c);
                    esc = false;
                } else if c == '\\' && in_q {
                    esc = true;
                } else if c == '"' && val.is_empty() && !in_q {
                    in_q = true;
                } else if c == '"' && in_q {
                    out.insert(key.trim().to_ascii_lowercase(), std::mem::take(&mut val));
                    key.clear();
                    state = 0;
                    in_q = false;
                } else if c == ',' && !in_q {
                    out.insert(key.trim().to_ascii_lowercase(), std::mem::take(&mut val));
                    key.clear();
                    state = 0;
                } else {
                    val.push(c);
                }
            }
        }
    }
    if !key.trim().is_empty() {
        out.insert(key.trim().to_ascii_lowercase(), val.trim().to_string());
    }
    out
}

/// Wohlbekannte Adressen der Ressource zum Endpunkt (mit Pfad) und danach am Wurzelpfad.
pub fn resource_candidates(server_url: &str) -> Vec<String> {
    let Ok(u) = url::Url::parse(server_url) else { return Vec::new() };
    if u.host_str().is_none_or(|h| h.is_empty()) { return Vec::new() }
    let origin = format!("{}://{}{}", u.scheme(), u.host_str().unwrap_or(""), u.port_or_known_default().map(|p| format!(":{p}")).unwrap_or_default());
    let path = u.path().trim_end_matches('/');
    let mut out = Vec::new();
    if !path.is_empty() && path != "/" {
        out.push(format!("{origin}/.well-known/oauth-protected-resource{path}"));
    }
    out.push(format!("{origin}/.well-known/oauth-protected-resource"));
    out
}

/// Metadaten-Adressen eines Issuers in der Reihenfolge der Spezifikation (RFC 8414 mit Pfadeinschub,
/// OIDC mit Pfadeinschub, OIDC mit angehängtem Pfad; ohne Pfad nur die beiden ersten Formen).
pub fn as_candidates(issuer: &str) -> Vec<String> {
    let issuer = issuer.trim().trim_end_matches('/');
    let Ok(u) = url::Url::parse(issuer) else { return Vec::new() };
    let origin = format!("{}://{}{}", u.scheme(), u.host_str().unwrap_or(""), u.port_or_known_default().map(|p| format!(":{p}")).unwrap_or_default());
    let path = u.path().trim_end_matches('/');
    if path.is_empty() || path == "/" {
        vec![
            format!("{origin}/.well-known/oauth-authorization-server"),
            format!("{origin}/.well-known/openid-configuration"),
        ]
    } else {
        vec![
            format!("{origin}/.well-known/oauth-authorization-server{path}"),
            format!("{origin}/.well-known/openid-configuration{path}"),
            format!("{issuer}/.well-known/openid-configuration"),
        ]
    }
}

fn trim_slash(s: &str) -> String {
    s.trim().trim_end_matches('/').to_string()
}

/// Ressourcendokument laden und prüfen: `resource` muss zur Serveradresse passen.
/// Verglichen wird nach RFC 8707 §2 (Schema/Host klein, Query/Fragment weg); gesendet wird
/// `resource` später exakt so, wie das Dokument sie nennt (inkl. Schrägstrich).
async fn load_resource(doc_url: &str, server_url: &str) -> Result<Value, String> {
    let v = fetch_json(doc_url).await?;
    let want = normalize_resource(server_url);
    let got_raw = v.get("resource").and_then(Value::as_str).unwrap_or("");
    let got = normalize_resource(got_raw);
    if got.is_empty() || got != want {
        return Err("Ressourcen-Metadaten: resource passt nicht zur Serveradresse".into());
    }
    let servers = v.get("authorization_servers").and_then(Value::as_array);
    if servers.is_none_or(|a| a.is_empty()) {
        return Err("Ressourcen-Metadaten ohne Authorization Server".into());
    }
    Ok(v)
}

/// Normalisierung nur für den Vergleich (RFC 8707 §2): Schema und Host kleinschreiben,
/// Query/Fragment entfernen, abschließenden Schrägstrich abwerfen (für den Vergleich, nicht zum Senden).
pub fn normalize_resource(u: &str) -> String {
    let Ok(mut p) = url::Url::parse(u.trim()) else { return String::new() };
    p.set_query(None);
    p.set_fragment(None);
    let scheme = p.scheme().to_ascii_lowercase();
    let host = p.host_str().unwrap_or("").to_ascii_lowercase();
    let port = p.port_or_known_default().map(|x| format!(":{x}")).unwrap_or_default();
    let is_default = (scheme == "http" && p.port_or_known_default() == Some(80)) || (scheme == "https" && p.port_or_known_default() == Some(443));
    let port_part = if is_default { String::new() } else { port };
    let path = p.path().trim_end_matches('/');
    format!("{scheme}://{host}{port_part}{path}")
}

/// Kanonische Form der Serveradresse (ohne Query und Fragment, ohne abschließenden Schrägstrich).
pub fn canonical(server_url: &str) -> String {
    let Ok(mut u) = url::Url::parse(server_url) else { return server_url.trim().trim_end_matches('/').to_string() };
    u.set_query(None);
    u.set_fragment(None);
    let s = u.to_string();
    s.trim_end_matches('/').to_string()
}

/// Metadaten des Authorization Servers laden; der `issuer` im Dokument muss exakt übereinstimmen.
pub async fn load_as(issuer: &str) -> Result<Value, String> {
    let issuer = trim_slash(issuer);
    if !url_ok(&issuer) {
        return Err("Issuer-URL ist nicht erlaubt".into());
    }
    let mut last = String::new();
    for cand in as_candidates(&issuer) {
        match fetch_json(&cand).await {
            Ok(v) => {
                let iss = trim_slash(v.get("issuer").and_then(Value::as_str).unwrap_or(""));
                if iss != issuer {
                    return Err("Authorization-Server-Metadaten: issuer passt nicht zur eingetragenen Adresse".into());
                }
                for k in ["authorization_endpoint", "token_endpoint"] {
                    let val = v.get(k).and_then(Value::as_str).unwrap_or("");
                    if !url_ok(val) {
                        return Err(format!("Authorization-Server-Metadaten: {k} fehlt oder ist keine erlaubte URL"));
                    }
                }
                return Ok(v);
            }
            Err(e) => last = e,
        }
    }
    Err(if last.is_empty() { "Authorization-Server-Metadaten nicht gefunden".into() } else { last })
}

/// Ein Issuer aus dem Ressourcendokument: der erste, dessen Metadaten laden; sonst der erste.
pub async fn discover(server_url: &str, challenge: Option<&str>) -> Result<Discovered, String> {
    let parsed = url::Url::parse(server_url).map_err(|_| "MCP-Server-URL ist ungültig".to_string())?;
    crate::net::public::check_url(&parsed).map_err(|e| format!("MCP-Server-Ziel blockiert ({e})"))?;
    let params = challenge.map(parse_challenge).unwrap_or_default();
    let challenge_scopes = params.get("scope").cloned().unwrap_or_default();
    let challenge_url: Option<String> = params.get("resource_metadata").cloned().filter(|s| !s.is_empty());
    let mut last = String::new();
    let mut resource_doc: Option<Value> = None;
    if let Some(u) = &challenge_url {
        match load_resource(u, server_url).await {
            Ok(v) => resource_doc = Some(v),
            Err(e) => last = e,
        }
    }
    if resource_doc.is_none() {
        for cand in resource_candidates(server_url) {
            match load_resource(&cand, server_url).await {
                Ok(v) => {
                    resource_doc = Some(v);
                    break;
                }
                Err(e) => last = e,
            }
        }
    }
    let resource_doc = resource_doc.ok_or_else(|| {
        if last.is_empty() {
            "Keine Ressourcen-Metadaten gefunden".to_string()
        } else {
            format!("Keine Ressourcen-Metadaten ({last})")
        }
    })?;
    let issuers: Vec<String> = resource_doc
        .get("authorization_servers")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(trim_slash)).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if issuers.is_empty() {
        return Err("Ressourcen-Metadaten ohne Authorization Server".into());
    }
    let mut last_as = String::new();
    for iss in &issuers {
        match load_as(iss).await {
            Ok(doc) => {
                // `resource` exakt wie im Dokument (mit Schrägstrich), nicht die gekürzte Serveradresse.
                let resource_exact = resource_doc.get("resource").and_then(Value::as_str).unwrap_or("").trim().to_string();
                return Ok(Discovered {
                    resource: resource_exact,
                    issuer: iss.clone(),
                    resource_doc: resource_doc.clone(),
                    as_doc: doc,
                    challenge_scopes: challenge_scopes.clone(),
                });
            }
            Err(e) => last_as = e,
        }
    }
    Err(format!("Authorization-Server nicht erreichbar ({last_as})"))
}

/// Erkennung ohne Challenge direkt auf der Serveradresse (für die Anzeige im Verbindungsdialog).
pub async fn discover_server(server_url: &str) -> Result<Discovered, String> {
    discover(server_url, None).await
}
