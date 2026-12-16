//! Discovery + JWKS (Cache 1 h je Issuer), URLs nur HTTPS (Loopback für Tests ausgenommen).
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::{Map, Value};

use crate::db;

pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const TTL: f64 = 3600.0;

#[derive(Debug)]
pub struct OidcError(pub String);

impl From<String> for OidcError {
    fn from(s: String) -> Self { OidcError(s) }
}
impl From<&str> for OidcError {
    fn from(s: &str) -> Self { OidcError(s.into()) }
}

/// Nur https – außer Loopback (Tests/Fake-Anbieter auf 127.0.0.1).
pub fn url_ok(u: &str) -> bool {
    let Ok(url) = url::Url::parse(u) else { return false };
    let Some(host) = url.host_str() else { return false };
    if host.is_empty() || url.username() != "" || !url.password().is_none() { return false; }
    if url.scheme() == "https" { return true; }
    if url.scheme() != "http" { return false; }
    let h = host.to_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1"
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder().timeout(HTTP_TIMEOUT).redirect(reqwest::redirect::Policy::none()).build().unwrap_or_default()
}

fn error_kind(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() { "TimeoutError" } else if e.is_connect() { "ConnectError" } else { "HTTPError" }
}

#[allow(clippy::type_complexity)]
static DISCO: LazyLock<Mutex<HashMap<String, (f64, Map<String, Value>)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
#[allow(clippy::type_complexity)]
static JWKS: LazyLock<Mutex<HashMap<String, (f64, Vec<Value>)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn clear_caches() {
    DISCO.lock().unwrap_or_else(|e| e.into_inner()).clear();
    JWKS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

async fn fetch_json(url: &str) -> Result<Value, String> {
    let resp = http_client().get(url).header("accept", "application/json").send().await
        .map_err(|e| format!("Identitätsanbieter nicht erreichbar ({})", error_kind(&e)))?;
    let status = resp.status().as_u16();
    let v: Value = resp.json().await.map_err(|_| format!("Antwort ist kein JSON (HTTP {status})"))?;
    if status != 200 { return Err(format!("HTTP {status}")); }
    Ok(v)
}

/// Discovery laden (Cache). Issuer im Dokument muss exakt dem eingetragenen entsprechen.
pub async fn discover(issuer: &str, force: bool) -> Result<Map<String, Value>, OidcError> {
    let issuer = issuer.trim().trim_end_matches('/');
    if !url_ok(issuer) { return Err("Issuer-URL muss mit https:// beginnen".into()); }
    let now = db::now();
    if !force
        && let Some((ts, doc)) = DISCO.lock().unwrap_or_else(|e| e.into_inner()).get(issuer).cloned()
            && now - ts < TTL { return Ok(doc); }
    let url = format!("{issuer}/.well-known/openid-configuration");
    let v = fetch_json(&url).await.map_err(OidcError)?;
    let Value::Object(doc) = v else { return Err("Discovery: kein gültiges Dokument".into()) };
    let iss = doc.get("issuer").and_then(Value::as_str).unwrap_or("").trim_end_matches('/');
    if iss != issuer {
        return Err("Discovery: issuer passt nicht zur eingetragenen Issuer-URL".into());
    }
    for k in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        let val = doc.get(k).and_then(Value::as_str).unwrap_or("");
        if !url_ok(val) { return Err(OidcError(format!("Discovery: {k} fehlt oder ist keine HTTPS-URL"))); }
    }
    DISCO.lock().unwrap_or_else(|e| e.into_inner()).insert(issuer.to_string(), (now, doc.clone()));
    Ok(doc)
}

/// Höchstalter zwischengespeicherter JWKS-Schlüssel, wenn der Anbieter nicht erreichbar ist.
const STALE_MAX: f64 = 86_400.0;

/// JWKS-Schlüssel (Cache). Bei `force` nach 10 s neu laden (Schlüsselwechsel).
pub async fn jwks(uri: &str, force: bool) -> Result<Vec<Value>, OidcError> {
    if !url_ok(uri) { return Err("JWKS-URL ungültig".into()); }
    let now = db::now();
    let cached = JWKS.lock().unwrap_or_else(|e| e.into_inner()).get(uri).cloned();
    if let Some((ts, keys)) = &cached
        && now - ts < TTL && !(force && now - ts > 10.0) { return Ok(keys.clone()); }
    let fetched = fetch_json(uri).await.ok().and_then(|v| match v.get("keys") {
        Some(Value::Array(a)) => Some(a.clone()),
        _ => None,
    });
    match fetched {
        Some(keys) => {
            JWKS.lock().unwrap_or_else(|e| e.into_inner()).insert(uri.to_string(), (now, keys.clone()));
            Ok(keys)
        }
        // Anbieter kurz nicht erreichbar: alte Schlüssel höchstens 24 h weiterverwenden (widerrufene Schlüssel
        // sollen nicht unbegrenzt gültig bleiben)
        None => match cached {
            Some((ts, keys)) if now - ts < STALE_MAX => Ok(keys),
            _ => Err("Signaturschlüssel (JWKS) nicht abrufbar".into()),
        },
    }
}
