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

fn is_loopback_host(h: &str) -> bool {
    let bare = h.trim_start_matches('[').trim_end_matches(']').to_lowercase();
    bare == "localhost" || bare == "127.0.0.1" || bare == "::1"
}

/// Prüft eine OIDC-/Graph-URL gegen SSRF: im Release-Build nur `https://` auf öffentliche Hosts
/// (außer expliziter Betreiber-Freigabe über `LR_FETCH_ALLOW_HOSTS`).
pub fn url_ok_with(u: &str, allow_loopback: bool) -> bool {
    let Ok(url) = url::Url::parse(u) else { return false };
    let Some(host) = url.host_str() else { return false };
    if host.is_empty() || url.username() != "" || url.password().is_some() {
        return false;
    }
    let freed = crate::net::public::allow_private() || crate::net::public::host_allowed(host) || (allow_loopback && is_loopback_host(host));
    match url.scheme() {
        "https" => freed || crate::net::public::check_url(&url).is_ok(),
        "http" => freed,
        _ => false,
    }
}

/// Nur https auf öffentliche Ziele – Loopback zusätzlich nur in Debug-/Test-Builds (Fake-IdP auf 127.0.0.1).
pub fn url_ok(u: &str) -> bool {
    url_ok_with(u, cfg!(debug_assertions))
}

/// DNS-Resolver für OIDC-Abrufe: im Release-Build derselbe SSRF-Schutz wie `net::public::GuardResolver`
/// (kein TOCTOU zwischen Prüfung und Connect), in Debug-/Test-Builds zusätzlich Loopback erlaubt.
#[derive(Debug, Default)]
struct OidcResolver;

impl reqwest::dns::Resolve for OidcResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map(|it| it.collect())
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            if addrs.is_empty() {
                return Err("keine Adresse".into());
            }
            if !crate::net::public::allow_private() && !crate::net::public::host_allowed(&host) {
                for a in &addrs {
                    let ip = a.ip();
                    let ok_loopback = cfg!(debug_assertions) && ip.is_loopback();
                    if !ok_loopback && crate::net::public::ip_blocked(ip) {
                        return Err(format!("verbotene Ziel-IP {ip} für {host}").into());
                    }
                }
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub fn http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(HTTP_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .dns_resolver(OidcResolver)
                .build()
                .unwrap_or_else(|e| {
                    tracing::error!("OIDC HTTP-Client: {e}");
                    reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .no_proxy()
                        .dns_resolver(OidcResolver)
                        .build()
                        .expect("OIDC-Client bauen")
                })
        })
        .clone()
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
    let bytes = crate::proxy::util::read_limited(resp, 2 * 1024 * 1024).await.map_err(|e| format!("Antwort zu groß oder fehlerhaft: {e}"))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| format!("Antwort ist kein JSON (HTTP {status})"))?;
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
    {
        let mut cache = DISCO.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= 128 && !cache.contains_key(issuer) {
            cache.retain(|_, (ts, _)| now - *ts < TTL);
            if cache.len() >= 128
                && let Some(oldest) = cache.iter().min_by(|a, b| a.1.0.total_cmp(&b.1.0)).map(|(k, _)| k.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(issuer.to_string(), (now, doc.clone()));
    }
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
            let mut cache = JWKS.lock().unwrap_or_else(|e| e.into_inner());
            if cache.len() >= 128 && !cache.contains_key(uri) {
                cache.retain(|_, (ts, _)| now - *ts < STALE_MAX);
                if cache.len() >= 128
                    && let Some(oldest) = cache.iter().min_by(|a, b| a.1.0.total_cmp(&b.1.0)).map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest);
                }
            }
            cache.insert(uri.to_string(), (now, keys.clone()));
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
