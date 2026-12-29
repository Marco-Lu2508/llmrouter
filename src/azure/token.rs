//! Entra-Client-Credentials: Token-Endpunkt + Cache (5 min Puffer), wie `vertex::bearer/warm`.
//! Zwei Scopes: Datenebene `https://ai.azure.com/.default`, ARM `https://management.azure.com/.default`.
use std::sync::LazyLock;
use std::time::Duration;

use serde_json::Value;

use super::creds::Creds;
use crate::bounded::Bounded;

pub const SCOPE_DATA: &str = "https://ai.azure.com/.default";
pub const SCOPE_ARM: &str = "https://management.azure.com/.default";

/// URL-Umschreiber (Tests: feste Entra-/ARM-Hosts auf einen Fake-Server; Produktion: Identität).
pub type UrlMap<'a> = &'a (dyn Fn(&str) -> String + Send + Sync);

fn same(u: &str) -> String {
    u.to_string()
}

fn token_url(tenant: &str) -> String {
    // Tests: LR_AZURE_TOKEN_BASE zeigt auf den lokalen Fake – Host wird geparst und exakt gegen
    // 127.0.0.1/localhost/::1 geprüft (N4: kein Präfix-Vergleich, `127.0.0.1.evil.example` fällt durch).
    // Produktion ohne diese Variable: echte Entra-URL. tenant_id wird als Segment escapet (N5).
    if let Ok(b) = std::env::var("LR_AZURE_TOKEN_BASE")
        && token_base_ok(&b)
    {
        return format!("{}/login.microsoftonline.com/{}/oauth2/v2.0/token", b.trim_end_matches('/'), urlenc(tenant));
    }
    format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", urlenc(tenant))
}

/// Exakte Loopback-Prüfung der Token-Basis (Port beliebig, Host exakt).
fn token_base_ok(b: &str) -> bool {
    let Ok(u) = url::Url::parse(b.trim()) else { return false };
    if u.scheme() != "http" && u.scheme() != "https" {
        return false;
    }
    matches!(u.host_str(), Some("127.0.0.1") | Some("localhost") | Some("::1"))
}

/// Hash über (tenant, client, secret, scope) → (Token, gültig bis)
static TOKENS: LazyLock<Bounded<String, (String, f64)>> = LazyLock::new(|| Bounded::new(1024));

/// Mit Secret: Nach einer Rotation gilt sofort das neue, und ohne das richtige Secret gibt es kein fremdes Token.
fn cache_key(tenant: &str, client: &str, secret: &str, scope: &str) -> String {
    crate::security::hash_key(&format!("{tenant}\0{client}\0{secret}\0{scope}"))
}

fn cached(ck: &str) -> Option<String> {
    let now = crate::core::now_ts();
    TOKENS.get(ck).map(|(_, v)| v).filter(|(_, until)| now < until - 300.0).map(|(t, _)| t)
}

/// Cache leeren (Tests).
pub fn clear() {
    TOKENS.clear();
}

/// Eintrag entfernen (nach 401: frisches Token erzwingen).
pub fn invalidate(c: &Creds, scope: &str) {
    let Creds::Entra { tenant_id, client_id, client_secret, .. } = c else { return };
    TOKENS.remove(&cache_key(tenant_id, client_id, client_secret, scope));
}

/// Token minten (async). Scope wählt Datenebene/ARM.
pub async fn token_via(c: &Creds, scope: &str, map: UrlMap<'_>) -> Result<String, String> {
    token_inner(c, scope, map, false).await
}

async fn token_inner(c: &Creds, scope: &str, map: UrlMap<'_>, force: bool) -> Result<String, String> {
    let Creds::Entra { tenant_id, client_id, client_secret, .. } = c else {
        return Err("kein Entra-Zugang".into());
    };
    let ck = cache_key(tenant_id, client_id, client_secret, scope);
    if !force && let Some(t) = cached(&ck) {
        return Ok(t);
    }
    let form = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
        urlenc(client_id),
        urlenc(client_secret),
        urlenc(scope)
    );
    let client = {
        static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        if let Some(cl) = CLIENT.get() {
            cl.clone()
        } else {
            let cl = reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?;
            let _ = CLIENT.set(cl.clone());
            cl
        }
    };
    let r = client
        .post(map(&token_url(tenant_id)))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|e| format!("Token-Abruf: {e}"))?;
    let st = r.status().as_u16();
    let raw = crate::proxy::util::read_limited(r, 2 * 1024 * 1024).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let tok = v.get("access_token").and_then(Value::as_str).filter(|t| !t.is_empty());
    match (st, tok) {
        (200, Some(t)) => {
            let exp = v.get("expires_in").and_then(Value::as_f64).unwrap_or(3600.0);
            let now = crate::core::now_ts();
            TOKENS.put(ck, (t.to_string(), now + exp), now);
            Ok(t.to_string())
        }
        _ => Err(format!(
            "Token-Abruf HTTP {st}: {}",
            v.get("error_description").or(v.get("error")).map(|e| e.to_string()).unwrap_or_default()
        )),
    }
}

/// Wie `token_via` ohne Umschreiber (Produktion).
pub async fn token(c: &Creds, scope: &str) -> Result<String, String> {
    token_via(c, scope, &same).await
}

/// Frisches Token nach 401 erzwingen (Cache-Eintrag umgehen, ein neuer Fetch).
pub async fn fresh_token_via(c: &Creds, scope: &str, map: UrlMap<'_>) -> Result<String, String> {
    token_inner(c, scope, map, true).await
}

/// Vor dem Request (async): Daten-Token einer Entra-Route sicher im Cache haben.
/// Key-Routen und andere Provider → nichts. (Muster wie `vertex::warm`.)
pub async fn warm(api_key_enc: Option<&str>) {
    let plain = crate::security::decrypt(api_key_enc);
    let c = Creds::parse(&plain);
    if !c.is_entra() {
        return;
    }
    if let Err(e) = token(&c, SCOPE_DATA).await {
        tracing::warn!("Azure-Entra-Token: {e}");
    }
}

/// Sync-Rückfall für den Header-Bau (wie `vertex::bearer`): Cache zuerst, sonst eigener Thread.
pub fn bearer_sync(c: &Creds, scope: &str) -> Result<String, String> {
    let Creds::Entra { tenant_id, client_id, client_secret, .. } = c else {
        return Err("kein Entra-Zugang".into());
    };
    if let Some(t) = cached(&cache_key(tenant_id, client_id, client_secret, scope)) {
        return Ok(t);
    }
    let c2 = c.clone();
    let scope2 = scope.to_string();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?.block_on(async { token(&c2, &scope2).await })
    })
    .join()
    .map_err(|_| "Token-Thread abgestürzt".to_string())?
}

/// Percent-Encoding für Formular-Werte (Token-Fake prüft client_id/scope).
fn urlenc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
