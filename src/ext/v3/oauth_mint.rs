//! OAuth-Minted Provider Keys (`client_credentials` mit Pre-Expiry-Refresh & SSRF-Schutz).
//!
//! Rein optional pro Provider — normale Fernet-verschlüsselte Provider-Keys bleiben immer Standard.

use std::sync::LazyLock;

use serde_json::Value;

use crate::bounded::Bounded;
use crate::proxy::util::read_limited;
use crate::{db, net};

/// Token samt Ablaufzeit.
static TOKEN_CACHE: LazyLock<Bounded<String, (String, f64)>> = LazyLock::new(|| Bounded::new(512));

/// Holt ein gecachtes OAuth-`client_credentials`-Token mit 60 s Pre-Expiry-Refresh.
pub async fn mint_client_credentials(token_url: &str, client_id: &str, client_secret: &str, scope: &str) -> Result<String, String> {
    // Mit Secret im Schlüssel: Nach einer Rotation gilt sofort das neue, und wer nur die Client-ID kennt (eigener Provider
    // eines Nutzers), bekommt kein fremdes Token. Als Hash, damit das Secret nicht im Cache liegt.
    let cache_key = crate::security::hash_key(&format!("{token_url}\0{client_id}\0{client_secret}\0{scope}"));
    let now = db::now();
    if let Some((tok, exp)) = TOKEN_CACHE.get(&cache_key).map(|(_, v)| v)
        && now + 60.0 < exp
    {
        return Ok(tok);
    }
    let u = url::Url::parse(token_url).map_err(|_| "Ungültige token_url".to_string())?;
    net::public::check_url(&u).map_err(|e| format!("token_url durch SSRF-Schutz blockiert: {e}"))?;
    let client = crate::net::public::client();
    let body_str = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .append_pair("scope", scope)
        .finish();
    let resp = client
        .post(token_url)
        .timeout(std::time::Duration::from_secs(15))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body_str)
        .send()
        .await
        .map_err(|_| "OAuth-Token-Endpoint nicht erreichbar".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("OAuth-Token-Endpoint HTTP {}", resp.status().as_u16()));
    }
    let raw = read_limited(resp, 256 * 1024).await.map_err(|_| "Antwort zu groß".to_string())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| "Ungültiges JSON".to_string())?;
    let tok = v.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("access_token fehlt")?.to_string();
    let expires_in = v.get("expires_in").and_then(Value::as_f64).filter(|x| x.is_finite()).unwrap_or(300.0).clamp(60.0, 86_400.0);
    TOKEN_CACHE.put(cache_key, (tok.clone(), now + expires_in), now);
    Ok(tok)
}
