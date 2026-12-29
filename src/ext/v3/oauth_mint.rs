//! OAuth-Minted Provider Keys (`client_credentials` mit Pre-Expiry-Refresh & SSRF-Schutz).
//!
//! Rein optional pro Provider — normale Fernet-verschlüsselte Provider-Keys bleiben immer Standard.

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::Value;

use crate::proxy::util::read_limited;
use crate::{db, net};

static TOKEN_CACHE: LazyLock<Mutex<HashMap<String, (String, f64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Holt ein gecachtes OAuth-`client_credentials`-Token mit 60 s Pre-Expiry-Refresh.
pub async fn mint_client_credentials(token_url: &str, client_id: &str, client_secret: &str, scope: &str) -> Result<String, String> {
    let cache_key = format!("{token_url}|{client_id}|{scope}");
    let now = db::now();
    if let Some((tok, exp)) = TOKEN_CACHE.lock().get(&cache_key).cloned()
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
    let mut cache = TOKEN_CACHE.lock();
    if cache.len() >= 512 && !cache.contains_key(&cache_key) {
        cache.retain(|_, (_, exp)| *exp > now);
        if cache.len() >= 512
            && let Some(oldest) = cache.iter().min_by(|a, b| a.1.1.total_cmp(&b.1.1)).map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
    }
    cache.insert(cache_key, (tok.clone(), now + expires_in));
    Ok(tok)
}
