//! Optionale externe Secret-Manager (HashiCorp Vault KV v2 & Custom-Webhook).
//!
//! Lokal Fernet-verschlüsselte Provider-Keys bleiben immer 100 % Standard.
//! Wird ein Wert als `vault:<path>#<field>` hinterlegt und Vault konfiguriert,
//! wird der Key SSRF-sicher geladen und kurz im RAM gecacht (TTL 5 min).

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::Value;

use crate::proxy::util::read_limited;
use crate::{db, net, security};

const CACHE_TTL_S: f64 = 300.0;
static SECRET_CACHE: LazyLock<Mutex<HashMap<String, (String, f64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Löst eine optionale `vault:<path>#<field>`-Referenz über HashiCorp Vault KV v2 auf.
/// Normale Strings werden unverändert zurückgegeben (100 % kompatibel).
pub async fn resolve_optional(raw: &str) -> Result<String, String> {
    let Some(spec) = raw.strip_prefix("vault:") else {
        return Ok(raw.to_string());
    };
    let (path, field) = spec.split_once('#').unwrap_or((spec, "api_key"));
    let clean_path = path.trim_start_matches('/');
    // Path-Traversal-, Query- und Fragment-Injection verhindern (nutzt das privilegierte X-Vault-Token!).
    if clean_path.is_empty()
        || clean_path.contains("..")
        || clean_path.contains('?')
        || clean_path.contains('#')
        || clean_path.contains('%')
        || !clean_path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
    {
        return Err("Ungültiger Vault-Pfad (Path Traversal / Query verboten)".into());
    }
    let now = db::now();
    if let Some((val, exp)) = SECRET_CACHE.lock().get(raw).cloned()
        && now < exp
    {
        return Ok(val);
    }
    let addr = db::get_setting("vault_addr").trim().trim_end_matches('/').to_string();
    let token = security::decrypt(Some(&db::get_setting("vault_token_enc")));
    if addr.is_empty() || token.is_empty() {
        return Err("Vault ist nicht konfiguriert (vault_addr / vault_token_enc fehlt)".into());
    }
    let full = format!("{addr}/v1/{clean_path}");
    let parsed = url::Url::parse(&full).map_err(|_| "Ungültige Vault-URL".to_string())?;
    if !parsed.path().starts_with("/v1/") || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Vault-URL außerhalb /v1/ blockiert".into());
    }
    net::public::check_url(&parsed).map_err(|e| format!("Vault-URL blockiert: {e}"))?;
    let client = crate::net::public::client();
    let resp = client.get(&full).timeout(std::time::Duration::from_secs(10)).header("X-Vault-Token", &token).send().await.map_err(|_| "Vault nicht erreichbar".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Vault HTTP {}", resp.status().as_u16()));
    }
    let bytes = read_limited(resp, 256 * 1024).await.map_err(|_| "Vault-Antwort zu groß".to_string())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| "Ungültiges Vault-JSON".to_string())?;
    // Unterstützt KV v2 (data.data.<field>) und KV v1 (data.<field>).
    let secret = v
        .get("data")
        .and_then(|d| d.get("data").or(Some(d)))
        .and_then(|d| d.get(field))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Feld '{field}' nicht in Vault-Antwort gefunden"))?
        .to_string();
    let mut cache = SECRET_CACHE.lock();
    if cache.len() >= 512 && !cache.contains_key(raw) {
        cache.retain(|_, (_, exp)| *exp > now);
        if cache.len() >= 512
            && let Some(oldest) = cache.iter().min_by(|a, b| a.1.1.total_cmp(&b.1.1)).map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
    }
    cache.insert(raw.to_string(), (secret.clone(), now + CACHE_TTL_S));
    Ok(secret)
}
