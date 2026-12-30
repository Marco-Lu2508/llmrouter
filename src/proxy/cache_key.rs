//! Gesprächs-Kennung für den Prompt-Cache der Anbieter.
//!
//! Der Prompt-Cache liegt meist auf einem einzelnen Server des Anbieters. Verteilt der die Requests eines Gesprächs auf
//! mehrere, ist der Cache vorhanden, aber nicht dort, wo der Request landet. Mit einer gleichbleibenden Kennung gehen sie an
//! denselben Server. Wohin sie gehört, unterscheidet sich je Anbieter: Body-Feld `prompt_cache_key` oder ein Header.
//!
//! Automatisch bekommen sie nur Anbieter, deren Doku das Feld nennt; manche lehnen unbekannte Felder ab. Für alle anderen (z. B.
//! eigene Server hinter einem Load-Balancer) gibt es die Einstellung am Provider (`providers.cache_key`).
use std::collections::HashSet;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::core::Route;

const FIELD: &str = "prompt_cache_key";
const AFFINITY: &str = "x-session-affinity";
/// OpenAI nimmt höchstens 64 Zeichen.
const MAX_LEN: usize = 64;

/// Anbieter mit dokumentiertem `prompt_cache_key` (Host oder Subdomain, z. B. `eu.api.openai.com`).
const BODY_HOSTS: &[&str] = &[
    "api.openai.com",
    "api.x.ai",
    "api.mistral.ai",
    "api.fireworks.ai",
    "api.together.xyz",
    "api.together.ai",
    "api.deepinfra.com",
    "api.cerebras.ai",
    "api.moonshot.ai",
    "api.meta.ai",
    "openrouter.ai",
];
/// Anbieter mit dokumentiertem Header `x-session-affinity`.
const HEADER_HOSTS: &[&str] = &["api.cloudflare.com", "inference.baseten.co", "api.baseten.co"];

/// Header, die der Router oder HTTP selbst setzt.
const RESERVED: &[&str] = &[
    "authorization", "x-api-key", "api-key", "x-goog-api-key", "cookie", "host", "connection", "content-type", "content-length",
    "content-encoding", "transfer-encoding", "te", "upgrade", "anthropic-version", "anthropic-beta",
];

/// Routen, deren Anbieter das Feld abgelehnt hat (bis zum Neustart oder zum Speichern des Providers).
static REJECTED: LazyLock<Mutex<HashSet<i64>>> = LazyLock::new(Default::default);

#[derive(Debug, PartialEq)]
enum Way {
    None,
    Body,
    Header(String),
}

fn way(route: &Route) -> Way {
    match route.cache_key.as_deref().unwrap_or("") {
        "" => auto(route),
        "body" => Way::Body,
        s => s.strip_prefix("header:").map_or(Way::None, |h| Way::Header(h.to_string())),
    }
}

fn auto(route: &Route) -> Way {
    let host = url::Url::parse(&route.base_url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).unwrap_or_default();
    let is = |list: &[&str]| list.iter().any(|h| host == *h || host.strip_suffix(h).is_some_and(|sub| sub.ends_with('.')));
    if is(HEADER_HOSTS) {
        Way::Header(AFFINITY.into())
    } else if is(BODY_HOSTS) || route.base_url.contains("/publishers/meta/") || crate::azure::is_azure_route(route) {
        Way::Body
    } else {
        Way::None
    }
}

/// Kennung des Clients (`prompt_cache_key`, sonst `session_id` wie bei OpenRouter), ohne sie die des Routers.
fn key(body: &Value) -> Option<String> {
    let text = |k: &str| body.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    if let Some(k) = text(FIELD).or_else(|| text("session_id")) {
        // Zu lang oder nicht als Header sendbar: Hash, die Zuordnung bleibt gleich.
        let plain = k.len() <= MAX_LEN && k.bytes().all(|b| b.is_ascii_graphic());
        return Some(if plain { k.to_string() } else { hex::encode(Sha256::digest(k.as_bytes())) });
    }
    // Mit dem Server-Schlüssel abgeleitet: Aus der Kennung lässt sich nicht auf Nutzer oder Text schließen, auch nicht durch Raten.
    let ck = text("_lr_ck")?;
    Some(hex::encode(&crate::security::hkdf_derive(format!("prompt-cache-key:{ck}").as_bytes())[..16]))
}

/// Body-Feld setzen – oder entfernen, wenn der Anbieter es nicht bekommen soll.
pub fn apply(payload: &mut Map<String, Value>, body: &Value, route: &Route) {
    let ok = matches!(route.ptype.as_str(), "openai" | "openrouter") && way(route) == Way::Body && !REJECTED.lock().contains(&route.route_id);
    match key(body).filter(|_| ok) {
        Some(k) => payload.insert(FIELD.into(), Value::String(k)),
        None => payload.shift_remove(FIELD),
    };
}

/// Kennung als Header setzen, wo der Anbieter sie dort erwartet – ein gleichnamiger fester Header des Providers weicht.
pub fn add_header(hdrs: &mut super::upstream::Hdrs, body: &Value, route: &Route) {
    if let Some((name, value)) = header(body, route) {
        super::upstream::set_h(hdrs, &name, value);
    }
}

fn header(body: &Value, route: &Route) -> Option<(String, String)> {
    let Way::Header(name) = way(route) else { return None };
    Some((name, key(body)?))
}

/// Hat der Anbieter den Request wegen des Felds abgelehnt? Dann merken; derselbe Request geht ohne Kennung noch einmal raus.
pub fn rejected(status: u16, error: &str, payload: &Value, route: &Route) -> bool {
    if !matches!(status, 400 | 422) || payload.get(FIELD).is_none() || !error.contains(FIELD) {
        return false;
    }
    tracing::warn!("{} ({}) lehnt {FIELD} ab, sende es dort nicht mehr", route.pname, route.upstream_model);
    REJECTED.lock().insert(route.route_id);
    true
}

/// Antwort auf `post`: angenommen oder abgelehnt (Status, Fehler-Body).
pub enum Sent {
    Ok(reqwest::Response),
    Failed(u16, Vec<u8>),
}

/// Request mit Kennung senden; lehnt der Anbieter das Feld ab, sofort einmal ohne. Für Wege ohne die Schleife in `attempt`.
pub async fn post(client: &reqwest::Client, url: &str, mut hdrs: super::upstream::Hdrs, payload: &mut Value, body: &Value, route: &Route) -> Result<Sent, reqwest::Error> {
    add_header(&mut hdrs, body, route);
    loop {
        let mut rb = client.post(url).body(serde_json::to_vec(payload).unwrap_or_default());
        for (k, v) in &hdrs {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let resp = rb.send().await?;
        let status = resp.status().as_u16();
        if status < 400 {
            return Ok(Sent::Ok(resp));
        }
        let raw = super::util::err_body_bytes(resp).await;
        if !rejected(status, &String::from_utf8_lossy(&raw[..raw.len().min(4000)]), payload, route) {
            return Ok(Sent::Failed(status, raw.to_vec()));
        }
        if let Some(o) = payload.as_object_mut() {
            o.shift_remove(FIELD);
        }
    }
}

/// Nach dem Speichern eines Providers gilt seine Einstellung wieder.
pub fn forget_rejections() {
    REJECTED.lock().clear();
}

/// Formularwerte → `providers.cache_key` (None = automatisch).
pub fn setting(mode: &str, header: &str) -> Result<Option<String>, &'static str> {
    match mode.trim() {
        "" => Ok(None),
        m @ ("off" | "body") => Ok(Some(m.into())),
        "header" => {
            let h = header.trim().to_ascii_lowercase();
            let h = if h.is_empty() { AFFINITY.to_string() } else { h };
            let valid = h.len() <= 64 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !valid || RESERVED.contains(&h.as_str()) || h.starts_with("x-lr-") {
                return Err("Ungültiger Header-Name für die Gesprächs-Kennung");
            }
            Ok(Some(format!("header:{h}")))
        }
        _ => Err("Unbekannte Einstellung für die Gesprächs-Kennung"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn route(base: &str, setting: Option<&str>) -> Route {
        Route { route_id: 1, ptype: "openai".into(), base_url: base.into(), cache_key: setting.map(str::to_string), ..Default::default() }
    }

    #[test]
    fn only_documented_providers_get_it_by_default() {
        for u in [
            "https://api.openai.com/v1", "https://eu.api.openai.com/v1", "https://api.x.ai/v1", "https://api.mistral.ai/v1",
            "https://api.fireworks.ai/inference/v1", "https://openrouter.ai/api/v1",
            "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/meta/v1",
        ] {
            assert_eq!(way(&route(u, None)), Way::Body, "{u}");
        }
        for u in ["https://inference.baseten.co/v1", "https://model-x.api.baseten.co/v1", "https://api.cloudflare.com/client/v4/accounts/a/ai/v1"] {
            assert_eq!(way(&route(u, None)), Way::Header(AFFINITY.into()), "{u}");
        }
        for u in ["https://api.groq.com/openai/v1", "http://127.0.0.1:8000/v1", "https://evilapi.openai.com.example.org/v1", "https://notapi.x.ai/v1", ""] {
            assert_eq!(way(&route(u, None)), Way::None, "{u}");
        }
    }

    #[test]
    fn setting_overrides_the_default() {
        assert_eq!(way(&route("https://api.openai.com/v1", Some("off"))), Way::None);
        assert_eq!(way(&route("http://10.0.0.1/v1", Some("body"))), Way::Body);
        let r = route("http://10.0.0.1/v1", Some("header:x-user-id"));
        assert_eq!(header(&json!({"session_id": "s1"}), &r), Some(("x-user-id".into(), "s1".into())));
        assert_eq!(setting("header", " X-User-Id "), Ok(Some("header:x-user-id".into())));
        assert_eq!(setting("header", ""), Ok(Some("header:x-session-affinity".into())));
        assert_eq!(setting("", "egal"), Ok(None));
        for bad in ["Authorization", "x-lr-geo", "a b", "x:y", "ä"] {
            assert!(setting("header", bad).is_err(), "{bad}");
        }
        assert!(setting("quatsch", "").is_err());
    }

    #[test]
    fn client_key_wins_and_long_keys_are_hashed() {
        let r = route("https://api.openai.com/v1", None);
        let send = |b: Value| {
            let mut p = Map::new();
            apply(&mut p, &b, &r);
            p.get(FIELD).and_then(Value::as_str).map(str::to_string)
        };
        assert_eq!(send(json!({"prompt_cache_key": "eigen", "session_id": "s", "_lr_ck": "abc"})).as_deref(), Some("eigen"));
        assert_eq!(send(json!({"session_id": "s", "_lr_ck": "abc"})).as_deref(), Some("s"));
        assert_eq!(send(json!({"prompt_cache_key": "x".repeat(65)})).unwrap().len(), 64);
        assert_eq!(send(json!({"prompt_cache_key": "a\nb"})).unwrap().len(), 64);
        assert_eq!(send(json!({"_lr_ck": null})), None);
    }
}
