//! Gemeinsame HTTP-Hilfe aller Treiber: Bearer-Auth, begrenzte Antworten, Fehler-Klassen, Zeit-Parsing.
//!
//! Die Basis-URL kommt aus der Admin-Einstellung (`compute_<anbieter>_base`) oder ist der dokumentierte
//! Standard-Host – Tests zeigen auf einen lokalen Fake. Fremde Antworten werden nie blind in URLs übernommen:
//! der Aufrufer prüft IDs mit `oai_store::common::valid_upstream_id`, bevor sie in Pfade landen.

use std::time::Duration;

use serde_json::Value;

use crate::net::public;

use super::driver::DriverError;

/// Standard-Hosts (Genau nach Doku; per Admin-Einstellung überschreibbar, z. B. für Tests).
pub const DEFAULT_BASES: &[(&str, &str)] = &[
    ("runpod", "https://api.runpod.io/v2"),
    ("vast", "https://console.vast.ai"),
    ("lambda", "https://cloud.lambda.com"),
    ("modal", "https://api.modal.com"),
    ("cloudrun", "https://run.googleapis.com"),
];

/// Basis-URL eines Anbieters: Admin-Einstellung `compute_<name>_base`, sonst der dokumentierte Standard.
pub fn base(name: &str) -> String {
    let key = format!("compute_{name}_base");
    let v = crate::db::get_setting(&key);
    let v = v.trim().trim_end_matches('/');
    if !v.is_empty() {
        return v.to_string();
    }
    DEFAULT_BASES.iter().find(|(n, _)| *n == name).map(|(_, u)| u.to_string()).unwrap_or_default()
}

/// Ein HTTP-Aufruf mit Bearer-Key, JSON-Body und Zeitlimit. Gibt (Status, Body) zurück; Transportfehler werden
/// zu `DriverError` (`unreachable` nur bei Connect-Fehlern, `timeout` sonst).
pub async fn call(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    api_key: &str,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<(u16, Value), DriverError> {
    // Die Basis-Adresse ist einstellbar: Ziele im eigenen Netz nur mit Freigabe, Cloud-Metadaten nie.
    if !url::Url::parse(url).is_ok_and(|u| public::check_url(&u).is_ok()) {
        return Err(DriverError::unreachable("Adresse des Anbieters ist nicht erlaubt (LAN-Allowlist prüfen)"));
    }
    let mut rb = client.request(method, url).timeout(timeout);
    if !api_key.is_empty() {
        rb = rb.bearer_auth(api_key);
    }
    if let Some(b) = body {
        rb = rb.json(b);
    }
    let r = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            if e.is_timeout() {
                // Nach dem Senden kann der Anbieter den Aufruf schon angenommen haben – unklar, nicht verwerfen.
                return Err(DriverError::ambiguous_timeout("Anbieter-Antwort zeitlich abgelaufen"));
            }
            if e.is_connect() || e.is_builder() {
                return Err(DriverError::unreachable("Anbieter nicht erreichbar"));
            }
            return Err(DriverError::new("unreachable", "Anbieter-Aufruf fehlgeschlagen"));
        }
    };
    let status = r.status().as_u16();
    let bytes = match crate::proxy::util::read_limited(r, 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return Err(DriverError::new("bad_response", "Anbieter-Antwort zu groß")),
    };
    let v: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    if status >= 400 {
        let msg = err_text(&v).unwrap_or_else(|| format!("Anbieter antwortet mit {status}"));
        let class = if status == 401 || status == 403 {
            "auth"
        } else if status == 429 || status >= 500 {
            "unreachable"
        } else {
            "client"
        };
        return Err(DriverError::http(status, class, msg.chars().take(300).collect::<String>()));
    }
    Ok((status, v))
}

/// Fehlermeldung aus einer Anbieter-Antwort lesen (verschiedene Formen je Anbieter, alle nur Anzeige-Text).
pub fn err_text(v: &Value) -> Option<String> {
    for p in ["/error/message", "/error", "/msg", "/message", "/detail"] {
        if let Some(s) = v.pointer(p).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
    }
    if let Some(a) = v.get("errors").and_then(Value::as_array) {
        let parts: Vec<String> = a.iter().filter_map(|e| e.as_str().map(str::to_string)).collect();
        if !parts.is_empty() {
            return Some(parts.join("; "));
        }
    }
    None
}

/// Zahl aus JSON lesen (Zahlen und numerische Strings).
pub fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) => n.as_f64().filter(|x| x.is_finite()),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    }
}

/// Feld eines Objekts als Zahl.
pub fn fget(v: &Value, key: &str) -> Option<f64> {
    num(v.get(key))
}

/// Feld eines Objekts als Text.
pub fn sget(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

/// ISO-8601-Zeit („2026-12-31T04:43:09Z“) in Unix-Sekunden.
pub fn iso_ts(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(x) = t.parse::<f64>() {
        return Some(x);
    }
    chrono::DateTime::parse_from_rfc3339(t).ok().map(|d| d.timestamp() as f64).or_else(|| {
        chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S").ok().map(|d| d.and_utc().timestamp() as f64)
    })
}

/// Unix-Sekunden als RFC-3339 (Runpod `stopAt`).
pub fn to_iso(ts: f64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts as i64, 0)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// ID aus einer Anbieter-Antwort prüfen, bevor sie in eine URL landet.
pub fn checked_id(id: &str) -> Result<String, DriverError> {
    if crate::oai_store::common::valid_upstream_id(id) {
        Ok(id.to_string())
    } else {
        Err(DriverError::new("bad_response", "Ungültige Anbieter-ID"))
    }
}

/// URL bauen und per SSRF-Schutz prüfen (für die vom Anbieter gelieferten Endpunkt-URLs).
pub fn checked_url(u: &str) -> Option<String> {
    let p = url::Url::parse(u).ok()?;
    public::check_url(&p).ok()?;
    Some(u.trim_end_matches('/').to_string())
}
