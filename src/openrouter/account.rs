//! Key-Prüfung und Guthaben (Python `check_key`, `credits`).

use std::time::Duration;

use serde_json::Value;

use super::base;
use crate::db::Row;

/// GET /api/v1/key (kostet nichts) → (Infos, Fehler). Fehlermeldungen wie in Python.
pub async fn check_key(client: &reqwest::Client, key: &str) -> (Option<Row>, Option<String>) {
    let r = match client.get(format!("{}/key", base())).bearer_auth(key).timeout(Duration::from_secs(20)).send().await {
        Ok(r) => r,
        Err(e) => {
            let typ = if e.is_timeout() { "Timeout" } else { "Verbindungsfehler" };
            return (None, Some(format!("OpenRouter nicht erreichbar ({typ})")));
        }
    };
    let st = r.status().as_u16();
    if st == 401 || st == 403 {
        return (None, Some("OpenRouter lehnt den Key ab (falsch oder gelöscht)".into()));
    }
    if st != 200 {
        return (None, Some(format!("OpenRouter /key antwortet mit HTTP {st}")));
    }
    let v: Value = match crate::proxy::util::read_limited(r, 2 * 1024 * 1024).await.and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
        Ok(v) => v,
        Err(_) => return (None, Some("OpenRouter /key liefert kein JSON".into())),
    };
    let d = v.get("data").cloned().unwrap_or(Value::Null);
    let mut out = Row::new();
    for k in ["label", "limit", "limit_remaining", "usage", "is_free_tier"] {
        out.insert(k.into(), d.get(k).cloned().unwrap_or(Value::Null));
    }
    (Some(out), None)
}

/// GET /api/v1/credits (kostenlos) → {total, used}; None, wenn der Key das nicht darf.
pub async fn credits(client: &reqwest::Client, key: &str) -> Option<Row> {
    let r = client.get(format!("{}/credits", base())).bearer_auth(key).timeout(Duration::from_secs(20)).send().await.ok()?;
    if r.status().as_u16() != 200 {
        return None;
    }
    let v: Value = crate::proxy::util::read_limited(r, 2 * 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice(&b).ok())?;
    let d = v.get("data").cloned().unwrap_or(Value::Null);
    let mut out = Row::new();
    out.insert("total".into(), d.get("total_credits").cloned().unwrap_or(Value::Null));
    out.insert("used".into(), d.get("total_usage").cloned().unwrap_or(Value::Null));
    Some(out)
}
