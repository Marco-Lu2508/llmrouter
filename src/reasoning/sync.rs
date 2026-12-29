//! Port von `parse_allowed`, `probe`, `sync_api_efforts` aus app/reasoning.py (Live-Abgleich der Stufen).
//! OpenAI und Xiaomi prüfen reasoning_effort VOR der Generierung; ein abgelehnter Request kostet nichts.
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use rusqlite::ToSql;
use serde_json::{json, Map, Value};

use super::info::style;
use super::tables::ORDER;
use crate::core::route::Route;
use crate::db::{self, Row};
use crate::state::AppState;

const PROBE_STYLES: &[&str] = &["openai", "mimo"];

static VALS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:upported values are|must be one of)[:\s]*(.+)").expect("konstantes Regex")
});
static QUOTED_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"'([a-z]+)'").expect("konstantes Regex"));

/// Fehlertext → erlaubte Stufen. `Some([])` = Modell kennt reasoning_effort gar nicht; `None` = nicht auswertbar.
pub fn parse_allowed(text: &str) -> Option<Vec<String>> {
    if text.contains("Unrecognized request argument supplied: reasoning_effort") {
        return Some(Vec::new());
    }
    let group = VALS_RE.captures(text)?.get(1)?.as_str();
    let vals: Vec<&str> = QUOTED_RE
        .captures_iter(group)
        .filter_map(|c| c.get(1).map(|m| m.as_str()))
        .filter(|v| ORDER.contains(v))
        .collect();
    let out: Vec<String> = ORDER.iter().filter(|e| vals.contains(e)).map(|e| e.to_string()).collect();
    if out.is_empty() { None } else { Some(out) }
}

/// Header für den Probe-Request (Python `proxy._headers` für Dialekt openai/mimo): Bearer + extra_headers.
async fn probe_headers(route: &Route) -> Vec<(String, String)> {
    crate::proxy::credentials::fixed_headers(route, None)
        .await
        .into_iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-type")) // reqwest setzt es über `.json()`
        .collect()
}

/// Python `probe`: sendet einen Minimal-Request mit ungültiger Stufe und liest die erlaubten Stufen aus dem Fehler.
/// `None` = nicht prüfbar (falscher Dialekt, Netzfehler, Erfolg); `Some([])` = Stufen-Feld unbekannt.
pub async fn probe(client: &reqwest::Client, route: &Route) -> Option<Vec<String>> {
    if !PROBE_STYLES.contains(&style(route)) {
        return None;
    }
    let body = json!({
        "model": route.upstream_model,
        "messages": [{"role": "user", "content": "."}],
        "reasoning_effort": "lr-probe",
        "max_completion_tokens": 1,
    });
    let url = format!("{}/chat/completions", route.base_url.trim_end_matches('/'));
    let mut req = client.post(url).timeout(Duration::from_secs(20)).json(&body);
    for (k, v) in probe_headers(route).await {
        req = req.header(k, v);
    }
    let r = req.send().await.ok()?;
    let status = r.status().as_u16();
    let text = String::from_utf8_lossy(&crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await.ok()?).into_owned();
    if status < 400 {
        return None;
    }
    parse_allowed(&text)
}

/// Gleiche Abfrage wie Python `sync_api_efforts` (Spaltennamen und Join 1:1).
const SYNC_SQL: &str = "SELECT r.*, r.id route_id, p.name pname, p.type ptype, p.base_url, p.api_key_enc, p.extra_headers, \
    p.token_field, m.reasoning_info, m.id mid FROM routes r JOIN providers p ON p.id=r.provider_id \
    JOIN models m ON m.id=r.model_id WHERE r.enabled=1 AND p.enabled=1 AND m.enabled=1 AND p.type='openai'";

/// Für alle aktiven OpenAI-/Xiaomi-Routen die erlaubten Stufen von der API holen → models.reasoning_info.api_efforts.
/// Rückgabe: Anzahl der aktualisierten Modelle. Aufgerufen vom Lifespan (`lifespan::sync_caps`).
pub async fn sync_api_efforts(state: &AppState) -> Result<i64, String> {
    let rows: Vec<Row> = db::blocking(|| db::q(SYNC_SQL, &[])).await;
    let mut n: i64 = 0;
    for row in rows {
        let Some(mid) = row.get("mid").and_then(Value::as_i64) else {
            continue;
        };
        let route = Route::from_row(&row);
        let Some(allowed) = probe(&state.0.client, &route).await else {
            continue;
        };
        // Python: json.loads(reasoning_info or "{}") or {} – Nicht-Objekte gelten als leer
        let mut d: Map<String, Value> = row
            .get("reasoning_info")
            .and_then(Value::as_str)
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            })
            .unwrap_or_default();
        d.insert("api_efforts".into(), json!(allowed));
        if allowed.is_empty() {
            d.insert("supported".into(), Value::Bool(false));
        } else {
            d.insert("supported".into(), Value::Bool(true));
            d.insert("mandatory".into(), Value::Bool(!allowed.iter().any(|e| e == "none")));
        }
        let info = Value::Object(d).to_string();
        db::blocking(move || db::ex("UPDATE models SET reasoning_info=? WHERE id=?", &[&info as &dyn ToSql, &mid as &dyn ToSql]))
            .await;
        n += 1;
    }
    Ok(n)
}
