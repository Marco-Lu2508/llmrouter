//! Export-Ereignisse: Auswahl der usage-Felder, Zeiten, deterministische IDs, Metadaten.
//! Port von `_event`, `_ids`, `_times`, `_usage_details`, `_cost_details`, `_meta`, `_iso`, `_ns` aus observe.py.
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::db::Row;

pub const QUEUE_MAX: usize = 10_000;

/// Felder einer usage-Zeile, die exportiert werden (reine Metadaten – nie Prompts/Antworten).
pub const EVENT_FIELDS: &[&str] = &[
    "id", "gen_id", "ts", "user_id", "key_id", "model", "route_id", "provider", "upstream_model", "api_format",
    "prompt_tokens", "completion_tokens", "cached_tokens", "cache_write_tokens", "reasoning_tokens", "cost",
    "cost_input", "cost_cache_read", "cost_cache_write", "cost_output", "status", "latency_ms", "ttft_ms",
    "gen_ms", "tps", "stream", "finish_reason", "error", "app_name", "route_why", "route_note", "est_route",
    "est_best", "best_provider", "service_tier", "tool_calls", "media_kind", "media_units", "batch_id",
    "long_context", "price_factor",
];

/// Python-Truthiness für JSON-Werte (None/False/0/"" sind falsch).
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// Zahl aus JSON (Ganzzahl, Gleitkomma oder Bool wie in Python).
pub fn num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

pub fn int(v: Option<&Value>) -> i64 {
    num(v).map(|f| f as i64).unwrap_or(0)
}

pub fn text<'a>(ev: &'a Row, k: &str) -> Option<&'a str> {
    ev.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Ereignis aus einem record_usage-Datensatz: nur EVENT_FIELDS mit Wert ≠ None; Fehler/Route-Notiz gekürzt.
pub fn event(kw: &Row) -> Row {
    let mut ev = Map::new();
    for k in EVENT_FIELDS {
        match kw.get(*k) {
            None | Some(Value::Null) => {}
            Some(v) => {
                ev.insert((*k).to_string(), v.clone());
            }
        }
    }
    for k in ["error", "route_note"] {
        if let Some(Value::String(s)) = ev.get(k) {
            let cut: String = crate::proxy::util::redact_cut(s, 500);
            ev.insert(k.to_string(), Value::from(cut));
        }
    }
    ev
}

/// `datetime.fromtimestamp(ts, utc).isoformat(timespec="milliseconds")` mit Z-Suffix.
pub fn iso(ts: Option<f64>) -> Option<String> {
    let ts = ts?;
    let secs = ts.floor() as i64;
    let nanos = ((ts - ts.floor()) * 1e9) as u32;
    let dt: DateTime<Utc> = DateTime::from_timestamp(secs, nanos)?;
    Some(dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
}

/// Unix-Sekunden → Nanosekunden als Text (OTLP-Stil).
pub fn ns(ts: f64) -> String {
    ((ts * 1e9) as i64).to_string()
}

/// Deterministische Trace-/Span-ID je usage-Zeile (HMAC mit Salt aus dem Secret) → Wiederholungen sind keine Duplikate.
pub fn ids(ev: &Row) -> (String, String) {
    let salt = {
        let mut h = Sha256::new();
        h.update(b"lr-obs:");
        h.update(crate::config::get().secret.as_bytes());
        h.finalize()
    };
    let seed = format!(
        "{}|{}|{}",
        json_text(ev.get("id")),
        json_text(ev.get("gen_id")),
        json_text(ev.get("ts"))
    );
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&salt).expect("hmac key");
    mac.update(seed.as_bytes());
    let hex = hex::encode(mac.finalize().into_bytes());
    (hex[..32].to_string(), hex[32..48].to_string())
}

/// Python-artige Textform für Seeds (None → "None", Zahlen ohne Anführungszeichen).
fn json_text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// (Start, Ende, erstes Token) in Sekunden; Ende = ts, Start = Ende − Latenz.
pub fn times(ev: &Row) -> (f64, f64, Option<f64>) {
    let end = num(ev.get("ts")).unwrap_or_else(crate::db::now);
    let start = end - num(ev.get("latency_ms")).unwrap_or(0.0) / 1000.0;
    let first = if truthy(ev.get("ttft_ms")) { Some(start + num(ev.get("ttft_ms")).unwrap_or(0.0) / 1000.0) } else { None };
    (start, end, first)
}

/// Operation nach GenAI-Semconv: embeddings / generate_content / chat.
pub fn operation(ev: &Row) -> &'static str {
    let fmt = text(ev, "api_format").unwrap_or("");
    if fmt.contains("embed") {
        "embeddings"
    } else if truthy(ev.get("media_kind")) {
        "generate_content"
    } else {
        "chat"
    }
}

/// Token-Aufschlüsselung wie Langfuse `usage_details` (input = Prompt ohne Cache-Anteile).
pub fn usage_details(ev: &Row) -> Map<String, Value> {
    let pt = int(ev.get("prompt_tokens"));
    let rd = int(ev.get("cached_tokens"));
    let wr = int(ev.get("cache_write_tokens"));
    let out = int(ev.get("completion_tokens"));
    let mut d = Map::new();
    d.insert("input".into(), Value::from((pt - rd - wr).max(0)));
    d.insert("output".into(), Value::from(out));
    if rd != 0 {
        d.insert("cache_read_input_tokens".into(), Value::from(rd));
    }
    if wr != 0 {
        d.insert("cache_creation_input_tokens".into(), Value::from(wr));
    }
    if truthy(ev.get("reasoning_tokens")) {
        d.insert("reasoning_tokens".into(), Value::from(int(ev.get("reasoning_tokens")))); // Teil von output
    }
    d.insert("total".into(), Value::from(pt + out));
    d
}

/// Kosten-Aufschlüsselung (USD, auf 10 Stellen gerundet wie Python `round(x, 10)`).
pub fn cost_details(ev: &Row) -> Map<String, Value> {
    let mut d = Map::new();
    for (k, name) in [
        ("cost_input", "input"),
        ("cost_cache_read", "cache_read_input_tokens"),
        ("cost_cache_write", "cache_creation_input_tokens"),
        ("cost_output", "output"),
    ] {
        if truthy(ev.get(k)) {
            d.insert(name.into(), round10(num(ev.get(k)).unwrap_or(0.0)));
        }
    }
    d.insert("total".into(), round10(num(ev.get("cost")).unwrap_or(0.0)));
    d
}

fn round10(x: f64) -> Value {
    Value::from((x * 1e10).round() / 1e10)
}

/// Routing-/Herkunfts-Metadaten (nur nicht-leere Werte).
pub fn meta(ev: &Row) -> Vec<(String, String)> {
    const KEYS: &[&str] = &[
        "provider", "route_why", "route_note", "app_name", "service_tier", "gen_id", "api_format", "upstream_model",
        "status", "stream", "route_id", "key_id", "best_provider", "finish_reason",
    ];
    let mut out = Vec::new();
    for k in KEYS {
        match ev.get(*k) {
            None | Some(Value::Null) => continue,
            Some(Value::String(s)) if s.is_empty() => continue,
            Some(v) => out.push(((*k).to_string(), json_text(Some(v)))),
        }
    }
    out
}
