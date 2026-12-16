//! Kleine Helfer für den Abgleich (Python-Wahrheitswerte, SQL-Parameter, Tag-Zerlegung).

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::ToSql;
use serde_json::{Map, Value};

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Python-Wahrheitswert für JSON-Werte.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

pub fn tag_of(e: &Value) -> Option<String> {
    e.get("tag").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
}

/// Slug eines Endpoints: Teil vor dem ersten '/' des Tags.
pub fn slug_of(e: &Value) -> String {
    tag_of(e).map(|t| t.split('/').next().unwrap_or("").to_string()).unwrap_or_default()
}

/// Basis-Tag ohne Service-Tier-Suffix (Python `"/".join(tag.split("/")[:-1])`).
pub fn tag_base(tag: &str) -> String {
    tag.rsplit_once('/').map(|(b, _)| b.to_string()).unwrap_or_default()
}

/// Quantisierung klein geschrieben (Python `str(quantization or "").lower()`).
pub fn quant_of(e: &Value) -> String {
    e.get("quantization").and_then(Value::as_str).unwrap_or("").to_lowercase()
}

/// JSON-Wert → SQL-Parameter (Null → NULL, ganze Zahl → INTEGER, Rest REAL/TEXT).
pub fn sqlv(v: &Value) -> Box<dyn ToSql> {
    match v {
        Value::Null => Box::new(Option::<String>::None),
        Value::Bool(b) => Box::new(*b as i64),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Box::new(i),
            None => Box::new(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => Box::new(s.clone()),
        other => Box::new(other.to_string()),
    }
}

/// Zähler in `res` um `by` erhöhen.
pub fn bump(res: &mut Map<String, Value>, k: &str, by: i64) {
    let cur = res.get(k).and_then(Value::as_i64).unwrap_or(0);
    res.insert(k.into(), Value::from(cur + by));
}

/// Python `a or b or c …`: erster nichtleerer Wert (sonst leer).
pub fn first_nonempty(c: &[Option<&str>]) -> String {
    c.iter().flatten().find(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_default()
}
