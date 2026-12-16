//! Zeilen-Typ (wie sqlite3.Row, Spaltenreihenfolge erhalten) und tolerante Zugriffe.
use rusqlite::types::ValueRef;
use serde_json::{Map, Number, Value};

pub type Row = Map<String, Value>;

/// SQLite-Wert → JSON. BLOBs werden als Base64-String geliefert (für BLOB-Spalten besser `with_conn` nutzen).
pub fn value_of(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::Number(i.into()),
        ValueRef::Real(f) => Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => {
            use base64::Engine;
            Value::String(base64::engine::general_purpose::STANDARD.encode(b))
        }
    }
}

fn to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::Bool(b) => Some(*b as i64),
        Value::String(s) => {
            let t = s.trim();
            t.parse::<i64>().ok().or_else(|| t.parse::<f64>().ok().map(|f| f as i64))
        }
        _ => None,
    }
}

fn to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(*b as i64 as f64),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Zugriffe auf `Row` – tolerant gegenüber Int/Float/String, fehlende Spalte oder NULL → Standardwert / None.
pub trait RowExt {
    fn i64(&self, col: &str) -> i64;
    fn f64(&self, col: &str) -> f64;
    fn str(&self, col: &str) -> &str;
    fn opt_i64(&self, col: &str) -> Option<i64>;
    fn opt_f64(&self, col: &str) -> Option<f64>;
    fn opt_str(&self, col: &str) -> Option<&str>;
    fn bool(&self, col: &str) -> bool;
}

impl RowExt for Row {
    fn i64(&self, col: &str) -> i64 {
        self.opt_i64(col).unwrap_or(0)
    }
    fn f64(&self, col: &str) -> f64 {
        self.opt_f64(col).unwrap_or(0.0)
    }
    fn str(&self, col: &str) -> &str {
        self.opt_str(col).unwrap_or("")
    }
    fn opt_i64(&self, col: &str) -> Option<i64> {
        self.get(col).and_then(to_i64)
    }
    fn opt_f64(&self, col: &str) -> Option<f64> {
        self.get(col).and_then(to_f64)
    }
    fn opt_str(&self, col: &str) -> Option<&str> {
        self.get(col).and_then(|v| v.as_str())
    }
    /// Python-Wahrheitswert der Spalte (0/NULL/"" → false).
    fn bool(&self, col: &str) -> bool {
        match self.get(col) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
        }
    }
}
