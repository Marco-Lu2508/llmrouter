//! Python-Semantik-Helfer für JSON-Werte (float()/int()/str()/Wahrheitswert/Base64/Zeitstempel).
use base64::Engine;
use serde_json::Value;

use crate::openrouter::util::truthy as truthy_v;
use crate::ui::pyfmt::repr_float;

pub static NULL: Value = Value::Null;

/// `body.get(k)` → Null bei fehlend / kein Objekt.
pub fn bget<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap_or(&NULL)
}

pub fn truthy(v: &Value) -> bool {
    truthy_v(v)
}

fn repr_str(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::new();
    o.push(q);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == q => {
                o.push('\\');
                o.push(c);
            }
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

/// Python `repr()` eines JSON-Werts.
pub fn py_repr(v: &Value) -> String {
    match v {
        Value::String(s) => repr_str(s),
        Value::Array(a) => format!("[{}]", a.iter().map(py_repr).collect::<Vec<_>>().join(", ")),
        Value::Object(m) => format!("{{{}}}", m.iter().map(|(k, x)| format!("{}: {}", repr_str(k), py_repr(x))).collect::<Vec<_>>().join(", ")),
        other => py_str(other),
    }
}

/// Python `str()` eines JSON-Werts.
pub fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Value::Null => "None".to_string(),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => i.to_string(),
            (_, Some(u)) => u.to_string(),
            _ => repr_float(n.as_f64().unwrap_or(0.0)),
        },
        other => py_repr(other),
    }
}

/// `str(v or "")`
pub fn s_or_empty(v: &Value) -> String {
    if truthy(v) { py_str(v) } else { String::new() }
}

/// `", ".join(map(str, vals))`
pub fn join_vals(vals: &[Value], sep: &str) -> String {
    vals.iter().map(py_str).collect::<Vec<_>>().join(sep)
}

fn clean_underscores(s: &str) -> Option<String> {
    if !s.contains('_') {
        return Some(s.to_string());
    }
    let b: Vec<char> = s.chars().collect();
    let mut out = String::new();
    for (i, c) in b.iter().enumerate() {
        if *c == '_' {
            let ok = i > 0 && i + 1 < b.len() && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit();
            if !ok {
                return None;
            }
        } else {
            out.push(*c);
        }
    }
    Some(out)
}

/// Python `float(str)`.
pub fn float_str(s: &str) -> Option<f64> {
    let t = clean_underscores(s.trim())?;
    if t.is_empty() {
        return None;
    }
    t.parse::<f64>().ok()
}

/// Python `float(v)`; None = TypeError/ValueError.
pub fn py_float(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::String(s) => float_str(s),
        _ => None,
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
        Value::String(_) => "str",
        Value::Bool(_) => "bool",
        Value::Number(n) => if n.is_f64() { "float" } else { "int" },
    }
}

/// Python `int(v)`; Err = Text der Python-Ausnahme.
pub fn to_int(v: &Value) -> Result<i64, String> {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return Ok(i);
            }
            let f = n.as_f64().unwrap_or(0.0);
            if f.is_nan() {
                Err("cannot convert float NaN to integer".into())
            } else if f.is_infinite() {
                Err("cannot convert float infinity to integer".into())
            } else {
                Ok(f as i64)
            }
        }
        Value::Bool(b) => Ok(i64::from(*b)),
        Value::String(s) => {
            let t = clean_underscores(s.trim()).unwrap_or_else(|| "x".into());
            t.parse::<i64>().map_err(|_| format!("invalid literal for int() with base 10: {}", repr_str(s)))
        }
        o => Err(format!("int() argument must be a string, a bytes-like object or a real number, not '{}'", type_name(o))),
    }
}

/// `int(body.get(k) or default)`
pub fn int_or(v: &Value, default: i64) -> Result<i64, String> {
    if truthy(v) { to_int(v) } else { Ok(default) }
}

fn num_of(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
}

/// Python `a == b` (1 == 1.0 == True).
pub fn py_eq(a: &Value, b: &Value) -> bool {
    match (num_of(a), num_of(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// `x in list`
pub fn py_in(x: &Value, list: &[Value]) -> bool {
    list.iter().any(|y| py_eq(x, y))
}

/// `s[:n]` (Zeichen)
pub fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Python `base64.b64decode(str)` (nicht strikt); None = ValueError.
pub fn b64_py(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() {
        return None;
    }
    let (mut out, mut quad, mut left, mut pads) = (Vec::new(), 0u8, 0u8, 0u8);
    for c in s.bytes() {
        if c == b'\r' || c == b'\n' || c == b' ' {
            continue;
        }
        if c == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0xf;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 3;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    if quad != 0 {
        return None;
    }
    Some(out)
}

pub fn b64_enc(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Python `datetime.fromisoformat(...).timestamp()` (naiv = lokale Zeit).
fn iso_ts(s: &str) -> Option<f64> {
    use chrono::{Local, NaiveDate, TimeZone};
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(\d{4})-?(\d{2})-?(\d{2})(?:[T ](\d{2})(?::?(\d{2})(?::?(\d{2})(?:[.,](\d{1,9}))?)?)?(?:([+-])(\d{2})(?::?(\d{2})(?::?(\d{2}))?)?)?)?$").unwrap_or_else(|_| regex::Regex::new("a^").unwrap())
    });
    let c = RE.captures(s)?;
    let n = |i: usize| c.get(i).and_then(|m| m.as_str().parse::<u32>().ok());
    let d = NaiveDate::from_ymd_opt(c.get(1)?.as_str().parse().ok()?, n(2)?, n(3)?)?;
    let micro = c.get(7).map(|m| format!("{:0<6}", &m.as_str()[..m.as_str().len().min(6)]).parse::<u32>().unwrap_or(0)).unwrap_or(0);
    let t = d.and_hms_micro_opt(n(4).unwrap_or(0), n(5).unwrap_or(0), n(6).unwrap_or(0), micro)?;
    let secs: i64 = if c.get(8).is_some() {
        let off = i64::from(n(9)?) * 3600 + i64::from(n(10).unwrap_or(0)) * 60 + i64::from(n(11).unwrap_or(0));
        let off = if &c[8] == "-" { -off } else { off };
        t.and_utc().timestamp() - off
    } else {
        Local.from_local_datetime(&t).earliest()?.timestamp()
    };
    Some(((secs * 1_000_000 + i64::from(micro)) as f64) / 1e6)
}

/// DeepInfra `deprecated` (Python `provider_sync.dep_ts`): Unix-Zeit oder ISO-Datum → Unix-Zeit, sonst None.
pub fn dep_ts(v: &Value) -> Option<f64> {
    match v {
        Value::Null | Value::Bool(_) => None,
        Value::String(s) if s.is_empty() => None,
        Value::Number(n) => n.as_f64().filter(|f| *f > 0.0),
        other => iso_ts(&py_str(other).replace('Z', "+00:00")),
    }
}

/// Python `float(v)` mit Ausnahmetext (ValueError/TypeError).
pub fn float_err(v: &Value) -> Result<f64, String> {
    py_float(v).ok_or_else(|| match v {
        Value::String(s) => format!("could not convert string to float: {}", py_repr(&Value::String(s.clone()))),
        o => format!("float() argument must be a string or a real number, not '{}'", type_name(o)),
    })
}

/// `float(v or 0)` ohne Ausnahme (ungültig → 0.0).
pub fn numv(v: &Value) -> f64 {
    if truthy(v) { py_float(v).unwrap_or(0.0) } else { 0.0 }
}

/// Zähler `res[k] += by`.
pub fn bump(res: &mut serde_json::Map<String, Value>, k: &str, by: i64) {
    let n = res.get(k).and_then(Value::as_i64).unwrap_or(0);
    res.insert(k.into(), Value::from(n + by));
}

/// `int(v if v is not None else fallback_or0)`: Python `int(a if a is not None else (b or 0))`.
pub fn int_nn(a: &Value, b: &Value) -> Result<i64, String> {
    if !a.is_null() { to_int(a) } else if truthy(b) { to_int(b) } else { Ok(0) }
}

/// `max(x, 1)` für Zeichen/Sekunden (Python `max(float, 1)`).
pub fn max1(x: f64) -> f64 {
    if 1.0 > x { 1.0 } else { x }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn python_semantics() {
        assert_eq!(float_str(" 1_0.5 "), Some(10.5));
        assert_eq!(float_str("1__0"), None);
        assert_eq!(to_int(&json!("x")).err().as_deref(), Some("invalid literal for int() with base 10: 'x'"));
        assert_eq!(to_int(&json!(4.9)), Ok(4));
        assert_eq!(py_str(&json!(1.0)), "1.0");
        assert_eq!(py_str(&json!(true)), "True");
        assert!(py_eq(&json!(1), &json!(1.0)));
        assert_eq!(b64_py("SUQz"), Some(b"ID3".to_vec()));
        assert_eq!(b64_py("SUQ"), None);
        assert_eq!(dep_ts(&json!("2026-02-26T08:32:52+00:00")), Some(1772094772.0));
        assert_eq!(dep_ts(&json!(true)), None);
    }
}
