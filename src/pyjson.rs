//! Python-kompatible JSON-Ausgabe: `json.dumps` mit Trennern „, “ / „: “, optional `ensure_ascii` und `sort_keys`.
use serde_json::Value;

use crate::ui::pyfmt::repr_float;

fn esc_str(s: &str, ascii: bool, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if ascii && (c as u32) > 0x7e => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write(v: &Value, ascii: bool, sort: bool, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                out.push_str(&repr_float(n.as_f64().unwrap_or(0.0)));
            }
        }
        Value::String(s) => esc_str(s, ascii, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write(x, ascii, sort, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            let mut keys: Vec<&String> = m.keys().collect();
            if sort {
                keys.sort();
            }
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                esc_str(k, ascii, out);
                out.push_str(": ");
                write(&m[k.as_str()], ascii, sort, out);
            }
            out.push('}');
        }
    }
}

/// `json.dumps(v, ensure_ascii=ascii, sort_keys=sort)`.
pub fn dumps_opts(v: &Value, ascii: bool, sort: bool) -> String {
    let mut s = String::new();
    write(v, ascii, sort, &mut s);
    s
}

/// `json.dumps(v, ensure_ascii=False)` (so speichert db.audit).
pub fn dumps(v: &Value) -> String {
    dumps_opts(v, false, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn like_python() {
        assert_eq!(dumps(&json!({"error": "ä", "n": [1, 2], "o": {}, "f": 1.5})), r#"{"error": "ä", "n": [1, 2], "o": {}, "f": 1.5}"#);
        assert_eq!(dumps_opts(&json!({"b": "ä😀", "a": 1}), true, true), r#"{"a": 1, "b": "\u00e4\ud83d\ude00"}"#);
    }
}
