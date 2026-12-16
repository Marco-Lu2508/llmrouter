//! `json.dumps(obj, ensure_ascii=False, indent=2)` – gleiche Formatierung wie Python (Floats als `repr`).
use serde_json::Value;

fn write(v: &Value, depth: usize, out: &mut String) {
    let pad = |n: usize| "  ".repeat(n);
    match v {
        Value::Array(a) if !a.is_empty() => {
            out.push_str("[\n");
            for (i, x) in a.iter().enumerate() {
                out.push_str(&pad(depth + 1));
                write(x, depth + 1, out);
                out.push_str(if i + 1 < a.len() { ",\n" } else { "\n" });
            }
            out.push_str(&pad(depth));
            out.push(']');
        }
        Value::Object(m) if !m.is_empty() => {
            out.push_str("{\n");
            let n = m.len();
            for (i, (k, x)) in m.iter().enumerate() {
                out.push_str(&pad(depth + 1));
                out.push_str(&crate::pyjson::dumps_opts(&Value::String(k.clone()), false, false));
                out.push_str(": ");
                write(x, depth + 1, out);
                out.push_str(if i + 1 < n { ",\n" } else { "\n" });
            }
            out.push_str(&pad(depth));
            out.push('}');
        }
        other => out.push_str(&crate::pyjson::dumps_opts(other, false, false)),
    }
}

pub fn dumps_indent2(v: &Value) -> String {
    let mut s = String::new();
    write(v, 0, &mut s);
    s
}
