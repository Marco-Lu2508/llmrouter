//! Gemeinsame Helfer mit Python-Truthiness und sicherem Zugriff auf `serde_json::Value` (kein Panic auf Fremddaten).
use serde_json::Value;

/// `obj.get(k)` – `None`, wenn `v` kein Objekt ist oder der Schlüssel fehlt.
pub fn sget<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k)
}

/// Python-Truthiness: None/null, False, 0, "", [], {} sind falsch.
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `str`-Wert eines Feldes, sonst leer (entspricht `x.get(k) or ""` bei Strings).
pub fn sstr(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// `int(x or 0)` – Zahlen und numerische Strings, sonst 0.
pub fn as_int(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        Some(Value::Bool(b)) => i64::from(*b),
        _ => 0,
    }
}

/// ID als String (Strings unverändert, Zahlen wie Python `str()`).
pub fn id_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Text aus `content` (str oder Liste von Parts) – Port von `_text_of`.
pub fn text_of(content: Option<&Value>) -> String {
    match content {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => {
            let mut out = String::new();
            for p in parts {
                match p {
                    Value::Object(_) if matches!(sget(p, "type").and_then(Value::as_str), Some("text" | "input_text" | "output_text")) => {
                        out.push_str(&sstr(sget(p, "text")));
                    }
                    Value::String(s) => out.push_str(s),
                    _ => {}
                }
            }
            out
        }
        Some(_) => String::new(),
    }
}

/// Python `str(v)` für JSON-Werte (Strings unverändert, Bool als True/False, Null als None).
pub fn pystr(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        other => other.to_string(),
    }
}

/// Python `len(s)` – Zeichen (Codepoints), nicht Bytes.
pub fn clen(s: &str) -> i64 {
    s.chars().count() as i64
}

/// Erstes truthy Element einer `a or b or c`-Kette; sonst None.
pub fn or_chain<'a>(vals: &[Option<&'a Value>]) -> Option<&'a Value> {
    vals.iter().copied().flatten().find(|v| truthy(Some(v)))
}

/// Ganzzahl-Schlüssel eines Dicts als Python-`dict.get(k, default)` mit Vorgabe bei fehlendem Schlüssel.
pub fn get_or<'a>(v: &'a Value, k: &str, default: &'a Value) -> &'a Value {
    sget(v, k).unwrap_or(default)
}

static CLOCK: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Test-Uhr: `Some(t)` fixiert `time.time()` auf t (Sekunden); `None` = echte Zeit.
pub fn set_clock(t: Option<i64>) {
    CLOCK.store(t.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
}

/// `int(time.time())`, außer die Test-Uhr ist gesetzt.
pub fn now_secs() -> i64 {
    let fixed = CLOCK.load(std::sync::atomic::Ordering::Relaxed);
    if fixed != 0 {
        return fixed;
    }
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Zufällige Tool-ID `toolu_<20 hex>` (wie Python `uuid.uuid4().hex[:20]`).
pub fn new_tool_id() -> String {
    format!("toolu_{}", &uuid::Uuid::new_v4().simple().to_string()[..20])
}
