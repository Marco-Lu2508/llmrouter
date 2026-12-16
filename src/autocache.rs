//! Port von app/autocache.py: automatisches Prompt-Caching für Claude (system_and_3, max. 4 Breakpoints).
//! Setzt der Client selbst `cache_control`, bleibt der Payload unverändert (`has_marker` → 0).
use serde_json::{Value, json};

/// Denkblöcke dürfen kein cache_control tragen.
const SKIP: [&str; 2] = ["thinking", "redacted_thinking"];

fn mark() -> Value {
    json!({"type": "ephemeral"})
}

/// Rekursiv: enthält das Objekt irgendwo `cache_control`?
pub fn has_marker(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.contains_key("cache_control") || o.values().any(has_marker),
        Value::Array(a) => a.iter().any(has_marker),
        _ => false,
    }
}

/// Python `_mark_blocks`: neuer content mit Marker auf dem letzten geeigneten Block, oder None.
/// `kinds` = erlaubte Blocktypen (None = alle außer Denkblöcken).
fn mark_blocks(content: Option<&Value>, kinds: Option<&[&str]>) -> Option<Value> {
    match content? {
        Value::String(s) => {
            if s.trim().is_empty() {
                None
            } else {
                Some(json!([{"type": "text", "text": s, "cache_control": mark()}]))
            }
        }
        Value::Array(blocks) => {
            for i in (0..blocks.len()).rev() {
                let Some(b) = blocks[i].as_object() else { continue };
                let t = b.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if SKIP.contains(&t) || kinds.is_some_and(|k| !k.contains(&t)) {
                    continue;
                }
                if t == "text" && b.get("text").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() {
                    continue;
                }
                let mut out = blocks.clone();
                let mut nb = b.clone();
                nb.insert("cache_control".into(), mark());
                out[i] = Value::Object(nb);
                return Some(Value::Array(out));
            }
            None
        }
        _ => None,
    }
}

/// Anthropic-Messages-Payload (in place). → Anzahl gesetzter Marker.
pub fn an(p: &mut Value) -> usize {
    if has_marker(p) {
        return 0;
    }
    let mut n = 0usize;
    if let Some(sysc) = mark_blocks(p.get("system"), Some(&["text"])) {
        p["system"] = sysc;
        n = 1;
    }
    let Some(msgs) = p.get_mut("messages").and_then(|v| v.as_array_mut()) else {
        return n;
    };
    for i in (0..msgs.len()).rev() {
        if n >= 4 {
            break;
        }
        let Some(m) = msgs[i].as_object() else { continue };
        if let Some(c) = mark_blocks(m.get("content"), None) {
            let mut nm = m.clone();
            nm.insert("content".into(), c);
            msgs[i] = Value::Object(nm);
            n += 1;
        }
    }
    n
}

/// OpenAI-Chat-Payload für OpenRouter (in place): Marker in Text-Parts von System/User.
pub fn oa(p: &mut Value) -> usize {
    if has_marker(p) {
        return 0;
    }
    let Some(msgs) = p.get_mut("messages").and_then(|v| v.as_array_mut()) else {
        return 0;
    };
    let mut n = 0usize;
    let role = |m: &Value| m.get("role").and_then(|r| r.as_str()).unwrap_or("").to_string();
    let sys_last = msgs
        .iter()
        .enumerate()
        .filter(|(_, m)| m.is_object() && matches!(role(m).as_str(), "system" | "developer"))
        .map(|(i, _)| i)
        .next_back();
    if let Some(si) = sys_last
        && let Some(c) = mark_blocks(msgs[si].get("content"), Some(&["text"]))
    {
        let mut nm = msgs[si].as_object().cloned().unwrap_or_default();
        nm.insert("content".into(), c);
        msgs[si] = Value::Object(nm);
        n += 1;
    }
    for i in (0..msgs.len()).rev() {
        if n >= 4 {
            break;
        }
        let Some(m) = msgs[i].as_object() else { continue };
        if role(&msgs[i]) != "user" {
            continue;
        }
        if let Some(c) = mark_blocks(m.get("content"), Some(&["text"])) {
            let mut nm = m.clone();
            nm.insert("content".into(), c);
            msgs[i] = Value::Object(nm);
            n += 1;
            if n >= 3 {
                // System + die letzten zwei User-Nachrichten reichen für die Präfix-Kette
                break;
            }
        }
    }
    n
}
