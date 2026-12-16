//! Wiederherstellen der Denkspur in Requests.
use serde_json::{Map, Value, json};

use super::details::{an_to_details, details_to_an};
use super::store::recall;
use super::GEMINI_SKIP;
use crate::translate::util::{id_str, sget, sstr, truthy};

fn tool_ids_oa(m: &Value) -> Vec<String> {
    match sget(m, "tool_calls") {
        Some(Value::Array(a)) => a
            .iter()
            .filter(|tc| truthy(sget(tc, "id")))
            .map(|tc| id_str(sget(tc, "id").unwrap_or(&Value::Null)))
            .collect(),
        _ => Vec::new(),
    }
}

fn entry_for(uid: Option<i64>, ids: &[String]) -> Option<Value> {
    ids.iter().find_map(|t| recall(uid, t))
}

/// Anthropic-Payload (direkt an Claude): Assistant-Turns mit tool_use ohne Denkblock → Blöcke wiederherstellen.
/// Nur wenn Thinking an ist. Liefert die Anzahl reparierter Turns.
pub fn inject_an(p: &mut Value, uid: Option<i64>) -> usize {
    let on = match sget(p, "thinking") {
        Some(th) if th.is_object() => match sget(th, "type") {
            None | Some(Value::Null) => false,
            Some(t) => t.as_str() != Some("disabled"),
        },
        _ => false,
    };
    if !on {
        return 0;
    }
    let mut n = 0;
    let Some(msgs) = p.get_mut("messages").and_then(Value::as_array_mut) else { return 0 };
    for m in msgs.iter_mut() {
        if sstr(sget(m, "role")) != "assistant" {
            continue;
        }
        let Some(Value::Array(c)) = m.get("content").cloned() else { continue };
        if c.iter().any(|b| matches!(sstr(sget(b, "type")).as_str(), "thinking" | "redacted_thinking")) {
            continue;
        }
        let ids: Vec<String> = c
            .iter()
            .filter(|b| sstr(sget(b, "type")) == "tool_use")
            .map(|b| id_str(sget(b, "id").unwrap_or(&Value::Null)))
            .collect();
        if ids.is_empty() {
            continue;
        }
        let blocks: Vec<Value> = match entry_for(uid, &ids) {
            Some(e) if truthy(sget(&e, "an")) => sget(&e, "an").and_then(Value::as_array).cloned().unwrap_or_default(),
            Some(e) if truthy(sget(&e, "or")) => {
                let or: Vec<Value> = sget(&e, "or").and_then(Value::as_array).cloned().unwrap_or_default();
                details_to_an(&or)
            }
            _ => Vec::new(),
        };
        let blocks: Vec<Value> = blocks
            .into_iter()
            .filter(|b| sstr(sget(b, "type")) == "redacted_thinking" || truthy(sget(b, "signature")))
            .collect();
        if !blocks.is_empty() {
            let mut merged = blocks;
            merged.extend(c);
            m["content"] = Value::Array(merged);
            n += 1;
        }
    }
    n
}

/// Gemini ab Version 3 (oder „latest“) verlangt Signaturen – Port von `_gemini_needs_sig`.
fn gemini_needs_sig(upstream: &str) -> bool {
    let u = upstream.to_lowercase();
    if u.contains("latest") {
        return true;
    }
    let mut rest = u.as_str();
    while let Some(pos) = rest.find("gemini-") {
        let after = &rest[pos + "gemini-".len()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            return digits.parse::<u64>().map(|n| n >= 3).unwrap_or(true);
        }
        rest = after;
    }
    false
}

/// OpenAI-Payload: fehlende Denkspur an Assistant-Turns mit tool_calls ergänzen – je nach Ziel:
/// OpenRouter → reasoning_details, Gemini direkt → extra_content.google.thought_signature,
/// DeepSeek/MiMo → reasoning. `route` ist ein Objekt mit ptype, base_url, upstream_model.
pub fn inject_oa(p: &mut Value, uid: Option<i64>, route: &Value) -> usize {
    let ptype = sstr(sget(route, "ptype"));
    let base = sstr(sget(route, "base_url"));
    let upstream = sstr(sget(route, "upstream_model"));
    let gemini = base.contains("generativelanguage.googleapis.com") && gemini_needs_sig(&upstream);
    let mut n = 0;
    let Some(msgs) = p.get_mut("messages").and_then(Value::as_array_mut) else { return 0 };
    for m in msgs.iter_mut() {
        if !m.is_object() || sstr(sget(m, "role")) != "assistant" || !truthy(sget(m, "tool_calls")) {
            continue;
        }
        let e = entry_for(uid, &tool_ids_oa(m));
        let mut hit = false;
        if ptype == "openrouter" && !truthy(sget(m, "reasoning_details"))
            && let Some(e) = &e {
                let det: Vec<Value> = if truthy(sget(e, "or")) {
                    sget(e, "or").and_then(Value::as_array).cloned().unwrap_or_default()
                } else {
                    let an: Vec<Value> = sget(e, "an").and_then(Value::as_array).cloned().unwrap_or_default();
                    an_to_details(&an)
                };
                if !det.is_empty() {
                    m["reasoning_details"] = Value::Array(det);
                    hit = true;
                }
            }
        if let Some(e) = &e {
            let text = sstr(sget(e, "text"));
            if !text.is_empty() && !truthy(sget(m, "reasoning")) && !truthy(sget(m, "reasoning_content")) {
                m["reasoning"] = Value::String(text);
                hit = true;
            }
        }
        if gemini
            && let Some(Value::Array(tcs)) = m.get_mut("tool_calls") {
                for (k, tc) in tcs.iter_mut().enumerate() {
                    if !tc.is_object() {
                        continue;
                    }
                    let mut g: Map<String, Value> = sget(tc, "extra_content")
                        .and_then(|x| sget(x, "google"))
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    if truthy(g.get("thought_signature")) {
                        continue;
                    }
                    // bekannte Signatur der Antwort; sonst nur beim ersten parallelen Call der Platzhalter
                    let known: Option<Value> = match (&e, truthy(sget(tc, "id"))) {
                        (Some(ev), true) => {
                            let id = id_str(sget(tc, "id").unwrap_or(&Value::Null));
                            sget(ev, "g").and_then(|gm| gm.get(&id)).filter(|s| truthy(Some(s))).cloned()
                        }
                        _ => None,
                    };
                    if known.is_none() && k > 0 {
                        continue; // Gemini signiert nur den ersten parallelen Call
                    }
                    g.insert("thought_signature".into(), known.unwrap_or_else(|| json!(GEMINI_SKIP)));
                    tc["extra_content"] = json!({"google": Value::Object(g)});
                    hit = true;
                }
            }
        if hit {
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemini_version_rule() {
        assert!(gemini_needs_sig("gemini-3.8-flash"));
        assert!(!gemini_needs_sig("gemini-2.5-flash"));
        assert!(gemini_needs_sig("gemini-flash-latest"));
    }
}
