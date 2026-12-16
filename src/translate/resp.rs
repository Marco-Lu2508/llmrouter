//! Antworten und Zähler: Usage/Cache-Zähler, Anthropic-Message ↔ OpenAI-Completion, Reasoning-Feld, Fehlertexte.
//! Port von app/translate.py (Abschnitte „Cache-Zähler“, „Anthropic-Antwort → OpenAI“, „OpenAI-Antwort → Anthropic“,
//! `one_reasoning_field`, `upstream_error_message`).
use serde_json::{Value, json};

use super::req::json_args;
use super::util::{as_int, new_tool_id, now_secs, or_chain, pystr, sget, sstr, text_of, truthy};
use super::{STOP_AN2OA, STOP_OA2AN, lookup};
use crate::thoughts::{Recorder, an_to_details, details_to_an};

/// Python `x if isinstance(x, dict) else {}`.
fn obj(v: Option<&Value>) -> Value {
    match v {
        Some(x) if x.is_object() => x.clone(),
        _ => json!({}),
    }
}

/// Erstes Array-Element oder ein leeres Objekt (Python `(r.get("choices") or [{}])[0]`).
fn first_choice(r: &Value) -> Value {
    match sget(r, "choices").and_then(Value::as_array).and_then(|a| a.first()) {
        Some(c) => c.clone(),
        None => json!({}),
    }
}

/// `cache_counts` → (cache_read, cache_write_5m, cache_write_1h) aus Anthropic- oder OpenAI-artigen Usage-Objekten.
pub fn cache_counts(u: Option<&Value>) -> (i64, i64, i64) {
    let u = obj(u);
    let det = obj(sget(&u, "prompt_tokens_details"));
    let idet = obj(sget(&u, "input_tokens_details"));
    let read = as_int(or_chain(&[
        sget(&u, "cache_read_input_tokens"),
        sget(&det, "cached_tokens"),
        sget(&idet, "cached_tokens"),
        sget(&u, "prompt_cache_hit_tokens"),
    ]));
    let write = as_int(or_chain(&[
        sget(&u, "cache_creation_input_tokens"),
        sget(&det, "cache_write_tokens"),
        sget(&idet, "cache_write_tokens"),
    ]));
    let cc = obj(sget(&u, "cache_creation"));
    let wd = obj(sget(&idet, "cache_write_tokens_details"));
    let w1h = write.min(as_int(or_chain(&[
        sget(&cc, "ephemeral_1h_input_tokens"),
        sget(&wd, "ttl_12h_tokens"),
    ])));
    (read, write - w1h, w1h)
}

/// OpenAI-Usage für den Client inkl. Cache-Details.
pub fn oa_usage_out(pt: i64, ct: i64, read: i64, write: i64) -> Value {
    let mut det = json!({"cached_tokens": read});
    if write != 0 {
        det["cache_write_tokens"] = json!(write);
    }
    json!({"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct, "prompt_tokens_details": det})
}

/// Anthropic-Usage für den Client: input_tokens ist dort OHNE Cache-Anteile.
pub fn an_usage_out(pt: i64, ct: i64, read: i64, write: i64) -> Value {
    json!({"input_tokens": (pt - read - write).max(0), "output_tokens": ct,
           "cache_read_input_tokens": read, "cache_creation_input_tokens": write})
}

/// Anthropic-Usage → (prompt, completion). Prompt inkl. Cache-Anteile.
pub fn an_usage(u: &Value) -> (i64, i64) {
    let pt = as_int(sget(u, "input_tokens")) + as_int(sget(u, "cache_read_input_tokens")) + as_int(sget(u, "cache_creation_input_tokens"));
    (pt, as_int(sget(u, "output_tokens")))
}

/// OpenAI-Usage → (prompt, completion). Gemini zählt Thinking nur in total_tokens → Rest aus total nehmen.
pub fn oa_usage(u: &Value) -> (i64, i64) {
    let pt = as_int(or_chain(&[sget(u, "prompt_tokens"), sget(u, "input_tokens")]));
    let mut ct = as_int(or_chain(&[sget(u, "completion_tokens"), sget(u, "output_tokens")]));
    let rs = match sget(u, "completion_tokens_details") {
        Some(d) if d.is_object() => as_int(sget(d, "reasoning_tokens")),
        _ => 0,
    };
    let tot = as_int(sget(u, "total_tokens"));
    if tot > pt + ct {
        ct = tot - pt;
    } else if rs > ct {
        ct += rs;
    }
    (pt, ct)
}

/// Denkspur genau EINMAL als `reasoning` ausgeben (`reasoning_content` wird entfernt).
pub fn one_reasoning_field(m: &mut Value) {
    let rc = m.as_object_mut().and_then(|o| o.shift_remove("reasoning_content"));
    let has = truthy(sget(m, "reasoning"));
    if let Some(rc) = rc
        && truthy(Some(&rc)) && !has {
            m["reasoning"] = rc;
        }
}

/// Anthropic-Antwort → OpenAI-Chat-Completion.
pub fn an_to_oa_response(r: &Value, model: &str, gen_id: &str, rec: Option<&mut Recorder>) -> Value {
    let empty: Vec<Value> = Vec::new();
    let content: &[Value] = sget(r, "content").and_then(Value::as_array).unwrap_or(&empty);
    let mut text: Vec<String> = Vec::new();
    let mut reasoning: Vec<String> = Vec::new();
    let mut tcs: Vec<Value> = Vec::new();
    let th: Vec<Value> = content
        .iter()
        .filter(|b| matches!(sstr(sget(b, "type")).as_str(), "thinking" | "redacted_thinking"))
        .cloned()
        .collect();
    for b in content {
        match sstr(sget(b, "type")).as_str() {
            "text" => text.push(sstr(sget(b, "text"))),
            "thinking" => reasoning.push(sstr(sget(b, "thinking"))),
            "tool_use" => {
                let input = if truthy(sget(b, "input")) { sget(b, "input").cloned().unwrap_or(json!({})) } else { json!({}) };
                tcs.push(json!({"id": sget(b, "id").cloned().unwrap_or(Value::Null), "type": "function",
                                "function": {"name": sget(b, "name").cloned().unwrap_or(Value::Null),
                                             "arguments": crate::pyjson::dumps_opts(&input, false, false)}}));
            }
            _ => {}
        }
    }
    let mut msg = json!({"role": "assistant",
                         "content": if !text.is_empty() || tcs.is_empty() { json!(text.concat()) } else { Value::Null }});
    if !reasoning.is_empty() {
        msg["reasoning"] = json!(reasoning.concat());
    }
    if !th.is_empty() {
        msg["reasoning_details"] = Value::Array(an_to_details(&th)); // wie OpenRouter: Signaturen für Tool-Loops
    }
    if !tcs.is_empty() {
        msg["tool_calls"] = Value::Array(tcs);
    }
    if let Some(rec) = rec {
        rec.an_message(content);
        rec.save();
    }
    let (pt, ct) = an_usage(&obj(sget(r, "usage")));
    let (rd, w5, w1) = cache_counts(sget(r, "usage"));
    let finish = lookup(STOP_AN2OA, &sstr(sget(r, "stop_reason"))).unwrap_or("stop");
    json!({"id": gen_id, "object": "chat.completion", "created": now_secs(), "model": model,
           "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
           "usage": oa_usage_out(pt, ct, rd, w5 + w1)})
}

/// OpenAI-Chat-Completion → Anthropic-Message.
pub fn oa_to_an_response(r: &Value, model: &str, gen_id: &str, rec: Option<&mut Recorder>) -> Value {
    let ch = first_choice(r);
    let msg = obj(sget(&ch, "message"));
    let mut content: Vec<Value> = match sget(&msg, "reasoning_details").and_then(Value::as_array) {
        Some(arr) => details_to_an(arr),
        None => Vec::new(),
    };
    if let Some(rec) = rec {
        rec.oa_part(&msg);
        rec.save();
    }
    if truthy(sget(&msg, "content")) {
        content.push(json!({"type": "text", "text": text_of(sget(&msg, "content"))}));
    }
    if let Some(tcs) = sget(&msg, "tool_calls").and_then(Value::as_array) {
        for tc in tcs {
            let f = obj(sget(tc, "function"));
            let id = if truthy(sget(tc, "id")) { sget(tc, "id").cloned().unwrap_or(Value::Null) } else { json!(new_tool_id()) };
            content.push(json!({"type": "tool_use", "id": id,
                                "name": sget(&f, "name").cloned().unwrap_or_else(|| json!("")),
                                "input": json_args(sget(&f, "arguments"))}));
        }
    }
    let (pt, ct) = oa_usage(&obj(sget(r, "usage")));
    let (rd, w5, w1) = cache_counts(sget(r, "usage"));
    let stop = lookup(STOP_OA2AN, &sstr(sget(&ch, "finish_reason"))).unwrap_or("end_turn");
    json!({"id": gen_id, "type": "message", "role": "assistant", "model": model, "content": content,
           "stop_reason": stop, "stop_sequence": Value::Null, "usage": an_usage_out(pt, ct, rd, w5 + w1)})
}

fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Upstream-Fehlerbody → lesbare Meldung (Python `upstream_error_message`).
pub fn upstream_error_message(raw: &[u8]) -> String {
    match serde_json::from_slice::<Value>(raw) {
        Ok(d) => {
            let d = match &d {
                // Google (OpenAI-Compat) liefert Fehler als Liste
                Value::Array(a) => match a.first() {
                    Some(x) if x.is_object() => x.clone(),
                    _ => json!({"error": trunc(&d.to_string(), 300)}),
                },
                _ => d.clone(),
            };
            if !d.is_object() {
                return trunc(&pystr(&d), 300);
            }
            let e = sget(&d, "error").cloned().unwrap_or_else(|| d.clone());
            if e.is_object() {
                let m = or_chain(&[sget(&e, "message"), sget(&e, "type")]);
                match m {
                    Some(v) => pystr(v),
                    None => trunc(&String::from_utf8_lossy(&raw[..raw.len().min(300)]), 300),
                }
            } else {
                pystr(&e)
            }
        }
        Err(_) => String::from_utf8_lossy(&raw[..raw.len().min(300)]).into_owned(),
    }
}
