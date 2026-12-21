//! Port von app/responses.py: Usage-Formate und Chat ↔ Responses (Requests/Antworten, Upstream spricht nur Responses).
use serde_json::{Map, Value, json};

use super::{RESP_MIN_OUTPUT, new_id, pyint0 as gi};
use crate::proxy::util::truthy;
use crate::translate::util::{now_secs, text_of};

pub fn responses_only(err_text: &str) -> bool {
    let t = err_text.to_lowercase();
    super::RESPONSES_ONLY_HINTS.iter().any(|h| t.contains(h))
}

/// Responses-usage → Chat-usage.
pub fn usage_r2c(u: Option<&Value>) -> Value {
    let null = Value::Null;
    let u = u.unwrap_or(&null);
    let idet = u.get("input_tokens_details").filter(|v| v.is_object()).unwrap_or(&null);
    let odet = u.get("output_tokens_details").filter(|v| v.is_object()).unwrap_or(&null);
    let it = gi(u.get("input_tokens"));
    let ot = gi(u.get("output_tokens"));
    let total = if truthy(u.get("total_tokens")) { gi(u.get("total_tokens")) } else { it + ot };
    let mut out = json!({"prompt_tokens": it, "completion_tokens": ot, "total_tokens": total,
        "prompt_tokens_details": {"cached_tokens": gi(idet.get("cached_tokens"))},
        "completion_tokens_details": {"reasoning_tokens": gi(odet.get("reasoning_tokens"))}});
    if truthy(idet.get("cache_write_tokens")) {
        out["prompt_tokens_details"]["cache_write_tokens"] = json!(gi(idet.get("cache_write_tokens")));
    }
    out
}

/// Chat-usage → Responses-usage (None bei leerem Usage).
pub fn usage_c2r(u: Option<&Value>) -> Option<Value> {
    let u = u.filter(|v| truthy(Some(v)))?;
    let null = Value::Null;
    let pd = u.get("prompt_tokens_details").filter(|v| v.is_object()).unwrap_or(&null);
    let cd = u.get("completion_tokens_details").filter(|v| v.is_object()).unwrap_or(&null);
    let (pt, ct) = (gi(u.get("prompt_tokens")), gi(u.get("completion_tokens")));
    let total = if truthy(u.get("total_tokens")) { gi(u.get("total_tokens")) } else { pt + ct };
    let mut out = json!({"input_tokens": pt, "input_tokens_details": {"cached_tokens": gi(pd.get("cached_tokens"))},
        "output_tokens": ct, "output_tokens_details": {"reasoning_tokens": gi(cd.get("reasoning_tokens"))}, "total_tokens": total});
    if truthy(pd.get("cache_write_tokens")) {
        out["input_tokens_details"]["cache_write_tokens"] = json!(gi(pd.get("cache_write_tokens")));
    }
    for k in ["cost", "cost_details"] {
        if let Some(v) = u.get(k) {
            out[k] = v.clone();
        }
    }
    Some(out)
}

fn parts_c2r(content: &Value, role: &str) -> Value {
    if let Value::String(_) = content {
        return content.clone();
    }
    let mut out = Vec::new();
    for p in content.as_array().map(Vec::as_slice).unwrap_or(&[]) {
        if !p.is_object() {
            continue;
        }
        let t = p.get("type").and_then(Value::as_str).unwrap_or("");
        match t {
            "text" | "input_text" | "output_text" => out.push(json!({
                "type": if role == "assistant" { "output_text" } else { "input_text" },
                "text": p.get("text").cloned().unwrap_or(json!(""))
            })),
            "image_url" => {
                let iu = p.get("image_url").cloned().unwrap_or(Value::Null);
                let url = if iu.is_object() { iu.get("url").cloned().unwrap_or(Value::Null) } else { iu.clone() };
                let mut part = json!({"type": "input_image", "image_url": url});
                if iu.is_object() && truthy(iu.get("detail")) {
                    part["detail"] = iu["detail"].clone();
                }
                out.push(part);
            }
            "file" => {
                let f = p.get("file").filter(|f| truthy(Some(f))).cloned().unwrap_or_else(|| json!({}));
                let mut m = Map::new();
                m.insert("type".into(), json!("input_file"));
                for (k, v) in f.as_object().cloned().unwrap_or_default() {
                    if ["file_data", "filename", "file_id"].contains(&k.as_str()) {
                        m.insert(k, v);
                    }
                }
                out.push(Value::Object(m));
            }
            _ => {}
        }
    }
    Value::Array(out)
}

/// Fertiger Chat-Payload → Responses-Payload.
pub fn chat_to_responses(p: &Value) -> Value {
    let mut items: Vec<Value> = Vec::new();
    for m in p.get("messages").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("");
        if role == "tool" {
            let t = text_of(m.get("content"));
            items.push(json!({"type": "function_call_output", "call_id": m.get("tool_call_id").cloned().unwrap_or(json!("")), "output": t}));
            continue;
        }
        let c = m.get("content").cloned().unwrap_or(Value::Null);
        if !(c.is_null() || c == json!("") || c == json!([])) {
            let r = if ["user", "assistant", "system", "developer"].contains(&role) { role } else { "user" };
            items.push(json!({"role": r, "content": parts_c2r(&c, role)}));
        }
        for tc in m.get("tool_calls").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
            let f = tc.get("function").filter(|f| f.is_object()).cloned().unwrap_or_else(|| json!({}));
            let id = if truthy(tc.get("id")) { tc["id"].clone() } else { json!(new_id("call")) };
            let args = if truthy(f.get("arguments")) { f["arguments"].clone() } else { json!("{}") };
            items.push(json!({"type": "function_call", "call_id": id, "name": f.get("name").cloned().unwrap_or(json!("")), "arguments": args}));
        }
    }
    let mut out = Map::new();
    out.insert("model".into(), p.get("model").cloned().unwrap_or(Value::Null));
    out.insert("input".into(), Value::Array(items));
    out.insert("store".into(), json!(false));
    let mt = if truthy(p.get("max_completion_tokens")) { p.get("max_completion_tokens") } else { p.get("max_tokens") };
    if truthy(mt) {
        // Responses-API lehnt Werte < 16 mit 400 ab (Chat Completions erlaubt 1) → auf das Minimum anheben
        out.insert("max_output_tokens".into(), json!(gi(mt).max(RESP_MIN_OUTPUT)));
    }
    for k in ["temperature", "top_p", "parallel_tool_calls", "stream", "service_tier", "user"] {
        if let Some(v) = p.get(k).filter(|v| !v.is_null()) {
            out.insert(k.into(), v.clone());
        }
    }
    let mut tools = Vec::new();
    for t in p.get("tools").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
        if t.get("type").and_then(Value::as_str) == Some("function") {
            let f = t.get("function").filter(|f| f.is_object()).cloned().unwrap_or_else(|| json!({}));
            let mut m = Map::new();
            m.insert("type".into(), json!("function"));
            m.insert("name".into(), f.get("name").cloned().unwrap_or(Value::Null));
            m.insert("description".into(), f.get("description").cloned().unwrap_or(json!("")));
            m.insert("parameters".into(), if truthy(f.get("parameters")) { f["parameters"].clone() } else { json!({"type": "object", "properties": {}}) });
            if let Some(s) = f.get("strict") {
                m.insert("strict".into(), s.clone());
            }
            tools.push(Value::Object(m));
        }
    }
    if !tools.is_empty() {
        out.insert("tools".into(), Value::Array(tools));
        let tc = p.get("tool_choice");
        match tc {
            Some(Value::Object(o)) if o.get("type").and_then(Value::as_str) == Some("function") => {
                let n = o.get("function").and_then(|f| f.get("name")).cloned().unwrap_or(Value::Null);
                out.insert("tool_choice".into(), json!({"type": "function", "name": n}));
            }
            Some(Value::String(s)) if ["auto", "none", "required"].contains(&s.as_str()) => {
                out.insert("tool_choice".into(), Value::String(s.clone()));
            }
            _ => {}
        }
    }
    if let Some(rf) = p.get("response_format").filter(|v| v.is_object()) {
        match rf.get("type").and_then(Value::as_str) {
            Some("json_schema") => {
                let js = rf.get("json_schema").filter(|v| truthy(Some(v))).cloned().unwrap_or_else(|| json!({}));
                let mut f = Map::new();
                f.insert("type".into(), json!("json_schema"));
                f.insert("name".into(), js.get("name").cloned().unwrap_or(json!("schema")));
                f.insert("schema".into(), if truthy(js.get("schema")) { js["schema"].clone() } else { json!({}) });
                if let Some(s) = js.get("strict") {
                    f.insert("strict".into(), s.clone());
                }
                out.insert("text".into(), json!({"format": Value::Object(f)}));
            }
            Some("json_object") => {
                out.insert("text".into(), json!({"format": {"type": "json_object"}}));
            }
            _ => {}
        }
    }
    if truthy(p.get("reasoning_effort")) {
        out.insert("reasoning".into(), json!({"effort": p["reasoning_effort"].clone()}));
    }
    Value::Object(out)
}

pub(super) fn finish_r(r: &Value) -> &'static str {
    if r.get("status").and_then(Value::as_str) == Some("incomplete") {
        let reason = r.get("incomplete_details").and_then(|d| d.get("reason")).and_then(Value::as_str);
        return match reason {
            Some("max_output_tokens") => "length",
            Some("content_filter") => "content_filter",
            _ => "stop",
        };
    }
    let fc = r.get("output").and_then(Value::as_array).is_some_and(|o| o.iter().any(|i| i.get("type").and_then(Value::as_str) == Some("function_call")));
    if fc { "tool_calls" } else { "stop" }
}

/// Responses-Antwort → Chat-Completion.
pub fn responses_to_chat(r: &Value, model: &str) -> Value {
    let (mut text, mut reas, mut tcs): (Vec<String>, Vec<String>, Vec<Value>) = (vec![], vec![], vec![]);
    let s = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").to_string();
    for it in r.get("output").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
        match it.get("type").and_then(Value::as_str) {
            Some("message") => {
                for c in it.get("content").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
                    match c.get("type").and_then(Value::as_str) {
                        Some("output_text") => text.push(s(c.get("text"))),
                        Some("refusal") => text.push(s(c.get("refusal"))),
                        _ => {}
                    }
                }
            }
            Some("reasoning") => {
                for x in it.get("summary").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
                    reas.push(s(x.get("text")));
                }
                for x in it.get("content").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
                    if x.get("type").and_then(Value::as_str) == Some("reasoning_text") {
                        reas.push(s(x.get("text")));
                    }
                }
            }
            Some("function_call") => {
                let args = if truthy(it.get("arguments")) { it["arguments"].clone() } else { json!("{}") };
                tcs.push(json!({"id": it.get("call_id").cloned().unwrap_or(Value::Null), "type": "function",
                    "function": {"name": it.get("name").cloned().unwrap_or(Value::Null), "arguments": args}}));
            }
            _ => {}
        }
    }
    let content = if !text.is_empty() || tcs.is_empty() { json!(text.concat()) } else { Value::Null };
    let mut msg = json!({"role": "assistant", "content": content});
    if !reas.is_empty() {
        msg["reasoning"] = json!(reas.iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join("\n"));
    }
    if !tcs.is_empty() {
        msg["tool_calls"] = Value::Array(tcs);
    }
    let created = if truthy(r.get("created_at")) { gi(r.get("created_at")) } else { now_secs() };
    let mut out = json!({"id": r.get("id").cloned().unwrap_or(Value::Null), "object": "chat.completion", "created": created, "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": finish_r(r)}], "usage": usage_r2c(r.get("usage"))});
    if truthy(r.get("service_tier")) {
        out["service_tier"] = r["service_tier"].clone();
    }
    out
}

