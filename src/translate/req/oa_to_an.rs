//! OpenAI-Request → Anthropic-Request.
use serde_json::{Value, json};

use super::super::util::{as_int, get_or, new_tool_id, or_chain, pystr, sget, sstr, text_of, truthy};
use super::*;

/// OpenAI-Request → Anthropic-Request. `caps` = gespeichertes Thinking-Fähigkeits-JSON des Modells (optional).
pub fn oa_to_an_request(body: &Value, upstream_model: &str, default_max: i64, caps: Option<&Value>) -> Result<Value, String> {
    let mut system_parts: Vec<Value> = Vec::new();
    let mut msgs: Vec<Value> = Vec::new();
    let empty: Vec<Value> = Vec::new();
    let messages = sget(body, "messages").and_then(Value::as_array).unwrap_or(&empty);
    for m in messages {
        let role = sstr(sget(m, "role"));
        let c = sget(m, "content");
        if role == "system" || role == "developer" {
            // Blöcke einzeln übernehmen, damit cache_control (Prompt-Caching) erhalten bleibt
            if let Some(Value::Array(parts)) = c {
                for p in parts {
                    let t = sstr(sget(p, "type"));
                    if matches!(t.as_str(), "text" | "input_text") && truthy(sget(p, "text")) {
                        let mut b = json!({"type": "text", "text": sstr(sget(p, "text"))});
                        if truthy(sget(p, "cache_control")) {
                            b["cache_control"] = sget(p, "cache_control").cloned().unwrap_or(Value::Null);
                        }
                        system_parts.push(b);
                    }
                }
            } else {
                let t = text_of(c);
                if !t.is_empty() {
                    system_parts.push(json!({"type": "text", "text": t}));
                }
            }
            continue;
        }
        if role == "tool" {
            let id = sget(m, "tool_call_id").cloned().unwrap_or_else(|| json!(""));
            msgs.push(json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": id,
                                                          "content": text_of(c)}]}));
            continue;
        }
        let mut blocks: Vec<Value> = Vec::new();
        match c {
            Some(Value::String(s)) if !s.is_empty() => blocks.push(json!({"type": "text", "text": s})),
            Some(Value::Array(parts)) => {
                for p in parts {
                    let t = sstr(sget(p, "type"));
                    if matches!(t.as_str(), "text" | "input_text") {
                        if truthy(sget(p, "text")) {
                            let mut b = json!({"type": "text", "text": sstr(sget(p, "text"))});
                            if truthy(sget(p, "cache_control")) {
                                b["cache_control"] = sget(p, "cache_control").cloned().unwrap_or(Value::Null);
                            }
                            blocks.push(b);
                        }
                    } else if t == "image_url" {
                        let url = match sget(p, "image_url") {
                            Some(iu) if iu.is_object() => sstr(sget(iu, "url")),
                            Some(other) => pystr(other),
                            None => String::new(),
                        };
                        blocks.push(oa_image_to_an(&url));
                    }
                }
            }
            _ => {}
        }
        if role == "assistant" {
            if let Some(Value::Array(det)) = sget(m, "reasoning_details") {
                let th = crate::thoughts::details_to_an(det);
                if !th.is_empty() {
                    let mut merged = th;
                    merged.extend(blocks);
                    blocks = merged; // Claude verlangt die signierte Denkspur VOR Text/tool_use
                }
            }
            if let Some(Value::Array(tcs)) = sget(m, "tool_calls") {
                for tc in tcs {
                    let f = obj_or_empty(sget(tc, "function"));
                    let id = if truthy(sget(tc, "id")) { sget(tc, "id").cloned().unwrap_or(Value::Null) } else { json!(new_tool_id()) };
                    let name = sget(&f, "name").cloned().unwrap_or_else(|| json!(""));
                    blocks.push(json!({"type": "tool_use", "id": id, "name": name, "input": json_args(sget(&f, "arguments"))}));
                }
            }
            if blocks.is_empty() {
                continue;
            }
            msgs.push(json!({"role": "assistant", "content": blocks}));
        } else {
            let content = if blocks.is_empty() { vec![json!({"type": "text", "text": "…"})] } else { blocks };
            msgs.push(json!({"role": "user", "content": content}));
        }
    }
    let mut msgs = merge_consecutive(msgs);
    if msgs.first().is_some_and(|m| sstr(sget(m, "role")) != "user") {
        msgs.insert(0, json!({"role": "user", "content": [{"type": "text", "text": "…"}]}));
    }

    let max_tokens = as_int(or_chain(&[sget(body, "max_completion_tokens"), sget(body, "max_tokens")]).or(Some(&json!(default_max))));
    let mut out = json!({"model": upstream_model, "messages": msgs, "max_tokens": max_tokens});
    if !system_parts.is_empty() {
        out["system"] = Value::Array(system_parts);
    }
    for k in ["temperature", "top_p", "top_k"] {
        if let Some(v) = sget(body, k).filter(|v| !v.is_null()) {
            out[k] = v.clone();
        }
    }
    if let Some(stop) = sget(body, "stop").filter(|s| truthy(Some(s))) {
        out["stop_sequences"] = match stop {
            Value::String(s) => json!([s]),
            Value::Array(a) => Value::Array(a.clone()),
            _ => json!([]),
        };
    }
    let mut tools: Vec<Value> = Vec::new();
    for t in sget(body, "tools").and_then(Value::as_array).unwrap_or(&empty) {
        if sstr(sget(t, "type")) == "function" {
            let f = obj_or_empty(sget(t, "function"));
            let params = or_chain(&[sget(&f, "parameters")]).cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            tools.push(json!({"name": sget(&f, "name").cloned().unwrap_or(Value::Null),
                              "description": get_or(&f, "description", &json!("")).clone(),
                              "input_schema": params}));
        }
    }
    if !tools.is_empty() {
        out["tools"] = Value::Array(tools);
        let tc = sget(body, "tool_choice").cloned().unwrap_or(Value::Null);
        match tc.as_str() {
            Some("required") => out["tool_choice"] = json!({"type": "any"}),
            Some("none") => out["tool_choice"] = json!({"type": "none"}),
            _ => {
                if sstr(sget(&tc, "type")) == "function" {
                    let name = sget(&obj_or_empty(sget(&tc, "function")), "name").cloned().unwrap_or(Value::Null);
                    out["tool_choice"] = json!({"type": "tool", "name": name});
                }
            }
        }
        if sget(body, "parallel_tool_calls") == Some(&Value::Bool(false)) {
            if out.get("tool_choice").is_none() {
                out["tool_choice"] = json!({"type": "auto"});
            }
            if let Some(tc) = out.get_mut("tool_choice").and_then(Value::as_object_mut) {
                tc.insert("disable_parallel_tool_use".into(), Value::Bool(true));
            }
        }
    }
    // Reasoning (OpenRouter-Stil) → Thinking passend zum Modell
    let effort = sget(body, "reasoning_effort").and_then(Value::as_str).map(str::to_string);
    let reasoning = obj_or_empty(sget(body, "reasoning"));
    let caps_val = caps.cloned().unwrap_or_else(|| an_caps(upstream_model, None));
    an_reasoning(&mut out, &reasoning, effort, &caps_val);
    if truthy(sget(body, "stream")) {
        out["stream"] = Value::Bool(true);
    }
    if let Some(md) = sget(body, "metadata").filter(|m| m.is_object())
        && truthy(sget(md, "user_id")) {
            out["metadata"] = json!({"user_id": pystr(sget(md, "user_id").unwrap_or(&Value::Null))});
        }
    an_response_format(&mut out, sget(body, "response_format"))?;
    Ok(out)
}
