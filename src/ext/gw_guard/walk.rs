//! Text-Walker: läuft über alle Text-Stellen eines Requests (Chat, Anthropic, Responses, Embeddings) und ersetzt sie
//! optional. Port von `_Walker` aus gw_guard.py. Bilder/Audio/Reasoning-Blöcke bleiben unverändert.
use serde_json::{Map, Value};

/// Blocktypen, deren Inhalt nie geprüft oder verändert wird (Bilder, Audio, Dateien, Reasoning …).
pub const SKIP_BLOCKS: &[&str] = &[
    "image", "image_url", "input_image", "input_audio", "audio", "file", "input_file", "document", "thinking",
    "redacted_thinking", "reasoning", "computer_call", "video",
    "video_url", "container_upload", "search_result_image",
];

fn walk_json_strings(v: &Value, f: F) -> Value {
    match v {
        Value::String(s) => Value::String(f(s)),
        Value::Array(items) => Value::Array(items.iter().map(|x| walk_json_strings(x, f)).collect()),
        Value::Object(o) => {
            let mut m = Map::with_capacity(o.len());
            for (k, val) in o {
                m.insert(k.clone(), walk_json_strings(val, f));
            }
            Value::Object(m)
        }
        other => other.clone(),
    }
}

fn walk_tool_args(v: &Value, f: F) -> Value {
    match v {
        Value::String(s) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(s)
                && matches!(parsed, Value::Object(_) | Value::Array(_))
            {
                let walked = walk_json_strings(&parsed, f);
                return Value::String(serde_json::to_string(&walked).unwrap_or_else(|_| f(s)));
            }
            Value::String(f(s))
        }
        other => walk_json_strings(other, f),
    }
}

type F<'a> = &'a mut dyn FnMut(&str) -> String;

fn skip(t: Option<&str>) -> bool {
    t.is_some_and(|t| SKIP_BLOCKS.contains(&t))
}

/// Content: String oder Liste von Teilen (OpenAI / Anthropic / Responses).
pub fn parts(content: &Value, f: F) -> Value {
    match content {
        Value::String(s) => Value::String(f(s)),
        Value::Array(items) => Value::Array(items.iter().map(|p| part(p, f)).collect()),
        other => other.clone(),
    }
}

fn part(p: &Value, f: F) -> Value {
    match p {
        Value::String(s) => Value::String(f(s)),
        Value::Object(o) => {
            let t = o.get("type").and_then(Value::as_str);
            if skip(t) {
                // Klartext- und Base64-Text-Dokumentblöcke scannen,
                // damit sensible Daten nicht über `document` an Guardrails vorbeigehen.
                if t == Some("document")
                    && let Some(Value::Object(src)) = o.get("source")
                {
                    let st = src.get("type").and_then(Value::as_str);
                    if st == Some("text")
                        && let Some(data) = src.get("data").and_then(Value::as_str)
                    {
                        let mut q: Map<String, Value> = o.clone();
                        let mut nsrc = src.clone();
                        nsrc.insert("data".into(), Value::String(f(data)));
                        q.insert("source".into(), Value::Object(nsrc));
                        return Value::Object(q);
                    }
                    if st == Some("base64")
                        && let Some(mt) = src.get("media_type").and_then(Value::as_str)
                        && (mt.starts_with("text/") || mt == "application/json" || mt == "application/xml")
                        && let Some(b64) = src.get("data").and_then(Value::as_str)
                        && b64.len() <= 2_000_000
                        && let Ok(decoded) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.as_bytes())
                        && let Ok(txt) = std::str::from_utf8(&decoded)
                    {
                        let checked = f(txt);
                        if checked != txt {
                            let mut q: Map<String, Value> = o.clone();
                            let mut nsrc = src.clone();
                            nsrc.insert("data".into(), Value::String(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, checked.as_bytes())));
                            q.insert("source".into(), Value::Object(nsrc));
                            return Value::Object(q);
                        }
                    }
                }
                return p.clone();
            }
            let mut q: Map<String, Value> = o.clone();
            if matches!(t, Some("tool_result" | "function_call_output" | "custom_tool_call_output")) {
                for k in ["content", "output"] {
                    if let Some(v) = q.get(k).cloned() {
                        q.insert(k.to_string(), parts(&v, f));
                    }
                }
            } else if matches!(t, Some("tool_use" | "server_tool_use")) {
                if let Some(v) = q.get("input").cloned() {
                    q.insert("input".into(), walk_tool_args(&v, f));
                }
            } else if t == Some("function_call") {
                if let Some(v) = q.get("arguments").cloned() {
                    q.insert("arguments".into(), walk_tool_args(&v, f));
                }
            } else if t == Some("custom_tool_call") {
                if let Some(v) = q.get("input").cloned() {
                    q.insert("input".into(), walk_tool_args(&v, f));
                }
            } else if let Some(s) = o.get("text").and_then(Value::as_str) {
                // text, input_text, output_text, refusal …
                q.insert("text".into(), Value::String(f(s)));
            } else if let Some(s) = o.get("refusal").and_then(Value::as_str) {
                q.insert("refusal".into(), Value::String(f(s)));
            }
            Value::Object(q)
        }
        other => other.clone(),
    }
}

fn message(m: &Value, f: F) -> Value {
    let Value::Object(o) = m else { return m.clone() };
    let t = o.get("type").and_then(Value::as_str);
    if skip(t) {
        return m.clone();
    }
    let mut q = o.clone();
    if matches!(t, Some("function_call_output" | "custom_tool_call_output")) {
        if let Some(v) = q.get("output").cloned() {
            q.insert("output".into(), parts(&v, f));
        }
        return Value::Object(q);
    }
    if t == Some("function_call") {
        if let Some(v) = q.get("arguments").cloned() {
            q.insert("arguments".into(), walk_tool_args(&v, f));
        }
        return Value::Object(q);
    }
    if t == Some("custom_tool_call") {
        if let Some(v) = q.get("input").cloned() {
            q.insert("input".into(), walk_tool_args(&v, f));
        }
        return Value::Object(q);
    }
    if let Some(Value::String(name)) = q.get("name").cloned() {
        q.insert("name".into(), Value::String(f(&name)));
    }
    if let Some(Value::Array(tcs)) = q.get("tool_calls").cloned() {
        let out: Vec<Value> = tcs
            .iter()
            .map(|tc| {
                if let Value::Object(mut tco) = tc.clone()
                    && let Some(Value::Object(mut fn_o)) = tco.get("function").cloned()
                {
                    if let Some(args) = fn_o.get("arguments").cloned() {
                        fn_o.insert("arguments".into(), walk_tool_args(&args, f));
                    }
                    tco.insert("function".into(), Value::Object(fn_o));
                    return Value::Object(tco);
                }
                tc.clone()
            })
            .collect();
        q.insert("tool_calls".into(), Value::Array(out));
    }
    if let Some(v) = q.get("content").cloned() {
        q.insert("content".into(), parts(&v, f));
    }
    Value::Object(q)
}

/// Ganzer Request-Body (Kopie) mit ersetzten Texten. `_in_fmt`/`endpoint` wie in Python nur informativ.
pub fn body(body: &Value, f: F) -> Value {
    let Value::Object(src) = body else { return body.clone() };
    let mut b = src.clone();
    if let Some(Value::Array(msgs)) = src.get("messages") {
        b.insert("messages".into(), Value::Array(msgs.iter().map(|m| message(m, f)).collect()));
    }
    if let Some(v) = src.get("system").cloned() {
        b.insert("system".into(), parts(&v, f)); // Anthropic: String oder Blöcke
    }
    if let Some(Value::String(s)) = src.get("instructions") {
        b.insert("instructions".into(), Value::String(f(s)));
    }
    if let Some(inp) = src.get("input").cloned() {
        match &inp {
            Value::String(s) => {
                b.insert("input".into(), Value::String(f(s)));
            }
            Value::Array(items) => {
                let out: Vec<Value> = items.iter().map(|it| input_item(it, f)).collect();
                b.insert("input".into(), Value::Array(out));
            }
            Value::Object(_) => {
                // z. B. MCP JSON-RPC `params`
                b.insert("input".into(), walk_json_strings(&inp, f));
            }
            _ => {}
        }
    }
    if let Some(tools) = src.get("tools").cloned() {
        b.insert("tools".into(), walk_json_strings(&tools, f));
    }
    if let Some(rf) = src.get("response_format").cloned() {
        b.insert("response_format".into(), walk_json_strings(&rf, f));
    }
    if let Some(Value::Object(mut txto)) = src.get("text").cloned()
        && let Some(fmt) = txto.get("format").cloned()
    {
        txto.insert("format".into(), walk_json_strings(&fmt, f));
        b.insert("text".into(), Value::Object(txto));
    }
    if let Some(prompt) = src.get("prompt").cloned() {
        match prompt {
            Value::String(s) => {
                b.insert("prompt".into(), Value::String(f(&s))); // Legacy-Completions
            }
            Value::Array(items) => {
                let out: Vec<Value> = items.iter().map(|it| walk_json_strings(it, f)).collect();
                b.insert("prompt".into(), Value::Array(out));
            }
            _ => {}
        }
    }
    Value::Object(b)
}

/// Ein Eintrag von `input` (Responses / Embeddings / Moderation).
fn input_item(it: &Value, f: F) -> Value {
    match it {
        Value::String(s) => Value::String(f(s)),
        Value::Object(o) => {
            let t = o.get("type").and_then(Value::as_str);
            let is_msg = o.contains_key("role")
                || matches!(t, Some("message" | "function_call_output" | "custom_tool_call_output"));
            if is_msg {
                message(it, f)
            } else if matches!(t, Some("function_call" | "custom_tool_call" | "tool_use" | "server_tool_use" | "document"))
                || (!skip(t) && o.get("text").and_then(Value::as_str).is_some())
            {
                part(it, f)
            } else {
                it.clone() // Token-Arrays, Bilder, Reasoning-Items …
            }
        }
        other => other.clone(),
    }
}

/// Alle Text-Stellen sammeln (nicht leere), in Reihenfolge.
pub fn texts(b: &Value) -> Vec<String> {
    let mut acc: Vec<String> = Vec::new();
    let mut grab = |s: &str| {
        acc.push(s.to_string());
        s.to_string()
    };
    body(b, &mut grab);
    acc.into_iter().filter(|t| !t.is_empty()).collect()
}
