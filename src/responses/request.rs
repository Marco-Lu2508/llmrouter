//! Port von app/responses.py (Teil „Responses → Chat“): Client spricht Responses, Route ist kein OpenAI.
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

use super::{NS_SEP, new_id, pyint0};
use crate::proxy::util::{pystr, truthy};

/// `BadRequest` aus Python (→ 400 invalid_request_error).
#[derive(Debug, Clone, PartialEq)]
pub struct BadRequest(pub String);

impl std::fmt::Display for BadRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub const PREV_ID_HINT: &str = "previous_response_id geht nur bei OpenAI-Modellen mit store: true – der Router speichert keine Verläufe. \
Bitte den Verlauf komplett in `input` senden (Client-Option „zustandslos“, z. B. Copilot statefulResponses aus)";

/// nsmap {chat_name: (namespace, fn)} – Reihenfolge wie in Python (dict).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NsMap(pub Vec<(String, String, String)>);

impl NsMap {
    pub fn get(&self, name: &str) -> Option<(&str, &str)> {
        self.0.iter().find(|(k, _, _)| k == name).map(|(_, ns, f)| (ns.as_str(), f.as_str()))
    }
}

fn arr(v: Option<&Value>) -> &[Value] {
    v.and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

/// `str(x or "")`
fn s_or_empty(v: Option<&Value>) -> String {
    match v {
        Some(x) if truthy(Some(x)) => pystr(x),
        _ => String::new(),
    }
}

fn cut64(s: String) -> String {
    s.chars().take(64).collect()
}

fn tool_type(v: Option<&Value>) -> String {
    v.map(pystr).unwrap_or_else(|| "None".into())
}

fn params_of(t: &Value) -> Value {
    if truthy(t.get("parameters")) { t["parameters"].clone() } else { json!({"type": "object", "properties": {}}) }
}

fn fn_tool(name: Value, desc: Value, t: &Value) -> Value {
    let mut f = Map::new();
    f.insert("name".into(), name);
    f.insert("description".into(), desc);
    f.insert("parameters".into(), params_of(t));
    if let Some(s) = t.get("strict") {
        f.insert("strict".into(), s.clone());
    }
    json!({"type": "function", "function": Value::Object(f)})
}

/// Responses-Tools → Chat-Funktionen. namespace-Tools werden flachgeklopft: Original-Name, wenn eindeutig, sonst
/// `<namespace>__<fn>`. → (chat_tools, nsmap)
pub fn flatten_tools(tools: &[Value]) -> Result<(Vec<Value>, NsMap), BadRequest> {
    let plain: HashSet<String> = tools
        .iter()
        .filter(|t| t.is_object() && t.get("type").and_then(Value::as_str) == Some("function"))
        .filter_map(|t| t.get("name").and_then(Value::as_str).map(String::from))
        .collect();
    let mut inner: HashMap<Option<String>, i64> = HashMap::new();
    for t in tools.iter().filter(|t| t.is_object() && t.get("type").and_then(Value::as_str) == Some("namespace")) {
        for f in arr(t.get("tools")).iter().filter(|f| f.is_object()) {
            *inner.entry(f.get("name").and_then(Value::as_str).map(String::from)).or_insert(0) += 1;
        }
    }
    let (mut out, mut nsmap) = (Vec::new(), NsMap::default());
    for t in tools {
        if !t.is_object() {
            continue;
        }
        match t.get("type").and_then(Value::as_str) {
            Some("function") => out.push(fn_tool(
                t.get("name").cloned().unwrap_or(Value::Null),
                t.get("description").cloned().unwrap_or_else(|| json!("")),
                t,
            )),
            Some("namespace") => {
                let ns = s_or_empty(t.get("name"));
                let nsdesc = s_or_empty(t.get("description")).trim().to_string();
                for (j, f) in arr(t.get("tools")).iter().filter(|f| f.is_object()).enumerate() {
                    if f.get("type").unwrap_or(&json!("function")) != "function" {
                        return Err(BadRequest(format!("Tool-Typ '{}' im namespace '{ns}' geht nur bei OpenAI-Modellen", tool_type(f.get("type")))));
                    }
                    let fnn = s_or_empty(f.get("name"));
                    let unique = inner.get(&Some(fnn.clone())) == Some(&1) && !plain.contains(&fnn);
                    let name = if unique { fnn.clone() } else { cut64(format!("{ns}{NS_SEP}{fnn}")) };
                    let desc = s_or_empty(f.get("description"));
                    let head = if j == 0 && !nsdesc.is_empty() { format!("[{ns}] {nsdesc}") } else { format!("[{ns}]") };
                    out.push(fn_tool(json!(name), json!(format!("{head}\n{desc}").trim()), f));
                    nsmap.0.push((name, ns.clone(), fnn));
                }
            }
            other => return Err(BadRequest(format!("Tool-Typ '{}' geht nur bei OpenAI-Modellen", other.map(String::from).unwrap_or_else(|| tool_type(t.get("type")))))),
        }
    }
    Ok((out, nsmap))
}

/// `_flat_name`: Funktionsname + namespace → flachgeklopfter Chat-Name.
fn flat_name(name: Option<&Value>, ns: Option<&Value>, nsmap: &NsMap) -> Value {
    let name_v = name.cloned().unwrap_or(Value::Null);
    if !truthy(ns) {
        return name_v;
    }
    let ns_s = ns.and_then(Value::as_str).unwrap_or("");
    if let Some(n) = name.and_then(Value::as_str)
        && let Some((k, _, _)) = nsmap.0.iter().find(|(_, a, b)| a == ns_s && b == n)
    {
        return json!(k);
    }
    json!(cut64(format!("{}{NS_SEP}{}", ns.map(pystr).unwrap_or_default(), pystr(&name_v))))
}

fn parts_r2c(content: Option<&Value>) -> Result<Value, BadRequest> {
    if let Some(Value::String(_)) = content {
        return Ok(content.cloned().unwrap_or(Value::Null));
    }
    let mut out = Vec::new();
    for p in arr(content).iter().filter(|p| p.is_object()) {
        match p.get("type").and_then(Value::as_str) {
            Some("input_text" | "output_text" | "text") => out.push(json!({"type": "text", "text": p.get("text").cloned().unwrap_or_else(|| json!(""))})),
            Some("input_image") => {
                let Some(url) = p.get("image_url").filter(|u| truthy(Some(u))) else {
                    return Err(BadRequest("input_image mit file_id geht nur bei OpenAI-Modellen – bitte image_url (URL/Data-URL) senden".into()));
                };
                let mut iu = json!({"url": url});
                if truthy(p.get("detail")) {
                    iu["detail"] = p["detail"].clone();
                }
                out.push(json!({"type": "image_url", "image_url": iu}));
            }
            Some("input_file") => {
                let mut f = Map::new();
                for (k, v) in p.as_object().into_iter().flatten() {
                    if ["file_data", "filename", "file_id"].contains(&k.as_str()) {
                        f.insert(k.clone(), v.clone());
                    }
                }
                out.push(json!({"type": "file", "file": Value::Object(f)}));
            }
            Some("input_audio") => {
                return Err(BadRequest("`input_audio` geht nur bei Anbietern mit nativer Responses-Unterstützung (OpenAI/Azure) – für dieses Modell nicht verfügbar".into()));
            }
            Some("input_video_reference") => {
                return Err(BadRequest("`input_video_reference` geht nur bei Anbietern mit nativer Responses-Unterstützung (OpenAI/Azure) – für dieses Modell nicht verfügbar".into()));
            }
            Some("refusal") => out.push(json!({"type": "text", "text": p.get("refusal").cloned().unwrap_or_else(|| json!(""))})),
            Some(other) => {
                // Operator-Regel: unbekannte/native-only Inhaltstypen nie still verwerfen.
                return Err(BadRequest(format!("Inhalts-Typ '{other}' geht nur bei Anbietern mit nativer Responses-Unterstützung (OpenAI/Azure) – für dieses Modell nicht verfügbar")));
            }
            None => {}
        }
    }
    Ok(Value::Array(out))
}

/// Eingabe-Items (`input` als Liste) → Chat-Nachrichten.
fn input_items(inp: &[Value], nsmap: &NsMap, msgs: &mut Vec<Value>) -> Result<(), BadRequest> {
    for it in inp.iter().filter(|i| i.is_object()) {
        let t = it.get("type").filter(|v| !v.is_null());
        match t.and_then(Value::as_str) {
            Some("function_call") => {
                let id = if truthy(it.get("call_id")) { it["call_id"].clone() } else { json!(new_id("call")) };
                let args = if truthy(it.get("arguments")) { it["arguments"].clone() } else { json!("{}") };
                let name = flat_name(Some(it.get("name").unwrap_or(&json!(""))), it.get("namespace"), nsmap);
                let tc = json!({"id": id, "type": "function", "function": {"name": name, "arguments": args}});
                if let Some(last) = msgs.last_mut()
                    && last.get("role").and_then(Value::as_str) == Some("assistant")
                    && truthy(last.get("_tc"))
                    && let Some(a) = last.get_mut("tool_calls").and_then(Value::as_array_mut)
                {
                    a.push(tc);
                } else {
                    msgs.push(json!({"role": "assistant", "content": null, "tool_calls": [tc], "_tc": true}));
                }
            }
            Some("function_call_output" | "custom_tool_call_output") => {
                let out = it.get("output").cloned().unwrap_or(Value::Null);
                let content = if out.is_string() { out } else { json!(crate::pyjson::dumps(&out)) };
                msgs.push(json!({"role": "tool", "tool_call_id": it.get("call_id").cloned().unwrap_or_else(|| json!("")), "content": content}));
            }
            Some("reasoning") => {} // Denkspur (verschlüsselt = nur OpenAI lesbar); Claude-Signaturen stellt thoughts selbst wieder her
            None | Some("message") => {
                let role = it.get("role").cloned().unwrap_or_else(|| json!("user"));
                let role = if role == "developer" { json!("system") } else { role };
                msgs.push(json!({"role": role, "content": parts_r2c(it.get("content"))?}));
            }
            Some(_) => return Err(BadRequest(format!("Input-Typ '{}' geht nur bei OpenAI-Modellen", tool_type(t)))),
        }
    }
    Ok(())
}

pub fn responses_to_chat_request(b: &Value) -> Result<Value, BadRequest> {
    if truthy(b.get("previous_response_id")) {
        return Err(BadRequest(PREV_ID_HINT.into()));
    }
    // Operator-Regel: native-only Felder nie still verwerfen – klarer 400 mit Feldname.
    if let Some(f) = super::native::native_only_field_hit(b, false) {
        let msg = if f.starts_with('`') { f } else { super::native::native_only_field(&f, false) };
        return Err(BadRequest(msg));
    }
    if truthy(b.get("background")) {
        return Err(BadRequest(super::native::native_only_field("background", false)));
    }
    if truthy(b.get("conversation")) {
        return Err(BadRequest(super::native::native_only_field("conversation", false)));
    }
    let (tools, nsmap) = flatten_tools(arr(b.get("tools")))?;
    let mut msgs: Vec<Value> = Vec::new();
    if truthy(b.get("instructions")) {
        msgs.push(json!({"role": "system", "content": pystr(&b["instructions"])}));
    }
    match b.get("input") {
        Some(Value::String(s)) => msgs.push(json!({"role": "user", "content": s})),
        Some(Value::Array(a)) => input_items(a, &nsmap, &mut msgs)?,
        _ => return Err(BadRequest("`input` fehlt (String oder Liste)".into())),
    }
    for m in &mut msgs {
        if let Some(o) = m.as_object_mut() {
            o.shift_remove("_tc");
        }
    }
    let mut out = Map::new();
    out.insert("model".into(), b.get("model").cloned().unwrap_or(Value::Null));
    out.insert("messages".into(), Value::Array(msgs));
    if truthy(b.get("max_output_tokens")) {
        out.insert("max_tokens".into(), json!(pyint0(b.get("max_output_tokens"))));
    }
    // `_lr_ck` und `prompt_cache_key`: gleicher Anbieter und gleicher Server für das ganze Gespräch (Prompt-Cache).
    for k in ["temperature", "top_p", "parallel_tool_calls", "stream", "service_tier", "user", "prompt_cache_key", "session_id", "_lr_tier", "_lr_uid", "_lr_ck"] {
        if let Some(v) = b.get(k).filter(|v| !v.is_null()) {
            out.insert(k.into(), v.clone());
        }
    }
    if truthy(b.get("stream")) {
        out.insert("stream_options".into(), json!({"include_usage": true}));
    }
    if !tools.is_empty() {
        out.insert("tools".into(), Value::Array(tools));
        match b.get("tool_choice") {
            Some(tc @ Value::Object(_)) if tc.get("type").and_then(Value::as_str) == Some("function") => {
                out.insert("tool_choice".into(), json!({"type": "function", "function": {"name": flat_name(tc.get("name"), tc.get("namespace"), &nsmap)}}));
            }
            Some(Value::String(s)) if ["auto", "none", "required"].contains(&s.as_str()) => {
                out.insert("tool_choice".into(), json!(s));
            }
            _ => {}
        }
    }
    let null = Value::Null;
    let fmt = b.get("text").filter(|t| t.is_object()).and_then(|t| t.get("format")).filter(|f| f.is_object()).unwrap_or(&null);
    match fmt.get("type").filter(|v| !v.is_null()).and_then(Value::as_str) {
        Some("json_schema") => {
            let mut js = Map::new();
            js.insert("name".into(), fmt.get("name").cloned().unwrap_or_else(|| json!("schema")));
            js.insert("schema".into(), if truthy(fmt.get("schema")) { fmt["schema"].clone() } else { json!({}) });
            if let Some(s) = fmt.get("strict") {
                js.insert("strict".into(), s.clone());
            }
            out.insert("response_format".into(), json!({"type": "json_schema", "json_schema": Value::Object(js)}));
        }
        Some("json_object") => {
            out.insert("response_format".into(), json!({"type": "json_object"}));
        }
        None | Some("text") => {}
        Some(other) => return Err(BadRequest(format!("text.format '{other}' wird nicht unterstützt (json_schema, json_object, text)"))),
    }
    if let Some(r) = b.get("reasoning").filter(|r| r.is_object())
        && truthy(r.get("effort"))
    {
        out.insert("reasoning_effort".into(), r["effort"].clone());
    }
    Ok(Value::Object(out))
}

#[cfg(test)]
mod cache_key_tests {
    use super::*;

    #[test]
    fn cache_keys_survive_the_translation() {
        let b = serde_json::json!({"model": "m", "input": "hi", "_lr_ck": "abc", "prompt_cache_key": "eigen"});
        let Ok(chat) = responses_to_chat_request(&b) else { panic!("nicht übersetzbar") };
        assert_eq!((&chat["_lr_ck"], &chat["prompt_cache_key"]), (&serde_json::json!("abc"), &serde_json::json!("eigen")));
    }
}
