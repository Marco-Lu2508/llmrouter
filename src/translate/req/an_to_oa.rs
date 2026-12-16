//! Anthropic-Request → OpenAI-Request.
use serde_json::{Value, json};

use super::super::util::{as_int, get_or, or_chain, pystr, sget, sstr, text_of, truthy};
use super::*;

/// Anthropic-Request → OpenAI-Request. `token_field` = Name des Token-Limit-Felds (Vorgabe „max_tokens“).
pub fn an_to_oa_request(body: &Value, upstream_model: &str, token_field: &str) -> Result<Value, String> {
    let mut msgs: Vec<Value> = Vec::new();
    let empty: Vec<Value> = Vec::new();
    if let Some(sysv) = sget(body, "system").filter(|s| truthy(Some(s))) {
        let content = match sysv {
            Value::String(s) => s.clone(),
            other => text_of(Some(other)),
        };
        msgs.push(json!({"role": "system", "content": content}));
    }
    for m in sget(body, "messages").and_then(Value::as_array).unwrap_or(&empty) {
        let role = sget(m, "role").cloned().unwrap_or(Value::Null);
        let c = sget(m, "content");
        if let Some(Value::String(s)) = c {
            msgs.push(json!({"role": role, "content": s}));
            continue;
        }
        let items: &[Value] = c.and_then(Value::as_array).map(|v| v.as_slice()).unwrap_or(&[]);
        if role.as_str() == Some("assistant") {
            let mut text: Vec<String> = Vec::new();
            let mut tcs: Vec<Value> = Vec::new();
            let mut th: Vec<Value> = Vec::new();
            for b in items {
                match sstr(sget(b, "type")).as_str() {
                    "thinking" | "redacted_thinking" => th.push(b.clone()),
                    "text" => text.push(sstr(sget(b, "text"))),
                    "tool_use" => {
                        let input = or_chain(&[sget(b, "input")]).cloned().unwrap_or_else(|| json!({}));
                        tcs.push(json!({"id": sget(b, "id").cloned().unwrap_or(Value::Null), "type": "function",
                                        "function": {"name": sget(b, "name").cloned().unwrap_or(Value::Null),
                                                     "arguments": crate::pyjson::dumps_opts(&input, false, false)}}));
                    }
                    _ => {}
                }
            }
            let joined = text.concat();
            let mut am = json!({"role": "assistant", "content": if joined.is_empty() { Value::Null } else { json!(joined) }});
            if !tcs.is_empty() {
                am["tool_calls"] = Value::Array(tcs);
            }
            if !th.is_empty() {
                am["reasoning_details"] = Value::Array(crate::thoughts::an_to_details(&th));
                let r: String = th
                    .iter()
                    .filter(|b| sstr(sget(b, "type")) == "thinking")
                    .map(|b| sstr(sget(b, "thinking")))
                    .collect();
                am["reasoning"] = Value::String(r);
            }
            msgs.push(am);
            continue;
        }
        let mut parts: Vec<Value> = Vec::new();
        for b in items {
            match sstr(sget(b, "type")).as_str() {
                "tool_result" => {
                    let rc = sget(b, "content");
                    let mut txt = match rc {
                        Some(Value::String(s)) => s.clone(),
                        other => text_of(other),
                    };
                    if truthy(sget(b, "is_error")) {
                        txt = format!("[Fehler] {txt}");
                    }
                    let id = sget(b, "tool_use_id").cloned().unwrap_or_else(|| json!(""));
                    msgs.push(json!({"role": "tool", "tool_call_id": id, "content": txt}));
                }
                "text" => parts.push(json!({"type": "text", "text": sstr(sget(b, "text"))})),
                "image" => parts.push(an_image_to_oa(b)),
                "document" => parts.push(json!({"type": "text", "text": "[Dokument nicht unterstützt]"})),
                _ => {}
            }
        }
        if !parts.is_empty() {
            if parts.iter().all(|p| sstr(sget(p, "type")) == "text") {
                let joined: String = parts.iter().map(|p| sstr(sget(p, "text"))).collect();
                msgs.push(json!({"role": role, "content": joined}));
            } else {
                msgs.push(json!({"role": role, "content": parts}));
            }
        }
    }
    let mut out = json!({"model": upstream_model, "messages": msgs});
    let tf = if token_field.is_empty() { "max_tokens" } else { token_field };
    if truthy(sget(body, "max_tokens")) {
        out[tf] = sget(body, "max_tokens").cloned().unwrap_or(Value::Null);
    }
    for k in ["temperature", "top_p"] {
        if let Some(v) = sget(body, k).filter(|v| !v.is_null()) {
            out[k] = v.clone();
        }
    }
    if truthy(sget(body, "stop_sequences")) {
        let seqs = sget(body, "stop_sequences").cloned().unwrap_or(Value::Null);
        out["stop"] = match seqs {
            Value::Array(a) => Value::Array(a.into_iter().take(4).collect()),
            Value::String(s) => json!(s.chars().take(4).collect::<String>()),
            _ => json!([]),
        };
    }
    // Nur eigene Tools (ohne `type` bzw. `custom`) + Client-Tools bash/text_editor/memory als
    // gleichwertige Function-Tools. Der Router baut KEINE Anthropic-Funktionen nach: computer/
    // browser/mcp/web_fetch/tool_search haben im OpenAI-Format kein 1:1-Gegenstück → klare 400
    // statt stillem Entfernen (der Client verlässt sich sonst auf das Tool).
    let mut tools: Vec<Value> = Vec::new();
    for t in sget(body, "tools").and_then(Value::as_array).unwrap_or(&empty) {
        if !t.is_object() {
            continue;
        }
        let ty = sget(t, "type").and_then(Value::as_str).unwrap_or("");
        if ty.starts_with("computer") || ty.starts_with("browser") || ty == "mcp_toolset" || ty.starts_with("web_fetch") || ty.starts_with("tool_search_tool") {
            return Err(format!(
                "Tool '{ty}' gibt es nur bei Anthropic-Modellen – Übersetzung ins OpenAI-Format nicht möglich (kein Nachbau im Router). Bitte Anthropic-Route nutzen."
            ));
        }
        if let Some(f) = client_tool_function(t, ty) {
            tools.push(f);
            continue;
        }
        if matches!(sget(t, "type").and_then(Value::as_str), None | Some("custom")) && truthy(sget(t, "name")) {
            let params = or_chain(&[sget(t, "input_schema")]).cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            tools.push(json!({"type": "function", "function": {"name": sget(t, "name").cloned().unwrap_or(Value::Null),
                                                    "description": get_or(t, "description", &json!("")).clone(),
                                                    "parameters": params}}));
        }
    }
    if !tools.is_empty() {
        out["tools"] = Value::Array(tools);
        let tc = obj_or_empty(sget(body, "tool_choice"));
        match sstr(sget(&tc, "type")).as_str() {
            "any" => out["tool_choice"] = json!("required"),
            "none" => out["tool_choice"] = json!("none"),
            "tool" => out["tool_choice"] = json!({"type": "function", "function": {"name": sget(&tc, "name").cloned().unwrap_or(Value::Null)}}),
            _ => {}
        }
        if truthy(sget(&tc, "disable_parallel_tool_use")) {
            out["parallel_tool_calls"] = Value::Bool(false);
        }
    }
    let th = obj_or_empty(sget(body, "thinking"));
    let oc = obj_or_empty(sget(body, "output_config"));
    let th_type = sstr(sget(&th, "type"));
    let oc_effort = sget(&oc, "effort").and_then(Value::as_str).unwrap_or("");
    if th_type == "enabled" {
        let b = as_int(sget(&th, "budget_tokens"));
        out["reasoning_effort"] = json!(if b >= 16000 { "high" } else if b >= 4096 { "medium" } else { "low" });
    } else if th_type == "disabled" {
        out["reasoning_effort"] = json!("none");
    } else if EFFORTS.contains(&oc_effort) {
        out["reasoning_effort"] = json!(oc_effort);
    } else if th_type == "adaptive" {
        out["reasoning_effort"] = json!("high");
    }
    let fmt = sget(&oc, "format").filter(|f| f.is_object() && truthy(Some(f)));
    if let Some(fmt) = fmt {
        let ftype = sget(fmt, "type").map(pystr).unwrap_or_else(|| "None".into());
        if ftype == "json_schema" {
            out["response_format"] = json!({"type": "json_schema", "json_schema": {
                "name": "output", "schema": or_chain(&[sget(fmt, "schema")]).cloned().unwrap_or_else(|| json!({})), "strict": true}});
        } else {
            return Err(format!("output_config.format '{ftype}' wird nicht unterstützt (json_schema)"));
        }
    }
    if truthy(sget(body, "stream")) {
        out["stream"] = Value::Bool(true);
    }
    Ok(out)
}

/// Anthropic-Client-Tool → OpenAI-Function-Tool (1:1, gleiches Verhalten).
/// bash (`bash_20250124`: command/restart), text_editor (view/str_replace/create/insert),
/// memory (view/create/str_replace/insert/delete/rename). Schemas laut Tool-Doc.
/// Sonst None (kein gleichwertiges Gegenstück).
fn client_tool_function(t: &Value, ty: &str) -> Option<Value> {
    let name = match ty {
        _ if ty.starts_with("bash_") => sget(t, "name").cloned().unwrap_or_else(|| json!("bash")),
        _ if ty.starts_with("text_editor_") => sget(t, "name").cloned().unwrap_or_else(|| json!("str_replace_based_edit_tool")),
        _ if ty.starts_with("memory_") => sget(t, "name").cloned().unwrap_or_else(|| json!("memory")),
        _ => return None,
    };
    if !truthy(Some(&name)) {
        return None;
    }
    let desc = get_or(t, "description", &json!("")).clone();
    let params = if ty.starts_with("bash_") {
        json!({"type": "object", "properties": {
            "command": {"type": "string", "description": "Der auszuführende Befehl"},
            "restart": {"type": "boolean", "description": "Bash-Sitzung neu starten (statt Befehl)"}
        }, "required": ["command"]})
    } else if ty.starts_with("text_editor_") {
        json!({"type": "object", "properties": {
            "command": {"type": "string", "enum": ["view", "str_replace", "create", "insert"], "description": "Editor-Befehl"},
            "path": {"type": "string", "description": "Pfad zur Datei oder zum Verzeichnis"},
            "view_range": {"type": "array", "items": {"type": "integer"}, "description": "Zeilbereich beim Ansehen (1-basiert, -1 = bis Ende)"},
            "old_str": {"type": "string", "description": "Zu ersetzender Text (str_replace)"},
            "new_str": {"type": "string", "description": "Neuer Text (str_replace)"},
            "file_text": {"type": "string", "description": "Inhalt der neuen Datei (create)"},
            "insert_line": {"type": "integer", "description": "Zeile, nach der eingefügt wird (insert)"},
            "insert_text": {"type": "string", "description": "Einzufügender Text (insert)"}
        }, "required": ["command", "path"]})
    } else {
        json!({"type": "object", "properties": {
            "command": {"type": "string", "enum": ["view", "create", "str_replace", "insert", "delete", "rename"], "description": "Memory-Befehl"},
            "path": {"type": "string", "description": "Pfad unter /memories"},
            "file_text": {"type": "string", "description": "Inhalt (create)"},
            "old_str": {"type": "string", "description": "Zu ersetzender Text (str_replace)"},
            "new_str": {"type": "string", "description": "Neuer Text (str_replace)"},
            "insert_line": {"type": "integer", "description": "Zeile, nach der eingefügt wird (insert)"},
            "insert_text": {"type": "string", "description": "Einzufügender Text (insert)"},
            "old_path": {"type": "string", "description": "Quellpfad (rename)"},
            "new_path": {"type": "string", "description": "Zielpfad (rename)"}
        }, "required": ["command"]})
    };
    Some(json!({"type": "function", "function": {"name": name, "description": desc, "parameters": params}}))
}
