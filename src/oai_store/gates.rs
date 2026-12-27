//! Gates für Responses: file_search nur mit eigenen Vector Stores,
//! shell/container_reference nur mit eigenen Containern. Fremde IDs werden
//! nie an OpenAI gesendet (400 vor dem Upstream). Wird aus
//! `responses/native.rs` (validate/prepare_native_gate) genutzt.
use serde_json::Value;

use crate::db::{self};

/// Alle vector_store_ids aus allen file_search-Tools (inkl. namespace-Verschachtelung).
pub fn file_search_store_ids(b: &Value) -> Vec<String> {
    let mut out = Vec::new();
    fn walk_tools(tools: &[Value], out: &mut Vec<String>) {
        for t in tools {
            if t.get("type").and_then(Value::as_str) == Some("file_search")
                && let Some(ids) = t.get("vector_store_ids").and_then(Value::as_array)
            {
                for id in ids.iter().filter_map(Value::as_str) {
                    out.push(id.to_string());
                }
            }
            if let Some(nested) = t.get("tools").and_then(Value::as_array) {
                walk_tools(nested, out);
            }
        }
    }
    if let Some(tools) = b.get("tools").and_then(Value::as_array) {
        walk_tools(tools, &mut out);
    }
    out
}

/// Prüft: file_search braucht mindestens eine Store-ID, und jede muss dem
/// Nutzer gehören (Ownership-Tabelle). Fehlertext → 400.
pub fn check_file_search_owned(user_id: i64, b: &Value) -> Option<String> {
    fn has_file_search(tools: &[Value]) -> bool {
        tools.iter().any(|t| {
            t.get("type").and_then(Value::as_str) == Some("file_search")
                || t.get("tools").and_then(Value::as_array).is_some_and(|n| has_file_search(n))
        })
    }
    let ids = file_search_store_ids(b);
    if ids.is_empty() {
        // Kein Tool vorhanden → nichts zu prüfen (validate() entscheidet, ob das Tool fehlt)
        let has_tool = b.get("tools").and_then(Value::as_array).is_some_and(|ts| has_file_search(ts));
        if has_tool {
            return Some("`file_search` braucht `vector_store_ids` (mindestens einen eigenen Vector Store)".into());
        }
        return None;
    }
    for id in &ids {
        let own = db::q1(
            "SELECT 1 FROM oai_vector_stores WHERE id=? AND user_id=? AND deleted_at IS NULL LIMIT 1",
            &[&id, &user_id],
        )
        .is_some();
        if !own {
            return Some(format!("`vector_store_ids`: '{id}' unbekannt oder gehört nicht zu deinem Account – bitte zuerst mit POST /v1/vector_stores anlegen"));
        }
    }
    None
}

/// Container-IDs aus shell-Tools mit environment.type=container_reference
/// UND code_interpreter-Tools mit `container` als String bzw. `{type:"id",id}`
/// (F-01, PT2). Auch namespace-verschachtelt. container_auto-Pfade (`type:"auto"`)
/// haben keine Container-ID – ihre file_ids prüft die Datei-Brücke.
pub fn container_reference_ids(b: &Value) -> Vec<String> {
    let mut out = Vec::new();
    fn walk_tools(tools: &[Value], out: &mut Vec<String>) {
        for t in tools {
            let ty = t.get("type").and_then(Value::as_str).unwrap_or("");
            if ty == "shell" {
                let env = t.get("environment");
                if env.and_then(|e| e.get("type")).and_then(Value::as_str) == Some("container_reference")
                    && let Some(cid) = env.and_then(|e| e.get("container_id")).and_then(Value::as_str)
                {
                    out.push(cid.to_string());
                }
            }
            if ty == "code_interpreter" {
                match t.get("container") {
                    Some(Value::String(s)) if !s.is_empty() => out.push(s.clone()),
                    Some(Value::Object(o)) if o.get("type").and_then(Value::as_str) == Some("id") => {
                        if let Some(cid) = o.get("id").and_then(Value::as_str) {
                            out.push(cid.to_string());
                        }
                    }
                    _ => {}
                }
            }
            if let Some(nested) = t.get("tools").and_then(Value::as_array) {
                walk_tools(nested, out);
            }
        }
    }
    if let Some(tools) = b.get("tools").and_then(Value::as_array) {
        walk_tools(tools, &mut out);
    }
    out
}

/// container_reference nur für eigene Container. Fehlertext → 400.
pub fn check_container_reference(user_id: i64, b: &Value) -> Option<String> {
    for cid in container_reference_ids(b) {
        let own = db::q1(
            "SELECT 1 FROM oai_containers WHERE id=? AND user_id=? AND deleted_at IS NULL LIMIT 1",
            &[&cid, &user_id],
        )
        .is_some();
        if !own {
            return Some(format!("`container_id`: '{cid}' unbekannt oder gehört nicht zu deinem Account – bitte zuerst mit POST /v1/containers anlegen"));
        }
    }
    None
}

/// file_search-Tool vorhanden? (für native_only_field_hit)
pub fn has_file_search(b: &Value) -> bool {
    !file_search_store_ids(b).is_empty()
        || b.get("tools").and_then(Value::as_array).is_some_and(|ts| {
            ts.iter().any(|t| t.get("type").and_then(Value::as_str) == Some("file_search"))
        })
}
