//! MCP Next-Gen: Tool-Level-Allowlists & durchsuchbares Tool-Call-Log.
//!
//! Muster-Syntax: Glob-Liste, `!pattern` sperrt explizit (Deny-Wins, Fail-Closed!).
//! Beispiel: `["github.search_*", "jira.read_*", "!*.delete_*"]`

use sha2::{Digest, Sha256};

use crate::autorouter::glob_match;
use crate::db;

fn rows_patterns(row: &crate::db::Row) -> Vec<String> {
    let raw = crate::db::RowExt::str(row, "allowed_mcp_tools");
    // Kaputtes JSON eines Sub-Keys ist kein Freibrief: als leer (= Deny) werten.
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

/// Steht überhaupt eine Freigabe in der Liste? Nur Sperren (`!…`) geben nichts frei.
pub fn grants_anything(patterns: &[String]) -> bool {
    patterns.iter().any(|p| !p.trim().is_empty() && !p.trim().starts_with('!'))
}

/// Öffnet nur `["*"]` wirklich alles (alle Methoden, auch Listen ohne Filterung).
pub fn patterns_allow_anything(patterns: &[String]) -> bool {
    patterns.iter().any(|p| p.trim() == "*")
}

/// `resource:<glob>` / `prompt:<glob>` gegen einen Namen; `"*"` erlaubt auch diese Arten.
pub fn resource_allowed(patterns: &[String], uri: &str) -> bool {
    patterns.iter().any(|p| {
        let p = p.trim();
        p == "*" || p.strip_prefix("resource:").is_some_and(|g| glob_match(g.trim(), uri))
    })
}

/// `prompt:<glob>` gegen einen Prompt-Namen; `"*"` erlaubt auch diese Art.
pub fn prompt_allowed(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| {
        let p = p.trim();
        p == "*" || p.strip_prefix("prompt:").is_some_and(|g| glob_match(g.trim(), name))
    })
}

/// Prüft, ob `server.tool` nach Allow-/Deny-Regeln erlaubt ist (Deny-Wins!).
pub fn tool_allowed(patterns: &[String], server: &str, tool: &str) -> bool {
    // Leer oder nur Sperren heißt: kein einziges Tool. Nur `["*"]` erlaubt alles.
    let fq = format!("{server}.{tool}");
    let mut allowed = false;
    for p in patterns {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(neg) = p.strip_prefix('!') {
            if glob_match(neg.trim(), &fq) || glob_match(neg.trim(), tool) || glob_match(neg.trim(), &format!("{server}__{tool}")) {
                return false;
            }
        } else if glob_match(p, &fq) || glob_match(p, tool) || glob_match(p, &format!("{server}__{tool}")) {
            allowed = true;
        }
    }
    allowed
}

/// Speichert einen redacted MCP-Tool-Call-Log-Eintrag (Argumente nur als SHA-256-Hash!).
pub fn log_tool_call(user_id: i64, key_id: i64, server: &str, tool: &str, args_json: &str, status: i64, ms: i64) {
    let mut h = Sha256::new();
    h.update(args_json.as_bytes());
    let args_hash = hex::encode(&h.finalize()[..16]);
    db::ex(
        "INSERT INTO mcp_tool_logs(ts, user_id, key_id, server, tool, args_hash, status, ms) VALUES(?,?,?,?,?,?,?,?)",
        &[&db::now(), &user_id, &key_id, &server, &tool, &args_hash, &status, &ms],
    );
}

/// Muster eines Sub-Keys. `None`: normaler Key ohne solche Beschränkung.
pub fn key_patterns(key_hash: &str) -> Option<Vec<String>> {
    let row = db::q1("SELECT allowed_mcp_tools FROM ephemeral_keys WHERE key_hash=?", &[&key_hash])?;
    Some(rows_patterns(&row))
}

/// Darf diese JSON-RPC-Methode mit Sub-Key überhaupt laufen? Alles außer initialize/ping/notifications/list
/// braucht ein passendes Muster (tools/call, resources/read, prompts/get, resources/subscribe …).
/// Listen (`tools/list` etc.) dürfen zurück – das Ergebnis wird danach gefiltert bzw. braucht `resource:`/`prompt:`.
pub fn subkey_method_allowed(patterns: &[String], server: &str, method: &str, params: &serde_json::Value) -> bool {
    match method {
        "initialize" | "ping" => true,
        m if m.starts_with("notifications/") => true,
        // tools/list läuft immer; das Gateway filtert die Ergebnisliste auf freigegebene Tools.
        "tools/list" => true,
        // Ressourcen-/Prompt-Listen ließen sich nicht einfach filtern – nur mit `["*"]` offen.
        "resources/list" | "resources/templates/list" | "prompts/list" => patterns_allow_anything(patterns),
        "tools/call" => {
            let name = params.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
            tool_allowed(patterns, server, name)
        }
        "resources/read" => {
            let uri = params.get("uri").and_then(serde_json::Value::as_str).unwrap_or("");
            resource_allowed(patterns, uri)
        }
        "prompts/get" => {
            let name = params.get("name").and_then(serde_json::Value::as_str).unwrap_or("");
            prompt_allowed(patterns, name)
        }
        _ => patterns_allow_anything(patterns),
    }
}
