//! MCP Next-Gen: Tool-Level-Allowlists & durchsuchbares Tool-Call-Log.
//!
//! Muster-Syntax: Glob-Liste, `!pattern` sperrt explizit (Deny-Wins, Fail-Closed!).
//! Beispiel: `["github.search_*", "jira.read_*", "!*.delete_*"]`

use sha2::{Digest, Sha256};

use crate::autorouter::glob_match;
use crate::db;

/// Prüft, ob `server.tool` nach Allow-/Deny-Regeln erlaubt ist (Deny-Wins!).
pub fn tool_allowed(patterns: &[String], server: &str, tool: &str) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let fq = format!("{server}.{tool}");
    let mut allowed = false;
    let mut has_allow = false;
    for p in patterns {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(neg) = p.strip_prefix('!') {
            if glob_match(neg.trim(), &fq) || glob_match(neg.trim(), tool) {
                return false;
            }
        } else {
            has_allow = true;
            if glob_match(p, &fq) || glob_match(p, tool) {
                allowed = true;
            }
        }
    }
    if has_allow { allowed } else { true }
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
