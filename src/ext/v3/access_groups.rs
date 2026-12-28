//! Access Groups — wiederverwendbare Gruppen aus Modellen + MCP-Servern + A2A-Agents.

use serde_json::Value;

use crate::db::{self, RowExt};

#[derive(Debug, Clone, Default)]
pub struct AccessGroup {
    pub name: String,
    pub models: Vec<String>,
    pub mcp_servers: Vec<String>,
    pub agents: Vec<String>,
}

fn parse_list(raw: &str) -> Vec<String> {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .map(|a| a.into_iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Lädt eine Access Group aus `access_groups`.
pub fn get(name: &str) -> Option<AccessGroup> {
    let r = db::q1("SELECT name, models_json, mcp_json, agents_json FROM access_groups WHERE name=?", &[&name])?;
    Some(AccessGroup {
        name: r.str("name").to_string(),
        models: parse_list(r.str("models_json")),
        mcp_servers: parse_list(r.str("mcp_json")),
        agents: parse_list(r.str("agents_json")),
    })
}

/// Speichert/aktualisiert eine Access Group.
pub fn upsert(name: &str, models: &[String], mcp: &[String], agents: &[String]) {
    let mj = serde_json::to_string(models).unwrap_or_else(|_| "[]".into());
    let mc = serde_json::to_string(mcp).unwrap_or_else(|_| "[]".into());
    let ag = serde_json::to_string(agents).unwrap_or_else(|_| "[]".into());
    db::ex(
        "INSERT INTO access_groups(name, models_json, mcp_json, agents_json, updated_at) VALUES(?,?,?,?,?) \
         ON CONFLICT(name) DO UPDATE SET models_json=excluded.models_json, mcp_json=excluded.mcp_json, agents_json=excluded.agents_json, updated_at=excluded.updated_at",
        &[&name, &mj, &mc, &ag, &db::now()],
    );
}
