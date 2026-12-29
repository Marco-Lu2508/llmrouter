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

/// Ermittelt die optionale Access Group eines Keys/Users (über `settings.access_group_user_<id>` oder `access_group_key_<id>`).
pub fn group_for(key_id: i64, user_id: i64) -> Option<AccessGroup> {
    let kg = db::get_setting(&format!("access_group_key_{key_id}"));
    if !kg.trim().is_empty()
        && let Some(g) = get(kg.trim())
    {
        return Some(g);
    }
    let ug = db::get_setting(&format!("access_group_user_{user_id}"));
    if !ug.trim().is_empty() {
        return get(ug.trim());
    }
    None
}

fn matches_any(list: &[String], item: &str) -> bool {
    list.is_empty() || list.iter().any(|p| p == "*" || crate::autorouter::glob_match(p, item))
}

/// Prüft, ob ein Key/User das Modell laut zugewiesener Access Group nutzen darf.
pub fn allows_model(key_id: i64, user_id: i64, model: &str) -> bool {
    match group_for(key_id, user_id) {
        Some(g) => matches_any(&g.models, model),
        None => true,
    }
}

/// Prüft, ob ein Key/User den MCP-Server laut zugewiesener Access Group nutzen darf.
pub fn allows_mcp(key_id: i64, user_id: i64, server_name: &str) -> bool {
    match group_for(key_id, user_id) {
        Some(g) => matches_any(&g.mcp_servers, server_name),
        None => true,
    }
}

/// Prüft, ob ein Key/User den A2A-Agent laut zugewiesener Access Group nutzen darf.
pub fn allows_agent(key_id: i64, user_id: i64, slug: &str) -> bool {
    match group_for(key_id, user_id) {
        Some(g) => matches_any(&g.agents, slug),
        None => true,
    }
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
