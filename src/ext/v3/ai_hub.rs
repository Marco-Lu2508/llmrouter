//! AI Hub API (`GET /api/v1/hub`) — durchsuchbarer interner Marktplatz über **strikt freigegebene**
//! Modelle, MCP-Server, A2A-Agents und eigene/öffentliche Prompts.
//!
//! Filtert konsequent nach `permitted_filter(&user)`, `key_models_of(&key)`, `a2a_grants`,
//! `mcp_servers` Allowlist und effektiven Geo-/Endpoint-Pflichten.

use axum::Json;
use axum::extract::{Query, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::autorouter::glob_match;
use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

#[derive(Deserialize)]
pub struct HubQuery {
    pub q: Option<String>,
}

/// GET /api/v1/hub?q=...
pub async fn hub_handler(Query(query): Query<HubQuery>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_use(&rq, "openai", Use::Read, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let needle = query.q.unwrap_or_default().trim().to_ascii_lowercase();
    let hit = |s: &str| needle.is_empty() || s.to_ascii_lowercase().contains(&needle);
    let is_admin = user.str("role") == "admin";
    let uid = user.i64("id");
    let kid = key.i64("id");

    let key_models = super::ephemeral::key_models_of(&key);
    let user_ok = crate::core::models::permitted_filter(Some(&user));
    let models: Vec<Value> = db::q("SELECT slug, COALESCE(name, slug) AS nm FROM models WHERE enabled=1 ORDER BY slug", &[])
        .into_iter()
        .filter(|r| {
            let slug = r.str("slug");
            if !(hit(slug) || hit(r.str("nm"))) {
                return false;
            }
            if !is_admin && !user_ok(slug) {
                return false;
            }
            if let Some(km) = &key_models && !km.iter().any(|p| glob_match(p, slug)) {
                return false;
            }
            true
        })
        .take(200)
        .map(|r| json!({"slug": r.str("slug"), "name": r.str("nm")}))
        .collect();

    let mcp: Vec<Value> = db::q("SELECT name, label, allow_all, allowed_users FROM mcp_servers WHERE enabled=1 ORDER BY name", &[])
        .into_iter()
        .filter(|r| {
            if !(hit(r.str("name")) || hit(r.opt_str("label").unwrap_or(""))) {
                return false;
            }
            if is_admin || r.bool("allow_all") {
                return true;
            }
            let allow: Vec<i64> = serde_json::from_str(r.opt_str("allowed_users").unwrap_or("[]")).unwrap_or_default();
            allow.contains(&uid)
        })
        .map(|r| json!({"name": r.str("name"), "label": r.opt_str("label").unwrap_or(r.str("name"))}))
        .collect();

    let agents: Vec<Value> = if is_admin {
        db::q("SELECT slug, name FROM a2a_agents WHERE enabled=1 ORDER BY slug", &[])
    } else {
        db::q(
            "SELECT a.slug, a.name FROM a2a_agents a JOIN a2a_grants g ON g.agent_id=a.id WHERE a.enabled=1 AND g.key_id=? ORDER BY a.slug",
            &[&kid],
        )
    }
    .into_iter()
    .filter(|r| hit(r.str("slug")) || hit(r.str("name")))
    .map(|r| json!({"slug": r.str("slug"), "name": r.str("name")}))
    .collect();

    let prompts: Vec<Value> = db::q(
        "SELECT slug, name FROM prompts WHERE user_id=? OR is_public=1 ORDER BY slug",
        &[&uid],
    )
    .into_iter()
    .filter(|r| hit(r.str("slug")) || hit(r.str("name")))
    .map(|r| json!({"slug": r.str("slug"), "name": r.str("name")}))
    .collect();

    (StatusCode::OK, Json(json!({"models": models, "mcp_servers": mcp, "agents": agents, "prompts": prompts}))).into_response()
}
