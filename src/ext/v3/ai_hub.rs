//! AI Hub API (`GET /api/v1/hub`) — durchsuchbarer interner Marktplatz über freigegebene
//! Modelle, MCP-Server, A2A-Agents und öffentliche/eigene Prompts.

use axum::Json;
use axum::extract::{Query, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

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
    let (_k, user) = match authenticate_use(&rq, "openai", Use::Read, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let needle = query.q.unwrap_or_default().trim().to_ascii_lowercase();
    let hit = |s: &str| needle.is_empty() || s.to_ascii_lowercase().contains(&needle);

    let models: Vec<Value> = db::q("SELECT slug, COALESCE(name, slug) AS nm FROM models WHERE enabled=1 ORDER BY slug", &[])
        .into_iter()
        .filter(|r| hit(r.str("slug")) || hit(r.str("nm")))
        .take(200)
        .map(|r| json!({"slug": r.str("slug"), "name": r.str("nm")}))
        .collect();
    let mcp: Vec<Value> = db::q("SELECT name, label FROM mcp_servers WHERE enabled=1 ORDER BY name", &[])
        .into_iter()
        .filter(|r| hit(r.str("name")) || hit(r.opt_str("label").unwrap_or("")))
        .map(|r| json!({"name": r.str("name"), "label": r.opt_str("label").unwrap_or(r.str("name"))}))
        .collect();
    let agents: Vec<Value> = db::q("SELECT slug, name FROM a2a_agents WHERE enabled=1 ORDER BY slug", &[])
        .into_iter()
        .filter(|r| hit(r.str("slug")) || hit(r.str("name")))
        .map(|r| json!({"slug": r.str("slug"), "name": r.str("name")}))
        .collect();
    let prompts: Vec<Value> = db::q(
        "SELECT slug, name FROM prompts WHERE user_id=? OR is_public=1 ORDER BY slug",
        &[&user.i64("id")],
    )
    .into_iter()
    .filter(|r| hit(r.str("slug")) || hit(r.str("name")))
    .map(|r| json!({"slug": r.str("slug"), "name": r.str("name")}))
    .collect();

    (StatusCode::OK, Json(json!({"models": models, "mcp_servers": mcp, "agents": agents, "prompts": prompts}))).into_response()
}
