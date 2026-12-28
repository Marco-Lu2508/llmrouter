//! Port von app/clients.py: fertige Client-Konfigurationen aus dem echten Katalog – aktuell OpenCode
//! (V2 `@opencode/cli` und V1 `opencode-ai`) unter /api/v1/clients/opencode.json.
//!
//! Wire-Format pro Modell: anthropic (Claude mit direkter Anthropic-Route → /v1/messages), responses (OpenAI direkt →
//! /v1/responses), chat (alle anderen → /v1/chat/completions). Varianten = Reasoning-Stufen und Service-Tiers.
mod build;
mod json;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::get;
use serde_json::{Value, json};

use crate::core;
use crate::db::{Row, RowExt};
use crate::proxy::util::{Rq, raw_key};
use crate::state::AppState;
use crate::ui::{ReqInfo, current, public_base};

pub use build::{model_infos, opencode_v1, opencode_v2, wire};

fn qint(req: &ReqInfo, k: &str, default: i64) -> Result<i64, Response> {
    match req.query_param(k) {
        None => Ok(default),
        Some(v) => v.trim().parse::<i64>().map_err(|_| {
            crate::pages::json_resp(
                422,
                &json!({"detail": [{"type": "int_parsing", "loc": ["query", k], "msg": "Input should be a valid integer, unable to parse string as an integer", "input": v}]}),
            )
        }),
    }
}

/// GET /api/v1/clients/opencode.json (auch /v1/…): mit API-Key (Bearer/x-api-key) oder eingeloggt → nur deine Modelle und Tiers.
async fn opencode_config(req: ReqInfo) -> Response {
    let (version, download) = match (qint(&req, "version", 2), qint(&req, "download", 0)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let rq = Rq { headers: req.headers.clone(), path: req.path.clone(), query: req.query.clone() };
    let raw = raw_key(&rq);
    let (user, key): (Option<Row>, Option<Row>) = if !raw.is_empty() {
        match core::key::lookup_key(&raw) {
            Some((k, u)) => match core::gate::gate(&k, &u, core::gate::Use::Read, None, false) {
                Ok(()) => (Some(u), Some(k)),
                Err(d) => return crate::pages::json_resp(d.status, &json!({"error": {"message": d.why, "code": d.status}})),
            },
            None => return crate::pages::json_resp(401, &json!({"error": {"message": "Ungültiger API-Key", "code": 401}})),
        }
    } else if let Some((u, _)) = current(&req) {
        (Some(u), None)
    } else if crate::db::get_setting("login_required") == "1" {
        return crate::pages::json_resp(401, &json!({"error": {"message": "Anmeldung oder API-Key erforderlich", "code": 401}}));
    } else {
        (None, None)
    };
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&req.headers);
    let base = public_base(&req);
    let cfg: Value = if version == 1 {
        build::opencode_v1_geo(&base, user.as_ref(), key.as_ref(), &host, wish.as_deref())
    } else {
        build::opencode_v2_geo(&base, user.as_ref(), key.as_ref(), &host, wish.as_deref())
    };
    let body = json::dumps_indent2(&cfg);
    let mut r = Response::new(axum::body::Body::from(body));
    *r.status_mut() = StatusCode::OK;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if download != 0 {
        h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"opencode.json\""));
    }
    r
}

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/clients/opencode.json", get(opencode_config)).route("/v1/clients/opencode.json", get(opencode_config))
}

#[allow(dead_code)]
fn _unused(r: &Row) -> i64 {
    r.i64("id")
}
