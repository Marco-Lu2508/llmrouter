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
use crate::ui::{ReqInfo, current};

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

/// Wer fragt nach einer Client-Konfiguration? API-Key (Bearer/x-api-key) oder Login; ohne beides nur, wenn die Instanz keine
/// Anmeldung verlangt.
pub fn caller(req: &ReqInfo) -> Result<(Option<Row>, Option<Row>), Response> {
    let deny = |status: u16, why: &str| Err(crate::pages::json_resp(status, &json!({"error": {"message": why, "code": status}})));
    let raw = raw_key(&Rq { headers: req.headers.clone(), path: req.path.clone(), query: req.query.clone() });
    if !raw.is_empty() {
        let Some((k, u)) = core::key::lookup_key(&raw) else { return deny(401, "Ungültiger API-Key") };
        return match core::gate::gate(&k, &u, core::gate::Use::Read, None, false) {
            Ok(()) => Ok((Some(u), Some(k))),
            Err(d) => deny(d.status, &d.why),
        };
    }
    match current(req) {
        Some((u, _)) => Ok((Some(u), None)),
        None if crate::db::get_setting("login_required") == "1" => deny(401, "Anmeldung oder API-Key erforderlich"),
        None => Ok((None, None)),
    }
}

/// Basis-URL für eine Client-Konfiguration oder die Antwort, wenn sie nicht sicher feststeht.
pub fn base_for(req: &ReqInfo, signed_in: bool) -> Result<String, Response> {
    let why = "Öffentliche URL nicht konfiguriert: bitte public_url setzen, statt einen fremden Host zu spiegeln";
    crate::ui::session::public_base_checked(req, signed_in).ok_or_else(|| crate::pages::json_resp(503, &json!({"error": {"message": why, "code": 503}})))
}

/// GET /api/v1/clients/opencode.json (auch /v1/…): mit API-Key (Bearer/x-api-key) oder eingeloggt → nur deine Modelle und Tiers.
async fn opencode_config(req: ReqInfo) -> Response {
    let (version, download) = match (qint(&req, "version", 2), qint(&req, "download", 0)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let (user, key) = match caller(&req) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&req.headers);
    let base = match base_for(&req, user.is_some()) {
        Ok(b) => b,
        Err(e) => return e,
    };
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
