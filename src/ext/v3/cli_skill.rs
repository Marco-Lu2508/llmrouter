//! Offizielles CLI- & Editor-Skill-Manifest (`GET /api/v1/cli/manifest`).

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::ui::ReqInfo;

pub async fn manifest_handler(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    if crate::db::get_setting("login_required") == "1" && crate::ui::current(&info).is_none() {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": {"message": "Anmeldung oder API-Key erforderlich"}}))).into_response();
    }
    let Some(base) = crate::ui::session::public_base_checked(&info) else {
        return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(json!({"error": {"message": "Öffentliche URL nicht konfiguriert: bitte public_url setzen, statt einen fremden Host zu spiegeln"}}))).into_response();
    };
    (
        StatusCode::OK,
        Json(json!({
            "name": "llmrouter-skill",
            "base_url": base,
            "endpoints": {
                "models": "/v1/models",
                "credits": "/v1/credits",
                "ephemeral_keys": "/v1/keys/ephemeral",
                "simulate": "/v1/simulate",
                "decisions": "/v1/decisions",
                "search": "/v1/search",
                "prompts": "/api/v1/prompts",
                "hub": "/api/v1/hub",
                "jwks": "/.well-known/jwks.json",
                "edge_profile": "/api/v1/edge/profile"
            }
        })),
    )
        .into_response()
}
