//! Edge-Governance-Profile Generator (`GET /api/v1/edge/profile?client=...`).
//!
//! Erzeugt MDM-/Env-Konfigurationsprofile ohne Klartext-Secrets (nutzt Platzhalter `$LLMROUTER_API_KEY`).

use axum::Json;
use axum::extract::{Query, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::ui::ReqInfo;

#[derive(Deserialize)]
pub struct ProfileQuery {
    pub client: Option<String>,
}

/// GET /api/v1/edge/profile?client=claude-code|codex|opencode|cursor
pub async fn profile_handler(Query(q): Query<ProfileQuery>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    // Discovery folgt `login_required` wie die anderen Client-Endpunkte (siehe clients/mod.rs).
    if crate::db::get_setting("login_required") == "1" && crate::ui::current(&info).is_none() {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": {"message": "Anmeldung oder API-Key erforderlich"}}))).into_response();
    }
    let Some(base) = crate::ui::session::public_base_checked(&info) else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": {"message": "Öffentliche URL nicht konfiguriert: bitte public_url setzen, statt einen fremden Host zu spiegeln"}}))).into_response();
    };
    let client = q.client.unwrap_or_else(|| "claude-code".into()).to_ascii_lowercase();
    let body = match client.as_str() {
        "claude-code" => json!({
            "client": "claude-code",
            "env": {
                "ANTHROPIC_BASE_URL": format!("{base}/anthropic"),
                "ANTHROPIC_API_KEY": "${LLMROUTER_API_KEY}"
            }
        }),
        "codex" => json!({
            "client": "codex",
            "env": {
                "OPENAI_BASE_URL": format!("{base}/v1"),
                "OPENAI_API_KEY": "${LLMROUTER_API_KEY}"
            }
        }),
        "opencode" => json!({
            "client": "opencode",
            "config_url": format!("{base}/api/v1/clients/opencode.json"),
            "env": { "OPENAI_API_KEY": "${LLMROUTER_API_KEY}" }
        }),
        "cursor" => json!({
            "client": "cursor",
            "openai_base_url": format!("{base}/v1"),
            "api_key_placeholder": "${LLMROUTER_API_KEY}"
        }),
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Unbekannter Client"}}))).into_response(),
    };
    (StatusCode::OK, [("cache-control", "no-store")], Json(body)).into_response()
}
