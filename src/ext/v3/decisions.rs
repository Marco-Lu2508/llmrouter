//! Decisions API (`POST /v1/decisions`) & Complexity Router.
//!
//! Deterministische Schwierigkeits- und Policy-Klassifikation (`simple` / `medium` / `complex`)
//! für Kaskaden- und Kosten-Routing — respektiert Datenresidenz und Endpoint-Regeln.

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::proxy::handle::authenticate_use;
use crate::proxy::prepare::{effective_with_host_duties, geo_wish_of, request_host_of};
use crate::proxy::util::Rq;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Complexity {
    pub tier: &'static str,
    pub score: u32,
    pub reasons: Vec<&'static str>,
}

/// Bestimmt deterministisch die Anfrage-Komplexität.
pub fn classify(prompt: &str, has_tools: bool, has_images: bool) -> Complexity {
    let mut score = 0u32;
    let mut reasons = Vec::new();
    let chars = prompt.chars().count();
    if chars > 4000 {
        score += 4;
        reasons.push("long_context");
    } else if chars > 800 {
        score += 2;
        reasons.push("medium_context");
    }
    if has_tools {
        score += 2;
        reasons.push("tool_use");
    }
    if has_images {
        score += 2;
        reasons.push("multimodal");
    }
    let low = prompt.to_lowercase();
    for kw in ["beweis", "proof", "architektur", "security audit", "refactor", "algorithm", "optimier", "multi-step", "debug"] {
        if low.contains(kw) {
            score += 2;
            reasons.push("reasoning_keyword");
            break;
        }
    }
    if prompt.contains("```") {
        score += 1;
        reasons.push("code_block");
    }
    let tier = if score >= 5 { "complex" } else if score >= 2 { "medium" } else { "simple" };
    Complexity { tier, score, reasons }
}

/// POST /v1/decisions
pub async fn decisions_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let bytes = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };
    let prompt = v
        .get("prompt")
        .and_then(Value::as_str)
        .or_else(|| v.get("input").and_then(Value::as_str))
        .unwrap_or("");
    let has_tools = v.get("tools").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    let has_images = v.get("has_images").and_then(Value::as_bool).unwrap_or(false);
    let host = request_host_of(&parts.headers);
    let wish = geo_wish_of(&parts.headers);
    let duties = effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
    if duties.unknown || duties.conflict {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültige oder widersprüchliche Datenresidenz"}}))).into_response();
    }
    let c = classify(prompt, has_tools, has_images);
    (
        StatusCode::OK,
        Json(json!({
            "complexity": c.tier,
            "score": c.score,
            "reasons": c.reasons,
            "geo_duties": duties.policy(),
        })),
    )
        .into_response()
}
