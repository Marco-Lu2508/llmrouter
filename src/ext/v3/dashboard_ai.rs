//! Read-only Admin-Analyse-Assistent (`/api/v1/admin/assistant`).
//!
//! Ausschließlich vordefinierte, parametrisierte Read-Only-SQL-Aggregationen —
//! **niemals** freies SQL aus User- oder Modell-Eingaben!

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

/// POST /api/v1/admin/assistant — beantwortet Fragen zu Kosten, Fehlern, Latenz & Guardrails.
pub async fn assistant_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (k, user) = match authenticate_use(&rq, "openai", Use::Read, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if super::ephemeral::is_ephemeral_key_row(&k) || user.str("role") != "admin" {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Admin-Zugriff erforderlich (keine Ephemeral Keys)"}}))).into_response();
    }
    let bytes = match axum::body::to_bytes(body, 32 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({}));
    let q = v.get("question").and_then(Value::as_str).unwrap_or("").to_lowercase();
    let since = db::now() - v.get("days").and_then(Value::as_f64).filter(|x| x.is_finite()).unwrap_or(7.0).clamp(1.0, 90.0) * 86400.0;

    let (topic, rows): (&str, Vec<Value>) = if q.contains("fehler") || q.contains("error") {
        let r = db::q(
            "SELECT COALESCE(provider, 'unknown') AS label, COUNT(*) AS val FROM usage WHERE ts >= ? AND status >= 400 GROUP BY provider ORDER BY val DESC LIMIT 10",
            &[&since],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.i64("val")}))
        .collect();
        ("errors_by_provider", r)
    } else if q.contains("guardrail") || q.contains("pii") || q.contains("block") {
        let r = db::q(
            "SELECT kind AS label, COUNT(*) AS val FROM guardrail_events WHERE ts >= ? GROUP BY kind ORDER BY val DESC LIMIT 10",
            &[&since],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.i64("val")}))
        .collect();
        ("guardrail_events", r)
    } else if q.contains("shadow") {
        let r = db::q(
            "SELECT shadow_model AS label, COALESCE(AVG(shadow_ms), 0) AS val FROM shadow_results WHERE ts >= ? GROUP BY shadow_model ORDER BY val ASC LIMIT 10",
            &[&since],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.f64("val")}))
        .collect();
        ("shadow_latency_ms", r)
    } else if q.contains("abo") || q.contains("plan") || q.contains("sub") {
        let r = db::q(
            "SELECT plan_name AS label, COALESCE(SUM(used_usd), 0) AS val FROM user_subscriptions GROUP BY plan_name ORDER BY val DESC LIMIT 10",
            &[],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.f64("val")}))
        .collect();
        ("subscription_usage", r)
    } else if q.contains("alert") {
        let r = db::q("SELECT channel AS label, COUNT(*) AS val FROM alert_rules WHERE enabled=1 GROUP BY channel ORDER BY val DESC LIMIT 10", &[])
            .into_iter()
            .map(|x| json!({"label": x.str("label"), "value": x.i64("val")}))
            .collect();
        ("active_alert_rules", r)
    } else if q.contains("latency") || q.contains("latenz") || q.contains("ttft") || q.contains("schnell") {
        let r = db::q(
            "SELECT COALESCE(provider, 'unknown') AS label, COALESCE(AVG(latency_ms), 0) AS val FROM usage WHERE ts >= ? AND latency_ms IS NOT NULL GROUP BY provider ORDER BY val ASC LIMIT 10",
            &[&since],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.f64("val")}))
        .collect();
        ("avg_latency_ms_by_provider", r)
    } else if q.contains("provider") || q.contains("anbieter") {
        let r = db::q(
            "SELECT COALESCE(provider, 'unknown') AS label, COALESCE(SUM(cost), 0) AS val FROM usage WHERE ts >= ? GROUP BY provider ORDER BY val DESC LIMIT 10",
            &[&since],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.f64("val")}))
        .collect();
        ("spend_by_provider", r)
    } else if q.contains("tag") || q.contains("day") || q.contains("täglich") {
        let r = db::q(
            "SELECT strftime('%Y-%m-%d', ts, 'unixepoch') AS label, COALESCE(SUM(cost), 0) AS val FROM usage WHERE ts >= ? GROUP BY label ORDER BY label ASC LIMIT 31",
            &[&since],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.f64("val")}))
        .collect();
        ("daily_spend", r)
    } else {
        let r = db::q(
            "SELECT COALESCE(model, 'unknown') AS label, COALESCE(SUM(cost), 0) AS val FROM usage WHERE ts >= ? GROUP BY model ORDER BY val DESC LIMIT 10",
            &[&since],
        )
        .into_iter()
        .map(|x| json!({"label": x.str("label"), "value": x.f64("val")}))
        .collect();
        ("cost_by_model", r)
    };
    (StatusCode::OK, Json(json!({"topic": topic, "read_only": true, "series": rows}))).into_response()
}
