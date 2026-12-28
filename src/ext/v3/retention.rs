//! Audit-/Usage-Log-Retention & JSONL-Export.

use axum::Json;
use axum::extract::{Query, Request};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

/// Löscht abgelaufene `usage`-/`guardrail_events`-/`mcp_tool_logs`-Einträge älter als `retention_days`.
/// Mindest-Retention: **35 Tage**, damit laufende Monats-Limits & Abrechnungen niemals zerstört werden!
pub fn prune_old(now: f64) -> usize {
    let days: f64 = db::get_setting("log_retention_days").parse().unwrap_or(0.0);
    if !days.is_finite() || days < 35.0 {
        return 0;
    }
    let cutoff = now - days * 86400.0;
    let mut removed = 0usize;
    removed += db::ex_count("DELETE FROM usage WHERE ts < ?", &[&cutoff]);
    removed += db::ex_count("DELETE FROM guardrail_events WHERE ts < ?", &[&cutoff]);
    removed += db::ex_count("DELETE FROM mcp_tool_logs WHERE ts < ?", &[&cutoff]);
    removed += db::ex_count("DELETE FROM a2a_logs WHERE ts < ?", &[&cutoff]);
    removed
}

#[derive(Deserialize)]
pub struct ExportQuery {
    pub days: Option<f64>,
    pub limit: Option<i64>,
}

/// GET /api/v1/admin/export/usage?days=30&limit=5000 — Admin-JSONL-Export (API-Key **oder** Admin-Session-Cookie).
pub async fn export_usage_jsonl(Query(q): Query<ExportQuery>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let is_admin = match authenticate_use(&rq, "openai", Use::Read, false) {
        Ok((k, user)) => !super::ephemeral::is_ephemeral_key_row(&k) && user.str("role") == "admin",
        Err(_) => {
            let info = crate::ui::ReqInfo::from_parts(&parts);
            crate::ui::need_user(&info, true, None).map(|(u, _)| u.str("role") == "admin").unwrap_or(false)
        }
    };
    if !is_admin {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": {"message": "Admin-Login oder Admin-API-Key erforderlich"}}))).into_response();
    }
    let days = q.days.filter(|x| x.is_finite()).unwrap_or(30.0).clamp(1.0, 366.0);
    let limit = q.limit.unwrap_or(5000).clamp(1, 50_000);
    let since = db::now() - days * 86400.0;
    let rows = db::q(
        "SELECT id, ts, user_id, key_id, model, provider, prompt_tokens, completion_tokens, cost, status, api_format \
         FROM usage WHERE ts >= ? ORDER BY id DESC LIMIT ?",
        &[&since, &limit],
    );
    let mut out = String::new();
    for r in rows {
        let line = json!({
            "id": r.i64("id"),
            "ts": r.f64("ts"),
            "user_id": r.opt_i64("user_id"),
            "key_id": r.opt_i64("key_id"),
            "model": r.opt_str("model").unwrap_or(""),
            "provider": r.opt_str("provider").unwrap_or(""),
            "prompt_tokens": r.i64("prompt_tokens"),
            "completion_tokens": r.i64("completion_tokens"),
            "cost": r.f64("cost"),
            "status": r.i64("status"),
            "api_format": r.opt_str("api_format").unwrap_or(""),
        });
        out.push_str(&line.to_string());
        out.push('\n');
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"usage-export.jsonl\""),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        out,
    )
        .into_response()
}
