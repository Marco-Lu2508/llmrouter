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

/// Archiviert abgelaufene `usage`-Zeilen atomar in `usage_archive_monthly`, bevor sie gelöscht werden
/// (verhindert "Infinite Money"-Glitch bei der Bilanzberechnung!). Mindest-Retention: **35 Tage**.
pub fn prune_old(now: f64) -> usize {
    let days: f64 = db::get_setting("log_retention_days").parse().unwrap_or(0.0);
    if !days.is_finite() || days < 35.0 {
        return 0;
    }
    let cutoff = now - days * 86400.0;
    let mut removed = 0usize;
    if let Ok(mut conn) = db::conn()
        && let Ok(tx) = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
    {
        let archived = tx.execute(
            "INSERT INTO usage_archive_monthly(user_id, key_id, month, cost, prompt_tokens, completion_tokens, requests) \
             SELECT COALESCE(user_id, 0), COALESCE(key_id, 0), COALESCE(month, ''), \
                    COALESCE(SUM(CASE WHEN (status<400 OR completion_tokens>0) THEN cost ELSE 0 END), 0), \
                    COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COUNT(*) \
             FROM usage WHERE ts < ? GROUP BY COALESCE(user_id, 0), COALESCE(key_id, 0), COALESCE(month, '') \
             ON CONFLICT(user_id, key_id, month) DO UPDATE SET \
               cost = usage_archive_monthly.cost + excluded.cost, \
               prompt_tokens = usage_archive_monthly.prompt_tokens + excluded.prompt_tokens, \
               completion_tokens = usage_archive_monthly.completion_tokens + excluded.completion_tokens, \
               requests = usage_archive_monthly.requests + excluded.requests",
            [cutoff],
        );
        // Nur löschen, was sicher archiviert ist – sonst fehlen die Kosten in der Bilanz.
        let deleted = archived.and_then(|_| tx.execute("DELETE FROM usage WHERE ts < ?", [cutoff]));
        match deleted.and_then(|n| tx.commit().map(|()| n)) {
            Ok(n) => removed += n,
            Err(e) => {
                tracing::error!("Retention: Archivierung fehlgeschlagen, nichts gelöscht: {e}");
                return 0;
            }
        }
    }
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
    let hide_costs = crate::core::features::hide_user_costs();
    let mut out = String::new();
    for r in rows {
        let line = if hide_costs {
            json!({
                "id": r.i64("id"),
                "ts": r.f64("ts"),
                "model": r.opt_str("model").unwrap_or(""),
                "provider": r.opt_str("provider").unwrap_or(""),
                "prompt_tokens": r.i64("prompt_tokens"),
                "completion_tokens": r.i64("completion_tokens"),
                "status": r.i64("status"),
                "api_format": r.opt_str("api_format").unwrap_or(""),
            })
        } else {
            json!({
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
            })
        };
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
