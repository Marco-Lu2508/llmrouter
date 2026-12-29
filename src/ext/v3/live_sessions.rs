//! GPT Live Sessions Verwaltung (`/v1/live/sessions`).
//!
//! Verwaltet Session-Erstellung, Sideband-Metadata und 30-Sekunden-Abrechnungsfenster
//! strikt isoliert pro `user_id`.

use axum::Json;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::Rq;

const LIVE_SESSION_TTL_S: f64 = 7200.0;

/// Markiert inaktive Live-Sessions älter als `LIVE_SESSION_TTL_S` (2 h) als `expired`.
pub fn prune_stale_sessions(now: f64) -> usize {
    let cutoff = now - LIVE_SESSION_TTL_S;
    crate::db::ex_count(
        "UPDATE live_sessions SET state='expired', updated_at=? WHERE state='active' AND updated_at < ?",
        &[&now, &cutoff],
    )
}

/// POST /v1/live/sessions
pub async fn create_session(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_use(&rq, "openai", Use::Infer, true) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let raw = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = serde_json::from_slice::<Value>(&raw).unwrap_or(json!({}));
    let model = v.get("model").and_then(Value::as_str).unwrap_or("openai/gpt-realtime").trim();
    if model.is_empty() || model.len() > 120 || !model.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':')) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiger model-Name"}}))).into_response();
    }
    let is_admin = !super::ephemeral::is_ephemeral_key_row(&key) && user.str("role") == "admin";
    if !is_admin {
        let ok_user = crate::core::models::permitted_filter(Some(&user))(model);
        let ok_key = super::ephemeral::key_models_of(&key).is_none_or(|km| km.iter().any(|p| crate::autorouter::glob_match(p, model)));
        if !ok_user || !ok_key {
            return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Modell nicht freigegeben"}}))).into_response();
        }
    }
    let sid = format!("ls_{}", uuid::Uuid::new_v4().simple());
    let now = db::now();
    let cutoff = now - LIVE_SESSION_TTL_S;
    let id = match (|| -> Result<i64, (StatusCode, &'static str)> {
        let mut conn = db::conn().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        let _ = tx.execute(
            "UPDATE live_sessions SET state='expired', updated_at=? WHERE state='active' AND updated_at < ?",
            rusqlite::params![now, cutoff],
        );
        let active_cnt: i64 = tx
            .query_row("SELECT COUNT(*) FROM live_sessions WHERE user_id=? AND state='active'", [user.i64("id")], |r| r.get(0))
            .unwrap_or(0);
        if active_cnt >= 20 && !is_admin {
            return Err((StatusCode::TOO_MANY_REQUESTS, "Maximal 20 aktive Live-Sessions pro Nutzer"));
        }
        tx.execute(
            "INSERT INTO live_sessions(id, user_id, key_id, model, state, window_seconds, created_at, updated_at) VALUES(?,?,?,?,'active',30,?,?)",
            rusqlite::params![sid, user.i64("id"), key.i64("id"), model, now, now],
        )
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        tx.commit().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "DB-Fehler"))?;
        Ok(1)
    })() {
        Ok(x) => x,
        Err((st, m)) => return (st, Json(json!({"error": {"message": m}}))).into_response(),
    };
    let _ = id;
    (StatusCode::CREATED, Json(json!({"id": sid, "model": model, "state": "active", "window_seconds": 30, "created_at": now}))).into_response()
}

/// GET /v1/live/sessions/{id}
pub async fn get_session(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Some(r) = db::q1("SELECT * FROM live_sessions WHERE id=? AND user_id=?", &[&id, &user.i64("id")]) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Live-Session nicht gefunden"}}))).into_response();
    };
    (
        StatusCode::OK,
        Json(json!({
            "id": r.str("id"),
            "model": r.str("model"),
            "state": r.str("state"),
            "window_seconds": r.i64("window_seconds"),
            "created_at": r.f64("created_at"),
            "updated_at": r.f64("updated_at"),
        })),
    )
        .into_response()
}

/// DELETE /v1/live/sessions/{id} — schließt eine eigene Live-Session (gibt Slot im 20er-Limit frei).
pub async fn close_session(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_k, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let now = db::now();
    let updated = db::ex_count(
        "UPDATE live_sessions SET state='closed', updated_at=? WHERE id=? AND user_id=? AND state='active'",
        &[&now, &id, &user.i64("id")],
    );
    if updated == 0 {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Aktive Live-Session nicht gefunden"}}))).into_response();
    }
    (StatusCode::OK, Json(json!({"id": id, "state": "closed", "updated_at": now}))).into_response()
}
