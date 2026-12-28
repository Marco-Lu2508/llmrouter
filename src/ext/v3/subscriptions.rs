//! Abo-Pläne (`subscriptions`) & idempotente HMAC-signierte Payment-Top-Up-Webhooks.

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::TransactionBehavior;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::{db, security};

type HmacSha256 = Hmac<Sha256>;

fn verify_hmac(secret: &str, body: &[u8], sig_hdr: &str, ts_hdr: Option<&str>, now: f64) -> bool {
    let provided = sig_hdr
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(sig_hdr.trim())
        .to_ascii_lowercase();
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    if let Some(ts_raw) = ts_hdr.map(str::trim).filter(|s| !s.is_empty()) {
        let Ok(ts) = ts_raw.parse::<f64>() else {
            return false;
        };
        if !ts.is_finite() || (now - ts).abs() > 300.0 {
            return false;
        }
        mac.update(ts_raw.as_bytes());
        mac.update(b".");
    }
    mac.update(body);
    let expected = hex::encode(mac.finalize().into_bytes());
    security::compare_digest(expected.as_bytes(), provided.as_bytes())
}

/// POST /api/v1/webhooks/payment — generischer HMAC-signierter Top-Up-Webhook mit Idempotenz.
pub async fn payment_webhook(req: Request) -> Response {
    let secret = security::decrypt(Some(&db::get_setting("payment_webhook_secret_enc")));
    if secret.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": {"message": "Payment-Webhook nicht konfiguriert"}}))).into_response();
    }
    let (parts, body) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&info));
    let bucket = format!("wh:payment:{ip}");
    if crate::ui::throttled(&bucket, 60, 60.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": {"message": "rate limited"}}))).into_response();
    }
    crate::ui::hit(&bucket);
    let sig = parts.headers.get("x-lr-signature").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let ts_hdr = parts.headers.get("x-lr-timestamp").and_then(|v| v.to_str().ok()).map(str::to_string);
    let raw = match axum::body::to_bytes(body, 128 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let now = db::now();
    if !verify_hmac(&secret, &raw, &sig, ts_hdr.as_deref(), now) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": {"message": "Ungültige Signatur"}}))).into_response();
    }
    let v: Value = match serde_json::from_slice::<Value>(&raw) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };
    let raw_event_id = v.get("event_id").and_then(Value::as_str).unwrap_or("").trim();
    let user_id = v.get("user_id").and_then(Value::as_i64).unwrap_or(0);
    let amount = v.get("amount_usd").and_then(Value::as_f64).unwrap_or(0.0);
    if raw_event_id.is_empty() || raw_event_id.len() > 120 || user_id <= 0 || !amount.is_finite() || amount <= 0.0 || amount > 100_000.0 {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültige Event-Felder"}}))).into_response();
    }
    let event_id = format!("webhook:{raw_event_id}");

    let res: Result<bool, String> = (|| {
        let mut conn = db::conn().map_err(|e| e.to_string())?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        if tx.query_row("SELECT 1 FROM users WHERE id=?", [user_id], |_| Ok(())).is_err() {
            return Err("user not found".into());
        }
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO payment_events(event_id, user_id, amount_usd, provider, created_at) VALUES(?,?,?,'webhook',?)",
            rusqlite::params![event_id, user_id, amount, now],
        ).map_err(|e| e.to_string())?;
        if inserted == 0 {
            tx.commit().map_err(|e| e.to_string())?;
            return Ok(false); // idempotent bereits verarbeitet
        }
        let month = crate::core::month_of(None);
        tx.execute(
            "INSERT INTO payments(user_id, month, amount, note, created_at) VALUES(?,?,?,?,?) \
             ON CONFLICT(user_id, month) DO UPDATE SET amount = COALESCE(amount, 0) + excluded.amount, note = excluded.note",
            rusqlite::params![user_id, month, amount, format!("Webhook Top-Up ({event_id})"), now],
        ).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    })();
    match res {
        Ok(true) => (StatusCode::OK, Json(json!({"ok": true, "event_id": raw_event_id, "credited": amount}))).into_response(),
        Ok(false) => (StatusCode::OK, Json(json!({"ok": true, "event_id": raw_event_id, "duplicate": true}))).into_response(),
        Err(e) if e == "user not found" => (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "Nutzer nicht gefunden"}}))).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "Buchung fehlgeschlagen"}}))).into_response(),
    }
}
