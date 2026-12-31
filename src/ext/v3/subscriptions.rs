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

const REQUIRE_TS: &str = "webhook_require_timestamp";

/// Zeitstempel-Pflicht für signierte Webhooks. Neue Installationen: an. Wer beim Update schon einen Webhook betreibt,
/// behält das bisherige Verhalten (sonst kämen Zahlungen eines Absenders ohne Zeitstempel nicht mehr an) und kann die
/// Pflicht unter Admin → Enterprise einschalten.
pub fn migrate(c: &rusqlite::Connection) -> rusqlite::Result<()> {
    let in_use = db::q1_on(c, "SELECT 1 FROM settings WHERE k IN ('payment_webhook_secret_enc','sepa_webhook_secret_enc') AND COALESCE(v,'') != ''", &[])?.is_some();
    c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES(?, ?)", [REQUIRE_TS, if in_use { "0" } else { "1" }])?;
    Ok(())
}

/// Prüft `X-LR-Signature` (HMAC-SHA256 über `<X-LR-Timestamp>.<Body>`, ±300 s). Ohne Zeitstempel zählt nur der Body –
/// das ist nur erlaubt, wenn die Zeitstempel-Pflicht ausgeschaltet ist.
pub(super) fn verify_webhook(secret: &str, headers: &axum::http::HeaderMap, body: &[u8], now: f64) -> Result<(), &'static str> {
    let hdr = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).map(str::trim).unwrap_or("");
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else { return Err("Webhook-Secret ungültig") };
    let ts_raw = hdr("x-lr-timestamp");
    if ts_raw.is_empty() {
        if db::get_setting(REQUIRE_TS) != "0" {
            return Err("X-LR-Timestamp fehlt (Signatur über \"<timestamp>.<body>\")");
        }
    } else {
        if !ts_raw.parse::<f64>().is_ok_and(|ts| ts.is_finite() && (now - ts).abs() <= 300.0) {
            return Err("X-LR-Timestamp ungültig oder abgelaufen (±300 s)");
        }
        mac.update(ts_raw.as_bytes());
        mac.update(b".");
    }
    mac.update(body);
    let expected = hex::encode(mac.finalize().into_bytes());
    let sig = hdr("x-lr-signature");
    let provided = sig.strip_prefix("sha256=").unwrap_or(sig).to_ascii_lowercase();
    if security::compare_digest(expected.as_bytes(), provided.as_bytes()) { Ok(()) } else { Err("Ungültige Signatur") }
}

/// POST /api/v1/webhooks/payment — generischer HMAC-signierter Top-Up-Webhook mit Idempotenz.
pub async fn payment_webhook(req: Request) -> Response {
    let secret = security::try_decrypt(Some(&db::get_setting("payment_webhook_secret_enc")))
        .inspect_err(|e| tracing::error!("Payment-Webhook-Secret: {e}"))
        .unwrap_or_default();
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
    let raw = match axum::body::to_bytes(body, 128 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let now = db::now();
    if let Err(why) = verify_webhook(&secret, &parts.headers, &raw, now) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": {"message": why}}))).into_response();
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
             ON CONFLICT(user_id, month) DO UPDATE SET amount = amount + excluded.amount, note = excluded.note",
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
