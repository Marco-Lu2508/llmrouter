//! Multi-Node-Cluster-Sync (`POST /internal/cluster/sync`).
//!
//! HMAC-SHA256-signierter Peer-Invalidierungs-Endpunkt mit Replay-Schutz (±60 s Timestamp-Fenster)
//! für Active-Active-Deployments (Cache-Invalidierung, Loop-Breaker-Reset, Provider-Health).

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::{db, security};

type HmacSha256 = Hmac<Sha256>;

/// Verifiziert HMAC + Zeitfenster (±60 s gegen Replay).
pub fn verify_sync(secret: &str, ts_hdr: &str, sig_hdr: &str, body: &[u8], now: f64) -> bool {
    let Ok(ts) = ts_hdr.trim().parse::<f64>() else { return false };
    if !ts.is_finite() || (now - ts).abs() > 60.0 {
        return false;
    }
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else { return false };
    mac.update(ts_hdr.trim().as_bytes());
    mac.update(b".");
    mac.update(body);
    let expected = hex::encode(mac.finalize().into_bytes());
    let provided = sig_hdr.trim().strip_prefix("sha256=").unwrap_or(sig_hdr.trim());
    security::compare_digest(expected.as_bytes(), provided.as_bytes())
}

static SEEN_NONCES: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, f64>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));

/// POST /internal/cluster/sync
pub async fn sync_handler(req: Request) -> Response {
    let secret = security::decrypt(Some(&db::get_setting("cluster_sync_secret_enc")));
    if secret.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "cluster sync disabled"}))).into_response();
    }
    let (parts, body) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&info));
    let bucket = format!("cluster:{ip}");
    if crate::ui::throttled(&bucket, 30, 60.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let ts_hdr = parts.headers.get("x-lr-sync-ts").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let sig_hdr = parts.headers.get("x-lr-sync-sig").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let raw = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let now = db::now();
    if !verify_sync(&secret, &ts_hdr, &sig_hdr, &raw, now) {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid sync signature"}))).into_response();
    }
    // Replay-Schutz innerhalb des ±60-s-Fensters über **normalisierten** HMAC-Hex + Timestamp!
    let norm_sig = sig_hdr.trim().strip_prefix("sha256=").unwrap_or(sig_hdr.trim()).to_ascii_lowercase();
    let nonce_key = format!("{}:{norm_sig}", ts_hdr.trim());
    {
        let mut seen = SEEN_NONCES.lock();
        seen.retain(|_, exp| *exp > now);
        if seen.contains_key(&nonce_key) {
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "replay detected"}))).into_response();
        }
        if seen.len() >= 10_000
            && let Some(oldest) = seen.iter().min_by(|a, b| a.1.total_cmp(b.1)).map(|(k, _)| k.clone())
        {
            seen.remove(&oldest);
        }
        seen.insert(nonce_key, now + 120.0);
    }
    let v: Value = match serde_json::from_slice::<Value>(&raw) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid json"}))).into_response(),
    };
    let kind = v.get("event").and_then(Value::as_str).unwrap_or("");
    match kind {
        "cache_clear" => {
            crate::web::pagecache::clear();
            db::bump(true);
        }
        "loop_reset" => {
            if let Some(kid) = v.get("key_id").and_then(Value::as_i64) {
                super::loop_breaker::reset_key(kid);
            }
        }
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "unknown sync event"}))).into_response(),
    }
    (StatusCode::OK, Json(json!({"ok": true, "event": kind}))).into_response()
}
