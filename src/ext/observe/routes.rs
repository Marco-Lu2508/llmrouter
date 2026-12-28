//! HTTP-Routen für Monitoring: GET /metrics (Bearer-Token), GET /admin/observability/status.
//! Port von `metrics`-Route und `admin_status` aus observe.py.
use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::json;

use super::{admin, admin_target, prom, queue};
use crate::state::AppState;
use crate::ui::{ReqInfo, need_user};

fn text_plain(status: StatusCode, body: &'static str) -> Response {
    (status, [(header::CONTENT_TYPE, "text/plain")], body).into_response()
}

/// GET /metrics: 404 ohne Token, 401 bei falschem Bearer, sonst Prometheus-Text (0.0.4, no-store).
async fn metrics(req: ReqInfo) -> Response {
    if crate::db::get_setting("metrics_token").is_empty() {
        return text_plain(StatusCode::NOT_FOUND, "Not Found\n");
    }
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&req));
    let bucket = format!("metrics:{ip}");
    if crate::ui::throttled(&bucket, 20, 300.0) {
        return text_plain(StatusCode::TOO_MANY_REQUESTS, "Too Many Requests\n");
    }
    let auth = req.header("authorization").unwrap_or("");
    let tok = if auth.len() >= 7 && auth[..7].eq_ignore_ascii_case("bearer ") { auth[7..].trim() } else { "" };
    if !prom::token_ok(tok) {
        crate::ui::hit(&bucket);
        let mut r = text_plain(StatusCode::UNAUTHORIZED, "Unauthorized\n");
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer realm=\"metrics\""));
        return r;
    }
    let txt = tokio::task::spawn_blocking(prom::metrics_text).await.unwrap_or_else(|_| "metrics error\n".into());
    let mut r = (StatusCode::OK, txt).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// GET /admin/observability/status (nur Admin): Status je Ziel als JSON.
async fn admin_status(req: ReqInfo) -> Response {
    if let Err(e) = need_user(&req, true, None) {
        return e;
    }
    let targets = queue::status();
    axum::Json(json!({"targets": targets, "ts": crate::db::now()})).into_response()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/metrics", get(metrics))
        .route("/admin/observability", get(admin::admin_page))
        .route("/admin/observability/status", get(admin_status))
        .route("/admin/observability/grafana.json", get(admin::admin_grafana))
        .route("/admin/observability/token", post(admin::admin_token))
        .route("/admin/observability/target/{name}", post(admin_target::admin_target))
        .route("/admin/observability/test/{name}", post(admin_target::admin_test))
}
