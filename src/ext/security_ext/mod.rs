//! New-API-Security & Account-Features: TOTP-2FA + Backup-Codes, aktive Sessions-Verwaltung,
//! API-Key-IP-Allowlist und Redemption-Codes (Gutscheine).
//!
//! Router-Reihenfolge: Diese Routen liegen vor dem Proxy. Der `client_ip`-Layer (Request-Local)
//! wird hier gesetzt, damit `core::gate` die Client-IP für die Allowlist-Prüfung lesen kann —
//! `gate` selbst bekommt dadurch die IP über den Request-Kontext (Signatur bleibt rückwärtskompatibel).
pub mod ip;
pub mod pending_sync;
pub mod redeem;
pub mod sessions;
pub mod totp;
pub mod totp_handlers;
pub use pending_sync::SCHEMA as PENDING_SYNC_SCHEMA;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};

use crate::db::RowExt;
use crate::state::AppState;
use crate::ui::{self, ReqInfo};

/// `Form` wie in `crate::pages` (Mehrfachwerte bleiben erhalten).
pub use crate::pages::Form;

tokio::task_local! {
    /// Client-IP des aktuellen Requests (für `core::gate`-Allowlist-Prüfung und Sessions).
    pub static CLIENT_IP: String;
    /// Gekürzter User-Agent des aktuellen Requests (für `user_sessions`).
    pub static CLIENT_UA: String;
}

/// Aktuelle Client-IP aus dem Request-Kontext (`None` außerhalb eines Requests mit Layer).
pub fn current_ip() -> Option<String> {
    CLIENT_IP.try_with(|s| s.clone()).ok()
}

/// `f` mit der Client-IP vom Öffnen eines Stroms ausführen. Der Request-Kontext endet mit dem Handler; ohne ihn bliebe die
/// IP-Allowlist des Keys bei jeder späteren Prüfung unbeachtet.
pub fn with_ip<T>(ip: Option<&str>, f: impl FnOnce() -> T) -> T {
    match ip {
        Some(ip) => CLIENT_IP.sync_scope(ip.to_string(), f),
        None => f(),
    }
}

/// Aktueller User-Agent aus dem Request-Kontext (leer außerhalb eines Requests mit Layer).
pub fn current_ua() -> String {
    CLIENT_UA.try_with(|s| s.clone()).unwrap_or_default()
}

/// Globale Middleware (in `lib.rs` auf den gesamten Router gelegt): setzt Client-IP
/// (respektiert `LR_PROXY_SECRET` + `X-Real-IP`) und gekürzten User-Agent als Request-Local.
pub async fn client_ip_layer(req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let ip = ui::client_ip(&info);
    let ua: String = info.header("user-agent").unwrap_or("").chars().take(120).collect();
    CLIENT_IP
        .scope(ip, CLIENT_UA.scope(ua, next.run(Request::from_parts(parts, body))))
        .await
}

/// Zusätzliche Prüfung direkt an freigegebenen Eingängen: IP gegen die Allowlist des Keys.
/// Gibt `Some(403-Antwort)` zurück, wenn die IP nicht erlaubt ist. (Für Pfade, die `gate`
/// ohne Request-Kontext nutzen, z. B. Chat mit `ReqInfo`-Peer — dort ist die IP direkt bekannt.)
pub fn ip_deny(key: &crate::db::Row, client: &str) -> Option<Response> {
    let raw = key.opt_str("ip_allowlist").unwrap_or("");
    if raw.trim().is_empty() {
        return None;
    }
    if ip::allowed(client, raw) {
        return None;
    }
    Some(crate::proxy::err("openai", 403, "IP-Adresse nicht in der Allowlist dieses API-Keys", Some("ip_not_allowed")).into_response())
}

/// Alle Routen des Moduls (Account-2FA/Sessions, Login-Challenge, Redemption-Einlösung, Admin-Codes).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/account/2fa/start", post(totp_handlers::start_handler))
        .route("/settings/account/2fa/confirm", post(totp_handlers::confirm_handler))
        .route("/settings/account/2fa/disable", post(totp_handlers::disable_handler))
        .route("/settings/account/sessions/revoke-others", post(sessions::revoke_others_handler))
        .route("/settings/account/sessions/{jti}/revoke", post(sessions::revoke_handler))
        .route("/settings/credits/redeem", post(redeem::redeem_handler))
        .route("/admin/codes", post(redeem::codes_create))
        .route("/admin/codes/{id}/toggle", post(redeem::code_toggle))
        .route("/admin/codes/{id}/delete", post(redeem::code_delete))
        .route("/login/2fa", get(totp_handlers::login_2fa_form).post(totp_handlers::login_2fa))
}

/// Wird vom IP-Layer nicht abgedeckt (eigene kleine Route für 405-Sicherheit): nicht genutzt.
#[allow(dead_code)]
fn _unused(_: &Request) -> StatusCode {
    StatusCode::OK
}
