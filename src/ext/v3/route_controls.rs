//! Public & Private Route Controls (z. B. `/admin` nur aus internen Netzen).

use std::net::IpAddr;

use crate::db;

/// Prüft, ob eine IP ein privates/lokales/WireGuard-Netz ist (entpackt IPv4-mapped IPv6).
pub fn is_private_ip(ip_s: &str) -> bool {
    let Ok(ip) = ip_s.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            } else {
                v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00
            }
        }
    }
}

fn is_admin_path(path: &str) -> bool {
    path.starts_with("/admin")
        || path.starts_with("/api/v1/admin")
        || path.starts_with("/docs/admin")
        || path.starts_with("/api/agents")
        || path.starts_with("/internal/")
        || path.starts_with("/metrics")
        || path.starts_with("/scim/")
        || path.starts_with("/passthrough/")
}

/// Globale Middleware für `admin_private_only=1` (läuft nach `client_ip_layer`).
pub async fn route_control_layer(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let path = req.uri().path();
    if is_admin_path(path) && !allowed(path, crate::ext::security_ext::current_ip().as_deref().unwrap_or("")) {
        return axum::response::IntoResponse::into_response((
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": {"message": "Admin-Zugriff nur aus internem Netz erlaubt"}})),
        ));
    }
    next.run(req).await
}

/// Prüft, ob `path` für `client_ip` nach `admin_private_only`-Einstellung erreichbar ist.
pub fn allowed(path: &str, client_ip: &str) -> bool {
    if is_admin_path(path) && db::get_setting("admin_private_only") == "1" {
        return is_private_ip(client_ip);
    }
    true
}
