//! Routen: LDAP-Anmeldung, Verknüpfen und „Jetzt abgleichen“ (Admin).
use axum::Router;
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::json;

use super::client::{self, AuthErr};
use super::{Cfg, sync};
use crate::db::{self, RowExt};
use crate::ext::idp::{self, Idp};
use crate::ext::org::provision::{apply_login, resolve_login};
use crate::ext::org::{Purpose, provision};
use crate::pages::Form;
use crate::state::AppState;
use crate::ui::{self, ReqInfo, client_ip, go, hit, need_user, quote, safe_next, throttled};

pub const GENERIC_ERR: &str = "Benutzername oder Passwort falsch";

fn ldap_idp(slug: &str) -> Option<Idp> {
    idp::by_slug(slug).filter(|i| i.kind == "ldap" && i.enabled)
}

fn throttle_buckets(ip: &str, slug: &str, user: &str) -> (String, String, String) {
    let net = crate::ui::session::rate_key_ip(ip);
    let ul = user.to_lowercase();
    (format!("ldap:{net}"), format!("ldap:{net}:{slug}:{ul}"), format!("ldap:user:{slug}:{ul}"))
}

fn throttled_now(ip: &str, slug: &str, user: &str) -> bool {
    let (a, b, c) = throttle_buckets(ip, slug, user);
    throttled(&a, 20, 900.0) || throttled(&b, 8, 900.0) || throttled(&c, 30, 900.0)
}

fn throttle_hit(ip: &str, slug: &str, user: &str) {
    let (a, b, c) = throttle_buckets(ip, slug, user);
    hit(&a);
    hit(&b);
    hit(&c);
}

/// Benutzername: 1–256 Zeichen, keine Steuerzeichen.
fn valid_username(u: &str) -> bool {
    let u = u.trim();
    !u.is_empty() && u.chars().count() <= 256 && !u.chars().any(|c| c.is_control())
}

fn audit_fail(idp: &Idp, username: &str, err: &AuthErr) {
    db::audit(
        "ldap_login_fail",
        json!({"idp": idp.id, "reason": err.reason(), "user": username.chars().take(80).collect::<String>()}),
        None,
    );
    if let Some(msg) = err.server_msg() {
        tracing::warn!("LDAP idp {} ({}): {msg}", idp.id, idp.slug);
    }
}

/// POST /auth/ldap/{slug} – Formulardaten: username, password, next.
pub async fn login(req: ReqInfo, Path(slug): Path<String>, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let next = f.get("next").unwrap_or("/").to_string();
    let next_q = quote(&safe_next(Some(&next)));
    let login_url = format!("/login?next={next_q}");
    let Some(idp) = ldap_idp(&slug) else {
        return go(&login_url, None, Some(GENERIC_ERR));
    };
    let ip = client_ip(&req);
    let username = f.s("username").trim().to_string();
    let password = f.s("password").to_string();
    if throttled_now(&ip, &slug, &username) {
        return go(&login_url, None, Some("Zu viele Fehlversuche – 15 Minuten warten"));
    }
    if !valid_username(&username) || password.is_empty() || password.len() > crate::security::MAX_PW_BYTES {
        throttle_hit(&ip, &slug, &username);
        db::audit("ldap_login_fail", json!({"idp": idp.id, "reason": "invalid_input"}), None);
        return go(&login_url, None, Some(GENERIC_ERR));
    }
    let cfg = Cfg::from_idp(&idp);
    match client::authenticate(&cfg, &idp.secret(), &username, &password).await {
        Err(e) => {
            throttle_hit(&ip, &slug, &username);
            audit_fail(&idp, &username, &e);
            go(&login_url, None, Some(GENERIC_ERR))
        }
        Ok(ext) => match resolve_login(&idp, &ext, Purpose::Login) {
            Err(msg) => go(&login_url, None, Some(&msg)),
            Ok(resolved) => {
                let dest = safe_next(Some(&next));
                if resolved.is_new {
                    match apply_login(&idp, &ext, &resolved) {
                        Ok(user) => crate::pages::set_session(ui::redirect(&dest, StatusCode::SEE_OTHER), &user),
                        Err(msg) => go(&login_url, None, Some(&msg)),
                    }
                } else {
                    let user_row = match db::q1("SELECT * FROM users WHERE id=?", &[&resolved.uid]) {
                        Some(u) => u,
                        None => return go(&login_url, None, Some("Account nicht gefunden")),
                    };
                    if let Some(ch) = crate::ext::security_ext::totp_handlers::maybe_challenge_sync(&req, &user_row, &dest, Some((idp.id, ext.clone()))) {
                        return ch;
                    }
                    match apply_login(&idp, &ext, &resolved) {
                        Ok(user) => crate::pages::set_session(ui::redirect(&dest, StatusCode::SEE_OTHER), &user),
                        Err(msg) => go(&login_url, None, Some(&msg)),
                    }
                }
            }
        },
    }
}

/// POST /auth/ldap/{slug}/link – eingeloggt (CSRF), Formulardaten: csrf, username, password.
pub async fn link(req: ReqInfo, Path(slug): Path<String>, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (user, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let uid = user.i64("id");
    let Some(idp) = ldap_idp(&slug) else {
        return go("/settings/account", None, Some(GENERIC_ERR));
    };
    let ip = client_ip(&req);
    let username = f.s("username").trim().to_string();
    let password = f.s("password").to_string();
    if throttled_now(&ip, &slug, &username) {
        return go("/settings/account", None, Some("Zu viele Fehlversuche – 15 Minuten warten"));
    }
    if !valid_username(&username) || password.is_empty() || password.len() > crate::security::MAX_PW_BYTES {
        throttle_hit(&ip, &slug, &username);
        return go("/settings/account", None, Some(GENERIC_ERR));
    }
    let cfg = Cfg::from_idp(&idp);
    match client::authenticate(&cfg, &idp.secret(), &username, &password).await {
        Err(e) => {
            throttle_hit(&ip, &slug, &username);
            audit_fail(&idp, &username, &e);
            go("/settings/account", None, Some(GENERIC_ERR))
        }
        Ok(ext) => match provision(&idp, &ext, Purpose::Link(uid)) {
            Err(msg) => go("/settings/account", None, Some(&msg)),
            Ok(_) => go("/settings/account", Some("Verknüpft"), None),
        },
    }
}

/// POST /admin/idp/{id}/ldap-sync – Admin + CSRF: Abgleich sofort ausführen.
pub async fn sync_now(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (admin, _) = match need_user(&req, true, f.get("csrf")) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(idp) = idp::by_id(id).filter(|i| i.kind == "ldap") else {
        return (StatusCode::NOT_FOUND, "Anbieter nicht gefunden.").into_response();
    };
    let back = format!("/admin/idp/{id}");
    if idp.cfg_str("bind_dn").trim().is_empty() {
        return go(&back, None, Some("Abgleich braucht einen Bind-Benutzer (bind_dn)"));
    }
    let st = sync::sync_one(&idp).await;
    db::audit("ldap_sync_now", json!({"idp": idp.id, "n": st.n, "deact": st.deact, "err": st.err}), Some(admin.i64("id")));
    if st.err.is_empty() {
        go(&back, Some(&format!("Abgleich fertig: {} geprüft, {} gesperrt", st.n, st.deact)), None)
    } else {
        go(&back, None, Some(&format!("Abgleich fehlgeschlagen: {}", st.err)))
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/ldap/{slug}", post(login))
        .route("/auth/ldap/{slug}/link", post(link))
        .route("/admin/idp/{id}/ldap-sync", post(sync_now))
}
