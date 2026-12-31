//! Passwort-Gate für POST /login und POST /signup (ersetzt das frühere Teams-Gate).
//! Ist Passwort-Login für Nicht-Admins aus, gibt es kein Passwort-Orakel: für alle Nicht-Admins und
//! unbekannte E-Mails dieselbe Meldung, ohne das Passwort zu prüfen – aber mit Dummy-scrypt (gleiche Laufzeit).
use axum::body::Bytes;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use serde_json::json;

use crate::db::{self, RowExt};
use crate::pages;
use crate::security::{DUMMY_HASH, verify_password_async};
use crate::state::AppState;
use crate::ui::{self, ReqInfo, go, safe_next, throttled};

fn gate_message() -> String {
    let labels: Vec<String> = super::list(true).iter().map(|i| i.label.clone()).collect();
    let who = if labels.is_empty() {
        "über die Identitätsanbieter".to_string()
    } else if labels.len() == 1 {
        format!("über „{}“", labels[0])
    } else {
        format!("über {} und weitere Anbieter", labels.iter().map(|l| format!("„{l}“")).collect::<Vec<_>>().join(", "))
    };
    format!("Anmeldung fehlgeschlagen. Mit Passwort melden sich nur Admins an – alle anderen {who}.")
}

fn form_missing(field: &str) -> Response {
    use axum::response::IntoResponse;
    (axum::http::StatusCode::UNPROCESSABLE_ENTITY, axum::Json(json!({"detail": "Field required", "field": field}))).into_response()
}

async fn dummy_check(password: &str) {
    // Gleiche Laufzeit wie eine echte Prüfung – kein Timing-Unterschied zwischen „richtig/falsch/unbekannt“.
    let pw = if password.len() > crate::security::MAX_PW_BYTES { "x".to_string() } else { password.to_string() };
    let _ = verify_password_async(pw, Some(DUMMY_HASH.clone())).await;
}

/// POST /login
async fn login_gate(req: ReqInfo, body: Bytes) -> Response {
    let f = pages::Form::parse(&body);
    let (Some(_email), Some(password)) = (f.get("email"), f.get("password")) else {
        return form_missing(if f.get("email").is_none() { "email" } else { "password" });
    };
    let email_norm = f.s("email").trim().to_lowercase();
    let next = safe_next(Some(f.get("next").unwrap_or("/")));

    if super::password_login_allowed() {
        return pages::login(&req, &f).await;
    }
    // Passwort-Login für Nicht-Admins aus.
    let ip = crate::ui::session::rate_key_ip(&ui::client_ip(&req));
    if throttled(&format!("login:{ip}"), 20, 900.0) || throttled(&format!("login:{ip}:{email_norm}"), 8, 900.0) {
        dummy_check(password).await;
        return go(&format!("/login?next={}", ui::quote(&next)), None, Some(&gate_message()));
    }
    let user = db::q1("SELECT * FROM users WHERE email=?", &[&email_norm]);
    let is_admin = user.as_ref().is_some_and(|u| u.str("role") == "admin" && u.bool("active"));
    if !is_admin {
        // Kein Orakel: Passwort wird NICHT geprüft, aber gleich lange gerechnet.
        dummy_check(password).await;
        ui::hit(&format!("login:{ip}"));
        ui::hit(&format!("login:{ip}:{email_norm}"));
        ui::hit(&format!("login:mail:{email_norm}"));
        return go(&format!("/login?next={}", ui::quote(&next)), None, Some(&gate_message()));
    }
    // Admin: normal prüfen (pages::login setzt Session oder meldet generisch).
    // Falsches Admin-Passwort muss dieselbe Meldung zeigen → Ergebnis umschreiben, wenn keine Session gesetzt wird.
    let resp = pages::login(&req, &f).await;
    let pending_name = crate::ext::security_ext::totp_handlers::PENDING_COOKIE;
    let pending_prefix = format!("{pending_name}=");
    let pending_host_prefix = format!("{}=", crate::config::cookie_name(pending_name));
    let sess_host_prefix = format!("{}=", crate::config::cookie_name(crate::config::COOKIE));
    let sets_session = resp.headers().get_all(axum::http::header::SET_COOKIE).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.starts_with("lr_s=")
                || s.starts_with(&sess_host_prefix)
                || s.starts_with(&pending_prefix)
                || s.starts_with(&pending_host_prefix)
        })
    });
    if sets_session {
        return resp;
    }
    // pages::login hat ggf. schon gedrosselt/gezählt – jetzt einheitliche Meldung.
    go(&format!("/login?next={}", ui::quote(&next)), None, Some(&gate_message()))
}

/// POST /signup: bei abgeschaltetem Passwort-Login nur der allererste Account (Admin-Bootstrap).
async fn signup_gate(req: ReqInfo, body: Bytes) -> Response {
    let f = pages::Form::parse(&body);
    if f.get("email").is_none() || f.get("password").is_none() || f.get("password2").is_none() {
        let miss = ["email", "password", "password2"].into_iter().find(|k| f.get(k).is_none()).unwrap_or("email");
        return form_missing(miss);
    }
    if !super::password_login_allowed() && pages::has_admin() {
        let labels: Vec<String> = super::list(true).iter().map(|i| format!("„{}“", i.label)).collect();
        let who = if labels.is_empty() { "über die Identitätsanbieter".to_string() } else { format!("über {}", labels.join(", ")) };
        let msg = format!("Registrierung über Passwort ist abgeschaltet – bitte {who} anmelden bzw. den Admin um einen Account bitten.");
        return go("/signup", None, Some(&msg));
    }
    pages::signup(&req, &f).await
}

pub fn router() -> Router<AppState> {
    Router::new().route("/login", post(login_gate)).route("/signup", post(signup_gate))
}
