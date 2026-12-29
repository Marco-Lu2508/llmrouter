//! Registrierung / Login / Logout (pages.py: signup_form … logout).
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::Response;
use rusqlite::params;
use serde_json::json;

use super::{Form, ctx_of, delete_session, has_admin, set_session, unprocessable};
use crate::db::{self, RowExt};
use crate::security::{DUMMY_HASH, hash_password_async, verify_password_async};
use crate::ui::{self, ReqInfo, client_ip, current, email_ok, go, hit, need_user, quote, redirect, safe_next, throttled};

/// GET /signup
pub async fn signup_form(req: ReqInfo) -> Response {
    let first = !has_admin();
    if !first && db::get_setting("registration_open") != "1" {
        return ui::render(&req, "auth.html", None, None, 200, ctx_of(vec![("mode", json!("closed"))]));
    }
    ui::render(&req, "auth.html", None, None, 200, ctx_of(vec![("mode", json!("signup")), ("first", json!(first))]))
}

enum Outcome {
    Closed,
    Taken,
    Created(i64),
}

/// `pages.signup(request, email, password, password2, name)` – vom ext-Gate (teams) nach seinen Prüfungen aufgerufen.
pub async fn signup(req: &ReqInfo, f: &Form) -> Response {
    // Geschlossene Registrierung SOFORT prüfen (noch vor Feldvalidierung & Argon2id-Hashing!).
    if has_admin() && db::get_setting("registration_open") != "1" {
        return go("/signup", None, Some("Registrierung ist geschlossen"));
    }
    let (Some(email), Some(password), Some(password2)) = (f.get("email"), f.get("password"), f.get("password2")) else {
        let miss = ["email", "password", "password2"].into_iter().find(|k| f.get(k).is_none()).unwrap_or("email");
        return unprocessable(miss);
    };
    let name = f.s("name").to_string();
    let ip = crate::ui::session::rate_key_ip(&client_ip(req));
    if throttled(&format!("signup:{ip}"), 8, 3600.0) {
        return go("/signup", None, Some("Zu viele Registrierungen von dieser IP – später nochmal"));
    }
    let email = email.trim().to_lowercase();
    if !email_ok(&email) {
        return go("/signup", None, Some("Ungültige E-Mail-Adresse"));
    }
    if let Some(why) = crate::ui::session::password_problem(password, &email) {
        return go("/signup", None, Some(&why));
    }
    if password != password2 {
        return go("/signup", None, Some("Passwörter stimmen nicht überein"));
    }
    let pw_hash = match hash_password_async(password.to_string()).await {
        Ok(h) => h,
        Err(m) => return go("/signup", None, Some(m)),
    };
    let nm: String = {
        let t: String = name.trim().chars().take(80).collect();
        if t.is_empty() { email.split('@').next().unwrap_or("").to_string() } else { t }
    };
    let em = email.clone();
    // Atomar: der erste Account wird Admin, auch bei gleichzeitigen Registrierungen
    let res = db::blocking(move || {
        db::tx(|c| {
            let first = db::q1_on(c, "SELECT 1 FROM users WHERE role='admin' LIMIT 1", &[])?.is_none();
            if !first && db::get_setting("registration_open") != "1" {
                return Ok(Outcome::Closed);
            }
            if db::q1_on(c, "SELECT 1 FROM users WHERE email=?", params![em])?.is_some() {
                return Ok(Outcome::Taken);
            }
            let now = db::now();
            let role = if first { "admin" } else { "user" };
            let uid = db::ex_on(
                c,
                "INSERT INTO users(email, pw_hash, name, role, created_at, last_login_at) VALUES(?,?,?,?,?,?)",
                params![em, pw_hash, nm, role, now, now],
            )?;
            Ok(Outcome::Created(uid))
        })
    })
    .await;
    let uid = match res {
        Ok(Outcome::Created(id)) => id,
        Ok(Outcome::Closed) => return go("/signup", None, Some("Registrierung ist geschlossen")),
        Ok(Outcome::Taken) => return go("/signup", None, Some("Diese E-Mail ist schon registriert")),
        Err(e) => {
            tracing::error!("signup: {e}");
            return crate::web::http_error_response(req, 500, "Internal Server Error");
        }
    };
    hit(&format!("signup:{ip}"));
    let Some(u) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return crate::web::http_error_response(req, 500, "Internal Server Error");
    };
    db::audit("signup", json!({"email": email, "role": u.str("role")}), Some(uid));
    let dest = if u.str("role") == "admin" {
        "/admin?msg=Willkommen%20Admin%21%20Trag%20jetzt%20deine%20Provider-Keys%20ein."
    } else {
        "/settings/keys?msg=Account%20erstellt"
    };
    set_session(redirect(dest, StatusCode::SEE_OTHER), &u)
}

/// GET /login
pub async fn login_form(req: ReqInfo) -> Response {
    if !has_admin() {
        return go("/signup", None, None);
    }
    let next = req.query_param("next").unwrap_or("/").to_string();
    if current(&req).is_some() {
        return go(&safe_next(Some(&next)), None, None);
    }
    ui::render(&req, "auth.html", None, None, 200, ctx_of(vec![("mode", json!("login")), ("next", json!(safe_next(Some(&next))))]))
}

/// `pages.login(request, email, password, next)` – vom ext-Gate (teams) aufgerufen.
pub async fn login(req: &ReqInfo, f: &Form) -> Response {
    let (Some(email), Some(password)) = (f.get("email"), f.get("password")) else {
        return unprocessable(if f.get("email").is_none() { "email" } else { "password" });
    };
    let next = f.get("next").unwrap_or("/").to_string();
    let ip = crate::ui::session::rate_key_ip(&client_ip(req));
    let email = email.trim().to_lowercase();
    // Drossel pro IP und pro (IP, E-Mail) – eine fremde IP kann so den Admin nicht aussperren
    if throttled(&format!("login:{ip}"), 20, 900.0) || throttled(&format!("login:{ip}:{email}"), 8, 900.0) {
        return go("/login", None, Some("Zu viele Fehlversuche – 15 Minuten warten"));
    }
    if throttled(&format!("login:mail:{email}"), 60, 900.0) {
        return go("/login", None, Some("Zu viele Fehlversuche für diesen Account – später nochmal"));
    }
    let u = db::q1("SELECT * FROM users WHERE email=?", &[&email]);
    // Accounts ohne Passwort-Hash (z. B. IdP-Konten mit „sso$…“) → gegen DUMMY_HASH prüfen (gleiche Laufzeit, immer falsch).
    // Bei Alt-scrypt$-Hashes zusätzlich DUMMY_HASH gegenrechnen, damit kein Timing-Orakel entsteht.
    let stored = u.as_ref().map(|u| {
        let h = u.str("pw_hash");
        if crate::security::has_password_hash(h) { h.to_string() } else { DUMMY_HASH.clone() }
    }).unwrap_or_else(|| DUMMY_HASH.clone());
    let is_legacy = stored.starts_with("scrypt$");
    let pw_ok = password.chars().count() <= 256 && verify_password_async(password.to_string(), Some(stored)).await;
    if is_legacy && !pw_ok {
        let _ = verify_password_async(password.to_string(), Some(DUMMY_HASH.clone())).await;
    }
    let ok = pw_ok;
    let Some(mut u) = u.filter(|_| ok) else {
        hit(&format!("login:{ip}"));
        hit(&format!("login:{ip}:{email}"));
        hit(&format!("login:mail:{email}"));
        return go(&format!("/login?next={}", quote(&safe_next(Some(&next)))), None, Some("E-Mail oder Passwort falsch"));
    };
    if !u.bool("active") {
        return go("/login", None, Some("Account gesperrt – melde dich beim Admin"));
    }
    // Transparentes Upgrade alter scrypt$-Hashes auf Argon2id beim erfolgreichen Login.
    if crate::security::needs_password_rehash(u.str("pw_hash"))
        && let Ok(new_h) = hash_password_async(password.to_string()).await
    {
        db::ex("UPDATE users SET pw_hash=? WHERE id=?", &[&new_h, &u.i64("id")]);
        if let Some(fresh) = db::q1("SELECT * FROM users WHERE id=?", &[&u.i64("id")]) {
            u = fresh;
        }
    }
    db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&db::now(), &u.i64("id")]);
    // feat-security: Bei aktiver 2FA keine volle Session setzen, sondern Pending-Cookie + Challenge.
    // (SSO/OIDC/LDAP laufen nicht über diesen Passwort-Login und bleiben unberührt.)
    if let Some(challenge) = crate::ext::security_ext::totp_handlers::maybe_challenge(req, &u, &next) {
        return challenge;
    }
    set_session(redirect(&safe_next(Some(&next)), StatusCode::SEE_OTHER), &u)
}

/// POST /logout
pub async fn logout(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    match need_user(&req, false, f.get("csrf")) {
        Err(resp) => {
            if current(&req).is_some() {
                return resp; // eingeloggt, aber kein gültiges CSRF-Token → kein Logout per Fremdseite
            }
        }
        Ok((u, s)) => {
            if f.get("all").is_some_and(|v| !v.is_empty()) {
                // „Überall abmelden“: Epoche hochzählen → alle bestehenden Session-Cookies ungültig
                db::ex("UPDATE users SET session_epoch=session_epoch+1 WHERE id=?", &[&u.i64("id")]);
            }
            // diese Session serverseitig widerrufen (ein kopiertes Cookie gilt danach nicht mehr)
            crate::ui::session::revoke(&s);
        }
    }
    delete_session(redirect("/", StatusCode::SEE_OTHER))
}
