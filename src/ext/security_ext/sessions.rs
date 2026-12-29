//! Aktive Sessions: Registrierung je Login (JTI aus dem Session-Cookie), Anzeige und Widerruf.
//!
//! Das Session-Cookie (`security::make_session`) enthält eine zufällige `csrf`-Kennung — sie dient als
//! JTI (SHA-256 davon wird nur als Kennung gespeichert, nie der rohe Wert). Beim Prüfen einer Session
//! (`ui::session::current`) wird zusätzlich `revoked_at` aus `user_sessions` geprüft, sodass ein
//! einzelner Widerruf sofort greift (neben dem bestehenden `session_revoked`-Mechanismus beim Logout).
use std::net::SocketAddr;

use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::Response;
use rusqlite::ToSql;
use serde_json::json;

use crate::db::{self, Row, RowExt};
use crate::security::Session;
use crate::ui::{self, ReqInfo, client_ip};

/// JTI einer Session ableiten (Hash der CSRF-Kennung — dieselbe Ableitung wie bei `session_revoked`).
pub fn jti_of(s: &Session) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(s.csrf.as_bytes()))
}

fn ua_short(req: &ReqInfo) -> String {
    req.header("user-agent").unwrap_or("").chars().take(120).collect::<String>()
}

/// Neue Session registrieren (bei `set_session`). Bestehende Zeile (gleiche JTI) bleibt unberührt.
pub fn register(user_id: i64, jti: &str, ip: &str, ua: &str) {
    let now = db::now();
    db::ex(
        "INSERT OR IGNORE INTO user_sessions(jti, user_id, ip, user_agent, created_at, last_seen_at) VALUES(?,?,?,?,?,?)",
        &[&jti, &user_id, &ip, &ua, &now, &now],
    );
}

/// `last_seen_at` der Session auffrischen (aufgerufen beim Prüfen — gebremst über `last_seen_at` selbst).
pub fn touch(jti: &str) {
    db::ex("UPDATE user_sessions SET last_seen_at=? WHERE jti=? AND last_seen_at < ?", &[&db::now(), &jti, &(db::now() - 60.0)]);
}

/// Ist diese Session widerrufen? Fehlende Zeile = nicht registriert (Alt-Cookies vor dieser Funktion) → erlaubt.
pub fn is_revoked(jti: &str) -> bool {
    db::q1("SELECT revoked_at FROM user_sessions WHERE jti=?", &[&jti])
        .is_some_and(|r| r.opt_f64("revoked_at").is_some())
}

/// Aktive (nicht widerrufene) Sessions eines Nutzers, neueste zuerst.
pub fn active_for(user_id: i64) -> Vec<Row> {
    db::q("SELECT * FROM user_sessions WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at DESC, jti DESC", &[&user_id])
}

/// Eigene Session widerrufen (nur wenn `jti` zu `user_id` gehört). `false` = nicht gefunden.
pub fn revoke_own(user_id: i64, jti: &str) -> bool {
    db::ex_count("UPDATE user_sessions SET revoked_at=? WHERE jti=? AND user_id=? AND revoked_at IS NULL", &[&db::now(), &jti, &user_id]) > 0
}

/// Alle anderen Sessions des Nutzers widerrufen (die eigene `except_jti` bleibt aktiv).
pub fn revoke_others(user_id: i64, except_jti: &str) -> usize {
    db::ex_count(
        "UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND jti!=? AND revoked_at IS NULL",
        &[&db::now(), &user_id, &except_jti],
    )
}

/// Alle Sessions des Nutzers beenden. Die Epoche entwertet jedes Cookie – auch solche ohne Zeile in `user_sessions`.
pub fn revoke_all(user_id: i64) {
    db::ex("UPDATE users SET session_epoch=session_epoch+1 WHERE id=?", &[&user_id]);
    db::ex("UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", &[&db::now(), &user_id]);
}

/// Anzeige-Name für ein Gerät aus User-Agent ableiten (grob: Browser + OS).
pub fn device_label(ua: &str) -> String {
    let u = ua.to_lowercase();
    let browser = if u.contains("edg/") {
        "Edge"
    } else if u.contains("firefox") {
        "Firefox"
    } else if u.contains("chrome") && !u.contains("chromium") {
        "Chrome"
    } else if u.contains("safari") {
        "Safari"
    } else if u.contains("curl") {
        "curl"
    } else if ua.is_empty() {
        ""
    } else {
        "Browser"
    };
    let os = if u.contains("windows") {
        "Windows"
    } else if u.contains("android") {
        "Android"
    } else if u.contains("iphone") || u.contains("ipad") {
        "iOS"
    } else if u.contains("macintosh") || u.contains("mac os") {
        "macOS"
    } else if u.contains("linux") {
        "Linux"
    } else {
        ""
    };
    match (browser.is_empty(), os.is_empty()) {
        (true, true) => "Unbekannt".into(),
        (false, true) => browser.into(),
        (true, false) => os.into(),
        _ => format!("{browser} · {os}"),
    }
}

// --- HTTP-Handler (unter /settings/account) -------------------------------------------------------------------------------------------

/// POST /settings/account/sessions/{jti}/revoke – nur eigene Sessions.
pub async fn revoke_handler(req: ReqInfo, Path(jti): Path<String>, body: axum::body::Bytes) -> Response {
    let f = super::Form::parse(&body);
    let (u, _s) = match ui::need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    if !revoke_own(uid, &jti) {
        return ui::session::html_response("Session nicht gefunden.", StatusCode::NOT_FOUND);
    }
    db::audit("session_revoke", json!({"jti_hint": &jti[..8.min(jti.len())]}), Some(uid));
    ui::go("/settings/account", Some("Sitzung widerrufen"), None)
}

/// POST /settings/account/sessions/revoke-others – alle anderen abmelden.
pub async fn revoke_others_handler(req: ReqInfo, body: axum::body::Bytes) -> Response {
    let f = super::Form::parse(&body);
    let (u, s) = match ui::need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    let n = revoke_others(uid, &jti_of(&s));
    db::audit("session_revoke_others", json!({"count": n}), Some(uid));
    let msg = if n == 0 { "Keine anderen Sitzungen aktiv".to_string() } else { format!("{n} andere Sitzung(en) abgemeldet") };
    ui::go("/settings/account", Some(&msg), None)
}

/// Context-Daten für die Account-Seite (aktive Sessions inkl. „Aktuelle Sitzung“-Markierung).
pub fn ctx_sessions(req: &ReqInfo, uid: i64, current: &Session) -> Vec<serde_json::Value> {
    let mine = jti_of(current);
    active_for(uid)
        .into_iter()
        .map(|r| {
            let jti = r.str("jti").to_string();
            json!({
                "jti": jti,
                "ip": r.opt_str("ip").unwrap_or("").to_string(),
                "user_agent": r.opt_str("user_agent").unwrap_or("").to_string(),
                "device": device_label(r.opt_str("user_agent").unwrap_or("")),
                "created_at": r.f64("created_at"),
                "last_seen_at": r.f64("last_seen_at"),
                "is_current": jti == mine,
                "is_current_ip": r.opt_str("ip").unwrap_or("") == client_ip(req),
            })
        })
        .collect()
}

// Re-Exports für die Auth-Integration (IP/UA aus beliebigen Request-Formen).
pub fn ip_of(req: &ReqInfo) -> String {
    client_ip(req)
}

pub fn ua_of(req: &ReqInfo) -> String {
    ua_short(req)
}

/// Peer-IP aus einer `Request`-Parts-Form (für Pfade ohne `ReqInfo`, z. B. `set_session`).
/// `X-Real-IP` wird hier NICHT gelesen: ohne Nachweis der eigenen Proxy-Kette (siehe
/// `ui::session::via_proxy`) ließe sich die IP per Header einfach fälschen.
pub fn ip_of_parts(parts: &axum::http::request::Parts) -> String {
    if let Some(ci) = parts.extensions.get::<axum::extract::ConnectInfo<SocketAddr>>() {
        return ci.0.ip().to_string();
    }
    "?".into()
}

pub fn ua_of_parts(parts: &axum::http::request::Parts) -> String {
    parts.headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(120).collect()
}

#[allow(dead_code)]
fn _params_neutral(_: &dyn ToSql) {}
#[allow(dead_code)]
fn _req_neutral(_: &Request) {}
