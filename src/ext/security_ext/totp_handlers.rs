//! TOTP-2FA unter `/settings/account` + Login-Challenge (`/login/2fa`).
//!
//! Aktivierung: `POST …/2fa/start` erzeugt ein Secret (verschlüsselt gespeichert, `enabled=0`),
//! `POST …/2fa/confirm` prüft den ersten Code, aktiviert und zeigt einmalig 8 Backup-Codes.
//! Deaktivieren (`…/2fa/disable`) braucht Passwort + TOTP- oder Backup-Code.
//! Login: Passwort-Login setzt bei aktiver 2FA nur ein signiertes Pending-Cookie (5 min, HttpOnly);
//! erst ein gültiger Code auf `/login/2fa` setzt die volle Session. SSO/OIDC/LDAP bleiben unberührt
//! (dort macht der IdP die 2FA).
use axum::body::Bytes;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use sha2::Sha256;

use super::Form;
use super::totp;
use crate::db::{self, Row, RowExt};
use crate::security;
use crate::ui::{self, ReqInfo, client_ip, go, hit, need_user, redirect, safe_next, throttled};

pub const PENDING_COOKIE: &str = "lr-2fa";
/// Gültigkeit des Pending-2FA-Cookies in Sekunden (5 Minuten).
const PENDING_TTL: i64 = 300;

// --- Pending-Cookie (signiert, kurzlebig) ----------------------------------------------------------------------------------------------

fn sign_pending(uid: i64, nxt: &str) -> String {
    let exp = db::now() as i64 + PENDING_TTL;
    let payload = format!("2fa|{uid}|{exp}|{nxt}");
    // hash_key liefert Hex (64 Zeichen) — als Schlüsselbytes direkt verwenden (deterministisch, geheim aus config-Secret abgeleitet)
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(security::hash_key("lr-2fa-pending").as_bytes()).expect("HMAC");
    m.update(payload.as_bytes());
    format!("{payload}.{}", hex::encode(m.finalize().into_bytes()))
}

fn read_pending(req: &ReqInfo) -> Option<(i64, String)> {
    let tok = req.cookie(PENDING_COOKIE)?;
    let (payload, sig) = tok.rsplit_once('.')?;
    let want = {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(crate::security::hash_key("lr-2fa-pending").as_bytes()).expect("HMAC");
        m.update(payload.as_bytes());
        hex::encode(m.finalize().into_bytes())
    };
    if !security::compare_digest(sig.as_bytes(), want.as_bytes()) {
        return None;
    }
    let mut parts = payload.splitn(4, '|');
    let _kind = parts.next()?;
    let uid: i64 = parts.next()?.trim().parse().ok()?;
    let exp: i64 = parts.next()?.trim().parse().ok()?;
    if (exp as f64) < db::now() {
        return None;
    }
    let nxt = parts.next().unwrap_or("/").to_string();
    Some((uid, nxt))
}

fn set_pending_cookie(mut resp: Response, uid: i64, nxt: &str) -> Response {
    let tok = sign_pending(uid, nxt);
    let secure = if ui::secure_cookies() { "; Secure" } else { "" };
    let c = format!("{PENDING_COOKIE}={tok}; HttpOnly; Max-Age={PENDING_TTL}; Path=/; SameSite=lax{secure}");
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

fn clear_pending_cookie(mut resp: Response) -> Response {
    let secure = if ui::secure_cookies() { "; Secure" } else { "" };
    let c = format!("{PENDING_COOKIE}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; Path=/; SameSite=lax{secure}");
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

/// Häufige Fehlversuche auf der Challenge drosseln (`2fa:<uid>:<ip>`).
fn challenge_throttled(req: &ReqInfo, uid: i64) -> bool {
    throttled(&format!("2fa:{}:{}", uid, client_ip(req)), 10, 900.0)
}

fn challenge_hit(req: &ReqInfo, uid: i64) {
    hit(&format!("2fa:{}:{}", uid, client_ip(req)));
}

/// Ist für `uid` die 2FA aktiv? (Login-Flow fragt hier nach.)
pub fn is_enabled(uid: i64) -> bool {
    db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]).is_some_and(|r| r.bool("enabled"))
}

/// Nach erfolgreichem Passwort-Login: wenn 2FA aktiv, Pending-Cookie setzen und zur Challenge leiten.
/// Gibt `Some(Antwort)` zurück, wenn die Challenge übernommen wird — sonst `None` (normaler Login).
pub fn maybe_challenge(_req: &ReqInfo, user: &Row, next: &str) -> Option<Response> {
    let uid = user.i64("id");
    // SSO-Konten ohne scrypt-Passwort laufen nicht über den Passwort-Login — hier nur als Schutz:
    // ohne `scrypt$`-Hash gibt es keinen Passwort-Login, also auch keine Challenge von hier aus.
    if !is_enabled(uid) {
        return None;
    }
    let nxt = safe_next(Some(next));
    Some(set_pending_cookie(redirect("/login/2fa", StatusCode::SEE_OTHER), uid, &nxt))
}

/// GET /login/2fa – Challenge-Formular (nur mit Pending-Cookie sinnvoll).
pub async fn login_2fa_form(req: ReqInfo) -> Response {
    match read_pending(&req) {
        Some(_) => ui::render(&req, "auth.html", None, None, 200, crate::pages::ctx_of(vec![("mode", json!("2fa"))])),
        None => go("/login", None, Some("Bitte zuerst mit E-Mail und Passwort anmelden")),
    }
}

/// POST /login/2fa – Code prüfen (TOTP oder Backup), erst danach volle Session setzen.
pub async fn login_2fa(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let Some((uid, nxt)) = read_pending(&req) else {
        return go("/login", None, Some("Sitzung abgelaufen – bitte neu anmelden"));
    };
    if challenge_throttled(&req, uid) {
        return go("/login/2fa", None, Some("Zu viele Fehlversuche – bitte in 15 Minuten neu anmelden"));
    }
    let Some(row) = db::q1("SELECT * FROM user_totp WHERE user_id=?", &[&uid]) else {
        return go("/login", None, Some("Bitte zuerst mit E-Mail und Passwort anmelden"));
    };
    if !row.bool("enabled") {
        return go("/login", None, Some("Zwei-Faktor ist nicht aktiv"));
    }
    let code = f.s("code").trim().to_string();
    // Backup-Code oder TOTP atomar in einer IMMEDIATE-Transaktion prüfen & verbrauchen (kein Replay-Race).
    let outcome = (|| -> Result<bool, rusqlite::Error> {
        let mut c = db::conn()?;
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(fresh) = db::q1_on(&tx, "SELECT secret_enc, enabled, backup_hashes, last_step FROM user_totp WHERE user_id=?", &[&uid])? else {
            return Ok(false);
        };
        if !fresh.bool("enabled") {
            return Ok(false);
        }
        let raw_hashes = fresh.str("backup_hashes").to_string();
        let hashes: Vec<String> = serde_json::from_str(&raw_hashes).unwrap_or_default();
        if let Some(rest) = totp::consume_backup(&code, &hashes) {
            let rest_j = serde_json::to_string(&rest).unwrap_or_else(|_| "[]".into());
            let changed = db::ex_count_on(
                &tx,
                "UPDATE user_totp SET backup_hashes=? WHERE user_id=? AND enabled=1 AND backup_hashes=?",
                &[&rest_j, &uid, &raw_hashes],
            )?;
            if changed == 1 {
                tx.commit()?;
                return Ok(true);
            }
            return Ok(false);
        }
        let secret = security::decrypt(Some(fresh.str("secret_enc")));
        let secret_bytes = totp::base32_decode(&secret).unwrap_or_default();
        let last = fresh.i64("last_step");
        if let Some(step) = totp::verify_step(&secret_bytes, &code, db::now() as i64) && step > last {
            let changed = db::ex_count_on(
                &tx,
                "UPDATE user_totp SET last_step=? WHERE user_id=? AND enabled=1 AND last_step<?",
                &[&step, &uid, &step],
            )?;
            if changed == 1 {
                tx.commit()?;
                return Ok(true);
            }
        }
        Ok(false)
    })();
    match outcome {
        Ok(true) => return finish_login(&req, uid, &nxt),
        Ok(false) => {}
        Err(e) => {
            tracing::error!("2FA-Prüfung DB-Fehler: {e}");
            return go("/login/2fa", None, Some("Interner Fehler – bitte erneut versuchen"));
        }
    }
    challenge_hit(&req, uid);
    go("/login/2fa", None, Some("Code falsch – bitte erneut versuchen"))
}

fn finish_login(req: &ReqInfo, uid: i64, nxt: &str) -> Response {
    let Some(u) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return go("/login", None, Some("Account nicht gefunden"));
    };
    if !u.bool("active") {
        return go("/login", None, Some("Account gesperrt – melde dich beim Admin"));
    }
    db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&db::now(), &uid]);
    let dest = if nxt.is_empty() { "/" } else { nxt };
    let resp = crate::pages::set_session(redirect(dest, StatusCode::SEE_OTHER), &u);
    // Session-JTI für die Geräteverwaltung registrieren (IP + User-Agent aus diesem Request)
    let sess = security::read_session(resp.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).and_then(|c| c.split(';').next()).and_then(|kv| kv.split_once('=').map(|(_, v)| v.to_string())).as_deref());
    if let Some(s) = sess {
        super::sessions::register(uid, &super::sessions::jti_of(&s), &client_ip(req), req.header("user-agent").unwrap_or("").chars().take(120).collect::<String>().as_str());
    }
    clear_pending_cookie(resp)
}

// --- Einrichten / Deaktivieren unter /settings/account -----------------------------------------------------------------------------------

/// POST /settings/account/2fa/start – Secret erzeugen und otpauth-URL + manuellen Schlüssel anzeigen.
pub async fn start_handler(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
     };
    let uid = u.i64("id");
    // Aktives 2FA darf nicht ohne Passwort + Code zurückgesetzt werden (kein Bypass per /2fa/start).
    if db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]).is_some_and(|r| r.bool("enabled")) {
        return go("/settings/account", None, Some("Zwei-Faktor ist bereits aktiv – zum Ändern erst deaktivieren"));
    }
    let secret = totp::new_secret();
    let b32 = totp::base32_encode(&secret);
    let enc = security::encrypt(&b32);
    let changed = db::try_ex_count(
        "INSERT INTO user_totp(user_id, secret_enc, enabled, backup_hashes, last_step, created_at) VALUES(?, ?, 0, '[]', 0, ?) \
         ON CONFLICT(user_id) DO UPDATE SET secret_enc=excluded.secret_enc, enabled=0, backup_hashes='[]', last_step=0, created_at=excluded.created_at \
         WHERE user_totp.enabled=0",
        &[&uid, &enc, &db::now()],
    );
    match changed {
        Ok(0) => return go("/settings/account", None, Some("Zwei-Faktor ist bereits aktiv – zum Ändern erst deaktivieren")),
        Ok(_) => {}
        Err(e) => {
            tracing::error!("2FA-Start DB-Fehler: {e}");
            return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
        }
    }
    let email = u.str("email").to_string();
    let otp = format!("otpauth://totp/LLMRouter:{}?secret={b32}&issuer=LLMRouter", email);
    let mut ctx = Row::new();
    ctx.insert("totp_otpauth".into(), json!(otp));
    ctx.insert("totp_secret".into(), json!(b32));
    ctx.insert("totp_enabled".into(), json!(false));
    let (uu, ss) = (u.clone(), _s.clone());
    ui::render(&req, "settings/account.html", Some(&uu), Some(&ss), 200, ctx)
}

/// POST /settings/account/2fa/confirm – ersten Code prüfen, aktivieren, Backup-Codes einmalig zeigen.
pub async fn confirm_handler(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    let bucket = format!("2fa-setup:{uid}");
    if throttled(&bucket, 10, 900.0) {
        return go("/settings/account", None, Some("Zu viele Fehlversuche – später nochmal"));
    }
    let Some(row) = db::q1("SELECT * FROM user_totp WHERE user_id=?", &[&uid]) else {
        return go("/settings/account", None, Some("Bitte zuerst Zwei-Faktor einrichten"));
    };
    let secret_b32 = security::decrypt(Some(row.str("secret_enc")));
    let secret = totp::base32_decode(&secret_b32).unwrap_or_default();
    let code = f.s("code").trim().to_string();
    let now = db::now() as i64;
    let Some(step) = totp::verify_step(&secret, &code, now) else {
        hit(&bucket);
        return go("/settings/account", None, Some("Code falsch – bitte erneut versuchen"));
    };
    // Backup-Codes erzeugen (gesalzt gehasht gespeichert, Klartext nur jetzt sichtbar)
    let plains: Vec<String> = (0..8).map(|_| totp::new_backup_code()).collect();
    let hashes: Vec<String> = plains.iter().map(|p| totp::hash_backup_new(p)).collect();
    let hashes_j = serde_json::to_string(&hashes).unwrap_or_else(|_| "[]".into());
    match db::try_ex_count("UPDATE user_totp SET enabled=1, backup_hashes=?, last_step=? WHERE user_id=? AND enabled=0", &[&hashes_j, &step, &uid]) {
        Ok(1) => {}
        Ok(_) => return go("/settings/account", None, Some("Zwei-Faktor ist bereits aktiv")),
        Err(e) => {
            tracing::error!("2FA-Confirm DB-Fehler: {e}");
            return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
        }
    }
    db::audit("totp_enable", json!({}), Some(uid));
    let mut ctx = Row::new();
    ctx.insert("totp_backup_codes".into(), json!(plains.clone()));
    ctx.insert("totp_enabled".into(), json!(true));
    ctx.insert("totp_backup_count".into(), json!(plains.len() as i64));
    ctx.insert("has_password".into(), json!(u.str("pw_hash").starts_with("scrypt$")));
    ctx.insert("active_sessions".into(), json!([]));
    ui::render(&req, "settings/account.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /settings/account/2fa/disable – Passwort + TOTP- oder Backup-Code nötig.
pub async fn disable_handler(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    let bucket = format!("2fa-disable:{uid}");
    if throttled(&bucket, 10, 900.0) {
        return go("/settings/account", None, Some("Zu viele Fehlversuche – später nochmal"));
    }
    let pw = f.s("password").to_string();
    if pw.chars().count() > 256 || !security::verify_password_async(pw, Some(u.str("pw_hash").to_string())).await {
        hit(&bucket);
        return go("/settings/account", None, Some("Passwort falsch"));
    }
    let Some(row) = db::q1("SELECT * FROM user_totp WHERE user_id=?", &[&uid]) else {
        return go("/settings/account", None, Some("Zwei-Faktor ist nicht eingerichtet"));
    };
    let code = f.s("code").trim().to_string();
    let hashes: Vec<String> = serde_json::from_str(row.str("backup_hashes")).unwrap_or_default();
    let backup_ok = totp::consume_backup(&code, &hashes).is_some();
    let secret_b32 = security::decrypt(Some(row.str("secret_enc")));
    let secret = totp::base32_decode(&secret_b32).unwrap_or_default();
    let totp_ok = totp::verify(&secret, &code, db::now() as i64, row.i64("last_step"));
    if !backup_ok && !totp_ok {
        hit(&bucket);
        return go("/settings/account", None, Some("Code falsch – bitte erneut versuchen"));
    }
    db::ex("UPDATE user_totp SET enabled=0, backup_hashes='[]', last_step=0 WHERE user_id=?", &[&uid]);
    db::audit("totp_disable", json!({}), Some(uid));
    go("/settings/account", Some("Zwei-Faktor deaktiviert"), None)
}
