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

// --- Pending-Cookie (signiert per HKDF-Subkey, kurzlebig, Base64url-nxt, pw_version + Einmal-JTI) --------------------------------------

/// Obergrenze für im RAM vorgehaltene verbrauchte Pending-Cookie-JTIs (Schutz vor RAM-Wachstum bei Flut).
const MAX_PENDING_JTIS: usize = 50_000;

/// Kurzlebige In-Process-Sperre gegen parallele Wiederverwendung desselben `2fa2`-Cookies.
/// Den dauerhaften Replay-Schutz über Prozessneustarts hinweg trägt die `IMMEDIATE`-DB-Transaktion
/// für TOTP (`last_step`) und Backup-Codes (`backup_hashes`).
static USED_2FA_JTIS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, i64>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn prune_pending_jtis(used: &mut std::collections::HashMap<String, i64>, now: i64) {
    used.retain(|_, t| *t >= now);
    if used.len() >= MAX_PENDING_JTIS {
        let mut by_exp: Vec<(String, i64)> = used.iter().map(|(k, &v)| (k.clone(), v)).collect();
        by_exp.sort_by_key(|(_, exp)| *exp);
        let drop_n = (used.len() - MAX_PENDING_JTIS + 1).max(MAX_PENDING_JTIS / 4);
        for (k, _) in by_exp.into_iter().take(drop_n) {
            used.remove(&k);
        }
    }
}

fn pending_key() -> [u8; 32] {
    security::hkdf_derive(b"lr-2fa-pending-v2")
}

fn sign_pending(uid: i64, nxt: &str, pwv: &str) -> String {
    use base64::Engine;
    let exp = db::now() as i64 + PENDING_TTL;
    let jti = security::token_hex(16);
    let nxt_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nxt.as_bytes());
    let payload = format!("2fa2|{uid}|{exp}|{pwv}|{jti}|{nxt_b64}");
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&pending_key()).expect("HMAC");
    m.update(payload.as_bytes());
    format!("{payload}.{}", hex::encode(m.finalize().into_bytes()))
}

fn read_pending_raw(req: &ReqInfo) -> Option<(i64, String, String, String, i64)> {
    use base64::Engine;
    let pref = crate::config::cookie_name(PENDING_COOKIE);
    let tok = req.cookie(&pref)?;
    let (payload, sig) = tok.rsplit_once('.')?;
    let want = {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&pending_key()).expect("HMAC");
        m.update(payload.as_bytes());
        hex::encode(m.finalize().into_bytes())
    };
    if !security::compare_digest(sig.as_bytes(), want.as_bytes()) {
        return None;
    }
    let mut parts = payload.splitn(6, '|');
    if parts.next()? != "2fa2" {
        return None;
    }
    let uid: i64 = parts.next()?.trim().parse().ok()?;
    let exp: i64 = parts.next()?.trim().parse().ok()?;
    let now = db::now() as i64;
    if exp < now {
        return None;
    }
    let pwv = parts.next()?.to_string();
    let jti = parts.next()?.to_string();
    if jti.is_empty() {
        return None;
    }
    {
        let mut used = USED_2FA_JTIS.lock().unwrap_or_else(|e| e.into_inner());
        prune_pending_jtis(&mut used, now);
        if used.contains_key(&jti) {
            return None;
        }
    }
    let nxt_b64 = parts.next().unwrap_or("");
    let nxt = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(nxt_b64.as_bytes())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| safe_next(Some(&s)))
        .unwrap_or_else(|| "/".into());
    // An aktuelle Passwort-/Epochen-Version binden (nach Passwortwechsel/Abmelden-überall ungültig).
    let u = db::q1("SELECT pw_hash, session_epoch, active FROM users WHERE id=?", &[&uid])?;
    if !u.bool("active") {
        return None;
    }
    let cur_pwv = security::pw_version(u.str("pw_hash"), u.i64("session_epoch"));
    if !security::compare_digest(pwv.as_bytes(), cur_pwv.as_bytes()) {
        return None;
    }
    Some((uid, nxt, jti, cur_pwv, exp))
}

fn read_pending(req: &ReqInfo) -> Option<(i64, String)> {
    read_pending_raw(req).map(|(uid, nxt, _, _, _)| (uid, nxt))
}

/// Prüft und verbraucht `jti` atomar unter einem einzigen Lock (`true` = erstmalig verbraucht,
/// `false` = bereits verwendet).
fn try_consume_pending_jti(jti: &str, exp: i64) -> bool {
    use std::collections::hash_map::Entry;
    let mut used = USED_2FA_JTIS.lock().unwrap_or_else(|e| e.into_inner());
    let now = db::now() as i64;
    prune_pending_jtis(&mut used, now);
    match used.entry(jti.to_string()) {
        Entry::Occupied(_) => false,
        Entry::Vacant(v) => {
            v.insert(exp);
            true
        }
    }
}

fn set_pending_cookie(mut resp: Response, uid: i64, nxt: &str, pwv: &str) -> Response {
    let tok = sign_pending(uid, nxt, pwv);
    let cname = crate::config::cookie_name(PENDING_COOKIE);
    let secure = if ui::secure_cookies() { "; Secure" } else { "" };
    let c = format!("{cname}={tok}; HttpOnly; Max-Age={PENDING_TTL}; Path=/; SameSite=lax{secure}");
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

fn clear_pending_cookie(mut resp: Response) -> Response {
    let cname = crate::config::cookie_name(PENDING_COOKIE);
    let secure = if ui::secure_cookies() { "; Secure" } else { "" };
    let c = format!("{cname}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; Path=/; SameSite=lax{secure}");
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

/// Häufige Fehlversuche auf der Challenge drosseln (global pro Konto + pro IPv6-/64-Subnetz).
fn challenge_throttled(req: &ReqInfo, uid: i64) -> bool {
    let net = ui::session::rate_key_ip(&client_ip(req));
    throttled(&format!("2fa:{uid}:{net}"), 10, 900.0) || throttled(&format!("2fa:{uid}"), 15, 900.0)
}

fn challenge_hit(req: &ReqInfo, uid: i64) {
    let net = ui::session::rate_key_ip(&client_ip(req));
    hit(&format!("2fa:{uid}:{net}"));
    hit(&format!("2fa:{uid}"));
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
    let pwv = security::pw_version(user.str("pw_hash"), user.i64("session_epoch"));
    Some(set_pending_cookie(redirect("/login/2fa", StatusCode::SEE_OTHER), uid, &nxt, &pwv))
}

/// GET /login/2fa – Challenge-Formular (nur mit Pending-Cookie sinnvoll).
pub async fn login_2fa_form(req: ReqInfo) -> Response {
    match read_pending(&req) {
        Some(_) => ui::render(&req, "auth.html", None, None, 200, crate::pages::ctx_of(vec![("mode", json!("2fa"))])),
        None => go("/login", None, Some("Bitte zuerst mit E-Mail und Passwort anmelden")),
    }
}

/// Prüft einen 2FA-Code (TOTP oder Backup) und verbraucht ihn in derselben IMMEDIATE-Transaktion.
/// Jede Stelle, die einen Code verlangt, muss hierüber gehen – sonst bleibt derselbe Code mehrfach gültig.
pub fn verify_and_consume(uid: i64, code: &str) -> Result<bool, rusqlite::Error> {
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
    if let Some(rest) = totp::consume_backup(code, &hashes) {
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
    if let Some(step) = totp::verify_step(&secret_bytes, code, db::now() as i64) && step > last {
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
}

/// POST /login/2fa – Code prüfen (TOTP oder Backup), erst danach volle Session setzen.
pub async fn login_2fa(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let Some((uid, nxt, pending_jti, _pwv, pending_exp)) = read_pending_raw(&req) else {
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
    let outcome = verify_and_consume(uid, &code);
    match outcome {
        Ok(true) => {
            if !try_consume_pending_jti(&pending_jti, pending_exp) {
                return go("/login", None, Some("Anmeldung wurde bereits abgeschlossen – bitte neu anmelden"));
            }
            return finish_login(&req, uid, &nxt);
        }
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
    // 2FA ist an lokale Passwort-Logins gebunden (kein Self-Lockout für passwortlose SSO-/LDAP-Konten).
    if !security::has_password_hash(u.str("pw_hash")) {
        return go("/settings/account", None, Some("Zwei-Faktor-Anmeldung ist nur für Konten mit lokalem Passwort verfügbar (SSO/LDAP regelt das beim Anbieter)"));
    }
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
    let email_q = ui::quote(u.str("email"));
    let issuer_q = ui::quote(&crate::brand::site_name());
    let otp = format!("otpauth://totp/{issuer_q}:{email_q}?secret={b32}&issuer={issuer_q}");
    let mut ctx = crate::pages::settings::account_ctx(&req, &u, &_s);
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
    if !security::has_password_hash(u.str("pw_hash")) {
        return go("/settings/account", None, Some("Zwei-Faktor-Anmeldung ist nur für Konten mit lokalem Passwort verfügbar"));
    }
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
    super::sessions::revoke_others(uid, &super::sessions::jti_of(&s));
    db::audit("totp_enable", json!({}), Some(uid));
    let mut ctx = crate::pages::settings::account_ctx(&req, &u, &s);
    ctx.insert("totp_backup_codes".into(), json!(plains.clone()));
    ctx.insert("totp_enabled".into(), json!(true));
    ctx.insert("totp_backup_count".into(), json!(plains.len() as i64));
    ui::render(&req, "settings/account.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /settings/account/2fa/disable – Passwort + TOTP- oder Backup-Code nötig.
pub async fn disable_handler(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, s) = match need_user(&req, false, f.get("csrf")) {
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
    super::sessions::revoke_others(uid, &super::sessions::jti_of(&s));
    db::audit("totp_disable", json!({}), Some(uid));
    go("/settings/account", Some("Zwei-Faktor deaktiviert"), None)
}
