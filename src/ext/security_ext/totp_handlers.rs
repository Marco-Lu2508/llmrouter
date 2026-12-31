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
use crate::ext::v3::once;
use crate::security;
use crate::ui::{self, ReqInfo, client_ip, go, hit, need_user, redirect, safe_next, throttled};

pub const PENDING_COOKIE: &str = "lr-2fa";
/// Gültigkeit des Pending-2FA-Cookies in Sekunden (5 Minuten).
const PENDING_TTL: i64 = 300;
const PENDING_KIND: &str = "2fa";

// --- Pending-Cookie (signiert per HKDF-Subkey, kurzlebig, Base64url-nxt, pw_version + Einmal-JTI) --------------------------------------

fn pending_key() -> [u8; 32] {
    security::hkdf_derive(b"lr-2fa-pending-v2")
}

fn sign_pending_sync(uid: i64, nxt: &str, pwv: &str, sync_id: &str) -> String {
    use base64::Engine;
    let exp = db::now() as i64 + PENDING_TTL;
    let jti = security::token_hex(16);
    let nxt_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nxt.as_bytes());
    let sync_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sync_id.as_bytes());
    // sync_id: nur die Zufalls-ID der serverseitigen Pending-Sync-Tabelle (H1) – die Identität selbst steht nie
    // im Cookie. Leeres Feld = altes Cookie ohne Sync (Passwort-Login, bleibt lesbar).
    let payload = format!("2fa2|{uid}|{exp}|{pwv}|{jti}|{nxt_b64}|{sync_b64}");
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&pending_key()).expect("HMAC");
    m.update(payload.as_bytes());
    format!("{payload}.{}", hex::encode(m.finalize().into_bytes()))
}

/// (uid, next, jti, pwv, exp, sync_id)
fn read_pending_raw(req: &ReqInfo) -> Option<(i64, String, String, String, i64, String)> {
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
    let mut parts = payload.splitn(7, '|');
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
    if once::is_used(PENDING_KIND, &jti) {
        return None;
    }
    let nxt_b64 = parts.next().unwrap_or("");
    let nxt = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(nxt_b64.as_bytes())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| safe_next(Some(&s)))
        .unwrap_or_else(|| "/".into());
    // Altes Cookie (ohne 6. Feld) und neues Cookie mit Sync-ID: beide lesen. Fehlendes Feld = "" (kein Sync).
    let sync_id = parts
        .next()
        .map(|s| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s.as_bytes())
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    // An aktuelle Passwort-/Epochen-Version binden (nach Passwortwechsel/Abmelden-überall ungültig).
    let u = db::q1("SELECT pw_hash, session_epoch, active FROM users WHERE id=?", &[&uid])?;
    if !u.bool("active") {
        return None;
    }
    let cur_pwv = security::pw_version(u.str("pw_hash"), u.i64("session_epoch"));
    if !security::compare_digest(pwv.as_bytes(), cur_pwv.as_bytes()) {
        return None;
    }
    Some((uid, nxt, jti, cur_pwv, exp, sync_id))
}

/// Verbraucht das Pending-Cookie (`true` = zum ersten Mal), auch über Neustarts und andere Knoten hinweg.
fn try_consume_pending_jti(jti: &str, exp: i64) -> bool {
    once::consume(PENDING_KIND, jti, exp as f64 + 1.0)
}

fn pending_csrf(uid: i64, jti: &str, pwv: &str) -> String {
    // An das Pending-Cookie gebunden (uid+jti+pwv): ohne gültiges Pending-Cookie kein gültiges Token,
    // und ein fremdes Cookie kann das Token nicht erraten (HMAC mit HKDF-Subkey).
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&pending_key()).expect("HMAC");
    m.update(format!("2fa-csrf|{uid}|{jti}|{pwv}").as_bytes());
    hex::encode(m.finalize().into_bytes())
}

fn set_pending_cookie_sync(mut resp: Response, uid: i64, nxt: &str, pwv: &str, sync_id: &str) -> Response {
    let tok = sign_pending_sync(uid, nxt, pwv, sync_id);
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
    maybe_challenge_sync(_req, user, next, None)
}

/// Wie `maybe_challenge`, zusätzlich mit einer serverseitig gespeicherten IdP-Identität (H1): ihr Zufalls-ID
/// wandert ins Pending-Cookie; angewendet wird sie erst nach bestandener Challenge (`apply_pending_sync`).
/// `None` = normaler `maybe_challenge`-Ablauf (Passwort-Login, kein Sync).
pub fn maybe_challenge_sync(
    _req: &ReqInfo,
    user: &Row,
    next: &str,
    sync: Option<(i64, crate::ext::org::provision::ExtIdentity)>,
) -> Option<Response> {
    let uid = user.i64("id");
    // SSO-Konten ohne scrypt-Passwort laufen nicht über den Passwort-Login — hier nur als Schutz:
    // ohne `scrypt$`-Hash gibt es keinen Passwort-Login, also auch keine Challenge von hier aus.
    if !is_enabled(uid) {
        return None;
    }
    let nxt = safe_next(Some(next));
    let pwv = security::pw_version(user.str("pw_hash"), user.i64("session_epoch"));
    let sync_id = match &sync {
        // `None` hieße hier „keine 2FA nötig“ – ein Speicherfehler muss die Anmeldung also abbrechen.
        Some((idp_id, ext)) => match super::pending_sync::store(uid, *idp_id, ext) {
            Some(id) => id,
            None => return Some(go("/login", None, Some("Anmeldung konnte nicht gespeichert werden – bitte erneut versuchen"))),
        },
        None => String::new(),
    };
    Some(set_pending_cookie_sync(redirect("/login/2fa", StatusCode::SEE_OTHER), uid, &nxt, &pwv, &sync_id))
}

/// Wendet eine zurückgehaltene IdP-Synchronisation an (nach bestandener Challenge, vor der Session).
/// `Err` = Login nicht (mehr) erlaubt → KEINE Session ausstellen. Fehlender/abgelaufener Eintrag = `Ok`
/// (der Code war gültig, nur der Sync ist weg – fail-closed wäre hier ein Lockout ohne Grund).
pub fn apply_pending_sync(sync_id: &str, uid: i64) -> Result<(), String> {
    if sync_id.is_empty() {
        return Ok(());
    }
    let Some((idp_id, ext)) = super::pending_sync::take(sync_id, uid) else {
        tracing::warn!("pending_idp_sync für Nutzer {uid} nicht gefunden/abgelaufen – Login ohne Sync fortsetzen");
        return Ok(());
    };
    let Some(idp) = crate::ext::idp::by_id(idp_id) else {
        return Ok(());
    };
    // Sperr-Gründe (disabled/Gruppe) gelten sofort – auch ohne Verknüpfung (SAML-Fall unten).
    let allowed = idp.required_groups.is_empty()
        || ext.groups.iter().any(|g| idp.required_groups.iter().any(|p| crate::ext::org::provision::group_matches(p, g)));
    if ext.disabled || !allowed {
        let why = if ext.disabled { "beim Identitätsanbieter gesperrt" } else { "in keiner freigegebenen Gruppe" };
        return Err(format!("Kein Zugang – Account {why}"));
    }
    // Frische Entscheidung gegen den aktuellen Stand (aktiv/enabled) – resolve erneut, dann apply.
    match crate::ext::org::provision::resolve_login(&idp, &ext, crate::ext::org::Purpose::Login) {
        Ok(resolved) => {
            crate::ext::org::provision::apply_login(&idp, &ext, &resolved)?;
            Ok(())
        }
        Err(msg) => {
            // SAML-Sonderfall: Die Assertion wurde per NameID (= E-Mail) dem bestehenden Nutzer zugeordnet,
            // ohne dass je eine `user_identities`-Zeile existierte. resolve lehnt die Mail-Verknüpfung dann ab
            // („schon einen Account") – hier wenden wir nur die Gruppen an (wie der alte ACS-Pfad), weil
            // Identität (signierte Assertion) und 2FA bereits feststehen. Alles andere bleibt eine Ablehnung.
            let user = db::q1("SELECT * FROM users WHERE id=? AND active=1", &[&uid]);
            let belongs = user.as_ref().is_some_and(|u| {
                let mail = ext.email.as_deref().unwrap_or("");
                !mail.is_empty() && u.str("email").eq_ignore_ascii_case(mail)
            });
            if belongs && msg.contains("gibt es schon einen Account") {
                if idp.sync_groups {
                    crate::ext::org::groups::apply_groups(uid, &idp, &ext.groups, ext.department.as_deref(), ext.dn.as_deref());
                }
                return Ok(());
            }
            Err(msg)
        }
    }
}

/// GET /login/2fa – Challenge-Formular (nur mit Pending-Cookie sinnvoll).
pub async fn login_2fa_form(req: ReqInfo) -> Response {
    match read_pending_raw(&req) {
        Some((uid, _, jti, pwv, _, _)) => {
            let tok = pending_csrf(uid, &jti, &pwv);
            ui::render(&req, "auth.html", None, None, 200, crate::pages::ctx_of(vec![("mode", json!("2fa")), ("pending_csrf", json!(tok))]))
        }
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
    // M16: ein nicht entschlüsselbares TOTP-Secret darf NIE als „leer“ durchrutschen (sonst wäre jeder Code falsch
    // und niemand könnte sich anmelden – oder schlimmer: ein leerer Key würde geprüft). Fehler sichtbar machen.
    let secret = match security::try_decrypt(Some(fresh.str("secret_enc"))) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("2FA-Secret Nutzer {uid}: {e}");
            tx.rollback().ok();
            return Ok(false);
        }
    };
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
    let Some((uid, nxt, pending_jti, pwv, pending_exp, sync_id)) = read_pending_raw(&req) else {
        return go("/login", None, Some("Sitzung abgelaufen – bitte neu anmelden"));
    };
    // CSRF: Token an das Pending-Cookie gebunden. Fehlt das Token, lehnen wir nur ab, wenn der Browser
    // Herkunfts-Header MITGESCHICKT hat (Origin/Sec-Fetch-Site) – ohne diese Header gibt es keinen
    // Browser-CSRF-Vektor (und Non-Browser-Clients/Tests bleiben funktionsfähig). Falsches Token = immer ablehnen.
    let want_csrf = pending_csrf(uid, &pending_jti, &pwv);
    let given = f.s("csrf").trim();
    let has_origin = req
        .header("origin")
        .or_else(|| req.header("sec-fetch-site"))
        .is_some_and(|v| !v.trim().is_empty());
    if given.is_empty() && has_origin {
        return go("/login/2fa", None, Some("Sicherheitsprüfung fehlgeschlagen – Seite neu laden"));
    }
    if !given.is_empty() && !security::compare_digest(given.as_bytes(), want_csrf.as_bytes()) {
        return go("/login/2fa", None, Some("Sicherheitsprüfung fehlgeschlagen – Seite neu laden"));
    }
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
            // H1: zurückgehaltene IdP-Synchronisation erst JETZT anwenden; lehnt sie ab → keine Session.
            if let Err(why) = apply_pending_sync(&sync_id, uid) {
                tracing::warn!("2FA-Sync für Nutzer {uid} abgelehnt: {why}");
                return go("/login", None, Some(&why));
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
    let secret_b32 = match security::try_decrypt(Some(row.str("secret_enc"))) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("2FA-Setup Nutzer {uid}: {e}");
            hit(&bucket);
            return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
        }
    };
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
    if pw.len() > security::MAX_PW_BYTES || !security::verify_password_async(pw, Some(u.str("pw_hash").to_string())).await {
        hit(&bucket);
        return go("/settings/account", None, Some("Passwort falsch"));
    }
    if db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]).is_none() {
        return go("/settings/account", None, Some("Zwei-Faktor ist nicht eingerichtet"));
    }
    // M9: Code atomar verbrauchen (verify_and_consume) – derselbe Code kann parallel nicht zweimal zählen.
    // Erst danach deaktivieren; schlägt das Deaktivieren fehl, bleibt 2FA AN (nie halb aus).
    let code = f.s("code").trim().to_string();
    match verify_and_consume(uid, &code) {
        Ok(true) => {}
        Ok(false) => {
            hit(&bucket);
            return go("/settings/account", None, Some("Code falsch – bitte erneut versuchen"));
        }
        Err(e) => {
            tracing::error!("2FA-Deaktivieren Prüfung DB-Fehler: {e}");
            return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
        }
    }
    // Deaktivieren + Secret löschen in EINER Transaktion: fällt sie aus, bleibt alles wie es war (2FA an).
    let mut conn = match db::conn() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("2FA-Deaktivieren DB: {e}");
            return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
        }
    };
    let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("2FA-Deaktivieren TX: {e}");
            return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
        }
    };
    if let Err(e) = db::ex_count_on(
        &tx,
        "UPDATE user_totp SET enabled=0, secret_enc='', backup_hashes='[]', last_step=0 WHERE user_id=?",
        &[&uid],
    ) {
        tracing::error!("2FA-Deaktivieren UPDATE: {e}");
        tx.rollback().ok();
        return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
    }
    if let Err(e) = tx.commit() {
        tracing::error!("2FA-Deaktivieren Commit: {e}");
        return go("/settings/account", None, Some("Interner Fehler – bitte erneut versuchen"));
    }
    super::sessions::revoke_others(uid, &super::sessions::jti_of(&s));
    db::audit("totp_disable", json!({}), Some(uid));
    go("/settings/account", Some("Zwei-Faktor deaktiviert"), None)
}
