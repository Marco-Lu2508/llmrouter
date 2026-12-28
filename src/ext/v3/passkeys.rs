//! Echte Passkeys / WebAuthn (FIDO2) Verifikation via `ring`.
//!
//! Prüft vollständig und Fail-Closed:
//! - einmalig konsumierbare CSPRNG-Challenge (`TTL = 120 s`, gegen Replay!)
//! - `clientDataJSON`: `type == "webauthn.get"`, exakter `challenge`-Vergleich, exakter `origin`-Vergleich
//! - `authenticatorData`: `rpIdHash == SHA-256(rp_id)`, `UP`-Flag (`0x01`), monotoner `sign_count`-Check
//! - echte kryptografische Signaturprüfung via `ring` (`ECDSA_P256_SHA256_ASN1` für `alg = -7`, `ED25519` für `alg = -8`)

use std::collections::HashMap;
use std::sync::LazyLock;

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use parking_lot::Mutex;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::db::{self, RowExt};
use crate::security;

const CHALLENGE_TTL_S: f64 = 120.0;
const MAX_CHALLENGES: usize = 20_000;

static CHALLENGES: LazyLock<Mutex<HashMap<String, (String, f64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Erstellt eine einmalig gültige WebAuthn-Challenge (CSPRNG 32 Bytes, SQLite-persistent + RAM).
pub fn issue_challenge(rp_id: &str, now: f64) -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).expect("csprng");
    let ch = URL_SAFE_NO_PAD.encode(bytes);
    let exp = now + CHALLENGE_TTL_S;
    db::ex("DELETE FROM passkey_challenges WHERE expires_at <= ?", &[&now]);
    // Storage-DoS-Schutz: globale Obergrenze auf passkey_challenges
    if db::q1("SELECT COUNT(*) n FROM passkey_challenges", &[]).map(|r| r.i64("n")).unwrap_or(0) >= MAX_CHALLENGES as i64 {
        db::ex(
            "DELETE FROM passkey_challenges WHERE challenge IN (SELECT challenge FROM passkey_challenges ORDER BY expires_at ASC LIMIT 1000)",
            &[],
        );
    }
    db::ex("INSERT OR REPLACE INTO passkey_challenges(challenge, rp_id, expires_at) VALUES(?,?,?)", &[&ch, &rp_id, &exp]);
    let mut map = CHALLENGES.lock();
    map.retain(|_, (_, e)| *e > now);
    if map.len() >= MAX_CHALLENGES
        && let Some(oldest) = map.iter().min_by(|a, b| a.1.1.total_cmp(&b.1.1)).map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    map.insert(ch.clone(), (rp_id.to_string(), exp));
    ch
}

/// Konsumiert eine Challenge atomar in SQLite (Replay & Multi-Node-sicher).
pub fn consume_challenge(challenge: &str, expected_rp_id: &str, now: f64) -> bool {
    CHALLENGES.lock().remove(challenge);
    db::ex("DELETE FROM passkey_challenges WHERE expires_at <= ?", &[&now]);
    let Some(row) = db::q1("SELECT rp_id, expires_at FROM passkey_challenges WHERE challenge=?", &[&challenge]) else {
        return false;
    };
    let removed = db::ex_count("DELETE FROM passkey_challenges WHERE challenge=?", &[&challenge]);
    removed == 1 && row.f64("expires_at") > now && security::compare_digest(row.str("rp_id").as_bytes(), expected_rp_id.as_bytes())
}

/// Verifiziert eine WebAuthn-Assertion kryptografisch via `ring`.
/// Gibt den neuen `sign_count` bei Erfolg zurück.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    rp_id: &str,
    expected_origin: &str,
    expected_challenge: &str,
    alg: i64,
    pub_key_bytes: &[u8],
    stored_sign_count: u32,
    client_data_json: &[u8],
    auth_data: &[u8],
    signature: &[u8],
) -> Result<u32, &'static str> {
    if auth_data.len() < 37 {
        return Err("authenticatorData zu kurz");
    }
    let cd: Value = serde_json::from_slice(client_data_json).map_err(|_| "clientDataJSON ungültig")?;
    if cd.get("type").and_then(Value::as_str) != Some("webauthn.get") {
        return Err("Falscher WebAuthn-Typ");
    }
    let got_ch = cd.get("challenge").and_then(Value::as_str).unwrap_or("");
    if !security::compare_digest(got_ch.as_bytes(), expected_challenge.as_bytes()) {
        return Err("WebAuthn-Challenge stimmt nicht überein");
    }
    if cd.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err("Cross-Origin WebAuthn-Assertion abgelehnt");
    }
    let got_origin = cd.get("origin").and_then(Value::as_str).unwrap_or("");
    if got_origin != expected_origin {
        return Err("WebAuthn-Origin stimmt nicht überein");
    }
    // rpIdHash prüfen
    let mut rh = Sha256::new();
    rh.update(rp_id.as_bytes());
    let expected_rp_hash = rh.finalize();
    if !security::compare_digest(&auth_data[..32], &expected_rp_hash) {
        return Err("rpIdHash stimmt nicht überein");
    }
    // UP-Flag (Bit 0) Pflicht; UV-Flag (Bit 2) Pflicht wenn nicht explizit deaktiviert.
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err("User-Present-Flag fehlt");
    }
    if db::get_setting("webauthn_require_uv") != "0" && (flags & 0x04) == 0 {
        return Err("User-Verification-Flag (UV) fehlt");
    }
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (stored_sign_count > 0 || sign_count > 0) && sign_count <= stored_sign_count {
        return Err("Möglicher Passkey-Klon: sign_count nicht gestiegen");
    }
    // signed_data = auth_data || SHA-256(client_data_json)
    let mut ch = Sha256::new();
    ch.update(client_data_json);
    let cd_hash = ch.finalize();
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(&cd_hash);
    match alg {
        -7 => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pub_key_bytes)
            .verify(&signed, signature)
            .map_err(|_| "ES256-Signatur ungültig")?,
        -8 => UnparsedPublicKey::new(&ED25519, pub_key_bytes)
            .verify(&signed, signature)
            .map_err(|_| "Ed25519-Signatur ungültig")?,
        _ => return Err("Nicht unterstützter Passkey-Algorithmus"),
    }
    Ok(sign_count)
}

/// POST /auth/passkey/challenge — gibt eine frische, einmalige Challenge zurück.
pub async fn challenge_handler(req: Request) -> Response {
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&crate::ui::ReqInfo::from_parts(&req.into_parts().0)));
    let bucket = format!("passkey-ch:{ip}");
    if crate::ui::throttled(&bucket, 30, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    crate::ui::hit(&bucket);
    let rp_id = db::get_setting("webauthn_rp_id");
    let rp = rp_id.trim();
    if rp.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "webauthn_rp_id nicht konfiguriert"}))).into_response();
    }
    let ch = issue_challenge(rp, db::now());
    (StatusCode::OK, [("cache-control", "no-store")], Json(json!({"challenge": ch, "rpId": rp}))).into_response()
}

/// POST /auth/passkey/verify — verifiziert eine WebAuthn-Assertion echt via `ring`.
pub async fn verify_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&info));
    let bucket = format!("passkey:{ip}");
    if crate::ui::throttled(&bucket, 20, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let raw = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        crate::ui::hit(&bucket);
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid json"}))).into_response();
    };
    let cred_id = v.get("credential_id").and_then(Value::as_str).unwrap_or("");
    let challenge = v.get("challenge").and_then(Value::as_str).unwrap_or("");
    let Some(cred) = db::q1("SELECT * FROM user_passkeys WHERE credential_id=?", &[&cred_id]) else {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "passkey authentication failed"}))).into_response();
    };
    let rp_id = cred.str("rp_id");
    if !consume_challenge(challenge, rp_id, db::now()) {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "passkey authentication failed"}))).into_response();
    }
    let b64 = |k: &str| v.get(k).and_then(Value::as_str).and_then(|s| URL_SAFE_NO_PAD.decode(s.as_bytes()).ok());
    let (Some(cd), Some(ad), Some(sig), Some(pk)) = (
        b64("client_data_json"),
        b64("authenticator_data"),
        b64("signature"),
        base64::engine::general_purpose::STANDARD.decode(cred.str("public_key_b64").as_bytes()).ok(),
    ) else {
        crate::ui::hit(&bucket);
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid assertion encoding"}))).into_response();
    };
    // Host-Header-Poisoning verhindern: Origin MUSS explizit konfiguriert sein (niemals Fallback auf Host-Header!).
    let expected_origin = {
        let wo = db::get_setting("webauthn_origin");
        if !wo.trim().is_empty() {
            wo.trim().trim_end_matches('/').to_string()
        } else {
            let pu = db::get_setting("public_url");
            if !pu.trim().is_empty() {
                pu.trim().trim_end_matches('/').to_string()
            } else {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "webauthn_origin oder public_url nicht konfiguriert"}))).into_response();
            }
        }
    };
    match verify_assertion(rp_id, &expected_origin, challenge, cred.i64("alg"), &pk, cred.i64("sign_count") as u32, &cd, &ad, &sig) {
        Ok(new_count) => {
            let Some(user) = db::q1("SELECT * FROM users WHERE id=? AND active=1", &[&cred.i64("user_id")]) else {
                crate::ui::hit(&bucket);
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "user inactive"}))).into_response();
            };
            let uv_set = (ad[32] & 0x04) != 0;
            if !uv_set && db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&user.i64("id")]).is_some_and(|r| r.bool("enabled")) {
                crate::ui::hit(&bucket);
                return (StatusCode::FORBIDDEN, Json(json!({"error": "2FA erforderlich (User-Verification fehlt)"}))).into_response();
            }
            let updated = db::ex_count(
                "UPDATE user_passkeys SET sign_count=? WHERE credential_id=? AND (sign_count=0 OR sign_count<?)",
                &[&(new_count as i64), &cred_id, &(new_count as i64)],
            );
            if updated == 0 {
                crate::ui::hit(&bucket);
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "passkey authentication failed"}))).into_response();
            }
            db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&db::now(), &user.i64("id")]);
            let resp = (StatusCode::OK, Json(json!({"ok": true, "user_id": cred.i64("user_id"), "sign_count": new_count}))).into_response();
            crate::pages::set_session(resp, &user)
        }
        Err(msg) => {
            crate::ui::hit(&bucket);
            (StatusCode::UNAUTHORIZED, Json(json!({"error": msg}))).into_response()
        }
    }
}

fn configured_origin() -> Result<String, Response> {
    let wo = db::get_setting("webauthn_origin");
    if !wo.trim().is_empty() {
        return Ok(wo.trim().trim_end_matches('/').to_string());
    }
    let pu = db::get_setting("public_url");
    if !pu.trim().is_empty() {
        return Ok(pu.trim().trim_end_matches('/').to_string());
    }
    Err((StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "webauthn_origin oder public_url nicht konfiguriert"}))).into_response())
}

fn reg_challenge_scope(user_id: i64, rp_id: &str) -> String {
    format!("reg:{user_id}:{rp_id}")
}

/// Verifiziert `clientDataJSON` und `authenticatorData` einer `webauthn.create`-Registrierung.
#[allow(clippy::too_many_arguments)]
pub fn verify_registration(
    rp_id: &str,
    expected_origin: &str,
    expected_challenge: &str,
    cred_id_bytes: &[u8],
    alg: i64,
    pub_key_bytes: &[u8],
    client_data_json: &[u8],
    auth_data: &[u8],
) -> Result<(), &'static str> {
    match alg {
        -7 if pub_key_bytes.len() == 65 && pub_key_bytes[0] == 0x04 => {}
        -8 if pub_key_bytes.len() == 32 => {}
        -7 => return Err("ES256 Public Key muss 65 Bytes (unkomprimiert, 0x04...) sein"),
        -8 => return Err("Ed25519 Public Key muss 32 Bytes sein"),
        _ => return Err("Nicht unterstützter Passkey-Algorithmus (nur -7 ES256 oder -8 Ed25519)"),
    }
    if auth_data.len() < 37 {
        return Err("authenticatorData zu kurz");
    }
    let cd: Value = serde_json::from_slice(client_data_json).map_err(|_| "clientDataJSON ungültig")?;
    if cd.get("type").and_then(Value::as_str) != Some("webauthn.create") {
        return Err("Falscher WebAuthn-Typ (erwartet webauthn.create)");
    }
    let got_ch = cd.get("challenge").and_then(Value::as_str).unwrap_or("");
    if !security::compare_digest(got_ch.as_bytes(), expected_challenge.as_bytes()) {
        return Err("WebAuthn-Challenge stimmt nicht überein");
    }
    if cd.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err("Cross-Origin WebAuthn-Registrierung abgelehnt");
    }
    let got_origin = cd.get("origin").and_then(Value::as_str).unwrap_or("");
    if got_origin != expected_origin {
        return Err("WebAuthn-Origin stimmt nicht überein");
    }
    let mut rh = Sha256::new();
    rh.update(rp_id.as_bytes());
    let expected_rp_hash = rh.finalize();
    if !security::compare_digest(&auth_data[..32], &expected_rp_hash) {
        return Err("rpIdHash stimmt nicht überein");
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err("User-Present-Flag fehlt");
    }
    if db::get_setting("webauthn_require_uv") != "0" && (flags & 0x04) == 0 {
        return Err("User-Verification-Flag (UV) fehlt");
    }
    // Ist attestedCredentialData (AT-Flag 0x40) vorhanden, muss die eingebettete credential_id exakt passen!
    if (flags & 0x40) != 0 {
        if auth_data.len() < 55 {
            return Err("authenticatorData AT-Block zu kurz");
        }
        let cid_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        if auth_data.len() < 55 + cid_len {
            return Err("authenticatorData credential_id abgeschnitten");
        }
        let embedded = &auth_data[55..55 + cid_len];
        if !security::compare_digest(embedded, cred_id_bytes) {
            return Err("credential_id stimmt nicht mit authenticatorData überein");
        }
    }
    Ok(())
}

/// GET /settings/account/passkeys — eigene registrierte Passkeys auflisten (Session erforderlich).
pub async fn list_handler(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let (u, _) = match crate::ui::need_user(&info, false, None) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let rows = db::q(
        "SELECT credential_id, rp_id, alg, sign_count, created_at FROM user_passkeys WHERE user_id=? ORDER BY created_at DESC",
        &[&u.i64("id")],
    );
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "credential_id": r.str("credential_id"),
                "rp_id": r.str("rp_id"),
                "alg": r.i64("alg"),
                "sign_count": r.i64("sign_count"),
                "created_at": r.f64("created_at"),
            })
        })
        .collect();
    (StatusCode::OK, [("cache-control", "no-store")], Json(json!({"passkeys": items}))).into_response()
}

/// POST /settings/account/passkeys/challenge — stellt eine nutzergebundene `webauthn.create`-Challenge aus.
pub async fn register_challenge_handler(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let (u, _) = match crate::ui::need_user(&info, false, info.header("x-csrf-token")) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let bucket = format!("passkey-reg-ch:{}", u.i64("id"));
    if crate::ui::throttled(&bucket, 20, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    crate::ui::hit(&bucket);
    let rp_id = db::get_setting("webauthn_rp_id");
    let rp = rp_id.trim();
    if rp.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "webauthn_rp_id nicht konfiguriert"}))).into_response();
    }
    if let Err(r) = configured_origin() {
        return r;
    }
    let ch = issue_challenge(&reg_challenge_scope(u.i64("id"), rp), db::now());
    (StatusCode::OK, [("cache-control", "no-store")], Json(json!({"challenge": ch, "rpId": rp}))).into_response()
}

/// POST /settings/account/passkeys/register — neuen Passkey nur nach Re-Auth (Passwort + ggf. 2FA)
/// und echter `webauthn.create`-Challenge-/Origin-/rpIdHash-Prüfung registrieren.
pub async fn register_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let csrf_hdr = info.header("x-csrf-token").map(str::to_string);
    let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(x) if x.is_object() => x,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid json"}))).into_response(),
    };
    let csrf = csrf_hdr.as_deref().or_else(|| v.get("csrf").and_then(Value::as_str));
    let (u, _) = match crate::ui::need_user(&info, false, csrf) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let uid = u.i64("id");
    let bucket = format!("passkey-reg:{uid}");
    if crate::ui::throttled(&bucket, 10, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    // Re-Auth: Passwort (falls lokal gesetzt) und/oder 2FA-Code (immer Pflicht wenn TOTP aktiv).
    let pw_hash = u.str("pw_hash").to_string();
    let totp_on = crate::ext::security_ext::totp_handlers::is_enabled(uid);
    if pw_hash.is_empty() && !totp_on {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "Passkey-Registrierung erfordert ein lokales Passwort oder aktives 2FA zur Bestätigung"}))).into_response();
    }
    if !pw_hash.is_empty() {
        let pw = v
            .get("current_password")
            .or_else(|| v.get("password"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if pw.is_empty() || pw.chars().count() > 256 || !security::verify_password_async(pw.to_string(), Some(pw_hash)).await {
            crate::ui::hit(&bucket);
            return (StatusCode::FORBIDDEN, Json(json!({"error": "Aktuelles Passwort fehlt oder ist falsch"}))).into_response();
        }
    }
    if totp_on {
        let code = v.get("totp_code").and_then(Value::as_str).unwrap_or("").trim();
        let ok_2fa = db::q1("SELECT * FROM user_totp WHERE user_id=?", &[&uid]).is_some_and(|row| {
            let hashes: Vec<String> = serde_json::from_str(row.str("backup_hashes")).unwrap_or_default();
            if let Some(rest) = crate::ext::security_ext::totp::consume_backup(code, &hashes) {
                db::ex("UPDATE user_totp SET backup_hashes=? WHERE user_id=?", &[&json!(rest).to_string(), &uid]);
                return true;
            }
            let sb32 = security::decrypt(Some(row.str("secret_enc")));
            let secret = crate::ext::security_ext::totp::base32_decode(&sb32).unwrap_or_default();
            if let Some(step) = crate::ext::security_ext::totp::verify_step(&secret, code, db::now() as i64)
                && step > row.i64("last_step")
            {
                db::ex("UPDATE user_totp SET last_step=? WHERE user_id=?", &[&step, &uid]);
                return true;
            }
            false
        });
        if code.is_empty() || !ok_2fa {
            crate::ui::hit(&bucket);
            return (StatusCode::FORBIDDEN, Json(json!({"error": "2FA-Code fehlt oder ist ungültig"}))).into_response();
        }
    }
    let rp_id = db::get_setting("webauthn_rp_id");
    let rp = rp_id.trim();
    if rp.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "webauthn_rp_id nicht konfiguriert"}))).into_response();
    }
    let expected_origin = match configured_origin() {
        Ok(o) => o,
        Err(r) => return r,
    };
    let challenge = v.get("challenge").and_then(Value::as_str).unwrap_or("").trim();
    if !consume_challenge(challenge, &reg_challenge_scope(uid, rp), db::now()) {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "WebAuthn-Challenge ungültig oder abgelaufen"}))).into_response();
    }
    let cred_id = v.get("credential_id").and_then(Value::as_str).unwrap_or("").trim();
    let pub_b64 = v.get("public_key_b64").and_then(Value::as_str).unwrap_or("").trim();
    let alg = v.get("alg").and_then(Value::as_i64).unwrap_or(-7);
    let Some(cred_id_bytes) = (!cred_id.is_empty() && cred_id.len() <= 512)
        .then(|| URL_SAFE_NO_PAD.decode(cred_id.trim_end_matches('=')).ok())
        .flatten()
    else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "ungültige credential_id"}))).into_response();
    };
    let Some(pk_bytes) = URL_SAFE_NO_PAD.decode(pub_b64.trim_end_matches('=')).ok() else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "public_key_b64 muss Base64URL sein"}))).into_response();
    };
    let b64u = |k: &str| v.get(k).and_then(Value::as_str).and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=').as_bytes()).ok());
    let (Some(cd), Some(ad)) = (b64u("client_data_json"), b64u("authenticator_data")) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "client_data_json und authenticator_data (Base64URL) erforderlich"}))).into_response();
    };
    if let Err(msg) = verify_registration(rp, &expected_origin, challenge, &cred_id_bytes, alg, &pk_bytes, &cd, &ad) {
        crate::ui::hit(&bucket);
        return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    }
    // verify_handler dekodiert `public_key_b64` mit Standard-Base64!
    let pk_std = base64::engine::general_purpose::STANDARD.encode(&pk_bytes);
    let n = db::ex_count(
        "INSERT OR IGNORE INTO user_passkeys(credential_id, user_id, rp_id, alg, public_key_b64, sign_count, created_at) VALUES(?,?,?,?,?,0,?)",
        &[&cred_id, &uid, &rp, &alg, &pk_std, &db::now()],
    );
    if n == 0 {
        return (StatusCode::CONFLICT, Json(json!({"error": "credential_id bereits registriert"}))).into_response();
    }
    db::audit("passkey_register", json!({"credential_id": cred_id, "rp_id": rp, "alg": alg}), Some(uid));
    (StatusCode::CREATED, [("cache-control", "no-store")], Json(json!({"ok": true, "credential_id": cred_id, "rp_id": rp, "alg": alg}))).into_response()
}

/// DELETE /settings/account/passkeys/{cred_id} — eigenen Passkey löschen (CSRF + Owner-Check).
pub async fn delete_handler(axum::extract::Path(cred_id): axum::extract::Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let info = crate::ui::ReqInfo::from_parts(&parts);
    let (u, _) = match crate::ui::need_user(&info, false, info.header("x-csrf-token")) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let n = db::ex_count("DELETE FROM user_passkeys WHERE credential_id=? AND user_id=?", &[&cred_id, &u.i64("id")]);
    if n == 0 {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "Passkey nicht gefunden"}))).into_response();
    }
    db::audit("passkey_delete", json!({"credential_id": cred_id}), Some(u.i64("id")));
    (StatusCode::OK, [("cache-control", "no-store")], Json(json!({"ok": true}))).into_response()
}
