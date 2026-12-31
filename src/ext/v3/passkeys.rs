//! Echte Passkeys / WebAuthn (FIDO2) Verifikation via `aws-lc-rs`.
//!
//! Prüft vollständig und Fail-Closed:
//! - einmalig konsumierbare CSPRNG-Challenge (`TTL = 120 s`, gegen Replay!)
//! - `clientDataJSON`: `type == "webauthn.get"`, exakter `challenge`-Vergleich, exakter `origin`-Vergleich
//! - `authenticatorData`: `rpIdHash == SHA-256(rp_id)`, `UP`-Flag (`0x01`), monotoner `sign_count`-Check
//! - echte kryptografische Signaturprüfung via `aws-lc-rs` (`ECDSA_P256_SHA256_ASN1` für `alg = -7`, `ED25519` für `alg = -8`,
//!   `RSA_PKCS1_2048_8192_SHA256` für `alg = -257`, z. B. Windows Hello)

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::db::{self, RowExt};
use crate::security;

const CHALLENGE_TTL_S: f64 = 120.0;
/// Angebotene Verfahren in der Reihenfolge der Vorliebe (`pubKeyCredParams`).
pub const ALGS: [i64; 3] = [-7, -8, -257];

fn challenge_mac(rp_id: &str, head: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&security::hkdf_derive(b"webauthn-challenge")).expect("hmac");
    mac.update(rp_id.as_bytes());
    mac.update(&[0]);
    mac.update(head);
    mac.finalize().into_bytes()[..24].to_vec()
}

/// WebAuthn-Challenge: 24 Zufallsbytes, Ablaufzeit und Prüfsumme mit dem Server-Schlüssel. Ausgestellte Challenges belegen
/// keinen Speicher – viele Anfragen können den Login also nicht für andere sperren. Gemerkt werden nur verbrauchte.
pub fn issue_challenge(rp_id: &str, now: f64) -> String {
    let mut head = vec![0u8; 24];
    SystemRandom::new().fill(&mut head).expect("csprng");
    head.extend_from_slice(&((now + CHALLENGE_TTL_S) as u64).to_be_bytes());
    let mac = challenge_mac(rp_id, &head);
    head.extend_from_slice(&mac);
    URL_SAFE_NO_PAD.encode(head)
}

/// Prüft eine Challenge und verbraucht sie (in SQLite, übersteht also einen Neustart).
pub fn consume_challenge(challenge: &str, expected_rp_id: &str, now: f64) -> bool {
    let Ok(raw) = URL_SAFE_NO_PAD.decode(challenge.as_bytes()) else { return false };
    if raw.len() != 56 || !security::compare_digest(&raw[32..], &challenge_mac(expected_rp_id, &raw[..32])) {
        return false;
    }
    let exp = u64::from_be_bytes(raw[24..32].try_into().expect("8 Bytes")) as f64;
    if exp <= now {
        return false;
    }
    super::once::consume("passkey", challenge, exp)
}

/// Verifiziert eine WebAuthn-Assertion kryptografisch via `aws-lc-rs`.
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
        -257 => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pub_key_bytes)
            .verify(&signed, signature)
            .map_err(|_| "RS256-Signatur ungültig")?,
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

/// POST /auth/passkey/verify — verifiziert eine WebAuthn-Assertion echt via `aws-lc-rs`.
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
    let fail_auth = |bucket: &str, detail: &str| {
        tracing::warn!("passkey verify rejected: {detail}");
        crate::ui::hit(bucket);
        (StatusCode::UNAUTHORIZED, Json(json!({"error": "passkey authentication failed"}))).into_response()
    };
    let cred_id = v.get("credential_id").and_then(Value::as_str).unwrap_or("");
    let challenge = v.get("challenge").and_then(Value::as_str).unwrap_or("");
    // Zuerst die Challenge verbrauchen: Bekannte und unbekannte Passkeys nehmen denselben Weg.
    let rp_id = db::get_setting("webauthn_rp_id").trim().to_string();
    let rp_id = rp_id.as_str();
    if rp_id.is_empty() || !consume_challenge(challenge, rp_id, db::now()) {
        return fail_auth(&bucket, "invalid or expired challenge");
    }
    let Some(cred) = db::q1("SELECT * FROM user_passkeys WHERE credential_id=? AND rp_id=?", &[&cred_id, &rp_id]) else {
        return fail_auth(&bucket, "unknown credential_id");
    };
    let b64 = |k: &str| v.get(k).and_then(Value::as_str).and_then(|s| URL_SAFE_NO_PAD.decode(s.as_bytes()).ok());
    let (Some(cd), Some(ad), Some(sig), Some(pk)) = (
        b64("client_data_json"),
        b64("authenticator_data"),
        b64("signature"),
        base64::engine::general_purpose::STANDARD.decode(cred.str("public_key_b64").as_bytes()).ok(),
    ) else {
        return fail_auth(&bucket, "invalid assertion encoding");
    };
    // Host-Header-Poisoning verhindern: Origin MUSS explizit konfiguriert sein (niemals Fallback auf Host-Header!).
    let expected_origin = match configured_origin() {
        Ok(o) => o,
        Err(r) => return r,
    };
    match verify_assertion(rp_id, &expected_origin, challenge, cred.i64("alg"), &pk, cred.i64("sign_count") as u32, &cd, &ad, &sig) {
        Ok(new_count) => {
            let Some(user) = db::q1("SELECT * FROM users WHERE id=? AND active=1", &[&cred.i64("user_id")]) else {
                return fail_auth(&bucket, "user inactive");
            };
            let uv_set = (ad[32] & 0x04) != 0;
            if !uv_set && db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&user.i64("id")]).is_some_and(|r| r.bool("enabled")) {
                return fail_auth(&bucket, "2fa enabled without uv");
            }
            let updated = db::ex_count(
                "UPDATE user_passkeys SET sign_count=? WHERE credential_id=? AND (sign_count=0 OR sign_count<?)",
                &[&(new_count as i64), &cred_id, &(new_count as i64)],
            );
            if updated == 0 {
                return fail_auth(&bucket, "sign_count replay");
            }
            db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&db::now(), &user.i64("id")]);
            let resp = (StatusCode::OK, Json(json!({"ok": true, "user_id": cred.i64("user_id"), "sign_count": new_count}))).into_response();
            crate::pages::set_session(resp, &user)
        }
        Err(msg) => fail_auth(&bucket, msg),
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

/// Minimaler, strikter CBOR-Parser für COSE_Key (RFC 8152) in WebAuthn `authenticatorData`.
/// Unterstützt ES256 (`kty=2, alg=-7, crv=1, x(32), y(32)`) und Ed25519 (`kty=1, alg=-8, crv=6, x(32)`)
/// und RS256 (`kty=3, alg=-257, n, e`).
fn cbor_read_len(data: &[u8], pos: &mut usize, add: u8) -> Result<usize, &'static str> {
    let val = match add {
        0..=23 => add as u64,
        24 => {
            let b = *data.get(*pos).ok_or("COSE_Key abgeschnitten")?;
            *pos += 1;
            b as u64
        }
        25 => {
            let s = data.get(*pos..*pos + 2).ok_or("COSE_Key abgeschnitten")?;
            *pos += 2;
            u16::from_be_bytes([s[0], s[1]]) as u64
        }
        26 => {
            let s = data.get(*pos..*pos + 4).ok_or("COSE_Key abgeschnitten")?;
            *pos += 4;
            u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64
        }
        _ => return Err("COSE_Key Längenangabe nicht unterstützt"),
    };
    usize::try_from(val).map_err(|_| "COSE_Key Länge zu groß")
}

fn cbor_read_int(data: &[u8], pos: &mut usize) -> Result<i64, &'static str> {
    let head = *data.get(*pos).ok_or("COSE_Key abgeschnitten")?;
    *pos += 1;
    let major = head >> 5;
    let add = head & 0x1f;
    let mag = cbor_read_len(data, pos, add)? as i64;
    match major {
        0 => Ok(mag),
        1 => Ok(-1 - mag),
        _ => Err("COSE_Key erwartet Integer"),
    }
}

fn cbor_skip(data: &[u8], pos: &mut usize, depth: usize) -> Result<(), &'static str> {
    if depth > 8 {
        return Err("COSE_Key Verschachtelung zu tief");
    }
    let head = *data.get(*pos).ok_or("COSE_Key abgeschnitten")?;
    *pos += 1;
    let major = head >> 5;
    let add = head & 0x1f;
    match major {
        0 | 1 => {
            let _ = cbor_read_len(data, pos, add)?;
        }
        2 | 3 => {
            let n = cbor_read_len(data, pos, add)?;
            let end = pos.checked_add(n).ok_or("COSE_Key Länge ungültig")?;
            if end > data.len() {
                return Err("COSE_Key String abgeschnitten");
            }
            *pos = end;
        }
        4 => {
            let n = cbor_read_len(data, pos, add)?;
            if n > 32 {
                return Err("COSE_Key Array zu groß");
            }
            for _ in 0..n {
                cbor_skip(data, pos, depth + 1)?;
            }
        }
        5 => {
            let n = cbor_read_len(data, pos, add)?;
            if n > 32 {
                return Err("COSE_Key Map zu groß");
            }
            for _ in 0..n {
                cbor_skip(data, pos, depth + 1)?;
                cbor_skip(data, pos, depth + 1)?;
            }
        }
        6 => {
            let _ = cbor_read_len(data, pos, add)?;
            cbor_skip(data, pos, depth + 1)?;
        }
        7 => match add {
            0..=23 => {}
            24 => {
                *pos = pos.checked_add(1).filter(|&p| p <= data.len()).ok_or("COSE_Key abgeschnitten")?;
            }
            25 => {
                *pos = pos.checked_add(2).filter(|&p| p <= data.len()).ok_or("COSE_Key abgeschnitten")?;
            }
            26 => {
                *pos = pos.checked_add(4).filter(|&p| p <= data.len()).ok_or("COSE_Key abgeschnitten")?;
            }
            27 => {
                *pos = pos.checked_add(8).filter(|&p| p <= data.len()).ok_or("COSE_Key abgeschnitten")?;
            }
            _ => return Err("COSE_Key Simple-Value nicht unterstützt"),
        },
        _ => return Err("COSE_Key ungültiger Typ"),
    }
    Ok(())
}

fn parse_cose_pubkey(data: &[u8]) -> Result<(i64, Vec<u8>), &'static str> {
    let mut pos = 0usize;
    let head = *data.get(pos).ok_or("COSE_Key fehlt")?;
    pos += 1;
    if (head >> 5) != 5 {
        return Err("COSE_Key muss CBOR-Map sein");
    }
    let count = cbor_read_len(data, &mut pos, head & 0x1f)?;
    if count == 0 || count > 16 {
        return Err("COSE_Key Map-Größe ungültig");
    }
    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut crv: Option<i64> = None;
    let mut n: Option<Vec<u8>> = None;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;
    for _ in 0..count {
        let key = cbor_read_int(data, &mut pos)?;
        let vh = *data.get(pos).ok_or("COSE_Key Wert fehlt")?;
        let vm = vh >> 5;
        let va = vh & 0x1f;
        match (key, vm) {
            (1, 0 | 1) => kty = Some(cbor_read_int(data, &mut pos)?),
            (3, 0 | 1) => alg = Some(cbor_read_int(data, &mut pos)?),
            (-1, 0 | 1) => crv = Some(cbor_read_int(data, &mut pos)?),
            // RSA: -1 = Modulus n (EC-Schlüssel tragen hier die Kurve als Zahl)
            (-1, 2) => {
                pos += 1;
                let blen = cbor_read_len(data, &mut pos, va)?;
                let b = data.get(pos..pos + blen).ok_or("COSE_Key Byte-String abgeschnitten")?;
                pos += blen;
                n = Some(b.to_vec());
            }
            (-2, 2) => {
                pos += 1;
                let blen = cbor_read_len(data, &mut pos, va)?;
                let b = data.get(pos..pos + blen).ok_or("COSE_Key Byte-String abgeschnitten")?;
                pos += blen;
                x = Some(b.to_vec());
            }
            (-3, 2) => {
                pos += 1;
                let blen = cbor_read_len(data, &mut pos, va)?;
                let b = data.get(pos..pos + blen).ok_or("COSE_Key Byte-String abgeschnitten")?;
                pos += blen;
                y = Some(b.to_vec());
            }
            _ => cbor_skip(data, &mut pos, 0)?,
        }
    }
    match (kty, alg, crv) {
        (Some(2), Some(-7), Some(1)) => {
            let (Some(xb), Some(yb)) = (x, y) else {
                return Err("COSE_Key ES256: x/y Koordinate fehlt");
            };
            if xb.len() != 32 || yb.len() != 32 {
                return Err("COSE_Key ES256: x/y müssen 32 Bytes lang sein");
            }
            let mut pk = Vec::with_capacity(65);
            pk.push(0x04);
            pk.extend_from_slice(&xb);
            pk.extend_from_slice(&yb);
            Ok((-7, pk))
        }
        (Some(1), Some(-8), Some(6)) => {
            let Some(xb) = x else {
                return Err("COSE_Key Ed25519: x fehlt");
            };
            if xb.len() != 32 {
                return Err("COSE_Key Ed25519: x muss 32 Bytes lang sein");
            }
            Ok((-8, xb))
        }
        (Some(3), Some(-257), None) => {
            let (Some(n), Some(e)) = (n, x) else {
                return Err("COSE_Key RS256: n/e fehlt");
            };
            if !(256..=1024).contains(&n.len()) || n[0] == 0 || !(1..=8).contains(&e.len()) {
                return Err("COSE_Key RS256: Modulus muss 2048 bis 8192 Bit haben");
            }
            Ok((-257, rsa_public_key_der(&n, &e)))
        }
        _ => Err("COSE_Key Algorithmus/Kurve nicht unterstützt (nur ES256/-7, Ed25519/-8 oder RS256/-257)"),
    }
}

/// `RSAPublicKey` nach PKCS#1 (`SEQUENCE { INTEGER n, INTEGER e }`), das Format für die Signaturprüfung.
fn rsa_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            let len: Vec<u8> = body.len().to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
            out.push(0x80 | len.len() as u8);
            out.extend(len);
        }
        out.extend_from_slice(body);
        out
    }
    fn int(v: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
        if v.first().is_none_or(|b| b & 0x80 != 0) {
            v.insert(0, 0);
        }
        tlv(2, &v)
    }
    tlv(0x30, &[int(n), int(e)].concat())
}

/// Verifiziert `clientDataJSON` und `authenticatorData` einer `webauthn.create`-Registrierung
/// und gibt `(alg, raw_public_key_bytes)` **direkt aus dem COSE_Key in `authenticatorData`** zurück!
pub fn verify_registration(
    rp_id: &str,
    expected_origin: &str,
    expected_challenge: &str,
    cred_id_bytes: &[u8],
    client_data_json: &[u8],
    auth_data: &[u8],
) -> Result<(i64, Vec<u8>), &'static str> {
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
    // W3C WebAuthn §7.1: AT-Flag (0x40, attestedCredentialData) ist bei der Registrierung PFLICHT!
    if (flags & 0x40) == 0 {
        return Err("Attested-Credential-Data-Flag (AT) fehlt");
    }
    if auth_data.len() < 55 {
        return Err("authenticatorData AT-Block zu kurz");
    }
    let cid_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cose_start = 55usize.checked_add(cid_len).ok_or("authenticatorData Länge ungültig")?;
    if auth_data.len() <= cose_start {
        return Err("authenticatorData COSE_Key fehlt");
    }
    let embedded = &auth_data[55..cose_start];
    if !security::compare_digest(embedded, cred_id_bytes) {
        return Err("credential_id stimmt nicht mit authenticatorData überein");
    }
    parse_cose_pubkey(&auth_data[cose_start..])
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
    let params: Vec<Value> = ALGS.iter().map(|a| json!({"type": "public-key", "alg": a})).collect();
    (StatusCode::OK, [("cache-control", "no-store")], Json(json!({"challenge": ch, "rpId": rp, "pubKeyCredParams": params}))).into_response()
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
    // SSO-Konten tragen `sso$…` statt eines Passwort-Hashes – das ist kein lokales Passwort.
    let pw_hash = Some(u.str("pw_hash")).filter(|h| security::has_password_hash(h)).unwrap_or_default().to_string();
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
        if pw.is_empty() || pw.len() > security::MAX_PW_BYTES || !security::verify_password_async(pw.to_string(), Some(pw_hash)).await {
            crate::ui::hit(&bucket);
            return (StatusCode::FORBIDDEN, Json(json!({"error": "Aktuelles Passwort fehlt oder ist falsch"}))).into_response();
        }
    }
    if totp_on {
        let code = v.get("totp_code").and_then(Value::as_str).unwrap_or("").trim();
        let ok_2fa = !code.is_empty() && crate::ext::security_ext::totp_handlers::verify_and_consume(uid, code).unwrap_or(false);
        if !ok_2fa {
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
    let Some(cred_id_bytes) = (!cred_id.is_empty() && cred_id.len() <= 512)
        .then(|| URL_SAFE_NO_PAD.decode(cred_id.trim_end_matches('=')).ok())
        .flatten()
    else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "ungültige credential_id"}))).into_response();
    };
    let b64u = |k: &str| v.get(k).and_then(Value::as_str).and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=').as_bytes()).ok());
    let (Some(cd), Some(ad)) = (b64u("client_data_json"), b64u("authenticator_data")) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "client_data_json und authenticator_data (Base64URL) erforderlich"}))).into_response();
    };
    let (alg, pk_bytes) = match verify_registration(rp, &expected_origin, challenge, &cred_id_bytes, &cd, &ad) {
        Ok(x) => x,
        Err(msg) => {
            crate::ui::hit(&bucket);
            return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
        }
    };
    // Optional: falls der Client public_key_b64 mitliefert, muss er exakt zum COSE_Key passen.
    if let Some(opt_pk_s) = v.get("public_key_b64").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        let Ok(opt_pk) = URL_SAFE_NO_PAD.decode(opt_pk_s.trim().trim_end_matches('=').as_bytes()) else {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": "public_key_b64 ungültig"}))).into_response();
        };
        if !security::compare_digest(&opt_pk, &pk_bytes) {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": "public_key_b64 stimmt nicht mit COSE_Key in authenticatorData überein"}))).into_response();
        }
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
