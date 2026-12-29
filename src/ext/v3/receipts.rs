//! Ed25519 Signed Residency Receipts (`X-LR-Receipt: 1`) + `GET /.well-known/jwks.json`.
//!
//! Nutzt `aws_lc_rs::signature::Ed25519KeyPair` – dieselbe Krypto-Bibliothek wie TLS.
//! Der PKCS#8-Seed wird Fernet-verschlüsselt in `settings` (`receipt_ed25519_pkcs8_enc`) gespeichert.

use std::sync::LazyLock;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use parking_lot::Mutex;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::db::{self, RowExt};
use crate::security;

const SETTING_KEY: &str = "receipt_ed25519_pkcs8_enc";

struct CachedKey {
    pkcs8: Vec<u8>,
    kid: String,
    pub_raw: [u8; 32],
}

static SIGNING_KEY: LazyLock<Mutex<Option<CachedKey>>> = LazyLock::new(|| Mutex::new(None));

fn load_or_create() -> Result<CachedKey, String> {
    let mut g = SIGNING_KEY.lock();
    if let Some(c) = g.as_ref() {
        return Ok(CachedKey { pkcs8: c.pkcs8.clone(), kid: c.kid.clone(), pub_raw: c.pub_raw });
    }
    let stored = db::get_setting(SETTING_KEY);
    let pkcs8 = if !stored.is_empty() {
        let dec = security::decrypt(Some(&stored));
        if dec.is_empty() {
            return Err("Receipt-Signing-Key konnte nicht entschlüsselt werden".into());
        }
        base64::engine::general_purpose::STANDARD
            .decode(dec.as_bytes())
            .map_err(|_| "Receipt-Signing-Key ungültig kodiert".to_string())?
    } else {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "Ed25519-Key-Erzeugung fehlgeschlagen".to_string())?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(doc.as_ref());
        let enc = security::encrypt(&b64);
        if enc.is_empty() {
            return Err("Receipt-Signing-Key konnte nicht verschlüsselt werden".into());
        }
        // INSERT OR IGNORE verhindert Überschreiben bei gleichzeitigem Kaltstart mehrerer Nodes.
        // Schlägt das Speichern fehl, gibt es keine Quittung: ein nur im RAM lebender Key würde nach dem
        // Neustart alle ausgestellten Quittungen unprüfbar machen.
        db::try_ex("INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v WHERE settings.v=''", &[&SETTING_KEY, &enc])
            .map_err(|e| format!("Receipt-Signing-Key konnte nicht gespeichert werden: {e}"))?;
        let winner = db::q1("SELECT v FROM settings WHERE k=?", &[&SETTING_KEY])
            .map(|r| r.str("v").to_string())
            .filter(|w| !w.is_empty())
            .ok_or("Receipt-Signing-Key konnte nicht gespeichert werden")?;
        base64::engine::general_purpose::STANDARD
            .decode(security::decrypt(Some(&winner)).as_bytes())
            .map_err(|_| "Receipt-Signing-Key ungültig kodiert".to_string())?
    };
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| "Ed25519-PKCS#8 ungültig".to_string())?;
    let mut pub_raw = [0u8; 32];
    pub_raw.copy_from_slice(kp.public_key().as_ref());
    let mut h = Sha256::new();
    h.update(pub_raw);
    let kid = hex::encode(&h.finalize()[..8]);
    let c = CachedKey { pkcs8, kid, pub_raw };
    *g = Some(CachedKey { pkcs8: c.pkcs8.clone(), kid: c.kid.clone(), pub_raw: c.pub_raw });
    Ok(c)
}

/// Setzt den In-Memory-Key-Cache zurück (für Tests).
pub fn clear_cache() {
    *SIGNING_KEY.lock() = None;
}

/// Öffentliches JWK-Set (`GET /.well-known/jwks.json`).
pub fn jwks_json() -> Result<Value, String> {
    let k = load_or_create()?;
    Ok(json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": k.kid,
            "x": URL_SAFE_NO_PAD.encode(k.pub_raw),
        }]
    }))
}

pub async fn jwks_handler() -> Response {
    match jwks_json() {
        Ok(v) => (
            StatusCode::OK,
            [("cache-control", "public, max-age=300"), ("x-content-type-options", "nosniff")],
            Json(v),
        )
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "jwks unavailable"}))).into_response(),
    }
}

/// Signiert eine Residency-Quittung als kompaktes EdDSA-JWS.
pub fn sign_receipt(payload: &Value) -> Result<(String, String), String> {
    let k = load_or_create()?;
    let kp = Ed25519KeyPair::from_pkcs8(&k.pkcs8).map_err(|_| "Ed25519-Key ungültig".to_string())?;
    let hdr = json!({"alg": "EdDSA", "typ": "lr-receipt+jwt", "kid": k.kid});
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).map_err(|e| e.to_string())?);
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).map_err(|e| e.to_string())?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = kp.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok((format!("{signing_input}.{s_b64}"), k.kid))
}

/// Verifiziert ein kompaktes EdDSA-JWS gegen das aktuelle JWKS (für Tests/Selfcheck).
pub fn verify_receipt(jws: &str) -> Result<Value, String> {
    let mut parts = jws.split('.');
    let h_b64 = parts.next().ok_or("Header fehlt")?;
    let p_b64 = parts.next().ok_or("Payload fehlt")?;
    let s_b64 = parts.next().ok_or("Signatur fehlt")?;
    if parts.next().is_some() {
        return Err("Ungültiges JWS-Format".into());
    }
    let k = load_or_create()?;
    let sig_bytes = URL_SAFE_NO_PAD.decode(s_b64.as_bytes()).map_err(|_| "Signatur-Base64 ungültig")?;
    let pk = aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, &k.pub_raw);
    let msg = format!("{h_b64}.{p_b64}");
    pk.verify(msg.as_bytes(), &sig_bytes).map_err(|_| "Ed25519-Signatur ungültig")?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(p_b64.as_bytes()).map_err(|_| "Payload-Base64 ungültig")?;
    serde_json::from_slice(&payload_bytes).map_err(|_| "Payload-JSON ungültig".into())
}

/// Erstellt, signiert und speichert eine Residency-Quittung zu einer Request-ID.
#[allow(clippy::too_many_arguments)]
pub fn issue_and_store(
    req_id: &str,
    user_id: i64,
    model: &str,
    provider_region: &str,
    geo: &str,
    zdr: bool,
    tokens_in: i64,
    tokens_out: i64,
    cost: f64,
) -> Option<String> {
    let ts = db::now();
    let mut h = Sha256::new();
    h.update(format!("{req_id}|{model}|{tokens_in}|{tokens_out}|{cost:.8}").as_bytes());
    let usage_hash = hex::encode(h.finalize());
    let third_country = !matches!(geo, "eu" | "local" | "eu+local");
    let payload = json!({
        "iss": crate::brand::site_name(),
        "ts": ts,
        "req_id": req_id,
        "model": model,
        "provider_region": provider_region,
        "geo": geo,
        "zdr": zdr,
        "guardrail_version": crate::config::VERSION,
        "usage_hash": usage_hash,
        "third_country_transfer": third_country,
    });
    let (jws, kid) = sign_receipt(&payload).ok()?;
    let _ = db::try_ex(
        "INSERT OR REPLACE INTO usage_receipts(req_id, user_id, kid, jws, payload_json, created_at) VALUES(?,?,?,?,?,?)",
        &[&req_id, &user_id, &kid, &jws, &payload.to_string(), &ts],
    );
    Some(jws)
}

/// Lädt die gespeicherte Quittung für `req_id` (strikt auf `user_id` begrenzt).
pub fn get_for_user(req_id: &str, user_id: i64) -> Option<Value> {
    let row = db::q1("SELECT kid, jws, payload_json, created_at FROM usage_receipts WHERE req_id=? AND user_id=?", &[&req_id, &user_id])?;
    let payload: Value = serde_json::from_str(row.str("payload_json")).unwrap_or(json!({}));
    Some(json!({
        "kid": row.str("kid"),
        "jws": row.str("jws"),
        "payload": payload,
        "created_at": row.f64("created_at"),
    }))
}
