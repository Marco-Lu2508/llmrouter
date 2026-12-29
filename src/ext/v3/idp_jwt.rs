//! Optionale direkte IdP-JWT-API-Authentifizierung (additiv zu `sk-lr-...`-Keys!).
//!
//! Prüft `RS256`- und `EdDSA`-Signatur gegen ein gecachtes JWKS via `ring` (SSRF-sicher
//! über `net::public::fetch_limited`), validiert `exp`/`nbf`/`iss`/`aud` **Fail-Closed**,
//! und mappt `email`/`sub` auf einen aktiven lokalen User.

use std::collections::HashMap;
use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use parking_lot::Mutex;
use ring::signature::{ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use serde_json::Value;

use crate::db::{self, Row, RowExt};
use crate::net;

static JWKS_CACHE: LazyLock<Mutex<HashMap<String, (Value, f64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const JWKS_TTL_S: f64 = 300.0;

/// Prüft, ob IdP-JWT-API-Auth explizit aktiviert wurde.
pub fn enabled() -> bool {
    db::get_setting("idp_jwt_api_on") == "1"
}

/// Validiert einen JWT-Claim-Satz strikt (Fail-Closed).
pub fn validate_claims(claims: &Value, expected_iss: &str, expected_aud: &str, now: f64) -> Result<String, String> {
    let exp = claims.get("exp").and_then(Value::as_f64).ok_or("exp Claim fehlt")?;
    if !exp.is_finite() || now >= exp {
        return Err("JWT abgelaufen".into());
    }
    if let Some(nbf_v) = claims.get("nbf") {
        let Some(nbf) = nbf_v.as_f64().filter(|x| x.is_finite()) else {
            return Err("JWT nbf Claim ungültig".into());
        };
        if now + 30.0 < nbf {
            return Err("JWT noch nicht gültig (nbf)".into());
        }
    }
    if !expected_iss.is_empty() && claims.get("iss").and_then(Value::as_str) != Some(expected_iss) {
        return Err("JWT iss stimmt nicht überein".into());
    }
    if !expected_aud.is_empty() {
        let aud_ok = match claims.get("aud") {
            Some(Value::String(s)) => s == expected_aud,
            Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(expected_aud)),
            _ => false,
        };
        if !aud_ok {
            return Err("JWT aud stimmt nicht überein".into());
        }
    }
    // email_verified Pflicht bei email-Claim; kein blinder sub-Fallback gegen users.email!
    if let Some(em) = claims.get("email").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        if claims.get("email_verified").and_then(Value::as_bool) != Some(true) {
            return Err("JWT email_verified ist nicht true".into());
        }
        return Ok(em.to_string());
    }
    Err("JWT verifizierter email-Claim fehlt".into())
}

/// Verifiziert einen JWT (EdDSA oder RS256) gegen ein JWK-Set und gibt die Claims zurück.
pub fn verify_with_jwks(token: &str, jwks: &Value) -> Result<Value, String> {
    let mut parts = token.split('.');
    let h_b64 = parts.next().ok_or("JWT Header fehlt")?;
    let p_b64 = parts.next().ok_or("JWT Payload fehlt")?;
    let s_b64 = parts.next().ok_or("JWT Signatur fehlt")?;
    if parts.next().is_some() {
        return Err("JWT Format ungültig".into());
    }
    let hdr: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h_b64.as_bytes()).map_err(|_| "Header-Base64 ungültig")?)
        .map_err(|_| "Header-JSON ungültig")?;
    let alg = hdr.get("alg").and_then(Value::as_str).ok_or("JWT alg fehlt")?;
    let kid = hdr.get("kid").and_then(Value::as_str);
    if !matches!(alg, "EdDSA" | "RS256") {
        return Err(format!("Nicht unterstützter JWT-Algorithmus: {alg}"));
    }
    let sig = URL_SAFE_NO_PAD.decode(s_b64.as_bytes()).map_err(|_| "Signatur-Base64 ungültig")?;
    let msg = format!("{h_b64}.{p_b64}");
    let keys = jwks.get("keys").and_then(Value::as_array).ok_or("JWKS keys fehlen")?;
    for k in keys {
        if let Some(u) = k.get("use").and_then(Value::as_str)
            && u != "sig"
        {
            continue;
        }
        if let Some(want_kid) = kid
            && k.get("kid").and_then(Value::as_str) != Some(want_kid)
        {
            continue;
        }
        match alg {
            "EdDSA" if k.get("kty").and_then(Value::as_str) == Some("OKP") && k.get("crv").and_then(Value::as_str) == Some("Ed25519") => {
                if let Some(x) = k.get("x").and_then(Value::as_str)
                    && let Ok(xb) = URL_SAFE_NO_PAD.decode(x.as_bytes())
                    && UnparsedPublicKey::new(&ED25519, xb).verify(msg.as_bytes(), &sig).is_ok()
                {
                    let payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p_b64.as_bytes()).map_err(|_| "Payload-Base64 ungültig")?)
                        .map_err(|_| "Payload-JSON ungültig")?;
                    return Ok(payload);
                }
            }
            "RS256" if k.get("kty").and_then(Value::as_str) == Some("RSA") => {
                if let (Some(n), Some(e)) = (k.get("n").and_then(Value::as_str), k.get("e").and_then(Value::as_str))
                    && let (Ok(nb), Ok(eb)) = (URL_SAFE_NO_PAD.decode(n.as_bytes()), URL_SAFE_NO_PAD.decode(e.as_bytes()))
                {
                    // DER-codiertes RSAPublicKey (SEQUENCE { INTEGER n, INTEGER e }) für ring.
                    let der = encode_rsa_der(&nb, &eb);
                    if UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, der).verify(msg.as_bytes(), &sig).is_ok() {
                        let payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p_b64.as_bytes()).map_err(|_| "Payload-Base64 ungültig")?)
                            .map_err(|_| "Payload-JSON ungültig")?;
                        return Ok(payload);
                    }
                }
            }
            _ => {}
        }
    }
    Err("Keine passende JWKS-Signatur gefunden".into())
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n <= 0xff {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, (n & 0xff) as u8]
    }
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let need_pad = trimmed.first().is_some_and(|b| b & 0x80 != 0);
    let mut out = vec![0x02];
    out.extend(der_len(trimmed.len() + usize::from(need_pad)));
    if need_pad {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    out
}

fn encode_rsa_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut inner = der_int(n);
    inner.extend(der_int(e));
    let mut seq = vec![0x30];
    seq.extend(der_len(inner.len()));
    seq.extend(inner);
    seq
}

/// Löst einen validierten JWT-Claim-Satz bevorzugt über `user_identities` (an `idps.config.issuer` bzw.
/// `idp_jwt_idp_id` gebunden!) auf. Nur wenn kein passender `idps`-Eintrag konfiguriert ist, wird auf
/// einen verifizierten `email`-Claim (`email_verified == true`) gegen `users.email` zurückgefallen.
pub fn resolve_user_from_claims(claims: &Value, expected_iss: &str, expected_aud: &str, now: f64) -> Option<Row> {
    let exp = claims.get("exp").and_then(Value::as_f64)?;
    if !exp.is_finite() || now >= exp {
        return None;
    }
    if let Some(nbf_v) = claims.get("nbf") {
        let nbf = nbf_v.as_f64().filter(|x| x.is_finite())?;
        if now + 30.0 < nbf {
            return None;
        }
    }
    if expected_iss.trim().is_empty() || expected_aud.trim().is_empty() {
        return None;
    }
    if claims.get("iss").and_then(Value::as_str) != Some(expected_iss) {
        return None;
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == expected_aud,
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(expected_aud)),
        _ => false,
    };
    if !aud_ok {
        return None;
    }
    // 1) Passenden IdP anhand von `idp_jwt_idp_id` oder `idps.config.issuer` suchen.
    let norm_iss = expected_iss.trim().trim_end_matches('/');
    let pinned_idp: Option<i64> = db::get_setting("idp_jwt_idp_id").trim().parse::<i64>().ok().filter(|&id| id > 0);
    let mut matched_idp_ids: Vec<i64> = Vec::new();
    if let Some(pid) = pinned_idp {
        if db::q1("SELECT id FROM idps WHERE id=? AND enabled=1", &[&pid]).is_some() {
            matched_idp_ids.push(pid);
        } else {
            return None;
        }
    } else {
        for r in db::q("SELECT id, config FROM idps WHERE enabled=1", &[]) {
            if let Ok(cfg) = serde_json::from_str::<Value>(r.str("config")) {
                let c_iss = cfg.get("issuer").and_then(Value::as_str).unwrap_or("").trim().trim_end_matches('/');
                if !c_iss.is_empty() && c_iss == norm_iss {
                    matched_idp_ids.push(r.i64("id"));
                }
            }
        }
    }
    if !matched_idp_ids.is_empty() {
        let sub = claims.get("sub").and_then(Value::as_str).map(str::trim).unwrap_or("");
        if sub.is_empty() {
            return None;
        }
        for idp_id in matched_idp_ids {
            if let Some(u) = db::q1(
                "SELECT u.* FROM user_identities ui JOIN users u ON u.id=ui.user_id \
                 WHERE ui.idp_id=? AND ui.subject=? AND u.active=1 LIMIT 1",
                &[&idp_id, &sub],
            ) {
                return Some(u);
            }
        }
        // Existiert ein passender IdP, niemals still auf users.email zurückfallen!
        return None;
    }
    // 2) Fallback nur ohne zugeordneten `idps`-Eintrag: verifizierte E-Mail erforderlich.
    let email = validate_claims(claims, expected_iss, expected_aud, now).ok()?;
    let user = db::q1("SELECT * FROM users WHERE LOWER(email)=LOWER(?) AND active=1", &[&email])?;
    if !user.bool("active") {
        return None;
    }
    Some(user)
}

/// Lädt JWKS SSRF-sicher mit TTL-Cache und authentifiziert optional einen Bearer-JWT.
pub async fn authenticate_jwt(token: &str) -> Option<Row> {
    if !enabled() || token.split('.').count() != 3 {
        return None;
    }
    let jwks_url = db::get_setting("idp_jwt_jwks_url");
    let iss = db::get_setting("idp_jwt_iss");
    let aud = db::get_setting("idp_jwt_aud");
    // Fail-Closed: ohne explizites iss & aud niemals fremde JWTs akzeptieren!
    if jwks_url.trim().is_empty() || iss.trim().is_empty() || aud.trim().is_empty() {
        return None;
    }
    let now = db::now();
    let mut used_cache = false;
    let jwks = if let Some((cached, exp)) = JWKS_CACHE.lock().get(&jwks_url).cloned()
        && now < exp
    {
        used_cache = true;
        cached
    } else {
        let u = url::Url::parse(&jwks_url).ok()?;
        let (raw, _ct) = net::public::fetch_limited(&u, &[], 512 * 1024).await?;
        let parsed: Value = serde_json::from_slice(&raw).ok()?;
        {
            let mut cache = JWKS_CACHE.lock();
            if cache.len() >= 128 && !cache.contains_key(&jwks_url) {
                cache.retain(|_, (_, exp)| *exp > now);
                if cache.len() >= 128
                    && let Some(oldest) = cache.iter().min_by(|a, b| a.1.1.total_cmp(&b.1.1)).map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest);
                }
            }
            cache.insert(jwks_url.clone(), (parsed.clone(), now + JWKS_TTL_S));
        }
        parsed
    };
    let claims = match verify_with_jwks(token, &jwks) {
        Ok(c) => c,
        Err(_) if used_cache && !crate::ui::throttled(&format!("jwks-refetch:{jwks_url}"), 1, 10.0) => {
            // Rate-limitierter Sofort-Refresh bei unbekannter kid (IdP-Key-Rotation ohne 5-min Ausfall!).
            crate::ui::hit(&format!("jwks-refetch:{jwks_url}"));
            let u = url::Url::parse(&jwks_url).ok()?;
            let (raw, _ct) = net::public::fetch_limited(&u, &[], 512 * 1024).await?;
            let fresh: Value = serde_json::from_slice(&raw).ok()?;
            JWKS_CACHE.lock().insert(jwks_url.clone(), (fresh.clone(), now + JWKS_TTL_S));
            verify_with_jwks(token, &fresh).ok()?
        }
        Err(_) => return None,
    };
    resolve_user_from_claims(&claims, &iss, &aud, now)
}
