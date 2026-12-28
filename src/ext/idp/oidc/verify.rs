//! id_token prüfen: Signatur (JWKS), iss, aud/azp, exp/iat (60 s Spielraum), nonce. HS*/none verwirft `jwt::parse`.
use serde_json::{Map, Value};

use super::disc::{self, OidcError};
use super::jwt;
use crate::db;
use crate::security;

pub const LEEWAY: f64 = 60.0;

pub async fn verify_id_token(token: &str, doc: &Map<String, Value>, client_id: &str, nonce: &str, jwks_uri: &str) -> Result<Map<String, Value>, OidcError> {
    let p = jwt::parse(token).map_err(OidcError)?;
    let kind = jwt::alg_kind(&p.alg).map(|(k, _)| k).unwrap_or("");
    let cands = |keys: &[Value]| -> Vec<Map<String, Value>> {
        keys.iter()
            .filter_map(|k| k.as_object())
            .filter(|k| k.get("kty").and_then(Value::as_str) == Some(kind))
            .filter(|k| match (&p.kid, k.get("kid").and_then(Value::as_str)) {
                (Some(kid), Some(kk)) => kid == kk,
                (Some(_), None) => false,
                (None, _) => true,
            })
            .filter(|k| matches!(k.get("use").and_then(Value::as_str), None | Some("sig")))
            .filter(|k| match k.get("alg").and_then(Value::as_str) {
                Some(a) => a == p.alg,
                None => true,
            })
            .cloned()
            .collect()
    };
    let mut keys = cands(&disc::jwks(jwks_uri, false).await?);
    if keys.is_empty() {
        keys = cands(&disc::jwks(jwks_uri, true).await?);
    }
    if !keys.iter().any(|k| jwt::verify_sig(&p.alg, k, &p.signing_input, &p.sig)) {
        return Err("Ungültiges id_token (Signatur)".into());
    }
    let now = db::now();
    let claims = &p.claims;
    let iss_c = claims.get("iss").and_then(Value::as_str).unwrap_or("").trim_end_matches('/');
    let iss_d = doc.get("issuer").and_then(Value::as_str).unwrap_or("").trim_end_matches('/');
    if iss_c != iss_d {
        return Err("Ungültiges id_token (Aussteller)".into());
    }
    let auds: Vec<Value> = match claims.get("aud") {
        Some(Value::Array(a)) => a.clone(),
        Some(v) => vec![v.clone()],
        None => vec![Value::Null],
    };
    if !auds.iter().any(|a| a.as_str() == Some(client_id)) {
        return Err("Ungültiges id_token (Empfänger)".into());
    }
    // OIDC Core §3.1.3.7: azp prüfen, wenn gesetzt; bei mehreren aud-Einträgen verpflichtend.
    if let Some(azp) = claims.get("azp").filter(|v| !v.is_null()) {
        if azp.as_str() != Some(client_id) {
            return Err("Ungültiges id_token (azp)".into());
        }
    } else if auds.len() > 1 {
        return Err("Ungültiges id_token (azp fehlt bei mehreren aud-Werten)".into());
    }
    let exp = match claims.get("exp") {
        Some(Value::Number(n)) => n.as_f64().filter(|x| x.is_finite()),
        _ => None,
    };
    let Some(exp) = exp else {
        return Err("Ungültiges id_token (exp fehlt oder ungültig)".into());
    };
    if exp + LEEWAY < now {
        return Err("id_token abgelaufen – bitte erneut anmelden".into());
    }
    if let Some(nbf) = claims.get("nbf").filter(|v| !v.is_null()) {
        let Some(nbf) = nbf.as_f64().filter(|x| x.is_finite()) else {
            return Err("Ungültiges id_token (nbf ungültig)".into());
        };
        if nbf - LEEWAY > now {
            return Err("Ungültiges id_token (nbf in der Zukunft)".into());
        }
    }
    if let Some(iat) = claims.get("iat").filter(|v| !v.is_null()) {
        let Some(iat) = iat.as_f64().filter(|x| x.is_finite()) else {
            return Err("Ungültiges id_token (iat ungültig)".into());
        };
        if iat - LEEWAY > now {
            return Err("Ungültiges id_token (iat in der Zukunft)".into());
        }
    }
    let nonce_ok = match claims.get("nonce").and_then(Value::as_str) {
        Some(n) => !nonce.is_empty() && security::compare_digest(n.as_bytes(), nonce.as_bytes()),
        None => false,
    };
    if !nonce_ok {
        return Err("Ungültiges id_token (nonce)".into());
    }
    Ok(claims.clone())
}
