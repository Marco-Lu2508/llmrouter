//! OpenID Connect (Authorization Code + PKCE S256), mehrere Anbieter: /auth/oidc/{slug}/start|callback.
pub mod claims;
pub mod disc;
pub mod form;
pub mod jwt;
pub mod routes;
pub mod verify;

use axum::Router;
use serde_json::Value;

use super::Idp;
use crate::state::AppState;

pub use form::{Form, parse_form};

pub fn router() -> Router<AppState> {
    routes::router()
}

/// „Verbindung testen“: Discovery + JWKS laden → „Discovery ok · N Signaturschlüssel · Endpunkte: …“.
pub async fn test(idp: &Idp) -> Result<String, String> {
    let issuer = idp.cfg_str("issuer");
    if issuer.is_empty() {
        return Err("Erst eine Issuer-URL speichern".into());
    }
    let doc = disc::discover(&issuer, true).await.map_err(|e| e.0)?;
    let jwks_uri = doc.get("jwks_uri").and_then(Value::as_str).unwrap_or("").to_string();
    let keys = disc::jwks(&jwks_uri, true).await.map_err(|e| e.0)?;
    let ep = |k: &str| doc.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let algs: Vec<String> = doc
        .get("id_token_signing_alg_values_supported")
        .and_then(Value::as_array)
        .map(|a| a.iter().take(6).filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let alg_txt = if algs.is_empty() { "?".to_string() } else { algs.join(", ") };
    Ok(format!(
        "Discovery ok · {} Signaturschlüssel · Endpunkte: Autorisierung {}, Token {}, JWKS {} · Algorithmen: {alg_txt}",
        keys.len(),
        ep("authorization_endpoint"),
        ep("token_endpoint"),
        jwks_uri
    ))
}
