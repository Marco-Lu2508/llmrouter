//! Passkeys / WebAuthn (FIDO2) & SAML 2.0 — strikt Fail-Closed Guardrail-Module.
//!
//! Bewusst **keine** selbstgestrickte XMLDSig-/CBOR-Kryptografie:
//! - SAML prüft XML streng gegen XXE (`<!DOCTYPE`/`<!ENTITY` sofort verboten).
//! - Login/Assertion-Verifikation liefert ehrlich `501 Not Implemented`, bis eine geprüfte
//!   externe Verifier-Crate (z. B. `webauthn-rs` / `samael`) aktiviert ist.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Lehnt XML mit potenzieller XXE-/Billion-Laughs-Payload sofort ab.
pub fn saml_xml_safe(xml: &str) -> Result<(), &'static str> {
    if xml.len() > 256 * 1024 {
        return Err("SAML XML zu groß");
    }
    let up = xml.to_ascii_uppercase();
    if up.contains("<!DOCTYPE") || up.contains("<!ENTITY") || up.contains("SYSTEM ") {
        return Err("SAML XML mit DTD/ENTITY ist aus Sicherheitsgründen verboten");
    }
    Ok(())
}

/// Fail-Closed Endpunkt für Passkey-/WebAuthn-Assertions (kein Fake-Bypass!).
pub async fn passkey_unavailable() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": {
                "code": "webauthn_not_enabled",
                "message": "Passkeys/WebAuthn benötigen das optionale webauthn-rs Feature (Fail-Closed deaktiviert)."
            }
        })),
    )
        .into_response()
}

/// Fail-Closed Endpunkt für SAML-2.0-ACS (kein unsignierter Assertion-Accept!).
pub async fn saml_unavailable() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": {
                "code": "saml_not_enabled",
                "message": "SAML 2.0 SSO benötigt einen externen XMLDSig-Verifier (Fail-Closed deaktiviert)."
            }
        })),
    )
        .into_response()
}
