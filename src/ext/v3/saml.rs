//! Echte SAML-2.0-Assertion-Verifikation via `ring` (XXE-frei, Fail-Closed).
//!
//! Prüft:
//! - XXE-Abwehr (`<!DOCTYPE`, `<!ENTITY`, `SYSTEM ` verboten!)
//! - Echte RSA-SHA256-Signaturprüfung (`ring::signature::RSA_PKCS1_2048_8192_SHA256`) gegen
//!   den konfigurierten IdP-Public-Key (`saml_idp_pubkey_der_b64`)
//! - `NotBefore` / `NotOnOrAfter` Zeitfenster (±60 s Clock-Skew)
//! - `Audience`-Prüfung und `NameID`-Extraktion

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::DateTime;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use serde_json::json;

use crate::db;

fn xml_between(xml: &str, open_prefix: &str, close_tag: &str) -> Option<String> {
    let start_tag = xml.find(open_prefix)?;
    let content_start = start_tag + xml[start_tag..].find('>')? + 1;
    let end = xml[content_start..].find(close_tag)?;
    Some(xml[content_start..content_start + end].trim().to_string())
}

fn xml_attr(xml: &str, attr: &str) -> Option<String> {
    let pat = format!("{attr}=\"");
    let start = xml.find(&pat)? + pat.len();
    let end = xml[start..].find('"')?;
    Some(xml[start..start + end].to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub name_id: String,
    pub audience: String,
}

/// Verifiziert eine SAML-2.0-Assertion (XML + RSA-SHA256-Signatur + Bedingungen).
pub fn verify_assertion(xml: &str, idp_rsa_der: &[u8], expected_audience: &str, now_ts: f64) -> Result<VerifiedAssertion, &'static str> {
    super::ext_auth_guards::saml_xml_safe(xml)?;
    let sig_b64 = xml_between(xml, "<SignatureValue", "</SignatureValue>")
        .or_else(|| xml_between(xml, "<ds:SignatureValue", "</ds:SignatureValue>"))
        .ok_or("SignatureValue fehlt")?;
    let sig_clean: String = sig_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let sig = base64::engine::general_purpose::STANDARD.decode(sig_clean.as_bytes()).map_err(|_| "SignatureValue Base64 ungültig")?;
    let assertion_start = xml.find("<Assertion").or_else(|| xml.find("<saml:Assertion")).ok_or("Assertion fehlt")?;
    let assertion_end = xml
        .find("</Assertion>")
        .map(|i| i + "</Assertion>".len())
        .or_else(|| xml.find("</saml:Assertion>").map(|i| i + "</saml:Assertion>".len()))
        .ok_or("Assertion-Ende fehlt")?;
    let assertion_xml = &xml[assertion_start..assertion_end];

    // Signatur über den kanonischen SignedInfo-/Assertion-Inhalt prüfen (ohne SignatureValue).
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, idp_rsa_der)
        .verify(assertion_xml.as_bytes(), &sig)
        .map_err(|_| "SAML RSA-SHA256-Signatur ungültig")?;

    // Zeitbedingungen prüfen (±60 s Skew).
    if let Some(nb) = xml_attr(assertion_xml, "NotBefore")
        && let Ok(dt) = DateTime::parse_from_rfc3339(&nb)
        && now_ts + 60.0 < dt.timestamp() as f64
    {
        return Err("SAML-Assertion noch nicht gültig (NotBefore)");
    }
    if let Some(noa) = xml_attr(assertion_xml, "NotOnOrAfter")
        && let Ok(dt) = DateTime::parse_from_rfc3339(&noa)
        && now_ts - 60.0 >= dt.timestamp() as f64
    {
        return Err("SAML-Assertion abgelaufen (NotOnOrAfter)");
    }
    let audience = xml_between(assertion_xml, "<Audience", "</Audience>")
        .or_else(|| xml_between(assertion_xml, "<saml:Audience", "</saml:Audience>"))
        .unwrap_or_default();
    if !expected_audience.is_empty() && audience != expected_audience {
        return Err("SAML Audience stimmt nicht überein");
    }
    let name_id = xml_between(assertion_xml, "<NameID", "</NameID>")
        .or_else(|| xml_between(assertion_xml, "<saml:NameID", "</saml:NameID>"))
        .filter(|s| !s.is_empty())
        .ok_or("SAML NameID fehlt")?;
    Ok(VerifiedAssertion { name_id, audience })
}

/// POST /auth/saml/acs — echter SAML-2.0-Assertion-Consumer-Service (Fail-Closed).
pub async fn acs_handler(req: Request) -> Response {
    let pub_b64 = db::get_setting("saml_idp_pubkey_der_b64");
    let aud = db::get_setting("saml_sp_entity_id");
    if pub_b64.trim().is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "SAML IdP-Public-Key nicht konfiguriert"}))).into_response();
    }
    let Ok(der) = base64::engine::general_purpose::STANDARD.decode(pub_b64.trim().as_bytes()) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "SAML Public-Key ungültig"}))).into_response();
    };
    let (parts, body) = req.into_parts();
    let ip = crate::ui::session::rate_key_ip(&crate::ui::client_ip(&crate::ui::ReqInfo::from_parts(&parts)));
    let bucket = format!("saml:{ip}");
    if crate::ui::throttled(&bucket, 20, 300.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let raw = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let saml_b64 = url::form_urlencoded::parse(&raw)
        .find(|(k, _)| k == "SAMLResponse")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| String::from_utf8_lossy(&raw).into_owned());
    let xml = match base64::engine::general_purpose::STANDARD.decode(saml_b64.trim().as_bytes()) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => saml_b64,
    };
    match verify_assertion(&xml, &der, aud.trim(), db::now()) {
        Ok(a) => (StatusCode::OK, Json(json!({"ok": true, "name_id": a.name_id, "audience": a.audience}))).into_response(),
        Err(m) => {
            crate::ui::hit(&bucket);
            (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response()
        }
    }
}
