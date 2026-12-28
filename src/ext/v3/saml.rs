//! Echte SAML-2.0-XMLDSig-Verifikation via `roxmltree` + `ring` (100 % pure Rust, distroless-tauglich, XSW-resistent!).
//!
//! Schutz gegen **XML Signature Wrapping (XSW)**:
//! - **Genau eine** `<Assertion>` im gesamten Dokument
//! - `<Signature>` muss **direktes Kind** von `<Assertion>` sein (und genau eine!)
//! - `<Object>`-Elemente innerhalb `<Signature>` werden **strikt abgelehnt**
//! - `<Reference URI="#<assertion_id>">` wird **exakt** gegen `Assertion/@ID` geprüft
//! - `<SignatureMethod Algorithm="...rsa-sha256">` und `<DigestMethod Algorithm="...sha256">` Pflicht
//! - `Conditions`, `Audience`, `Subject`, `NameID`, `SubjectConfirmationData` werden **ausschließlich**
//!   über **direkte Kind-Pfade** (`children()`) gelesen — niemals `descendants()`!
//! - `NotOnOrAfter`, `Audience`, `NameID` **zwingend** (Fail-Closed)
//! - **Assertion-ID-Replay-Store** (einmalige Verwendung)
//! - **2FA-Schutz**: Ist für den Nutzer TOTP aktiv, wird keine Session ohne 2FA ausgestellt (`403`)!

use std::collections::HashMap;
use std::sync::LazyLock;

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::DateTime;
use parking_lot::Mutex;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use roxmltree::{Document, Node};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::db::{self, RowExt};

static SEEN_ASSERTION_IDS: LazyLock<Mutex<HashMap<String, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const MAX_SEEN_IDS: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub assertion_id: String,
    pub name_id: String,
    pub audience: String,
    pub not_on_or_after: u64,
}

fn direct_child<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> {
    node.children().find(|n| n.is_element() && n.tag_name().name() == name)
}

fn direct_children<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Vec<Node<'a, 'b>> {
    node.children().filter(|n| n.is_element() && n.tag_name().name() == name).collect()
}

/// Prüft und verbraucht eine Assertion-ID atomar (Replay-Schutz).
pub fn consume_assertion_id(id: &str, exp_ts: f64, now: f64) -> Result<(), &'static str> {
    let clean = id.trim();
    if clean.is_empty() {
        return Err("SAML Assertion ID fehlt");
    }
    let mut map = SEEN_ASSERTION_IDS.lock();
    map.retain(|_, exp| *exp > now);
    if map.contains_key(clean) {
        return Err("SAML Replay erkannt (Assertion ID bereits verwendet)");
    }
    if map.len() >= MAX_SEEN_IDS
        && let Some(oldest) = map.iter().min_by(|a, b| a.1.total_cmp(b.1)).map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    map.insert(clean.to_string(), exp_ts.max(now + 300.0));
    Ok(())
}

/// Verifiziert eine SAML-2.0-Response/-Assertion mit strikter XSW-Abwehr und XMLDSig.
pub fn verify_assertion(
    xml: &str,
    idp_rsa_der: &[u8],
    expected_audience: &str,
    expected_acs_url: &str,
    now_ts: f64,
) -> Result<VerifiedAssertion, &'static str> {
    super::ext_auth_guards::saml_xml_safe(xml)?;
    let doc = Document::parse(xml).map_err(|_| "Ungültiges SAML-XML")?;

    // XSW-Abwehr 1: Genau EINE Assertion im gesamten Dokument zulassen!
    let assertions: Vec<Node> = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Assertion")
        .collect();
    if assertions.len() != 1 {
        return Err("Es muss genau eine SAML Assertion vorhanden sein");
    }
    let assertion = assertions[0];
    let assertion_id = assertion.attribute("ID").unwrap_or("").trim().to_string();
    if assertion_id.is_empty() {
        return Err("SAML Assertion ID fehlt");
    }

    // XSW-Abwehr 2: Genau EINE <Signature> als DIREKTES Kind der <Assertion>!
    let sigs = direct_children(assertion, "Signature");
    if sigs.len() != 1 {
        return Err("SAML Assertion muss genau eine direkte Kind-Signature enthalten");
    }
    let sig_node = sigs[0];

    // XSW-Abwehr 3: Keine <Object>-Elemente innerhalb <Signature> zulassen!
    if sig_node.descendants().any(|n| n.is_element() && n.tag_name().name() == "Object") {
        return Err("XMLDSig Object-Elemente sind verboten (XSW-Schutz)");
    }

    let signed_info = direct_child(sig_node, "SignedInfo").ok_or("XMLDSig SignedInfo fehlt")?;
    let sig_val_node = direct_child(sig_node, "SignatureValue").ok_or("XMLDSig SignatureValue fehlt")?;
    let sig_clean: String = sig_val_node.text().unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
    let sig_bytes = base64::engine::general_purpose::STANDARD.decode(sig_clean.as_bytes()).map_err(|_| "SignatureValue Base64 ungültig")?;

    let sig_method = direct_child(signed_info, "SignatureMethod").ok_or("XMLDSig SignatureMethod fehlt")?;
    let sm_alg = sig_method.attribute("Algorithm").unwrap_or("");
    if !sm_alg.ends_with("#rsa-sha256") && !sm_alg.ends_with("rsa-sha256") {
        return Err("Nur XMLDSig RSA-SHA256 ist erlaubt");
    }

    let refs = direct_children(signed_info, "Reference");
    if refs.len() != 1 {
        return Err("XMLDSig SignedInfo muss genau eine Reference enthalten");
    }
    let ref_node = refs[0];
    let ref_uri = ref_node.attribute("URI").unwrap_or("");
    if ref_uri != format!("#{assertion_id}") {
        return Err("XMLDSig Reference URI stimmt nicht mit Assertion ID überein");
    }
    let digest_method = direct_child(ref_node, "DigestMethod").ok_or("XMLDSig DigestMethod fehlt")?;
    let dm_alg = digest_method.attribute("Algorithm").unwrap_or("");
    if !dm_alg.ends_with("#sha256") && !dm_alg.ends_with("xmlenc#sha256") {
        return Err("Nur XMLDSig SHA-256 DigestMethod ist erlaubt");
    }
    let digest_txt = direct_child(ref_node, "DigestValue").and_then(|n| n.text()).ok_or("XMLDSig DigestValue fehlt")?;
    let digest_clean: String = digest_txt.chars().filter(|c| !c.is_whitespace()).collect();
    let expected_digest = base64::engine::general_purpose::STANDARD.decode(digest_clean.as_bytes()).map_err(|_| "DigestValue Base64 ungültig")?;

    // 1) RSA-SHA256-Signatur über das exakte <SignedInfo>-Element prüfen.
    let si_xml = &xml[signed_info.range()];
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, idp_rsa_der)
        .verify(si_xml.as_bytes(), &sig_bytes)
        .map_err(|_| "XMLDSig RSA-SHA256 Signatur über SignedInfo ungültig")?;

    // 2) Enveloped SHA-256 Digest über die Assertion OHNE ihre direkte Kind-<Signature> prüfen.
    let a_range = assertion.range();
    let s_range = sig_node.range();
    let mut hasher = Sha256::new();
    hasher.update(&xml.as_bytes()[a_range.start..s_range.start]);
    hasher.update(&xml.as_bytes()[s_range.end..a_range.end]);
    let actual_digest = hasher.finalize();
    if !crate::security::compare_digest(&actual_digest, &expected_digest) {
        return Err("XMLDSig DigestValue stimmt nicht überein");
    }

    // XSW-Abwehr 4: Subject/NameID/Recipient/Conditions/Audience NUR über direkte Kind-Pfade!
    let subject = direct_child(assertion, "Subject").ok_or("SAML Subject fehlt")?;
    if !expected_acs_url.is_empty() {
        if let Some(dest) = doc.root_element().attribute("Destination")
            && dest != expected_acs_url
        {
            return Err("SAML Destination stimmt nicht überein");
        }
        if let Some(sc) = direct_child(subject, "SubjectConfirmation")
            && let Some(scd) = direct_child(sc, "SubjectConfirmationData")
            && let Some(rec) = scd.attribute("Recipient")
            && rec != expected_acs_url
        {
            return Err("SAML Recipient stimmt nicht überein");
        }
    }

    let conds = direct_child(assertion, "Conditions").ok_or("SAML Conditions fehlt")?;
    if let Some(nb) = conds.attribute("NotBefore") {
        let dt = DateTime::parse_from_rfc3339(nb).map_err(|_| "SAML NotBefore ungültig")?;
        if now_ts + 60.0 < dt.timestamp() as f64 {
            return Err("SAML-Assertion noch nicht gültig (NotBefore)");
        }
    }
    let noa_str = conds.attribute("NotOnOrAfter").ok_or("SAML NotOnOrAfter fehlt")?;
    let noa_dt = DateTime::parse_from_rfc3339(noa_str).map_err(|_| "SAML NotOnOrAfter ungültig")?;
    let noa_ts = noa_dt.timestamp() as f64;
    if now_ts - 60.0 >= noa_ts {
        return Err("SAML-Assertion abgelaufen (NotOnOrAfter)");
    }

    let aud_restr = direct_child(conds, "AudienceRestriction").ok_or("SAML AudienceRestriction fehlt")?;
    let audience = direct_child(aud_restr, "Audience")
        .and_then(|n| n.text())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if expected_audience.is_empty() || audience != expected_audience {
        return Err("SAML Audience stimmt nicht überein");
    }

    let name_id = direct_child(subject, "NameID")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("SAML NameID fehlt")?
        .to_string();

    Ok(VerifiedAssertion { assertion_id, name_id, audience, not_on_or_after: noa_dt.timestamp().max(0) as u64 })
}

/// POST /auth/saml/acs — echter, XSW-resistenter SAML-2.0-Assertion-Consumer-Service.
pub async fn acs_handler(req: Request) -> Response {
    let pub_b64 = db::get_setting("saml_idp_pubkey_der_b64");
    let aud = db::get_setting("saml_sp_entity_id");
    let acs_url = db::get_setting("saml_acs_url");
    if pub_b64.trim().is_empty() || aud.trim().is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "SAML IdP-Public-Key oder SP Entity ID nicht konfiguriert"}))).into_response();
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
    let now = db::now();
    let assertion = match verify_assertion(&xml, &der, aud.trim(), acs_url.trim(), now) {
        Ok(a) => a,
        Err(m) => {
            crate::ui::hit(&bucket);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response();
        }
    };
    if let Err(m) = consume_assertion_id(&assertion.assertion_id, assertion.not_on_or_after as f64, now) {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": m}))).into_response();
    }
    let Some(user) = db::q1("SELECT * FROM users WHERE LOWER(email)=LOWER(?) AND active=1", &[&assertion.name_id]) else {
        crate::ui::hit(&bucket);
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Unbekannter oder gesperrter SAML-Nutzer"}))).into_response();
    };
    // 2FA respektieren: ist TOTP aktiv, darf SAML keine Session ohne zweiten Faktor ausstellen!
    if db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&user.i64("id")]).is_some_and(|r| r.bool("enabled")) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "2FA erforderlich (bitte mit TOTP anmelden)"}))).into_response();
    }
    db::ex("UPDATE users SET last_login_at=? WHERE id=?", &[&now, &user.i64("id")]);
    let resp = (StatusCode::OK, Json(json!({"ok": true, "name_id": assertion.name_id, "audience": assertion.audience}))).into_response();
    crate::pages::set_session(resp, &user)
}
