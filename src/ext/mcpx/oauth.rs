//! Client-Kennung und Token-Austausch: vorgegebene Zugangsdaten, Client-ID-Metadatenadresse der
//! eigenen öffentlichen URL (CIMD) und dynamische Registrierung (RFC 7591) als Rückfall.
use serde_json::{Map, Value};

use super::discovery::url_ok;

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
const MAX_DOC: usize = 1024 * 1024;

/// Gewählte Client-Kennung. `client_id` ist die Datenbasis für Autorisierung und Token-Anfragen.
#[derive(Debug, Clone)]
pub struct ClientId {
    pub client_id: String,
    pub client_secret: String,
    pub kind: &'static str, // preset | cimd | dcr
    pub meta_url: String,
    /// Gemeldete Token-Auth-Methode (`client_secret_basic`/`client_secret_post`/`none`); leer = aus Metadaten.
    pub auth_method: String,
    /// Ablauf des DCR-Secrets (Zeitstempel, RFC 7592 `client_secret_expires_at`); `None` = ohne Ablauf.
    pub secret_expires_at: Option<f64>,
}

/// Öffentliche Basisadresse aus der Einstellung `public_url` (ohne Host-Rückgriff, damit keine fremde
/// Adresse als Client-Kennung herumgeht). Leer, wenn nicht gesetzt.
pub fn public_base() -> String {
    crate::db::get_setting("public_url").trim().trim_end_matches('/').to_string()
}

/// CIMD-Adresse: feste relative Adresse unter der öffentlichen Basisadresse.
pub fn cimd_url() -> Result<String, String> {
    let base = public_base();
    if base.is_empty() {
        return Err("Für die Client-ID-Metadatenadresse fehlt die öffentliche URL (Einstellung public_url)".into());
    }
    let u = url::Url::parse(&base).map_err(|_| "Öffentliche URL ist ungültig".to_string())?;
    if u.scheme() != "https" && !crate::net::public::is_loopback_host(u.host_str().unwrap_or("")) {
        return Err("Für die Client-ID-Metadatenadresse muss die öffentliche URL mit https:// beginnen".into());
    }
    Ok(format!("{base}/mcp/oauth/client.json"))
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Client-Kennung in der Reihenfolge: Admin-Werte, CIMD (wenn der Server sie anzeigt), DCR.
pub async fn resolve_client(
    preset_id: &str,
    preset_secret: &str,
    as_doc: &Value,
    redirect_uri: &str,
    existing_dcr: Option<(String, String)>,
) -> Result<ClientId, String> {
    if !preset_id.trim().is_empty() {
        return Ok(ClientId { client_id: preset_id.trim().to_string(), client_secret: preset_secret.to_string(), kind: "preset", meta_url: String::new(), auth_method: String::new(), secret_expires_at: None });
    }
    let cimd_supported = as_doc.get("client_id_metadata_document_supported").and_then(Value::as_bool).unwrap_or(false);
    if cimd_supported {
        let u = cimd_url()?;
        return Ok(ClientId { client_id: u.clone(), client_secret: String::new(), kind: "cimd", meta_url: u, auth_method: String::new(), secret_expires_at: None });
    }
    if let Some((cid, csec)) = existing_dcr.filter(|(c, _)| !c.is_empty()) {
        return Ok(ClientId { client_id: cid, client_secret: csec, kind: "dcr", meta_url: String::new(), auth_method: String::new(), secret_expires_at: None });
    }
    let reg = as_doc.get("registration_endpoint").and_then(Value::as_str).unwrap_or("").trim();
    if !reg.is_empty() && url_ok(reg) {
        let (cid, csec, method, expires) = register_full(reg, redirect_uri).await?;
        return Ok(ClientId { client_id: cid, client_secret: csec, kind: "dcr", meta_url: String::new(), auth_method: method, secret_expires_at: expires });
    }
    // Kein CIMD und kein DCR: eigene Client-Daten oder die öffentliche URL sind nötig.
    Err("Kein Weg zur Client-Kennung: eigene Client-Daten eintragen oder CIMD (öffentliche URL nötig)".into())
}

/// Metadaten-Dokument der eigenen CIMD-Adresse (wird unter dieser Adresse ausgeliefert).
pub fn cimd_document() -> Map<String, Value> {
    let mut m = Map::new();
    let url = cimd_url().unwrap_or_default();
    m.insert("client_id".into(), Value::String(url.clone()));
    m.insert("client_name".into(), Value::String("LLM Router MCP client".into()));
    if let Some(base) = url.rsplit_once("/mcp/oauth/client.json").map(|(b, _)| b.to_string()) {
        m.insert("client_uri".into(), Value::String(base));
    }
    let redir = format!("{}/settings/connections/oauth/callback", public_base());
    m.insert("redirect_uris".into(), serde_json::json!([redir]));
    m.insert("application_type".into(), Value::String("web".into()));
    m.insert("grant_types".into(), serde_json::json!(["authorization_code", "refresh_token"]));
    m.insert("response_types".into(), serde_json::json!(["code"]));
    m.insert("token_endpoint_auth_method".into(), Value::String("none".into()));
    m
}

/// Dynamische Registrierung nach RFC 7591 (Rückfall, wenn CIMD nicht angezeigt wird).
/// Liefert (Client-ID, Geheimnis, Auth-Methode aus der Antwort oder `none`, Secret-Ablauf).
pub async fn register_full(endpoint: &str, redirect_uri: &str) -> Result<(String, String, String, Option<f64>), String> {
    if !url_ok(endpoint) {
        return Err("Registrierungsadresse ist nicht erlaubt".into());
    }
    let parsed = url::Url::parse(endpoint).map_err(|_| "Registrierungsadresse ist ungültig".to_string())?;
    crate::net::public::check_url(&parsed).map_err(|e| format!("Registrierungsadresse blockiert ({e})"))?;
    let body = serde_json::json!({
        "client_name": "LLM Router MCP client",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "application_type": "web",
        "token_endpoint_auth_method": "none",
    });
    let resp = crate::net::public::client()
        .post(parsed.as_str())
        .timeout(TIMEOUT)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|_| "Client-Registrierung nicht erreichbar".to_string())?;
    let status = resp.status().as_u16();
    let raw = crate::proxy::util::read_limited(resp, MAX_DOC).await.map_err(|_| "Antwort zu groß oder fehlerhaft".to_string())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| format!("Registrierung: kein JSON (HTTP {status})"))?;
    if status != 201 && status != 200 {
        return Err(format!("Client-Registrierung abgelehnt (HTTP {status})"));
    }
    let cid = v.get("client_id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if cid.is_empty() {
        return Err("Client-Registrierung ohne Client-ID".into());
    }
    let csec = v.get("client_secret").and_then(Value::as_str).unwrap_or("").to_string();
    // Auth-Methode und Secret-Ablauf aus der Antwort übernehmen (RFC 7591/7592); ohne Angabe `none`,
    // wenn kein Secret kam, sonst Basic als Annahme nur über die AS-Metadaten (siehe auth_method_of).
    let method = v
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let method = if method.is_empty() {
        if csec.is_empty() { "none".to_string() } else { String::new() }
    } else {
        method
    };
    let expires = v.get("client_secret_expires_at").and_then(Value::as_f64).filter(|x| *x > 0.0);
    Ok((cid, csec, method, expires))
}

/// Wie `register_full`, nur ID und Secret (alte Schnittstelle).
pub async fn register(endpoint: &str, redirect_uri: &str) -> Result<(String, String), String> {
    let (id, sec, _, _) = register_full(endpoint, redirect_uri).await?;
    Ok((id, sec))
}

/// Ein Token-Antwortdokument in eigenen Feldern.
#[derive(Debug, Clone)]
pub struct TokenReply {
    pub access: String,
    pub refresh: String,
    /// Ablaufzeit als Zeitstempel; `None`, wenn der Anbieter kein `expires_in` nennt.
    pub expires_at: Option<f64>,
    pub scopes: String,
    pub token_type: String,
}

/// Fehlerart eines Token-Aufrufs: `Terminal` beendet die Verbindung (schlechte Zugangsdaten),
/// `Transient` (Netz, 5xx, Metadaten) lässt sie bestehen – das alte Token bleibt nutzbar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    Terminal(String),
    Transient(String),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::Terminal(m) | TokenError::Transient(m) => write!(f, "{m}"),
        }
    }
}

/// Ob ein OAuth-Fehler die Verbindung endgültig beendet (`invalid_grant`, `invalid_client`).
pub fn terminal_error(error: &str) -> bool {
    matches!(error.trim(), "invalid_grant" | "invalid_client")
}

fn parse_token(v: &Value, status: u16, old_refresh: &str) -> Result<TokenReply, TokenError> {
    let access = v.get("access_token").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if status != 200 || access.is_empty() {
        let err = v.get("error").and_then(Value::as_str).unwrap_or("").trim();
        let clean: String = err.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-' || *c == ' ').take(60).collect();
        let suffix = if clean.is_empty() { String::new() } else { format!(": {clean}") };
        let msg = format!("Token-Endpunkt HTTP {status}{suffix}");
        if terminal_error(err) && status < 500 {
            return Err(TokenError::Terminal(msg));
        }
        return Err(TokenError::Transient(msg));
    }
    let refresh = v.get("refresh_token").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| old_refresh.to_string());
    // Ohne `expires_in` ist der Ablauf unbekannt: Das Token gilt bis zu einem 401 (kein Raten).
    let expires_at = v
        .get("expires_in")
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .map(|x| crate::db::now() + x.clamp(0.0, 365.0 * 86400.0));
    let scopes = v.get("scope").and_then(Value::as_str).unwrap_or("").to_string();
    let token_type = v.get("token_type").and_then(Value::as_str).unwrap_or("Bearer").to_string();
    Ok(TokenReply { access, refresh, expires_at, scopes, token_type })
}

/// Anmeldemethode des Clients: aus der Registrierung/den Server-Metadaten; `None` = keine.
fn auth_method_of(cid: &ClientId, as_doc: &Value) -> String {
    if !cid.auth_method.is_empty() {
        return cid.auth_method.clone();
    }
    if cid.client_secret.is_empty() {
        return "none".into();
    }
    let methods: Vec<String> = as_doc
        .get("token_endpoint_auth_methods_supported")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect::<Vec<_>>())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["client_secret_basic".into()]);
    if methods.iter().any(|m| m == "client_secret_basic") {
        "client_secret_basic".into()
    } else if methods.iter().any(|m| m == "client_secret_post") {
        "client_secret_post".into()
    } else if methods.iter().any(|m| m == "none") {
        "none".into()
    } else {
        "client_secret_basic".into()
    }
}

/// Client-Authentifizierung einheitlich anwenden (Token-Tausch, Erneuerung, Widerruf):
/// Basic nur, wenn der AS es anzeigt oder die Registrierung es meldet; sonst POST-Felder bzw. nur ID.
fn apply_client_auth(
    pairs: &mut Vec<(String, String)>,
    auth_header: &mut Option<String>,
    cid: &ClientId,
    as_doc: &Value,
) {
    let method = auth_method_of(cid, as_doc);
    match method.as_str() {
        "client_secret_basic" if !cid.client_secret.is_empty() => {
            use base64::Engine;
            let cred = format!("{}:{}", enc(&cid.client_id), enc(&cid.client_secret));
            *auth_header = Some(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(cred.as_bytes())));
        }
        "client_secret_post" if !cid.client_secret.is_empty() => {
            pairs.push(("client_id".into(), cid.client_id.clone()));
            pairs.push(("client_secret".into(), cid.client_secret.clone()));
        }
        _ => {
            pairs.push(("client_id".into(), cid.client_id.clone()));
        }
    }
}

async fn token_post(form: Vec<(&str, String)>, as_doc: &Value, cid: &ClientId) -> Result<(Value, u16), TokenError> {
    // Client-Authentifizierung nach RFC 6749 §2.3.1 gleich kodieren wie beim Widerruf:
    // Basic (formkodierte ID/Secret) bevorzugt, POST-Felder nur, wenn der AS kein Basic anzeigt.
    let endpoint = as_doc.get("token_endpoint").and_then(Value::as_str).unwrap_or("").trim();
    if !url_ok(endpoint) {
        return Err(TokenError::Transient("Token-Endpunkt ist nicht erlaubt".into()));
    }
    let parsed = url::Url::parse(endpoint).map_err(|_| TokenError::Transient("Token-Endpunkt ist ungültig".into()))?;
    crate::net::public::check_url(&parsed).map_err(|e| TokenError::Transient(format!("Token-Endpunkt blockiert ({e})")))?;
    let mut pairs: Vec<(String, String)> = form.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    let mut auth_header: Option<String> = None;
    apply_client_auth(&mut pairs, &mut auth_header, cid, as_doc);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();
    let mut rq = crate::net::public::client()
        .post(parsed.as_str())
        .timeout(TIMEOUT)
        .header("accept", "application/json")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body);
    if let Some(h) = &auth_header {
        rq = rq.header("authorization", h.clone());
    }
    let resp = rq.send().await.map_err(|_| TokenError::Transient("Token-Endpunkt nicht erreichbar".into()))?;
    let status = resp.status().as_u16();
    let raw = crate::proxy::util::read_limited(resp, MAX_DOC).await.map_err(|_| TokenError::Transient("Antwort zu groß oder fehlerhaft".into()))?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| TokenError::Transient(format!("Token-Endpunkt: kein JSON (HTTP {status})")))?;
    // 4xx/5xx mit `error`-Feld ist eine fachliche Ablehnung (parse_token wertet sie aus); Netzfehler oben sind Transient.
    if status >= 500 && v.get("error").is_none() {
        return Err(TokenError::Transient(format!("Token-Endpunkt HTTP {status}")));
    }
    Ok((v, status))
}

/// Autorisierungscode gegen Token tauschen (mit PKCE-Verifier und Resource-Indikator).
pub async fn exchange_code(code: &str, verifier: &str, redirect_uri: &str, resource: &str, as_doc: &Value, cid: &ClientId) -> Result<TokenReply, TokenError> {
    let (v, status) = token_post(
        vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.into()),
            ("redirect_uri", redirect_uri.into()),
            ("code_verifier", verifier.into()),
            ("resource", resource.into()),
        ],
        as_doc,
        cid,
    )
    .await?;
    parse_token(&v, status, "")
}

/// Refresh-Token einlösen (rotierendes Refresh-Token wird von `parse_token` übernommen).
pub async fn refresh(refresh_token: &str, resource: &str, as_doc: &Value, cid: &ClientId) -> Result<TokenReply, TokenError> {
    let (v, status) = token_post(
        vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", refresh_token.into()),
            ("resource", resource.into()),
        ],
        as_doc,
        cid,
    )
    .await?;
    parse_token(&v, status, refresh_token)
}

/// Token beim Anbieter widerrufen, wenn er einen Widerrufsendpunkt anzeigt (best effort).
pub async fn revoke(as_doc: &Value, cid: &ClientId, access: &str, refresh_token: &str) {
    let endpoint = as_doc.get("revocation_endpoint").and_then(Value::as_str).unwrap_or("").trim();
    if endpoint.is_empty() || !url_ok(endpoint) {
        return;
    }
    let Ok(parsed) = url::Url::parse(endpoint) else { return };
    if crate::net::public::check_url(&parsed).is_err() {
        return;
    }
    // Client-Auth einheitlich wie beim Token-Tausch (nur Basic, wenn der AS es anzeigt).
    let mut auth_header: Option<String> = None;
    let mut probe: Vec<(String, String)> = Vec::new();
    apply_client_auth(&mut probe, &mut auth_header, cid, as_doc);
    let make = |tok: &str, hint: &str| -> String {
        let mut pairs = vec![("token".to_string(), tok.to_string()), ("token_type_hint".to_string(), hint.to_string())];
        if auth_header.is_none() {
            pairs.push(("client_id".into(), cid.client_id.clone()));
            if !cid.client_secret.is_empty() && auth_method_of(cid, as_doc) == "client_secret_post" {
                pairs.push(("client_secret".into(), cid.client_secret.clone()));
            }
        }
        url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str()))).finish()
    };
    let client = crate::net::public::client();
    for (tok, hint) in [(refresh_token, "refresh_token"), (access, "access_token")] {
        if tok.is_empty() {
            continue;
        }
        let mut rq = client.post(parsed.as_str()).timeout(TIMEOUT).header("content-type", "application/x-www-form-urlencoded").body(make(tok, hint));
        if let Some(h) = &auth_header {
            rq = rq.header("authorization", h.clone());
        }
        let _ = rq.send().await;
    }
}

/// Metadaten eines Issuers laden (für Erneuerung und Widerruf).
pub async fn as_doc_for(issuer: &str) -> Option<Value> {
    super::discovery::load_as(issuer).await.ok()
}
