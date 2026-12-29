//! Fake-OIDC-Anbieter für die IdP-Tests: zwei Anbieter (Präfix `oidc-a`/`oidc-b`), einer nur mit
//! `client_secret_post`, dazu ein Fake-Microsoft-Graph für den Entra-Überlauf. Keine echten Netz-Calls.
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, RsaKeyPair};
use serde_json::{Map, Value, json};
use sha2::Digest;

use crate::keys;

pub const CLIENT_A: &str = "client-a";
pub const SECRET_A: &str = "secret-a";
pub const CLIENT_B: &str = "client-b";
pub const SECRET_B: &str = "secret-b";

pub struct Provider {}
pub static PROVIDER_A: Provider = Provider {};
pub static PROVIDER_B: Provider = Provider {};

pub fn provider(prefix: &str) -> Option<&'static Provider> {
    match prefix {
        "oidc-a" => Some(&PROVIDER_A),
        "oidc-b" => Some(&PROVIDER_B),
        _ => None,
    }
}

pub fn clients(prefix: &str) -> Vec<(&'static str, &'static str)> {
    match prefix {
        "oidc-b" => vec![(CLIENT_B, SECRET_B)],
        _ => vec![(CLIENT_A, SECRET_A)],
    }
}

pub fn methods(prefix: &str) -> Vec<&'static str> {
    match prefix {
        "oidc-b" => vec!["client_secret_post"],
        _ => vec!["client_secret_basic", "client_secret_post"],
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Key {
    Default,
    RsaBad,
}

#[derive(Clone)]
pub struct Code {
    pub prefix: String,
    pub email: String,
    pub nonce: String,
    pub challenge: String,
    pub redirect_uri: String,
    pub claims: Map<String, Value>,
    pub drop: Vec<String>,
    pub alg: String,
    pub key: Key,
    pub kid: Option<String>,
}

#[derive(Default)]
pub struct State {
    pub codes: HashMap<String, Code>,
    pub seen: Vec<HashMap<String, String>>,
    pub userinfo: Map<String, Value>,
    pub graph_ids: Vec<String>,
    pub graph_fail: bool,
    pub graph_seen: usize,
    pub graph_dn: Option<String>,
    pub graph_dn_seen: usize,
}

pub static OIDC: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State { graph_ids: vec!["grp-graph-1".into(), "grp-graph-2".into()], ..Default::default() }));

fn b64e(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn rsa(der_b64: &str) -> RsaKeyPair {
    let der = STANDARD.decode(der_b64).expect("DER");
    RsaKeyPair::from_der(&der).expect("RSA-Schlüssel")
}

static RSA_GOOD: LazyLock<RsaKeyPair> = LazyLock::new(|| rsa(keys::GOOD_DER_B64));
static RSA_BAD: LazyLock<RsaKeyPair> = LazyLock::new(|| rsa(keys::BAD_DER_B64));
static EC: LazyLock<EcdsaKeyPair> = LazyLock::new(|| {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("EC-Schlüssel");
    EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).expect("EC-Schlüssel laden")
});

fn jwks() -> Value {
    let pk = EC.public_key().as_ref();
    json!({"keys": [
        {"kty": "RSA", "kid": "r1", "use": "sig", "alg": "RS256", "n": keys::GOOD_N, "e": keys::GOOD_E},
        {"kty": "EC", "kid": "e1", "use": "sig", "alg": "ES256", "crv": "P-256", "x": b64e(&pk[1..33]), "y": b64e(&pk[33..65])},
    ]})
}

/// JWT signieren: RS256, ES256, „none“ (leere Signatur) oder HS256 mit fremdem Schlüssel.
pub fn make_jwt(claims: &Map<String, Value>, alg: &str, key: Key, kid: Option<&str>) -> String {
    let kid = kid.unwrap_or(if alg == "ES256" { "e1" } else { "r1" });
    let header = json!({"alg": alg, "typ": "JWT", "kid": kid});
    let si = format!("{}.{}", b64e(header.to_string().as_bytes()), b64e(Value::Object(claims.clone()).to_string().as_bytes()));
    let rng = SystemRandom::new();
    let sig: Vec<u8> = match alg {
        "RS256" => {
            let kp = if key == Key::RsaBad { &*RSA_BAD } else { &*RSA_GOOD };
            let mut s = vec![0u8; kp.public_modulus_len()];
            kp.sign(&signature::RSA_PKCS1_SHA256, &rng, si.as_bytes(), &mut s).expect("RSA-Signatur");
            s
        }
        "ES256" => EC.sign(&rng, si.as_bytes()).expect("EC-Signatur").as_ref().to_vec(),
        "none" => Vec::new(),
        _ => aws_lc_rs::hmac::sign(&aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"x"), si.as_bytes()).as_ref().to_vec(),
    };
    format!("{si}.{}", b64e(&sig))
}

fn iss(h: &HeaderMap, prefix: &str) -> String {
    format!("http://{}/{prefix}", h.get("host").and_then(|v| v.to_str().ok()).unwrap_or(""))
}

fn unquote(s: &str) -> String {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}

async fn discovery(Path(prefix): Path<String>, h: HeaderMap) -> axum::response::Response {
    if provider(&prefix).is_none() { return StatusCode::NOT_FOUND.into_response() }
    let i = iss(&h, &prefix);
    axum::Json(json!({
        "issuer": i, "authorization_endpoint": format!("{i}/authorize"), "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"), "userinfo_endpoint": format!("{i}/userinfo"),
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
        "token_endpoint_auth_methods_supported": methods(&prefix)
    })).into_response()
}

async fn token(Path(prefix): Path<String>, h: HeaderMap, body: Bytes) -> axum::response::Response {
    if provider(&prefix).is_none() { return StatusCode::NOT_FOUND.into_response() }
    let form: HashMap<String, String> = url::form_urlencoded::parse(&body).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    OIDC.lock().unwrap_or_else(|e| e.into_inner()).seen.push(form.clone());
    let auth = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    let (mut cid, mut sec) = (String::new(), String::new());
    if let Some(b) = auth.strip_prefix("Basic ") {
        let raw = String::from_utf8_lossy(&STANDARD.decode(b).unwrap_or_default()).into_owned();
        if let Some((a, s)) = raw.split_once(':') {
            (cid, sec) = (unquote(a), unquote(s));
        }
    }
    if cid.is_empty() {
        cid = form.get("client_id").cloned().unwrap_or_default();
        sec = form.get("client_secret").cloned().unwrap_or_default();
    }
    if !clients(&prefix).iter().any(|(c, s)| *c == cid && *s == sec) {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": "invalid_client"}))).into_response();
    }
    let code_str = form.get("code").cloned().unwrap_or_default();
    let code = OIDC.lock().unwrap_or_else(|e| e.into_inner()).codes.remove(&code_str);
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    let Some(code) = code.filter(|c| c.prefix == prefix && get("grant_type") == "authorization_code" && get("redirect_uri") == c.redirect_uri) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"}))).into_response();
    };
    if b64e(&sha2::Sha256::digest(get("code_verifier").as_bytes())) != code.challenge {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant", "error_description": "PKCE"}))).into_response();
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let local = code.email.split('@').next().unwrap_or("").to_lowercase();
    let mut claims = Map::new();
    for (k, v) in [
        ("iss", json!(iss(&h, &prefix))), ("aud", json!(cid.clone())), ("sub", json!(format!("{prefix}-sub-{local}"))),
        ("oid", json!(format!("{prefix}-oid-{local}"))),
        ("email", json!(code.email)), ("email_verified", json!(true)), ("name", json!(format!("Test {local}"))),
        ("nonce", json!(code.nonce)), ("iat", json!(now)), ("exp", json!(now + 300)),
    ] {
        claims.insert(k.into(), v);
    }
    claims.extend(code.claims.clone());
    for k in &code.drop {
        claims.remove(k);
    }
    axum::Json(json!({"access_token": format!("at-{now}"), "token_type": "Bearer", "expires_in": 300,
        "id_token": make_jwt(&claims, &code.alg, code.key, code.kid.as_deref())})).into_response()
}

async fn userinfo() -> axum::response::Response {
    let ui = OIDC.lock().unwrap_or_else(|e| e.into_inner()).userinfo.clone();
    axum::Json(Value::Object(ui)).into_response()
}

async fn graph(h: HeaderMap) -> axum::response::Response {
    let auth = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut st = OIDC.lock().unwrap_or_else(|e| e.into_inner());
    if !auth.starts_with("Bearer at-") {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": {"code": "InvalidAuthenticationToken"}}))).into_response();
    }
    st.graph_seen += 1;
    if st.graph_fail {
        return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "kaputt"}))).into_response();
    }
    axum::Json(json!({"value": st.graph_ids})).into_response()
}

async fn graph_dn() -> axum::response::Response {
    let mut st = OIDC.lock().unwrap_or_else(|e| e.into_inner());
    st.graph_dn_seen += 1;
    match &st.graph_dn {
        Some(dn) => axum::Json(json!({"onPremisesDistinguishedName": dn})).into_response(),
        None => axum::Json(json!({})).into_response(),
    }
}

pub fn router() -> Router {
    Router::new()
        .route("/{prefix}/.well-known/openid-configuration", get(discovery))
        .route("/{prefix}/jwks", get(|| async { axum::Json(jwks()) }))
        .route("/{prefix}/token", post(token))
        .route("/{prefix}/userinfo", get(userinfo))
        .route("/v1.0/me/getMemberObjects", post(graph))
        .route("/v1.0/me", get(graph_dn))
}
