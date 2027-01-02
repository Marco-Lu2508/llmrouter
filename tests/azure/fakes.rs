//! Fake-Azure-Server: Datenebene (/openai/v1 …, /anthropic/v1 …), Entra-Token, ARM-Deployments,
//! Retail-Preise. Alles auf 127.0.0.1; der Code leitet die festen Azure-Hosts über `UrlMap` um.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use llmrouter::db::{self, RowExt};
use llmrouter::{core, security};
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};

pub const AZ_KEY: &str = "azure-key-1234";
pub const FALLBACK_KEY: &str = "fallback-key-9";

#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

#[derive(Default)]
pub struct State {
    pub seen: Mutex<Vec<Seen>>,
    pub token_hits: Mutex<Vec<String>>, // Scopes, die der Token-Fake sah
    pub token_seq: AtomicUsize,
    pub mode: Mutex<String>, // "ok" | "prompt_filter" | "quota429" | "capacity429" | "auth401" | "auth403" | "always401"
    pub entra_arm_scope: Mutex<Option<String>>,
}

impl State {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_mode(&self, m: &str) {
        *self.mode.lock() = m.to_string();
    }
    pub fn clear(&self) {
        self.seen.lock().clear();
        self.token_hits.lock().clear();
        self.token_seq.store(0, Ordering::SeqCst);
        self.set_mode("ok");
    }
    pub fn calls(&self) -> Vec<Seen> {
        self.seen.lock().clone()
    }
    pub fn authority_hits(&self) -> Vec<String> {
        self.token_hits.lock().clone()
    }
    pub fn data_calls_on(&self, prefix: &str) -> Vec<Seen> {
        self.seen.lock().iter().filter(|s| s.path.starts_with(prefix)).cloned().collect()
    }
}

fn hdrs(h: &HeaderMap) -> HashMap<String, String> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

fn resp(status: u16, v: Value) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), axum::Json(v)).into_response()
}

fn sse(chunks: Vec<String>) -> Response {
    let s = async_stream::stream! {
        for c in chunks {
            yield Ok::<Bytes, std::convert::Infallible>(Bytes::from(c));
        }
    };
    Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default()
}

fn ev(v: &Value) -> String {
    format!("data: {v}\n\n")
}

fn note(st: &State, h: &HeaderMap, path: &str, body: &Value) {
    st.seen.lock().push(Seen { path: path.to_string(), headers: hdrs(h), body: body.clone() });
}

fn is_true(v: Option<&Value>) -> bool {
    v.is_some_and(|x| x.as_bool() == Some(true))
}

/// Azure-Entra-Fake: prüft Grant-Form + Scope, gibt sequentielle Tokens aus.
async fn entra_token(
    axum::extract::State(st): axum::extract::State<std::sync::Arc<State>>,
    body: String,
) -> Response {
    assert!(body.contains("grant_type=client_credentials"), "Form: {body}");
    assert!(body.contains("client_id=poira-client") || body.contains("client_id=aztest-client"), "client_id: {body}");
    assert!(body.contains("client_secret="), "client_secret fehlt");
    let scope = body
        .split("scope=")
        .nth(1)
        .map(|s| s.split('&').next().unwrap_or("").to_string())
        .unwrap_or_default();
    let scope = percent_decode(&scope);
    st.token_hits.lock().push(scope.clone());
    let n = st.token_seq.fetch_add(1, Ordering::SeqCst) + 1;
    resp(200, json!({"access_token": format!("entra-token-{n}"), "expires_in": 3600, "token_type": "Bearer"}))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// ARM: Deployments einer Foundry-Resource (Fixtures je Test über `mode`).
async fn arm_deployments(axum::extract::State(_st): axum::extract::State<std::sync::Arc<State>>, Query(q): Query<HashMap<String, String>>) -> Response {
    assert_eq!(q.get("api-version").map(String::as_str), Some("2025-06-01"), "ARM api-version");
    let dep = |name: &str, sku: &str, format: &str, model: &str, version: &str, state: &str| {
        json!({"name": name, "sku": {"name": sku, "capacity": 1},
            "properties": {"provisioningState": state, "model": {"format": format, "name": model, "version": version}}})
    };
    resp(
        200,
        json!({"value": [
            dep("gpt-main", "GlobalStandard", "OpenAI", "gpt 4o", "2024-11-20", "Succeeded"),
            dep("gpt-eu", "DataZoneStandard", "OpenAI", "gpt 4o", "2024-11-20", "Succeeded"),
            dep("gpt-reg", "Standard", "OpenAI", "gpt 4o", "2024-11-20", "Succeeded"),
            dep("gpt-pty", "GlobalProvisionedManaged", "OpenAI", "gpt 4o", "2024-11-20", "Succeeded"),
            dep("gpt-dev", "DeveloperTier", "OpenAI", "gpt 4o", "2024-11-20", "Succeeded"),
            dep("gpt-broken", "GlobalStandard", "OpenAI", "gpt 4o", "2024-11-20", "Failed"),
            dep("claude-main", "GlobalStandard", "Anthropic", "claude-sonnet-4-5", "20250929", "Succeeded"),
            dep("mystery", "GlobalStandard", "OpenAI", "assistant-x1", "1", "Succeeded"),
            dep("gpt-noprice", "GlobalStandard", "OpenAI", "gpt-noprice-model", "1", "Succeeded"),
        ]}),
    )
}

fn meter(meter_id: &str, sku: &str, price: f64, unit: &str) -> Value {
    json!({"meterId": meter_id, "skuName": sku, "meterName": format!("{sku} Tokens"),
        "retailPrice": price, "unitPrice": price, "unitOfMeasure": unit,
        "armRegionName": "germanywestcentral", "serviceName": "Foundry Models",
        "productName": "Azure OpenAI", "type": "Consumption", "currencyCode": "USD"})
}

/// Retail-API-Fake: Seite 1 mit NextPageLink auf Seite 2 (Meter aus §2.5 + LongCo/Batch/PTU).
async fn retail(axum::extract::State(_st): axum::extract::State<std::sync::Arc<State>>, Query(q): Query<HashMap<String, String>>) -> Response {
    let filter = q.get("$filter").cloned().unwrap_or_default();
    let _ = &filter; // Filter-Form baut prices.rs; Fake bleibt tolerant (kein Panic im Handler)
    let page2 = q.get("page").map(String::as_str) == Some("2");
    if page2 {
        return resp(
            200,
            json!({"Items": [
                meter("m-batch-dz-in", "gpt 4o 1120 Batch Inp DZ", 0.001375, "1K"),
                meter("m-long-in", "5.6 luna LongCo Inp Std DZ", 0.020, "1K"),
                meter("m-pp-in", "gpt 4o 1120 PP Inp glbl", 0.005, "1K"),
                meter("m-ptu", "gpt 4o 1120 Provisioned Managed Unit", 0.10, "1K"),
            ], "NextPageLink": null}),
        );
    }
    let next = "https://prices.azure.com/api/retail/prices?api-version=2023-01-01-preview&page=2";
    resp(
        200,
        json!({"Items": [
            meter("m-glbl-in", "gpt 4o 1120 Inp glbl", 0.0025, "1K"),
            meter("m-glbl-out", "gpt 4o 1120 Outp glbl", 0.010, "1K"),
            meter("m-glbl-cached", "gpt 4o 1120 cached Inp glbl", 0.00125, "1K"),
            meter("m-dz-in", "gpt 4o 1120 Inp Data Zone", 0.00275, "1K"),
            meter("m-dz-out", "gpt 4o 1120 Outp Data Zone", 0.011, "1K"),
            meter("m-dz-cached", "gpt 4o 1120 cached Inp Data Zone", 0.001375, "1K"),
            meter("m-batch-in", "gpt 4o 1120 Batch Inp glbl", 0.00125, "1K"),
            meter("m-batch-out", "gpt 4o 1120 Batch Outp glbl", 0.005, "1K"),
            meter("m-5m-in", "gpt 5 mini Inp glbl", 0.00025, "1M"),
            meter("m-5m-out", "gpt 5 mini Outp glbl", 0.002, "1M"),
        ], "NextPageLink": next}),
    )
}

fn handled_error(st: &State, status: u16) -> Option<Response> {
    let mode = st.mode.lock().clone();
    match mode.as_str() {
        "prompt_filter" => Some(resp(
            400,
            json!({"error": {"code": "content_filter", "message": "prompt blocked",
                "innererror": {"code": "ResponsibleAIPolicyViolation"}}}),
        )),
        "quota429" => {
            let r = Response::builder()
                .status(429)
                .header("retry-after-ms", "250")
                .header("x-ratelimit-reset-tokens", "30")
                .body(Body::from(r#"{"error":{"code":"429","message":"Rate limit is exceeded. Increasing the Tokens Per Minute (TPM) capacity will allow more calls"}}"#))
                .unwrap_or_default();
            Some(r)
        }
        "capacity429" => {
            let r = Response::builder()
                .status(429)
                .header("retry-after-ms", "200")
                .body(Body::from(r#"{"error":{"message":"The model is currently experiencing high demand. Temporarily unable to process"}}"#))
                .unwrap_or_default();
            Some(r)
        }
        "auth401" => Some(resp(401, json!({"error": {"message": "Access denied due to invalid key"}}))),
        "auth403" => Some(resp(403, json!({"error": {"message": "Forbidden: network blocked"}}))),
        _ => {
            let _ = status;
            None
        }
    }
}

async fn oa_chat(axum::extract::State(st): axum::extract::State<std::sync::Arc<State>>, h: HeaderMap, axum::Json(b): axum::Json<Value>) -> Response {
    note(&st, &h, "/openai/v1/chat/completions", &b);
    if let Some(e) = handled_error(&st, 400) {
        return e;
    }
    let model = b["model"].clone();
    if is_true(b.get("stream")) {
        if *st.mode.lock() == "completion_filter" {
            let out = vec![
                ev(&json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}}]})),
                ev(&json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {}, "finish_reason": "content_filter"}]})),
            ];
            return sse(out);
        }
        let out = vec![
            ev(&json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}}]})),
            ev(&json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {"content": "ok"}}]})),
            ev(&json!({"id": "chatcmpl-1", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})),
            ev(&json!({"id": "chatcmpl-1", "choices": [], "usage": {"prompt_tokens": 1000, "completion_tokens": 100}})),
        ];
        return sse(out);
    }
    if *st.mode.lock() == "completion_filter" {
        return resp(
            200,
            json!({"id": "chatcmpl-1", "model": model, "choices": [{"index": 0, "message": {"role": "assistant", "content": ""}, "finish_reason": "content_filter"}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 0}}),
        );
    }
    resp(
        200,
        json!({"id": "chatcmpl-1", "model": model, "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 100}}),
    )
}

async fn oa_responses(
    axum::extract::State(st): axum::extract::State<std::sync::Arc<State>>,
    h: HeaderMap,
    axum::Json(b): axum::Json<Value>,
) -> Response {
    note(&st, &h, "/openai/v1/responses", &b);
    if let Some(e) = handled_error(&st, 400) {
        return e;
    }
    resp(
        200,
        json!({"id": "resp-1", "object": "response", "status": "completed", "model": b["model"],
            "output": [{"type": "message", "id": "msg-1", "role": "assistant", "content": [{"type": "output_text", "text": "ok", "annotations": []}]}],
            "usage": {"input_tokens": 1000, "output_tokens": 100}}),
    )
}

async fn oa_embeddings(
    axum::extract::State(st): axum::extract::State<std::sync::Arc<State>>,
    h: HeaderMap,
    axum::Json(b): axum::Json<Value>,
) -> Response {
    note(&st, &h, "/openai/v1/embeddings", &b);
    resp(200, json!({"data": [{"embedding": [0.1, 0.2], "index": 0}], "usage": {"prompt_tokens": 7, "total_tokens": 7}}))
}

async fn an_messages(
    axum::extract::State(st): axum::extract::State<std::sync::Arc<State>>,
    h: HeaderMap,
    axum::Json(b): axum::Json<Value>,
) -> Response {
    note(&st, &h, "/anthropic/v1/messages", &b);
    if let Some(e) = handled_error(&st, 400) {
        return e;
    }
    resp(
        200,
        json!({"id": "msg-1", "type": "message", "role": "assistant", "model": b["model"],
            "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
            "usage": {"input_tokens": 1000, "output_tokens": 100}}),
    )
}

/// Generischer Fallback-Provider (OpenAI-kompatibel) für „kein Hop“-Prüfungen.
async fn fallback_chat(axum::extract::State(st): axum::extract::State<std::sync::Arc<State>>, h: HeaderMap, axum::Json(b): axum::Json<Value>) -> Response {
    note(&st, &h, "/fb/v1/chat/completions", &b);
    resp(
        200,
        json!({"id": "fb-1", "model": b["model"], "choices": [{"index": 0, "message": {"role": "assistant", "content": "fallback"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5}}),
    )
}

async fn miss(axum::extract::State(st): axum::extract::State<std::sync::Arc<State>>, req: axum::http::Request<Body>) -> Response {
    eprintln!("[fake-azure] 404: {} {}", req.method(), req.uri());
    let _ = st;
    resp(404, json!({"error": "fake-route-miss"}))
}

pub fn router(st: std::sync::Arc<State>) -> Router {
    Router::new()
        .route("/login.microsoftonline.com/{tenant}/oauth2/v2.0/token", post(entra_token))
        .route(
            "/management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.CognitiveServices/accounts/{acct}/deployments",
            get(arm_deployments),
        )
        .route("/management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.CognitiveServices/accounts/{acct}", get(|| async { resp(200, json!({"location": "East US 2"})) }))
        .route(
            "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.CognitiveServices/accounts/{acct}/deployments",
            get(arm_deployments),
        )
        .route("/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.CognitiveServices/accounts/{acct}", get(|| async { resp(200, json!({"location": "East US 2"})) }))
        .route("/prices.azure.com/api/retail/prices", get(retail))
        .route("/api/retail/prices", get(retail))
        .route("/openai/v1/chat/completions", post(oa_chat))
        .route("/openai/v1/responses", post(oa_responses))
        .route("/openai/v1/embeddings", post(oa_embeddings))
        .route("/anthropic/v1/messages", post(an_messages))
        .route("/fb/v1/chat/completions", post(fallback_chat))
        .fallback(miss)
        .with_state(st)
}

pub async fn spawn() -> (FakeUpstream, std::sync::Arc<State>) {
    let st = std::sync::Arc::new(State::new());
    let up = FakeUpstream::spawn(router(st.clone())).await;
    (up, st)
}

/// Serielle Test-Sperre für diese Datei (eine DB, prozessweite Caches, s. tests/proxy/fix.rs).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    crate::common::init_env();
    let g = SERIAL.lock().await;
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    llmrouter::proxy::upstream::IMG_TROUBLE.lock().clear();
    llmrouter::azure::clear_caches();
    g
}

pub fn now() -> f64 {
    core::now_ts()
}

pub fn entra_json(tenant: &str, client_id: &str, secret: &str, extra: &str) -> String {
    format!(r#"{{"tenant_id":"{tenant}","client_id":"{client_id}","client_secret":"{secret}"{extra}}}"#)
}

pub fn entra_provider(
    name: &str,
    base: &str,
    region: &str,
    key_plain: &str,
) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,key_hint,enabled,created_at,stream_usage,region,geo) VALUES(?,?,?,?,?,?,1,?,1,?,?)",
        &[&name, &name, &"azure", &base, &security::encrypt(key_plain), &security::hint(key_plain), &now(), &region, &core::geo::geo_of_region(region)],
    )
}

pub fn model(slug: &str) -> i64 {
    db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)",
        &[&slug, &slug, &"t", &now()],
    )
}

pub fn route(mid: i64, pid: i64, up: &str, api: Option<&str>, geo: Option<&str>, pin: f64, pout: f64) -> i64 {
    // Azure-Marker: ohne explizites api → aus Provider-Typ + Modell-Slug ableiten (wie der echte Import).
    let mut api_owned: Option<String> = api.map(str::to_string);
    if api_owned.is_none()
        && let Some(p) = db::q1("SELECT type FROM providers WHERE id=?", &[&pid])
        && p.str("type") == "azure"
    {
        let slug = db::q1("SELECT slug FROM models WHERE id=?", &[&mid]).map(|m| m.str("slug").to_string()).unwrap_or_default();
        api_owned = Some(if slug.starts_with("anthropic/") { "azure-anthropic".into() } else { "azure-openai".into() });
    }
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,upstream_api,geo) VALUES(?,?,?,?,?,1,?,?)",
        &[&mid, &pid, &up, &pin, &pout, &api_owned.as_deref(), &geo],
    )
}

pub fn user_key(email: &str) -> (i64, i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &now()],
        ),
    };
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, kid, raw)
}

pub async fn post_json(app: &TestApp, path: &str, key: &str, body: &Value) -> reqwest::Response {
    app.client.post(app.url(path)).header("Authorization", format!("Bearer {key}")).json(body).send().await.expect("POST")
}

pub async fn post_an(app: &TestApp, path: &str, key: &str, body: &Value) -> reqwest::Response {
    app.client
        .post(app.url(path))
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .expect("POST")
}
