//! Fake-Upstreams (rl-cheap/rl-ok, pf-plan/pf-other/pf-lim, fx-big/fx-err/fx-ok) + Helfer für die core-Tests, die die
//! Proxy-App brauchen (Gegenstücke zu den @fake.post-Routen in tests/test_routing_learn.py und tests/test_pin_first.py).
#![allow(dead_code)]

use std::convert::Infallible;

use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};

pub static RL: Mutex<(i64, i64)> = Mutex::new((0, 0)); // (cheap, ok)
pub static FX: Mutex<(i64, i64)> = Mutex::new((0, 0)); // (big, err)
pub static PF_MODE: Mutex<&'static str> = Mutex::new("ok");
pub static PF_CALLS: Mutex<(i64, i64)> = Mutex::new((0, 0)); // (plan, other)
pub static PF_LIM: Mutex<Vec<Value>> = Mutex::new(Vec::new());

fn jr(status: u16, v: Value) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), axum::Json(v)).into_response()
}

fn ok_body(model: &Value, content: &str, pt: i64, ct: i64) -> Value {
    json!({"id": "pf", "object": "chat.completion", "created": 1, "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": pt, "completion_tokens": ct}})
}

fn sse(chunks: Vec<String>) -> Response {
    let s = futures::stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, Infallible>(Bytes::from(c))));
    Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default()
}

pub fn router() -> Router {
    Router::new()
        .route(
            "/rl-cheap/v1/chat/completions",
            post(|| async {
                RL.lock().0 += 1;
                jr(429, json!({"error": {"message": "temporarily rate-limited upstream", "code": 429}}))
            }),
        )
        .route(
            "/rl-ok/v1/chat/completions",
            post(|| async {
                RL.lock().1 += 1;
                jr(200, ok_body(&json!("m"), "ok", 50, 5))
            }),
        )
        .route(
            "/pf-plan/v1/chat/completions",
            post(|axum::Json(b): axum::Json<Value>| async move {
                PF_CALLS.lock().0 += 1;
                if *PF_MODE.lock() == "quota" {
                    return jr(429, json!({"error": {"message": "You have exceeded your token plan quota for this period", "code": "Throttling.AllocationQuota"}}));
                }
                jr(200, ok_body(&b["model"], "plan", 5, 1))
            }),
        )
        .route(
            "/pf-other/v1/chat/completions",
            post(|axum::Json(b): axum::Json<Value>| async move {
                PF_CALLS.lock().1 += 1;
                jr(200, ok_body(&b["model"], "other", 5, 1))
            }),
        )
        .route(
            "/pf-lim/v1/chat/completions",
            post(|axum::Json(b): axum::Json<Value>| async move {
                PF_LIM.lock().push(b.clone());
                let mt = b.get("max_tokens").or_else(|| b.get("max_completion_tokens")).and_then(Value::as_i64).unwrap_or(0);
                if mt > 1000 {
                    return jr(400, json!({"error": {"code": "invalid_parameter_error", "message": "Range of max_completion_tokens should be [1, 1000]", "type": "invalid_request_error"}}));
                }
                jr(200, ok_body(&b["model"], "lim", 5, 1))
            }),
        )
        .route(
            "/fx-big/v1/chat/completions",
            post(|| async {
                FX.lock().0 += 1;
                jr(413, json!({"error": {"message": "Provider returned error", "code": 413,
                    "metadata": {"raw": "{\"error\":{\"message\":\"Request body too large\"}}"}}}))
            }),
        )
        .route(
            "/fx-err/v1/chat/completions",
            post(|| async {
                FX.lock().1 += 1;
                sse(vec![
                    ": OPENROUTER PROCESSING\n\n".into(),
                    format!("data: {}\n\n", json!({"id": "gen-fxerr", "error": {"message": "upstream exploded", "code": 502}})),
                ])
            }),
        )
        .route(
            "/fx-ok/v1/chat/completions",
            post(|| async {
                sse(vec![
                    format!("data: {}\n\n", json!({"id": "gen-ok", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "ok-stream"}}]})),
                    format!(
                        "data: {}\n\n",
                        json!({"id": "gen-ok", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 10, "completion_tokens": 2}})
                    ),
                    "data: [DONE]\n\n".into(),
                ])
            }),
        )
}

/// App + Fake-Upstream starten.
pub async fn spawn() -> (TestApp, FakeUpstream) {
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(router()).await;
    (app, up)
}

/// Provider auf den Fake umbiegen: `<base>/<pfad>/v1`.
pub fn rebase(up: &FakeUpstream, provider: &str, path: &str) {
    db::ex("UPDATE providers SET base_url=? WHERE name=?", &[&format!("{}/{path}/v1", up.base), &provider]);
}

/// Neuer API-Key für einen Nutzer → Roh-Key.
pub fn key_for(uid: i64) -> String {
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[..12], &security::hash_key(&raw), &llmrouter::core::now_ts()],
    );
    raw
}

/// POST /api/v1/chat/completions mit Bearer-Key.
pub async fn chat(app: &TestApp, key: &str, body: &Value) -> reqwest::Response {
    app.client.post(app.url("/api/v1/chat/completions")).header("Authorization", format!("Bearer {key}")).json(body).send().await.expect("POST")
}

pub fn one_msg(model: &str, text: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": text}]})
}

/// Letzte usage-Zeilen eines Modells (neueste zuerst).
pub fn usage_rows(model: &str, n: i64) -> Vec<db::Row> {
    db::q("SELECT * FROM usage WHERE model=? ORDER BY id DESC LIMIT ?", &[&model, &n])
}

pub fn reset_proxy_state() {
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::IMG_TROUBLE.lock().clear();
    let _ = db::q1("SELECT 1", &[]).map(|r| r.i64("1"));
}
