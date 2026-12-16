//! Fixtures für die Proxy-Tests: Fake-Upstreams (OpenAI, Anthropic, Responses, Kiro, flaky/down) und DB-Helfer.
//! Wie die Python-Suite teilen alle Tests eine DB + prozessweite Caches → jeder Test hält `serial()`.
#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use llmrouter::db::{self, RowExt};
use llmrouter::{core, security};
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};

pub const MAIN_KEY: &str = "***"; // Provider-Key der Fake-Anbieter (wie im Python-Test)

/// Aufzeichnung eines Upstream-Requests.
#[derive(Clone, Debug)]
pub struct Seen {
    pub up: &'static str,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

pub static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static RESP_SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static KIRO_SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static SLOW: Mutex<f64> = Mutex::new(0.0);
pub static CACHE_ON: Mutex<bool> = Mutex::new(false);
pub static FLAKY: Mutex<i64> = Mutex::new(0);
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Test-Sperre + frische Caches + leere Aufzeichnungen.
pub async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    crate::common::init_env();
    let g = SERIAL.lock().await;
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    llmrouter::proxy::upstream::IMG_TROUBLE.lock().clear();
    SEEN.lock().clear();
    RESP_SEEN.lock().clear();
    KIRO_SEEN.lock().clear();
    *SLOW.lock() = 0.0;
    *CACHE_ON.lock() = false;
    g
}

/// Wie `serial()` für synchrone Tests (kein Tokio-Runtime im Test-Thread).
pub fn serial_sync() -> tokio::sync::MutexGuard<'static, ()> {
    crate::common::init_env();
    let g = SERIAL.blocking_lock();
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    g
}

pub fn last_seen() -> Seen {
    SEEN.lock().last().cloned().expect("kein Upstream-Request aufgezeichnet")
}

fn hdrs(h: &HeaderMap) -> HashMap<String, String> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

fn sse(d: &Value, ev: Option<&str>) -> String {
    format!("{}data: {}\n\n", ev.map(|e| format!("event: {e}\n")).unwrap_or_default(), d)
}

fn json_resp(status: u16, v: Value) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), axum::Json(v)).into_response()
}

fn sse_resp(chunks: Vec<String>, delay: f64) -> Response {
    let s = async_stream::stream! {
        for c in chunks {
            // wie in Python: nur vor Text-Tokens warten (sonst verfälscht es tok/s)
            let tok = c.contains("text_delta") || (c.contains("\"content\":\"") && !c.contains("\"content\":\"\""));
            if delay > 0.0 && tok { tokio::time::sleep(Duration::from_secs_f64(delay)).await; }
            yield Ok::<Bytes, Infallible>(Bytes::from(c));
        }
    };
    Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default()
}

fn is_true(v: Option<&Value>) -> bool {
    v.is_some_and(|v| v.as_bool() == Some(true) || (v.is_number() && v.as_f64() != Some(0.0)))
}

async fn oa_chat(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    SEEN.lock().push(Seen { up: "oa", headers: hdrs(&h), body: body.clone() });
    let model = body["model"].as_str().unwrap_or("");
    if model.ends_with("-pro") {
        return json_resp(404, json!({"error": {"message": "This model is only supported in v1/responses and not in v1/chat/completions.", "type": "invalid_request_error"}}));
    }
    let tools = body["tools"].as_array().is_some_and(|a| !a.is_empty());
    if is_true(body.get("stream")) {
        let c = |d: Value| sse(&json!({"id": "u1", "choices": [{"index": 0, "delta": d}]}), None);
        let mut out = vec![c(json!({"role": "assistant", "content": ""}))];
        for t in ["Hal", "lo ", "Welt"] {
            out.push(c(json!({"content": t})));
        }
        if tools {
            out.push(c(json!({"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": {"name": "wetter", "arguments": ""}}]})));
            out.push(c(json!({"tool_calls": [{"index": 0, "function": {"arguments": "{\"ort\":\"Berlin\"}"}}]})));
        }
        out.push(sse(&json!({"id": "u1", "choices": [{"index": 0, "delta": {}, "finish_reason": if tools { "tool_calls" } else { "stop" }}]}), None));
        if body["stream_options"]["include_usage"] == json!(true) {
            out.push(sse(&json!({"id": "u1", "choices": [], "usage": {"prompt_tokens": 12, "completion_tokens": 30}}), None));
        }
        out.push("data: [DONE]\n\n".into());
        return sse_resp(out, *SLOW.lock());
    }
    let msg = if tools {
        json!({"role": "assistant", "content": null, "tool_calls": [{"id": "call_9", "type": "function", "function": {"name": "wetter", "arguments": "{\"ort\":\"Köln\"}"}}]})
    } else {
        json!({"role": "assistant", "content": "ok-oa"})
    };
    json_resp(200, json!({"id": "x", "model": body["model"], "choices": [{"message": msg, "finish_reason": if tools { "tool_calls" } else { "stop" }}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 500}}))
}

async fn oa_emb() -> Response {
    json_resp(200, json!({"data": [{"embedding": [0.1, 0.2], "index": 0}], "usage": {"prompt_tokens": 7, "total_tokens": 7}}))
}

async fn an_msgs(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    SEEN.lock().push(Seen { up: "an", headers: hdrs(&h), body: body.clone() });
    let key_ok = h.get("x-api-key").and_then(|v| v.to_str().ok()) == Some(MAIN_KEY) && h.get("anthropic-version").is_some();
    if !key_ok {
        return json_resp(401, json!({"error": {"message": "bad key"}}));
    }
    let stream = is_true(body.get("stream"));
    let msgs = body["messages"].as_array().cloned().unwrap_or_default();
    let model = body["model"].clone();
    if body["messages"].to_string().contains("THINKTOOL") && !msgs.iter().any(|m| m["role"] == "assistant") {
        let th = json!({"type": "thinking", "thinking": "Ich brauche das Wetter.", "signature": "sig-abc"});
        let tu = json!({"type": "tool_use", "id": if stream { "toolu_s1" } else { "toolu_t1" }, "name": "wetter", "input": {"ort": "Ulm"}});
        if stream {
            let mut tus = tu.clone();
            tus["input"] = json!({});
            let ev = |d: Value| sse(&d, d["type"].as_str());
            let out = vec![
                ev(json!({"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "model": model, "content": [], "usage": {"input_tokens": 20, "output_tokens": 1}}})),
                ev(json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}})),
                ev(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Ich brauche "}})),
                ev(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "das Wetter."}})),
                ev(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig-stream"}})),
                ev(json!({"type": "content_block_stop", "index": 0})),
                ev(json!({"type": "content_block_start", "index": 1, "content_block": tus})),
                ev(json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"ort\":\"Ulm\"}"}})),
                ev(json!({"type": "content_block_stop", "index": 1})),
                ev(json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 30}})),
                ev(json!({"type": "message_stop"})),
            ];
            return sse_resp(out, 0.0);
        }
        return json_resp(200, json!({"id": "m", "type": "message", "role": "assistant", "model": model, "content": [th, tu], "stop_reason": "tool_use",
            "usage": {"input_tokens": 20, "output_tokens": 30}}));
    }
    let cache_on = *CACHE_ON.lock();
    let tools = body["tools"].as_array().is_some_and(|a| !a.is_empty());
    if stream {
        let mu = if cache_on {
            json!({"input_tokens": 1000, "output_tokens": 1, "cache_read_input_tokens": 8000, "cache_creation_input_tokens": 1000})
        } else {
            json!({"input_tokens": 20, "output_tokens": 1})
        };
        let ev = |d: Value| sse(&d, d["type"].as_str());
        let mut out = vec![
            ev(json!({"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "model": model, "content": [], "usage": mu}})),
            ev(json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})),
        ];
        for t in ["Moin", " aus", " Claude"] {
            out.push(ev(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}})));
        }
        out.push(ev(json!({"type": "content_block_stop", "index": 0})));
        if tools {
            out.push(ev(json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "wetter", "input": {}}})));
            out.push(ev(json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"ort\":"}})));
            out.push(ev(json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "\"Bonn\"}"}})));
            out.push(ev(json!({"type": "content_block_stop", "index": 1})));
        }
        out.push(ev(json!({"type": "message_delta", "delta": {"stop_reason": if tools { "tool_use" } else { "end_turn" }}, "usage": {"output_tokens": 40}})));
        out.push(ev(json!({"type": "message_stop"})));
        return sse_resp(out, *SLOW.lock());
    }
    let mut content = vec![json!({"type": "text", "text": "ok-an"})];
    if tools {
        content.push(json!({"type": "tool_use", "id": "toolu_9", "name": "wetter", "input": {"ort": "Mainz"}}));
    }
    let usage = if cache_on {
        json!({"input_tokens": 1000, "output_tokens": 100, "cache_read_input_tokens": 8000, "cache_creation_input_tokens": 1000})
    } else {
        json!({"input_tokens": 2000, "output_tokens": 100, "cache_read_input_tokens": 50})
    };
    json_resp(200, json!({"id": "m", "type": "message", "role": "assistant", "model": model, "content": content,
        "stop_reason": if tools { "tool_use" } else { "end_turn" }, "usage": usage}))
}

async fn oa_responses(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    RESP_SEEN.lock().push(Seen { up: "resp", headers: hdrs(&h), body: body.clone() });
    let n = RESP_SEEN.lock().len();
    let tier = body.get("service_tier").cloned().filter(|t| !t.is_null()).unwrap_or(json!("default"));
    let usage = json!({"input_tokens": 1000, "input_tokens_details": {"cached_tokens": 200}, "output_tokens": 500,
        "output_tokens_details": {"reasoning_tokens": 100}, "total_tokens": 1500});
    let tool = body["tools"].as_array().is_some_and(|a| a.iter().any(|t| t["type"] == "function"));
    let mut out = vec![json!({"id": "rs_1", "type": "reasoning", "summary": [{"type": "summary_text", "text": "denke"}]})];
    if tool {
        out.push(json!({"id": "fc_1", "type": "function_call", "status": "completed", "call_id": "call_r1", "name": "wetter", "arguments": "{\"ort\":\"Ulm\"}"}));
    } else {
        out.push(json!({"id": "msg_1", "type": "message", "status": "completed", "role": "assistant", "content": [{"type": "output_text", "text": "ok-resp", "annotations": []}]}));
    }
    let fin = json!({"id": format!("resp_up{n}"), "object": "response", "status": "completed", "model": body["model"], "output": out, "usage": usage, "service_tier": tier});
    if is_true(body.get("stream")) {
        let ev = |d: Value| sse(&d, d["type"].as_str());
        let mut c = vec![ev(json!({"type": "response.created", "response": {"id": fin["id"], "status": "in_progress", "output": [], "usage": null}}))];
        if tool {
            c.push(ev(json!({"type": "response.output_item.added", "output_index": 0, "item": {"id": "fc_1", "type": "function_call", "call_id": "call_r1", "name": "wetter", "arguments": ""}})));
            c.push(ev(json!({"type": "response.function_call_arguments.delta", "item_id": "fc_1", "delta": "{\"ort\":\"Ulm\"}"})));
        } else {
            c.push(ev(json!({"type": "response.reasoning_summary_text.delta", "item_id": "rs_1", "delta": "denke"})));
            for t in ["ok", "-", "resp"] {
                c.push(ev(json!({"type": "response.output_text.delta", "item_id": "msg_1", "delta": t})));
            }
        }
        c.push(ev(json!({"type": "response.completed", "response": fin})));
        return sse_resp(c, 0.0);
    }
    json_resp(200, fin)
}

async fn flaky() -> Response {
    let n = {
        let mut g = FLAKY.lock();
        *g += 1;
        *g
    };
    if n == 1 {
        let mut r = json_resp(429, json!({"error": {"message": "rate limited"}}));
        r.headers_mut().insert("retry-after", "1".parse().expect("hv"));
        return r;
    }
    json_resp(200, json!({"id": "f", "object": "chat.completion", "model": "gpt-x", "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok-flaky"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2}}))
}

async fn broke() -> Response {
    json_resp(402, json!({"error": {"message": "You need positive balance to do inference. Please add balance manually or setup top-up", "type": "invalid_request_error", "code": null}}))
}

async fn down() -> Response {
    json_resp(503, json!({"error": {"message": "overloaded"}}))
}

async fn kiro_chat(h: HeaderMap, raw: Bytes) -> Response {
    use llmrouter::kiro::encode_event as enc;
    let b: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null); // content-type ist x-amz-json-1.0
    KIRO_SEEN.lock().push(Seen { up: "kiro", headers: hdrs(&h), body: b.clone() });
    let hv = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    if hv("x-amz-target") != llmrouter::kiro::TARGET || hv("tokentype") != "API_KEY" {
        return json_resp(400, json!({"message": "bad"}));
    }
    let um = &b["conversationState"]["currentMessage"]["userInputMessage"];
    let content = um["content"].as_str().unwrap_or("");
    let has_tools = um["userInputMessageContext"]["tools"].as_array().is_some_and(|a| !a.is_empty());
    let frames: Vec<Vec<u8>> = if content.contains("FEHLER") {
        vec![enc("ThrottlingException", &json!({"message": "zu viele Anfragen"}), "exception")]
    } else if has_tools && content.contains("tool") {
        vec![
            enc("toolUseEvent", &json!({"toolUseId": "tu_1", "name": "wetter", "input": "{\"ort\":"}), "event"),
            enc("toolUseEvent", &json!({"toolUseId": "tu_1", "input": "\"Bonn\"}"}), "event"),
            enc("toolUseEvent", &json!({"toolUseId": "tu_1", "stop": true}), "event"),
            enc("meteringEvent", &json!({"unit": "credit", "usage": 0.5}), "event"),
        ]
    } else {
        vec![
            enc("reasoningContentEvent", &json!({"text": "kurz nachdenken"}), "event"),
            enc("assistantResponseEvent", &json!({"content": "Moin "}), "event"),
            enc("assistantResponseEvent", &json!({"content": "aus Kiro"}), "event"),
            enc("metadataEvent", &json!({"tokenUsage": {"inputTokens": 30, "outputTokens": 12, "cacheReadInputTokens": 10}}), "event"),
            enc("contextUsageEvent", &json!({"contextUsagePercentage": 0.02}), "event"),
            enc("meteringEvent", &json!({"unit": "credit", "unitPlural": "credits", "usage": 1.25}), "event"),
        ]
    };
    let raw: Vec<u8> = frames.concat();
    let chunks: Vec<Vec<u8>> = raw.chunks(7).map(<[u8]>::to_vec).collect(); // krumme Häppchen (Frame-Grenzen ≠ Chunk-Grenzen)
    let s = async_stream::stream! {
        for c in chunks { yield Ok::<Bytes, Infallible>(Bytes::from(c)); }
    };
    Response::builder().header("content-type", "application/vnd.amazon.eventstream").body(Body::from_stream(s)).unwrap_or_default()
}

async fn echo_models(Path(_): Path<String>) -> Response {
    json_resp(200, json!({}))
}

/// Alle Fake-Anbieter unter einem Server (Pfade wie in tests/test_app.py).
pub fn fake_router() -> Router {
    Router::new()
        .route("/oa/v1/chat/completions", post(oa_chat))
        .route("/oa/v1/embeddings", post(oa_emb))
        .route("/oa/v1/responses", post(oa_responses))
        .route("/an/v1/messages", post(an_msgs))
        .route("/flaky/v1/chat/completions", post(flaky))
        .route("/down/v1/chat/completions", post(down))
        .route("/broke/v1/chat/completions", post(broke))
        .route("/kiro/generateAssistantResponse", post(kiro_chat))
        .route("/x/{a}", get(echo_models))
}

pub async fn upstream() -> FakeUpstream {
    FakeUpstream::spawn(fake_router()).await
}

// --- DB-Fixtures ------------------------------------------------------------------------------------------------------
pub fn now() -> f64 {
    core::now_ts()
}

/// Provider (type openai|anthropic|kiro|…), Key verschlüsselt.
pub fn provider(name: &str, ty: &str, base: &str, key: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
        &[&name, &name.to_uppercase(), &ty, &base, &security::encrypt(key), &now()],
    )
}

pub fn model(slug: &str, name: &str, author: &str) -> i64 {
    match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)", &[&slug, &name, &author, &now()]),
    }
}

pub fn route(mid: i64, pid: i64, up: &str, pin: f64, pout: f64) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)",
        &[&mid, &pid, &up, &pin, &pout],
    )
}

/// Nutzer (exempt, damit keine Freigabe nötig ist) + Roh-API-Key.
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

pub fn bearer(k: &str) -> (String, String) {
    ("Authorization".into(), format!("Bearer {k}"))
}

/// POST JSON mit Bearer-Key.
pub async fn post_json(app: &TestApp, path: &str, key: &str, body: &Value) -> reqwest::Response {
    app.client.post(app.url(path)).header("Authorization", format!("Bearer {key}")).json(body).send().await.expect("POST")
}

/// POST JSON im Anthropic-Format (x-api-key + anthropic-version).
pub async fn post_an(app: &TestApp, path: &str, key: &str, body: &Value) -> reqwest::Response {
    app.client.post(app.url(path)).header("x-api-key", key).header("anthropic-version", "2023-06-01").json(body).send().await.expect("POST")
}

/// SSE-Text → Events (JSON oder "[DONE]").
pub fn read_sse(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        for line in block.lines() {
            if let Some(d) = line.strip_prefix("data:") {
                let d = d.trim();
                out.push(if d == "[DONE]" { json!("[DONE]") } else { serde_json::from_str(d).unwrap_or(Value::Null) });
            }
        }
    }
    out
}

/// Letzte usage-Zeile (neueste id).
pub fn last_usage() -> db::Row {
    db::q1("SELECT * FROM usage ORDER BY id DESC LIMIT 1", &[]).expect("keine usage-Zeile")
}

/// Standard-Szenario wie der Python-Test: anthropic/claude-sonnet-4.5 (Anthropic $3/$15 + OpenAI $4/$16),
/// openai/gpt-x (kaputt $0.1, openai $1/$2), openai/text-embedding-3-small. Liefert (Fake, Provider-IDs).
pub struct Scenario {
    pub up: FakeUpstream,
    pub an: i64,
    pub oa: i64,
    pub kaputt: i64,
}

pub async fn scenario() -> Scenario {
    let up = upstream().await;
    let an = provider("anthropic", "anthropic", &format!("{}/an/v1", up.base), MAIN_KEY);
    let oa = provider("openai", "openai", &format!("{}/oa/v1", up.base), "sk-oa-secret");
    let kaputt = provider("kaputt", "openai", &format!("{}/down/v1", up.base), "k-123456");
    let cs = model("anthropic/claude-sonnet-4.5", "Claude Sonnet 4.5", "anthropic");
    db::ex("UPDATE models SET aliases='claude-sonnet-4-5-20250929,claude-sonnet-4.5', description='Bestes Coding-Modell.', input_modalities='text,image' WHERE id=?", &[&cs]);
    let gx = model("openai/gpt-x", "GPT-X", "openai");
    let emb = model("openai/text-embedding-3-small", "Emb 3 small", "openai");
    db::ex("UPDATE models SET output_modalities='embeddings' WHERE id=?", &[&emb]);
    db::ex("DELETE FROM routes WHERE model_id IN (?,?,?)", &[&cs, &gx, &emb]);
    let r1 = route(cs, an, "claude-sonnet-4-5-20250929", 3.0, 15.0);
    db::ex("UPDATE routes SET context_length=1000000, max_output=64000 WHERE id=?", &[&r1]);
    route(cs, oa, "claude-sonnet-4-5", 4.0, 16.0);
    route(gx, kaputt, "gpt-x", 0.1, 0.1);
    route(gx, oa, "gpt-x", 1.0, 2.0);
    route(emb, oa, "text-embedding-3-small", 0.02, 0.0);
    Scenario { up, an, oa, kaputt }
}
