//! Fake-Upstreams für Gebühren-Tests: OpenAI-Responses (JSON/SSE/Background) + Anthropic-Messages.
//! Die Antwort-Items/Usage sind je Test über statische Slots steuerbar (kein echtes Netz).
#![allow(dead_code)]
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub headers: std::collections::HashMap<String, String>,
    pub body: Value,
}

pub static CALLS: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
/// Ausgabe-Items der nächsten OpenAI-Antwort (z. B. web_search_call).
pub static OAI_OUTPUT: Mutex<Value> = Mutex::new(Value::Null);
/// Usage der nächsten OpenAI-Antwort; Null = Standard (6000/500).
pub static OAI_USAGE: Mutex<Value> = Mutex::new(Value::Null);
/// Background-Status für den nächsten Start+GET.
pub static BG_STATUS: Mutex<String> = Mutex::new(String::new());
static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub fn clear() {
    CALLS.lock().clear();
    *OAI_OUTPUT.lock() = json!([{"id": "msg_1", "type": "message", "status": "completed",
        "role": "assistant", "content": [{"type": "output_text", "text": "ok", "annotations": []}]}]);
    *OAI_USAGE.lock() = Value::Null;
    *BG_STATUS.lock() = "completed".into();
}

pub fn calls() -> Vec<Seen> { CALLS.lock().clone() }
pub fn set_output(v: Value) { *OAI_OUTPUT.lock() = v; }
pub fn set_usage(v: Value) { *OAI_USAGE.lock() = v; }
pub fn set_bg_status(s: &str) { *BG_STATUS.lock() = s.into(); }

pub fn oai_usage() -> Value {
    let u = OAI_USAGE.lock().clone();
    if u.is_null() {
        json!({"input_tokens": 6000, "output_tokens": 500, "total_tokens": 6500,
            "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}})
    } else { u }
}

fn hdrs(h: &HeaderMap) -> std::collections::HashMap<String, String> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

fn fin(id: &str, status: &str, model: &Value) -> Value {
    json!({"id": id, "object": "response", "status": status, "model": model,
        "output": OAI_OUTPUT.lock().clone(), "usage": oai_usage(), "service_tier": "default",
        "background": true})
}

async fn oai_create(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { path: "oai-create".into(), headers: hdrs(&h), body: body.clone() });
    let is_bg = body.get("background").and_then(Value::as_bool) == Some(true);
    let is_stream = body.get("stream").and_then(Value::as_bool) == Some(true);
    let model = body["model"].clone();
    if is_stream {
        let rid = "resp_sse1";
        let ev = |d: Value| format!("event: {}\ndata: {}\n\n", d["type"], d);
        let out = OAI_OUTPUT.lock().clone();
        let mut chunks = Vec::new();
        chunks.push(ev(json!({"type": "response.created", "sequence_number": 0,
            "response": {"id": rid, "object": "response", "status": "in_progress", "model": model, "output": [], "usage": null}})));
        // Output-Items als output_item.added-Events (so zählt der Router im Stream)
        if let Some(items) = out.as_array() {
            for (i, it) in items.iter().enumerate() {
                let mut item = it.clone();
                if item.get("id").is_none() { item["id"] = json!(format!("it_{i}")); }
                chunks.push(ev(json!({"type": "response.output_item.added", "sequence_number": 1 + i as i64,
                    "item": item})));
            }
        }
        chunks.push(ev(json!({"type": "response.output_text.delta", "sequence_number": 3, "delta": "Hi"})));
        chunks.push(ev(json!({"type": "response.completed", "sequence_number": 7,
            "response": fin(rid, "completed", &model)})));
        let s = futures::stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, Infallible>(Bytes::from(c))));
        return Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default();
    }
    if is_bg {
        let rid = format!("resp_bg{}", COUNTER.fetch_add(1, Ordering::SeqCst) + 1);
        let st = BG_STATUS.lock().clone();
        return (StatusCode::OK, axum::Json(fin(&rid, &st, &model))).into_response();
    }
    let rid = format!("resp_sync{}", COUNTER.fetch_add(1, Ordering::SeqCst) + 1);
    (StatusCode::OK, axum::Json(fin(&rid, "completed", &model))).into_response()
}

async fn oai_get(Path(rid): Path<String>, Query(_q): Query<std::collections::HashMap<String, String>>,
    h: HeaderMap) -> Response {
    CALLS.lock().push(Seen { path: "oai-get".into(), headers: hdrs(&h), body: json!({}) });
    let st = BG_STATUS.lock().clone();
    (StatusCode::OK, axum::Json(fin(&rid, &st, &json!("gpt-6.3-astra")))).into_response()
}

// --- Anthropic-Fake (steuerbar über OAI_OUTPUT/OAI_USAGE als Usage-Slot) ---

/// Anthropic-Usage der nächsten Antwort (ohne server_tool_use hilft der Standard unten).
pub static AN_USAGE: Mutex<Value> = Mutex::new(Value::Null);
pub static AN_CONTENT: Mutex<Value> = Mutex::new(Value::Null);

pub fn set_an_usage(v: Value) { *AN_USAGE.lock() = v; }
pub fn set_an_content(v: Value) { *AN_CONTENT.lock() = v; }

fn an_usage() -> Value {
    let u = AN_USAGE.lock().clone();
    if u.is_null() {
        json!({"input_tokens": 1000, "output_tokens": 500, "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0, "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}})
    } else { u }
}

async fn an_create(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { path: "an-create".into(), headers: hdrs(&h), body: body.clone() });
    let stream = body.get("stream").is_some_and(|v| v.as_bool() == Some(true));
    let usage = an_usage();
    let content = {
        let c = AN_CONTENT.lock().clone();
        if c.is_null() { json!([{"type": "text", "text": "ok-an"}]) } else { c }
    };
    if stream {
        let ev = |d: Value| format!("event: {}\ndata: {}\n\n", d["type"], d);
        let start_usage = usage.clone();
        let out = vec![
            ev(json!({"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant",
                "model": "claude-opus-5-5", "content": [], "usage": start_usage}})),
            ev(json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})),
            ev(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}})),
            ev(json!({"type": "content_block_stop", "index": 0})),
            ev(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": usage})),
            ev(json!({"type": "message_stop"})),
        ];
        let s = async_stream::stream! {
            for c in out { yield Ok::<Bytes, Infallible>(Bytes::from(c)); }
        };
        return Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default();
    }
    (StatusCode::OK, axum::Json(json!({"id": "m", "type": "message", "role": "assistant",
        "model": body["model"], "content": content, "stop_reason": "end_turn", "usage": usage}))).into_response()
}

/// Stream mit Abbruch mitten drin: nach dem Fee-Event (message_delta mit server_tool_use)
/// bricht die Verbindung ab — der Router muss die gesehene Gebühr trotzdem buchen.
async fn an_create_abort(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { path: "an-abort".into(), headers: hdrs(&h), body: body.clone() });
    let ev = |d: Value| format!("event: {}\ndata: {}\n\n", d["type"], d);
    let usage = an_usage();
    let chunks = vec![
        format!("event: message_start\ndata: {}\n\n", json!({"type": "message_start",
            "message_id": "m1", "message": {"id": "m1", "type": "message", "role": "assistant",
            "model": "claude-opus-5-5", "content": [], "usage": {"input_tokens": 1000, "output_tokens": 1}}})),
        ev(json!({"type": "content_block_start", "index": 0, "content_block": {"type": "server_tool_use",
            "id": "srvtoolu_1", "name": "web_search", "input": {"query": "x"}}})),
        ev(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": usage})),
    ];
    let s = async_stream::stream! {
        for c in chunks { yield Ok::<Bytes, Infallible>(Bytes::from(c)); }
        // danach: Stream endet abrupt ohne message_stop (Client-Abbruch simuliert)
    };
    Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default()
}

pub fn router() -> Router {
    Router::new()
        .route("/oa/v1/responses", post(oai_create))
        .route("/oa/v1/responses/{rid}", get(oai_get))
        .route("/an/v1/messages", post(an_create))
        .route("/an-abort/v1/messages", post(an_create_abort))
}
