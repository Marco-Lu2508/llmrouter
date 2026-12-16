//! Fake-Upstreams fuer fix-ba-Tests (Batch-Idempotenz, Gebuehren, Betas, Datenresidenz).
//! Nur 127.0.0.1, keine echten Anbieter-Calls. Steuerbar ueber statische Slots.
#![allow(dead_code)]
use std::collections::HashMap;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use parking_lot::Mutex;
use serde_json::{Value, json};

/// Aufzeichnung aller Upstream-Requests dieses Fakes.
#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

pub static CALLS: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
/// Zaehler der Batch-Anlagen (Doppeleinreichung sichtbar machen).
pub static CREATE_COUNT: Mutex<i64> = Mutex::new(0);
/// Inhalt der naechsten Batch-Ergebnisse (Anthropic-JSONL bzw. OpenAI-Output-Datei).
pub static AN_RESULTS: Mutex<Value> = Mutex::new(Value::Null);
/// Websuch-Calls der naechsten Responses-Antwort (OpenAI-Output-Items).
pub static RESP_OUTPUT: Mutex<Value> = Mutex::new(Value::Null);
/// Anthropic-Antwort des Live-Pfads (/messages) – fuer lokale Batch-Items.
pub static AN_USAGE: Mutex<Value> = Mutex::new(Value::Null);
/// Liste aller angelegten OpenAI-Batches (fuer metadata-Wiederfindung): (id, metadata).
pub static OA_BATCHES: Mutex<Vec<(String, Value)>> = Mutex::new(Vec::new());

pub fn clear() {
    *AN_RESULTS.lock() = Value::Null;
    CALLS.lock().clear();
    *CREATE_COUNT.lock() = 0;
    *RESP_OUTPUT.lock() = json!([{"type": "message", "status": "completed", "role": "assistant",
        "content": [{"type": "output_text", "text": "ok", "annotations": []}]}]);
    *AN_USAGE.lock() = Value::Null;
    OA_BATCHES.lock().clear();
}

pub fn calls() -> Vec<Seen> {
    CALLS.lock().clone()
}

fn hdrs(h: &HeaderMap) -> HashMap<String, String> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

fn push_seen(path: &str, h: &HeaderMap, body: Value) {
    CALLS.lock().push(Seen { path: path.to_string(), headers: hdrs(h), body });
}

pub fn router() -> Router {
    Router::new()
        // Anthropic nativer Batch
        .route("/anB/v1/messages/batches", post(an_batch_create))
        .route("/anB/v1/messages/batches/{id}", get(an_batch_get))
        .route("/anB/v1/messages/batches/{id}/results", get(an_batch_results))
        // Anthropic Live (lokale Items)
        .route("/anB/v1/messages", post(an_messages))
        // OpenAI nativer Batch (Files + Batches + Liste)
        .route("/oaB/v1/files", post(oa_files))
        .route("/oaB/v1/files/{fid}/content", get(oa_file_content))
        .route("/oaB/v1/batches", post(oa_batch_create).get(oa_batch_list))
        .route("/oaB/v1/batches/{id}", get(oa_batch_get))
        .route("/oaB/v1/chat/completions", post(oa_chat))
        .route("/oaB/v1/responses", post(oa_responses))
}

// --- Anthropic ----------------------------------------------------------------

async fn an_messages(h: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    push_seen("/anB/v1/messages", &h, body.clone());
    let usage = AN_USAGE.lock().clone();
    let usage = if usage.is_null() {
        json!({"input_tokens": 1000, "output_tokens": 500, "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0, "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}})
    } else { usage };
    Json(json!({"id": "msg_live", "type": "message", "role": "assistant", "model": body["model"],
        "content": [{"type": "text", "text": "live-ok"}], "stop_reason": "end_turn", "usage": usage}))
}

async fn an_batch_create(h: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    push_seen("/anB/v1/messages/batches", &h, body);
    *CREATE_COUNT.lock() += 1;
    Json(json!({"id": format!("msgb_{}", *CREATE_COUNT.lock()), "type": "message_batch", "processing_status": "in_progress"}))
}

async fn an_batch_get(Path(_id): Path<String>, h: HeaderMap) -> Json<Value> {
    push_seen("/anB/v1/messages/batches/get", &h, json!({}));
    Json(json!({"id": "msgb_x", "type": "message_batch", "processing_status": "ended"}))
}

async fn an_batch_results(Path(_id): Path<String>, h: HeaderMap) -> Response {
    push_seen("/anB/v1/messages/batches/results", &h, json!({}));
    let results = AN_RESULTS.lock().clone();
    enum Line { Resp(Response), Val(Value) }
    let line: Line = if results.is_null() {
        // Standard-Ergebnis fuer alle custom_ids der Tests (c1/c2/...): Eintraege je Anfrage.
        let mk = |cid: &str| json!({"custom_id": cid, "result": {"type": "succeeded", "message": {"id": "msg_1", "type": "message", "role": "assistant",
            "model": "claude-opus-5-5", "content": [{"type": "text", "text": "batch-an"}], "stop_reason": "end_turn",
            "usage": {"input_tokens": 1000, "output_tokens": 500}}}});
        let mut lines = Vec::new();
        for cid in ["c1", "c2", "g1", "w1"] {
            lines.push(mk(cid).to_string());
        }
        Line::Resp(( [("content-type", "application/jsonl")], lines.join("\n") + "\n").into_response())
    } else { Line::Val(results) };
    match line {
        Line::Resp(r) => r,
        Line::Val(v) => ([("content-type", "application/jsonl")], format!("{v}\n")).into_response(),
    }
}

// --- OpenAI -------------------------------------------------------------------

async fn oa_chat(h: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    push_seen("/oaB/v1/chat/completions", &h, body);
    Json(json!({"id": "chatcmpl_x", "object": "chat.completion", "model": "gpt-x",
        "choices": [{"message": {"role": "assistant", "content": "ok-oa"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 500}}))
}

async fn oa_responses(h: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    push_seen("/oaB/v1/responses", &h, body.clone());
    Json(json!({"id": "resp_x", "object": "response", "status": "completed", "model": body["model"],
        "output": RESP_OUTPUT.lock().clone(),
        "usage": {"input_tokens": 1000, "output_tokens": 500, "total_tokens": 1500,
            "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}}}))
}

async fn oa_files(h: HeaderMap, _body: axum::body::Bytes) -> Json<Value> {
    push_seen("/oaB/v1/files", &h, json!({}));
    Json(json!({"id": "file-in", "object": "file"}))
}

async fn oa_batch_create(h: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
    push_seen("/oaB/v1/batches", &h, body.clone());
    *CREATE_COUNT.lock() += 1;
    let id = format!("batch_up{}", *CREATE_COUNT.lock());
    let meta = body.get("metadata").cloned().unwrap_or(Value::Null);
    OA_BATCHES.lock().push((id.clone(), meta));
    Json(json!({"id": id, "object": "batch", "status": "validating"}))
}

async fn oa_batch_get(Path(id): Path<String>, Query(_q): Query<HashMap<String, String>>, h: HeaderMap) -> Json<Value> {
    push_seen("/oaB/v1/batches/get", &h, json!({"id": id}));
    Json(json!({"id": id, "object": "batch", "status": "completed", "output_file_id": "file-out", "error_file_id": null}))
}

async fn oa_batch_list(Query(_q): Query<HashMap<String, String>>, h: HeaderMap) -> Json<Value> {
    push_seen("/oaB/v1/batches/list", &h, json!({}));
    let data: Vec<Value> = OA_BATCHES.lock().iter().map(|(id, meta)| {
        json!({"id": id, "object": "batch", "status": "in_progress", "metadata": meta})
    }).collect();
    Json(json!({"object": "list", "data": data, "has_more": false}))
}

async fn oa_file_content(Path(_fid): Path<String>, h: HeaderMap) -> Response {
    push_seen("/oaB/v1/files/content", &h, json!({}));
    // Ein Ergebnis je custom_id aus AN_RESULTS (Array) oder Standard r0.
    let custom = AN_RESULTS.lock().clone();
    let mut out = String::new();
    let lines: Vec<Value> = match &custom {
        Value::Array(a) => a.clone(),
        _ => vec![json!({"custom_id": "r0",
            "response": {"status_code": 200, "body": {"id": "gen-r0", "model": "gpt-x",
                "choices": [{"message": {"role": "assistant", "content": "batch-oa"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 500}}}, "error": null})],
    };
    for l in lines {
        out.push_str(&l.to_string());
        out.push('\n');
    }
    ([("content-type", "application/jsonl")], out).into_response()
}
