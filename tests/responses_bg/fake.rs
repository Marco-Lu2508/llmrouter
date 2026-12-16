//! Fake-OpenAI für Background-SSE und Dateien; Tests in `bg.rs`.
#![allow(dead_code)]
use std::collections::HashMap;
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
    pub query: std::collections::HashMap<String, String>,
}

pub static CALLS: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static BG_STATUS: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
pub static BG_USAGE: Mutex<Value> = Mutex::new(Value::Null);
pub static BG_STREAM_ABORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static COUNTER: AtomicUsize = AtomicUsize::new(0);
/// Hochgeladene Upstream-Dateien (ID → Zweck) – wie echt nur diese IDs sind gültig.
pub static FILES: std::sync::LazyLock<Mutex<HashMap<String, String>>> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
static FILE_SEQ: AtomicUsize = AtomicUsize::new(0);

pub fn clear() {
    CALLS.lock().clear();
    FILES.lock().clear();
    FILE_SEQ.store(0, Ordering::SeqCst);
    *BG_STATUS.lock().unwrap() = "completed".into();
    *BG_USAGE.lock() = json!({"input_tokens": 1000, "output_tokens": 500, "total_tokens": 1500,
        "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}});
}

pub fn calls() -> Vec<Seen> { CALLS.lock().clone() }
pub fn upload_count() -> usize {
    CALLS.lock().iter().filter(|c| c.path == "files-upload").count()
}
pub fn known_files() -> Vec<String> {
    let mut v: Vec<String> = FILES.lock().keys().cloned().collect();
    v.sort();
    v
}
pub fn file_known(id: &str) -> bool {
    FILES.lock().contains_key(id)
}

async fn files_upload(mut mp: axum::extract::Multipart) -> Response {
    let mut purpose = String::new();
    let mut filename = String::new();
    while let Ok(Some(mut field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            filename = field.file_name().unwrap_or("datei").to_string();
            while let Ok(Some(_)) = field.chunk().await {}
        } else if name == "purpose" {
            purpose = String::from_utf8_lossy(&field.bytes().await.unwrap_or_default()).into_owned();
        } else {
            let _ = field.bytes().await;
        }
    }
    CALLS.lock().push(Seen { path: "files-upload".into(), headers: Default::default(), body: json!({"purpose": purpose, "filename": filename}), query: Default::default() });
    let n = FILE_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let id = format!("file-up{n}");
    FILES.lock().insert(id.clone(), purpose.clone());
    (StatusCode::OK, axum::Json(json!({
        "id": id, "object": "file", "bytes": 10, "created_at": 1700000000i64,
        "filename": filename, "purpose": purpose, "status": "processed"
    }))).into_response()
}

async fn files_delete_one(Path(id): Path<String>) -> Response {
    CALLS.lock().push(Seen { path: "files-delete".into(), headers: Default::default(), body: json!({}), query: Default::default() });
    if FILES.lock().remove(&id).is_some() {
        (StatusCode::OK, axum::Json(json!({"id": id, "object": "file", "deleted": true}))).into_response()
    } else {
        (StatusCode::NOT_FOUND, axum::Json(json!({"error": {"message": "Datei nicht gefunden"}}))).into_response()
    }
}

/// Wie echt: jede file_id im Body muss hochgeladen sein, sonst 404 (nie 200).
fn unknown_file_in(v: &Value) -> Option<String> {
    fn walk(x: &Value, out: &mut Option<String>) {
        if out.is_some() {
            return;
        }
        match x {
            Value::Object(m) => {
                let ty = m.get("type").and_then(Value::as_str).unwrap_or("");
                if ["input_file", "input_image", "input_audio", "input_video_reference"].contains(&ty)
                    && let Some(fid) = m.get("file_id").and_then(Value::as_str)
                    && !FILES.lock().contains_key(fid)
                {
                    *out = Some(fid.to_string());
                    return;
                }
                if ty == "code_interpreter" {
                    if let Some(cs) = m.get("container").and_then(Value::as_str)
                        && !cs.starts_with("cntr_")
                    {
                        *out = Some(cs.to_string());
                        return;
                    }
                    if let Some(ids) = m.get("container").and_then(|c| c.get("file_ids")).and_then(Value::as_array) {
                        for f in ids.iter().filter_map(Value::as_str) {
                            if !FILES.lock().contains_key(f) {
                                *out = Some(f.to_string());
                                return;
                            }
                        }
                    }
                }
                for x in m.values() {
                    walk(x, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut o = None;
    walk(v, &mut o);
    o
}
pub fn set_bg_status(s: &str) { *BG_STATUS.lock().unwrap() = s.into(); }
pub fn set_bg_usage(u: Value) { *BG_USAGE.lock() = u; }
/// Stream-Modus fuer fix-rt-Tests: "abort" = created + output_item ohne completed.
pub fn set_stream_abort(on: bool) { BG_STREAM_ABORT.store(on, Ordering::SeqCst); }

fn hdrs(h: &HeaderMap) -> std::collections::HashMap<String, String> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

fn fin(id: &str, status: &str, model: &Value) -> Value {
    let usage = BG_USAGE.lock().clone();
    json!({
        "id": id, "object": "response", "status": status, "model": model,
        "output": [{"id": "msg_1", "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "bg-ok", "annotations": []}]}],
        "usage": usage, "service_tier": "default", "background": true,
    })
}

async fn create(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { path: "create".into(), headers: hdrs(&h), body: body.clone(),
        query: Default::default() });
    if let Some(bad) = unknown_file_in(&body) {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": {"message": format!("No such file: {bad}")}}))).into_response();
    }
    let is_bg = body.get("background").and_then(Value::as_bool) == Some(true);
    let is_stream = body.get("stream").and_then(Value::as_bool) == Some(true);
    let model = body["model"].clone();
    if is_stream {
        let rid = "resp_sse1";
        let usage = BG_USAGE.lock().clone();
        let ev = |d: Value| format!("event: {}\ndata: {}\n\n", d["type"], d);
        let mut chunks = Vec::new();
        let abort = BG_STREAM_ABORT.load(Ordering::SeqCst);
        if is_bg && abort {
            // fix-rt H6/K2-Szenario: begonnen, aber nie terminal (Client-Abbruch simulieren).
            chunks.push(ev(json!({"type": "response.created", "sequence_number": 0,
                "response": {"id": rid, "object": "response", "status": "in_progress", "model": model, "output": [], "usage": null}})));
            chunks.push(ev(json!({"type": "response.output_text.delta", "sequence_number": 1, "delta": "teilweise"})));
        } else if is_bg {
            chunks.push(ev(json!({"type": "response.created", "sequence_number": 0,
                "response": {"id": rid, "object": "response", "status": "in_progress", "model": model, "output": [], "usage": null}})));
            chunks.push(ev(json!({"type": "response.completed", "sequence_number": 7,
                "response": fin(rid, "completed", &model)})));
        } else {
            chunks.push(ev(json!({"type": "response.created", "sequence_number": 0,
                "response": {"id": rid, "object": "response", "status": "in_progress", "model": model, "output": [], "usage": null}})));
            chunks.push(ev(json!({"type": "response.output_text.delta", "sequence_number": 3, "delta": "Hi"})));
            chunks.push(ev(json!({"type": "response.completed", "sequence_number": 7,
                "response": fin(rid, "completed", &model.clone())})));
        }
        let _ = usage;
        let s = futures::stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, Infallible>(Bytes::from(c))));
        return Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default();
    }
    if is_bg {
        COUNTER.fetch_add(1, Ordering::SeqCst);
        let rid = format!("resp_bg{}", COUNTER.load(Ordering::SeqCst));
        let st = BG_STATUS.lock().unwrap().clone();
        if st == "queued" || st == "in_progress" {
            return (StatusCode::OK, axum::Json(fin(&rid, &st, &model))).into_response();
        }
        return (StatusCode::OK, axum::Json(fin(&rid, &st, &model))).into_response();
    }
    let rid = format!("resp_sync{}", COUNTER.fetch_add(1, Ordering::SeqCst) + 1);
    (StatusCode::OK, axum::Json(fin(&rid, "completed", &model))).into_response()
}

async fn get_one(Path(rid): Path<String>, Query(q): Query<std::collections::HashMap<String, String>>,
    h: HeaderMap) -> Response {
    CALLS.lock().push(Seen { path: "get".into(), headers: hdrs(&h), body: json!({}), query: q.clone() });
    let stream = q.get("stream").map(|s| s == "true").unwrap_or(false);
    if stream {
        let ev = |d: Value| format!("event: {}\ndata: {}\n\n", d["type"], d);
        let chunks = vec![
            ev(json!({"type": "response.output_text.delta", "sequence_number": 4, "delta": "resume"})),
            ev(json!({"type": "response.completed", "sequence_number": 8,
                "response": {"id": rid, "object": "response", "status": "completed", "model": "gpt-6.3-astra", "output": [], "usage": {"input_tokens": 10, "output_tokens": 5}}})),
        ];
        let s = futures::stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, Infallible>(Bytes::from(c))));
        return Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default();
    }
    let st = BG_STATUS.lock().unwrap().clone();
    (StatusCode::OK, axum::Json(fin(&rid, &st, &json!("gpt-6.3-astra")))).into_response()
}

async fn cancel(Path(rid): Path<String>, h: HeaderMap) -> Response {
    CALLS.lock().push(Seen { path: "cancel".into(), headers: hdrs(&h), body: json!({}), query: Default::default() });
    (StatusCode::OK, axum::Json(fin(&rid, "cancelled", &json!("gpt-6.3-astra")))).into_response()
}

pub fn router() -> Router {
    Router::new()
        .route("/v1/files", post(files_upload))
        .route("/v1/files/{fid}", axum::routing::delete(files_delete_one))
        .route("/openai/v1/files", post(files_upload))
        .route("/openai/v1/files/{fid}", axum::routing::delete(files_delete_one))
        .route("/v1/responses", post(create))
        .route("/openai/v1/responses", post(create))
        .route("/v1/responses/{rid}", get(get_one).delete(delete_one))
        .route("/openai/v1/responses/{rid}", get(get_one).delete(delete_one))
        .route("/v1/responses/{rid}/cancel", post(cancel))
        .route("/openai/v1/responses/{rid}/cancel", post(cancel))
}

async fn delete_one(Path(rid): Path<String>, h: HeaderMap) -> Response {
    CALLS.lock().push(Seen { path: "delete".into(), headers: hdrs(&h), body: json!({}), query: Default::default() });
    let st = BG_STATUS.lock().unwrap().clone();
    let term = if st == "completed" { "completed" } else { "cancelled" };
    (StatusCode::OK, axum::Json(fin(&rid, term, &json!("gpt-6.3-astra")))).into_response()
}
