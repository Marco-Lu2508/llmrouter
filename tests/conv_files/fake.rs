//! Fake-Anbieter für tests/conv_files.rs: OpenAI-Conversations/Responses/Batch-Dateien und
//! Anthropic-Files/Messages – nur 127.0.0.1, keine echten Anbieter-Calls.
//! Aufgezeichnete Upstream-Requests stehen in den `*_SEEN`-Statiken (Ownership-Tests prüfen,
//! dass fremde IDs NIE upstream landen).
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::{Multipart, Path, RawQuery};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use parking_lot::Mutex;
use serde_json::{Value, json};

/// (Methode+Pfad, Body) aller Conversation-Requests am Fake.
pub static CONV_SEEN: Mutex<Vec<(String, Value)>> = Mutex::new(Vec::new());
/// Bodies aller Responses-Requests am Fake.
pub static OA_RESP_SEEN: Mutex<Vec<Value>> = Mutex::new(Vec::new());
/// Pfade aller Anthropic-Files-Requests am Fake.
pub static AN_FILE_SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Bodies aller Anthropic-Messages-Requests am Fake.
pub static AN_MSG_SEEN: Mutex<Vec<Value>> = Mutex::new(Vec::new());
/// Hochgeladenes Batch-JSONL (OpenAI-Fake) für die Ergebnis-Erzeugung.
pub static BATCH_IN: Mutex<String> = Mutex::new(String::new());

static SEQ: AtomicUsize = AtomicUsize::new(0);
static CONV_ITEMS: std::sync::LazyLock<Mutex<HashMap<String, Vec<Value>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
struct UpFile {
    id: String,
    name: String,
    mime: String,
    bytes: Vec<u8>,
}

static AN_FILES: Mutex<Vec<UpFile>> = Mutex::new(Vec::new());

fn n() -> usize {
    SEQ.fetch_add(1, Ordering::Relaxed)
}

fn err(status: u16, msg: &str) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        axum::Json(json!({"error": {"message": msg, "type": "invalid_request_error", "code": status}}))).into_response()
}

fn conv_obj(id: &str, meta: &Value) -> Value {
    json!({"id": id, "object": "conversation", "created_at": 1741900000, "metadata": meta})
}

fn list_obj(items: &[Value]) -> Value {
    let first = items.first().and_then(|i| i.get("id")).cloned().unwrap_or(Value::Null);
    let last = items.last().and_then(|i| i.get("id")).cloned().unwrap_or(Value::Null);
    json!({"object": "list", "data": items, "first_id": first, "last_id": last, "has_more": false})
}

async fn conv_create(axum::Json(body): axum::Json<Value>) -> Response {
    CONV_SEEN.lock().push(("POST /conversations".into(), body.clone()));
    let id = format!("conv_fake{}", n());
    let mut items: Vec<Value> = body.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    for it in &mut items {
        if it.get("id").is_none() {
            it["id"] = json!(format!("msg_up{}", n()));
        }
    }
    CONV_ITEMS.lock().insert(id.clone(), items);
    let meta = body.get("metadata").cloned().unwrap_or_else(|| json!({}));
    axum::Json(conv_obj(&id, &meta)).into_response()
}

async fn conv_get(Path(id): Path<String>) -> Response {
    CONV_SEEN.lock().push((format!("GET /conversations/{id}"), Value::Null));
    if CONV_ITEMS.lock().contains_key(&id) {
        axum::Json(conv_obj(&id, &json!({}))).into_response()
    } else {
        err(404, "conversation not found")
    }
}

async fn conv_update(Path(id): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    CONV_SEEN.lock().push((format!("POST /conversations/{id}"), body.clone()));
    if CONV_ITEMS.lock().contains_key(&id) {
        let meta = body.get("metadata").cloned().unwrap_or_else(|| json!({}));
        axum::Json(conv_obj(&id, &meta)).into_response()
    } else {
        err(404, "conversation not found")
    }
}

async fn conv_delete(Path(id): Path<String>) -> Response {
    CONV_SEEN.lock().push((format!("DELETE /conversations/{id}"), Value::Null));
    if CONV_ITEMS.lock().remove(&id).is_some() {
        axum::Json(json!({"id": id, "object": "conversation.deleted", "deleted": true})).into_response()
    } else {
        err(404, "conversation not found")
    }
}

async fn items_create(Path(id): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    CONV_SEEN.lock().push((format!("POST /conversations/{id}/items"), body.clone()));
    let mut guard = CONV_ITEMS.lock();
    let Some(items) = guard.get_mut(&id) else { return err(404, "conversation not found") };
    let new: Vec<Value> = body.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut created = Vec::new();
    for mut it in new {
        if it.get("id").is_none() {
            it["id"] = json!(format!("msg_up{}", n()));
        }
        items.push(it.clone());
        created.push(it);
    }
    axum::Json(list_obj(&created)).into_response()
}

async fn items_list(Path(id): Path<String>, RawQuery(q): RawQuery) -> Response {
    CONV_SEEN.lock().push((format!("GET /conversations/{id}/items"), json!(q)));
    match CONV_ITEMS.lock().get(&id) {
        Some(items) => axum::Json(list_obj(items)).into_response(),
        None => err(404, "conversation not found"),
    }
}

async fn item_get(Path((cid, iid)): Path<(String, String)>) -> Response {
    CONV_SEEN.lock().push((format!("GET /conversations/{cid}/items/{iid}"), Value::Null));
    let guard = CONV_ITEMS.lock();
    let found = guard.get(&cid).and_then(|items| items.iter().find(|i| i.get("id").and_then(Value::as_str) == Some(iid.as_str())).cloned());
    match found {
        Some(it) => axum::Json(it).into_response(),
        None => err(404, "item not found"),
    }
}

async fn item_delete(Path((cid, iid)): Path<(String, String)>) -> Response {
    CONV_SEEN.lock().push((format!("DELETE /conversations/{cid}/items/{iid}"), Value::Null));
    let mut guard = CONV_ITEMS.lock();
    match guard.get_mut(&cid) {
        Some(items) => {
            items.retain(|i| i.get("id").and_then(Value::as_str) != Some(iid.as_str()));
            axum::Json(conv_obj(&cid, &json!({}))).into_response()
        }
        None => err(404, "conversation not found"),
    }
}

fn resp_obj(model: &str, ws: bool) -> Value {
    let mut out = vec![json!({"id": "msg_resp1", "type": "message", "status": "completed", "role": "assistant",
        "content": [{"type": "output_text", "text": "antwort-ok", "annotations": []}]})];
    if ws {
        out.push(json!({"id": "ws_1", "type": "web_search_call", "status": "completed", "action": {"type": "search", "query": "wetter"}}));
    }
    json!({"id": format!("resp_up{}", n()), "object": "response", "status": "completed", "model": model,
        "output": out,
        "usage": {"input_tokens": 1000, "output_tokens": 100, "total_tokens": 1100,
            "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}}})
}

async fn oa_responses_h(axum::Json(body): axum::Json<Value>) -> Response {
    OA_RESP_SEEN.lock().push(body.clone());
    let ws = body.get("tools").and_then(Value::as_array).is_some_and(|ts| {
        ts.iter().any(|t| matches!(t.get("type").and_then(Value::as_str), Some("web_search" | "web_search_preview")))
    });
    axum::Json(resp_obj(body.get("model").and_then(Value::as_str).unwrap_or("gpt-x"), ws)).into_response()
}

async fn oa_batch_files(mut mp: Multipart) -> Response {
    loop {
        match mp.next_field().await {
            Ok(Some(mut f)) => loop {
                match f.chunk().await {
                    Ok(Some(c)) => {
                        if f.name() == Some("file") {
                            *BATCH_IN.lock() += &String::from_utf8_lossy(&c);
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return err(400, "multipart"),
                }
            },
            Ok(None) => break,
            Err(_) => return err(400, "multipart"),
        }
    }
    axum::Json(json!({"id": "file-batch-in", "object": "file", "bytes": 10, "created_at": 1741900000,
        "filename": "batch.jsonl", "purpose": "batch", "status": "processed"})).into_response()
}

async fn oa_batch_create(axum::Json(_body): axum::Json<Value>) -> Response {
    axum::Json(json!({"id": "batch_up1", "object": "batch", "endpoint": "/v1/responses", "status": "validating",
        "created_at": 1741900000, "input_file_id": "file-batch-in"})).into_response()
}

async fn oa_batch_get(Path(_id): Path<String>) -> Response {
    axum::Json(json!({"id": "batch_up1", "object": "batch", "endpoint": "/v1/responses", "status": "completed",
        "created_at": 1741900000, "input_file_id": "file-batch-in", "output_file_id": "file-batch-out", "error_file_id": null})).into_response()
}

/// Ergebnis-JSONL je custom_id aus dem beim Einreichen gesehenen Input (Responses-Form).
async fn oa_out_content(Path(_fid): Path<String>) -> Response {
    let input = BATCH_IN.lock().clone();
    let mut out = String::new();
    for line in input.lines().filter(|l| !l.trim().is_empty()) {
        let v: Value = serde_json::from_str(line).unwrap_or(Value::Null);
        let cid = v.get("custom_id").and_then(Value::as_str).unwrap_or("r0");
        let body = v.get("body").cloned().unwrap_or(Value::Null);
        let ws = body.get("tools").and_then(Value::as_array).is_some_and(|ts| {
            ts.iter().any(|t| matches!(t.get("type").and_then(Value::as_str), Some("web_search" | "web_search_preview")))
        });
        let line = json!({"id": format!("req_{cid}"), "custom_id": cid,
            "response": {"status_code": 200, "request_id": format!("req_{cid}"),
                "body": resp_obj(body.get("model").and_then(Value::as_str).unwrap_or("gpt-x"), ws)},
            "error": null});
        out.push_str(&line.to_string());
        out.push('\n');
    }
    ([("content-type", "application/jsonl")], out).into_response()
}

fn up_file(id: &str, name: &str, mime: &str, size: usize) -> Value {
    let _ = n();
    json!({"id": id, "type": "file", "filename": name, "mime_type": mime, "size_bytes": size,
        "created_at": "2026-01-01T00:00:00Z", "downloadable": false, "expires_at": null})
}

async fn an_file_upload(mut mp: Multipart) -> Response {
    AN_FILE_SEEN.lock().push("POST /v1/files".into());
    let mut name = String::new();
    let mut data: Vec<u8> = Vec::new();
    loop {
        match mp.next_field().await {
            Ok(Some(mut f)) => {
                if f.name() == Some("file") {
                    name = f.file_name().unwrap_or("").to_string();
                    loop {
                        match f.chunk().await {
                            Ok(Some(c)) => data.extend_from_slice(&c),
                            Ok(None) => break,
                            Err(_) => return err(400, "multipart"),
                        }
                    }
                } else {
                    while let Ok(Some(_)) = f.chunk().await {}
                }
            }
            Ok(None) => break,
            Err(_) => return err(400, "multipart"),
        }
    }
    let id = format!("file_up{}", n());
    let mime = if name.to_lowercase().ends_with(".pdf") { "application/pdf" } else { "application/octet-stream" };
    AN_FILES.lock().push(UpFile { id: id.clone(), name: name.clone(), mime: mime.to_string(), bytes: data.clone() });
    axum::Json(up_file(&id, &name, mime, data.len())).into_response()
}

async fn an_file_list() -> Response {
    AN_FILE_SEEN.lock().push("GET /v1/files".into());
    let data: Vec<Value> = AN_FILES.lock().iter().map(|f| up_file(&f.id, &f.name, &f.mime, f.bytes.len())).collect();
    axum::Json(json!({"data": data, "has_more": false, "next_page": null})).into_response()
}

async fn an_file_get(Path(id): Path<String>) -> Response {
    AN_FILE_SEEN.lock().push(format!("GET /v1/files/{id}"));
    match AN_FILES.lock().iter().find(|f| f.id == id) {
        Some(f) => axum::Json(up_file(&f.id, &f.name, &f.mime, f.bytes.len())).into_response(),
        None => err(404, "file not found"),
    }
}

async fn an_file_delete(Path(id): Path<String>) -> Response {
    AN_FILE_SEEN.lock().push(format!("DELETE /v1/files/{id}"));
    let mut guard = AN_FILES.lock();
    let pos = guard.iter().position(|f| f.id == id);
    match pos {
        Some(i) => {
            guard.remove(i);
            axum::Json(json!({"id": id, "type": "file_deleted"})).into_response()
        }
        None => err(404, "file not found"),
    }
}

async fn an_messages(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    AN_MSG_SEEN.lock().push(body.clone());
    let key_ok = h.get("x-api-key").and_then(|v| v.to_str().ok()).is_some_and(|k| !k.is_empty());
    if !key_ok {
        return err(401, "bad key");
    }
    let model = body.get("model").and_then(Value::as_str).unwrap_or("claude-x").to_string();
    axum::Json(json!({"id": "msg_up1", "type": "message", "role": "assistant", "model": model,
        "content": [{"type": "text", "text": "nachricht-ok"}], "stop_reason": "end_turn",
        "usage": {"input_tokens": 100, "output_tokens": 20}})).into_response()
}

/// Alle Fake-Anbieter unter einem Server (TestApp-Base + Suffix wie in tests/proxy/fix.rs).
pub fn router() -> Router {
    Router::new()
        .route("/oa/v1/conversations", post(conv_create))
        .route("/oa/v1/conversations/{cid}", get(conv_get).post(conv_update).delete(conv_delete))
        .route("/oa/v1/conversations/{cid}/items", post(items_create).get(items_list))
        .route("/oa/v1/conversations/{cid}/items/{iid}", get(item_get).delete(item_delete))
        .route("/oa/v1/responses", post(oa_responses_h))
        .route("/oa/v1/files", post(oa_batch_files))
        .route("/oa/v1/files/{fid}/content", get(oa_out_content))
        .route("/oa/v1/batches", post(oa_batch_create))
        .route("/oa/v1/batches/{id}", get(oa_batch_get))
        .route("/an/v1/files", post(an_file_upload).get(an_file_list))
        .route("/an/v1/files/{id}", get(an_file_get).delete(an_file_delete))
        .route("/an/v1/messages", post(an_messages))
}

