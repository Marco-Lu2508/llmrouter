//! Fake-OpenAI für Vector-Stores-/Containers-Tests: nur 127.0.0.1, steuerbare usage_bytes.
//! Zählt jeden Aufruf (Pfad + Methode + Body), damit Ownership-Verstöße (fremde ID
//! upstream) im Test sichtbar werden.
#![allow(dead_code)]
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::{Path, Query, Request};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use parking_lot::Mutex;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub body: Value,
    pub auth: String,
}

pub static CALLS: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
/// usage_bytes, die GET /vector_stores/{id} meldet (steuerbar je Test).
pub static USAGE_BYTES: Mutex<i64> = Mutex::new(0);
static VS_SEQ: AtomicUsize = AtomicUsize::new(0);
static CN_SEQ: AtomicUsize = AtomicUsize::new(0);
static FB_SEQ: AtomicUsize = AtomicUsize::new(0);
static CF_SEQ: AtomicUsize = AtomicUsize::new(0);
static LIST_NOW: AtomicUsize = AtomicUsize::new(0);
/// Meiste gleichzeitige Einzelabfragen einer Liste.
pub static LIST_MAX: AtomicUsize = AtomicUsize::new(0);

pub static BATCHES: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

pub fn clear() {
    CALLS.lock().clear();
    BATCHES.lock().clear();
    *USAGE_BYTES.lock() = 0;
    FILES.lock().clear();
    FILE_SEQ.store(0, Ordering::SeqCst);
    FAIL_FILE_DELETE.store(false, Ordering::SeqCst);
}

pub fn calls() -> Vec<Seen> {
    CALLS.lock().clone()
}

/// Wie echt: nur hochgeladene Upstream-IDs sind bekannt (sonst 404). Zähler stetig.
/// Feld `purpose` im Formular wird in `Seen.body` als `{"purpose": …}` sichtbar.
pub static FILES: std::sync::LazyLock<Mutex<HashMap<String, String>>> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
static FILE_SEQ: AtomicUsize = AtomicUsize::new(0);
/// Test-Schalter: DELETE /files/{id} schlägt fehl (500).
pub static FAIL_FILE_DELETE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn upload_count() -> usize {
    CALLS.lock().iter().filter(|c| c.path == "/oa/v1/files").count()
}

pub fn known_files() -> Vec<String> {
    let mut v: Vec<String> = FILES.lock().keys().cloned().collect();
    v.sort();
    v
}

pub fn file_known(id: &str) -> bool {
    FILES.lock().contains_key(id)
}

pub fn set_usage_bytes(b: i64) {
    *USAGE_BYTES.lock() = b;
}

fn seen(req: &Request, body: Value) {
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    CALLS.lock().push(Seen {
        method: req.method().as_str().to_string(),
        path: req.uri().path().to_string(),
        body,
        auth,
    });
}

fn hdrs(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

fn vs_obj(id: &str, name: &str, body: &Value) -> Value {
    let mut o = json!({
        "id": id, "object": "vector_store", "created_at": 1700000000i64,
        "name": if name.is_empty() { "Store" } else { name },
        "description": body.get("description").cloned().unwrap_or(Value::Null),
        "file_counts": {"in_progress": 0, "completed": 0, "failed": 0, "cancelled": 0, "total": 1},
        "usage_bytes": *USAGE_BYTES.lock(), "status": "completed",
        "last_active_at": Value::Null, "metadata": body.get("metadata").cloned().unwrap_or(json!({})),
    });
    if let Some(f) = body.get("file_ids").and_then(Value::as_array) {
        let n = f.len() as i64;
        o["file_counts"] = json!({"in_progress": 0, "completed": n, "failed": 0, "cancelled": 0, "total": n});
    }
    o
}

fn err404(msg: &str) -> Response {
    (StatusCode::NOT_FOUND, axum::Json(json!({"error": {"message": msg, "type": "invalid_request_error", "code": "not_found"}}))).into_response()
}

fn known(fid: &str) -> bool {
    FILES.lock().contains_key(fid)
}

/// POST /files (Multipart): purpose+filename merken, Upstream-ID vergeben (wie echt).
async fn files_upload(mut mp: axum::extract::Multipart) -> Response {
    let mut purpose = String::new();
    let mut filename = String::new();
    let mut bytes = 0i64;
    while let Ok(Some(mut field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            filename = field.file_name().unwrap_or("datei").to_string();
            let mut n = 0usize;
            while let Ok(Some(c)) = field.chunk().await {
                n += c.len();
            }
            bytes = n.max(1) as i64;
        } else if name == "purpose" {
            purpose = String::from_utf8_lossy(&field.bytes().await.unwrap_or_default()).into_owned();
        } else {
            let _ = field.bytes().await;
        }
    }
    CALLS.lock().push(Seen { method: "POST".into(), path: "/oa/v1/files".into(), body: json!({"purpose": purpose, "filename": filename}), auth: String::new() });
    let n = FILE_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let id = format!("file-up{n}");
    FILES.lock().insert(id.clone(), purpose.clone());
    (StatusCode::OK, axum::Json(json!({
        "id": id, "object": "file", "bytes": bytes, "created_at": 1700000000i64,
        "filename": filename, "purpose": purpose, "status": "processed"
    }))).into_response()
}

async fn files_get_one(Path(id): Path<String>) -> Response {
    let purp = FILES.lock().get(&id).cloned();
    match purp {
        Some(p) => (StatusCode::OK, axum::Json(json!({
            "id": id, "object": "file", "bytes": 42, "created_at": 1700000000i64,
            "filename": "x.txt", "purpose": p, "status": "processed"
        }))).into_response(),
        None => err404("Datei nicht gefunden"),
    }
}

async fn files_delete_one(Path(id): Path<String>) -> Response {
    CALLS.lock().push(Seen { method: "DELETE".into(), path: format!("/oa/v1/files/{id}"), body: json!({}), auth: String::new() });
    if FAIL_FILE_DELETE.load(Ordering::SeqCst) {
        return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": {"message": "kaputt"}}))).into_response();
    }
    if FILES.lock().remove(&id).is_some() {
        (StatusCode::OK, axum::Json(json!({"id": id, "object": "file", "deleted": true}))).into_response()
    } else {
        err404("Datei nicht gefunden")
    }
}

async fn vs_create(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(json!({}));
    seen(&Request::from_parts(parts.clone(), axum::body::Body::empty()), v.clone());
    // Wie echt: unbekannte file_id → 404
    if let Some(ids) = v.get("file_ids").and_then(Value::as_array) {
        for f in ids.iter().filter_map(Value::as_str) {
            if !known(f) {
                return err404(&format!("No such file: {f}"));
            }
        }
    }
    let n = VS_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let id = format!("vs_fake{n}");
    let name = v.get("name").and_then(Value::as_str).unwrap_or("");
    (StatusCode::OK, axum::Json(vs_obj(&id, name, &v))).into_response()
}

async fn vs_get(Path(id): Path<String>, req: Request) -> Response {
    seen(&req, json!({}));
    (StatusCode::OK, axum::Json(vs_obj(&id, "Store", &json!({})))).into_response()
}

async fn vs_modify(Path(id): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { method: "POST".into(), path: format!("/vs/{id}"), body: body.clone(), auth: String::new() });
    let mut o = vs_obj(&id, body.get("name").and_then(Value::as_str).unwrap_or(""), &body);
    if let Some(n) = body.get("name") {
        o["name"] = n.clone();
    }
    (StatusCode::OK, axum::Json(o)).into_response()
}

/// Test-Schalter: Löschen bei OpenAI schlägt fehl (500) – Aufräumen darf den Store dann nicht lokal schließen.
pub static FAIL_DELETE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn vs_delete(Path(id): Path<String>) -> Response {
    if FAIL_DELETE.load(std::sync::atomic::Ordering::SeqCst) {
        return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": {"message": "kaputt"}}))).into_response();
    }
    (StatusCode::OK, axum::Json(json!({"id": id, "object": "vector_store.deleted", "deleted": true}))).into_response()
}

async fn vs_list(Query(q): Query<std::collections::HashMap<String, String>>) -> Response {
    let _ = q;
    (StatusCode::OK, axum::Json(json!({"object": "list", "data": [], "first_id": null, "last_id": null, "has_more": false}))).into_response()
}

async fn vs_search(Path(id): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { method: "POST".into(), path: format!("/vs/{id}/search"), body: body.clone(), auth: String::new() });
    (StatusCode::OK, axum::Json(json!({
        "object": "vector_store.search_results.page", "search_query": [body.get("query").cloned().unwrap_or(Value::Null)],
        "data": [{"file_id": "file-x", "filename": "x.txt", "score": 0.9, "attributes": {}, "content": [{"type": "text", "text": body.get("query").and_then(Value::as_str).filter(|q| q.contains("Konto")).map_or("Fundstelle", |_| "DE89370400440532013000")}]}],
        "has_more": false, "next_page": null
    }))).into_response()
}

async fn vs_file_create(Path(id): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { method: "POST".into(), path: format!("/vs/{id}/files"), body: body.clone(), auth: String::new() });
    let fid = body.get("file_id").and_then(Value::as_str).unwrap_or("file-x");
    if !known(fid) {
        return err404(&format!("No such file: {fid}"));
    }
    (StatusCode::OK, axum::Json(json!({
        "id": fid, "object": "vector_store.file", "created_at": 1700000000i64, "vector_store_id": id,
        "usage_bytes": 1234, "status": "completed", "last_error": null,
        "attributes": body.get("attributes").cloned().unwrap_or(Value::Null),
        "chunking_strategy": body.get("chunking_strategy").cloned().unwrap_or(Value::Null)
    }))).into_response()
}

async fn vs_file_get(Path((id, fid)): Path<(String, String)>) -> Response {
    if !known(&fid) {
        return err404("Datei nicht gefunden");
    }
    (StatusCode::OK, axum::Json(json!({
        "id": fid, "object": "vector_store.file", "created_at": 1700000000i64, "vector_store_id": id,
        "usage_bytes": 1234, "status": "completed", "last_error": null
    }))).into_response()
}

async fn vs_file_update(Path((id, fid)): Path<(String, String)>, axum::Json(body): axum::Json<Value>) -> Response {
    if !known(&fid) {
        return err404("Datei nicht gefunden");
    }
    (StatusCode::OK, axum::Json(json!({
        "id": fid, "object": "vector_store.file", "created_at": 1700000000i64, "vector_store_id": id,
        "usage_bytes": 1234, "status": "completed", "last_error": null,
        "attributes": body.get("attributes").cloned().unwrap_or(Value::Null)
    }))).into_response()
}

async fn vs_file_delete(Path((_id, fid)): Path<(String, String)>) -> Response {
    if !known(&fid) {
        return err404("Datei nicht gefunden");
    }
    (StatusCode::OK, axum::Json(json!({"id": fid, "object": "vector_store.file.deleted", "deleted": true}))).into_response()
}

async fn vs_files_list(Path(id): Path<String>) -> Response {
    (StatusCode::OK, axum::Json(json!({
        "object": "list", "data": [{"id": "file-x", "object": "vector_store.file", "created_at": 1700000000i64,
            "vector_store_id": id, "usage_bytes": 1234, "status": "completed", "last_error": null}],
        "first_id": "file-x", "last_id": "file-x", "has_more": false
    }))).into_response()
}

fn batch_obj(id: &str, vs: &str) -> Value {
    json!({"id": id, "object": "vector_store.file_batch", "created_at": 1700000000i64, "vector_store_id": vs,
        "status": "in_progress", "file_counts": {"in_progress": 1, "completed": 0, "failed": 0, "cancelled": 0, "total": 1}})
}

async fn batch_create(Path(vs): Path<String>, axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { method: "POST".into(), path: format!("/vs/{vs}/file_batches"), body: body.clone(), auth: String::new() });
    // Wie echt: unbekannte file_id → 404
    let mut ids: Vec<String> = Vec::new();
    if let Some(a) = body.get("file_ids").and_then(Value::as_array) {
        ids.extend(a.iter().filter_map(Value::as_str).map(str::to_string));
    }
    if let Some(fs) = body.get("files").and_then(Value::as_array) {
        for f in fs {
            if let Some(x) = f.get("file_id").and_then(Value::as_str) {
                ids.push(x.to_string());
            }
        }
    }
    for id in &ids {
        if !known(id) {
            return err404(&format!("No such file: {id}"));
        }
    }
    let n = FB_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let bid = format!("vsfb_fake{n}");
    BATCHES.lock().push((vs.clone(), bid.clone()));
    (StatusCode::OK, axum::Json(batch_obj(&bid, &vs))).into_response()
}

async fn batch_get(Path((vs, bid)): Path<(String, String)>) -> Response {
    (StatusCode::OK, axum::Json(batch_obj(&bid, &vs))).into_response()
}

async fn batch_cancel(Path((vs, bid)): Path<(String, String)>) -> Response {
    CALLS.lock().push(Seen { method: "POST".into(), path: format!("/vs/{vs}/file_batches/{bid}/cancel"), body: json!({}), auth: String::new() });
    let mut o = batch_obj(&bid, &vs);
    o["status"] = json!("cancelled");
    (StatusCode::OK, axum::Json(o)).into_response()
}

async fn batch_list(Path(vs): Path<String>) -> Response {
    let items: Vec<Value> = BATCHES.lock().iter().filter(|(v, _)| *v == vs).map(|(_, b)| batch_obj(b, &vs)).collect();
    let first = items.first().and_then(|x| x.get("id")).cloned().unwrap_or(Value::Null);
    let last = items.last().and_then(|x| x.get("id")).cloned().unwrap_or(Value::Null);
    (StatusCode::OK, axum::Json(json!({"object": "list", "data": items, "first_id": first, "last_id": last, "has_more": false}))).into_response()
}

fn cntr_obj(id: &str, body: &Value) -> Value {
    json!({"id": id, "object": "container", "created_at": 1700000000i64, "status": "running",
        "expires_after": body.get("expires_after").cloned().unwrap_or(json!({"anchor": "last_active_at", "minutes": 20})),
        "last_active_at": 1700000000i64,
        "memory_limit": body.get("memory_limit").cloned().unwrap_or(json!("1g")),
        "name": body.get("name").and_then(Value::as_str).unwrap_or("Container")})
}

async fn cntr_create(axum::Json(body): axum::Json<Value>) -> Response {
    CALLS.lock().push(Seen { method: "POST".into(), path: "/containers".into(), body: body.clone(), auth: String::new() });
    if let Some(ids) = body.get("file_ids").and_then(Value::as_array) {
        for f in ids.iter().filter_map(Value::as_str) {
            if !known(f) {
                return err404(&format!("No such file: {f}"));
            }
        }
    }
    let n = CN_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let id = if body["name"] == "böse" { format!("../files/{n}") } else { format!("cntr_fake{n}") };
    (StatusCode::OK, axum::Json(cntr_obj(&id, &body))).into_response()
}

async fn cntr_get(Path(id): Path<String>) -> Response {
    if id.contains("weg") {
        return err404("Container not found");
    }
    if id.contains("lahm") {
        let now = LIST_NOW.fetch_add(1, Ordering::SeqCst) + 1;
        LIST_MAX.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        LIST_NOW.fetch_sub(1, Ordering::SeqCst);
    }
    (StatusCode::OK, axum::Json(cntr_obj(&id, &json!({})))).into_response()
}

async fn cntr_delete(Path(id): Path<String>) -> Response {
    CALLS.lock().push(Seen { method: "DELETE".into(), path: format!("/containers/{id}"), body: json!({}), auth: String::new() });
    (StatusCode::OK, axum::Json(json!({"id": id, "object": "container.deleted", "deleted": true}))).into_response()
}

async fn cntr_list() -> Response {
    (StatusCode::OK, axum::Json(json!({"object": "list", "data": [], "first_id": null, "last_id": null, "has_more": false}))).into_response()
}

async fn cntr_file_create(Path(id): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let ct = parts.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let raw = axum::body::to_bytes(body, 4_000_000).await.unwrap_or_default();
    if ct.contains("application/json")
        && let Ok(v) = serde_json::from_slice::<Value>(&raw)
        && let Some(fid) = v.get("file_id").and_then(Value::as_str)
        && !known(fid)
    {
        return err404(&format!("No such file: {fid}"));
    }
    seen(&Request::from_parts(parts, axum::body::Body::empty()), json!({}));
    let n = CF_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    (StatusCode::OK, axum::Json(json!({
        "id": format!("cfile_fake{n}"), "object": "container.file", "created_at": 1700000000i64,
        "bytes": 42, "container_id": id, "path": "/mnt/data/a.txt", "source": "user"
    }))).into_response()
}

async fn cntr_files_list(Path(id): Path<String>) -> Response {
    (StatusCode::OK, axum::Json(json!({
        "object": "list", "data": [{"id": "cfile_fake1", "object": "container.file", "created_at": 1700000000i64,
            "bytes": 42, "container_id": id, "path": "/mnt/data/a.txt", "source": "user"}],
        "first_id": "cfile_fake1", "last_id": "cfile_fake1", "has_more": false
    }))).into_response()
}

async fn cntr_file_get(Path((_id, fid)): Path<(String, String)>) -> Response {
    (StatusCode::OK, axum::Json(json!({
        "id": fid, "object": "container.file", "created_at": 1700000000i64, "bytes": 42,
        "path": "/mnt/data/a.txt", "source": "user"
    }))).into_response()
}

async fn cntr_file_delete(Path((_id, fid)): Path<(String, String)>) -> Response {
    (StatusCode::OK, axum::Json(json!({"id": fid, "object": "container.file.deleted", "deleted": true}))).into_response()
}

/// Responses-Endpunkt des Fakes (für file_search-/container_reference-Tests):
/// meldet je nach Tool eine file_search_call-/shell_call-Ausgabe.
async fn oai_create(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    let _ = hdrs(&h);
    CALLS.lock().push(Seen { path: "oai-create".into(), method: "POST".into(), body: body.clone(), auth: String::new() });
    let model = body.get("model").and_then(Value::as_str).unwrap_or("gpt-x").to_string();
    let tools = body.get("tools").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut output = vec![json!({"id": "msg_1", "type": "message", "status": "completed", "role": "assistant",
        "content": [{"type": "output_text", "text": "ok", "annotations": []}]})];
    if tools.iter().any(|t| t.get("type").and_then(Value::as_str) == Some("file_search")) {
        output.insert(0, json!({"id": "fs_1", "type": "file_search_call", "status": "completed",
            "queries": ["x"], "search_results": null}));
    }
    if tools.iter().any(|t| t.get("type").and_then(Value::as_str) == Some("shell")) {
        output.insert(0, json!({"id": "sh_1", "type": "shell_call", "status": "completed", "call_id": "call_1",
            "environment": {"type": "container_reference"}, "action": {"commands": ["ls"]}}));
    }
    let stream = body.get("stream").and_then(Value::as_bool) == Some(true);
    let usage = json!({"input_tokens": 6000, "output_tokens": 500, "total_tokens": 6500,
        "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}});
    if stream {
        let ev = |d: Value| format!("event: {}\ndata: {}\n\n", d["type"], d);
        let mut chunks = Vec::new();
        chunks.push(ev(json!({"type": "response.created", "sequence_number": 0,
            "response": {"id": "resp_sse1", "object": "response", "status": "in_progress", "model": model, "output": [], "usage": null}})));
        for (i, it) in output.iter().enumerate() {
            chunks.push(ev(json!({"type": "response.output_item.added", "sequence_number": 1 + i as i64, "item": it})));
        }
        chunks.push(ev(json!({"type": "response.completed", "sequence_number": 9,
            "response": {"id": "resp_sse1", "object": "response", "status": "completed", "model": model, "output": output, "usage": usage}})));
        let s = futures::stream::iter(chunks.into_iter().map(|c| Ok::<bytes::Bytes, std::convert::Infallible>(bytes::Bytes::from(c))));
        return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from_stream(s)).unwrap_or_default();
    }
    (StatusCode::OK, axum::Json(json!({"id": "resp_fake1", "object": "response", "status": "completed",
        "model": model, "output": output, "usage": usage}))).into_response()
}

pub fn router() -> Router {
    Router::new()
        .route("/oa/v1/files", post(files_upload))
        .route("/oa/v1/files/{fid}", get(files_get_one).delete(files_delete_one))
        .route("/oa/v1/vector_stores", post(vs_create).get(vs_list))
        .route("/oa/v1/vector_stores/{id}", get(vs_get).post(vs_modify).delete(vs_delete))
        .route("/oa/v1/vector_stores/{id}/search", post(vs_search))
        .route("/oa/v1/vector_stores/{id}/files", post(vs_file_create).get(vs_files_list))
        .route("/oa/v1/vector_stores/{id}/files/{fid}", get(vs_file_get).post(vs_file_update).delete(vs_file_delete))
        .route("/oa/v1/vector_stores/{id}/file_batches", post(batch_create).get(batch_list))
        .route("/oa/v1/vector_stores/{id}/file_batches/{bid}", get(batch_get))
        .route("/oa/v1/vector_stores/{id}/file_batches/{bid}/cancel", post(batch_cancel))
        .route("/oa/v1/containers", post(cntr_create).get(cntr_list))
        .route("/oa/v1/containers/{id}", get(cntr_get).delete(cntr_delete))
        .route("/oa/v1/containers/{id}/files", post(cntr_file_create).get(cntr_files_list))
        .route("/oa/v1/containers/{id}/files/{fid}", get(cntr_file_get).delete(cntr_file_delete))
        .route("/oa/v1/responses", post(oai_create))
        // Azure-Fake: gleiches Verhalten unter Azure-Pfad (Routen zeigen hierher, wenn der
        // Test einen Azure-Provider anlegt). Die Gate-Logik muss VOR Upstream 400 geben.
        .route("/az/openai/v1/vector_stores", post(vs_create).get(vs_list))
        .route("/az/openai/v1/vector_stores/{id}", get(vs_get).post(vs_modify).delete(vs_delete))
        .route("/az/openai/v1/containers", post(cntr_create).get(cntr_list))
        .route("/az/openai/v1/responses", post(oai_create))
}
