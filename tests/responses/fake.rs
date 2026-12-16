//! Fake-Upstreams für die Responses-/Completions-Tests (Gegenstücke zu den Fakes in tests/test_app.py und
//! tests/test_compat_harness.py): /oa (OpenAI inkl. Responses mit Speicher), /an (Anthropic), /hx-oa, /hx-an.
#![allow(dead_code)]
use std::collections::HashMap;
use std::convert::Infallible;

use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use parking_lot::Mutex;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

pub static OA: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static AN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static RESP: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static HX_OA: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static HX_AN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
pub static STREAM_ABORT_WS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static STORE: Mutex<Vec<(String, Value)>> = Mutex::new(Vec::new());
/// Hochgeladene Upstream-Dateien (ID → Zweck) – wie echt nur diese IDs sind gültig.
pub static FILES: std::sync::LazyLock<Mutex<HashMap<String, String>>> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
static FILE_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn clear() {
    for s in [&OA, &AN, &RESP, &HX_OA, &HX_AN] {
        s.lock().clear();
    }
    FILES.lock().clear();
    FILE_SEQ.store(0, std::sync::atomic::Ordering::SeqCst);
}

pub fn upload_count() -> usize {
    OA.lock().iter().filter(|c| c.path == "files").count()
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
    OA.lock().push(Seen { path: "files".into(), headers: Default::default(), body: json!({"purpose": purpose, "filename": filename}) });
    use std::sync::atomic::Ordering;
    let n = FILE_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let id = format!("file-up{n}");
    FILES.lock().insert(id.clone(), purpose.clone());
    jr(200, json!({
        "id": id, "object": "file", "bytes": 10, "created_at": 1700000000i64,
        "filename": filename, "purpose": purpose, "status": "processed"
    }))
}

async fn files_delete_one(Path(id): Path<String>) -> Response {
    OA.lock().push(Seen { path: "files-delete".into(), headers: Default::default(), body: json!({}) });
    if FILES.lock().remove(&id).is_some() {
        jr(200, json!({"id": id, "object": "file", "deleted": true}))
    } else {
        jr(404, json!({"error": {"message": "Datei nicht gefunden"}}))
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

pub fn last(s: &Mutex<Vec<Seen>>) -> Seen {
    s.lock().last().cloned().expect("kein Upstream-Request aufgezeichnet")
}

/// fix-rt H2: Stream mit web_search_call, dann Abbruch ohne completed/usage.
pub fn set_stream_abort_ws(on: bool) {
    use std::sync::atomic::Ordering;
    STREAM_ABORT_WS.store(on, Ordering::SeqCst);
}

fn hdrs(h: &HeaderMap) -> HashMap<String, String> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

fn rec(s: &Mutex<Vec<Seen>>, path: &str, h: &HeaderMap, b: &Value) {
    s.lock().push(Seen { path: path.into(), headers: hdrs(h), body: b.clone() });
}

fn sse(d: &Value, ev: Option<&str>) -> String {
    format!("{}data: {}\n\n", ev.map(|e| format!("event: {e}\n")).unwrap_or_default(), d)
}

fn jr(status: u16, v: Value) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), axum::Json(v)).into_response()
}

fn sse_resp(chunks: Vec<String>) -> Response {
    let s = futures::stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, Infallible>(Bytes::from(c))));
    Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default()
}

fn truthy(v: Option<&Value>) -> bool {
    v.is_some_and(|v| v.as_bool() == Some(true) || (v.is_number() && v.as_f64() != Some(0.0)))
}

async fn oa_responses(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    rec(&RESP, "responses", &h, &body);
    if let Some(bad) = unknown_file_in(&body) {
        return jr(404, json!({"error": {"message": format!("No such file: {bad}")}}));
    }
    let n = RESP.lock().len();
    let rid = format!("resp_up{n}");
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
    let fin = json!({"id": rid, "object": "response", "status": "completed", "model": body["model"], "output": out, "usage": usage, "service_tier": tier});
    if truthy(body.get("store")) {
        STORE.lock().push((rid.clone(), fin.clone()));
    }
    if truthy(body.get("stream")) {
        use std::sync::atomic::Ordering;
        let ev = |d: Value| sse(&d, d["type"].as_str());
        let mut c = vec![ev(json!({"type": "response.created", "response": {"id": rid, "status": "in_progress", "output": [], "usage": null}}))];
        if STREAM_ABORT_WS.load(Ordering::SeqCst) {
            // H2-Szenario: Gebuehren-Item gesehen, dann Abbruch ohne completed/usage.
            c.push(ev(json!({"type": "response.output_item.added", "output_index": 0,
                "item": {"id": "ws_1", "type": "web_search_call", "status": "in_progress"}})));
            c.push(ev(json!({"type": "response.output_text.delta", "item_id": "msg_1", "delta": "teilweise"})));
            return sse_resp(c);
        }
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
        return sse_resp(c);
    }
    jr(200, fin)
}

async fn oa_resp_get(Path(rid): Path<String>) -> Response {
    match STORE.lock().iter().find(|(k, _)| *k == rid) {
        Some((_, v)) => jr(200, v.clone()),
        None => jr(404, json!({"error": {"message": "nf"}})),
    }
}

async fn oa_input_tokens(axum::Json(_b): axum::Json<Value>) -> Response {
    jr(200, json!({"object": "response.input_tokens", "input_tokens": 4242}))
}

fn an_body(path: &str, h: &HeaderMap, body: &Value, store: &Mutex<Vec<Seen>>, text: &str) -> Response {
    rec(store, path, h, body);
    if body.to_string().contains("FAIL400") {
        // wie der Python-Fake hx_an: wörtlich zurückzureichender Upstream-400
        let msg = format!("tools.0.custom.defer_loading: Extra inputs are not permitted {} ENDE", "x".repeat(400));
        return jr(400, json!({"type": "error", "error": {"type": "invalid_request_error", "message": msg}}));
    }
    let model = body["model"].clone();
    if truthy(body.get("stream")) {
        let ev = |d: Value| sse(&d, d["type"].as_str());
        let mut out = vec![
            ev(json!({"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "model": model, "content": [], "usage": {"input_tokens": 20, "output_tokens": 1}}})),
            ev(json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})),
        ];
        for t in text.split_inclusive('-') {
            out.push(ev(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}})));
        }
        out.push(ev(json!({"type": "content_block_stop", "index": 0})));
        out.push(ev(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 40}})));
        out.push(ev(json!({"type": "message_stop"})));
        return sse_resp(out);
    }
    jr(200, json!({"id": "m", "type": "message", "role": "assistant", "model": model, "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn", "usage": {"input_tokens": 2000, "output_tokens": 100}}))
}

async fn an_msgs(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    an_body("messages", &h, &body, &AN, "ok-an")
}

async fn hx_an(Path(rest): Path<String>, h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    an_body(&rest, &h, &body, &HX_AN, "an-ok")
}

async fn hx_oa(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    rec(&HX_OA, "chat", &h, &body);
    let txt = body["messages"].to_string();
    let think = txt.contains("DENK");
    let content = if txt.contains("Fill-in-the-Middle") { "```python\n    return a + b\n```" } else { "hx-ok" };
    let tool = body["tools"].as_array().and_then(|a| a.first()).and_then(|t| t["function"]["name"].as_str()).map(String::from);
    if truthy(body.get("stream")) {
        let c = |d: Value| sse(&json!({"id": "u", "choices": [{"index": 0, "delta": d}]}), None);
        let mut out = vec![c(json!({"role": "assistant", "content": ""}))];
        if think {
            out.push(c(json!({"reasoning_content": "ich denke"})));
        }
        for t in ["hx", "-ok"] {
            out.push(c(json!({"content": t})));
        }
        if let Some(t) = &tool {
            out.push(c(json!({"tool_calls": [{"index": 0, "id": "call_hx", "type": "function", "function": {"name": t, "arguments": "{\"x\":1}"}}]})));
        }
        out.push(sse(&json!({"id": "u", "choices": [{"index": 0, "delta": {}, "finish_reason": if tool.is_some() { "tool_calls" } else { "stop" }}]}), None));
        if body["stream_options"]["include_usage"] == json!(true) {
            out.push(sse(&json!({"id": "u", "choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}), None));
        }
        out.push("data: [DONE]\n\n".into());
        return sse_resp(out);
    }
    let mut msg = json!({"role": "assistant", "content": content});
    if think {
        msg["reasoning_content"] = json!("ich denke");
    }
    if let Some(t) = &tool {
        msg = json!({"role": "assistant", "content": null, "tool_calls": [{"id": "call_hx", "type": "function", "function": {"name": t, "arguments": "{\"x\":1}"}}]});
    }
    jr(200, json!({"id": "u", "model": body["model"], "choices": [{"index": 0, "message": msg, "finish_reason": if tool.is_some() { "tool_calls" } else { "stop" }}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20}}))
}

pub fn router() -> Router {
    Router::new()
        .route("/oa/v1/files", post(files_upload))
        .route("/oa/v1/files/{fid}", axum::routing::delete(files_delete_one))
        .route("/oa/v1/responses", post(oa_responses))
        .route("/oa/v1/responses/input_tokens", post(oa_input_tokens))
        .route("/oa/v1/responses/{rid}", get(oa_resp_get))
        .route("/an/v1/messages", post(an_msgs))
        .route("/hx-oa/v1/chat/completions", post(hx_oa))
        .route("/hx-an/{*rest}", post(hx_an))
}
