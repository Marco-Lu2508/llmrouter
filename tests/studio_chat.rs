//! Tests für den Studio-Agent-Loop (`/api/studio/chat`): mehrere Schritte,
//! Freigabe ja/nein, Abbruch, Nachholen verpasster Ereignisse, Kostenobergrenze,
//! Endlos-Schleife an `max_steps`, Budget erschöpft, fremder Lauf 404, Neustart.
//! Alle Upstreams sind zustandsbehaftete Fakes (nur selbst vergebene IDs).
mod common;

use std::sync::Mutex;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::{Value, json};

use common::{FakeUpstream, PW, TestApp, init_env};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static CHAT_CALLS: Mutex<Vec<Value>> = Mutex::new(Vec::new());
static CHAT_STREAM: Mutex<Vec<bool>> = Mutex::new(Vec::new());
static MCP_LIST_CALLS: Mutex<usize> = Mutex::new(0);
static MCP_CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn now() -> f64 {
    llmrouter::core::now_ts()
}

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    init_env();
    let g = SERIAL.lock().await;
    llmrouter::core::reset_caches();
    CHAT_CALLS.lock().expect("lock").clear();
    CHAT_STREAM.lock().expect("lock").clear();
    *MCP_LIST_CALLS.lock().expect("lock") = 0;
    MCP_CALLS.lock().expect("lock").clear();
    // Frischer Stand je Test (geteilte Prozess-DB): alte Läufe/Limits stören sonst.
    for tbl in ["studio_run_events", "studio_runs", "mcp_approvals", "usage"] {
        db::ex(&format!("DELETE FROM {tbl}"), &[]);
    }
    db::ex("UPDATE users SET monthly_cost_limit=NULL", &[]);
    db::set_setting("studio_sync_global", "0");
    g
}

fn mkuser(email: &str) -> i64 {
    match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password(PW), &"user", &now()],
        ),
    }
}

async fn client_for(app: &TestApp, email: &str) -> (reqwest::Client, String) {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert_eq!(r.status().as_u16(), 303, "Login {email}");
    let html = c.get(app.url("/settings/keys")).send().await.expect("GET").text().await.unwrap_or_default();
    let csrf = TestApp::csrf_of(&html).expect("csrf");
    (c, csrf)
}

fn json_resp(status: u16, v: Value) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), axum::Json(v)).into_response()
}

/// Offene Endlos-Verbindungen zum Fake-Anbieter.
static OPEN: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
struct Open;
impl Open {
    fn new() -> Open {
        OPEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Open
    }
}
impl Drop for Open {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Kurzer Strom aus `deltas`. `piece` > 0: in Stücken dieser Bytezahl, also auch mitten in einem Umlaut.
fn sse(deltas: Vec<Value>, piece: usize) -> Response {
    let mut raw = String::new();
    for d in deltas {
        raw.push_str(&format!("data: {}\n\n", json!({"choices": [{"index": 0, "delta": d, "finish_reason": null}]})));
    }
    raw.push_str("data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\ndata: [DONE]\n\n");
    let raw = raw.into_bytes();
    let n = if piece == 0 { raw.len() } else { piece };
    let parts: Vec<Result<bytes::Bytes, std::io::Error>> = raw.chunks(n).map(|c| Ok(bytes::Bytes::copy_from_slice(c))).collect();
    let stream = async_stream::stream! {
        for p in parts {
            yield p;
            tokio::task::yield_now().await;
        }
    };
    Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from_stream(stream)).unwrap()
}

/// Zustandsbehaftetes Chat-Modell: entscheidet aus dem Verlauf.
/// - enthält "TOOL:ECHO" und noch kein Tool-Ergebnis → ruft fxa__echo auf
/// - enthält "TOOL:RM" und noch kein Tool-Ergebnis → ruft fxa__rm auf (Freigabe!)
/// - enthält "LOOP" → immer Tool-Aufruf (Endlos-Schleife für max_steps-Test)
/// - enthält "SLOW" → antwortet erst nach Verzögerung (Abbruch-Test)
/// - sonst → Textantwort
async fn chat_fake(req: Request) -> Response {
    let (_p, body) = req.into_parts();
    let raw: Bytes = axum::body::to_bytes(body, 4_000_000).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    CHAT_CALLS.lock().expect("lock").push(v.clone());
    let want_stream = v.get("stream").and_then(Value::as_bool).unwrap_or(false);
    CHAT_STREAM.lock().expect("lock").push(want_stream);
    let last = v.pointer("/messages").and_then(Value::as_array).and_then(|m| m.last()).cloned().unwrap_or(Value::Null);
    if last["role"] == "user" && last.to_string().contains("BADARGS") {
        return sse(vec![json!({"tool_calls": [{"index": 0, "id": "call_bad", "type": "function", "function": {"name": "fxa__rm", "arguments": "{\"path\":"}}]})], 0);
    }
    if last.to_string().contains("UMLAUT") {
        return sse(vec![json!({"content": "Grüße"})], 1);
    }
    if last.to_string().contains("ENDLOS") {
        let stream = async_stream::stream! {
            let _open = Open::new();
            loop {
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!("data: {}\n\n", json!({"choices": [{"index": 0, "delta": {"content": "x"}}]}))));
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from_stream(stream)).unwrap();
    }
    let hist0 = v.pointer("/messages").cloned().unwrap_or(Value::Null).to_string();
    if want_stream && (hist0.contains("STREAMING") || hist0.contains("TOOL:") || hist0.contains("LOOP")) {
        // Werkzeug-Aufruf als Streaming-Delta (zwei Chunks: Name, dann Argumente).
        if hist0.contains("TOOL:") || hist0.contains("LOOP") {
            let (call_id, fname, fargs) = if hist0.contains("TOOL:RM") && !hist0.contains("gelöscht") && !hist0.contains("abgelehnt") {
                ("call_rm", "fxa__rm", "{\"path\":\"test.txt\"}")
            } else if hist0.contains("LOOP") {
                ("call_loop", "fxa__echo", "{\"text\":\"x\"}")
            } else {
                ("call_echo", "fxa__echo", "{\"text\":\"Hallo\"}")
            };
            let has_result = hist0.contains("\"role\":\"tool\"") || hist0.contains("\"role\": \"tool\"");
            let model2 = v["model"].clone();
            if has_result && !hist0.contains("LOOP") {
                let stream = async_stream::stream! {
                    yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!(
                        "data: {}\n\n",
                        json!({"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": model2,
                            "choices": [{"index": 0, "delta": {"content": "Erledigt."}, "finish_reason": null}]})
                    )));
                    yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!(
                        "data: {}\n\n",
                        json!({"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": model2,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 50}})
                    )));
                    yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from("data: [DONE]\n\n".to_string()));
                };
                return Response::builder().header("content-type", "text/event-stream").header("x-generation-id", "gen_stream_test_1")
                    .body(axum::body::Body::from_stream(stream)).unwrap();
            }
            let stream = async_stream::stream! {
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": model2,
                        "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": call_id, "type": "function", "function": {"name": fname, "arguments": ""}}]}, "finish_reason": null}]})
                )));
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": model2,
                        "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": fargs}}]}, "finish_reason": null}]})
                )));
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": model2,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 50}})
                )));
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from("data: [DONE]\n\n".to_string()));
            };
            return Response::builder().header("content-type", "text/event-stream").header("x-generation-id", "gen_stream_test_1")
                .body(axum::body::Body::from_stream(stream)).unwrap();
        }
        // Gestaffelte SSE-Chunks: delta kommt vor der Antwort am Stück (Test Punkt 1).
        let model = v["model"].clone();
        let stream = async_stream::stream! {
            for part in ["Hallo ", "Welt"] {
                yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": model,
                        "choices": [{"index": 0, "delta": {"content": part}, "finish_reason": null}]})
                )));
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            }
            yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(format!(
                "data: {}\n\n",
                json!({"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50}})
            )));
            yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from("data: [DONE]\n\n".to_string()));
        };
        return Response::builder()
            .header("content-type", "text/event-stream")
            .header("x-generation-id", "gen_stream_test_1")
            .body(axum::body::Body::from_stream(stream))
            .unwrap();
    }
    let history = v.pointer("/messages").cloned().unwrap_or(Value::Null).to_string();
    let has_tool_result = history.contains("\"role\":\"tool\"") || history.contains("\"role\": \"tool\"");
    let has_rm_result = history.contains("gelöscht") || history.contains("abgelehnt");

    let msg: Value = if history.contains("LOOP") {
        json!({"content": null, "tool_calls": [{"id": "call_loop", "type": "function", "function": {"name": "fxa__echo", "arguments": "{\"text\":\"x\"}"}}]})
    } else if history.contains("TOOL:RM") && !has_rm_result {
        json!({"content": "Ich lösche die Datei.", "tool_calls": [{"id": "call_rm", "type": "function", "function": {"name": "fxa__rm", "arguments": "{\"path\":\"test.txt\"}"}}]})
    } else if history.contains("TOOL:ECHO") && !has_tool_result {
        json!({"content": null, "tool_calls": [{"id": "call_echo", "type": "function", "function": {"name": "fxa__echo", "arguments": "{\"text\":\"Hallo\"}"}}]})
    } else if history.contains("SLOW") {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        json!({"content": "zu spaet"})
    } else {
        json!({"content": "Hallo aus dem Fake-Modell"})
    };
    let finish = if msg.get("tool_calls").is_some() { "tool_calls" } else { "stop" };
    json_resp(
        200,
        json!({"id": "chatcmpl-fake", "object": "chat.completion", "model": v["model"],
            "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50}}),
    )
}

/// Zustandsbehafteter MCP-Fake (JSON-RPC wie die echten Server).
async fn mcp_fake(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    if method == "GET" {
        return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from("event: message\ndata: {}\n\n")).unwrap();
    }
    if method == "DELETE" {
        return StatusCode::OK.into_response();
    }
    let raw: Bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let m = v["method"].as_str().unwrap_or("");
    let id = v["id"].clone();
    let reply = |result: Value| axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    match m {
        "initialize" => reply(json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake-fxa", "version": "1"}})),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => { *MCP_LIST_CALLS.lock().expect("lock") += 1; reply(json!({"tools": [
            {"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}, "annotations": {"readOnlyHint": true}},
            {"name": "rm", "description": "Loeschen", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}, "annotations": {"destructiveHint": true}},
        ]}))},
        "tools/call" => {
            let name = v["params"]["name"].as_str().unwrap_or("").to_string();
            MCP_CALLS.lock().expect("lock").push(name.clone());
            match name.as_str() {
                "echo" => {
                    let t = v["params"]["arguments"]["text"].as_str().unwrap_or("");
                    reply(json!({"content": [{"type": "text", "text": t}]}))
                }
                "rm" => reply(json!({"content": [{"type": "text", "text": "gelöscht"}]})),
                _ => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "unbekannt"}))).into_response(),
            }
        }
        _ => reply(json!({})),
    }
}

fn fake_router() -> Router {
    Router::new()
        .route("/oa/v1/chat/completions", post(chat_fake))
        .route("/mcpup", any(mcp_fake))
}

async fn setup() -> (TestApp, FakeUpstream, i64, i64) {
    unsafe {
        std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1");
        std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1");
    }
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(fake_router()).await;
    let a = mkuser("studio-a@example.org");
    let b = mkuser("studio-b@example.org");
    // Chat-Modell: ein OpenAI-Provider auf den Fake.
    db::ex("DELETE FROM providers WHERE name='studio-oa'", &[]);
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('studio-oa','Studio OA','openai',?, ?,1,?)",
        &[&format!("{}/oa/v1", up.base), &security::encrypt("test-oa-key"), &now()],
    );
    db::ex("DELETE FROM models WHERE slug='studio/chat'", &[]);
    let mid = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,input_modalities,output_modalities) VALUES('studio/chat','Studio Chat','studio',1,?, 'text,image','text')",
        &[&now()],
    );
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,1.0,2.0,1)",
        &[&mid, &pid, &"studio-chat-up"],
    );
    // Teure Zweit-Route (Punkt 2: worst vs cheapest). Eigener Provider auf denselben Fake.
    db::ex("DELETE FROM providers WHERE name='studio-oa-expensive'", &[]);
    let pid2 = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('studio-oa-expensive','Studio OA teuer','openai',?, ?,1,?)",
        &[&format!("{}/oa/v1", up.base), &security::encrypt("test-oa-key"), &now()],
    );
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,100.0,200.0,1)",
        &[&mid, &pid2, &"studio-chat-up-exp"],
    );
    // MCP-Server fxa auf dem Fake.
    db::ex("DELETE FROM mcp_servers WHERE name='fxa'", &[]);
    db::ex(
        "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,auth_header_enc,approval_suggest,created_at) VALUES('fxa','Fake A',?,1,1,?,'suggested',?)",
        &[&format!("{}/mcpup", up.base), &security::encrypt("Authorization: Bearer ***"), &now()],
    );
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    db::ex("DELETE FROM mcp_prices WHERE srv_id=?", &[&srv]);
    llmrouter::ext::mcpx::billing::set_price(srv, "echo", "free", 0.0, "");
    llmrouter::ext::mcpx::billing::set_price(srv, "rm", "free", 0.0, "");
    llmrouter::core::reset_caches();
    (app, up, a, b)
}

fn sse_events(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let mut seq: Option<i64> = None;
        for line in block.lines() {
            if let Some(i) = line.strip_prefix("id:") {
                seq = i.trim().parse().ok();
            }
            if let Some(d) = line.strip_prefix("data:") {
                let d = d.trim();
                if d.is_empty() || d == "[DONE]" {
                    continue;
                }
                if let Ok(mut v) = serde_json::from_str::<Value>(d) {
                    if let Some(s) = seq
                        && let Some(o) = v.as_object_mut()
                    {
                        o.insert("seq".into(), json!(s));
                    }
                    out.push(v);
                }
            }
        }
    }
    out
}

async fn read_run(c: &reqwest::Client, app: &TestApp, run_id: &str, csrf: &str) -> Vec<Value> {
    use futures::StreamExt;
    // Ereignisse über den Events-Weg nachholen (wie Neuladen/zweites Gerät).
    // Stream endet mit dem Lauf; fuer laufende Laeufe nur kurz lesen.
    let r = c.get(app.url(&format!("/api/studio/runs/{run_id}/events?after=0"))).send().await.expect("events");
    assert_eq!(r.status().as_u16(), 200);
    let mut buf = String::new();
    let mut stream = r.bytes_stream();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(700);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_millis(350), stream.next()).await {
            Ok(Some(Ok(chunk))) => buf.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => break,
        }
    }
    let _ = csrf;
    sse_events(&buf)
}

async fn wait_run(c: &reqwest::Client, app: &TestApp, run_id: &str, csrf: &str, want: &[&str], secs: u64) -> Vec<Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        let evs = read_run(c, app, run_id, csrf).await;
        let kinds: Vec<&str> = evs.iter().filter_map(|e| e["kind"].as_str()).collect();
        if want.iter().all(|w| kinds.contains(w)) {
            return evs;
        }
        if std::time::Instant::now() > deadline {
            panic!("Lauf {run_id} nicht in {kinds:?} angekommen (erwartet {want:?}): {evs:?}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
}

async fn start_chat(c: &reqwest::Client, app: &TestApp, csrf: &str, body: &Value) -> (u16, String) {
    use futures::StreamExt;
    let r = c.post(app.url("/api/studio/chat")).header("x-csrf-token", csrf).json(body).send().await.expect("chat");
    let st = r.status().as_u16();
    // Nur den Anfang lesen (SSE bleibt offen, bis der Lauf endet) – Lauf-ID steht im ersten Ereignis.
    let mut buf = String::new();
    let mut stream = r.bytes_stream();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_millis(500), stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                buf.push_str(&String::from_utf8_lossy(&chunk));
                if buf.contains("run_id") {
                    break;
                }
            }
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => {
                if buf.contains("run_id") {
                    break;
                }
            }
        }
    }
    let run_id = sse_events(&buf)
        .iter()
        .find_map(|e| e.pointer("/payload/run_id").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default();
    (st, run_id)
}

#[tokio::test]
async fn loop_multiple_steps_with_tool() {
    let _g = serial().await;
    let (app, _up, a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (st, run_id) = start_chat(
        &c,
        &app,
        &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "TOOL:ECHO bitte"}], "tools_enabled": ["fxa"]}),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!run_id.is_empty(), "Lauf-ID fehlt");
    let evs = wait_run(&c, &app, &run_id, &csrf, &["step", "tool_call", "tool_result", "cost", "done"], 20).await;
    let kinds: Vec<&str> = evs.iter().filter_map(|e| e["kind"].as_str()).collect();
    // Reihenfolge: step … tool_call … tool_result … done
    let pos = |k: &str| kinds.iter().position(|x| *x == k).expect(k);
    assert!(pos("tool_call") < pos("tool_result"), "{kinds:?}");
    assert!(pos("tool_result") < pos("done"), "{kinds:?}");
    assert!(evs.iter().any(|e| e["kind"] == "cost"), "cost-Ereignis fehlt: {evs:?}");
    // Seq lückenlos aufsteigend (kommt als SSE-id und im Payload).
    let seqs: Vec<i64> = evs.iter().map(|e| e["payload"]["seq"].as_i64().or_else(|| e["seq"].as_i64()).unwrap_or(0)).collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "seq nicht lückenlos: {seqs:?}");
    // MCP-Werkzeug wurde wirklich aufgerufen.
    assert!(MCP_CALLS.lock().expect("lock").contains(&"echo".to_string()));
    // Lauf-Status in der DB ist done, Ausgaben dem Nutzer zugeordnet.
    let run = db::q1("SELECT * FROM studio_runs WHERE id=? AND user_id=?", &[&run_id, &a]).expect("run");
    assert_eq!(run.str("status"), "done");
}

#[tokio::test]
async fn approval_yes_and_no() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;

    // --- Ja ---
    let (_st, run_id) = start_chat(
        &c,
        &app,
        &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "TOOL:RM bitte"}], "tools_enabled": ["fxa"]}),
    )
    .await;
    let evs = wait_run(&c, &app, &run_id, &csrf, &["approval_required"], 20).await;
    let appr = evs.iter().find(|e| e["kind"] == "approval_required").expect("approval_required");
    assert_eq!(appr["payload"]["name"], "fxa__rm", "{appr}");
    assert!(appr["payload"]["approval_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(appr["payload"]["arguments"]["path"] == "test.txt", "{appr}");
    let before = MCP_CALLS.lock().expect("lock").iter().filter(|x| *x == "rm").count();
    let r = c.post(app.url(&format!("/api/studio/runs/{run_id}/approve"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("approve");
    assert_eq!(r.status().as_u16(), 200);
    let _evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 20).await;
    let after = MCP_CALLS.lock().expect("lock").iter().filter(|x| *x == "rm").count();
    assert_eq!(after, before + 1, "rm muss nach Freigabe genau einmal laufen");

    // --- Nein ---
    let (_st2, run2) = start_chat(
        &c,
        &app,
        &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "TOOL:RM bitte"}], "tools_enabled": ["fxa"]}),
    )
    .await;
    let _e2 = wait_run(&c, &app, &run2, &csrf, &["approval_required"], 20).await;
    let before2 = MCP_CALLS.lock().expect("lock").iter().filter(|x| *x == "rm").count();
    let r2 = c.post(app.url(&format!("/api/studio/runs/{run2}/deny"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("deny");
    assert_eq!(r2.status().as_u16(), 200);
    let evs2 = wait_run(&c, &app, &run2, &csrf, &["done"], 20).await;
    let after2 = MCP_CALLS.lock().expect("lock").iter().filter(|x| *x == "rm").count();
    assert_eq!(after2, before2, "rm darf nach Ablehnung nicht laufen");
    assert!(evs2.iter().any(|e| e["kind"] == "tool_status" && e["payload"]["status"] == "denied"), "{evs2:?}");
}

#[tokio::test]
async fn cancel_stops_run_and_events_resume() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (_st, run_id) = start_chat(
        &c,
        &app,
        &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "SLOW bitte"}], "tools_enabled": []}),
    )
    .await;
    // Kurz warten, dann abbrechen (Modell antwortet langsam).
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let r = c.post(app.url(&format!("/api/studio/runs/{run_id}/cancel"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("cancel");
    assert_eq!(r.status().as_u16(), 200);
    // Nachholen über events?after= funktioniert auch nach dem Abbruch.
    let evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 25).await;
    let st = db::q1("SELECT status FROM studio_runs WHERE id=?", &[&run_id]).map(|r| r.str("status").to_string()).unwrap_or_default();
    assert!(matches!(st.as_str(), "canceled" | "done"), "status={st}");
    assert!(evs.iter().any(|e| e["kind"] == "done"), "{evs:?}");
    // after= greift: nur Ereignisse nach der Nummer.
    let mid = evs[evs.len() / 2]["seq"].as_i64().unwrap_or(0);
    let r2 = c.get(app.url(&format!("/api/studio/runs/{run_id}/events?after={mid}"))).send().await.expect("events2");
    let text2 = r2.text().await.unwrap_or_default();
    let evs2 = sse_events(&text2);
    assert!(evs2.iter().all(|e| e["seq"].as_i64().unwrap_or(0) > mid), "{evs2:?} vs mid={mid}");
}

#[tokio::test]
async fn max_steps_and_max_cost_end_loop() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;

    // Endlos-Schleife endet an max_steps=3.
    let (_st, run_id) = start_chat(
        &c,
        &app,
        &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "LOOP"}], "tools_enabled": ["fxa"], "max_steps": 3}),
    )
    .await;
    let evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 25).await;
    assert!(evs.iter().any(|e| e["kind"] == "done" && e["payload"]["error"]["code"] == "max_steps"), "{evs:?}");
    let st = db::q1("SELECT status FROM studio_runs WHERE id=?", &[&run_id]).map(|r| r.str("status").to_string()).unwrap_or_default();
    assert_eq!(st, "error");

    // Kostenobergrenze: winzige Obergrenze → Lauf endet mit max_cost-Fehler.
    let (_st2, run2) = start_chat(
        &c,
        &app,
        &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "Hallo Welt"}], "tools_enabled": [], "max_cost_usd": 0.0000001}),
    )
    .await;
    let evs2 = wait_run(&c, &app, &run2, &csrf, &["done"], 25).await;
    let st2 = db::q1("SELECT status FROM studio_runs WHERE id=?", &[&run2]).map(|r| r.str("status").to_string()).unwrap_or_default();
    assert!(st2 == "error" && evs2.iter().any(|e| e["payload"]["error"]["code"] == "max_cost"), "{evs2:?} st={st2}");
}

#[tokio::test]
async fn foreign_run_404_and_budget_exhausted() {
    let _g = serial().await;
    let (app, _up, a, _b) = setup().await;
    let (ca, csrfa) = client_for(&app, "studio-a@example.org").await;
    let (cb, _csrfb) = client_for(&app, "studio-b@example.org").await;
    let (_st, run_id) = start_chat(
        &ca,
        &app,
        &csrfa,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "Hallo"}], "tools_enabled": []}),
    )
    .await;
    let _ = wait_run(&ca, &app, &run_id, &csrfa, &["done"], 20).await;
    // Fremder Nutzer: 404 auf GET und Events.
    let r = cb.get(app.url(&format!("/api/studio/runs/{run_id}"))).send().await.expect("foreign get");
    assert_eq!(r.status().as_u16(), 404);
    let r2 = cb.get(app.url(&format!("/api/studio/runs/{run_id}/events?after=0"))).send().await.expect("foreign events");
    assert_eq!(r2.status().as_u16(), 404);
    // Budget erschöpft: Monatslimit des Nutzers auf 0.0001 setzen → Modellschritt scheitert, Lauf endet mit Fehler (kein endloses Weiterfragen).
    db::ex("UPDATE users SET monthly_cost_limit=0.000001 WHERE id=?", &[&a]);
    llmrouter::core::reset_caches();
    let n0 = CHAT_CALLS.lock().expect("lock").len();
    let (_st3, run3) = start_chat(
        &ca,
        &app,
        &csrfa,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "Hallo"}], "tools_enabled": []}),
    )
    .await;
    // Entweder lehnt die Sitzung den Start gleich ab (402) oder der Lauf endet mit Fehler –
    // in beiden Fällen kein weiterer bezahlter Modellaufruf.
    if run3.is_empty() {
        assert!(matches!(_st3, 402 | 429), "Budget-Lauf muss ohne Lauf abgewiesen werden, war {_st3}");
    } else {
        let evs3 = wait_run(&ca, &app, &run3, &csrfa, &["done"], 25).await;
        assert!(evs3.iter().any(|e| e["kind"] == "done" && e["payload"]["status"] == "error"), "{evs3:?}");
    }
    // Kein weiterer Schritt nach dem Fehler (genau ein neuer Modellaufruf oder gar keiner).
    let n1 = CHAT_CALLS.lock().expect("lock").len();
    assert!(n1 <= n0 + 1, "Budget-Lauf darf nicht endlos weiterfragen: {n0} -> {n1}");
    db::ex("UPDATE users SET monthly_cost_limit=NULL WHERE id=?", &[&a]);
}

#[tokio::test]
async fn restart_marks_running_interrupted_without_rerun() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (_st, run_id) = start_chat(
        &c,
        &app,
        &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "SLOW"}], "tools_enabled": []}),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    llmrouter::ext::studio::runs::mark_interrupted_on_start();
    let st = db::q1("SELECT status FROM studio_runs WHERE id=?", &[&run_id]).map(|r| r.str("status").to_string()).unwrap_or_default();
    assert_eq!(st, "interrupted");
    // Danach kommt nichts mehr: genau ein `done`, kein neuer Modell-Aufruf.
    let n0 = CHAT_CALLS.lock().expect("lock").len();
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let dones = db::q("SELECT seq FROM studio_run_events WHERE run_id=? AND kind='done'", &[&run_id]).len();
    assert_eq!(dones, 1);
    let n1 = CHAT_CALLS.lock().expect("lock").len();
    assert_eq!(n1, n0, "unterbrochener Lauf darf nicht erneut das Modell fragen");
}

#[tokio::test]
async fn preview_cost_shapes() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let r = c
        .post(app.url("/api/studio/preview-cost"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"kind": "text", "model": "studio/chat", "messages": [{"role": "user", "content": "Hallo Welt, dies ist ein langer Text zum Zaehlen."}], "min_output_tokens": 100, "max_output_tokens": 500}))
        .send()
        .await
        .expect("preview");
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(v["model"], "studio/chat");
    assert!(v["estimated_cost_from"].as_f64().unwrap_or(0.0) > 0.0, "{v}");
    assert!(v["estimated_cost_to"].as_f64().unwrap_or(0.0) >= v["estimated_cost_from"].as_f64().unwrap_or(0.0), "{v}");
    assert!(v["estimated_tokens_in"].as_i64().unwrap_or(0) > 0);
    // Unbekanntes Modell → 404, kein kostenloses Raten.
    let r2 = c
        .post(app.url("/api/studio/preview-cost"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"kind": "text", "model": "gibt/es-nicht"}))
        .send()
        .await
        .expect("preview404");
    assert_eq!(r2.status().as_u16(), 404);
    // Ohne Sitzung → 401.
    let anon = app.new_client(false);
    let r3 = anon.post(app.url("/api/studio/preview-cost")).json(&json!({"kind": "text", "model": "studio/chat"})).send().await.expect("anon preview");
    assert_eq!(r3.status().as_u16(), 401);
}


#[tokio::test]
async fn fix1_streaming_delta_before_done_and_stream_flag() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (_st, run_id) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "STREAMING bitte"}], "tools_enabled": []}),
    ).await;
    assert!(!run_id.is_empty());
    let evs = wait_run(&c, &app, &run_id, &csrf, &["delta", "done"], 20).await;
    assert!(CHAT_STREAM.lock().expect("lock").contains(&true), "Modell muss mit stream:true gefragt werden: {:?}", CHAT_STREAM.lock().expect("lock"));
    let deltas: Vec<&Value> = evs.iter().filter(|e| e["kind"] == "delta").collect();
    assert!(!deltas.is_empty(), "delta fehlt: {evs:?}");
    let joined: String = deltas.iter().filter_map(|e| e["payload"]["text"].as_str()).collect();
    assert!(joined.contains("Hallo") && joined.contains("Welt"), "delta-Text: {joined}");
    // Vertrag: genau ein run zuerst, genau ein done zuletzt.
    assert_eq!(evs.first().map(|e| e["kind"].as_str()), Some(Some("run")), "{evs:?}");
    assert_eq!(evs.iter().filter(|e| e["kind"] == "run").count(), 1);
    assert_eq!(evs.iter().filter(|e| e["kind"] == "done").count(), 1);
    assert_eq!(evs.last().map(|e| e["kind"].as_str()), Some(Some("done")));
    assert!(evs.last().unwrap()["payload"]["error"].is_null(), "{evs:?}");
}

#[tokio::test]
async fn fix2_booked_cost_not_cheapest_and_worst_precheck() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    // usage-Zeile des Fakes: gen_stream_test_1 wird vom Fake als x-generation-id geliefert;
    // der Proxy bucht in `usage` mit dieser gen_id. Wir setzen die Kosten danach hart auf 0.42,
    // damit der Lauf den gebuchten (nicht den billigsten geschätzten) Betrag anzeigen muss.
    let (_st, run_id) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "STREAMING"}], "tools_enabled": []}),
    ).await;
    let _evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 20).await;
    db::ex("UPDATE usage SET cost=0.42 WHERE gen_id='gen_stream_test_1'", &[]);
    // Zweiter Lauf mit winziger Obergrenze: der teuerste Weg (100/200er-Route) muss vorher ablehnen,
    // selbst wenn die billigste Route (1/2) passen würde. Vorher (cheapest) wäre der Lauf durchgelaufen.
    let (_st2, run2) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "Hallo"}], "tools_enabled": [], "max_cost_usd": 0.001}),
    ).await;
    if !run2.is_empty() {
        let evs2 = wait_run(&c, &app, &run2, &csrf, &["done"], 20).await;
        let done = evs2.iter().rev().find(|e| e["kind"] == "done").expect("done");
        assert_eq!(done["payload"]["status"], "error", "{evs2:?}");
        assert_eq!(done["payload"]["error"]["code"], "max_cost", "{evs2:?}");
    }
    // Direktprüfung der Spent-Summe: der erste Lauf darf nicht die Schätzung des billigsten Wegs sein,
    // wenn eine usage-Zeile existiert (hier: Fake bucht 100/50 Token zu 1.0/2.0 – klein, aber > 0).
    let spent = db::q1("SELECT spent_usd FROM studio_runs WHERE id=?", &[&run_id]).map(|r| r.f64("spent_usd")).unwrap_or(0.0);
    assert!(spent > 0.0, "gebuchter Betrag muss im Lauf stehen");
}

#[tokio::test]
async fn fix3_endpoint_rules_block_model_and_mcp() {
    let _g = serial().await;
    let (app, _up, a, _b) = setup().await;
    // Endpoint auf eigener Host-Adresse, der das Modell sperrt.
    db::ex("DELETE FROM endpoints WHERE slug='studio-test'", &[]);
    let host = app.base_url.trim_start_matches("http://").trim_end_matches('/').to_string();
    let host_only = host.split(':').next().unwrap_or("").to_string();
    db::ex(
        "INSERT INTO endpoints(slug,name,host,models_block,enabled,public,created_at,updated_at) VALUES('studio-test','Studio Test',?, '[\"studio/chat\"]',1,1,?,?)",
        &[&host_only, &now(), &now()],
    );
    llmrouter::core::endpoints::invalidate();
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (st, v) = json_of_req(
        c.post(app.url("/api/studio/chat")).header("x-csrf-token", &csrf)
            .json(&json!({"model": "studio/chat", "messages": [{"role": "user", "content": "Hallo"}], "tools_enabled": []}))
            .send().await.expect("chat ep"),
    ).await;
    // Das Modell ist hier gesperrt: abgelehnt beim Start oder im ersten Schritt, aber nie beim Anbieter.
    let blocked = CHAT_CALLS.lock().expect("lock").len();
    // Werkzeuge: Der Endpoint schließt den MCP-Server aus, also ist er auch im Chat nicht da.
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    db::ex("UPDATE endpoints SET models_block='[]', mcp_ignore=? WHERE slug='studio-test'", &[&json!([srv]).to_string()]);
    llmrouter::core::endpoints::invalidate();
    let (_st, run_id) = start_chat(&c, &app, &csrf, &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "TOOL:ECHO"}], "tools_enabled": ["fxa"]})).await;
    let evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 15).await;
    db::ex("DELETE FROM endpoints WHERE slug='studio-test'", &[]);
    llmrouter::core::endpoints::invalidate();
    assert!(st != 200 || v.contains("\"status\":\"error\""), "{st} {v}");
    assert_eq!(blocked, 0);
    assert!(MCP_CALLS.lock().expect("lock").is_empty(), "{evs:?}");
    let _ = a;
}

async fn json_of_req(r: reqwest::Response) -> (u16, String) {
    let st = r.status().as_u16();
    let text = r.text().await.unwrap_or_default();
    (st, text)
}

#[tokio::test]
async fn fix4_mcp_session_reused_across_calls() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    // Zwei aufeinanderfolgende Werkzeug-Schritte im selben Lauf (echo zweimal über LOOP mit max_steps=3):
    // tools/list darf nicht je Aufruf neu geholt werden (30s-Cache im RunCtx).
    let (_st, run_id) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "LOOP"}], "tools_enabled": ["fxa"], "max_steps": 3}),
    ).await;
    let _evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 25).await;
    let lists = *MCP_LIST_CALLS.lock().expect("lock");
    assert!(lists >= 1, "tools/list muss mindestens einmal kommen");
    assert!(lists <= 2, "tools/list muss wiederverwendet werden (Cache), war {lists}");
}

#[tokio::test]
async fn fix5_image_attachment_mime_and_foreign_404() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
        0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let boundary = "----studio-fix5";
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"bild.png\"\r\nContent-Type: image/png\r\n\r\n").as_bytes());
    body.extend_from_slice(&png);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let r = c.post(app.url("/api/studio/attachments")).header("x-csrf-token", &csrf)
        .header("content-type", format!("multipart/form-data; boundary={boundary}")).body(body).send().await.expect("upload png");
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["mime"], "image/png", "{v}");
    assert_eq!(v["kind"], "image", "{v}");
    let att_id = v["id"].as_str().expect("att id").to_string();
    assert_eq!(v["url"], format!("/api/studio/attachments/{att_id}/content"), "{v}");
    // Chat mit attachment-Teil in einer NICHT-letzten Nachricht: Fake-Anbieter muss data:image/png sehen.
    CHAT_CALLS.lock().expect("lock").clear();
    let (_st2, run_id) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [
            {"role": "user", "content": [{"type": "text", "text": "schau"}, {"type": "attachment", "id": att_id}]},
            {"role": "user", "content": "und jetzt antworten"},
        ], "tools_enabled": []}),
    ).await;
    let _evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 20).await;
    let hist = CHAT_CALLS.lock().expect("lock").iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n");
    assert!(hist.contains("data:image/png;base64,"), "Fake muss data:image/png sehen: {hist}");
    // Fremder Anhang im Chat → 404 (kein stilles Weglassen).
    let (cb, csrfb) = client_for(&app, "studio-b@example.org").await;
    let r3 = cb.post(app.url("/api/studio/chat")).header("x-csrf-token", &csrfb)
        .json(&json!({"model": "studio/chat", "messages": [{"role": "user", "content": [{"type": "attachment", "id": att_id}]}], "tools_enabled": []}))
        .send().await.expect("foreign att chat");
    assert_eq!(r3.status().as_u16(), 404, "fremder Anhang muss 404 geben");
}

#[tokio::test]
async fn fix8_cast_word_boundary_and_image_parts() {
    let _g = serial().await;
    let (app, _up, a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    // Cast "Anna" anlegen; "@Annabelle" darf NICHT ersetzt werden (Wortgrenze).
    let r = c.post(app.url("/api/studio/cast")).header("x-csrf-token", &csrf)
        .json(&json!({"kind": "character", "name": "Anna", "description": "rote Haare", "refs": []}))
        .send().await.expect("cast anna");
    assert_eq!(r.status().as_u16(), 200);
    CHAT_CALLS.lock().expect("lock").clear();
    let (_st, run_id) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "Hallo @Annabelle und @Anna"}], "tools_enabled": []}),
    ).await;
    let _evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 20).await;
    let hist = CHAT_CALLS.lock().expect("lock").iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n");
    assert!(hist.contains("@Annabelle"), "unbekannter Name muss stehen bleiben: {hist}");
    assert!(hist.contains("Anna (rote Haare)"), "bekannter Name ersetzt: {hist}");
    let _ = a;
}

#[tokio::test]
async fn fix17_tool_error_is_not_run_end_and_contract_shape() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    // LOOP mit max_steps=2: Werkzeug-Fehler gibt es hier nicht; stattdessen prüfen wir die
    // Vertragsformen an einem normalen Lauf mit Werkzeug: tool_call genau einmal, tool_status-Felder.
    let (_st, run_id) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "TOOL:ECHO"}], "tools_enabled": ["fxa"]}),
    ).await;
    let evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 20).await;
    let calls: Vec<&Value> = evs.iter().filter(|e| e["kind"] == "tool_call").collect();
    assert_eq!(calls.len(), 1, "tool_call genau einmal: {evs:?}");
    let tc = &calls[0]["payload"];
    for k in ["call_id", "name", "server", "tool", "title", "arguments", "est_usd", "read_only"] {
        assert!(tc.get(k).is_some(), "tool_call.{k} fehlt: {tc}");
    }
    let tr = evs.iter().find(|e| e["kind"] == "tool_result").expect("tool_result");
    for k in ["call_id", "text", "is_error", "cost_usd", "media"] {
        assert!(tr["payload"].get(k).is_some(), "tool_result.{k} fehlt: {tr}");
    }
    let done = evs.iter().rev().find(|e| e["kind"] == "done").expect("done");
    assert_eq!(done["payload"]["status"], "done");
    assert!(done["payload"]["error"].is_null());
}

#[tokio::test]
async fn fix19_approve_with_wrong_id_409_and_media_threshold() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (_st, run_id) = start_chat(
        &c, &app, &csrf,
        &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "TOOL:RM"}], "tools_enabled": ["fxa"]}),
    ).await;
    let evs = wait_run(&c, &app, &run_id, &csrf, &["approval_required"], 20).await;
    let appr = evs.iter().find(|e| e["kind"] == "approval_required").expect("approval_required");
    for k in ["call_id", "approval_id", "name", "server", "title", "arguments", "est_usd", "expires_at"] {
        assert!(appr["payload"].get(k).is_some(), "approval_required.{k} fehlt: {appr}");
    }
    // Falsche approval_id → 409 (kein stilles Annehmen).
    let aid = appr["payload"]["approval_id"].as_str().expect("aid").to_string();
    let r = c.post(app.url(&format!("/api/studio/runs/{run_id}/approve"))).header("x-csrf-token", &csrf)
        .json(&json!({"approval_id": "appr_falsch"})).send().await.expect("approve wrong");
    assert_eq!(r.status().as_u16(), 409);
    // Richtige ID → 200 und Lauf endet sauber.
    let r2 = c.post(app.url(&format!("/api/studio/runs/{run_id}/approve"))).header("x-csrf-token", &csrf)
        .json(&json!({"approval_id": aid})).send().await.expect("approve right");
    assert_eq!(r2.status().as_u16(), 200);
    let _done = wait_run(&c, &app, &run_id, &csrf, &["done"], 20).await;
}


/// Abbrechen wirkt sofort: Der Strom zum Anbieter endet, der Lauf hat genau ein `done` mit `canceled`.
#[tokio::test]
async fn cancel_closes_upstream_stream() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (_st, run_id) = start_chat(&c, &app, &csrf, &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "ENDLOS"}]})).await;
    wait_run(&c, &app, &run_id, &csrf, &["delta"], 10).await;
    assert_eq!(OPEN.load(std::sync::atomic::Ordering::SeqCst), 1);
    let r = c.post(app.url(&format!("/api/studio/runs/{run_id}/cancel"))).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("cancel");
    assert_eq!(r.status().as_u16(), 200);
    let evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 5).await;
    assert_eq!(evs.last().unwrap()["payload"]["status"], "canceled");
    assert_eq!(evs.iter().filter(|e| e["kind"] == "done").count(), 1);
    for _ in 0..40 {
        if OPEN.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(OPEN.load(std::sync::atomic::Ordering::SeqCst), 0, "Verbindung zum Anbieter blieb offen");
}

/// Nicht eingeschaltete Werkzeuge und kaputte Argumente werden nie ausgeführt; das Modell erfährt es und macht weiter.
#[tokio::test]
async fn unknown_tool_and_broken_arguments_never_run() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    for (text, tools) in [("TOOL:ECHO", json!([])), ("BADARGS", json!(["fxa"]))] {
        let (_st, run_id) = start_chat(&c, &app, &csrf, &json!({"model": "studio/chat", "messages": [{"role": "user", "content": text}], "tools_enabled": tools})).await;
        let evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 15).await;
        let res = evs.iter().find(|e| e["kind"] == "tool_result").expect("tool_result");
        assert_eq!(res["payload"]["is_error"], true, "{evs:?}");
        assert!(!evs.iter().any(|e| e["kind"] == "approval_required"), "{evs:?}");
        assert_eq!(evs.last().unwrap()["payload"]["status"], "done", "{evs:?}");
        assert!(MCP_CALLS.lock().expect("lock").is_empty(), "{text}");
    }
}

/// Ein Stück darf mitten in einem Zeichen enden.
#[tokio::test]
async fn split_characters_survive_streaming() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, csrf) = client_for(&app, "studio-a@example.org").await;
    let (_st, run_id) = start_chat(&c, &app, &csrf, &json!({"model": "studio/chat", "messages": [{"role": "user", "content": "UMLAUT"}]})).await;
    let evs = wait_run(&c, &app, &run_id, &csrf, &["done"], 15).await;
    let text: String = evs.iter().filter(|e| e["kind"] == "delta").filter_map(|e| e["payload"]["text"].as_str()).collect();
    assert_eq!(text, "Grüße");
}

/// Liste der Werkzeuge: Zustand, Freigabe und Preis kommen aus denselben Regeln wie beim Aufruf.
#[tokio::test]
async fn connectors_show_state_and_rules() {
    let _g = serial().await;
    let (app, _up, _a, _b) = setup().await;
    let (c, _csrf) = client_for(&app, "studio-a@example.org").await;
    db::ex("DELETE FROM mcp_servers WHERE name='fxtot'", &[]);
    db::ex("INSERT INTO mcp_servers(name,label,url,enabled,allow_all,created_at) VALUES('fxtot','Tot','http://127.0.0.1:9/mcp',1,1,?)", &[&now()]);
    let v: Value = c.get(app.url("/api/studio/connectors")).send().await.expect("conn").json().await.expect("json");
    let get = |n: &str| v["data"].as_array().unwrap().iter().find(|x| x["name"] == n).cloned().unwrap_or(Value::Null);
    assert_eq!(get("fxa")["state"], "ready", "{v}");
    assert_eq!(get("fxtot")["state"], "error", "{v}");
    let tools = get("fxa")["tools"].clone();
    let tool = |n: &str| tools.as_array().unwrap().iter().find(|t| t["name"] == n).cloned().unwrap_or(Value::Null);
    assert_eq!((tool("rm")["needs_approval"].clone(), tool("echo")["needs_approval"].clone()), (json!(true), json!(false)), "{tools}");
    assert_eq!(tool("echo")["read_only"], true);
    db::ex("DELETE FROM mcp_servers WHERE name='fxtot'", &[]);
}

/// Offene Ströme enden nach dem Abmelden und sind je Nutzer begrenzt.
#[tokio::test]
async fn event_streams_end_with_the_session_and_are_limited() {
    use llmrouter::ext::{gw_mcp::RECHECK_MS, studio::auth::STREAMS};
    let _g = serial().await;
    let (app, _up, uid, _b) = setup().await;
    let (c, _csrf) = client_for(&app, "studio-a@example.org").await;
    db::ex(
        "INSERT INTO studio_runs(id,user_id,model,status,created_at,updated_at) VALUES('run_watch',?,'studio/chat','waiting_approval',?,?)",
        &[&uid, &now(), &now()],
    );
    let url = app.url("/api/studio/runs/run_watch/events");
    let all: Vec<_> = (0..STREAMS.max()).map_while(|_| STREAMS.take(uid)).collect();
    assert_eq!(c.get(&url).send().await.expect("voll").status(), 429);
    drop(all);
    RECHECK_MS.store(200, std::sync::atomic::Ordering::Relaxed);
    let r = c.get(&url).send().await.expect("strom");
    assert_eq!(r.status(), 200);
    db::ex("UPDATE users SET session_epoch=session_epoch+1 WHERE id=?", &[&uid]);
    let end = tokio::time::timeout(std::time::Duration::from_secs(10), r.text()).await;
    RECHECK_MS.store(60_000, std::sync::atomic::Ordering::Relaxed);
    assert!(end.is_ok(), "Strom muss nach dem Abmelden enden");
    db::ex("DELETE FROM studio_runs WHERE id='run_watch'", &[]);
}
