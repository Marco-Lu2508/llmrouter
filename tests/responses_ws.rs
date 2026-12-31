//! OpenAI Responses WebSocket Mode (GET /v1/responses Upgrade): Multi-Turn, Abbruch-Buchung,
//! Ownership, Datenresidenz, Limit und Nicht-nativ-Ablehnung – nur gegen lokale Fake-WS-Server.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

use common::TestApp;
use fix::*;

static WS_CONNECTS: AtomicUsize = AtomicUsize::new(0);
static WS_RECV: StdMutex<Vec<Value>> = StdMutex::new(Vec::new());
static WS_PATHS: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
static WS_AUTHS: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
static WS_BETAS: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
static WS_HAD_LR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn fake_reset() {
    WS_CONNECTS.store(0, Ordering::SeqCst);
    WS_RECV.lock().unwrap().clear();
    WS_PATHS.lock().unwrap().clear();
    WS_AUTHS.lock().unwrap().clear();
    WS_BETAS.lock().unwrap().clear();
    WS_HAD_LR.store(false, Ordering::SeqCst);
}

fn connects() -> usize {
    WS_CONNECTS.load(Ordering::SeqCst)
}

fn creates_seen() -> Vec<Value> {
    WS_RECV
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e["type"] == "response.create")
        .cloned()
        .collect()
}

fn input_text(ev: &Value) -> String {
    match &ev["input"] {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

async fn serve_conn(stream: tokio::net::TcpStream) {
    let cb = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        WS_CONNECTS.fetch_add(1, Ordering::SeqCst);
        WS_PATHS.lock().unwrap().push(req.uri().path().to_string());
        WS_AUTHS.lock().unwrap().push(
            req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string(),
        );
        WS_BETAS.lock().unwrap().push(
            req.headers().get("openai-beta").and_then(|v| v.to_str().ok()).unwrap_or("").to_string(),
        );
        if req.headers().keys().any(|k| k.as_str().to_lowercase().starts_with("x-lr-")) {
            WS_HAD_LR.store(true, Ordering::SeqCst);
        }
        let ok = req.headers().get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer sk-ws-fake");
        if !ok {
            let mut r = ErrorResponse::new(Some("unauthorized\n".to_string()));
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            return Err(r);
        }
        Ok(resp)
    };
    let cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(64 << 20))
        .max_frame_size(Some(64 << 20));
    let Ok(ws) = tokio_tungstenite::accept_hdr_async_with_config(stream, cb, Some(cfg)).await else { return };
    let (mut tx, mut rx) = ws.split();
    let mut n = 0usize;
    while let Some(Ok(m)) = rx.next().await {
        let Message::Text(txt) = m else { continue };
        let ev: Value = serde_json::from_str(txt.as_str()).unwrap_or(Value::Null);
        WS_RECV.lock().unwrap().push(ev.clone());
        if ev["type"] != "response.create" {
            continue;
        }
        n += 1;
        let rid = format!("resp_ws{n}");
        let txt_in = input_text(&ev);
        let web = ev["tools"].as_array().is_some_and(|a| a.iter().any(|t| t["type"] == "web_search"));
        let t = |v: Value| Message::Text(v.to_string().into());
        let _ = tx.send(t(json!({"type":"response.created","response":{"id":rid,"status":"in_progress","model":ev["model"],"output":[]}}))).await;
        if web {
            let _ = tx.send(t(json!({"type":"response.output_item.added","output_index":0,"item":{"id":"ws_1","type":"web_search_call","status":"in_progress"}}))).await;
        }
        if txt_in.contains("ABBRUCH") {
            // Angefangener Turn mit gesehener Web-Suche, dann Stille (Client bricht ab).
            let _ = tx.send(t(json!({"type":"response.output_text.delta","item_id":"msg_1","delta":"teilweise"}))).await;
            continue;
        }
        let _ = tx.send(t(json!({"type":"response.output_text.delta","item_id":"msg_1","delta":"Hallo"}))).await;
        let _ = tx.send(t(json!({"type":"response.output_text.delta","item_id":"msg_1","delta":" Welt"}))).await;
        let mut out = Vec::new();
        if web {
            out.push(json!({"id":"ws_1","type":"web_search_call","status":"completed"}));
        }
        out.push(json!({"id":"msg_1","type":"message","status":"completed","role":"assistant",
            "content":[{"type":"output_text","text":"Hallo Welt","annotations":[]}]}));
        let usage = json!({"input_tokens":1000,"input_tokens_details":{"cached_tokens":200},
            "output_tokens":500,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":1500});
        let fin = json!({"id":rid,"object":"response","status":"completed","model":ev["model"],"output":out,"usage":usage});
        let _ = tx.send(t(json!({"type":"response.completed","response":fin}))).await;
    }
}

async fn start_ws_server() -> u16 {
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1"); }
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(serve_conn(s));
        }
    });
    port
}

/// Szenario mit dem (nativen) Provider "openai" auf den Fake-WS-Server zeigen.
fn ws_openai(ws_base: &str) {
    db::ex(
        "UPDATE providers SET base_url=?, api_key_enc=?, key_hint=?, enabled=1, type='openai' WHERE name='openai'",
        &[&ws_base, &security::encrypt("sk-ws-fake"), &security::hint("sk-ws-fake")],
    );
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_ws(app: &TestApp, raw: &str, beta: Option<&str>) -> Ws {
    let url = app.url("/v1/responses").replacen("http://", "ws://", 1);
    let mut req = url.into_client_request().expect("req");
    req.headers_mut().insert("Authorization", format!("Bearer {raw}").parse().expect("hdr"));
    if let Some(b) = beta {
        req.headers_mut().insert("OpenAI-Beta", b.parse().expect("hdr"));
    }
    let (ws, _) = tokio_tungstenite::connect_async(req).await.expect("ws");
    ws
}

async fn recv_json(ws: &mut Ws) -> Value {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => return serde_json::from_str(t.as_str()).expect("json"),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            other => panic!("kein Text-Event: {other:?}"),
        }
    }
}

/// Events lesen, bis `want` auftritt (Fehler-Event zählt immer als Treffer-Stopp).
async fn recv_until(ws: &mut Ws, want: &str) -> Vec<Value> {
    let mut got = Vec::new();
    loop {
        let ev = recv_json(ws).await;
        let ty = ev["type"].as_str().unwrap_or("").to_string();
        let done = ty == want || ty == "error";
        got.push(ev);
        if done {
            return got;
        }
    }
}

fn ws_usage(key_id: i64, after_id: i64) -> Vec<llmrouter::db::Row> {
    db::q(
        "SELECT * FROM usage WHERE api_format='responses>responses_ws' AND key_id=? AND id>? ORDER BY id",
        &[&key_id, &after_id],
    )
}

async fn wait_usage(key_id: i64, after_id: i64, want: usize) -> Vec<llmrouter::db::Row> {
    for _ in 0..160 {
        let rows = ws_usage(key_id, after_id);
        if rows.len() >= want {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("zu wenige WS-Usage-Zeilen: {:?}", ws_usage(key_id, after_id));
}

fn last_id() -> i64 {
    db::q1("SELECT COALESCE(MAX(id),0) m FROM usage", &[]).map(|r| r.i64("m")).unwrap_or(0)
}
#[tokio::test]
async fn test_responses_ws_multi_turn_and_billing() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    fake_reset();
    ws_openai(&format!("http://127.0.0.1:{port}/oa/v1"));
    let (_uid, kid, raw) = user_key("ws-multi@example.org");
    let after = last_id();
    let mut ws = connect_ws(&app, &raw, Some("responses=v1")).await;
    // Turn 1: mit web_search-Tool
    ws.send(Message::Text(json!({"type":"response.create","model":"openai/gpt-x","input":"Hallo",
        "tools":[{"type":"web_search"}],"stream":true}).to_string().into())).await.expect("send1");
    let evs = recv_until(&mut ws, "response.completed").await;
    let types: Vec<&str> = evs.iter().map(|e| e["type"].as_str().unwrap_or("")).collect();
    assert!(types.contains(&"response.created"), "{types:?}");
    assert!(types.contains(&"response.output_text.delta"), "{types:?}");
    assert!(types.contains(&"response.completed"), "{types:?}");
    // cost_details + cost stehen im completed-Event
    let comp = evs.last().expect("completed");
    let usage = &comp["response"]["usage"];
    assert!(usage["cost"].as_f64().is_some_and(|c| c > 0.0), "cost im Event: {usage}");
    assert!(usage["cost_details"].is_object(), "cost_details im Event: {usage}");
    assert_eq!(comp["response"]["model"], "openai/gpt-x", "Slug im Event: {comp}");
    // Turn 2: gleicher Socket, nächste Antwort
    ws.send(Message::Text(json!({"type":"response.create","model":"openai/gpt-x","input":"Nochmal",
        "tools":[{"type":"web_search"}],"stream":true}).to_string().into())).await.expect("send2");
    let evs2 = recv_until(&mut ws, "response.completed").await;
    assert_eq!(evs2.last().expect("completed2")["type"], "response.completed", "{evs2:?}");
    let _ = ws.close(None).await;
    drop(ws);
    // Beide Turns exakt gebucht (Tokens + Web-Search-Gebühr)
    let rows = wait_usage(kid, after, 2).await;
    assert_eq!(rows.len(), 2, "zwei Turns = zwei Usage-Zeilen");
    for (i, r) in rows.iter().enumerate() {
        assert_eq!(r.i64("prompt_tokens"), 1000, "Turn {i}: {r:?}");
        assert_eq!(r.i64("completion_tokens"), 500, "Turn {i}");
        assert_eq!(r.i64("web_search_calls"), 1, "Turn {i} Web-Suche-Gebühr");
        assert!((r.f64("fee_cost") - 0.01).abs() < 1e-9, "Turn {i} fee_cost {} ≠ 0.01", r.f64("fee_cost"));
        assert!(r.f64("cost") > 0.0, "Turn {i} cost");
        assert!((r.f64("cost") - (r.f64("cost_input") + r.f64("cost_cache_read") + r.f64("cost_output") + r.f64("fee_cost"))).abs() < 1e-9,
            "Turn {i}: cost {} != Teile", r.f64("cost"));
    }
    // Upstream: genau ein Socket, zwei Creates, Bearer des Providers, kein x-lr-*, Beta durchgereicht
    assert_eq!(connects(), 1, "ein Upstream-Socket");
    assert_eq!(creates_seen().len(), 2);
    assert!(WS_AUTHS.lock().unwrap().iter().all(|a| a == "Bearer sk-ws-fake"), "{:?}", *WS_AUTHS.lock().unwrap());
    assert!(!WS_HAD_LR.load(Ordering::SeqCst), "keine internen x-lr-*-Header an den Upstream");
    assert!(WS_BETAS.lock().unwrap().iter().any(|b| b.contains("responses")), "{:?}", *WS_BETAS.lock().unwrap());
    assert!(WS_PATHS.lock().unwrap().iter().all(|p| p.ends_with("/responses")), "{:?}", *WS_PATHS.lock().unwrap());
}

#[tokio::test]
async fn test_responses_ws_abort_books_estimate_and_fee() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    fake_reset();
    ws_openai(&format!("http://127.0.0.1:{port}/oa/v1"));
    let (_uid, kid, raw) = user_key("ws-abort@example.org");
    let after = last_id();
    let mut ws = connect_ws(&app, &raw, None).await;
    ws.send(Message::Text(json!({"type":"response.create","model":"openai/gpt-x","input":"ABBRUCH bitte",
        "tools":[{"type":"web_search"}],"stream":true}).to_string().into())).await.expect("send");
    // created + web_search_call + Delta kommen an, dann Schluss machen
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(recv_json(&mut ws).await);
    }
    let _ = ws.close(None).await;
    drop(ws);
    let rows = wait_usage(kid, after, 1).await;
    let r = &rows[0];
    assert!(r.f64("cost") > 0.0, "Abbruch wird nie 0 $ gebucht: {r:?}");
    assert_eq!(r.i64("web_search_calls"), 1, "gesehene Web-Suche wird gebucht: {r:?}");
    assert!((r.f64("fee_cost") - 0.01).abs() < 1e-9, "fee_cost {}", r.f64("fee_cost"));
    assert!(r.i64("prompt_tokens") > 0, "Prompt geschätzt statt 0: {r:?}");
    assert!(r.i64("completion_tokens") >= 1, "Output geschätzt (1 Delta): Zeichen/4 = 2: {r:?}");
    assert_eq!(r.i64("status"), 499, "Abbruch-Status: {r:?}");
}

#[tokio::test]
async fn test_responses_ws_foreign_previous_and_vector_store_rejected() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    fake_reset();
    ws_openai(&format!("http://127.0.0.1:{port}/oa/v1"));
    let (_uid, _kid, raw) = user_key("ws-own@example.org");
    let mut ws = connect_ws(&app, &raw, None).await;
    // Fremde previous_response_id → Error-Event, nie an den Upstream
    ws.send(Message::Text(json!({"type":"response.create","model":"openai/gpt-x","input":"x",
        "previous_response_id":"resp_fremd123"}).to_string().into())).await.expect("send");
    let ev = recv_json(&mut ws).await;
    assert_eq!(ev["type"], "error", "{ev}");
    assert!(ev["error"]["message"].as_str().unwrap_or("").contains("previous_response_id"), "{ev}");
    // Fremde vector_store_ids → Error-Event, nie an den Upstream
    ws.send(Message::Text(json!({"type":"response.create","model":"openai/gpt-x","input":"x",
        "tools":[{"type":"file_search","vector_store_ids":["vs_fremd"]} ]}).to_string().into())).await.expect("send2");
    let ev2 = recv_json(&mut ws).await;
    assert_eq!(ev2["type"], "error", "{ev2}");
    assert!(ev2["error"]["message"].as_str().unwrap_or("").contains("vector_store_ids"), "{ev2}");
    let _ = ws.close(None).await;
    drop(ws);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(connects(), 0, "nie ein Upstream-Socket bei Ownership-Fehlern");
    assert!(creates_seen().is_empty(), "Create nie an den Fake-Upstream gesendet");
}

#[tokio::test]
async fn test_responses_ws_geo_duty_rejected() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    fake_reset();
    // Nur US-Route für das Modell; Nutzer braucht EU.
    let gl = provider("ws-usonly", "openai", &format!("http://127.0.0.1:{port}/oa/v1"), "sk-ws-fake");
    db::ex("UPDATE providers SET region='us', geo='us' WHERE id=?", &[&gl]);
    let mid = model("ws/geous", "GeoUS", "ws");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id=?", &[&mid, &gl]);
    route(mid, gl, "gp-up", 0.1, 0.2);
    let (uid, _kid, raw) = user_key("ws-geo@example.org");
    db::ex("UPDATE users SET required_geo='eu' WHERE id=?", &[&uid]);
    let mut ws = connect_ws(&app, &raw, None).await;
    ws.send(Message::Text(json!({"type":"response.create","model":"ws/geous","input":"x"}).to_string().into())).await.expect("send");
    let ev = recv_json(&mut ws).await;
    assert_eq!(ev["type"], "error", "{ev}");
    assert!(ev["error"]["message"].as_str().unwrap_or("").contains("Datenresidenz"), "{ev}");
    let _ = ws.close(None).await;
    drop(ws);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(connects(), 0, "Datenresidenz: nie an den Upstream");
}

#[tokio::test]
async fn test_responses_ws_limit_rejected() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    fake_reset();
    ws_openai(&format!("http://127.0.0.1:{port}/oa/v1"));
    let (_uid, kid, raw) = user_key("ws-limit@example.org");
    // Winziges Key-Limit: schon erreicht (Usage-Summe darüber) → Gate lehnt ab.
    db::ex("UPDATE api_keys SET limit_cost=0.0000001 WHERE id=?", &[&kid]);
    db::ex("INSERT INTO usage(user_id,key_id,model,provider,api_format,status,cost,ts,month) VALUES(?,?,?,?,?,200,0.01,?,?)",
        &[&_uid, &kid, &"openai/gpt-x", &"openai", &"responses>responses_ws", &db::now(), &llmrouter::core::month_of(Some(db::now()))]);
    let mut ws = connect_ws(&app, &raw, None).await;
    ws.send(Message::Text(json!({"type":"response.create","model":"openai/gpt-x","input":"x"}).to_string().into())).await.expect("send");
    let ev = recv_json(&mut ws).await;
    assert_eq!(ev["type"], "error", "{ev}");
    let code = ev["error"]["code"].as_str().unwrap_or("");
    assert!(code == "rate_limit_exceeded" || code == "insufficient_quota", "Limit-Code: {code} in {ev}");
    let _ = ws.close(None).await;
    drop(ws);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(connects(), 0, "Limit: nie an den Upstream");
}

#[tokio::test]
async fn test_responses_ws_non_native_rejected() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    fake_reset();
    // Nur eine Anthropic-Route für das Modell → kein Nachbau, klare Ablehnung.
    let an = provider("ws-anonly", "anthropic", &format!("http://127.0.0.1:{port}/an/v1"), "sk-an");
    let mid = model("ws/annativ", "AnNativ", "ws");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id=?", &[&mid, &an]);
    route(mid, an, "claude-sonnet-4-5", 3.0, 15.0);
    let (_uid, _kid, raw) = user_key("ws-non@example.org");
    let mut ws = connect_ws(&app, &raw, None).await;
    ws.send(Message::Text(json!({"type":"response.create","model":"ws/annativ","input":"x"}).to_string().into())).await.expect("send");
    let ev = recv_json(&mut ws).await;
    assert_eq!(ev["type"], "error", "{ev}");
    let msg = ev["error"]["message"].as_str().unwrap_or("");
    assert!(msg.contains("Response WebSocket") || msg.contains("nativ") || msg.contains("OpenAI"), "klare Meldung: {ev}");
    let _ = ws.close(None).await;
    drop(ws);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(connects(), 0, "Nicht-nativ wird nicht nachgebaut");
}

/// Gesperrte Begriffe greifen auch im WebSocket, und abgelehnte Turns verbrauchen kein Kontingent eines Sub-Keys.
#[tokio::test]
async fn test_responses_ws_blocked_terms_and_subkey_quota() {
    use llmrouter::ext::gw_guard::store;
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    fake_reset();
    ws_openai(&format!("http://127.0.0.1:{port}/oa/v1"));
    let (_uid, kid, raw) = user_key("ws-terms@example.org");
    let turn = json!({"type":"response.create","model":"openai/gpt-x","input":"x"}).to_string();
    db::set_setting("output_guardrails_on", "1");
    // Der Fake antwortet „Hallo“ + „ Welt“: Begriff im ersten Stück, am Ende, und nur als Wortteil
    for (term, blocked) in [("hallo", true), ("Welt", true), ("Hallo Welt", true), ("Hal", false)] {
        store::save(&format!("key:{kid}"), &json!({"blocked_terms": [term]}), false, None);
        let mut ws = connect_ws(&app, &raw, None).await;
        ws.send(Message::Text(turn.clone().into())).await.expect("send");
        let evs = recv_until(&mut ws, "response.completed").await;
        let text: String = evs.iter().filter_map(|e| e["delta"].as_str()).collect();
        assert_eq!(evs.last().unwrap()["type"] == "error", blocked, "{term}: {evs:?}");
        assert_eq!(text.to_lowercase().contains(&term.to_lowercase()), !blocked, "{term}: {text}");
        if !blocked {
            assert_eq!(text, "Hallo Welt");
        }
        let _ = ws.close(None).await;
    }
    db::set_setting("output_guardrails_on", "0");
    store::save(&format!("key:{kid}"), &json!({}), false, None);

    let r = reqwest::Client::new().post(app.url("/v1/keys/ephemeral")).bearer_auth(&raw).json(&json!({"max_requests": 5, "max_cost": 5.0})).send().await.unwrap();
    let eph: Value = r.json().await.unwrap();
    let used = || db::q1("SELECT used_requests n FROM ephemeral_keys WHERE id=?", &[&eph["id"].as_i64()]).map(|r| r.i64("n")).unwrap();
    let mut ws = connect_ws(&app, eph["key"].as_str().unwrap(), None).await;
    let start = used();
    for bad in [json!({"previous_response_id": "resp_fremd123"}), json!({"tools": [{"type":"file_search","vector_store_ids":["vs_fremd"]}]})] {
        let mut b = json!({"type":"response.create","model":"openai/gpt-x","input":"x"});
        b.as_object_mut().unwrap().extend(bad.as_object().unwrap().clone());
        ws.send(Message::Text(b.to_string().into())).await.expect("send");
        assert_eq!(recv_json(&mut ws).await["type"], "error");
    }
    assert_eq!(used(), start, "abgelehnte Turns zählen nicht");
    ws.send(Message::Text(turn.into())).await.expect("send");
    assert_eq!(recv_until(&mut ws, "response.completed").await.last().unwrap()["type"], "response.completed");
    assert_eq!(used(), start + 1);
}
