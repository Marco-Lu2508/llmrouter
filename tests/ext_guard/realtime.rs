//! test_realtime_cost_formula, test_realtime_proxy_and_billing, test_realtime_rejections,
//! test_realtime_limit_disconnect_and_timeout – gegen einen Fake-WebSocket-Upstream auf 127.0.0.1.
use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::gw_realtime::price::{cost_of, parse_prices, sanitize, transcription_cost};
use llmrouter::ext::gw_realtime::{CONN, MAX_SECONDS, RECHECK_S};
use llmrouter::security;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

use crate::{ADMIN, LOCK, USER, client_for, get, mkkey, mkprov, post, setup};

const PRICES: [(&str, &str); 7] = [
    ("text_in", "4"), ("text_cached_in", "0.4"), ("text_out", "16"), ("audio_in", "32"), ("audio_cached_in", "0.4"),
    ("audio_out", "64"), ("image_in", "5"),
];
const EXPECTED: f64 = (300.0 * 4.0 + 400.0 * 32.0 + 100.0 * 0.4 + 200.0 * 0.4 + 100.0 * 16.0 + 400.0 * 64.0) / 1e6 * 1.055;

fn usage() -> Value {
    json!({"total_tokens": 1500, "input_tokens": 1000, "output_tokens": 500,
        "input_token_details": {"text_tokens": 400, "audio_tokens": 600, "image_tokens": 0, "cached_tokens": 300,
            "cached_tokens_details": {"text_tokens": 100, "audio_tokens": 200, "image_tokens": 0}},
        "output_token_details": {"text_tokens": 100, "audio_tokens": 400}})
}

fn prices() -> Value {
    Value::Object(PRICES.iter().map(|(k, v)| (k.to_string(), json!(v.parse::<f64>().unwrap_or(0.0)))).collect())
}

// --- Fake-Realtime-Server ---------------------------------------------------------------------------------------------
static RECV: StdMutex<Vec<Value>> = StdMutex::new(Vec::new());
static HEADERS: StdMutex<Vec<HashMap<String, String>>> = StdMutex::new(Vec::new());
static PATHS: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
static HOLD: StdMutex<bool> = StdMutex::new(false);

async fn serve_conn(stream: tokio::net::TcpStream) {
    let cb = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let hs: HashMap<String, String> = req.headers().iter().map(|(k, v)| (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string())).collect();
        let ok = hs.get("authorization").map(String::as_str) == Some("Bearer sk-rt-secret");
        HEADERS.lock().unwrap().push(hs);
        PATHS.lock().unwrap().push(req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_default());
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
    let t = |v: Value| Message::Text(v.to_string().into());
    let _ = tx.send(t(json!({"type": "session.created", "event_id": "e0", "session": {"id": "sess_1", "type": "realtime"}}))).await;
    let mut n = 0;
    let mut pending: Option<String> = None;
    while let Some(Ok(m)) = rx.next().await {
        let Message::Text(txt) = m else { continue };
        let ev: Value = serde_json::from_str(txt.as_str()).unwrap_or(Value::Null);
        RECV.lock().unwrap().push(ev.clone());
        match ev["type"].as_str() {
            Some("response.create") => {
                n += 1;
                let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
                let rid = format!("resp_{n}_{ns}");
                let _ = tx.send(t(json!({"type": "response.created", "event_id": format!("e{n}a"), "response": {"id": rid, "status": "in_progress"}}))).await;
                let _ = tx.send(t(json!({"type": "response.output_audio.delta", "event_id": format!("e{n}b"), "response_id": rid, "delta": "AAAA"}))).await;
                // `say`: Stücke der Mitschrift, dazu Eintrag und Endstand wie bei OpenAI
                if let Some(say) = ev["say"].as_array() {
                    let all: String = say.iter().filter_map(Value::as_str).collect();
                    let item = format!("item_{n}");
                    for d in say {
                        let _ = tx.send(t(json!({"type": "response.output_audio_transcript.delta", "event_id": "ed", "response_id": rid, "item_id": item, "output_index": 0, "content_index": 0, "delta": d}))).await;
                    }
                    let content = json!([{"type": "output_audio", "transcript": all}]);
                    let _ = tx.send(t(json!({"type": "response.output_audio_transcript.done", "event_id": "ef", "response_id": rid, "item_id": item, "output_index": 0, "content_index": 0, "transcript": all}))).await;
                    let _ = tx.send(t(json!({"type": "conversation.item.done", "event_id": "eg", "item": {"id": item, "type": "message", "role": "assistant", "content": content}}))).await;
                    let _ = tx.send(t(json!({"type": "response.done", "event_id": "eh", "response": {"id": rid, "status": "completed", "output": [{"id": item, "content": content}], "usage": usage()}}))).await;
                    continue;
                }
                if *HOLD.lock().unwrap() {
                    pending = Some(rid);
                    continue;
                }
                let _ = tx.send(t(json!({"event_id": format!("e{n}c"), "type": "response.done", "response": {"id": rid, "status": "completed", "usage": usage()}}))).await;
            }
            Some("conversation.item.retrieve") => {
                let _ = tx.send(t(json!({"type": "conversation.item.retrieved", "event_id": "er", "item": {"id": "i9", "role": "assistant", "content": [
                    {"type": "output_audio", "audio": "DE89370400440532013000", "transcript": "Konto DE89370400440532013000"}]}}))).await;
            }
            Some("translate") => {
                let _ = tx.send(t(json!({"type": "session.output_transcript.delta", "event_id": "et", "delta": ev["text"]}))).await;
            }
            Some("response.cancel") => {
                if let Some(rid) = pending.take() {
                    let _ = tx.send(t(json!({"type": "response.done", "event_id": "ecancel", "response": {"id": rid, "status": "cancelled", "usage": usage()}}))).await;
                }
            }
            _ => {}
        }
    }
}

async fn start_ws_server() -> u16 {
    unsafe { std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1"); }
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(serve_conn(s));
        }
    });
    port
}

// --- Fixture + Client -------------------------------------------------------------------------------------------------
struct Rt {
    pid: i64,
    id: i64,
}

async fn rt_setup(env: &crate::Env) -> (Rt, u16) {
    RECV.lock().unwrap().clear();
    *HOLD.lock().unwrap() = false;
    let port = start_ws_server().await;
    let pid = mkprov("gw-rt", &format!("http://127.0.0.1:{port}/v1"), "sk-rt-secret", None);
    let ca = client_for(ADMIN);
    let (st, p) = get(&env.app, &ca, "/admin/realtime").await;
    assert!(st == 200 && p.contains("developers.openai.com"), "{st}");
    crate::no_inline(&p);
    let t = crate::TestApp::csrf_of(&p).unwrap_or_default();
    let pid_s = pid.to_string();
    let (_, loc) = post(&env.app, &ca, "/admin/realtime/save", &[
        ("csrf", &t), ("slug", "openai/gpt-rt"), ("upstream_model", "gpt-rt-up"), ("provider_id", &pid_s), ("text_in", "4"), ("fee_pct", "5.5"), ("enabled", "1"),
    ]).await;
    assert!(loc.contains("err="), "Pflichtpreise fehlen: {loc}");
    let mut form: Vec<(&str, &str)> = vec![("csrf", &t), ("slug", "openai/gpt-rt"), ("upstream_model", "gpt-rt-up"), ("provider_id", &pid_s), ("fee_pct", "5,5"), ("enabled", "1")];
    form.extend(PRICES.iter().copied());
    post(&env.app, &ca, "/admin/realtime/save", &form).await;
    let row = db::q1("SELECT * FROM realtime_models WHERE slug='openai/gpt-rt'", &[]).expect("Modell gespeichert");
    let saved: Value = serde_json::from_str(row.str("prices")).expect("json");
    assert_eq!(saved, prices());
    assert_eq!(row.f64("fee_pct"), 5.5);
    let (_, page) = get(&env.app, &ca, "/admin/realtime").await;
    assert!(page.contains("openai/gpt-rt"));
    (Rt { pid, id: row.i64("id") }, port)
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(env: &crate::Env, model: &str, headers: &[(&'static str, String)], protos: &[String]) -> (Ws, Option<String>) {
    let url = env.app.url(&format!("/v1/realtime?model={model}")).replacen("http://", "ws://", 1);
    let mut req = url.into_client_request().expect("req");
    for (k, v) in headers {
        req.headers_mut().insert(*k, v.parse().expect("header"));
    }
    if !protos.is_empty() {
        req.headers_mut().insert("Sec-WebSocket-Protocol", protos.join(", ").parse().expect("proto"));
    }
    let (ws, resp) = tokio_tungstenite::connect_async(req).await.expect("ws connect");
    let sp = resp.headers().get("sec-websocket-protocol").and_then(|v| v.to_str().ok()).map(String::from);
    (ws, sp)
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

/// Nächster Frame muss ein Close sein → Code (None = Verbindung ohne Close-Frame beendet).
async fn recv_close(ws: &mut Ws) -> Option<u16> {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Ok(Some(Ok(Message::Close(f)))) => return f.map(|f| u16::from(f.code)),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            Ok(None) | Ok(Some(Err(_))) => return None,
            Ok(Some(Ok(m))) => panic!("unerwartet: {m:?}"),
            Err(_) => panic!("Timeout beim Warten auf Close"),
        }
    }
}

async fn send_json(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.expect("send");
}

fn bearer(k: &str) -> Vec<(&'static str, String)> {
    vec![("Authorization", format!("Bearer {k}"))]
}

async fn expect_reject(env: &crate::Env, model: &str, code: &str, headers: &[(&'static str, String)]) -> (Value, Option<u16>) {
    let (mut ws, _) = connect(env, model, headers, &[]).await;
    let ev = recv_json(&mut ws).await;
    assert!(ev["type"] == "error" && ev["error"]["code"] == code, "{ev}");
    let c = recv_close(&mut ws).await;
    (ev, c)
}

async fn count_usage(key_id: i64) -> i64 {
    db::q1("SELECT COUNT(*) n FROM usage WHERE api_format='realtime' AND key_id=?", &[&key_id]).map(|r| r.i64("n")).unwrap_or(0)
}

// --- Tests -------------------------------------------------------------------------------------------------------------
#[test]
fn test_realtime_cost_formula() {
    let pr = parse_prices(&prices()).expect("Preise");
    let c1 = cost_of(&usage(), &pr, 5.5);
    assert!((c1.cost - EXPECTED).abs() < 1e-9 && c1.cached_tokens == 300 && c1.prompt_tokens == 1000, "{c1:?}");
    // ohne Aufschlüsselung → teuerster Preis, kein Cache-Rabatt
    let c2 = cost_of(&json!({"input_tokens": 100, "output_tokens": 10, "input_token_details": {"cached_tokens": 100}}), &pr, 0.0);
    assert!((c2.cost - (100.0 * 32.0 + 10.0 * 64.0) / 1e6).abs() < 1e-12);
    // fehlende optionale Preise: Cache = voller Input, Bild = teuerster Input
    let pr2 = parse_prices(&json!({"text_in": 4, "text_out": 16, "audio_in": 32, "audio_out": 64})).expect("Preise");
    assert!(pr2.text_cached_in == 4.0 && pr2.audio_cached_in == 32.0 && pr2.image_in == 32.0);
    assert!(parse_prices(&json!({"text_in": 4, "text_out": 16, "audio_in": 0, "audio_out": 64})).is_none());
    assert!(parse_prices(&json!("kaputt")).is_none());
    let s = json!({"type": "session.update", "session": {"model": "gpt-teuer", "audio": {"input": {"transcription": {"model": "whisper-1"}}}}}).to_string();
    let (out, warn) = sanitize(&s);
    let d: Value = serde_json::from_str(&out.expect("weiterleiten")).expect("json");
    assert!(d["session"].get("model").is_none() && d["session"]["audio"]["input"]["transcription"].is_null() && warn.is_some());
    assert_eq!(sanitize("{\"type\":\"response.create\"}"), (Some("{\"type\":\"response.create\"}".to_string()), None));
    assert!(sanitize(&json!({"type": "transcription_session.update", "session": {}}).to_string()).0.is_none());
    let t = transcription_cost(Some(&json!({"type": "tokens", "input_tokens": 100, "output_tokens": 10})), &pr, 0.0).expect("Kosten");
    assert!((t.cost - (100.0 * 32.0 + 10.0 * 64.0) / 1e6).abs() < 1e-12);
}

/// Wartet (Polling, max. 10 s), bis der Nutzer keine offene Realtime-Verbindung mehr hat. Jeder `#[tokio::test]` hat
/// eine eigene Runtime; `CONN` ist prozessweit → eine beim Testende noch laufende Sitzung würde den Zähler dauerhaft belegen.
async fn wait_no_conn(user: i64) {
    for _ in 0..200 {
        if CONN.lock().unwrap().get(&user).copied().unwrap_or(0) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Verbindungszähler wurde nicht freigegeben");
}

#[tokio::test]
async fn test_realtime_proxy_and_billing() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    let n_before = db::q1("SELECT COUNT(*) n FROM usage WHERE api_format='realtime' AND user_id=?", &[&env.user]).expect("n").i64("n");
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    assert_eq!(recv_json(&mut ws).await["type"], "session.created");
    send_json(&mut ws, json!({"type": "session.update", "session": {"type": "realtime", "model": "gpt-teuer", "instructions": "hi",
        "audio": {"input": {"transcription": {"model": "gpt-4o-transcribe"}}}}})).await;
    let w = recv_json(&mut ws).await;
    assert!(w["type"] == "error" && w["error"]["message"].as_str().unwrap_or("").contains("Transkription"), "{w}");
    send_json(&mut ws, json!({"type": "response.create"})).await;
    let mut types = Vec::new();
    loop {
        let ev = recv_json(&mut ws).await;
        types.push(ev["type"].as_str().unwrap_or("").to_string());
        if ev["type"] == "response.done" {
            break;
        }
    }
    assert_eq!(types, vec!["response.created", "response.output_audio.delta", "response.done"]);
    let _ = ws.close(None).await;
    drop(ws);
    let hd = HEADERS.lock().unwrap().last().cloned().expect("headers");
    assert!(hd.get("authorization").map(String::as_str) == Some("Bearer sk-rt-secret") && !hd.contains_key("openai-beta"));
    assert!(!serde_json::to_string(&hd).unwrap_or_default().contains(&env.ukey));
    assert_eq!(PATHS.lock().unwrap().last().map(String::as_str), Some("/v1/realtime?model=gpt-rt-up"));
    let su = RECV.lock().unwrap().iter().rfind(|e| e["type"] == "session.update").cloned().expect("session.update");
    assert!(su["session"].get("model").is_none() && su["session"]["audio"]["input"]["transcription"].is_null() && su["session"]["instructions"] == "hi");
    let mut rows = vec![];
    for _ in 0..60 {
        rows = db::q("SELECT * FROM usage WHERE api_format='realtime' AND user_id=? ORDER BY id", &[&env.user]);
        if rows.len() as i64 > n_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rows.len() as i64, n_before + 1);
    let u = rows.last().expect("usage");
    assert!(u.str("model") == "openai/gpt-rt" && u.str("provider") == "gw-rt" && u.str("upstream_model") == "gpt-rt-up" && u.i64("stream") == 1);
    assert!(u.i64("prompt_tokens") == 1000 && u.i64("completion_tokens") == 500 && u.i64("cached_tokens") == 300 && u.i64("status") == 200);
    assert!((u.f64("cost") - EXPECTED).abs() < 1e-9 && u.f64("cost") >= EXPECTED - 1e-12 && u.i64("key_id") == env.ukey_id);
    assert!((u.f64("cost_input") + u.f64("cost_cache_read") + u.f64("cost_output") - u.f64("cost")).abs() < 1e-9);
    // Subprotokoll-Auth (Browser) + Beta-Header durchreichen
    let protos = vec!["realtime".to_string(), format!("openai-insecure-api-key.{}", env.ukey), "openai-beta.realtime-v1".to_string()];
    let (mut ws, sp) = connect(&env, "gpt-rt", &[], &protos).await;
    assert_eq!(sp.as_deref(), Some("realtime"));
    assert_eq!(recv_json(&mut ws).await["type"], "session.created");
    let _ = ws.close(None).await;
    assert_eq!(HEADERS.lock().unwrap().last().and_then(|h| h.get("openai-beta").cloned()).as_deref(), Some("realtime=v1"));
    drop(ws);
    wait_no_conn(env.user).await; // Sitzung sauber beenden lassen, bevor die Runtime dieses Tests verschwindet
}

#[tokio::test]
async fn test_realtime_rejections() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (rt, _port) = rt_setup(&env).await;
    let h = bearer(&env.ukey);
    expect_reject(&env, "openai/gpt-rt", "invalid_api_key", &bearer("sk-lr-falsch")).await;
    let (ev, code) = expect_reject(&env, "openai/gpt-unbekannt", "model_not_found", &h).await;
    assert!(ev["error"]["message"].as_str().unwrap_or("").contains("Realtime-Preisliste") && code == Some(1008));
    db::ex("UPDATE realtime_models SET prices=? WHERE id=?", &[&json!({"text_in": 4, "text_out": 16}).to_string(), &rt.id]);
    expect_reject(&env, "openai/gpt-rt", "model_not_priced", &h).await;
    db::ex("UPDATE realtime_models SET prices=? WHERE id=?", &[&prices().to_string(), &rt.id]);
    // Key nur für andere Modelle
    db::ex("UPDATE api_keys SET allowed_models=? WHERE id=?", &[&json!(["openai/gpt-x"]).to_string(), &env.ukey_id]);
    expect_reject(&env, "openai/gpt-rt", "model_not_allowed", &h).await;
    db::ex("UPDATE api_keys SET allowed_models=NULL WHERE id=?", &[&env.ukey_id]);
    // privater Provider eines anderen Nutzers
    db::ex("UPDATE providers SET owner_user_id=? WHERE id=?", &[&env.other, &rt.pid]);
    expect_reject(&env, "openai/gpt-rt", "model_not_found", &h).await;
    db::ex("UPDATE providers SET owner_user_id=NULL WHERE id=?", &[&rt.pid]);
    // Account nicht freigeschaltet (offene Rechnung → access_state)
    db::ex("UPDATE users SET exempt=0 WHERE id=?", &[&env.user]);
    db::set_setting("billing_mode", "prepaid");
    expect_reject(&env, "openai/gpt-rt", "payment_required", &h).await;
    db::ex("UPDATE users SET exempt=1 WHERE id=?", &[&env.user]);
    db::set_setting("billing_mode", "postpaid");
    // Upstream lehnt ab → klare Meldung
    db::ex("UPDATE providers SET api_key_enc=? WHERE id=?", &[&security::encrypt("sk-falsch"), &rt.pid]);
    let (ev, code) = expect_reject(&env, "openai/gpt-rt", "upstream_error", &h).await;
    db::ex("UPDATE providers SET api_key_enc=? WHERE id=?", &[&security::encrypt("sk-rt-secret"), &rt.pid]);
    assert!(ev["error"]["message"].as_str().unwrap_or("").contains("HTTP 401") && code == Some(1011), "{ev}");
}

#[tokio::test]
async fn test_realtime_limit_disconnect_and_timeout() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    // frischer Key mit kleinem Limit → nach der ersten Abrechnung wird getrennt
    let (k2id, k2) = mkkey(env.user, "klein");
    db::ex("UPDATE api_keys SET limit_cost=0.01 WHERE id=?", &[&k2id]);
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&k2), &[]).await;
    recv_json(&mut ws).await;
    send_json(&mut ws, json!({"type": "response.create"})).await;
    while recv_json(&mut ws).await["type"] != "response.done" {}
    let ev = recv_json(&mut ws).await;
    assert!(ev["type"] == "error" && ev["error"]["code"] == "limit_exceeded", "{ev}");
    assert_eq!(recv_close(&mut ws).await, Some(1008));
    drop(ws);
    expect_reject(&env, "openai/gpt-rt", "limit_exceeded", &bearer(&k2)).await; // jetzt schon vor dem Verbindungsaufbau
    // Client bricht während einer Antwort ab → response.cancel, Antwort wird trotzdem abgerechnet
    *HOLD.lock().unwrap() = true;
    let n0 = count_usage(env.ukey_id).await;
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    recv_json(&mut ws).await;
    send_json(&mut ws, json!({"type": "response.create"})).await;
    assert_eq!(recv_json(&mut ws).await["type"], "response.created");
    let _ = ws.close(None).await;
    drop(ws);
    let mut rows = vec![];
    for _ in 0..100 {
        rows = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=? ORDER BY id", &[&env.ukey_id]);
        if rows.len() as i64 > n0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    *HOLD.lock().unwrap() = false;
    assert_eq!(rows.len() as i64, n0 + 1);
    let last = rows.last().expect("usage");
    assert!(last.str("finish_reason") == "cancelled" && (last.f64("cost") - EXPECTED).abs() < 1e-9);
    assert!(RECV.lock().unwrap().iter().any(|e| e["type"] == "response.cancel"));
    // Höchstdauer
    let old = MAX_SECONDS.swap(1, Ordering::Relaxed);
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    recv_json(&mut ws).await;
    let ev = recv_json(&mut ws).await;
    MAX_SECONDS.store(old, Ordering::Relaxed);
    assert!(ev["type"] == "error" && ev["error"]["code"] == "session_expired", "{ev}");
    drop(ws);
    // Verbindungszähler wird asynchron freigegeben → pollen statt fest schlafen (bis 10 s)
    wait_no_conn(env.user).await;
    let _ = USER;
}

/// Die Höchstdauer gilt auch, wenn zwischendurch Sperren geprüft werden.
#[tokio::test]
async fn test_realtime_max_duration_survives_rechecks() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    let (max, every) = (MAX_SECONDS.swap(3, Ordering::Relaxed), RECHECK_S.swap(1, Ordering::Relaxed));
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    recv_json(&mut ws).await;
    let t0 = std::time::Instant::now();
    let ev = recv_json(&mut ws).await;
    MAX_SECONDS.store(max, Ordering::Relaxed);
    RECHECK_S.store(every, Ordering::Relaxed);
    assert!(ev["error"]["code"] == "session_expired" && t0.elapsed() < Duration::from_secs(5), "{ev} nach {:?}", t0.elapsed());
    drop(ws);
    wait_no_conn(env.user).await;
}

#[tokio::test]
async fn test_realtime_output_guardrails() {
    const IBAN: &str = "DE89370400440532013000";
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    db::set_setting("output_guardrails_on", "1");
    let n0 = count_usage(env.ukey_id).await;
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    assert_eq!(recv_json(&mut ws).await["type"], "session.created");
    let until_done = async |ws: &mut Ws| {
        let mut all = vec![];
        loop {
            let ev = recv_json(ws).await;
            let done = ev["type"] == "response.done";
            all.push(ev);
            if done {
                return all;
            }
        }
    };
    // Harmlos: alles kommt unverändert an
    send_json(&mut ws, json!({"type": "response.create", "say": ["Hallo ", "Welt"]})).await;
    let all = until_done(&mut ws).await;
    assert_eq!(all.iter().filter(|e| e["type"] == "response.output_audio_transcript.delta").count(), 2);
    assert!(all.iter().any(|e| e["type"] == "conversation.item.done") && all.last().unwrap()["response"]["output"][0]["content"][0]["transcript"] == "Hallo Welt");
    // Fund über zwei Stücke: Antwort endet, Sitzung läuft weiter, Verbrauch wird gebucht
    send_json(&mut ws, json!({"type": "response.create", "say": ["Konto DE8937040044", "0532013000 bitte", " und mehr"]})).await;
    let all = until_done(&mut ws).await;
    let txt = json!(all).to_string();
    assert!(!txt.contains("0532013000") && !txt.contains("und mehr") && !all.iter().any(|e| e["type"] == "conversation.item.done"), "{txt}");
    assert_eq!(all.iter().filter(|e| e["error"]["code"] == "content_filter").count(), 1, "{txt}");
    let last = all.last().unwrap();
    assert!(last["response"]["status"] == "incomplete" && last["response"]["output"] == json!([]) && last["response"]["usage"]["total_tokens"] == 1500, "{last}");
    for _ in 0..50 {
        if RECV.lock().unwrap().iter().any(|e| e["type"] == "response.cancel") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(RECV.lock().unwrap().iter().any(|e| e["type"] == "response.cancel" && e["response_id"] == last["response"]["id"]));
    assert_eq!(count_usage(env.ukey_id).await, n0 + 2);
    // Abgerufener Eintrag: Text maskiert, Ton unangetastet
    send_json(&mut ws, json!({"type": "conversation.item.retrieve", "item_id": "i9"})).await;
    let ev = recv_json(&mut ws).await;
    let c = &ev["item"]["content"][0];
    assert!(c["audio"] == IBAN && !c["transcript"].as_str().unwrap().contains(IBAN), "{ev}");
    // Ausgabe ohne Antwort-ID lässt sich nicht einzeln abbrechen: Sitzung endet
    send_json(&mut ws, json!({"type": "translate", "text": "guten Tag"})).await;
    assert_eq!(recv_json(&mut ws).await["delta"], "guten Tag");
    send_json(&mut ws, json!({"type": "translate", "text": format!(" {IBAN} ")})).await;
    let ev = recv_json(&mut ws).await;
    assert_eq!(ev["error"]["code"], "content_filter", "{ev}");
    assert_eq!(recv_close(&mut ws).await, Some(1008));
    db::set_setting("output_guardrails_on", "0");
    drop(ws);
    wait_no_conn(env.user).await;
}

/// Tool-Ergebnisse, Binär-Frames und maskierte Typen gehen durch dieselben Prüfungen wie gewöhnlicher Text.
#[tokio::test]
async fn test_realtime_input_has_no_side_door() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    let scope = format!("user:{}", env.user);
    llmrouter::ext::gw_guard::store::save(&scope, &json!({"blocked_terms": ["geheimwort"]}), true, None);
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    recv_json(&mut ws).await;
    let item = |it: Value| json!({"type": "conversation.item.create", "item": it});
    let bad = [
        item(json!({"type": "function_call_output", "call_id": "c", "output": "das geheimwort"})),
        item(json!({"type": "function_call", "name": "f", "arguments": "{\"a\": \"geheimwort\"}"})),
    ];
    for b in &bad {
        send_json(&mut ws, b.clone()).await;
        assert_eq!(recv_json(&mut ws).await["error"]["code"], "content_filter", "{b}");
    }
    ws.send(Message::Binary(bad[0].to_string().into_bytes().into())).await.expect("send");
    assert_eq!(recv_json(&mut ws).await["error"]["code"], "content_filter", "Binär-Frame");
    let update = r#"{"type": "session\u002eupdate", "session": {"type": "transcription"}}"#;
    ws.send(Message::Text(update.into())).await.expect("send");
    assert_eq!(recv_json(&mut ws).await["error"]["code"], "llmrouter_feature_disabled");
    assert!(!RECV.lock().unwrap().iter().any(|e| e["type"] == "conversation.item.create" || e["type"] == "session.update"), "nichts davon geht an den Anbieter");
    llmrouter::ext::gw_guard::store::delete(&scope);
    drop(ws);
    wait_no_conn(env.user).await;
}

#[tokio::test]
async fn test_realtime_gate_blocks() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    let h = bearer(&env.ukey);
    // R4-1: team-gesperrter Key wird abgewiesen
    let tid = db::ex("INSERT INTO teams(name,slug,created_at) VALUES('RT-Team','rt-team-sec',?)", &[&db::now()]);
    db::ex("UPDATE api_keys SET team_id=?, team_disabled=1 WHERE id=?", &[&tid, &env.ukey_id]);
    let (ev, code) = expect_reject(&env, "openai/gpt-rt", "limit_exceeded", &h).await;
    assert_eq!(code, Some(1008), "{ev}");
    db::ex("UPDATE api_keys SET team_id=NULL, team_disabled=0 WHERE id=?", &[&env.ukey_id]);
    llmrouter::ext::teams::check::invalidate(Some(tid));
    // R4-1: org-gesperrter Key wird abgewiesen
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE id=?", &[&env.ukey_id]);
    let (ev, code) = expect_reject(&env, "openai/gpt-rt", "limit_exceeded", &h).await;
    assert_eq!(code, Some(1008), "{ev}");
    db::ex("UPDATE api_keys SET org_disabled=0 WHERE id=?", &[&env.ukey_id]);
    // R4-10: Management-Key wird abgewiesen
    let (mid, mraw) = mkkey(env.user, "mgmt-sec");
    db::ex("UPDATE api_keys SET is_mgmt=1 WHERE id=?", &[&mid]);
    let (ev, code) = expect_reject(&env, "openai/gpt-rt", "management_key", &bearer(&mraw)).await;
    assert_eq!(code, Some(1008), "{ev}");
    db::ex("DELETE FROM api_keys WHERE id=?", &[&mid]);
}

#[tokio::test]
async fn test_realtime_frame_limits() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    assert_eq!(recv_json(&mut ws).await["type"], "session.created");
    let before = RECV.lock().unwrap().len();
    // R5-3: 20-MB-Nachricht muss durchkommen (Client-Limit 32 MB wie am Upstream)
    let big = "x".repeat(20_000_000);
    let _ = ws.send(Message::Text(big.into())).await;
    let mut forwarded = false;
    for _ in 0..50 {
        if RECV.lock().unwrap().len() > before {
            forwarded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(forwarded, "20-MB-Nachricht wurde nicht an den Upstream weitergeleitet");
    // R5-3: 40 MB sprengt das Limit → Verbindung wird beendet und nichts weitergereicht
    // (axum/Tungstenite trennt dabei ggf. ohne Close-Frame – entscheidend ist: kein Forwarding)
    let recv_before_huge = RECV.lock().unwrap().len();
    let huge = "y".repeat(40_000_000);
    let _ = ws.send(Message::Text(huge.into())).await;
    let mut close_code = None;
    let mut terminated = false;
    for _ in 0..50 {
        match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
            Ok(Some(Ok(Message::Close(f)))) => {
                close_code = f.map(|c| u16::from(c.code));
                terminated = true;
                break;
            }
            Ok(Some(Ok(_))) => {} // Ping o. ä. – weiter warten
            Ok(None) | Ok(Some(Err(_))) => {
                terminated = true;
                break;
            }
            Err(_) => {} // Wartezeit um – weiter warten
        }
        if RECV.lock().unwrap().len() > recv_before_huge {
            break;
        }
    }
    assert!(terminated, "Verbindung haette wegen der 40-MB-Nachricht beendet werden muessen");
    if let Some(c) = close_code {
        assert_eq!(c, 1009);
    }
    assert_eq!(RECV.lock().unwrap().len(), recv_before_huge, "uebergrosse Nachricht wurde weitergereicht");
    drop(ws);
    wait_no_conn(env.user).await;
}

#[tokio::test]
async fn test_realtime_periodic_recheck() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (_rt, _port) = rt_setup(&env).await;
    let old = RECHECK_S.swap(1, Ordering::Relaxed);
    let (mut ws, _) = connect(&env, "openai/gpt-rt", &bearer(&env.ukey), &[]).await;
    assert_eq!(recv_json(&mut ws).await["type"], "session.created");
    // Sperre während der laufenden Sitzung → binnen ~1 s mit Close 1008 beendet (R4-1/R5-3)
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE id=?", &[&env.ukey_id]);
    let ev = recv_json(&mut ws).await;
    RECHECK_S.store(old, Ordering::Relaxed);
    assert!(ev["type"] == "error" && ev["error"]["code"] == "limit_exceeded", "{ev}");
    assert_eq!(recv_close(&mut ws).await, Some(1008));
    db::ex("UPDATE api_keys SET org_disabled=0 WHERE id=?", &[&env.ukey_id]);
    drop(ws);
    wait_no_conn(env.user).await;
}
