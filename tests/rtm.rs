//! Minute-Tarife (GPT-Live/Translate/Transcribe), Anthropic-Models-API mit capabilities,
//! Katalog/Playground-Filter bei Datenresidenz-Pflicht, Batch-Re-Check (OpenRouter), Bedrock-Checkbox.
//! Gegen die Basis e91f802 rot (fehlende Funktionen/Routen/Felder), danach grün gegen die drei Teile.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use std::sync::Mutex as StdMutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::gw_realtime::price::{kind_of_prices, minute_cost, parse_prices};
use llmrouter::ext::gw_realtime::{CONN, RECHECK_S, find_model};
use llmrouter::security;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

use common::{PW, TestApp};
use fix::*;

// --- Minute-Tarife: reine Preistests -------------------------------------------------------------------------------

#[test]
fn test_minute_price_kinds() {
    // Token-Listen (gpt-realtime-2.1) bleiben Token-Arten.
    let tok = kind_of_prices(&json!({"text_in":4,"text_cached_in":0.4,"text_out":24,"audio_in":32,"audio_cached_in":0.4,"audio_out":64,"image_in":5}));
    assert_eq!(tok, Some("tokens"));
    // gpt-live-1.1: aktiv 0.05 / Standby 0.02 pro Minute (Preisseite).
    let live = kind_of_prices(&json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    assert_eq!(live, Some("live_minutes"));
    // gpt-realtime-translate 0.034 / gpt-live-transcribe 0.017 pro Minute.
    assert_eq!(kind_of_prices(&json!({"per_minute":0.034})), Some("minutes"));
    assert_eq!(kind_of_prices(&json!({"per_minute":0.017})), Some("minutes"));
    // Nichts Belegtes → kein Tarif, Modell bleibt gesperrt.
    assert_eq!(kind_of_prices(&json!({})), None);
    assert_eq!(kind_of_prices(&json!({"per_minute":0.0})), None);
    assert_eq!(kind_of_prices(&json!("kaputt")), None);
    // parse_prices: Token-Listen wie bisher vollstaendig geprueft; Minute-Listen brauchen keinen Token-Preis.
    assert!(parse_prices(&json!({"text_in":4,"text_out":24,"audio_in":32,"audio_out":64})).is_some());
    assert!(parse_prices(&json!({"per_active_minute":0.05,"per_standby_minute":0.02})).is_some());
    assert!(parse_prices(&json!({"per_minute":0.034})).is_some());
    assert!(parse_prices(&json!({"per_minute":-1.0})).is_none());
    assert!(parse_prices(&json!({"per_active_minute":0.05})).is_none(), "Standby-Preis fehlt = gesperrt");
    assert!(parse_prices(&json!({"text_in":4,"text_out":24,"audio_in":0,"audio_out":64})).is_none());
}

#[test]
fn test_minute_cost_rounding() {
    // GPT-Live: 61 s aktiv + 30 s Standby, Aufschlag 0% – Sekunden genau, nicht auf volle Minute.
    let c = minute_cost("live_minutes", 0.05, 0.02, 61.0, 30.0, 0.0).expect("Kosten");
    let want = (61.0 * 0.05 + 30.0 * 0.02) / 60.0;
    assert!((c.cost - want).abs() < 1e-9, "{c:?} want {want}");
    assert!((c.cost_input - 61.0 * 0.05 / 60.0).abs() < 1e-9);
    assert!((c.cost_output - 30.0 * 0.02 / 60.0).abs() < 1e-9);
    assert_eq!(c.prompt_tokens, 61);
    assert_eq!(c.completion_tokens, 30);
    // Aufrunden statt Abrunden: 59.2 s zaehlt als 60 s (ganze Sekunden), nie weniger.
    let c2 = minute_cost("minutes", 0.034, 0.0, 59.2, 0.0, 0.0).expect("Kosten");
    assert_eq!(c2.prompt_tokens, 60);
    assert!((c2.cost - 0.034).abs() < 1e-9, "{c2:?}");
    // Aufschlag wirkt multiplikativ.
    let c3 = minute_cost("minutes", 0.017, 0.0, 120.0, 0.0, 10.0).expect("Kosten");
    assert!((c3.cost - 2.0 * 0.017 * 1.1).abs() < 1e-9, "{c3:?}");
    // Leere Sitzung kostet nichts; unbekannte Art → None.
    assert_eq!(minute_cost("minutes", 0.034, 0.0, 0.0, 0.0, 0.0), None);
    assert_eq!(minute_cost("tokens", 0.034, 0.0, 60.0, 0.0, 0.0), None);
}

// --- Fake-Realtime-Upstream (GPT-Live-Form) ------------------------------------------------------------------------

static RECV: StdMutex<Vec<Value>> = StdMutex::new(Vec::new());
static PATHS: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
static CLOSE_MS: StdMutex<i64> = StdMutex::new(0);
static FAKE_OPEN_RID: StdMutex<String> = StdMutex::new(String::new());

async fn serve_conn(stream: tokio::net::TcpStream) {
    let cb = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        PATHS.lock().unwrap().push(req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_default());
        let ok = req.headers().get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer sk-rtm-secret");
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
    while let Some(Ok(m)) = rx.next().await {
        let Message::Text(txt) = m else { continue };
        let ev: Value = serde_json::from_str(txt.as_str()).unwrap_or(Value::Null);
        RECV.lock().unwrap().push(ev.clone());
        let t = |v: Value| Message::Text(v.to_string().into());
        match ev["type"].as_str() {
            Some("session.start") => {
                let _ = tx.send(t(json!({"type":"session.started","event_id":"e1","session":{"id":"sess_1","model":"gpt-live-1.1"}}))).await;
            }
            Some("session.paused") if ev.get("confirm").and_then(Value::as_bool) == Some(true) => {
                let _ = tx.send(t(json!({"type":"session.paused","event_id":"ep"}))).await;
            }
            Some("session.resumed") if ev.get("confirm").and_then(Value::as_bool) == Some(true) => {
                let _ = tx.send(t(json!({"type":"session.resumed","event_id":"er"}))).await;
            }
            Some("session.close") => {
                // Standby-Fall: Router meldet Pause/Wiederaufnahme selbst; hier nur schliessen.
                let _ = tx.send(t(json!({"type":"session.closed","event_id":"e2","reason":"close_requested",
                    "usage":{"seconds":20,"active_seconds":14,"paused_seconds":6}}))).await;
            }
            Some("response.create") => {
                // Wie die echte API: Antwort begonnen (created), aber NIE done (H6-Szenario).
                let rid = format!("resp_open{}", RECV.lock().unwrap().len());
                FAKE_OPEN_RID.lock().unwrap().clone_from(&rid);
                let _ = tx.send(t(json!({"type":"response.created","event_id":"ec","response":{"id":rid,"status":"in_progress"}}))).await;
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

fn rtm_provider(name: &str, base: &str) -> i64 {
    if let Some(p) = db::q1("SELECT id FROM providers WHERE name=?", &[&name]) {
        let id = p.i64("id");
        db::ex(
            "UPDATE providers SET base_url=?, api_key_enc=?, key_hint=?, enabled=1, owner_user_id=NULL, type='openai' WHERE id=?",
            &[&base, &security::encrypt("sk-rtm-secret"), &security::hint("sk-rtm-secret"), &id],
        );
        return id;
    }
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,key_hint,enabled,created_at) VALUES(?,?,?,?,?,?,1,?)",
        &[&name, &name.to_uppercase(), &"openai", &base, &security::encrypt("sk-rtm-secret"), &security::hint("sk-rtm-secret"), &db::now()],
    )
}

fn rtm_model(slug: &str, upstream: &str, pid: i64, prices: &Value) {
    if let Some(r) = db::q1("SELECT id FROM realtime_models WHERE slug=?", &[&slug]) {
        db::ex(
            "UPDATE realtime_models SET provider_id=?, upstream_model=?, prices=?, fee_pct=0, enabled=1 WHERE id=?",
            &[&pid, &upstream, &prices.to_string(), &r.i64("id")],
        );
    } else {
        db::ex(
            "INSERT INTO realtime_models(slug,provider_id,upstream_model,prices,fee_pct,enabled,created_at) VALUES(?,?,?,?,0,1,?)",
            &[&slug, &pid, &upstream, &prices.to_string(), &db::now()],
        );
    }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_ws(app: &TestApp, raw: &str, model: &str) -> Ws {
    let url = app.url(&format!("/v1/realtime?model={model}")).replacen("http://", "ws://", 1);
    let mut req = url.into_client_request().expect("req");
    req.headers_mut().insert("Authorization", format!("Bearer {raw}").parse().expect("hdr"));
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

async fn wait_usage(key_id: i64, before: i64) -> Vec<llmrouter::db::Row> {
    for _ in 0..120 {
        let rows = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=? ORDER BY id", &[&key_id]);
        if rows.len() as i64 > before {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("keine Realtime-Usage-Zeile");
}

async fn wait_no_conn(user: i64) {
    for _ in 0..200 {
        if CONN.lock().unwrap().get(&user).copied().unwrap_or(0) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Verbindungszaehler nicht freigegeben");
}

#[tokio::test]
async fn test_gpt_live_minutes_billing() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    RECV.lock().unwrap().clear();
    PATHS.lock().unwrap().clear();
    let pid = rtm_provider("rtm-live", &format!("http://127.0.0.1:{port}/v1"));
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    let (uid, kid, raw) = user_key("rtm-live@example.org");
    let before = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=?", &[&kid]).len() as i64;
    *CLOSE_MS.lock().unwrap() = 1250;
    let (mut ws, _) = tokio_tungstenite::connect_async({
        let url = app.url("/v1/realtime?model=openai/gpt-live-1.1").replacen("http://", "ws://", 1);
        let mut r = url.into_client_request().expect("req");
        r.headers_mut().insert("Authorization", format!("Bearer {raw}").parse().expect("hdr"));
        r
    })
    .await
    .expect("ws");
    assert_eq!(recv_json(&mut ws).await["type"], "session.started");
    // Router schickt session.start mit Upstream-Modell an /v1/live/sessions.
    let start = RECV.lock().unwrap().iter().find(|e| e["type"] == "session.start").cloned().expect("session.start");
    assert_eq!(start["session"]["model"], "gpt-live-1.1");
    assert!(
        PATHS.lock().unwrap().iter().any(|p| p == "/v1/live/sessions"),
        "Live-Clients gehen an /v1/live/sessions: {:?}",
        *PATHS.lock().unwrap()
    );
    let _ = ws.close(None).await;
    drop(ws);
    let rows = wait_usage(kid, before).await;
    let u = rows.last().expect("usage");
    // Session endete nach <1 s: auf ganze Sekunden aufgerundet 1 s aktiv (nie weniger als gemessen).
    let want = 1.0 * 0.05 / 60.0;
    assert!((u.f64("cost") - want).abs() < 1e-9, "cost {} want {want} (a={} s={})", u.f64("cost"), u.i64("prompt_tokens"), u.i64("completion_tokens"));
    assert_eq!(u.i64("prompt_tokens"), 1);
    assert_eq!(u.i64("completion_tokens"), 0);
    wait_no_conn(uid).await;
}

#[tokio::test]
async fn test_gpt_live_standby_split() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    RECV.lock().unwrap().clear();
    PATHS.lock().unwrap().clear();
    let pid = rtm_provider("rtm-live2", &format!("http://127.0.0.1:{port}/v1"));
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    let (uid, kid, raw) = user_key("rtm-standby@example.org");
    let before = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=?", &[&kid]).len() as i64;
    let mut ws = connect_ws(&app, &raw, "openai/gpt-live-1.1").await;
    assert_eq!(recv_json(&mut ws).await["type"], "session.started");
    // Unbestätigtes Client-Event darf NICHT in den günstigeren Standby-Tarif schalten (Billing-Downgrade-Fix).
    ws.send(Message::Text(json!({"type":"session.paused"}).to_string().into())).await.expect("send");
    tokio::time::sleep(Duration::from_millis(600)).await;
    // Erst Server-bestätigte Pause schaltet auf Standby.
    ws.send(Message::Text(json!({"type":"session.paused","confirm":true}).to_string().into())).await.expect("send");
    assert_eq!(recv_json(&mut ws).await["type"], "session.paused");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    ws.send(Message::Text(json!({"type":"session.resumed","confirm":true}).to_string().into())).await.expect("send");
    assert_eq!(recv_json(&mut ws).await["type"], "session.resumed");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = ws.close(None).await;
    drop(ws);
    let rows = wait_usage(kid, before).await;
    let u = rows.last().expect("usage");
    let active = u.i64("prompt_tokens");
    let standby = u.i64("completion_tokens");
    assert!(standby >= 1, "Standby-Sekunden gebucht: aktiv={active} standby={standby}");
    assert!(active >= 1, "Aktiv-Sekunden gebucht: aktiv={active} standby={standby}");
    let want = (active as f64 * 0.05 + standby as f64 * 0.02) / 60.0;
    assert!((u.f64("cost") - want).abs() < 1e-9, "cost {} want {want} (a={active} s={standby})", u.f64("cost"));
    wait_no_conn(uid).await;
}

#[tokio::test]
async fn test_minute_limit_stops_session() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    let pid = rtm_provider("rtm-limit", &format!("http://127.0.0.1:{port}/v1"));
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    let (uid, kid, raw) = user_key("rtm-limit@example.org");
    // Winziges Limit: schon die erste Sekunden-Abrechnung reisst es.
    db::ex("UPDATE api_keys SET limit_cost=0.0000001 WHERE id=?", &[&kid]);
    let old = RECHECK_S.swap(1, Ordering::Relaxed);
    let mut ws = connect_ws(&app, &raw, "openai/gpt-live-1.1").await;
    let ev0 = recv_json(&mut ws).await;
    RECHECK_S.store(old, Ordering::Relaxed);
    assert_eq!(ev0["type"], "session.started");
    // Server muss die Sitzung wegen des Limits beenden (Fehler-Event + Close).
    let ev = recv_json(&mut ws).await;
    assert!(ev["type"] == "error" && ev["error"]["code"] == "limit_exceeded", "{ev}");
    drop(ws);
    // Bisherige Zeit wurde gebucht (mind. eine Usage-Zeile mit Kosten > 0).
    let rows = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=? AND cost>0", &[&kid]);
    assert!(!rows.is_empty(), "Limit stoppt, aber bisherige Zeit ist gebucht");
    wait_no_conn(uid).await;
}

#[tokio::test]
async fn test_minute_model_without_tariff_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    let pid = rtm_provider("rtm-notariff", &format!("http://127.0.0.1:{port}/v1"));
    // Kein belegter Tarif (leere Liste) und unvollstaendige Live-Liste ohne Standby-Preis.
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({}));
    let (_uid, _kid, raw) = user_key("rtm-block@example.org");
    let mut ws = connect_ws(&app, &raw, "openai/gpt-live-1.1").await;
    let ev = recv_json(&mut ws).await;
    assert!(ev["type"] == "error" && ev["error"]["code"] == "model_not_priced", "{ev}");
    drop(ws);
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05}));
    let mut ws = connect_ws(&app, &raw, "openai/gpt-live-1.1").await;
    let ev = recv_json(&mut ws).await;
    assert!(ev["type"] == "error" && ev["error"]["code"] == "model_not_priced", "{ev}");
    drop(ws);
}

// --- Anthropic-Models-API ------------------------------------------------------------------------------------------

fn rtm_user(tag: &str, blocked: &str) -> (i64, i64, String) {
    let email = format!("rtm-{tag}@example.org");
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => {
            let id = u.i64("id");
            db::ex("UPDATE users SET role='user', blocked_models=?, required_geo=NULL WHERE id=?", &[&blocked, &id]);
            id
        }
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at,blocked_models) VALUES(?,?,'user',1,1,?,?)",
            &[&email, &security::hash_password(PW), &db::now(), &blocked],
        ),
    };
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    );
    (uid, kid, raw)
}

async fn get_an(app: &TestApp, path: &str, raw: &str) -> (u16, Value) {
    let r = app
        .client
        .get(app.url(path))
        .header("Authorization", format!("Bearer {raw}"))
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
        .expect("GET");
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn test_anthropic_models_capabilities() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, _kid, raw) = rtm_user("caps", "");
    let (s, j) = get_an(&app, "/v1/models", &raw).await;
    assert_eq!(s, 200);
    let m = j["data"].as_array().expect("data").iter().find(|x| x["id"] == "anthropic/claude-sonnet-4.5").expect("claude").clone();
    assert_eq!(m["type"], "model");
    assert_eq!(m["display_name"], "Claude Sonnet 4.5");
    assert!(m["created_at"].as_str().is_some_and(|x| x.contains('T')), "{m}");
    // Kontext/Output aus den Routen (Szenario: 1M / 64000 auf der Anthropic-Route).
    assert_eq!(m["max_input_tokens"], json!(1_000_000));
    assert_eq!(m["max_tokens"], json!(64000));
    let caps = &m["capabilities"];
    // Thinking-Typen aus translate::an_caps(claude-sonnet-4-5-20250929): enabled+disabled (4.5, <4.6).
    let th = &caps["thinking"]["types"];
    assert_eq!(th["enabled"]["supported"], json!(true), "{caps}");
    assert_eq!(th["disabled"]["supported"], json!(true), "{caps}");
    assert_eq!(th["adaptive"]["supported"], json!(false), "{caps}");
    assert_eq!(caps["thinking"]["supported"], json!(true), "{caps}");
    // Effort: 4.5 kennt keine Efforts (leere Liste) → supported false, keine falschen Stufen.
    assert_eq!(caps["effort"]["supported"], json!(false), "{caps}");
    // Structured Outputs nur, wo der Router es wirklich kann (supported_params des Modells).
    // Das Szenario-Modell fuehrt keine params → Feld fehlt statt erfinden.
    assert!(caps.get("structured_outputs").is_none(), "unbekannt = Feld weglassen: {caps}");
    // Server-Tools nur, wo der Router die Gebühr zählt (core::fees::family): die Szenario-Route ist Anthropic
    // direkt (Anbieter „anthropic“) → Web-Suche und Code-Execution verfügbar, Web-Fetch ohne Gebühr ebenso.
    let st = &caps["server_tools"];
    assert_eq!(st["web_search"]["supported"], json!(true), "{caps}");
    assert_eq!(st["code_execution"]["supported"], json!(true), "{caps}");
    assert_eq!(st["web_fetch"]["supported"], json!(true), "{caps}");
    assert_eq!(caps["context_management"]["compact_20260112"]["supported"], json!(true), "{caps}");
    // Batch waere nur mit Batch-Route wahr; die Szenario-Routen haben keine Batch-API → false oder fehlend.
    let b = caps.get("batch").and_then(|v| v.get("supported")).and_then(Value::as_bool);
    assert_ne!(b, Some(true), "batch nur mit Batch-Route: {caps}");
}

#[tokio::test]
async fn test_model_single_get_both_formats() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, _kid, raw) = rtm_user("single", "");
    // Anthropic-Form: Objekt direkt (kein data-Array).
    let (s, j) = get_an(&app, "/v1/models/anthropic/claude-sonnet-4.5", &raw).await;
    assert_eq!(s, 200, "{j}");
    assert_eq!(j["id"], "anthropic/claude-sonnet-4.5");
    assert_eq!(j["type"], "model");
    assert!(j["capabilities"].is_object(), "{j}");
    assert_eq!(j["max_input_tokens"], json!(1_000_000));
    assert_eq!(j["max_tokens"], json!(64000));
    // OpenAI-Form (ohne anthropic-version): einzelnes Objekt mit pricing-Block.
    let r = app.client.get(app.url("/v1/models/openai/gpt-x")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let j2: Value = r.json().await.unwrap();
    assert_eq!(j2["id"], "openai/gpt-x");
    assert!(j2["pricing"].is_object(), "{j2}");
    // Unbekanntes Modell → 404.
    let (s3, j3) = get_an(&app, "/v1/models/nix/gibtsnicht", &raw).await;
    assert_eq!(s3, 404, "{j3}");
}

#[tokio::test]
async fn test_models_filtered_by_rule_and_geo_single() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    // Regel: Modell sperren → Liste + Einzelabruf ohne das Modell.
    let (_uid, _kid, raw) = rtm_user("filt", "[\"openai/gpt-x\"]");
    let (s, j) = get_an(&app, "/v1/models", &raw).await;
    assert_eq!(s, 200);
    let ids: Vec<String> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids.iter().any(|i| i == "openai/gpt-x"), "{ids:?}");
    let (s2, _j2) = get_an(&app, "/v1/models/openai/gpt-x", &raw).await;
    assert_eq!(s2, 404, "gesperrtes Modell im Einzelabruf");
    // Pflicht: Nutzer nur EU, Modell nur global → weder Liste noch Einzelabruf.
    let eu = provider("rtm-eu", "openai", "http://127.0.0.1:1/oa/v1", "sk-eu");
    let gl = provider("rtm-gl", "openai", "http://127.0.0.1:1/oa/v1", "sk-gl");
    db::ex("UPDATE providers SET region='eu', geo='eu' WHERE id=?", &[&eu]);
    db::ex("UPDATE providers SET region='us', geo='us' WHERE id=?", &[&gl]);
    let mid = model("rtm/geo-only", "GeoOnly", "rtm");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id IN (?,?)", &[&mid, &eu, &gl]);
    route(mid, gl, "geo-up", 0.1, 0.2);
    db::ex("UPDATE users SET required_geo='eu', blocked_models=NULL WHERE email='rtm-filt@example.org'", &[]);
    llmrouter::proxy::models::invalidate();
    llmrouter::pages::cache::invalidate();
    let (s3, j3) = get_an(&app, "/v1/models/rtm/geo-only", &raw).await;
    assert_eq!(s3, 404, "ohne passende Route kein Einzelabruf: {j3}");
    let (s4, j4) = get_an(&app, "/v1/models", &raw).await;
    assert_eq!(s4, 200);
    let ids4: Vec<String> = j4["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids4.iter().any(|i| i == "rtm/geo-only"), "{ids4:?}");
    let _ = sc;
}

// --- Katalog-/Playground-Filter bei Pflicht ------------------------------------------------------------------------

fn geo_fixture() -> (i64, i64, i64) {
    let eu = provider("rtm-cat-eu", "openai", "http://127.0.0.1:1/oa/v1", "sk-eu");
    let gl = provider("rtm-cat-gl", "openai", "http://127.0.0.1:1/oa/v1", "sk-gl");
    db::ex("UPDATE providers SET region='eu-central-1', geo='eu' WHERE id=?", &[&eu]);
    db::ex("UPDATE providers SET region='us-east-1', geo='us' WHERE id=?", &[&gl]);
    let mid = model("rtm/catmod", "CatMod", "rtm");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id IN (?,?)", &[&mid, &eu, &gl]);
    route(mid, eu, "cat-up", 3.0, 15.0);
    route(mid, gl, "cat-up", 0.1, 0.2);
    // Zweites Modell nur global.
    let mid2 = model("rtm/globonly", "GlobOnly", "rtm");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid2]);
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id=?", &[&mid2, &gl]);
    route(mid2, gl, "glob-up", 0.1, 0.2);
    llmrouter::pages::cache::invalidate();
    llmrouter::proxy::models::invalidate();
    (eu, gl, mid)
}

#[tokio::test]
async fn test_catalog_filtered_by_geo_duty() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    geo_fixture();
    let (uid, _kid, _raw) = rtm_user("cat", "");
    db::ex("UPDATE users SET required_geo='eu' WHERE id=?", &[&uid]);
    let urow = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
    let cat = llmrouter::pages::cache::catalog_for(Some(&urow));
    let slugs: Vec<String> = cat.rows.iter().map(|r| r.str("slug").to_string()).collect();
    assert!(slugs.iter().any(|s| s == "rtm/catmod"), "mit EU-Route sichtbar: {slugs:?}");
    assert!(!slugs.iter().any(|s| s == "rtm/globonly"), "nur-global bei Pflicht eu weg: {slugs:?}");
    // Gemeinsame Routen nur noch EU (billige US-Route fliegt raus).
    let mid = db::q1("SELECT id FROM models WHERE slug='rtm/catmod'", &[]).unwrap().i64("id");
    let rs = cat.routes.get(&mid).cloned().unwrap_or_default();
    assert!(!rs.is_empty() && rs.iter().all(|r| r.pname == "rtm-cat-eu"), "Routen gefiltert: {:?}", rs.iter().map(|r| r.pname.clone()).collect::<Vec<_>>());
    // Ohne Pflicht bleiben beide Modelle sichtbar (Cache-Schluessel je Nutzer).
    let (uid2, _k2, _r2) = rtm_user("catfrei", "");
    let u2 = db::q1("SELECT * FROM users WHERE id=?", &[&uid2]).expect("user2");
    let cat2 = llmrouter::pages::cache::catalog_for(Some(&u2));
    let slugs2: Vec<String> = cat2.rows.iter().map(|r| r.str("slug").to_string()).collect();
    assert!(slugs2.iter().any(|s| s == "rtm/globonly"), "ohne Pflicht alles sichtbar: {slugs2:?}");
    let _ = app;
}

#[tokio::test]
async fn test_chat_page_eu_host_filtered() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    geo_fixture();
    db::ex("DELETE FROM endpoints", &[]);
    db::ex("INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at) VALUES('eu','EU','eu.rtm.example.org','eu',1,1,0,0,0)", &[]);
    llmrouter::core::endpoints::invalidate();
    let c = app.new_client(false);
    // Nutzer direkt anlegen (erster Signup waere Admin) + Login.
    rtm_user("host", "");
    let _ = c.post(app.url("/login")).form(&[("email", "rtm-host@example.org"), ("password", PW)]).send().await.unwrap();
    let resp = c.get(app.url("/chat")).header("Host", "eu.rtm.example.org").send().await.unwrap();
    let st = resp.status().as_u16();
    let html = resp.text().await.unwrap();
    assert_eq!(st, 200, "Chat-Seite laedt: {}", &html[..html.len().min(300)]);
    assert!(html.contains("rtm/catmod"), "EU-Host zeigt catmod");
    assert!(!html.contains("rtm/globonly"), "EU-Host ohne globales Modell");
    db::ex("DELETE FROM endpoints", &[]);
    llmrouter::core::endpoints::invalidate();
    llmrouter::pages::cache::invalidate();
}

// --- Batch-Re-Check (OpenRouter) -----------------------------------------------------------------------------------

#[tokio::test]
async fn test_submit_or_recheck_geo() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    // OpenRouter-Provider + via-Route mit or_batch.
    let orp = provider("rtm-or", "openrouter", "https://openrouter.ai/api/v1", "sk-or");
    let mid = model("rtm/orbatch", "OrBatch", "rtm");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    let rid = route(mid, orp, "orb-up@vendorx", 1.0, 2.0);
    db::ex("UPDATE routes SET or_batch=? WHERE id=?", &[&json!({"in":0.5,"out":1.0}).to_string(), &rid]);
    // Batch + Item wie die Einreichung sie findet.
    let (uid, kid, _raw) = rtm_user("orcheck", "");
    let bid = format!("batch_rtm_{kid}");
    db::ex("DELETE FROM batch_items WHERE batch_id=?", &[&bid]);
    db::ex("DELETE FROM batches WHERE id=?", &[&bid]);
    db::ex(
        "INSERT INTO batches(id,user_id,key_id,api,endpoint,status,total,created_at) VALUES(?,?,?,?,?,'collecting',1,?)",
        &[&bid, &uid, &kid, &"openai", &"/v1/chat/completions", &db::now()],
    );
    let body = json!({"model":"rtm/orbatch","messages":[{"role":"user","content":"hi"}],"max_tokens":5});
    let iid = db::ex(
        "INSERT INTO batch_items(batch_id,custom_id,model,route_id,request,status,updated_at) VALUES(?,?,?,?,?,'pending',?)",
        &[&bid, &"r1", &"rtm/orbatch", &rid, &body.to_string(), &db::now()],
    );
    let brow = db::q1("SELECT * FROM batches WHERE id=?", &[&bid]).expect("batch");
    let item = db::q1("SELECT * FROM batch_items WHERE id=?", &[&iid]).expect("item");
    let st = app.state.clone();
    // Ohne Pflicht wuerde eingereicht (Upstream unerreichbar → lokaler Fallback). Mit Pflicht us
    // darf die gespeicherte globale Route gar nicht erst raus: Item wird errored, kein Upstream-Versuch.
    db::ex("UPDATE users SET required_geo='us' WHERE id=?", &[&uid]);
    db::ex("UPDATE providers SET region='global', geo='global' WHERE id=?", &[&orp]);
    db::ex("UPDATE routes SET geo='global' WHERE id=?", &[&rid]);
    llmrouter::batch::submit_or::submit_openrouter(&st, &brow, rid, &[item]).await;
    let after = db::q1("SELECT status, result FROM batch_items WHERE id=?", &[&iid]).expect("item danach");
    assert_eq!(after.str("status"), "errored", "Pflicht us + globale Route → errored statt Einreichung");
    assert!(after.opt_str("result").unwrap_or("").contains("Datenresidenz"), "klare Meldung: {:?}", after.opt_str("result"));
}

// --- Bedrock-Checkbox ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn test_bedrock_import_global_checkbox() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let pid = provider("rtm-bedrock", "bedrock", "https://bedrock-runtime.eu-central-1.amazonaws.com", "key123");
    db::ex("UPDATE providers SET extra_headers=? WHERE id=?", &[&json!({"X-Test":"1"}).to_string(), &pid]);
    // Admin-Client ueber echten Login (erster Signup = Admin).
    let c = app.new_client(false);
    let adm_email = "rtm-admin@example.org";
    if db::q1("SELECT id FROM users WHERE email=?", &[&adm_email]).is_none() {
        if db::q1("SELECT id FROM users", &[]).is_none() {
            c.post(app.url("/signup")).form(&[("email", adm_email), ("password", PW), ("password2", PW)]).send().await.unwrap();
        } else {
            db::ex(
                "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,'admin',1,1,?)",
                &[&adm_email, &security::hash_password(PW), &db::now()],
            );
        }
    }
    let _ = c.post(app.url("/login")).form(&[("email", adm_email), ("password", PW)]).send().await.unwrap();
    let page = c.get(app.url("/admin/providers")).send().await.unwrap().text().await.unwrap();
    assert!(page.contains("Globale Profile importieren"), "Checkbox-Text auf der Seite");
    assert!(page.contains("weltweit"), "Hinweistext weltweit");
    let t = TestApp::csrf_of(&page).expect("csrf");
    let prow = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]).expect("provider");
    let form: Vec<(&str, String)> = vec![
        ("csrf", t.clone()),
        ("id", pid.to_string()),
        ("name", prow.str("name").to_string()),
        ("label", prow.str("label").to_string()),
        ("type", "bedrock".into()),
        ("base_url", prow.str("base_url").to_string()),
        ("api_key", String::new()),
        ("extra_headers", json!({"X-Test":"1"}).to_string()),
        ("token_field", "max_tokens".into()),
        ("batch_api", "local".into()),
        ("batch_factor", "1".into()),
        ("time_pricing", String::new()),
        ("stream_usage", "1".into()),
        ("enabled", "1".into()),
        ("import_global", "1".into()),
    ];
    let refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = c.post(app.url("/admin/providers")).form(&refs).send().await.unwrap();
    assert!(r.status().as_u16() == 302 || r.status().as_u16() == 303, "speichern: {}", r.status());
    let _ = r.text().await;
    let saved = db::q1("SELECT extra_headers FROM providers WHERE id=?", &[&pid]).expect("saved");
    let eh: Value = serde_json::from_str(saved.opt_str("extra_headers").unwrap_or("{}")).unwrap_or(Value::Null);
    assert_eq!(eh["x-lr-import-global"], json!("1"), "Option gesetzt: {eh}");
    assert_eq!(eh["X-Test"], json!("1"), "andere Header bleiben: {eh}");
    assert!(llmrouter::bedrock::import_global(saved.opt_str("extra_headers")), "import_global() sieht die Option");
    // Ohne Checkbox abhaken → Option entfernt, andere Header bleiben.
    let refs2: Vec<(&str, &str)> = form.iter().filter(|(k, _)| *k != "import_global").map(|(k, v)| (*k, v.as_str())).collect();
    let r2 = c.post(app.url("/admin/providers")).form(&refs2).send().await.unwrap();
    assert!(r2.status().as_u16() == 302 || r2.status().as_u16() == 303, "speichern 2: {}", r2.status());
    let _ = r2.text().await;
    let saved2 = db::q1("SELECT extra_headers FROM providers WHERE id=?", &[&pid]).expect("saved2");
    let eh2: Value = serde_json::from_str(saved2.opt_str("extra_headers").unwrap_or("{}")).unwrap_or(Value::Null);
    assert!(eh2.get("x-lr-import-global").is_none(), "Option entfernt: {eh2}");
    assert_eq!(eh2["X-Test"], json!("1"));
}

// --- fix-rt: K1 Minuten ueber mehrere Ticks / Kandidat 1 LIKE / H6 offene Antworten ---

/// Neben dem Key-Limit beenden auch Monatslimit und Sub-Key-Limit eine Minuten-Sitzung.
#[tokio::test]
async fn test_minute_session_stops_at_account_and_subkey_limit() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    let pid = rtm_provider("rtm-limits", &format!("http://127.0.0.1:{port}/v1"));
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    let (uid, _kid, raw) = user_key("rtm-limits@example.org");
    let r = reqwest::Client::new().post(app.url("/v1/keys/ephemeral")).bearer_auth(&raw).json(&json!({"max_cost": 0.001})).send().await.unwrap();
    let sub = r.json::<Value>().await.unwrap()["key"].as_str().unwrap().to_string();
    for (key, month) in [(&sub, 0.0), (&raw, 0.004)] {
        db::ex("UPDATE users SET monthly_cost_limit=? WHERE id=?", &[&month, &uid]);
        let old = RECHECK_S.swap(1, Ordering::Relaxed);
        let mut ws = connect_ws(&app, key, "openai/gpt-live-1.1").await;
        let ev0 = recv_json(&mut ws).await;
        RECHECK_S.store(old, Ordering::Relaxed);
        assert_eq!(ev0["type"], "session.started", "{ev0}");
        let ev = recv_json(&mut ws).await;
        assert_eq!(ev["error"]["code"], "limit_exceeded", "{ev}");
        drop(ws);
        wait_no_conn(uid).await;
    }
}

#[tokio::test]
async fn test_minute_ticks_book_full_session() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    RECV.lock().unwrap().clear();
    PATHS.lock().unwrap().clear();
    let pid = rtm_provider("rtm-k1", &format!("http://127.0.0.1:{port}/v1"));
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    let (uid, kid, raw) = user_key("rtm-k1@example.org");
    let before = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=?", &[&kid]).len() as i64;
    let old = RECHECK_S.swap(1, Ordering::Relaxed);
    let mut ws = connect_ws(&app, &raw, "openai/gpt-live-1.1").await;
    let ev0 = recv_json(&mut ws).await;
    RECHECK_S.store(old, Ordering::Relaxed);
    assert_eq!(ev0["type"], "session.started");
    tokio::time::sleep(Duration::from_millis(3400)).await;
    let _ = ws.close(None).await;
    drop(ws);
    let rows = wait_usage(kid, before).await;
    let total: f64 = rows[before as usize..].iter().map(|r| r.f64("cost")).sum();
    let active: i64 = rows[before as usize..].iter().map(|r| r.i64("prompt_tokens")).sum();
    assert!(active >= 3, "mindestens 3 Aktiv-Sekunden ueber Ticks gebucht (Delta-Buchung): aktiv={active} rows={}", rows.len());
    let want = active as f64 * 0.05 / 60.0;
    assert!((total - want).abs() < 1e-6, "Summe {total} != aktive Sekunden {active} * Satz ({want})");
    wait_no_conn(uid).await;
}

#[tokio::test]
async fn test_find_model_escapes_like_wildcards() {
    let _g = serial().await;
    let _sc = scenario().await;
    let pid = rtm_provider("rtm-like", "http://127.0.0.1:9/v1");
    rtm_model("openai/gpt-live-1.1", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    rtm_model("openai/other-model", "other-model", pid, &json!({"per_minute":0.034}));
    let u = db::q1("SELECT * FROM users WHERE email='rtm-like@example.org'", &[]).unwrap_or_else(|| {
        let id = db::ex("INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&"rtm-like@example.org", &security::hash_password(PW), &"user", &db::now()]);
        db::q1("SELECT * FROM users WHERE id=?", &[&id]).unwrap()
    });
    assert!(find_model("%", &u).is_none(), "'%' darf kein Modell finden");
    let m = find_model("gpt-live-1_1", &u);
    assert!(m.is_none(), "'_' darf nicht als Wildcard wirken: {m:?}");
    let m = find_model("gpt-live-1.1", &u).expect("Kurzname findet Modell");
    assert_eq!(m.str("slug"), "openai/gpt-live-1.1");
}

#[tokio::test]
async fn test_open_response_without_done_estimated_not_zero() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    RECV.lock().unwrap().clear();
    PATHS.lock().unwrap().clear();
    let pid = rtm_provider("rtm-h6", &format!("http://127.0.0.1:{port}/v1"));
    rtm_model("openai/gpt-realtime-2.1", "gpt-realtime-2.1", pid, &json!({
        "text_in":4,"text_cached_in":0.4,"text_out":24,"audio_in":32,"audio_cached_in":0.4,"audio_out":64,"image_in":5}));
    let (uid, kid, raw) = user_key("rtm-h6@example.org");
    let before = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=?", &[&kid]).len() as i64;
    let mut ws = connect_ws(&app, &raw, "openai/gpt-realtime-2.1").await;
    ws.send(Message::Text(json!({"type":"response.create"}).to_string().into())).await.expect("send");
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _ = ws.close(None).await;
    drop(ws);
    let mut found: Option<llmrouter::db::Row> = None;
    for _ in 0..140 {
        let rows = db::q("SELECT * FROM usage WHERE api_format='realtime' AND key_id=? ORDER BY id", &[&kid]);
        if let Some(r) = rows.iter().find(|r| r.i64("id") > before && r.f64("cost") > 0.0) {
            found = Some(r.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let r = found.expect("offene Antwort muss mit Schaetzung > 0 gebucht werden (nie 0 $)");
    assert!(r.f64("cost") > 0.0, "Kosten {}", r.f64("cost"));
    wait_no_conn(uid).await;
}

/// Nur die angenommene Verbindung zählt auf das Kontingent eines Sub-Keys, auch bei mehreren Anbietern.
#[tokio::test]
async fn test_realtime_subkey_quota_counts_accepted_connections_once() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let port = start_ws_server().await;
    let pid = rtm_provider("rtm-quota", &format!("http://127.0.0.1:{port}/v1"));
    rtm_model("openai/gpt-live-quota", "gpt-live-1.1", pid, &json!({"per_active_minute":0.05,"per_standby_minute":0.02}));
    let (uid, _kid, raw) = user_key("rtm-quota@example.org");
    let r = reqwest::Client::new().post(app.url("/v1/keys/ephemeral")).bearer_auth(&raw).json(&json!({"max_requests": 5, "max_cost": 5.0})).send().await.unwrap();
    let eph: Value = r.json().await.unwrap();
    let key = eph["key"].as_str().unwrap();
    let used = || db::q1("SELECT used_requests n FROM ephemeral_keys WHERE id=?", &[&eph["id"].as_i64()]).map(|r| r.i64("n")).unwrap();
    // Abgelehnt: Policy (Pflichtparameter) und Verbindungslimit
    let rule = db::ex("INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES('rtm-quota', 'model == \"openai/gpt-live-quota\"', 'deny', 1, 1, ?)", &[&db::now()]);
    let mut ws = connect_ws(&app, key, "openai/gpt-live-quota").await;
    assert_eq!(recv_json(&mut ws).await["type"], "error");
    db::ex("DELETE FROM cel_rules WHERE id=?", &[&rule]);
    CONN.lock().unwrap().insert(uid, 1000);
    let mut ws = connect_ws(&app, key, "openai/gpt-live-quota").await;
    assert_eq!(recv_json(&mut ws).await["type"], "error");
    CONN.lock().unwrap().remove(&uid);
    assert_eq!(used(), 0, "abgelehnte Verbindungen zählen nicht");
    let mut ws = connect_ws(&app, key, "openai/gpt-live-quota").await;
    assert_eq!(recv_json(&mut ws).await["type"], "session.started");
    assert_eq!(used(), 1);
    let _ = ws.close(None).await;
    drop(ws);
    wait_no_conn(uid).await;
}
