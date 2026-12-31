//! Tests für den gebündelten MCP-Endpunkt `/mcp` (mcpx): Katalog, Suche, Regeln,
//! Freigaben und Abrechnung je Werkzeug – gegen zustandsbehaftete Fakes auf 127.0.0.1.
mod common;

use std::sync::Mutex as StdMutex;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use common::{FakeUpstream, TestApp};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::mcpx::{approval, billing, catalog, rules};
use llmrouter::security;
use serde_json::{Value, json};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static CALLS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
fn calls() -> usize {
    CALLS.lock().unwrap().len()
}
fn note_call(tool: &str) {
    CALLS.lock().unwrap().push(tool.to_string());
}

fn mkuser(email: &str, role: &str) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return r.i64("id");
    }
    db::ex(
        "INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at) VALUES(?,?,?,?,1,1,?)",
        &[&email, &security::hash_password(common::PW), &email.split('@').next().unwrap_or(""), &role, &db::now()],
    )
}

fn mkkey(uid: i64, mgmt: bool) -> (i64, String) {
    let raw = security::new_api_key();
    let prefix = format!("{}…{}", raw.chars().take(13).collect::<String>(), &raw[raw.len() - 4..]);
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) VALUES(?,?,?,?,1,?,?)",
        &[&uid, &"t", &prefix, &security::hash_key(&raw), &db::now(), &i64::from(mgmt)],
    );
    (kid, raw)
}

fn login_cookie(app: &mut TestApp, email: &str) {
    let row = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE email=?", &[&email]).expect("Nutzer");
    let tok = security::make_session(row.i64("id"), row.str("pw_hash"), row.i64("session_epoch"));
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(reqwest::header::COOKIE, format!("{}={tok}", llmrouter::ui::COOKIE).parse().expect("Cookie"));
    app.client = reqwest::Client::builder().default_headers(h).no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("client");
}

/// Fake-MCP-Server: kennt nur seine eigenen IDs, sonst 404. Zählt Aufrufe.
async fn fake_mcp(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw: Bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let method = parts.method.as_str().to_string();
    if method == "GET" {
        let line = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n\n".to_string();
        return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from(line)).unwrap();
    }
    if method == "DELETE" {
        return StatusCode::OK.into_response();
    }
    let m = v["method"].as_str().unwrap_or("");
    let id = v["id"].clone();
    let reply = |result: Value| axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    match m {
        "initialize" => reply(json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}, "resources": {}, "prompts": {}}, "serverInfo": {"name": "fake", "version": "1"}})),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => reply(json!({"tools": [
            {"name": "search_code", "description": "Search the code", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}},
            {"name": "rm_file", "description": "Delete a file", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": true}},
            {"name": "echo", "description": "Echo text", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
        ]})),
        "resources/list" => reply(json!({"resources": [{"uri": "doc://readme", "name": "readme"}]})),
        "resources/templates/list" => reply(json!({"resourceTemplates": [{"uriTemplate": "doc://{id}", "name": "doc"}]})),
        "resources/read" => reply(json!({"contents": [{"uri": "doc://readme", "text": "Hallo"}]})),
        "prompts/list" => reply(json!({"prompts": [{"name": "greet"}]})),
        "prompts/get" => reply(json!({"description": "g", "messages": []})),
        "tools/call" => {
            let name = v["params"]["name"].as_str().unwrap_or("");
            note_call(name);
            let args = v["params"]["arguments"].clone();
            match name {
                "echo" => {
                    let t = args["text"].as_str().unwrap_or("");
                    if t.contains("__sse__") {
                        let body = format!("event: message\ndata: {}\n\n", json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": t.trim_end_matches("__sse__")}]}}));
                        return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from(body)).unwrap();
                    }
                    if t.contains("fehler") {
                        reply(json!({"content": [{"type": "text", "text": "kaputt"}], "isError": true}))
                    } else {
                        reply(json!({"content": [{"type": "text", "text": t}]}))
                    }
                }
                "rm_file" => reply(json!({"content": [{"type": "text", "text": "gelöscht"}]})),
                "search_code" => reply(json!({"content": [{"type": "text", "text": "3 Treffer"}], "structuredContent": {"cost_usd": 0.004}})),
                _ => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "unbekannt"}))).into_response(),
            }
        }
        _ => reply(json!({})),
    }
}

fn fake_router() -> Router {
    Router::new().route("/mcpup", any(fake_mcp))
}

/// Wie `rpc`, aber mit Sitzungs-ID (Header `mcp-session-id`).
async fn rpc_sess(app: &TestApp, key: &str, payload: &Value, sid: Option<&str>) -> (u16, Value, Option<String>) {
    let mut req = app.new_client(false).post(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("content-type", "application/json").header("accept", "application/json, text/event-stream");
    if let Some(s) = sid {
        req = req.header("mcp-session-id", s);
    }
    let r = req.body(payload.to_string()).send().await.expect("POST /mcp");
    let st = r.status().as_u16();
    let new_sid = r.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v, new_sid)
}

static SESSIONS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, String>>> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

async fn ensure_sid(app: &TestApp, key: &str) -> String {
    if let Some(s) = SESSIONS.lock().unwrap().get(key) {
        return s.clone();
    }
    let (_st, _v, sid) = rpc_sess(app, key, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}), None).await;
    let sid = sid.unwrap_or_default();
    if !sid.is_empty() {
        SESSIONS.lock().unwrap().insert(key.to_string(), sid.clone());
    }
    sid
}

async fn rpc(app: &TestApp, key: &str, payload: &Value) -> (u16, Value) {
    let mut req = app.new_client(false).post(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("content-type", "application/json").header("accept", "application/json, text/event-stream");
    let is_init = payload.get("method").and_then(Value::as_str) == Some("initialize");
    if !is_init && payload.get("id").is_some() {
        let sid = ensure_sid(app, key).await;
        if !sid.is_empty() {
            req = req.header("mcp-session-id", sid);
        }
    }
    let r = req.body(payload.to_string())
        .send()
        .await
        .expect("POST /mcp");
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v)
}

async fn setup() -> (TestApp, FakeUpstream, i64, i64, String, String) {
    unsafe { std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1"); }
    let app = TestApp::spawn().await;
    let fake = FakeUpstream::spawn(fake_router()).await;
    let up = fake.base.clone();
    db::ex("DELETE FROM mcp_servers WHERE name IN ('fxa','fxb')", &[]);
    let admin = mkuser("mcpx-admin@example.org", "admin");
    let user = mkuser("mcpx-user@example.org", "user");
    let other = mkuser("mcpx-other@example.org", "user");
    let (_ka, key_a) = mkkey(user, false);
    let (_ko, key_o) = mkkey(other, false);
    db::ex("DELETE FROM mcp_approvals WHERE tool='rm_file'", &[]);
    db::ex(
        "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,auth_header_enc,approval_suggest,created_at) VALUES('fxa','Fake A',?,1,1,?,'admin',?)",
        &[&format!("{up}/mcpup"), &security::encrypt("Authorization: Bearer ***"), &db::now()],
    );
    db::ex(
        "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,auth_header_enc,created_at) VALUES('fxb','Fake B',?,1,0,?,?)",
        &[&format!("{up}/mcpup"), &security::encrypt("Authorization: Bearer ***"), &db::now()],
    );
    // Preise: echo kostenlos, search_code gemeldet (Obergrenze 0.01), rm_file Fixpreis.
    let srv_a = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    db::ex("DELETE FROM mcp_tool_rules WHERE srv_id=?", &[&srv_a]);
    db::ex("DELETE FROM mcp_prices WHERE srv_id=?", &[&srv_a]);
    billing::set_price(srv_a, "echo", "free", 0.0, "");
    billing::set_price(srv_a, "search_code", "reported", 0.01, "/structuredContent/cost_usd");
    billing::set_price(srv_a, "rm_file", "fixed", 0.02, "");
    let _ = (admin, other, key_o.clone());
    (app, fake, user, other, key_a, key_o)
}

#[tokio::test]
async fn bundle_lists_searches_and_calls() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, _other, key, _ko) = setup().await;
    

    // initialize + ping
    let (st, v, sid) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}), None).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    let sid = sid.expect("Sitzungs-ID vom initialize");
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}), Some(&sid)).await;
    assert_eq!((st, v["result"].clone()), (200, json!({})));
    // Benachrichtigung → 202
    let (st, _v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).await;
    assert_eq!(st, 202);
    // Fremde Sitzung → 404 (Fix-Punkt 16)
    let (st, _v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 99, "method": "ping"}), Some("sess_fremd")).await;
    assert_eq!(st, 404);
    // Ohne Sitzung und ohne initialize → 404 (über rpc_sess ohne Header, nicht über den Auto-Helfer)
    let (st, _v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 98, "method": "ping"}), None).await;
    assert_eq!(st, 404);

    // Listen: nur freigegebene Server (fxb ist nicht für den Nutzer)
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}), Some(&sid)).await;
    assert_eq!(st, 200);
    let names: Vec<String> = v["result"]["tools"].as_array().expect("tools").iter().filter_map(|t| t["name"].as_str().map(str::to_string)).collect();
    // fxb ist allow_all=0 → für den Nutzer nicht sichtbar (außer Admin).
    assert!(names.contains(&"fxa__echo".to_string()), "{names:?}");
    assert!(names.contains(&"fxa__search_code".to_string()));
    assert!(!names.iter().any(|n| n.starts_with("fxb__")), "{names:?}");

    // Meta-Modus per Header: Suche statt Liste
    let r = app.new_client(false).post(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("x-lr-mcp-meta", "1").header("mcp-session-id", &sid).header("content-type", "application/json").json(&json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})).send().await.expect("meta");
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    let mnames: Vec<String> = v["result"]["tools"].as_array().expect("meta").iter().filter_map(|t| t["name"].as_str().map(str::to_string)).collect();
    assert!(mnames.contains(&"search_tools".to_string()) && mnames.len() <= 4, "{mnames:?}");

    // search_tools / describe_tool / call_tool
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "search_tools", "arguments": {"query": "search code"}}}), Some(&sid)).await;
    assert_eq!(st, 200);
    assert!(v["result"]["structuredContent"]["tools"][0]["name"].as_str().unwrap_or("").contains("search_code"), "{v}");
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "describe_tool", "arguments": {"name": "fxa__echo"}}}), Some(&sid)).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["structuredContent"]["name"], "echo");
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "fxa__echo", "arguments": {"text": "hi"}}}), Some(&sid)).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["content"][0]["text"], "hi");

    // Ressourcen mit Präfix
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 8, "method": "resources/list"}), Some(&sid)).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["resources"][0]["uri"], "fxa/doc://readme");
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": {"uri": "fxa/doc://readme"}}), Some(&sid)).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["contents"][0]["text"], "Hallo");

    // Unbekanntes Werkzeug → JSON-RPC-Fehler (HTTP 200 mit error, wie der Durchreicher).
    let (st, v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "nope__echo", "arguments": {"text": "x"}}}), Some(&sid)).await;
    assert_eq!(st, 200, "{v}");
    assert!(v.get("error").is_some(), "{v}");
    // Falscher Key → 401
    let (st, _v) = rpc(&app, "test-falsch", &json!({"jsonrpc": "2.0", "id": 11, "method": "ping"})).await;
    assert_eq!(st, 401);
}

#[tokio::test]
async fn billing_only_on_success() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, _other, key, _ko) = setup().await;
    let before = db::q1("SELECT COUNT(*) n FROM usage WHERE user_id=? AND model LIKE 'mcp/%'", &[&user]).map(|r| r.i64("n")).unwrap_or(0);

    // Gemeldeter Preis: 0.004 aus dem Ergebnis
    let (st, _v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fxa__search_code", "arguments": {"q": "x"}}})).await;
    assert_eq!(st, 200);
    let row = db::q1("SELECT cost, model FROM usage WHERE user_id=? AND model='mcp/fxa/search_code' ORDER BY id DESC LIMIT 1", &[&user]).expect("usage");
    assert!((row.f64("cost") - 0.004).abs() < 1e-9, "cost {}", row.f64("cost"));

    // Werkzeug-Fehler kostet nichts (isError kommt als Ergebnis, nicht als Erfolg verbucht)
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fxa__echo", "arguments": {"text": "fehler"}}})).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["isError"], true);
    // echo ist kostenlos konfiguriert – auch ein Erfolg würde 0 kosten; der Fehler darf gar keine Zeile schreiben.
    let n_echo = db::q1("SELECT COUNT(*) n FROM usage WHERE user_id=? AND model='mcp/fxa/echo' AND cost>0", &[&user]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n_echo, 0, "Fehler darf nichts kosten");

    // Unbekannter Preis: fxa hat Regeln, aber keine für ein fremdes Werkzeug → ablehnen, kein Aufruf.
    let srv_a = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    let _ = srv_a;
    let calls_before = calls();
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fxa__unbekannt", "arguments": {}}})).await;
    assert_eq!(calls(), calls_before, "ohne Preis kein Upstream-Aufruf");
    assert!(v.get("error").is_some() || v["result"]["isError"] == true, "st {st} {v}");

    let after = db::q1("SELECT COUNT(*) n FROM usage WHERE user_id=? AND model LIKE 'mcp/%'", &[&user]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(after, before + 1);
}

#[tokio::test]
async fn approval_flow_and_rules() {
    let _g = LOCK.lock().await;
    let (mut app, _fake, user, other, key, _ko) = setup().await;
    let srv_a = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");

    // Server auf „auch Vorschläge“ stellen: rm_file trägt destructiveHint → Freigabe nötig
    db::ex("UPDATE mcp_servers SET approval_suggest='suggested' WHERE id=?", &[&srv_a]);
    // (danach wieder zurück auf Admin-Verhalten, s. u.)
    let calls_before = calls();
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fxa__rm_file", "arguments": {"path": "a.txt"}}})).await;
    assert_eq!(st, 200);
    assert_eq!(calls(), calls_before);
    let approval_id = v["result"]["approval_id"].as_str().expect("approval_id").to_string();
    let stored = db::q1("SELECT args_hash, args_enc FROM mcp_approvals WHERE id=?", &[&approval_id]).expect("Freigabe");
    assert_eq!(stored.str("args_hash").len(), 64);
    assert!(!stored.str("args_enc").is_empty(), "Argumente verschlüsselt gespeichert (Fix 2)");

    // Fremder Nutzer kann nicht entscheiden
    login_cookie(&mut app, "mcpx-other@example.org");
    assert!(!approval::decide(&approval_id, other, true));

    // Mensch gibt frei (Nutzer-Sitzung)
    login_cookie(&mut app, "mcpx-user@example.org");
    let page = app.get_text("/settings/mcp/approvals").await;
    assert!(page.contains(&approval_id) || page.contains("rm_file"), "{page}");
    let csrf = TestApp::csrf_of(&page).unwrap_or_default();
    let r = app.post_form(&format!("/settings/mcp/approvals/{approval_id}"), &[("csrf", &csrf), ("decision", "allow")]).await;
    assert_eq!(r.status().as_u16(), 303);

    // Jetzt mit approval_id (params._lr_approval) ausführen – einmalig
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fxa__rm_file", "arguments": {"path": "a.txt"}, "_lr_approval": approval_id}})).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["content"][0]["text"], "gelöscht");
    assert_eq!(calls(), calls_before + 1);
    // Zweites Einlösen derselben Freigabe schlägt fehl (neue Freigabe statt Aufruf)
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fxa__rm_file", "arguments": {"path": "a.txt"}, "_lr_approval": approval_id}})).await;
    assert_eq!(st, 200);
    assert!(v["result"]["approval_id"].as_str().is_some_and(|x| x != approval_id), "{v}");
    // Andere Argumente → Hash passt nicht
    let (_id2, _h2) = (v["result"]["approval_id"].as_str().unwrap_or("").to_string(), String::new());
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "fxa__rm_file", "arguments": {"path": "ANDERE.txt"}, "_lr_approval": approval_id}})).await;
    assert_eq!(st, 200);
    assert!(v["result"]["approval_id"].is_string(), "{v}");

    db::ex("UPDATE mcp_servers SET approval_suggest='admin' WHERE id=?", &[&srv_a]);
    // Admin-Regel „immer fragen“ für echo
    rules::set_rule(srv_a, "echo", rules::LEVEL_ALWAYS);
    let calls2 = calls();
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "fxa__echo", "arguments": {"text": "hi"}}})).await;
    assert!(v["result"]["approval_id"].is_string(), "{v}");
    assert_eq!(calls(), calls2);

    // Sperrliste gewinnt: echo ist gesperrt → Werkzeug taucht gar nicht im Katalog auf.
    db::ex("UPDATE mcp_servers SET tool_deny='*echo*' WHERE id=?", &[&srv_a]);
    let cache = std::sync::Arc::new(catalog::Cache::default());
    let stt = app.state.clone();
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&user]).expect("key");
    let urow = db::q1("SELECT * FROM users WHERE id=?", &[&user]).expect("user");
    let headers = axum::http::HeaderMap::new();
    let cctx = catalog::Ctx { st: stt, key: krow, user: urow, headers: Some(headers), host: String::new(), wish: None, endpoint: String::new(), approval_id: None, cache };
    let listed = catalog::list(&cctx).await;
    assert!(!listed.iter().any(|t| t["name"] == "fxa__echo"), "{listed:?}");
    assert!(listed.iter().any(|t| t["name"] == "fxa__search_code"));
    db::ex("UPDATE mcp_servers SET tool_deny='' WHERE id=?", &[&srv_a]);
    let _ = user;
}

#[tokio::test]
async fn plan_runs_steps_with_refs() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, _other, key, _ko) = setup().await;
    // echo → $0.text in zweitem echo
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_plan", "arguments": {"steps": [
        {"tool": "fxa__echo", "arguments": {"text": "Hallo"}},
        {"tool": "fxa__echo", "arguments": {"text": "$0.text Welt"}},
    ]}}})).await;
    assert_eq!(st, 200);
    let steps = v["result"]["structuredContent"]["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[1]["content"][0]["text"], "Hallo Welt");
    // Fehler im Schritt bricht ab (isError → Schritt-Fehler, kein structuredContent mit steps)
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_plan", "arguments": {"steps": [
        {"tool": "fxa__echo", "arguments": {"text": "fehler"}},
    ]}}})).await;
    assert_eq!(st, 200);
    let txt = v["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(txt.contains("kaputt") || v["result"]["isError"] == true, "{v}");
    assert!(v["result"].get("structuredContent").is_none(), "{v}");
}

#[tokio::test]
async fn local_server_trait_and_catalog() {
    let _g = LOCK.lock().await;
    struct Echo;
    impl catalog::LocalServer for Echo {
        fn alias(&self) -> &str { "localtest" }
        fn tools(&self) -> Vec<Value> { vec![json!({"name": "ping2", "description": "Pong", "inputSchema": {"type": "object"}})] }
        fn call(&self, _ctx: catalog::Ctx, tool: &str, args: Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = catalog::ToolOutcome> + Send>> {
            let tool = tool.to_string();
            Box::pin(async move {
                let _ = args;
                catalog::ToolOutcome::Ok { result: json!({"content": [{"type": "text", "text": format!("pong:{tool}")}]}), cost: 0.0 }
            })
        }
    }
    catalog::register_local(std::sync::Arc::new(Echo));
    let (app, _fake, user, _other, key, _ko) = setup().await;
    let st = app.state.clone();
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&user]).expect("key");
    let urow = db::q1("SELECT * FROM users WHERE id=?", &[&user]).expect("user");
    let cache = std::sync::Arc::new(catalog::Cache::default());
    let headers = axum::http::HeaderMap::new();
    let ctx = catalog::Ctx { st, key: krow, user: urow, headers: Some(headers), host: String::new(), wish: None, endpoint: String::new(), approval_id: None, cache };
    let listed = catalog::list(&ctx).await;
    assert!(listed.iter().any(|t| t["name"] == "localtest__ping2"), "{listed:?}");
    match catalog::call(&ctx, "localtest__ping2", json!({})).await {
        catalog::ToolOutcome::Ok { result, .. } => assert_eq!(result["content"][0]["text"], "pong:ping2"),
        other => panic!("unerwartet {other:?}"),
    }
    let _ = key;
    let seen: StdMutex<Vec<String>> = StdMutex::new(vec![]);
    let _ = seen;
}

#[tokio::test]
async fn gateway_single_server_rules_apply() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, _other, key, _ko) = setup().await;
    let srv_a = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    // Durchreicher: echo ist kostenlos → läuft; rm_file braucht Freigabe (Admin-Regel).
    let r = app.new_client(false).post(app.url("/mcp/fxa")).header("authorization", format!("Bearer {key}")).header("content-type", "application/json").json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hi"}}})).send().await.expect("gw");
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["result"]["content"][0]["text"], "hi");

    rules::set_rule(srv_a, "echo", rules::LEVEL_ALWAYS);
    let r = app.new_client(false).post(app.url("/mcp/fxa")).header("authorization", format!("Bearer {key}")).header("content-type", "application/json").json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hi"}}})).send().await.expect("gw2");
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert!(v["result"]["approval_id"].is_string(), "{v}");
    let _ = user;
}

/// `/mcp/NAME` richtet sich nach den Angaben des Servers, nicht nach den Vorgaben für alle.
#[tokio::test]
async fn single_server_uses_its_own_geo_and_zdr() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, _other, key, _ko) = setup().await;
    let call = || {
        let rb = app.new_client(false).post(app.url("/mcp/fxa")).bearer_auth(&key).json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "hi"}}}));
        async move { rb.send().await.expect("mcp").status().as_u16() }
    };
    db::set_setting("mcp_default_geo", "global");
    db::set_setting("mcp_default_zdr", "0");
    db::ex("UPDATE users SET required_geo='eu' WHERE id=?", &[&user]);
    assert_eq!(call().await, 403, "ohne eigene Angabe gilt die Vorgabe");
    db::ex("UPDATE mcp_servers SET mcp_geo='eu', mcp_zdr=1 WHERE name='fxa'", &[]);
    assert_eq!(call().await, 200);
    db::set_setting("mcp_default_geo", "eu");
    db::ex("UPDATE mcp_servers SET mcp_geo='us' WHERE name='fxa'", &[]);
    assert_eq!(call().await, 403, "die Angabe des Servers schlägt die Vorgabe");
    db::set_setting("mcp_default_geo", "");
    db::set_setting("mcp_default_zdr", "");
    db::ex("UPDATE users SET required_geo='' WHERE id=?", &[&user]);
}

/// Fremde Seiten kommen an keine Methode, und ein Nutzer kann Ströme nicht unbegrenzt stapeln.
#[tokio::test]
async fn origin_and_open_streams_are_checked_for_every_method() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, _other, key, key_o) = setup().await;
    let c = app.new_client(false);
    for (m, path) in [("GET", "/mcp"), ("DELETE", "/mcp"), ("GET", "/mcp/router"), ("GET", "/mcp/fxa"), ("POST", "/mcp/fxa"), ("DELETE", "/mcp/fxa")] {
        let r = c.request(m.parse().expect("m"), app.url(path)).bearer_auth(&key).header("origin", "https://boese.example").body("{}").send().await.expect("req");
        assert_eq!(r.status(), 403, "{m} {path}");
    }
    let open = |k: &str| c.get(app.url("/mcp")).bearer_auth(k).send();
    let mut streams = Vec::new();
    for _ in 0..8 {
        let r = open(&key).await.expect("strom");
        assert_eq!(r.status(), 200);
        streams.push(r);
    }
    assert_eq!(open(&key).await.expect("neunter").status(), 429);
    assert_eq!(open(&key_o).await.expect("anderer").status(), 200);
    drop(streams);
}
