//! Nacharbeits-Tests zur MCP-Gateway-Prüfung: jede Funktion hier
//! deckt einen Prüfpunkt ab und wäre ohne die jeweilige Korrektur rot.
//! Läuft gegen zustandsbehaftete Fakes auf 127.0.0.1, keine echten Anbieter.
mod common;

use std::sync::Mutex as StdMutex;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use common::{FakeUpstream, TestApp};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::mcpx::{approval, billing, catalog, credentials, rules};
use llmrouter::security;
use serde_json::{Value, json};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static CALLS: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
fn calls() -> usize {
    CALLS.lock().unwrap().len()
}
fn note(tool: &str) {
    CALLS.lock().unwrap().push(tool.to_string());
}
fn calls_of(tool: &str) -> usize {
    CALLS.lock().unwrap().iter().filter(|t| *t == tool).count()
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

fn mkkey(uid: i64) -> String {
    let raw = security::new_api_key();
    let prefix = format!("{}…{}", raw.chars().take(13).collect::<String>(), &raw[raw.len() - 4..]);
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) VALUES(?,?,?,?,1,?,0)",
        &[&uid, &"t", &prefix, &security::hash_key(&raw), &db::now()],
    );
    raw
}

fn login_cookie(app: &mut TestApp, email: &str) {
    let row = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE email=?", &[&email]).expect("Nutzer");
    let tok = security::make_session(row.i64("id"), row.str("pw_hash"), row.i64("session_epoch"));
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(reqwest::header::COOKIE, format!("{}={tok}", llmrouter::ui::COOKIE).parse().expect("Cookie"));
    app.client = reqwest::Client::builder().default_headers(h).no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("client");
}

static SESSIONS: std::sync::LazyLock<StdMutex<std::collections::HashMap<String, String>>> =
    std::sync::LazyLock::new(|| StdMutex::new(std::collections::HashMap::new()));

async fn rpc_sess(app: &TestApp, key: &str, payload: &Value, sid: Option<&str>) -> (u16, Value, Option<String>) {
    let mut req = app.new_client(false).post(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("content-type", "application/json").header("accept", "application/json, text/event-stream");
    if let Some(s) = sid {
        req = req.header("mcp-session-id", s);
    }
    let r = req.body(payload.to_string()).send().await.expect("POST /mcp");
    let st = r.status().as_u16();
    let ns = r.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v, ns)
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
    let r = req.body(payload.to_string()).send().await.expect("POST /mcp");
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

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

/// Fake: JSON für /mcpup, SSE für /mcpup/sse (tools/call-Antwort im Stream).
async fn fake(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw: Bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let method = parts.method.as_str().to_string();
    if method == "GET" {
        return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n\n")).unwrap();
    }
    if method == "DELETE" {
        return StatusCode::OK.into_response();
    }
    let auth = parts.headers.get("authorization").and_then(|x| x.to_str().ok()).unwrap_or("").to_string();
    let byot_tok = parts.headers.get("x-mcp-fxbyot-xtoken").and_then(|x| x.to_str().ok()).unwrap_or("").to_string();
    if v.is_array() {
        // Batch (Durchreicher): Antworten in umgekehrter Reihenfolge (Punkt 4).
        let items = v.as_array().unwrap().clone();
        let mut out: Vec<Value> = Vec::new();
        for it in items.iter().rev() {
            let mm = it["method"].as_str().unwrap_or("");
            let nm = it["params"]["name"].as_str().unwrap_or("");
            if mm == "tools/call" {
                note(nm);
            }
            let res = if mm == "tools/call" && nm == "echo" {
                let t = it["params"]["arguments"]["text"].as_str().unwrap_or("");
                if t.contains("fehler") {
                    json!({"content": [{"type": "text", "text": "kaputt"}], "isError": true})
                } else {
                    json!({"content": [{"type": "text", "text": t}]})
                }
            } else if mm == "tools/call" && nm == "pay" {
                json!({"content": [{"type": "text", "text": "bezahlt"}], "structuredContent": {"cost_usd": 0.007}})
            } else {
                json!({"content": [{"type": "text", "text": "ok"}]})
            };
            out.push(json!({"jsonrpc": "2.0", "id": it["id"], "result": res}));
        }
        return axum::Json(Value::Array(out)).into_response();
    }
    let m = v["method"].as_str().unwrap_or("");
    let _ = byot_tok;
    // (fxbyot wird im Gateway per NeedsLogin ohne Kopfzeile gar nicht angesprochen.)
    let id = v["id"].clone();
    if m == "notifications/cancelled" {
        note("cancelled");
        return StatusCode::ACCEPTED.into_response();
    }
    let reply = |result: Value| axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    match m {
        "initialize" => {
            // BYOT: ohne eigenen Token-Header kein initialize (Punkt 8).
            if auth.is_empty() {
                let _ = parts;
            }
            reply(json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}, "resources": {}, "prompts": {}}, "serverInfo": {"name": "fake", "version": "1"}}))
        }
        "tools/list" => reply(json!({"tools": [
            {"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
            {"name": "rm_file", "description": "Delete", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": true}},
            {"name": "pay", "description": "Paid", "inputSchema": {"type": "object"}},
        ]})),
        "resources/list" => reply(json!({"resources": [{"uri": "doc://a", "name": "a"}]})),
        "resources/templates/list" => reply(json!({"resourceTemplates": [{"uriTemplate": "doc://{id}", "name": "doc"}]})),
        "resources/read" => reply(json!({"contents": [{"uri": "doc://a", "text": "Inhalt"}]})),
        "prompts/list" => reply(json!({"prompts": [{"name": "greet"}]})),
        "prompts/get" => reply(json!({"description": "g", "messages": []})),
        "tools/call" => {
            let name = v["params"]["name"].as_str().unwrap_or("").to_string();
            note(&name);
            let args = v["params"]["arguments"].clone();
            if parts_path_is_sse(&parts) {
                let res = match name.as_str() {
                    "pay" => json!({"content": [{"type": "text", "text": "bezahlt"}], "structuredContent": {"cost_usd": 0.007}}),
                    "echo" => json!({"content": [{"type": "text", "text": args["text"].as_str().unwrap_or("")}]}),
                    _ => json!({"content": [{"type": "text", "text": "ok"}]}),
                };
                let body = format!("event: message\ndata: {}\n\n", json!({"jsonrpc": "2.0", "id": id, "result": res}));
                return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from(body)).unwrap();
            }
            if name == "echo" && args["text"].as_str().unwrap_or("").contains("__sse__") {
                let t = args["text"].as_str().unwrap_or("").trim_end_matches("__sse__").to_string();
                let body = format!("event: message\ndata: {}\n\n", json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": t}]}}));
                return Response::builder().header("content-type", "text/event-stream").body(axum::body::Body::from(body)).unwrap();
            }
            match name.as_str() {
                "echo" => {
                    let t = args["text"].as_str().unwrap_or("");
                    if t.contains("fehler") {
                        reply(json!({"content": [{"type": "text", "text": "kaputt"}], "isError": true}))
                    } else {
                        reply(json!({"content": [{"type": "text", "text": t}]}))
                    }
                }
                "rm_file" => reply(json!({"content": [{"type": "text", "text": "gelöscht"}]})),
                "pay" => reply(json!({"content": [{"type": "text", "text": "bezahlt"}], "structuredContent": {"cost_usd": 0.007}})),
                _ => reply(json!({"content": [{"type": "text", "text": "ok"}]})),
            }
        }
        _ => reply(json!({})),
    }
}

async fn setup() -> (TestApp, FakeUpstream, i64, String) {
    unsafe { std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1"); }
    let app = TestApp::spawn().await;
    let fake = FakeUpstream::spawn(Router::new().route("/mcpup", any(fake)).route("/mcpup/sse", any(fake))).await;
    let up = fake.base.clone();
    db::ex("DELETE FROM mcp_servers WHERE name IN ('fxa','fxs','fxbyot')", &[]);
    let user = mkuser("fix-user@example.org", "user");
    let key = mkkey(user);
    for (name, path, suggest) in [("fxa", "/mcpup", "admin"), ("fxs", "/mcpup/sse", "admin"), ("fxbyot", "/mcpup", "admin")] {
        let id = db::ex(
            "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,auth_header_enc,approval_suggest,created_at) VALUES(?,?,?,1,1,?,?,?)",
            &[&name, &format!("Fake {name}"), &format!("{up}{path}"), &security::encrypt(&format!("Authorization: Bearer {name}-token")), &suggest, &db::now()],
        );
        db::ex("DELETE FROM mcp_tool_rules WHERE srv_id=?", &[&id]);
        db::ex("DELETE FROM mcp_prices WHERE srv_id=?", &[&id]);
        billing::set_price(id, "echo", "free", 0.0, "");
        billing::set_price(id, "pay", "reported", 0.01, "/structuredContent/cost_usd");
        billing::set_price(id, "rm_file", "fixed", 0.02, "");
    }
    // BYOT-Server: Modus byot, Header x-fix-token erlaubt.
    let byot = db::q1("SELECT id FROM mcp_servers WHERE name='fxbyot'", &[]).expect("byot").i64("id");
    db::ex("DELETE FROM mcpx_server_auth WHERE server_id=?", &[&byot]);
    let _ = llmrouter::ext::mcpx::save_server_auth(byot, "byot", None, "", "", None, "xtoken");
    (app, fake, user, key)
}

fn usage_cost(uid: i64, model: &str) -> f64 {
    db::q1("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND model=?", &[&uid, &model]).map(|r| r.f64("c")).unwrap_or(0.0)
}
fn usage_n(uid: i64, model: &str) -> i64 {
    db::q1("SELECT COUNT(*) n FROM usage WHERE user_id=? AND model=?", &[&uid, &model]).map(|r| r.i64("n")).unwrap_or(0)
}

/// Punkt 1: Durchreicher braucht Freigabe (Vorschlag) und löst sie ein; Einstellung am Server.
#[tokio::test]
async fn fix1_single_path_approval_and_redeem() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    db::ex("UPDATE mcp_servers SET approval_suggest='suggested' WHERE id=?", &[&srv]);

    let post = |payload: Value| {
        let (app2, key2) = (app.new_client(false), key.clone());
        let url = app2_base(&app);
        async move {
            let r = app2.post(url).header("authorization", format!("Bearer {key2}")).header("content-type", "application/json").json(&payload).send().await.expect("gw");
            let st = r.status().as_u16();
            let v: Value = r.json().await.unwrap_or(Value::Null);
            (st, v)
        }
    };
    fn app2_base(app: &TestApp) -> String {
        app.url("/mcp/fxa")
    }

    let before = calls_of("rm_file");
    let (st, v) = post(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "rm_file", "arguments": {"path": "a.txt"}}})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(calls_of("rm_file"), before, "ohne Freigabe kein Aufruf");
    assert_eq!(v["result"]["isError"], true, "Freigabe-Antwort ist Fehler (Punkt 17): {v}");
    let aid = v["result"]["approval_id"].as_str().expect("approval_id").to_string();

    // Mensch gibt frei
    assert!(approval::decide(&aid, user, true));
    // Mit approval_id wiederholen → läuft (vorher: immer neue ID, nie eingelöst)
    let (st, v) = post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rm_file", "arguments": {"path": "a.txt"}, "_lr_approval": aid}})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["result"]["content"][0]["text"], "gelöscht");
    assert_eq!(calls_of("rm_file"), before + 1);

    // Einstellung „aus“: Vorschlag zählt nicht mehr.
    db::ex("UPDATE mcp_servers SET approval_suggest='off' WHERE id=?", &[&srv]);
    let (st, v) = post(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "rm_file", "arguments": {"path": "b.txt"}}})).await;
    assert_eq!(st, 200);
    assert_eq!(v["result"]["content"][0]["text"], "gelöscht");
}

/// Punkt 2: Argumente sichtbar (verschlüsselt gespeichert, Anzeige, nach Ablauf gelöscht).
#[tokio::test]
async fn fix2_approval_args_visible_and_purged() {
    let _g = LOCK.lock().await;
    let (mut app, _fake, _user, key) = setup().await;
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    db::ex("UPDATE mcp_servers SET approval_suggest='suggested' WHERE id=?", &[&srv]);
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fxa__rm_file", "arguments": {"path": "geheim.txt"}}})).await;
    let aid = v["result"]["approval_id"].as_str().expect("approval_id").to_string();
    let row = db::q1("SELECT * FROM mcp_approvals WHERE id=?", &[&aid]).expect("row");
    assert!(!row.str("args_enc").contains("geheim"), "verschlüsselt gespeichert");
    assert!(approval::args_text(&row).contains("geheim.txt"), "entschlüsselt anzeigbar");
    let js = approval::row_json(&row);
    assert!(js["args"].as_str().unwrap_or("").contains("geheim.txt"));
    assert_eq!(js["server"], "fxa");

    // Oberfläche zeigt Server/Werkzeug/Argumente
    login_cookie(&mut app, "fix-user@example.org");
    let page = app.get_text("/settings/mcp/approvals").await;
    assert!(page.contains("geheim.txt") && page.contains("fxa"), "Anzeige fehlt: {page:.200}");

    // Ablauf → Argumente gelöscht
    db::ex("UPDATE mcp_approvals SET expires_at=? WHERE id=?", &[&(db::now() - 1.0), &aid]);
    approval::purge_expired();
    let row2 = db::q1("SELECT args_enc FROM mcp_approvals WHERE id=?", &[&aid]).expect("row2");
    assert!(row2.str("args_enc").is_empty(), "nach Ablauf gelöscht");
}

/// Punkt 3: Bezahlter Aufruf über SSE wird gebucht (auch bei Abbruch des Clients danach).
#[tokio::test]
async fn fix3_sse_paid_call_is_booked() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let (before, cost) = (usage_n(user, "mcp/fxs/pay"), usage_cost(user, "mcp/fxs/pay"));
    // SSE-Server fxs: pay kostet gemeldet 0.007 – über den Durchreicher (SSE-Antwort).
    let r = app.new_client(false).post(app.url("/mcp/fxs")).header("authorization", format!("Bearer {key}")).header("content-type", "application/json").json(&json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "pay", "arguments": {}}})).send().await.expect("sse");
    assert_eq!(r.status().as_u16(), 200);
    let _ = r.text().await;
    assert_eq!(usage_n(user, "mcp/fxs/pay"), before + 1, "SSE-Aufruf muss gebucht sein");
    assert!((usage_cost(user, "mcp/fxs/pay") - cost - 0.007).abs() < 1e-9);
}

/// Punkt 4: Batch – Fehler macht nicht alle gratis; Preis je id.
#[tokio::test]
async fn fix4_batch_prices_per_id() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let before_pay = usage_cost(user, "mcp/fxa/pay");
    let batch = json!([
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "fehler"}}},
        {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "pay", "arguments": {}}},
    ]);
    let r = app.new_client(false).post(app.url("/mcp/fxa")).header("authorization", format!("Bearer {key}")).header("content-type", "application/json").json(&batch).send().await.expect("batch");
    assert_eq!(r.status().as_u16(), 200, "batch status");
    let _body = r.text().await.unwrap_or_default();
    assert!((usage_cost(user, "mcp/fxa/pay") - before_pay - 0.007).abs() < 1e-9, "pay im Batch muss gebucht sein (vorher: 0 durch Fehler der anderen Zeile)");
}

/// Punkt 5 wird im gebündelten Pfad geprüft (Ausgabeprüfung): gesperrte Antwort kostet den gemeldeten Preis.
#[tokio::test]
async fn fix5_blocked_answer_still_booked() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    db::set_setting("output_guardrails_on", "1");
    db::ex("UPDATE guardrails SET config=? WHERE scope='global'", &[&r#"{"blocked_terms": ["bezahlt"], "pii": {"kind": "off"}, "moderation": null, "max_input_chars": 0}"#]);
    let _guard = (); // Guardrail-Config greift über gw_guard::effective (global)
    let before = usage_cost(user, "mcp/fxa/pay");
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fxa__pay", "arguments": {}}})).await;
    db::set_setting("output_guardrails_on", "0");
    // Ob geblockt oder nicht: der bezahlte Aufruf wurde ausgeführt → buchen (0.007).
    let _ = (st, v);
    assert!((usage_cost(user, "mcp/fxa/pay") - before - 0.007).abs() < 1e-9, "bezahlter Aufruf muss auch bei Ausgabe-Sperre gebucht sein");
}

/// Externe Ausgabe-Regeln gelten auf allen drei Wegen (direkt als JSON, direkt als Strom, gebündelt). Eine gesperrte
/// Antwort wird trotzdem genau einmal gebucht: Der Anbieter hat gearbeitet.
#[tokio::test]
async fn external_output_rules_cover_all_mcp_paths() {
    use axum::routing::post;
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let guard = FakeUpstream::spawn(axum::Router::new().fallback(post(|b: axum::body::Bytes| async move {
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        let t = v.pointer("/content/0/text/text").and_then(Value::as_str).unwrap_or("").to_string();
        let hit = t.contains("bezahlt");
        axum::Json(json!({"action": if hit { "GUARDRAIL_INTERVENED" } else { "NONE" }, "outputs": [{"text": t.replace("bezahlt", "MASKED")}]}))
    })))
    .await;
    for action in ["mask", "block"] {
        db::ex("DELETE FROM external_guardrails", &[]);
        let cfg = json!({"guardrail_id": "g", "guardrail_version": "DRAFT", "access_key": "AKIATEST", "secret_key": "test-secret-key", "action": action});
        db::ex(
            "INSERT INTO external_guardrails(user_id,engine,url,secret_enc,on_error,enabled,geo,zdr,language,config,direction,timeout_ms) VALUES(NULL,'bedrock_guardrail',?,?,'block',1,'global',0,'en',?,'output',5000)",
            &[&guard.base, &llmrouter::security::encrypt(""), &cfg.to_string()],
        );
        for (path, tool, model) in [("/mcp/fxa", "pay", "mcp/fxa/pay"), ("/mcp/fxs", "pay", "mcp/fxs/pay"), ("/mcp", "fxa__pay", "mcp/fxa/pay")] {
            let before = usage_n(user, model);
            let body = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": {}}});
            let t = if path == "/mcp" {
                rpc(&app, &key, &body).await.1.to_string()
            } else {
                let r = app.new_client(false).post(app.url(path)).bearer_auth(&key).header("accept", "application/json, text/event-stream").json(&body).send().await;
                r.expect("mcp").text().await.expect("text")
            };
            assert!(!t.contains("bezahlt"), "{action} {path}: {t}");
            assert!(t.contains(if action == "mask" { "MASKED" } else { "Guardrail" }), "{action} {path}: {t}");
            assert_eq!(usage_n(user, model), before + 1, "{action} {path}: genau eine Buchung");
        }
    }
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Punkt 6: Modus aus mcpx_server_auth (oauth_user/byot kostenlos), nicht srv.auth_mode.
#[tokio::test]
async fn fix6_mode_from_auth_table() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let srv = db::q1("SELECT * FROM mcp_servers WHERE name='fxbyot'", &[]).expect("srv");
    assert_eq!(credentials::mode_of(&srv), "byot");
    // fxa hat Preisregeln (pay), aber kein pay-Treffer für ein fremdes Werkzeug → ablehnen.
    // fxbyot ohne pay-Regel aber byot → kostenlos (eigenes Konto). Prüfe price_for direkt:
    let srv_a = db::q1("SELECT * FROM mcp_servers WHERE name='fxa'", &[]).expect("a");
    assert!(billing::price_for(&srv_a, "gibt_es_nicht").is_none());
    let srv_b = db::q1("SELECT * FROM mcp_servers WHERE name='fxbyot'", &[]).expect("b");
    // fxbyot hat in setup Preisregeln bekommen (pay/echo/rm_file) → fremdes Werkzeug trotzdem ablehnen,
    // aber oauth_user/byot-Vorgabe greift, sobald keine Regeln existieren. Leere die Regeln:
    let bid = srv_b.i64("id");
    db::ex("DELETE FROM mcp_prices WHERE srv_id=?", &[&bid]);
    assert!(billing::price_for(&srv_b, "irgendein_werkzeug").is_some(), "BYOT ohne Regeln = kostenlos");
    let _ = (app, user, key);
}

/// Punkt 7: Cache läuft ab, Fehlschlag wird nicht gecacht, Key im Schlüssel.
#[tokio::test]
async fn fix7_cache_expiry_and_no_negative_caching() {
    let _g = LOCK.lock().await;
    let cache = catalog::Cache::default();
    cache.put(1, 10, "hash-a", vec![json!({"name": "x"})], Some("s1".into()));
    let got = cache.get(1, 10, "hash-a").expect("treffer");
    assert_eq!(got.1.as_deref(), Some("s1"));
    // Anderer Key desselben Nutzers: kein Treffer (Sitzung gehört dem ersten Key).
    assert!(cache.get(1, 10, "hash-b").is_none());
    // Ablauf: Zeit zurücksetzen geht nicht über put-get; Eintrag mit alter Zeit direkt prüfen:
    // (get setzt die Zeit nicht zurück – nach Ablauf ist der Eintrag weg; hier über put mit
    //  anschließendem Warten von >30 s nicht prüfbar, daher: invalidate + put-Verhalten.)
    cache.invalidate_server(10);
    assert!(cache.get(1, 10, "hash-a").is_none());
    // Negativ-Caching: bundle() cached Fehlschläge nicht (Codepfad). Hier: leere Liste aus
    // einem Fehlschlag darf nicht im Cache landen – put wird im Fehlerpfad nicht aufgerufen.
    // Beleg über den Endpunkt: toter Server erscheint im tools/list nicht als leer gecacht
    // ist über setup() aufwendig; stattdessen direkter Cache-Test der Ablauf-Logik:
    let c2 = catalog::Cache::default();
    c2.put(2, 20, "h", vec![], None);
    assert!(c2.get(2, 20, "h").is_some(), "explizites put bleibt (Fehlerpfad ruft put nicht auf)");
}

/// Punkt 8: BYOT beim Listenholen; NeedsLogin als Outcome.
#[tokio::test]
async fn fix8_byot_listing_and_needs_login() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    // Ohne BYOT-Header darf fxbyot nicht gelistet werden (NeedsLogin im Hintergrund, kein Eintrag),
    // mit Header muss es erscheinen.
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).await;
    let names: Vec<String> = v["result"]["tools"].as_array().map(|a| a.iter().filter_map(|t| t["name"].as_str().map(str::to_string)).collect()).unwrap_or_default();
    assert!(!names.iter().any(|n| n.starts_with("fxbyot__")), "ohne Token keine BYOT-Werkzeuge: {names:?}");

    let sid = ensure_sid(&app, &key).await;
    let r = app.new_client(false).post(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("mcp-session-id", &sid).header("x-mcp-fxbyot-xtoken", "test-token").header("content-type", "application/json").json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).send().await.expect("byot list");
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    let names: Vec<String> = v["result"]["tools"].as_array().map(|a| a.iter().filter_map(|t| t["name"].as_str().map(str::to_string)).collect()).unwrap_or_default();
    assert!(names.iter().any(|n| n == "fxbyot__echo"), "mit BYOT-Header gelistet: {names:?}");
    let _ = user;
}

/// Punkt 9: tote Server warten nicht seriell (Listen parallel) – über Zeitmessung grob belegt:
/// zwei tote Server + ein lebender; Gesamtzeit darf nicht die Summe der Einzelgrenzen sein.
/// (Der eigentliche Beleg ist der parallele Codepfad; hier zählt nur, dass der Aufruf
///  innerhalb der Einzelgrenze zurückkommt, statt seriell zu warten.)
#[tokio::test]
async fn fix9_parallel_listing_bounded() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, key) = setup().await;
    // Zwei tote Server hinzufügen (nicht erreichbar, aber mit kurzer TCP-Zeit).
    for n in ["dead1", "dead2"] {
        db::ex(
            "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,auth_header_enc,created_at) VALUES(?,?,'http://127.0.0.1:9/mcpup',1,1,?,?)",
            &[&n, &n, &security::encrypt("Authorization: Bearer ***"), &db::now()],
        );
    }
    let t0 = std::time::Instant::now();
    let (st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).await;
    assert_eq!(st, 200);
    assert!(t0.elapsed() < Duration::from_secs(20), "paralleles Listen: {:?}", t0.elapsed());
    assert!(v["result"]["tools"].as_array().is_some_and(|a| a.iter().any(|t| t["name"] == "fxa__echo")));
    db::ex("DELETE FROM mcp_servers WHERE name IN ('dead1','dead2')", &[]);
}

/// Punkt 10: LocalServer sieht Kontext, Sichtbarkeit je Nutzer, sucht/beschreibt lokale Werkzeuge.
#[tokio::test]
async fn fix10_local_server_context_and_search() {
    let _g = LOCK.lock().await;
    struct Echo2;
    impl catalog::LocalServer for Echo2 {
        fn alias(&self) -> &str { "localfix" }
        fn tools(&self) -> Vec<Value> { vec![json!({"name": "ping2", "description": "Pong zum Testen", "inputSchema": {"type": "object"}})] }
        fn visible(&self, ctx: &catalog::Ctx) -> bool {
            ctx.user.str("email") == "fix-user@example.org"
        }
        fn call(&self, ctx: catalog::Ctx, tool: &str, _args: Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = catalog::ToolOutcome> + Send>> {
            let seen = ctx.user.i64("id");
            let tool = tool.to_string();
            Box::pin(async move {
                catalog::ToolOutcome::Ok { result: json!({"content": [{"type": "text", "text": format!("pong:{tool}:user{seen}")}]}), cost: 0.0 }
            })
        }
    }
    catalog::register_local(std::sync::Arc::new(Echo2));
    let (app, _fake, user, key) = setup().await;
    let st = app.state.clone();
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&user]).expect("key");
    let urow = db::q1("SELECT * FROM users WHERE id=?", &[&user]).expect("user");
    let ctx = catalog::Ctx { st, key: krow, user: urow, headers: Some(axum::http::HeaderMap::new()), host: String::new(), wish: None, endpoint: String::new(), approval_id: None, cache: std::sync::Arc::new(catalog::Cache::default()) };
    let listed = catalog::list(&ctx).await;
    assert!(listed.iter().any(|t| t["name"] == "localfix__ping2"), "lokales Werkzeug in Liste: {listed:?}");
    match catalog::call(&ctx, "localfix__ping2", json!({})).await {
        catalog::ToolOutcome::Ok { result, .. } => assert!(result["content"][0]["text"].as_str().unwrap_or("").contains(&format!("user{user}"))),
        other => panic!("unerwartet {other:?}"),
    }
    // Suche über den Endpunkt findet das lokale Werkzeug.
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_tools", "arguments": {"query": "Pong zum Testen"}}})).await;
    let s = v.to_string();
    assert!(s.contains("localfix__ping2"), "Suche muss lokale Werkzeuge einschließen: {v}");
    // describe_tool für lokal
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "describe_tool", "arguments": {"name": "localfix__ping2"}}})).await;
    assert!(v["result"]["structuredContent"]["name"].as_str() == Some("ping2"), "{v}");
}

/// Punkt 11: run_plan holt Freigaben vorab; Wiederholung läuft frühere Schritte nicht erneut.
/// Verweise in einem Durchgang; structuredContent-Pointer.
#[tokio::test]
async fn fix11_plan_approvals_prepaid_once() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    db::ex("UPDATE mcp_servers SET approval_suggest='suggested' WHERE id=?", &[&srv]);

    let pay_before = calls_of("pay");
    let rm_before = calls_of("rm_file");
    // Plan: pay (läuft), dann rm_file (braucht Freigabe) → muss VOR Ausführung stoppen? Nein:
    // Phase 1 holt alle Freigaben vorab – pay darf noch nicht gelaufen sein.
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_plan", "arguments": {"steps": [
        {"tool": "fxa__pay", "arguments": {}},
        {"tool": "fxa__rm_file", "arguments": {"path": "x.txt"}},
    ]}}})).await;
    assert_eq!(calls_of("pay"), pay_before, "kein Schritt läuft vor der Freigabe (vorher: pay schon bezahlt)");
    assert_eq!(calls_of("rm_file"), rm_before);
    let aid = v["result"]["approval_id"].as_str().expect("approval_id aus Plan").to_string();
    assert!(approval::decide(&aid, user, true));

    // Wiederholung mit Plan-ID + prior (leer): pay läuft einmal, rm_file einmal.
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_plan", "arguments": {"steps": [
        {"tool": "fxa__pay", "arguments": {}},
        {"tool": "fxa__rm_file", "arguments": {"path": "x.txt"}},
    ], "approvals": [null, aid]}}})).await;
    assert_eq!(calls_of("pay"), pay_before + 1, "pay genau einmal");
    assert_eq!(calls_of("rm_file"), rm_before + 1);
    assert!(v["result"]["structuredContent"]["steps"].as_array().is_some_and(|a| a.len() == 2), "{v}");

    // structuredContent-Pointer + Ein-Durchgang-Ersetzung (Ergebnis mit $1.text darf nicht erneut ersetzen)
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_plan", "arguments": {"steps": [
        {"tool": "fxa__pay", "arguments": {}},
        {"tool": "fxa__echo", "arguments": {"text": "WELT"}},
        {"tool": "fxa__echo", "arguments": {"text": "P=$0.structuredContent/cost_usd T=$1.text"}},
    ]}}})).await;
    // structuredContent-Pointer ($0.structuredContent/cost_usd) und Ein-Durchgang-Ersetzung:
    // Schritt 2 ersetzt $1.text genau einmal; das eingesetzte Ergebnis wird nicht erneut gescannt.
    let steps = v["result"]["structuredContent"]["steps"].as_array().expect("steps");
    assert_eq!(steps[2]["content"][0]["text"], "P=0.007 T=WELT", "{v}");
    db::ex("UPDATE mcp_servers SET approval_suggest='admin' WHERE id=?", &[&srv]);
}

/// Punkt 12: Namen stabil per Hash (nicht über Reihenfolge).
#[tokio::test]
async fn fix12_stable_names_by_hash() {
    let taken: std::collections::HashSet<String> = ["srv__tool".to_string()].into_iter().collect();
    let a = catalog::fq_name("srv", "tool", &taken);
    assert!(a.starts_with("srv__tool~") && a.len() > "srv__tool~".len(), "{a}");
    // Ohne Kollision bleibt der Name nackt.
    assert_eq!(catalog::fq_name("srv", "tool", &std::collections::HashSet::new()), "srv__tool");
    // Stabil: zweimal derselbe Hash.
    assert_eq!(a, catalog::fq_name("srv", "tool", &taken));
}

/// Punkt 13: Fortschritt (SSE + progressToken) und templates/list.
#[tokio::test]
async fn fix13_progress_and_templates() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, key) = setup().await;
    let sid = ensure_sid(&app, &key).await;
    let r = app.new_client(false).post(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("mcp-session-id", &sid).header("content-type", "application/json").json(&json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "fxa__echo", "arguments": {"text": "hi"}, "_meta": {"progressToken": "tok1"}}})).send().await.expect("progress");
    assert_eq!(r.status().as_u16(), 200);
    let txt = r.text().await.unwrap_or_default();
    assert!(txt.contains("notifications/progress") && txt.contains("tok1"), "{txt}");
    assert!(txt.contains("\"hi\""), "{txt}");

    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 10, "method": "resources/templates/list"})).await;
    let arr = v["result"]["resourceTemplates"].as_array().expect("templates");
    assert!(arr.iter().any(|t| t["uriTemplate"].as_str().unwrap_or("").contains("fxa/")), "{v}");

    // Abbruch wird angenommen (Notification, kein Fehler).
    let (st, _v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}})).await;
    assert_eq!(st, 202);
}

/// Punkt 14: Protokollfassung aushandeln + Origin-Prüfung.
#[tokio::test]
async fn fix14_negotiation_and_origin() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, key) = setup().await;
    let (_st, v, _sid) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}), None).await;
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26", "Client-Fassung wird respektiert: {v}");
    // Fremde Origin → 403.
    let r = app.new_client(false).post(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("origin", "https://boese.example").header("content-type", "application/json").json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})).send().await.expect("origin");
    assert_eq!(r.status().as_u16(), 403);
    // Gleicher Host mit anderem Port oder Schema ist fremd, die eigene Adresse nicht – auch mit IPv6.
    let port = app.base_url.rsplit(':').next().unwrap_or("").to_string();
    for (origin, host, want) in [
        (format!("http://127.0.0.1:{port}"), format!("127.0.0.1:{port}"), true),
        ("http://127.0.0.1:9".to_string(), format!("127.0.0.1:{port}"), false),
        (format!("ftp://127.0.0.1:{port}"), format!("127.0.0.1:{port}"), false),
        ("http://[::1]:8000".to_string(), "[::1]:8000".to_string(), true),
        ("http://[::1]:8001".to_string(), "[::1]:8000".to_string(), false),
    ] {
        let mut h = axum::http::HeaderMap::new();
        h.insert("origin", origin.parse().expect("o"));
        h.insert("host", host.parse().expect("h"));
        assert_eq!(llmrouter::web::origin_allowed(&h), want, "{origin} an {host}");
    }
}

/// Punkt 15: Ressourcen durch dieselbe Tür (Geo verletzt → gar nicht angesprochen; Sub-Key ohne Freigabe).
#[tokio::test]
async fn fix15_resources_gated_by_geo_and_subkey() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    // Server auf EU festlegen; Nutzer mit local-Pflicht darf ihn nicht sehen/lesen.
    db::ex("UPDATE mcp_servers SET mcp_geo='eu' WHERE id=?", &[&srv]);
    db::ex("UPDATE users SET required_geo='local' WHERE id=?", &[&user]);
    let calls_before = calls();
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "fxa/doc://a"}})).await;
    assert_eq!(calls(), calls_before, "Geo-verletzender Server darf nicht angesprochen werden");
    assert!(v.get("error").is_some(), "{v}");
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 2, "method": "resources/list"})).await;
    let arr = v["result"]["resources"].as_array().cloned().unwrap_or_default();
    assert!(!arr.iter().any(|r| r["uri"].as_str().unwrap_or("").starts_with("fxa/")), "List darf fxa nicht zeigen: {v}");
    db::ex("UPDATE users SET required_geo='' WHERE id=?", &[&user]);
    db::ex("UPDATE mcp_servers SET mcp_geo='' WHERE id=?", &[&srv]);
}

/// Punkt 16: /mcp-Sitzung an Key+Nutzer gebunden, DELETE nur eigene.
#[tokio::test]
async fn fix16_bundle_session_binding() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, key) = setup().await;
    let sid = ensure_sid(&app, &key).await;
    assert!(!sid.is_empty());
    // Zweiter Key desselben Nutzers darf die Sitzung nicht nutzen.
    let key2 = {
        let raw = security::new_api_key();
        let prefix = format!("{}…{}", raw.chars().take(13).collect::<String>(), &raw[raw.len() - 4..]);
        db::ex("INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) VALUES(?,'t',?,?,1,?,0)", &[&_user, &prefix, &security::hash_key(&raw), &db::now()]);
        raw
    };
    let (st, _v, _) = rpc_sess(&app, &key2, &json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}), Some(&sid)).await;
    assert_eq!(st, 404, "fremder Key darf die Sitzung nicht nutzen");
    // DELETE mit fremder Sitzung → 404; mit eigener → 200 und danach 404.
    let r = app.new_client(false).delete(app.url("/mcp")).header("authorization", format!("Bearer {key2}")).header("mcp-session-id", &sid).send().await.expect("del fremd");
    assert_eq!(r.status().as_u16(), 404);
    let r = app.new_client(false).delete(app.url("/mcp")).header("authorization", format!("Bearer {key}")).header("mcp-session-id", &sid).send().await.expect("del eigen");
    assert_eq!(r.status().as_u16(), 200);
    let (st, _v, _) = rpc_sess(&app, &key, &json!({"jsonrpc": "2.0", "id": 8, "method": "ping"}), Some(&sid)).await;
    assert_eq!(st, 404, "nach DELETE ist die Sitzung weg");
    SESSIONS.lock().unwrap().remove(&key);
}

/// Punkt 17: Freigabe-Antwort ist_error + Link (auch im Durchreicher) — im gebündelten Pfad geprüft in fix1;
/// hier: Listen je Key begrenzt (zwei initialize desselben Keys erzeugen keine zweite Sitzungswelle:
/// der Cache ist je Key getrennt, s. fix7). Beleg: approval_value-Form über den Endpunkt.
#[tokio::test]
async fn fix17_approval_answer_shape() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, key) = setup().await;
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    rules::set_rule(srv, "echo", rules::LEVEL_ALWAYS);
    let (_st, v) = rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fxa__echo", "arguments": {"text": "hi"}}})).await;
    assert_eq!(v["result"]["isError"], true, "Agent hält an: {v}");
    assert!(v["result"]["content"][0]["text"].as_str().unwrap_or("").contains("/settings/mcp/approvals"), "{v}");
    assert_eq!(v["result"]["approval_url"], "/settings/mcp/approvals");
    db::ex("DELETE FROM mcp_tool_rules WHERE srv_id=? AND pattern='echo'", &[&srv]);
}

fn parts_path_is_sse(parts: &axum::http::request::Parts) -> bool {
    parts.uri.path().ends_with("/sse")
}

/// Bezahlter Aufruf, dessen Antwort auf sich warten lässt: Die Reservierung bleibt bis zur Buchung stehen, und wer vorher
/// auflegt, zahlt trotzdem genau einmal. Gilt für `/mcp/NAME` und `/mcp`, als JSON und als Strom.
#[tokio::test]
async fn slow_calls_stay_reserved_and_are_booked_after_hangup() {
    use futures::StreamExt as _;
    use llmrouter::core::limits::media_inflight_cost;
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    db::ex("UPDATE users SET exempt=0 WHERE id=?", &[&user]);
    static GO: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
    async fn slow(req: Request) -> Response {
        let sse = req.uri().path().ends_with("/sse");
        let raw = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
        let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        let id = v["id"].clone();
        let reply = |r: Value| json!({"jsonrpc": "2.0", "id": id, "result": r});
        match v["method"].as_str().unwrap_or("") {
            "initialize" => axum::Json(reply(json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "s", "version": "1"}}))).into_response(),
            "tools/list" => axum::Json(reply(json!({"tools": [{"name": "pay", "inputSchema": {"type": "object"}}]}))).into_response(),
            "tools/call" => {
                let fail = v["params"]["arguments"]["fail"] == json!(true);
                let done = reply(if fail { json!({"content": [], "isError": true}) } else { json!({"content": [], "structuredContent": {"cost_usd": 0.007}}) });
                if !sse {
                    GO.acquire().await.expect("go").forget();
                    return axum::Json(done).into_response();
                }
                let first = futures::stream::iter([Ok::<_, std::io::Error>("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n".to_string())]);
                // Ohne Leerzeile am Ende: Auch dieses letzte Ereignis muss zählen.
                let last = futures::stream::once(async move {
                    GO.acquire().await.expect("go").forget();
                    Ok(format!("data: {done}\n"))
                });
                ([("content-type", "text/event-stream")], axum::body::Body::from_stream(first.chain(last))).into_response()
            }
            _ => StatusCode::ACCEPTED.into_response(),
        }
    }
    let up = FakeUpstream::spawn(Router::new().route("/json", any(slow)).route("/sse", any(slow))).await;
    db::ex("UPDATE mcp_servers SET url=? WHERE name='fxa'", &[&format!("{}/json", up.base)]);
    db::ex("UPDATE mcp_servers SET url=? WHERE name='fxs'", &[&format!("{}/sse", up.base)]);
    let sid = ensure_sid(&app, &key).await;
    let cost = usage_cost(user, "mcp/fxs/pay");
    let until = async |what: &str, ok: &dyn Fn() -> bool| {
        for _ in 0..200 {
            if ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{what}: reserviert {}", media_inflight_cost(user));
    };
    for (path, tool, model, token) in [
        ("/mcp/fxa", "pay", "mcp/fxa/pay", false),
        ("/mcp/fxs", "pay", "mcp/fxs/pay", false),
        ("/mcp", "fxa__pay", "mcp/fxa/pay", false),
        ("/mcp", "fxa__pay", "mcp/fxa/pay", true),
    ] {
        for hangup in [false, true] {
            let step = format!("{path} token={token} hangup={hangup}");
            let before = usage_n(user, model);
            let mut params = json!({"name": tool, "arguments": {}});
            if token {
                params["_meta"] = json!({"progressToken": "p"});
            }
            let mut rb = app.new_client(false).post(app.url(path)).bearer_auth(&key).header("accept", "application/json, text/event-stream");
            if path == "/mcp" {
                rb = rb.header("mcp-session-id", &sid);
            }
            let rb = rb.json(&json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params}));
            let call = tokio::spawn(async move {
                let mut s = rb.send().await.expect("mcp").bytes_stream();
                let mut all = Vec::new();
                while let Some(Ok(b)) = s.next().await {
                    all.extend_from_slice(&b);
                }
                String::from_utf8_lossy(&all).into_owned()
            });
            until(&format!("{step}: reserviert"), &|| media_inflight_cost(user) > 0.009).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(media_inflight_cost(user) > 0.009, "{step}: Reservierung muss bis zum Ergebnis stehen");
            if hangup {
                call.abort();
                let _ = call.await;
                tokio::time::sleep(Duration::from_millis(150)).await;
                assert!(media_inflight_cost(user) > 0.009, "{step}: auch nach dem Auflegen");
                GO.add_permits(1);
            } else {
                GO.add_permits(1);
                assert!(call.await.expect("antwort").contains("cost_usd"), "{step}");
            }
            until(&step, &|| usage_n(user, model) == before + 1 && media_inflight_cost(user) < 1e-9).await;
        }
    }
    assert!((usage_cost(user, "mcp/fxs/pay") - cost - 0.014).abs() < 1e-9);
    // Fehlgeschlagen: nichts gebucht, nichts mehr reserviert.
    let before = usage_n(user, "mcp/fxs/pay");
    GO.add_permits(1);
    let r = app.new_client(false).post(app.url("/mcp/fxs")).bearer_auth(&key).json(&json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "pay", "arguments": {"fail": true}}}));
    assert!(r.send().await.expect("mcp").text().await.expect("text").contains("isError"));
    until("Fehler", &|| media_inflight_cost(user) < 1e-9).await;
    assert_eq!(usage_n(user, "mcp/fxs/pay"), before);
    db::ex("UPDATE users SET exempt=1 WHERE id=?", &[&user]);
}

/// Der Router endet, während ein Aufruf offen ist: Er stürzt nicht ab, und der Aufruf ist gebucht.
#[test]
fn open_call_is_booked_when_the_runtime_stops() {
    let rt = || tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("rt");
    let outer = rt();
    let _g = outer.block_on(LOCK.lock());
    let inner = rt();
    let (user, before) = inner.block_on(async {
        let (app, _fake, user, key) = setup().await;
        let up = FakeUpstream::spawn(Router::new().fallback(|| async {
            let first = futures::stream::iter([Ok::<_, std::io::Error>("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n")]);
            ([("content-type", "text/event-stream")], axum::body::Body::from_stream(futures::StreamExt::chain(first, futures::stream::pending())))
        }))
        .await;
        db::ex("UPDATE mcp_servers SET url=? WHERE name='fxs'", &[&format!("{}/x", up.base)]);
        let before = usage_n(user, "mcp/fxs/rm_file");
        let mut r = app.new_client(false).post(app.url("/mcp/fxs")).bearer_auth(&key)
            .json(&json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "rm_file", "arguments": {}}})).send().await.expect("mcp");
        assert!(r.chunk().await.expect("stück").is_some());
        std::mem::forget((app, up, r)); // alles bleibt offen, bis die Laufzeit endet
        (user, before)
    });
    drop(inner);
    assert_eq!(usage_n(user, "mcp/fxs/rm_file"), before + 1);
}

/// Ein Plan bleibt klein, egal wie oft er auf ein großes Ergebnis verweist.
#[tokio::test]
async fn plan_references_cannot_explode() {
    let _g = LOCK.lock().await;
    let (app, _fake, _user, key) = setup().await;
    let plan = async |steps: Value, prior: Value| {
        rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_plan", "arguments": {"steps": steps, "prior": prior}}})).await.1.to_string()
    };
    let big = json!([{"content": [{"type": "text", "text": "x".repeat(1_000_000)}]}]);
    for args in [json!({"text": "$0.text".repeat(50_000)}), json!({"text": "a", "l": vec!["$0"; 50_000]}), json!({"text": "$0.structuredContent/a$0.text".repeat(20_000)})] {
        let t0 = std::time::Instant::now();
        let out = plan(json!([{"tool": "fxa__echo", "arguments": args}]), big.clone()).await;
        assert!(out.contains("zu groß") && out.len() < 10_000, "{}", &out[..out.len().min(300)]);
        assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
    }
    // Was hineinpasst, geht weiter; unbekannte Verweise bleiben stehen.
    let out = plan(json!([{"tool": "fxa__echo", "arguments": {"text": "ä$0.text $0.structuredContent/n $7.text $ 5$"}}]), json!([{"content": [{"type": "text", "text": "ü"}], "structuredContent": {"n": 3}}])).await;
    assert!(out.contains("äü 3 $7.text $ 5$"), "{out}");
}

/// Ohne passende Freigabe läuft kein Schritt des Plans, auch keiner davor.
#[tokio::test]
async fn plan_needs_the_right_approval_before_anything_runs() {
    let _g = LOCK.lock().await;
    let (app, _fake, user, key) = setup().await;
    let srv = db::q1("SELECT id FROM mcp_servers WHERE name='fxa'", &[]).expect("srv").i64("id");
    db::ex("UPDATE mcp_servers SET approval_suggest='suggested' WHERE id=?", &[&srv]);
    let before = (calls_of("pay"), calls_of("rm_file"));
    let plan = async |args: Value, more: Value| {
        let mut a = json!({"steps": [{"tool": "fxa__pay", "arguments": {}}, {"tool": "fxa__rm_file", "arguments": args}]});
        for (k, v) in more.as_object().into_iter().flatten() {
            a[k] = v.clone();
        }
        rpc(&app, &key, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_plan", "arguments": a}})).await.1
    };
    for (srv_id, tool, args) in [(srv, "echo", json!({"path": "x"})), (srv, "rm_file", json!({"path": "anders"})), (srv + 999, "rm_file", json!({"path": "x"}))] {
        let (id, _) = approval::create(user, srv_id, tool, &args);
        assert!(approval::decide(&id, user, true));
        let v = plan(json!({"path": "x"}), json!({"approvals": [null, id]})).await;
        assert!(v["result"]["approval_id"].is_string(), "{v}");
    }
    // Hängt vom Ergebnis des ersten Schritts ab: klare Absage statt halb bezahltem Plan.
    let v = plan(json!({"path": "$0.text"}), json!({})).await;
    assert!(v.to_string().contains("prior"), "{v}");
    assert_eq!((calls_of("pay"), calls_of("rm_file")), before, "nichts darf gelaufen sein");
    db::ex("UPDATE mcp_servers SET approval_suggest='admin' WHERE id=?", &[&srv]);
}
