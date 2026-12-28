//! Port von test_mcp_gateway (gw_mcp) – Fake-MCP-Upstreams auf 127.0.0.1.
use std::collections::HashMap;
use std::sync::Mutex;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{any, post};
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::{LOCK, login, logout, mkkey, mkuser, no_inline};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::gw_mcp::rpc_method;
use llmrouter::security;

#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub static MCP_SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());

pub fn last_seen() -> Seen {
    MCP_SEEN.lock().unwrap().last().cloned().expect("keine Upstream-Anfrage")
}

fn rec(method: &str, req: &axum::http::HeaderMap, body: &[u8]) {
    let headers = req.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
    MCP_SEEN.lock().unwrap().push(Seen { method: method.to_string(), headers, body: body.to_vec() });
}

fn sse_stream(chunks: Vec<(u64, String)>) -> Body {
    let s = futures::stream::unfold(chunks.into_iter(), |mut it| async move {
        let (delay, c) = it.next()?;
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        Some((Ok::<Bytes, std::io::Error>(Bytes::from(c)), it))
    });
    Body::from_stream(s)
}

async fn mcp_json(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    rec(parts.method.as_str(), &parts.headers, &raw);
    let json_resp = |st: u16, v: Value, extra: &[(&str, &str)]| {
        let mut r = Response::builder().status(st).header("content-type", "application/json");
        for (k, x) in extra {
            r = r.header(*k, *x);
        }
        r.body(Body::from(v.to_string())).unwrap()
    };
    if parts.headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer up-token") {
        return json_resp(401, json!({"error": "unauthorized"}), &[("www-authenticate", "Bearer realm=up")]);
    }
    match parts.method.as_str() {
        "DELETE" => Response::builder().status(StatusCode::OK).body(Body::empty()).unwrap(),
        "GET" => {
            let last = parts.headers.get("last-event-id").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let d = json!({"jsonrpc": "2.0", "method": "notifications/ping", "last": last});
            // Python json.dumps: Trenner ", " / ": "
            let line = format!("id: 7\nevent: message\ndata: {}\n\n", llmrouter::pyjson::dumps(&d));
            Response::builder().header("content-type", "text/event-stream").body(sse_stream(vec![(0, line)])).unwrap()
        }
        _ => {
            let d: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            match d["method"].as_str() {
                Some("initialize") => json_resp(
                    200,
                    json!({"jsonrpc": "2.0", "id": d["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake-mcp", "version": "1.2"}}}),
                    &[("mcp-session-id", "sess-42")],
                ),
                Some("tools/call") => {
                    let ort = d["params"]["arguments"]["ort"].as_str().unwrap_or("");
                    json_resp(200, json!({"jsonrpc": "2.0", "id": d["id"], "result": {"content": [{"type": "text", "text": format!("Sonne in {ort}")}]}}), &[])
                }
                _ => json_resp(200, json!({"jsonrpc": "2.0", "id": d["id"], "result": {}}), &[]),
            }
        }
    }
}

async fn mcp_sse(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    rec("POST-SSE", &parts.headers, &raw);
    let d: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let a = format!("event: message\ndata: {}\n\n", json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}));
    let b = format!("event: message\ndata: {}\n\n", json!({"jsonrpc": "2.0", "id": d["id"], "result": {"tools": [{"name": "wetter"}]}}));
    Response::builder()
        .header("content-type", "text/event-stream")
        .header("mcp-session-id", "sess-sse")
        .body(sse_stream(vec![(0, a), (50, b)]))
        .unwrap()
}

pub fn fake_router() -> Router {
    Router::new().route("/mcpup/json", any(mcp_json)).route("/mcpup/sse", post(mcp_sse))
}

fn loc(r: &reqwest::Response) -> String {
    r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

fn loc_param(l: &str, k: &str) -> Option<String> {
    let u = url::Url::parse(&format!("http://x{l}")).ok()?;
    u.query_pairs().find(|(kk, _)| kk == k).map(|(_, v)| v.into_owned())
}

async fn mcp_post(app: &TestApp, key: &str, name: &str, payload: &Value, extra: &[(&str, &str)]) -> reqwest::Response {
    let mut r = app
        .new_client(false)
        .post(app.url(&format!("/mcp/{name}")))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(payload.to_string());
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    r.send().await.expect("POST /mcp")
}

#[tokio::test]
async fn test_mcp_gateway() {
    let _g = LOCK.lock().await;
    unsafe { std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1"); }
    let mut app = TestApp::spawn().await;
    let fake = FakeUpstream::spawn(fake_router()).await;
    let up = fake.base.clone();
    MCP_SEEN.lock().unwrap().clear();
    db::ex("DELETE FROM mcp_servers", &[]);
    let admin = mkuser("gwadmin@example.org", "admin");
    let user = mkuser("gwuser@example.org", "user");
    let other = mkuser("gwother@example.org", "user");
    let (_, ukey) = mkkey(user, "t", false);
    let (_, okey) = mkkey(other, "t", false);
    let _ = admin;
    login(&mut app, "gwadmin@example.org");
    let page = app.get("/admin/mcp").await;
    assert_eq!(page.status().as_u16(), 200);
    let t = TestApp::csrf_of(&page.text().await.unwrap_or_default()).unwrap_or_default();
    let r = app.post_form("/admin/mcp/save", &[("csrf", &t), ("name", "Bad Name!"), ("url", &format!("{up}/mcpup/json"))]).await;
    assert!(loc(&r).contains("err="));
    let r = app
        .post_form("/admin/mcp/save", &[("csrf", &t), ("name", "wetter"), ("label", "Wetter"), ("url", &format!("{up}/mcpup/json")),
            ("auth_header", "Authorization: Bearer up-token"), ("enabled", "1")])
        .await;
    assert_eq!(r.status().as_u16(), 303);
    app.post_form("/admin/mcp/save", &[("csrf", &t), ("name", "stream"), ("url", &format!("{up}/mcpup/sse")), ("enabled", "1"), ("allow_all", "1"),
        ("auth_header", "Authorization: Bearer up-token")]).await;
    let srv = db::q1("SELECT * FROM mcp_servers WHERE name='wetter'", &[]).expect("Server");
    assert!(!srv.str("auth_header_enc").contains("up-token"));
    let page = app.get_text("/admin/mcp").await;
    assert!(!page.contains("up-token") && page.contains("Authorization: …"));
    no_inline(&page);
    // Test-Button: initialize
    let sid = srv.i64("id");
    let r = app.post_form(&format!("/admin/mcp/{sid}/test"), &[("csrf", &t)]).await;
    let l = loc(&r);
    assert!(l.contains("msg=") && loc_param(&l, "msg").unwrap_or_default().contains("fake-mcp"), "{l}");
    let s = last_seen();
    assert!(s.method == "DELETE" && s.headers["mcp-session-id"] == "sess-42");

    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}});
    let st = |r: &reqwest::Response| r.status().as_u16();
    // Auth
    assert_eq!(st(&mcp_post(&app, "sk-lr-falsch", "wetter", &init, &[]).await), 401);
    // nicht freigegeben → 403, unbekannt → 404
    assert_eq!(st(&mcp_post(&app, &ukey, "wetter", &init, &[]).await), 403);
    assert_eq!(st(&mcp_post(&app, &ukey, "gibtsnicht", &init, &[]).await), 404);
    db::ex("UPDATE mcp_servers SET allowed_user_ids=? WHERE name='wetter'", &[&json!([user]).to_string()]);
    let r = mcp_post(&app, &ukey, "wetter", &init, &[("mcp-protocol-version", "2025-06-18"), ("cookie", "x=1")]).await;
    assert_eq!(st(&r), 200);
    assert_eq!(r.headers()["mcp-session-id"], "sess-42");
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["result"]["serverInfo"]["name"], "fake-mcp");
    let h = last_seen().headers;
    assert!(h["authorization"] == "Bearer up-token" && !json!(h).to_string().contains(&ukey));
    assert!(h["mcp-protocol-version"] == "2025-06-18" && !h.contains_key("cookie") && h["accept"].starts_with("application/json"));
    // tools/call mit Session
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "wetter", "arguments": {"ort": "Ulm"}}});
    let r = mcp_post(&app, &ukey, "wetter", &call, &[("mcp-session-id", "sess-42")]).await;
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["result"]["content"][0]["text"], "Sonne in Ulm");
    assert_eq!(last_seen().headers["mcp-session-id"], "sess-42");
    assert_eq!(serde_json::from_slice::<Value>(&last_seen().body).unwrap(), call); // Body unverändert durchgereicht
    // GET (SSE) mit Last-Event-ID, DELETE
    let c = app.new_client(false);
    let r = c.get(app.url("/mcp/wetter")).header("authorization", format!("Bearer {ukey}")).header("accept", "text/event-stream").header("last-event-id", "6").send().await.unwrap();
    assert_eq!(st(&r), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let txt = r.text().await.unwrap_or_default();
    assert!(txt.contains("notifications/ping") && txt.contains("\"last\": \"6\""), "{txt}");
    let r = c.delete(app.url("/mcp/wetter")).header("authorization", format!("Bearer {ukey}")).header("mcp-session-id", "sess-42").send().await.unwrap();
    assert!(st(&r) == 200 && last_seen().method == "DELETE");
    // SSE-Antwort auf POST wird durchgestreamt
    let r = mcp_post(&app, &okey, "stream", &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}), &[]).await;
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream") && r.headers()["mcp-session-id"] == "sess-sse");
    let txt = r.text().await.unwrap_or_default();
    assert!(txt.contains("notifications/progress") && txt.contains("\"tools\""));
    // Upstream-Auth kaputt → 502 ohne WWW-Authenticate
    db::ex("UPDATE mcp_servers SET auth_header_enc=? WHERE name='wetter'", &[&security::encrypt("Authorization: Bearer falsch")]);
    let r = mcp_post(&app, &ukey, "wetter", &init, &[]).await;
    assert!(st(&r) == 502 && !r.headers().contains_key("www-authenticate"));
    db::ex("UPDATE mcp_servers SET auth_header_enc=?, enabled=0 WHERE name='wetter'", &[&security::encrypt("Authorization: Bearer up-token")]);
    assert_eq!(st(&mcp_post(&app, &ukey, "wetter", &init, &[]).await), 403);
    db::ex("UPDATE mcp_servers SET enabled=1 WHERE name='wetter'", &[]);
    // Log ohne Inhalte
    let log = db::q("SELECT * FROM mcp_log WHERE user_id=? ORDER BY id", &[&user]);
    let methods: Vec<String> = log.iter().map(|x| x.str("method").to_string()).collect();
    for m in ["initialize", "tools/call wetter", "GET", "DELETE"] {
        assert!(methods.iter().any(|x| x == m), "{m} fehlt in {methods:?}");
    }
    assert!(!methods.iter().any(|m| m.contains("Ulm")) && log.iter().all(|x| x.opt_i64("ms").is_some()));
    let batch = json!([{"method": "initialize"}, {"method": "tools/call", "params": {"name": "x"}}, {"method": "ping"}, {"method": "ping"}]);
    assert_eq!(rpc_method(batch.to_string().as_bytes()), "initialize, tools/call x, ping …");
    // Nutzer-Seite mit Snippets
    login(&mut app, "gwuser@example.org");
    let p = app.get_text("/settings/mcp").await;
    assert!(p.contains("claude mcp add --transport http wetter") && p.contains("/mcp/wetter") && p.contains("\"type\": \"remote\"") && p.contains("mcpServers"));
    assert!(p.contains("/mcp/stream") && !p.contains("up-token"));
    no_inline(&p);
    login(&mut app, "gwother@example.org");
    let p = app.get_text("/settings/mcp").await;
    assert!(!p.contains("/mcp/wetter") && p.contains("/mcp/stream"));
    // Admin-Log-Seite + Löschen
    login(&mut app, "gwadmin@example.org");
    let html = app.get_text("/admin/mcp").await;
    let t = TestApp::csrf_of(&html).unwrap_or_default();
    assert!(html.contains("tools/call wetter"));
    app.post_form(&format!("/admin/mcp/{sid}/delete"), &[("csrf", &t)]).await;
    assert!(db::q1("SELECT 1 FROM mcp_servers WHERE name='wetter'", &[]).is_none());
    logout(&mut app);
}

#[tokio::test]
async fn test_mcp_gate_and_session_binding() {
    let _g = LOCK.lock().await;
    unsafe { std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1"); }
    let app = TestApp::spawn().await;
    let fake = FakeUpstream::spawn(fake_router()).await;
    let up = fake.base.clone();
    db::ex("DELETE FROM mcp_servers WHERE name='secwetter'", &[]);
    let a = mkuser("sec-mcp-a@example.org", "user");
    let b = mkuser("sec-mcp-b@example.org", "user");
    let c = mkuser("sec-mcp-c@example.org", "user");
    let (_, ka) = mkkey(a, "t", false);
    let (_, kb) = mkkey(b, "t", false);
    let (korg_id, korg) = mkkey(a, "t", false);
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE id=?", &[&korg_id]);
    let (_, kmgmt) = mkkey(a, "t", true);
    let (kexp_id, kexp) = mkkey(a, "t", false);
    db::ex("UPDATE api_keys SET expires_at=? WHERE id=?", &[&(db::now() - 10.0), &kexp_id]);
    let tid = db::ex("INSERT INTO teams(name,slug,created_at) VALUES('SecTeam','sec-team-mcp',?)", &[&db::now()]);
    let (kteamd_id, kteamd) = mkkey(a, "t", false);
    db::ex("UPDATE api_keys SET team_id=?, team_disabled=1 WHERE id=?", &[&tid, &kteamd_id]);
    db::ex("INSERT INTO team_members(team_id,user_id,role,added_at) VALUES(?,?, 'member',?)", &[&tid, &a, &db::now()]);
    let (knomem_id, knomem) = mkkey(c, "t", false);
    db::ex("UPDATE api_keys SET team_id=? WHERE id=?", &[&tid, &knomem_id]);
    llmrouter::ext::teams::check::invalidate(Some(tid));
    db::ex(
        "INSERT INTO mcp_servers(name,label,url,auth_header_enc,enabled,allow_all,allowed_user_ids,created_at) VALUES('secwetter','Sec',?,?,1,1,?,?)",
        &[&format!("{up}/mcpup/json"), &security::encrypt("Authorization: Bearer up-token"), &json!([a, b]).to_string(), &db::now()],
    );
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}});
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "wetter", "arguments": {"ort": "Ulm"}}});
    let st = |r: &reqwest::Response| r.status().as_u16();
    MCP_SEEN.lock().unwrap().clear();
    let r = mcp_post(&app, &ka, "secwetter", &init, &[]).await;
    assert_eq!(st(&r), 200);
    assert_eq!(r.headers()["mcp-session-id"], "sess-42");
    // R4-9: B mit der Session-ID von A → Header wird nicht weitergereicht
    let r = mcp_post(&app, &kb, "secwetter", &call, &[("mcp-session-id", "sess-42")]).await;
    assert_eq!(st(&r), 200);
    assert!(!last_seen().headers.contains_key("mcp-session-id"), "fremde Session durchgereicht: {:?}", last_seen().headers);
    // A mit eigener Session → wird weitergereicht
    let r = mcp_post(&app, &ka, "secwetter", &call, &[("mcp-session-id", "sess-42")]).await;
    assert_eq!(st(&r), 200);
    assert_eq!(last_seen().headers["mcp-session-id"], "sess-42");
    // R4-1/R4-10: org-gesperrt, Management-Key, team-gesperrt, kein Mitglied, abgelaufen → kein Upstream-Call
    let before = MCP_SEEN.lock().unwrap().len();
    for (k, want) in [(&korg, 403u16), (&kmgmt, 403), (&kteamd, 403), (&knomem, 403), (&kexp, 401)] {
        let r = mcp_post(&app, k, "secwetter", &call, &[]).await;
        assert_eq!(st(&r), want, "key {k}");
    }
    assert_eq!(MCP_SEEN.lock().unwrap().len(), before);
    let _ = mcp_post(&app, &ka, "secwetter", &init, &[]).await;
    let c = reqwest::Client::new();
    let _ = c.delete(app.url("/mcp/secwetter")).header("authorization", format!("Bearer {ka}")).header("mcp-session-id", "sess-42").send().await;
    db::ex("DELETE FROM mcp_servers WHERE name='secwetter'", &[]);
}
