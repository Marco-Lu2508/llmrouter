//! Port von test_passthrough (gw_pass) – Fake-Provider auf 127.0.0.1.
use std::collections::HashMap;
use std::sync::Mutex;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::Method;
use axum::response::Response;
use axum::routing::any;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::{LOCK, mkkey, mkuser};
use llmrouter::db::{self, RowExt};
use llmrouter::security;

pub static PT_SEEN: Mutex<Vec<HashMap<String, String>>> = Mutex::new(Vec::new());

async fn pt_echo(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let headers: HashMap<String, String> = parts.headers.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
    PT_SEEN.lock().unwrap().push(headers.clone());
    let rest = parts.uri.path().strip_prefix("/gwoa/v1/pt/").unwrap_or("").to_string();
    if rest == "stream" {
        let s = futures::stream::unfold(0, |i| async move {
            if i >= 3 {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            Some((Ok::<Bytes, std::io::Error>(Bytes::from(format!("data: {i}\n\n"))), i + 1))
        });
        return Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap();
    }
    let q: HashMap<String, String> = url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let body = json!({"method": parts.method.as_str(), "path": rest, "query": q, "auth": headers.get("authorization"),
        "body": String::from_utf8_lossy(&raw)});
    Response::builder().header("content-type", "application/json").header("x-request-id", "req-1").body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn test_passthrough() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let fake = FakeUpstream::spawn(Router::new().route("/gwoa/v1/pt/{*rest}", any(pt_echo))).await;
    PT_SEEN.lock().unwrap().clear();
    let admin = mkuser("gwadmin@example.org", "admin");
    let user = mkuser("gwuser@example.org", "user");
    let other = mkuser("gwother@example.org", "user");
    let (_, akey) = mkkey(admin, "t", false);
    let (_, ukey) = mkkey(user, "t", false);
    for (name, owner) in [("gw-openai", None), ("gw-privat", Some(other))] {
        db::ex("DELETE FROM providers WHERE name=?", &[&name]);
        crate::ins("providers", &[
            ("name", name.into()),
            ("label", name.to_uppercase().into()),
            ("type", "openai".into()),
            ("base_url", format!("{}/gwoa/v1", fake.base).into()),
            ("api_key_enc", security::encrypt("up-secret").into()),
            ("key_hint", security::hint("up-secret").into()),
            ("enabled", 1.into()),
            ("owner_user_id", owner.into()),
            ("created_at", db::now().into()),
        ]);
    }
    let c = app.new_client(false);
    let get = |path: &str, key: Option<&str>| {
        let mut r = c.get(app.url(path));
        if let Some(k) = key {
            r = r.header("authorization", format!("Bearer {k}"));
        }
        async move { r.send().await.expect("GET") }
    };
    let st = |r: &reqwest::Response| r.status().as_u16();
    assert_eq!(st(&get("/passthrough/gw-openai/pt/models", Some(&ukey)).await), 403);
    assert_eq!(st(&get("/passthrough/gw-openai/pt/models", None).await), 401);
    let n0 = db::q1("SELECT COUNT(*) n FROM audit WHERE action='passthrough'", &[]).unwrap().i64("n");
    let r = get("/passthrough/gw-openai/pt/models?limit=5&x=1", Some(&akey)).await;
    assert_eq!(st(&r), 200);
    assert_eq!(r.headers()["x-request-id"], "req-1");
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["query"], json!({"limit": "5", "x": "1"}));
    assert_eq!(j["auth"], "Bearer up-secret");
    assert!(!json!(PT_SEEN.lock().unwrap().last().unwrap()).to_string().contains(&akey));
    let r = c.post(app.url("/passthrough/gw-openai/pt/files/abc")).header("authorization", format!("Bearer {akey}"))
        .header("content-type", "application/json").header("openai-beta", "assistants=v2").body("{\"a\":1}").send().await.unwrap();
    let j: Value = r.json().await.unwrap();
    assert!(j["method"] == "POST" && j["body"] == "{\"a\":1}");
    assert_eq!(PT_SEEN.lock().unwrap().last().unwrap()["openai-beta"], "assistants=v2");
    let r = c.request(Method::DELETE, app.url("/passthrough/gw-openai/pt/files/abc")).header("authorization", format!("Bearer {akey}")).send().await.unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["method"], "DELETE");
    let r = get("/passthrough/gw-openai/pt/stream", Some(&akey)).await;
    assert_eq!(r.text().await.unwrap(), "data: 0\n\ndata: 1\n\ndata: 2\n\n");
    let rows = db::q("SELECT * FROM audit WHERE action='passthrough' ORDER BY id", &[]);
    assert_eq!(rows.len() as i64 - n0, 4);
    let d: Value = serde_json::from_str(rows[rows.len() - 3].str("detail")).unwrap();
    assert_eq!(d, json!({"provider": "gw-openai", "method": "POST", "path": "/pt/files/abc", "status": 200, "ms": d["ms"]}));
    assert!(rows.last().unwrap().i64("user_id") == admin && !rows[n0 as usize].str("detail").contains("limit=5"));
    // Pfad-Tricks, unbekannte und private Provider
    let s = st(&get("/passthrough/gw-openai/pt/../../x", Some(&akey)).await);
    assert!(s == 400 || s == 404);
    // %2e%2e roh senden (reqwest/url würde es zu „..“ normalisieren)
    let raw = raw_get(&app, "/passthrough/gw-openai/pt/%2e%2e/x", &akey).await;
    assert!(raw.starts_with("HTTP/1.1 400"), "{raw}");
    assert_eq!(st(&get("/passthrough/nope/x", Some(&akey)).await), 404);
    assert_eq!(st(&get("/passthrough/gw-privat/pt/x", Some(&akey)).await), 404); // gehört gwother
}

/// R4-1/R4-10: Management-Key und org-gesperrter Key werden am Passthrough abgewiesen.
#[tokio::test]
async fn test_passthrough_gate_blocks() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let fake = FakeUpstream::spawn(Router::new().route("/gwoa/v1/pt/{*rest}", any(pt_echo))).await;
    let admin = mkuser("gwadmin@example.org", "admin");
    db::ex("DELETE FROM providers WHERE name='gw-sec-openai'", &[]);
    crate::ins("providers", &[
        ("name", "gw-sec-openai".into()),
        ("label", "GW-SEC-OPENAI".into()),
        ("type", "openai".into()),
        ("base_url", format!("{}/gwoa/v1", fake.base).into()),
        ("api_key_enc", security::encrypt("up-secret").into()),
        ("key_hint", security::hint("up-secret").into()),
        ("enabled", 1.into()),
        ("owner_user_id", Value::Null),
        ("created_at", db::now().into()),
    ]);
    let (_, akey) = mkkey(admin, "t", false);
    let (mkey_id, mkey) = mkkey(admin, "t", true);
    let (okey_id, okey) = mkkey(admin, "t", false);
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE id=?", &[&okey_id]);
    let c = app.new_client(false);
    let st = |r: &reqwest::Response| r.status().as_u16();
    let before = PT_SEEN.lock().unwrap().len();
    let r = c.get(app.url("/passthrough/gw-sec-openai/pt/models")).header("authorization", format!("Bearer {mkey}")).send().await.unwrap();
    assert_eq!(st(&r), 403, "Management-Key");
    let r = c.get(app.url("/passthrough/gw-sec-openai/pt/models")).header("authorization", format!("Bearer {okey}")).send().await.unwrap();
    assert_eq!(st(&r), 403, "org_disabled-Key");
    assert_eq!(PT_SEEN.lock().unwrap().len(), before, "kein Upstream-Call");
    let _ = (mkey_id, akey);
}

/// GET ohne URL-Normalisierung über einen rohen TCP-Socket → Antwort-Text.
async fn raw_get(app: &TestApp, path: &str, key: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let host = app.base_url.trim_start_matches("http://").to_string();
    let mut s = tokio::net::TcpStream::connect(&host).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {key}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}
