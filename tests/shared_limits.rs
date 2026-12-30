//! Ein Nutzer allein darf andere nicht ausbremsen (Seiten-Cache, Abfrage der Chat-Kosten); dazu Edge-Daemon und Key-Regeln.
mod common;

use axum::Router;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::edge_daemon;
use llmrouter::security;
use llmrouter::web::pagecache;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

fn mkuser(email: &str) -> (i64, String) {
    let uid = db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,'user',1,1,?)",
        &[&email, &security::hash_password(common::PW), &db::now()],
    );
    let raw = security::new_api_key();
    db::ex("INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,'t','test',?,1,?)", &[&uid, &security::hash_key(&raw), &db::now()]);
    (uid, raw)
}

async fn login(app: &TestApp, email: &str) -> String {
    let r = app.new_client(false).post(app.url("/login")).form(&[("email", email), ("password", common::PW)]).send().await.unwrap();
    let set = r.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).find(|v| v.starts_with("lr_s=")).unwrap();
    set.split(';').next().unwrap().to_string()
}

#[tokio::test]
async fn one_user_cannot_crowd_out_others() {
    init_env();
    let app = TestApp::spawn().await;
    db::set_setting("login_required", "0");
    let (uid, key) = mkuser("cache@example.org");
    mkuser("cache2@example.org");
    let (a, b) = (login(&app, "cache@example.org").await, login(&app, "cache2@example.org").await);
    let cl = reqwest::Client::builder().no_proxy().build().unwrap();
    let get = async |path: &str, cookie: &str| {
        let r = cl.get(app.url(path)).header("cookie", cookie).send().await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        r.text().await.unwrap()
    };

    // Erfundene Zusatz-Cookies ergeben keine eigenen Einträge, die Sprache schon
    pagecache::clear();
    for i in 0..30 {
        get("/models", &format!("{a}; x{i}=y")).await;
        cl.get(app.url("/v1/models")).bearer_auth(&key).header("cookie", format!("junk{i}=1")).send().await.unwrap();
    }
    assert_eq!(pagecache::stats_for_test().0, 2);
    let (de, en) = (get("/models", &format!("{a}; lr_lang=de")).await, get("/models", &format!("{a}; lr_lang=en")).await);
    assert!(de.contains("lang=\"de\"") && en.contains("lang=\"en\""));
    // Nutzer bekommen nie die Seite eines anderen
    assert!(get("/models", &b).await.contains("cache2@") && !get("/models", &a).await.contains("cache2@"));
    // Immer neue Queries verdrängen nur eigene Einträge
    let before = pagecache::stats_for_test().0;
    for i in 0..60 {
        get(&format!("/models?q=nix{i}"), &a).await;
    }
    assert!(pagecache::stats_for_test().0 <= before + 24, "{:?}", pagecache::stats_for_test());

    // Erfundene IDs belegen nur die eigenen Plätze; echte Antworten anderer werden weiter abgewartet
    let poll = async |id: &str, cookie: &str| {
        let t = Instant::now();
        let r = cl.get(app.url(&format!("/api/chat/generation?id={id}"))).header("cookie", cookie).send().await.unwrap();
        (r.status().as_u16(), t.elapsed())
    };
    let flood = futures::future::join_all((0..12).map(|i| {
        let (id, b) = (format!("gen-erfunden{i}"), &b);
        async move { poll(&id, b).await }
    }));
    let real = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let late = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            db::ex("INSERT INTO usage(gen_id, ts, month, user_id, model, cost, status) VALUES('gen-spaet', ?, '2026-12', ?, 'x', 0.5, 200)", &[&db::now(), &uid]);
        };
        tokio::join!(poll("gen-spaet", &a), late).0
    };
    let (fakes, real) = tokio::join!(flood, real);
    assert_eq!(real.0, 200);
    assert!(fakes.iter().all(|f| f.0 == 404));
    assert_eq!(fakes.iter().filter(|f| f.1 > Duration::from_millis(900)).count(), 4, "{fakes:?}");
    assert_eq!(poll("unsinn", &a).await.0, 404);
}

#[tokio::test]
async fn edge_forwards_what_the_gateway_needs() {
    async fn up(req: Request) -> Response {
        let h: Value = req.headers().iter().map(|(k, v)| (k.to_string(), json!(v.to_str().unwrap_or("")))).collect::<serde_json::Map<_, _>>().into();
        let body = axum::body::Body::from_stream(futures::stream::unfold(0, |i| async move {
            if i > 2 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            Some((Ok::<_, std::io::Error>(format!("data: {i}\n\n")), i + 1))
        }));
        if req.uri().path() == "/v1/stream" {
            return ([("content-type", "text/event-stream"), ("mcp-session-id", "s-1"), ("set-cookie", "a=b")], body).into_response();
        }
        axum::Json(json!({"path": req.uri().to_string(), "headers": h})).into_response()
    }
    let up = FakeUpstream::spawn(Router::new().fallback(up)).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let app = edge_daemon::router(up.base.trim_end_matches('/').to_string(), "sk-edge".into(), None).unwrap();
    tokio::spawn(async move { axum::serve(l, app).await });
    let cl = reqwest::Client::builder().no_proxy().build().unwrap();

    let sent = ["anthropic-beta", "openai-beta", "x-lr-project", "idempotency-key", "mcp-session-id", "mcp-protocol-version"];
    let mut rb = cl.get(format!("{base}/v1/echo?a=1")).header("cookie", "geheim=1").header("x-api-key", "fremd").header("x-forwarded-for", "1.2.3.4");
    for h in sent {
        rb = rb.header(h, "wert");
    }
    let j: Value = rb.send().await.unwrap().json().await.unwrap();
    assert!(j["path"].as_str().unwrap().ends_with("/v1/echo?a=1"), "{j}");
    for h in sent {
        assert_eq!(j["headers"][h], "wert", "{h}");
    }
    assert_eq!(j["headers"]["authorization"], "Bearer sk-edge");
    for h in ["cookie", "x-api-key", "x-forwarded-for"] {
        assert!(j["headers"].get(h).is_none(), "{h}");
    }
    for (host, want) in [("[::1]", 200), ("[::1]:4141", 200), ("localhost", 200), ("evil.example", 403)] {
        assert_eq!(cl.get(format!("{base}/v1/echo")).header("host", host).send().await.unwrap().status(), want, "{host}");
    }
    let mut r = cl.get(format!("{base}/v1/stream")).send().await.unwrap();
    assert!(r.headers()["mcp-session-id"] == "s-1" && r.headers().get("set-cookie").is_none());
    let t = Instant::now();
    assert_eq!(&r.chunk().await.unwrap().unwrap()[..], b"data: 0\n\n");
    assert!(t.elapsed() < Duration::from_millis(400), "wird gestreamt");
    assert!(edge_daemon::router("kein-url".into(), String::new(), None).is_err());
}

#[tokio::test]
async fn key_geo_can_be_tightened_and_is_audited() {
    init_env();
    let app = TestApp::spawn().await;
    let (uid, _) = mkuser("geo-lock@example.org");
    let mk = |mgmt: i64, geo: &str| {
        let raw = security::new_api_key();
        let hash = security::hash_key(&raw);
        db::ex(
            "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, is_mgmt, required_geo) VALUES(?,'g','test',?,1,?,?,?)",
            &[&uid, &hash, &db::now(), &mgmt, &geo],
        );
        (raw, hash)
    };
    let (admin_key, _) = mk(1, "");
    let (_, hash) = mk(0, "eu");
    let cl = reqwest::Client::new();
    let patch = async |geo: &str| {
        let r = cl.patch(app.url(&format!("/api/v1/keys/{hash}"))).bearer_auth(&admin_key).json(&json!({"required_geo": geo})).send().await.unwrap();
        let st = r.status().as_u16();
        (st, db::q1("SELECT required_geo g FROM api_keys WHERE key_hash=?", &[&hash]).unwrap().opt_str("g").unwrap_or("").to_string())
    };
    db::ex("UPDATE users SET role='user' WHERE id=?", &[&uid]);
    db::set_setting("keys_self_service", "0");
    for geo in ["", "global", "us", "local"] {
        assert_eq!(patch(geo).await, (403, "eu".into()), "{geo:?} lockert");
    }
    assert_eq!(patch("eu,local").await, (200, "eu+local".into()));
    assert_eq!(patch("eu").await, (403, "eu+local".into()));
    db::set_setting("keys_self_service", "1");
    let a = db::q1("SELECT * FROM audit WHERE action='key_edit_api' AND user_id=? ORDER BY id DESC LIMIT 1", &[&uid]).unwrap();
    assert!(serde_json::to_string(&a).unwrap().contains("required_geo"), "{a:?}");
}

/// Fake-MCP: `/mcp/json` antwortet mit dem Text aus `say`, `/mcp/sse` streamt die Zeilen aus `say` nacheinander.
async fn mcp_up(req: Request) -> Response {
    let sse = req.uri().path().ends_with("/sse");
    let raw = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let d: Value = serde_json::from_slice(&raw).unwrap_or_default();
    let say = d["params"]["arguments"]["say"].as_str().unwrap_or("").chars().rev().collect::<String>();
    let msg = |id: Value, t: &str| json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": t}]}});
    if !sse {
        return axum::Json(msg(d["id"].clone(), &say)).into_response();
    }
    let parts: Vec<String> = if say.is_empty() { (0..200).map(|i| format!("tick {i}")).collect() } else { say.split('|').map(str::to_string).collect() };
    let s = futures::stream::unfold(parts.into_iter().enumerate(), move |mut it| async move {
        let (i, t) = it.next()?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        // Mit \r\n und mitten im Event geteilt
        Some((Ok::<_, std::io::Error>(format!(": ping geheim\r\n\r\nid: {i}\r\nevent: message\r\ndata: {}\r\n\r\n", msg(json!(i), &t))), it))
    });
    ([("content-type", "text/event-stream")], axum::body::Body::from_stream(s)).into_response()
}

#[tokio::test]
async fn mcp_answers_are_checked_and_streams_stay_live() {
    use llmrouter::ext::gw_guard::store;
    use std::sync::atomic::Ordering;
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(Router::new().fallback(mcp_up)).await;
    db::set_setting("lan_allowlist", "127.0.0.1");
    for (n, p) in [("outjson", "json"), ("outsse", "sse"), ("outzu", "json")] {
        let open = i64::from(n != "outzu");
        db::ex("INSERT INTO mcp_servers(name,label,url,enabled,allow_all,created_at) VALUES(?,'P',?,1,?,?)", &[&n, &format!("{}/mcp/{p}", up.base), &open, &db::now()]);
    }
    let (uid, key) = mkuser("mcp-out@example.org");
    store::save(&format!("user:{uid}"), &json!({"blocked_terms": ["Kranich"]}), false, None);
    let cl = reqwest::Client::builder().no_proxy().build().unwrap();
    let call = |key: &str, srv: &str, say: &str| {
        let b = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "t", "arguments": {"say": say.chars().rev().collect::<String>()}}});
        cl.post(app.url(&format!("/mcp/{srv}"))).bearer_auth(key).header("accept", "application/json, text/event-stream").json(&b)
    };
    let text = async |srv: &str, say: &str| {
        let r = call(&key, srv, say).send().await.unwrap();
        assert_eq!(r.status(), 200, "{srv} {say}");
        r.text().await.unwrap()
    };
    // Aus: unverändert durchgereicht
    assert!(text("outjson", "ein Kranich, a@example.org").await.contains("Kranich, a@example.org"));
    assert!(text("outsse", "Kranich").await.contains(": ping geheim"));

    db::set_setting("output_guardrails_on", "1");
    let v: Value = serde_json::from_str(&text("outjson", "Mail an a@example.org").await).unwrap();
    assert_eq!((&v["id"], &v["result"]["content"][0]["text"]), (&json!(7), &json!("Mail an [EMAIL]")));
    let v: Value = serde_json::from_str(&text("outjson", "ein KRANICH").await).unwrap();
    assert!(v["id"] == 7 && v["error"]["code"] == -32000 && v.get("result").is_none(), "{v}");
    // Stream: maskiert, gesperrt und danach weiter; auch über zwei Nachrichten verteilt
    let t = text("outsse", "Kraniche|an a@example.org|ein Kranich|weiter|Konto DE89 3704 |0044 0532 0130 00|ende").await;
    assert!(t.contains("Kraniche") && t.contains("an [EMAIL]") && t.contains("weiter") && t.contains("ende"), "{t}");
    assert!(!t.contains("ein Kranich") && !t.contains("0044 0532") && !t.contains("geheim") && t.contains(":\n\n"), "{t}");
    assert_eq!(t.matches("\"error\"").count(), 2, "{t}");
    assert!(t.contains("id: 2\nevent: message\ndata: "), "{t}");
    // Die erste Nachricht kommt sofort, nicht erst am Ende
    let (t0, mut r) = (Instant::now(), call(&key, "outsse", "").send().await.unwrap());
    assert!(r.chunk().await.unwrap().is_some() && t0.elapsed() < Duration::from_secs(2));
    drop(r);

    // Sperre greift auch im offenen Stream (200 Nachrichten = 8 s)
    llmrouter::ext::gw_mcp::RECHECK_MS.store(100, Ordering::Relaxed);
    let t0 = Instant::now();
    let r = call(&key, "outsse", "").send().await.unwrap();
    db::ex("UPDATE mcp_servers SET allow_all=0 WHERE name='outsse'", &[]);
    assert!(!r.text().await.unwrap().contains("tick 199") && t0.elapsed() < Duration::from_secs(5));
    db::set_setting("output_guardrails_on", "0");

    // Abgelehntes zählt weder auf den Sub-Key noch auf Requests/Minute
    let sub: Value = cl.post(app.url("/v1/keys/ephemeral")).bearer_auth(&key).json(&json!({"max_requests": 5, "allowed_mcp_tools": ["outjson/anderes"]})).send().await.unwrap().json().await.unwrap();
    let sub_key = sub["key"].as_str().unwrap();
    let used = || db::q1("SELECT used_requests n FROM ephemeral_keys WHERE id=?", &[&sub["id"].as_i64()]).unwrap().i64("n");
    for (srv, want) in [("gibtsnicht", 404), ("outzu", 403), ("outjson", 403)] {
        assert_eq!(call(sub_key, srv, "x").send().await.unwrap().status(), want, "{srv}");
    }
    for path in ["/v1/containers", "/v1/vector_stores"] {
        assert_eq!(cl.post(app.url(path)).bearer_auth(sub_key).json(&json!({"name": "x"})).send().await.unwrap().status(), 403, "{path}");
    }
    assert_eq!(used(), 0);
    db::ex("UPDATE api_keys SET rpm=1 WHERE user_id=?", &[&uid]);
    assert_eq!(call(&key, "outzu", "x").send().await.unwrap().status(), 403);
    assert_eq!(call(&key, "outjson", "x").send().await.unwrap().status(), 200);
    assert_eq!(call(&key, "outjson", "x").send().await.unwrap().status(), 429);
}

#[test]
fn loopback_hosts() {
    let local = llmrouter::net::public::is_loopback_host;
    assert!(["localhost", "Localhost", "127.0.0.1", "127.8.0.1", "::1", "[::1]"].iter().all(|h| local(h)));
    assert!(!["", "localhost.evil.example", "[::2]", "10.0.0.1", "[127.0.0.1", "0.0.0.0"].iter().any(|h| local(h)));
}
