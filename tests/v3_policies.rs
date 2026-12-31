//! Regeln, die auf Umwegen verloren gehen könnten: Key-Rotation, externe Guardrails, Kaskade, Live-Sessions, MCP-Batch,
//! Passthrough, Gemini-Eingang, IdP-JWT und Prompts – jeweils über den echten HTTP-Weg.
mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::{access_groups, key_rotation};
use llmrouter::security;
use serde_json::{Value, json};

/// Ein Aufruf beim Fake: Pfad, Authorization-Header, Body.
type Log = Arc<Mutex<Vec<(String, String, Value)>>>;

/// Spielt Anbieter, Guardrail (`/guard`), MCP-Server (`/mcp`), Token-Endpunkt (`/token`) und JWKS (`/jwks`).
async fn reply(path: &str, body: &Value, raw: &str) -> Response {
    if path == "/guard" {
        return axum::Json(json!({"flagged": false})).into_response();
    }
    if path == "/token" {
        let secret = url::form_urlencoded::parse(raw.as_bytes()).find(|(k, _)| k == "client_secret").map(|(_, v)| v.into_owned()).unwrap_or_default();
        return axum::Json(json!({"access_token": format!("tok-{secret}"), "expires_in": 3600})).into_response();
    }
    if path == "/jwks" {
        return axum::Json(json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": "k1", "x": URL_SAFE_NO_PAD.encode(jwt_pair().1)}]})).into_response();
    }
    if path == "/v1/search" {
        let q = body["query"].as_str().unwrap_or("");
        if q.contains("langsam") {
            tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        }
        if q.contains("fehler") {
            return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "kaputt").into_response();
        }
        return if q.contains("html") { "<html>".into_response() } else { axum::Json(json!({"data": [{"title": "t"}]})).into_response() };
    }
    if path == "/mcp" {
        return axum::Json(json!([])).into_response();
    }
    let ask = body["messages"].as_array().and_then(|m| m.last()).map(|m| m["content"].to_string()).unwrap_or_default();
    let usage = json!({"prompt_tokens": 100, "completion_tokens": 100, "total_tokens": 200});
    if body["stream"] == json!(true) {
        let chunk = |delta: Value, fin: Value| json!({"id": "x", "object": "chat.completion.chunk", "model": "up", "choices": [{"index": 0, "delta": delta, "finish_reason": fin}]});
        let a = chunk(json!({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "wetter", "arguments": "{\"ort\":"}}]}), Value::Null);
        let b = chunk(json!({"tool_calls": [{"index": 0, "function": {"arguments": "\"Ulm\"}"}}]}), Value::Null);
        let mut c = chunk(json!({}), json!("tool_calls"));
        c["usage"] = usage;
        return ([("content-type", "text/event-stream")], format!("data: {a}\n\ndata: {b}\n\ndata: {c}\n\ndata: [DONE]\n\n")).into_response();
    }
    let text = if ask.contains("leer") { "" } else { "ok" };
    axum::Json(json!({"id": "x", "object": "chat.completion", "model": "up",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}], "usage": usage}))
    .into_response()
}

async fn fake() -> (FakeUpstream, Log) {
    let log: Log = Default::default();
    let l = log.clone();
    let r = Router::new().fallback(move |req: Request| {
        let l = l.clone();
        async move {
            let (parts, body) = req.into_parts();
            let raw: Bytes = axum::body::to_bytes(body, 1 << 22).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let auth = parts.headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let path = parts.uri.path().to_string();
            l.lock().unwrap().push((path.clone(), auth, v.clone()));
            reply(&path, &v, &String::from_utf8_lossy(&raw)).await
        }
    });
    (FakeUpstream::spawn(r).await, log)
}

fn hits(log: &Log, path: &str) -> usize {
    log.lock().unwrap().iter().filter(|(p, _, _)| p.starts_with(path)).count()
}

async fn setup() -> (TestApp, FakeUpstream, Log) {
    init_env();
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe { std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1") });
    let app = TestApp::spawn().await;
    let (up, log) = fake().await;
    (app, up, log)
}

fn mkuser(email: &str, role: &str) -> i64 {
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &security::hash_password(common::PW), &role, &db::now()],
    )
}

fn mkkey(uid: i64) -> (i64, String) {
    let raw = security::new_api_key();
    let id = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,'t','test',?,1,?)",
        &[&uid, &security::hash_key(&raw), &db::now()],
    );
    (id, raw)
}

fn mkprovider(name: &str, base: &str, key: &str) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,'openai',?,?,1,?,1)",
        &[&name, &name, &base, &security::encrypt(key), &db::now()],
    )
}

fn mkmodel(slug: &str, up: &FakeUpstream) {
    let pid = mkprovider(slug, &format!("{}/v1", up.base), "sk-up");
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'t',1,?)", &[&slug, &slug, &db::now()]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,max_output) VALUES(?,?,?,1.0,1.0,1,1000)",
        &[&mid, &pid, &slug],
    );
}

fn guardrail(uid: i64, up: &FakeUpstream) -> i64 {
    db::ex("INSERT INTO external_guardrails(user_id, engine, url) VALUES(?,'webhook',?)", &[&uid, &format!("{}/guard", up.base)])
}

fn chat(app: &TestApp, key: &str, model: &str, text: &str) -> reqwest::RequestBuilder {
    reqwest::Client::new()
        .post(app.url("/v1/chat/completions"))
        .bearer_auth(key)
        .json(&json!({"model": model, "messages": [{"role": "user", "content": text}], "max_tokens": 50}))
}

async fn status(r: reqwest::RequestBuilder) -> u16 {
    r.send().await.unwrap().status().as_u16()
}

async fn sub_key(app: &TestApp, key: &str, body: Value) -> String {
    let r = reqwest::Client::new().post(app.url("/v1/keys/ephemeral")).bearer_auth(key).json(&body).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    r.json::<Value>().await.unwrap()["key"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn rotation_keeps_every_restriction() {
    let (app, up, _) = setup().await;
    for m in ["rot/ok", "rot/nein"] {
        mkmodel(m, &up);
    }
    let uid = mkuser("pol-rot@example.org", "user");
    let (kid, _) = mkkey(uid);
    access_groups::upsert("pol-rot", &["rot/ok".into()], &[], &["bot".into()]);
    access_groups::assign(access_groups::Target::Key(kid), "pol-rot");
    llmrouter::ext::gw_guard::store::save(&format!("key:{kid}"), &json!({"blocked_terms": ["geheimwort"]}), true, None);
    let agent = db::ex("INSERT INTO a2a_agents(slug, name, endpoint_url, created_at) VALUES('pol-bot','B','https://a.example.org',?)", &[&db::now()]);
    db::ex("INSERT INTO a2a_grants(agent_id, key_id) VALUES(?,?)", &[&agent, &kid]);
    let later = db::now() + 3600.0;
    db::ex("INSERT INTO temp_budget_boosts(scope, extra_cost, expires_at, created_at) VALUES(?,5.0,?,?)", &[&format!("key:{kid}"), &later, &db::now()]);

    let rot = key_rotation::rotate_key(kid, uid, 60.0).unwrap();
    let new = &rot.new_key_raw;
    assert_eq!(status(chat(&app, new, "rot/ok", "hi")).await, 200);
    assert_eq!(status(chat(&app, new, "rot/nein", "hi")).await, 403, "Access Group ging verloren");
    assert_eq!(status(chat(&app, new, "rot/ok", "das geheimwort")).await, 400, "Guardrail ging verloren");
    assert!(db::q1("SELECT 1 FROM a2a_grants WHERE agent_id=? AND key_id=?", &[&agent, &rot.new_key_id]).is_some());
    assert!(db::q1("SELECT 1 FROM temp_budget_boosts WHERE scope=? AND extra_cost=5.0", &[&format!("key:{}", rot.new_key_id)]).is_some());
}

#[tokio::test]
async fn a_deleted_keys_id_is_not_handed_out_again() {
    let (_app, _up, _) = setup().await;
    let uid = mkuser("pol-ids@example.org", "user");
    let (kid, _) = mkkey(uid);
    let gone = key_rotation::rotate_key(kid, uid, 60.0).unwrap().new_key_id;
    db::ex("DELETE FROM api_keys WHERE id=?", &[&gone]);
    let next = key_rotation::rotate_key(kid, uid, 60.0).unwrap().new_key_id;
    assert!(next > gone, "ID {gone} wurde neu vergeben – Verbrauch und Regeln des alten Keys würden mitwandern");
}

#[tokio::test]
async fn external_guardrails_respect_residency_and_mask_pii() {
    let (app, up, log) = setup().await;
    mkmodel("gr/m", &up);
    let uid = mkuser("pol-guard@example.org", "user");
    let (_, key) = mkkey(uid);
    let rule = guardrail(uid, &up);
    assert_eq!(status(chat(&app, &key, "gr/m", "hi")).await, 200);
    assert_eq!(hits(&log, "/guard"), 1);

    let msg = json!([{"role": "user", "content": "hi"}]);
    let cl = reqwest::Client::new();
    let post = |b: Value| cl.post(app.url("/v1/chat/completions")).bearer_auth(&key).json(&b);
    for (why, r) in [
        ("Header", chat(&app, &key, "gr/m", "hi").header("x-lr-geo", "eu")),
        ("data_residency", post(json!({"model": "gr/m", "messages": msg, "provider": {"data_residency": "eu"}}))),
        ("Suffix", post(json!({"model": "gr/m:eu", "messages": msg}))),
        ("ZDR", post(json!({"model": "gr/m", "messages": msg, "provider": {"zdr": true}}))),
    ] {
        assert_eq!(status(r).await, 403, "{why}");
        assert_eq!(hits(&log, "/guard"), 1, "{why}: Prompt ging trotz Pflicht nach außen");
    }
    // `allow` lässt den Request weiter, gesendet wird trotzdem nichts
    db::ex("UPDATE external_guardrails SET on_error='allow' WHERE id=?", &[&rule]);
    chat(&app, &key, "gr/m", "hi").header("x-lr-geo", "eu").send().await.unwrap();
    assert_eq!(hits(&log, "/guard"), 1);
    // Zusage passt → wird geprüft
    db::ex("UPDATE external_guardrails SET geo='eu' WHERE id=?", &[&rule]);
    chat(&app, &key, "gr/m", "hi").header("x-lr-geo", "eu").send().await.unwrap();
    assert_eq!(hits(&log, "/guard"), 2);

    db::set_setting("pii_vault_on", "1");
    let st = status(chat(&app, &key, "gr/m", "Mail an max.muster@example.org")).await;
    db::set_setting("pii_vault_on", "0");
    assert_eq!(st, 200);
    let sent = log.lock().unwrap().iter().rfind(|(p, _, _)| p == "/guard").unwrap().2.to_string();
    assert!(sent.contains("<EMAIL>") && !sent.contains("max.muster"), "{sent}");
}

#[tokio::test]
async fn cascade_counts_every_step_and_obeys_no_fallback() {
    let (app, up, log) = setup().await;
    for m in ["cs/klein", "cs/gross"] {
        mkmodel(m, &up);
    }
    let uid = mkuser("pol-casc@example.org", "user");
    let (kid, key) = mkkey(uid);
    let casc = |key: &str, to: &str| chat(&app, key, "cs/klein", "leer").header("x-lr-cascade", "1").header("x-lr-cascade-model", to.to_string());
    let up_hits = || hits(&log, "/v1/chat");

    guardrail(uid, &up);
    assert_eq!(status(casc(&key, "cs/gross")).await, 200);
    assert_eq!((up_hits(), hits(&log, "/guard")), (2, 1), "zwei Stufen, aber nur eine Prüfung desselben Prompts");
    db::ex("DELETE FROM external_guardrails WHERE user_id=?", &[&uid]);

    // Alias des laufenden Modells: nicht auf sich selbst eskalieren
    assert_eq!(status(casc(&key, "klein")).await, 200);
    assert_eq!(up_hits(), 3);

    for (max, want) in [(1, 1), (2, 2)] {
        let sub = sub_key(&app, &key, json!({"max_cost": 5.0, "max_requests": max})).await;
        let before = up_hits();
        assert_eq!(status(casc(&sub, "cs/gross")).await, 200);
        assert_eq!(up_hits() - before, want, "max_requests={max}");
        let used = db::q1("SELECT used_requests n FROM ephemeral_keys WHERE key_hash=?", &[&security::hash_key(&sub)]).unwrap().i64("n");
        assert_eq!(used as usize, want);
    }
    db::ex("UPDATE api_keys SET no_fallback=1 WHERE id=?", &[&kid]);
    let before = up_hits();
    assert_eq!(status(casc(&key, "cs/gross")).await, 200);
    assert_eq!(up_hits() - before, 1, "no_fallback muss auch die Kaskade stoppen");
}

#[tokio::test]
async fn live_sessions_check_groups_and_isolate_sub_keys() {
    let (app, up, _) = setup().await;
    for m in ["lv/ok", "lv/gesperrtes"] {
        mkmodel(m, &up);
    }
    let uid = mkuser("pol-live@example.org", "user");
    let (kid, limited) = mkkey(uid);
    let (_, free) = mkkey(uid);
    access_groups::upsert("pol-live", &["lv/ok".into()], &[], &[]);
    access_groups::assign(access_groups::Target::Key(kid), "pol-live");
    let cl = reqwest::Client::new();
    let create = async |key: &str, model: &str| {
        let r = cl.post(app.url("/v1/live/sessions")).bearer_auth(key).json(&json!({"model": model})).send().await.unwrap();
        (r.status().as_u16(), r.json::<Value>().await.unwrap()["id"].as_str().unwrap_or("").to_string())
    };
    assert_eq!(create(&limited, "lv/gesperrtes").await.0, 403);
    assert_eq!(create(&limited, "gesperrtes").await.0, 403, "Alias");
    let (st, parent) = create(&limited, "lv/ok").await;
    assert_eq!(st, 201);
    let sub = sub_key(&app, &free, json!({"max_cost": 5.0})).await;
    let (st, own) = create(&sub, "lv/ok").await;
    assert_eq!(st, 201);
    for (key, id, want) in [(&sub, &parent, 404), (&sub, &own, 200), (&free, &own, 200)] {
        assert_eq!(status(cl.get(app.url(&format!("/v1/live/sessions/{id}"))).bearer_auth(key)).await, want);
    }
    assert_eq!(status(cl.delete(app.url(&format!("/v1/live/sessions/{parent}"))).bearer_auth(&sub)).await, 404);
    assert_eq!(status(cl.delete(app.url(&format!("/v1/live/sessions/{own}"))).bearer_auth(&sub)).await, 200);
}

fn used(sub: &str) -> i64 {
    db::q1("SELECT used_requests n FROM ephemeral_keys WHERE key_hash=?", &[&security::hash_key(sub)]).unwrap().i64("n")
}

/// Die Suche folgt denselben Regeln wie ein Modell und bucht jede abgeschickte Anfrage.
#[tokio::test]
async fn search_follows_policies_and_books_every_sent_request() {
    let (app, up, log) = setup().await;
    for (k, v) in [("search_provider", "firecrawl".to_string()), ("search_base_url", up.base.clone()), ("search_api_key_enc", security::encrypt("fc-key"))] {
        db::set_setting(k, &v);
    }
    let uid = mkuser("pol-search@example.org", "user");
    let (kid, key) = mkkey(uid);
    let (_, free) = mkkey(uid);
    let sub = sub_key(&app, &free, json!({"max_requests": 50, "max_cost": 0.045})).await;
    let cl = reqwest::Client::new();
    let ask = |key: &str, q: &str| cl.post(app.url("/v1/search")).bearer_auth(key).json(&json!({"query": q}));
    let sent = || hits(&log, "/v1/search");
    let booked = || db::q1("SELECT COUNT(*) n, COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND model='search/firecrawl'", &[&uid]).map(|r| (r.i64("n"), (r.f64("c") * 1000.0).round() as i64)).unwrap();

    // Access Group
    access_groups::upsert("pol-search", &["openai/*".into()], &[], &[]);
    access_groups::assign(access_groups::Target::Key(kid), "pol-search");
    assert_eq!(status(ask(&key, "x")).await, 403);
    access_groups::upsert("pol-search", &["openai/*".into(), "search/*".into()], &[], &[]);
    assert_eq!(status(ask(&key, "x")).await, 200);
    assert_eq!((sent(), booked()), (1, (1, 10)));

    // Erlaubte Modelle am Key gelten auch für die Suche, ebenso für Sub-Keys
    let limited = sub_key(&app, &free, json!({"allowed_models": ["openai/gpt-5"]})).await;
    assert_eq!(status(ask(&limited, "x")).await, 403);
    // 404: Das unbekannte Projekt wird erst nach der Freigabe geprüft, die Suche geht also nicht raus.
    for (list, want) in [(r#"["openai/gpt-5"]"#, 403), (r#"["search/tavily"]"#, 403), (r#"["openai/gpt-5","search/firecrawl"]"#, 404), ("", 404)] {
        db::ex("UPDATE api_keys SET allowed_models=? WHERE id=?", &[&list, &kid]);
        assert_eq!(status(ask(&key, "x").header("x-lr-project", "987654")).await, want, "{list}");
    }

    // CEL, Modell-Budget, Projekt und fehlerhafte Anfragen: kein Aufruf, keine Buchung, kein Kontingent
    let rule = db::ex("INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES('pol-search', 'model == \"search/firecrawl\"', 'deny', 1, 1, ?)", &[&db::now()]);
    assert_eq!(status(ask(&sub, "x")).await, 403);
    db::ex("DELETE FROM cel_rules WHERE id=?", &[&rule]);
    db::ex("INSERT INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(?, 'search/firecrawl', 0.015)", &[&kid]);
    assert_eq!(status(ask(&key, "x")).await, 402);
    let other = mkuser("pol-search-2@example.org", "user");
    let foreign = db::ex("INSERT INTO projects(owner_user_id, name, created_at) VALUES(?, 'fremd', ?)", &[&other, &db::now()]);
    let mut answers = Vec::new();
    for id in [foreign, 987_654] {
        let r = ask(&free, "x").header("x-lr-project", id.to_string()).send().await.unwrap();
        answers.push((r.status().as_u16(), r.text().await.unwrap().replace(&id.to_string(), "ID")));
    }
    assert!(answers[0].0 == 404 && answers[0] == answers[1], "{answers:?}");
    let own = db::ex("INSERT INTO projects(owner_user_id, name, allowed_models, created_at) VALUES(?, 'eng', '[\"openai/*\"]', ?)", &[&uid, &db::now()]);
    assert_eq!(status(ask(&free, "x").header("x-lr-project", own.to_string())).await, 403);
    assert_eq!(status(ask(&sub, "")).await, 400);
    assert_eq!((sent(), booked(), used(&sub)), (1, (1, 10), 0));

    // Tarif: 0,01 $ je Suche. Anbieterfehler kostet nichts, unlesbare Antwort schon
    assert_eq!(status(ask(&sub, "fehler")).await, 500);
    assert_eq!((booked(), used(&sub)), ((1, 10), 1));
    assert_eq!(status(ask(&sub, "html")).await, 200);
    assert_eq!(booked(), (2, 20));
    // Client legt auf: Der Anbieter hat die Suche trotzdem bekommen
    assert!(ask(&sub, "langsam 1").timeout(std::time::Duration::from_millis(300)).send().await.is_err());
    for _ in 0..40 {
        if booked().0 == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(booked(), (3, 30));
    // 0,025 $ sind frei: Von drei gleichzeitigen Suchen passen zwei
    let (a, b, c) = tokio::join!(status(ask(&sub, "langsam 2")), status(ask(&sub, "langsam 3")), status(ask(&sub, "langsam 4")));
    let mut all = [a, b, c];
    all.sort_unstable();
    assert_eq!(all, [200, 200, 429]);
    assert_eq!((booked(), used(&sub)), ((5, 50), 5));
    db::set_setting("search_provider", "");
}

/// Abgelehnte Aufrufe zählen weder auf das Kontingent eines Sub-Keys noch auf die Requests pro Minute.
#[tokio::test]
async fn rejected_requests_cost_no_quota() {
    let (app, up, _) = setup().await;
    mkmodel("quota/m", &up);
    let uid = mkuser("pol-quota@example.org", "user");
    let (kid, key) = mkkey(uid);
    let sub = sub_key(&app, &key, json!({"max_requests": 3})).await;
    let cl = reqwest::Client::new();
    let post = |key: &str, path: &str, b: Value| cl.post(app.url(path)).bearer_auth(key).json(&b);
    assert_eq!(status(post(&sub, "/v1/live/sessions", json!({"model": "a b"}))).await, 400);
    assert_eq!(status(post(&sub, "/api/v1/projects", json!({"name": "p"}))).await, 403);
    // WASM ist standardmäßig aus: ohne Opt-in 403 (zählt trotzdem kein Kontingent).
    assert_eq!(status(post(&sub, "/api/v1/sandbox/wasm", json!({}))).await, 403);
    assert_eq!(status(post(&sub, "/a2a/gibtsnicht/rpc", json!({}))).await, 404);
    assert_eq!(used(&sub), 0);
    assert_eq!(status(post(&sub, "/v1/live/sessions", json!({"model": "quota/m"}))).await, 201);
    assert_eq!(used(&sub), 1);
    for i in 0..19 {
        db::ex("INSERT INTO live_sessions(id, user_id, key_id, model, state, window_seconds, created_at, updated_at, sub_key_hash) VALUES(?,?,?,'m','active',30,?,?,'')", &[&format!("ls_q{i}"), &uid, &kid, &db::now(), &db::now()]);
    }
    assert_eq!(status(post(&sub, "/v1/live/sessions", json!({"model": "quota/m"}))).await, 429);
    assert_eq!(used(&sub), 1);
    db::ex("DELETE FROM live_sessions WHERE user_id=?", &[&uid]);

    // Ein Request pro Minute: Der abgelehnte davor nimmt ihn nicht weg
    db::ex("UPDATE api_keys SET rpm=1 WHERE id=?", &[&kid]);
    assert_eq!(status(post(&key, "/v1/live/sessions", json!({"model": "a b"}))).await, 400);
    assert_eq!(status(post(&key, "/v1/live/sessions", json!({"model": "quota/m"}))).await, 201);
    assert_eq!(status(post(&key, "/v1/live/sessions", json!({"model": "quota/m"}))).await, 429);

    // Am Kostenlimit bleibt die Verwaltung offen
    db::ex("UPDATE api_keys SET rpm=NULL, limit_cost=0.001 WHERE id=?", &[&kid]);
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, model, cost, status) VALUES('pol-quota', ?, strftime('%Y-%m','now'), ?, ?, 'x', 1.0, 200)", &[&db::now(), &uid, &kid]);
    assert_eq!(status(chat(&app, &key, "quota/m", "x")).await, 429);
    assert_eq!(status(post(&key, "/api/v1/projects", json!({"name": "p"}))).await, 201);
}

#[tokio::test]
async fn mcp_batches_are_bounded_and_checked_once() {
    let (app, up, log) = setup().await;
    let uid = mkuser("pol-mcp@example.org", "user");
    let (_, key) = mkkey(uid);
    guardrail(uid, &up);
    db::ex("INSERT INTO mcp_servers(name,label,url,enabled,allow_all,created_at) VALUES('polmcp','P',?,1,1,?)", &[&format!("{}/mcp", up.base), &db::now()]);
    let call = async |n: usize| {
        let batch: Vec<Value> = (0..n).map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "t", "arguments": {"n": format!("wert-{i}")}}})).collect();
        status(reqwest::Client::new().post(app.url("/mcp/polmcp")).bearer_auth(&key).header("accept", "application/json, text/event-stream").json(&batch)).await
    };
    assert_eq!(call(51).await, 400);
    assert_eq!(call(0).await, 400);
    assert_eq!((hits(&log, "/guard"), hits(&log, "/mcp")), (0, 0));
    assert_eq!(call(50).await, 200);
    assert_eq!((hits(&log, "/guard"), hits(&log, "/mcp")), (1, 1), "ein Batch = eine Prüfung");
    let sent = log.lock().unwrap().iter().find(|(p, _, _)| p == "/mcp").unwrap().2.clone();
    assert_eq!(sent.as_array().unwrap().len(), 50);
    assert_eq!(sent[49]["params"]["arguments"]["n"], "wert-49", "Parameter dürfen nicht verrutschen");
}

#[tokio::test]
async fn passthrough_obeys_residency_and_uses_oauth() {
    let (app, up, log) = setup().await;
    let (_, key) = mkkey(mkuser("pol-pass@example.org", "admin"));
    let base = format!("{}/pt", up.base);
    let parent = mkprovider("polpt-eltern", &base, "sk-parent");
    let child = mkprovider("polpt-kind", &base, "sk-kind");
    db::ex("UPDATE providers SET geo='eu', via_id=? WHERE id=?", &[&parent, &child]);
    let get = |p: &str| reqwest::Client::new().get(app.url(&format!("/passthrough/{p}/models"))).bearer_auth(&key);
    assert_eq!(status(get("polpt-eltern")).await, 200);
    assert_eq!(status(get("polpt-eltern").header("x-lr-geo", "eu")).await, 403);
    assert_eq!(status(get("polpt-kind").header("x-lr-geo", "eu")).await, 403, "gesendet wird an den Eltern-Zugang");
    assert_eq!(hits(&log, "/pt"), 1);

    let cfg = |secret: &str| json!({"token_url": format!("{}/token", up.base), "client_id": "c", "client_secret": secret}).to_string();
    let oauth = mkprovider("polpt-oauth", &base, &cfg("alt"));
    assert_eq!(status(get("polpt-oauth")).await, 200);
    db::ex("UPDATE providers SET api_key_enc=? WHERE id=?", &[&security::encrypt(&cfg("neu")), &oauth]);
    assert_eq!(status(get("polpt-oauth")).await, 200);
    let auth: Vec<String> = log.lock().unwrap().iter().filter(|(p, _, _)| p.starts_with("/pt")).map(|(_, a, _)| a.clone()).collect();
    assert_eq!(auth[1..], ["Bearer tok-alt", "Bearer tok-neu"], "nach der Rotation gilt sofort das neue Secret");
}

#[tokio::test]
async fn gemini_input_streams_tool_calls_and_headers() {
    let (app, up, _) = setup().await;
    mkmodel("gem/m", &up);
    let (_, key) = mkkey(mkuser("pol-gem@example.org", "user"));
    let ask = async |action: &str| {
        reqwest::Client::new().post(app.url(&format!("/v1beta/models/gem/m:{action}"))).header("x-goog-api-key", &key)
            .json(&json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]})).send().await.unwrap()
    };
    let r = ask("streamGenerateContent").await;
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers().contains_key("x-generation-id") && r.headers().contains_key("x-llmrouter-provider"), "{:?}", r.headers());
    let text = r.text().await.unwrap();
    assert!(text.contains(r#""functionCall":{"args":{"ort":"Ulm"}"#) || text.contains(r#""functionCall":{"name":"wetter","args":{"ort":"Ulm"}"#), "{text}");
    let r = ask("generateContent").await;
    assert!(r.headers().contains_key("x-generation-id"));
    assert_eq!(r.json::<Value>().await.unwrap()["candidates"][0]["content"]["parts"][0]["text"], "ok");
}

fn jwt_pair() -> (aws_lc_rs::signature::Ed25519KeyPair, Vec<u8>) {
    use aws_lc_rs::signature::KeyPair;
    let pair = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
    let public = pair.public_key().as_ref().to_vec();
    (pair, public)
}

#[tokio::test]
async fn idp_jwt_works_on_text_endpoints_and_is_billed() {
    let (app, up, _) = setup().await;
    mkmodel("jwt/m", &up);
    let uid = mkuser("pol-jwt@example.org", "user");
    let claims = json!({"iss": "https://idp.example.org", "aud": "router", "exp": db::now() + 600.0, "email": "pol-jwt@example.org", "email_verified": true});
    let msg = format!("{}.{}", URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1"}"#), URL_SAFE_NO_PAD.encode(claims.to_string()));
    let jwt = format!("{msg}.{}", URL_SAFE_NO_PAD.encode(jwt_pair().0.sign(msg.as_bytes()).as_ref()));
    for (k, v) in [("idp_jwt_jwks_url", format!("{}/jwks", up.base)), ("idp_jwt_iss", "https://idp.example.org".into()), ("idp_jwt_aud", "router".into())] {
        db::set_setting(k, &v);
    }
    let gemini = || reqwest::Client::new().post(app.url("/v1beta/models/jwt/m:generateContent")).bearer_auth(&jwt)
        .json(&json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}));
    assert_eq!(status(chat(&app, &jwt, "jwt/m", "hi")).await, 401, "Vorgabe ist aus");
    db::set_setting("idp_jwt_api_on", "1");
    assert_eq!(status(chat(&app, &jwt, "jwt/m", "hi")).await, 200);
    assert_eq!(status(gemini()).await, 200);
    let u = db::q1("SELECT COUNT(*) n, SUM(cost) c FROM usage WHERE user_id=? AND key_id>=1000000000", &[&uid]).unwrap();
    assert!(u.i64("n") == 2 && u.f64("c") > 0.0, "JWT-Requests müssen beim Nutzer gebucht sein: {u:?}");
    let bg = reqwest::Client::new().post(app.url("/v1/responses")).bearer_auth(&jwt).json(&json!({"model": "jwt/m", "input": "hi", "background": true}));
    assert_eq!(status(bg).await, 403);
    assert_eq!(status(chat(&app, &format!("{jwt}x"), "jwt/m", "hi")).await, 401);
    // Ein gesperrter Key lässt sich nicht per JWT umgehen
    let (kid, _) = mkkey(uid);
    db::ex("UPDATE api_keys SET admin_disabled=1 WHERE id=?", &[&kid]);
    assert_eq!(status(chat(&app, &jwt, "jwt/m", "hi")).await, 403);
    db::set_setting("idp_jwt_api_on", "0");
}

#[tokio::test]
async fn prompts_belong_to_their_user() {
    let (app, _up, _) = setup().await;
    let (a, b, adm) = (mkuser("pol-pa@example.org", "user"), mkuser("pol-pb@example.org", "user"), mkuser("pol-pc@example.org", "admin"));
    let ((ka_id, ka), (_, kb), (_, kadm)) = (mkkey(a), mkkey(b), mkkey(adm));
    let cl = reqwest::Client::new();
    let save = async |key: &str, body: Value| status(cl.post(app.url("/api/v1/prompts")).bearer_auth(key).json(&body)).await;
    let back = async |key: &str, slug: &str| status(cl.post(app.url(&format!("/api/v1/prompts/{slug}/rollback"))).bearer_auth(key).json(&json!({"version": 1}))).await;
    let text = |uid: i64| llmrouter::ext::v3::prompts::resolve_for_user(uid, &json!({"id": "pol-x"}));

    assert_eq!(save(&ka, json!({"slug": "pol-x", "template": "A1", "name": "Alt"})).await, 201);
    assert_eq!(back(&kb, "pol-x").await, 404, "fremder privater Prompt darf nicht erkennbar sein");
    assert_eq!(save(&kb, json!({"slug": "pol-x", "template": "B1"})).await, 201, "gleicher Name bei zwei Nutzern");
    assert_eq!((text(a).unwrap(), text(b).unwrap()), ("A1".into(), "B1".into()));
    // Name ändert sich, fehlende Felder bleiben
    assert_eq!(save(&ka, json!({"slug": "pol-x", "template": "A2", "name": "Neu"})).await, 201);
    assert_eq!(save(&ka, json!({"slug": "pol-x", "template": "A3"})).await, 201);
    assert_eq!(db::q1("SELECT name FROM prompts WHERE user_id=?", &[&a]).unwrap().str("name"), "Neu");
    // Öffentlich: gilt für alle ohne eigenen, ein zweiter gleichen Namens geht nicht
    let c = mkuser("pol-pd@example.org", "admin");
    assert_eq!(save(&kadm, json!({"slug": "pol-x", "template": "P1"})).await, 201);
    assert!(text(c).is_err());
    assert_eq!(save(&kadm, json!({"slug": "pol-x", "template": "P2", "is_public": true})).await, 201);
    assert_eq!((text(c).unwrap(), text(a).unwrap()), ("P2".into(), "A3".into()));
    // Zurückrollen geht auch mit erschöpftem Budget
    db::ex("UPDATE api_keys SET limit_cost=0.01 WHERE id=?", &[&ka_id]);
    db::ex("INSERT INTO usage(ts, month, user_id, key_id, cost, status) VALUES(?,?,?,?,1.0,200)", &[&db::now(), &llmrouter::core::month_of(None), &a, &ka_id]);
    assert_eq!(back(&ka, "pol-x").await, 200);
    assert_eq!(text(a).unwrap(), "A1");
}
