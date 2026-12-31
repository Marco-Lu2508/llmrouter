//! Gesprächs-Kennung für den Prompt-Cache: Feld, Header, Ablehnung durch den Anbieter, Pool-Key und Admin-Formular.
mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::{provider_keys, security};
use serde_json::{Value, json};

/// Speichern im Admin-Bereich vergisst, welche Anbieter die Kennung ablehnen – solche Tests nie gleichzeitig.
static REJECTIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Ein Upstream-Aufruf: Header `authorization` und `x-user-id`, Body.
type Log = Arc<Mutex<Vec<(String, String, Value)>>>;

async fn fake(strict: bool) -> (FakeUpstream, Log) {
    let log: Log = Default::default();
    let l = log.clone();
    let r = Router::new().fallback(move |req: Request| {
        let l = l.clone();
        async move {
            let (parts, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1 << 22).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let h = |k: &str| parts.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            l.lock().unwrap().push((h("authorization"), h("x-user-id"), v.clone()));
            answer(strict && v.get("prompt_cache_key").is_some())
        }
    });
    (FakeUpstream::spawn(r).await, log)
}

fn answer(reject: bool) -> Response {
    if reject {
        let e = json!({"error": {"message": "Unknown request field: prompt_cache_key", "type": "invalid_request_error"}});
        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(e)).into_response();
    }
    axum::Json(json!({"id": "x", "object": "chat.completion", "model": "up",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 1, "total_tokens": 11}}))
    .into_response()
}

fn model(slug: &str, up: &FakeUpstream, cache_key: Option<&str>) -> i64 {
    let now = db::now();
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage,cache_key) VALUES(?,?,'openai',?,?,1,?,1,?)",
        &[&slug, &slug, &format!("{}/v1", up.base), &security::encrypt("key-0"), &now, &cache_key.map(str::to_string)],
    );
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'t',1,?)", &[&slug, &slug, &now]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,max_output) VALUES(?,?,'up',1.0,1.0,1,1000)",
        &[&mid, &pid],
    );
    pid
}

fn user_key(email: &str) -> String {
    let uid = db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,'user',1,1,?)",
        &[&email, &security::hash_password(common::PW), &db::now()],
    );
    let raw = security::new_api_key();
    db::ex("INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,'t','test',?,1,?)", &[&uid, &security::hash_key(&raw), &db::now()]);
    raw
}

async fn send(app: &TestApp, key: &str, path: &str, body: Value) {
    let r = reqwest::Client::new().post(app.url(path)).bearer_auth(key).json(&body).send().await.unwrap();
    let st = r.status().as_u16();
    assert_eq!(st, 200, "{path}: {}", r.text().await.unwrap_or_default());
}

/// Gespräch mit fester erster Nachricht; `n` ändert nur die letzte.
fn chat(slug: &str, first: &str, n: usize) -> Value {
    json!({"model": slug, "max_tokens": 50, "messages": [{"role": "user", "content": first}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": format!("Frage {n}")}]})
}

#[tokio::test]
async fn every_endpoint_sends_one_key_per_conversation() {
    init_env();
    let app = TestApp::spawn().await;
    let (up, log) = fake(false).await;
    model("ck/feld", &up, Some("body"));
    model("ck/auto", &up, None);
    let key = user_key("ck-1@example.org");
    let sent = |i: usize| log.lock().unwrap()[i].2.clone();
    for n in 0..2 {
        send(&app, &key, "/v1/chat/completions", chat("ck/feld", "eins", n)).await;
    }
    send(&app, &key, "/v1/chat/completions", chat("ck/feld", "zwei", 0)).await;
    let k = |i: usize| sent(i)["prompt_cache_key"].as_str().unwrap_or("").to_string();
    assert!(k(0).len() == 32 && k(0) == k(1) && k(0) != k(2), "{} {} {}", k(0), k(1), k(2));

    let turns = |n: usize| json!([{"role": "user", "content": "drei"}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": format!("Frage {n}")}]);
    for n in 0..2 {
        send(&app, &key, "/v1/responses", json!({"model": "ck/feld", "input": turns(n)})).await;
    }
    for n in 0..2 {
        send(&app, &key, "/v1/messages", json!({"model": "ck/feld", "max_tokens": 50, "messages": turns(n)})).await;
    }
    assert!(k(3).len() == 32 && k(3) == k(4), "Responses");
    assert!(k(5).len() == 32 && k(5) == k(6), "Messages");

    let mut own = chat("ck/feld", "eins", 0);
    own["session_id"] = json!("meine-session");
    send(&app, &key, "/v1/chat/completions", own.clone()).await;
    assert_eq!(k(7), "meine-session");
    assert!(sent(7).get("session_id").is_none() && !sent(7).to_string().contains("_lr_"));
    // Unbekannter Anbieter, automatisch: nichts Fremdes mitschicken
    own["model"] = json!("ck/auto");
    own["prompt_cache_key"] = json!("eigen");
    send(&app, &key, "/v1/chat/completions", own).await;
    assert!(sent(8).get("prompt_cache_key").is_none() && sent(8).get("session_id").is_none());
}

#[tokio::test]
async fn header_mode_and_rejecting_providers_work() {
    let _g = REJECTIONS.lock().await;
    init_env();
    let app = TestApp::spawn().await;
    let (up, log) = fake(true).await;
    model("ck/header", &up, Some("header:x-user-id"));
    model("ck/streng", &up, Some("body"));
    let key = user_key("ck-2@example.org");
    send(&app, &key, "/v1/chat/completions", chat("ck/header", "eins", 0)).await;
    {
        let l = log.lock().unwrap();
        assert!(l[0].1.len() == 32 && l[0].2.get("prompt_cache_key").is_none());
    }
    // Der Anbieter lehnt das Feld ab: einmal ohne wiederholen, danach gar nicht mehr senden
    for n in 0..2 {
        send(&app, &key, "/v1/chat/completions", chat("ck/streng", "eins", n)).await;
    }
    let with: Vec<bool> = log.lock().unwrap()[1..].iter().map(|c| c.2.get("prompt_cache_key").is_some()).collect();
    assert_eq!(with, [true, false, false]);
}

#[tokio::test]
async fn native_responses_retry_without_the_field_and_send_the_header_once() {
    let _g = REJECTIONS.lock().await;
    init_env();
    let app = TestApp::spawn().await;
    let (up, log) = fake(true).await;
    let pid = model("ck/nativ", &up, Some("body"));
    db::ex("UPDATE providers SET name='openai' WHERE id=?", &[&pid]);
    let key = user_key("ck-4@example.org");
    let b = json!({"model": "ck/nativ", "input": [{"role": "user", "content": "eins"}]});
    for _ in 0..2 {
        send(&app, &key, "/v1/responses", b.clone()).await;
    }
    let with: Vec<bool> = log.lock().unwrap().iter().map(|c| c.2.get("prompt_cache_key").is_some()).collect();
    assert_eq!(with, [true, false, false]);
    // Fester Header gleichen Namens am Provider: Die Kennung ersetzt ihn, im Chat wie nativ
    db::ex("UPDATE providers SET cache_key='header:x-user-id', extra_headers='{\"X-User-Id\": \"fest\"}' WHERE id=?", &[&pid]);
    send(&app, &key, "/v1/responses", b).await;
    send(&app, &key, "/v1/chat/completions", chat("ck/nativ", "eins", 0)).await;
    let sent: Vec<String> = log.lock().unwrap()[3..].iter().map(|c| c.1.clone()).collect();
    assert!(sent.len() == 2 && sent.iter().all(|h| h.len() == 32), "{sent:?}");
}

#[tokio::test]
async fn a_long_conversation_keeps_its_pool_key() {
    init_env();
    let app = TestApp::spawn().await;
    let (up, log) = fake(false).await;
    let pid = model("ck/pool", &up, None);
    let add = |plain: &str, weight: i64| {
        db::ex(
            "INSERT INTO provider_keys(provider_id, label, api_key_enc, enabled, weight, created_at) VALUES(?,?,?,1,?,?)",
            &[&pid, &plain, &security::encrypt(plain), &weight, &db::now()],
        )
    };
    let ids = [add("key-1", 1), add("key-2", 2)];
    let key = user_key("ck-3@example.org");
    let long = "Kontext ".repeat(4000);
    for n in 0..5 {
        send(&app, &key, "/v1/chat/completions", chat("ck/pool", &long, n)).await;
    }
    for n in 0..4 {
        send(&app, &key, "/v1/chat/completions", chat("ck/pool", "kurz", n)).await;
    }
    let used: Vec<String> = log.lock().unwrap().iter().map(|c| c.0.clone()).collect();
    assert!(used[..5].iter().all(|k| k == &used[0]), "langes Gespräch wechselt den Key: {used:?}");
    assert!(used[5..].iter().any(|k| k != &used[5]), "kurze Requests rotieren weiter: {used:?}");

    // Verteilung nach Gewicht (primär 1, key-1 1, key-2 2) und nur Betroffene ziehen bei einem Ausfall um
    let pick = |i: usize| provider_keys::pick_key_for(pid, Some("key-0"), &format!("g{i}")).unwrap().id;
    let before: Vec<i64> = (0..2000).map(pick).collect();
    let share = |id: i64| before.iter().filter(|k| **k == id).count();
    assert!((400..600).contains(&share(0)) && (400..600).contains(&share(ids[0])) && (900..1100).contains(&share(ids[1])), "{} {} {}", share(0), share(ids[0]), share(ids[1]));
    db::ex("UPDATE provider_keys SET enabled=0 WHERE id=?", &[&ids[0]]);
    for (i, old) in before.iter().enumerate() {
        let new = pick(i);
        assert!(if *old == ids[0] { new != ids[0] } else { new == *old });
    }
}

#[tokio::test]
async fn admin_form_saves_and_shows_the_setting() {
    let _g = REJECTIONS.lock().await;
    init_env();
    let app = TestApp::spawn().await;
    let (up, _) = fake(false).await;
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES('ck-admin@example.org',?,'admin',1,1,?)",
        &[&security::hash_password(common::PW), &db::now()],
    );
    app.login("ck-admin@example.org").await;
    let token = TestApp::csrf_of(&app.get_text("/admin/providers").await).expect("csrf");
    let pid = model("ck/form", &up, None);
    let base = format!("{}/v1", up.base);
    let save = async |mode: Option<&str>, header: &str| {
        let id = pid.to_string();
        let mut f = vec![("csrf", token.as_str()), ("id", &id), ("name", "ck/form"), ("type", "openai"), ("base_url", &base), ("enabled", "1"), ("cache_key_header", header)];
        f.extend(mode.map(|m| ("cache_key", m)));
        app.client.post(app.url("/admin/providers")).header("origin", app.url("")).form(&f).send().await.unwrap();
        db::q1("SELECT cache_key FROM providers WHERE id=?", &[&pid]).unwrap().opt_str("cache_key").map(str::to_string)
    };
    assert_eq!(save(Some("header"), "X-User-Id").await.as_deref(), Some("header:x-user-id"));
    let html = app.client.get(app.url("/admin/providers")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains(r#"value="x-user-id""#) && html.contains(r#"<option value="header" selected>"#));
    assert_eq!(save(None, "").await.as_deref(), Some("header:x-user-id"), "ohne Feld bleibt der Bestand");
    assert_eq!(save(Some("header"), "Authorization").await.as_deref(), Some("header:x-user-id"));
    assert_eq!(save(Some("off"), "").await.as_deref(), Some("off"));
    assert_eq!(save(Some(""), "").await, None);
}
