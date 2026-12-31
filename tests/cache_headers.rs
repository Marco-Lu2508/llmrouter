//! Antwort-Cache je Anfrage (`rcache`): Lebensdauer, Umgehen, nur lesen/nur schreiben,
//! Ähnlichkeitsschwelle, eigener Bereich (Namespace), Admin-Grenzen und Antwort-Header
//! (Treffer, Alter, Ähnlichkeit). Nur Fake-Upstreams auf 127.0.0.1.

mod common;
#[path = "proxy/fix.rs"]
mod fix;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use llmrouter::db;
use llmrouter::rcache;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix::*;

fn uniq(tag: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    format!("test/{tag}-{}", N.fetch_add(1, Ordering::SeqCst))
}

async fn fake(calls: Arc<Mutex<usize>>) -> FakeUpstream {
    async fn handler(axum::extract::State(calls): axum::extract::State<Arc<Mutex<usize>>>) -> Response {
        let n = {
            let mut g = calls.lock().expect("lock");
            *g += 1;
            *g
        };
        axum::Json(json!({
            "id": format!("chatcmpl-{n}"),
            "object": "chat.completion",
            "model": "up",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": format!("antwort-{n}")}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 13}
        }))
        .into_response()
    }
    let r = Router::new().route("/{*p}", post(handler).get(handler)).with_state(calls);
    FakeUpstream::spawn(r).await
}

fn provider(name: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,'openai',?,?,1,?,1)",
        &[&name, &name, &format!("{base}/v1"), &llmrouter::security::encrypt("test-token"), &now()],
    )
}

fn hdr(r: &reqwest::Response, k: &str) -> String {
    r.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

fn chat(slug: &str, text: &str) -> Value {
    json!({"model": slug, "messages": [{"role": "user", "content": text}], "max_tokens": 20})
}

async fn setup_cache_test(tag: &str) -> (TestApp, String, String, Arc<Mutex<usize>>, FakeUpstream) {
    let app = TestApp::spawn().await;
    let calls = Arc::new(Mutex::new(0usize));
    let up = fake(calls.clone()).await;
    let (_u, _k, key) = user_key(&format!("{}@example.org", uniq(tag).replace('/', "-")));
    let slug = uniq(tag);
    let mid = model(&slug, &slug, "test");
    let pid = provider(&format!("cache{tag}"), &up.base);
    route(mid, pid, "up", 1.0, 1.0);
    db::set_setting("response_cache", "on");
    (app, slug, key, calls, up)
}

#[tokio::test]
async fn cache_hit_age_and_miss_headers() {
    let _g = serial().await;
    let (app, slug, key, calls, _up) = setup_cache_test("age").await;
    let b = chat(&slug, "Frage Alter");
    let r1 = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r1.status(), 200, "Body: {}", r1.text().await.unwrap_or_default());
    assert_eq!(hdr(&r1, "x-llmrouter-cache"), "MISS");
    assert_eq!(hdr(&r1, "x-llmrouter-cache-age"), "0");
    let _ = r1.text().await;
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let r2 = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r2.status(), 200);
    assert_eq!(hdr(&r2, "x-llmrouter-cache"), "HIT", "zweiter identischer Request ist Treffer");
    let age: i64 = hdr(&r2, "x-llmrouter-cache-age").parse().unwrap_or(-1);
    assert!(age >= 1, "Alter in Sekunden ({age})");
    let _ = r2.text().await;
    assert_eq!(*calls.lock().expect("lock"), 1, "Upstream nur einmal gerufen");
    db::set_setting("response_cache", "optin");
}

#[tokio::test]
async fn cache_namespace_isolates_and_bypass_works() {
    let _g = serial().await;
    let (app, slug, key, calls, _up) = setup_cache_test("ns").await;
    let mut b1 = chat(&slug, "Frage Bereich");
    b1["cache"] = json!({"namespace": "team-a"});
    let r1 = post_json(&app, "/v1/chat/completions", &key, &b1).await;
    assert_eq!(hdr(&r1, "x-llmrouter-cache"), "MISS");
    let _ = r1.text().await;
    // Gleicher Text, anderer Bereich → kein Treffer (eigener Upstream-Call).
    let mut b2 = chat(&slug, "Frage Bereich");
    b2["cache"] = json!({"namespace": "team-b"});
    let r2 = post_json(&app, "/v1/chat/completions", &key, &b2).await;
    assert_eq!(hdr(&r2, "x-llmrouter-cache"), "MISS", "anderer Namespace = kein Treffer");
    let _ = r2.text().await;
    assert_eq!(*calls.lock().expect("lock"), 2);
    // Zurück in team-a → Treffer.
    let r3 = post_json(&app, "/v1/chat/completions", &key, &b1).await;
    assert_eq!(hdr(&r3, "x-llmrouter-cache"), "HIT");
    let _ = r3.text().await;
    assert_eq!(*calls.lock().expect("lock"), 2, "kein dritter Upstream-Call");
    // Umgehen: no-cache im Body liest nicht, schreibt aber neu (frischer Inhalt).
    let mut b4 = chat(&slug, "Frage Bereich");
    b4["cache"] = json!({"namespace": "team-a", "no-cache": true});
    let r4 = post_json(&app, "/v1/chat/completions", &key, &b4).await;
    assert_eq!(hdr(&r4, "x-llmrouter-cache"), "MISS", "no-cache umgeht das Lesen");
    let t4 = r4.text().await.unwrap_or_default();
    assert!(t4.contains("antwort-3"), "frische Antwort statt Cache: {t4}");
    // Namespace per Header wird gesäubert (Sonderzeichen fallen weg).
    let b5 = chat(&slug, "Frage Bereich");
    let r5 = app
        .client
        .post(app.url("/v1/chat/completions"))
        .header("Authorization", format!("Bearer {key}"))
        .header("x-llmrouter-cache-namespace", "team-a!!/_")
        .json(&b5)
        .send()
        .await
        .expect("POST");
    assert_eq!(r5.status(), 200);
    let _ = r5.text().await;
    db::set_setting("response_cache", "optin");
}

#[tokio::test]
async fn cache_read_only_and_write_only() {
    let _g = serial().await;
    let (app, slug, key, calls, _up) = setup_cache_test("rw").await;
    // Nur schreiben: erste Antwort wird gespeichert, aber nicht gelesen.
    let mut bw = chat(&slug, "Frage Schreibschutz");
    bw["cache"] = json!({"write": true, "read": false});
    let r1 = post_json(&app, "/v1/chat/completions", &key, &bw).await;
    assert_eq!(hdr(&r1, "x-llmrouter-cache"), "MISS");
    let _ = r1.text().await;
    // Normaler Request danach muss den Eintrag finden (geschrieben wurde).
    let b = chat(&slug, "Frage Schreibschutz");
    let r2 = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(hdr(&r2, "x-llmrouter-cache"), "HIT", "nur-schreiben hat gespeichert");
    let _ = r2.text().await;
    // Nur lesen: schreibt nichts Neues (anderer Text bleibt MISS und ungespeichert).
    let mut br = chat(&slug, "Frage Leseschutz");
    br["cache"] = json!({"read": true, "write": false});
    let r3 = post_json(&app, "/v1/chat/completions", &key, &br).await;
    assert_eq!(hdr(&r3, "x-llmrouter-cache"), "MISS");
    let _ = r3.text().await;
    let r4 = post_json(&app, "/v1/chat/completions", &key, &chat(&slug, "Frage Leseschutz")).await;
    assert_eq!(hdr(&r4, "x-llmrouter-cache"), "MISS", "nur-lesen hat nichts gespeichert");
    let _ = r4.text().await;
    let _ = calls;
    db::set_setting("response_cache", "optin");
}

#[test]
fn cache_limits_admin_ceilings() {
    let _g = serial_sync();
    common::init_env();
    db::set_setting("rcache_max_ttl_s", "600");
    db::set_setting("rcache_min_threshold", "0.9");
    let h: HeaderMap = HeaderMap::new();
    // Nutzer will 30 Tage TTL und 0.5 Schwelle → Admin-Grenzen schärfen still.
    let o = rcache::wanted(&h, &json!({"cache": {"ttl": 2592000, "semantic": true, "threshold": 0.5}}), "chat").expect("opts");
    assert_eq!(o.ttl, 600, "TTL durch Admin-Deckel begrenzt");
    assert_eq!(o.threshold, 0.9, "Schwelle durch Admin-Untergrenze angehoben");
    // Header no-store: nur schreiben aus, lesen bleibt an.
    let mut h2 = HeaderMap::new();
    h2.insert("x-llmrouter-cache", "no-store".parse().expect("header"));
    h2.insert("x-llmrouter-cache-ttl", "120".parse().expect("header"));
    let o2 = rcache::wanted(&h2, &json!({}), "chat").expect("opts2");
    assert!(o2.read && !o2.write, "Header no-store = nur lesen");
    assert_eq!(o2.ttl, 120);
    // Namespace-Säuberung.
    assert_eq!(rcache::clean_namespace("Team A!!"), "TeamA");
    assert_eq!(rcache::clean_namespace(&"x".repeat(100)).len(), 64);
    db::set_setting("rcache_max_ttl_s", "2592000");
    db::set_setting("rcache_min_threshold", "0.8");
}

#[tokio::test]
async fn cache_foreign_user_no_hit() {
    let _g = serial().await;
    let (app, slug, key, calls, _up) = setup_cache_test("fremd").await;
    let (_u2, _k2, key2) = user_key(&format!("{}@example.org", uniq("fremd2").replace('/', "-")));
    let b = chat(&slug, "Frage Geheimnis");
    let r1 = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(hdr(&r1, "x-llmrouter-cache"), "MISS");
    let _ = r1.text().await;
    // Fremder Nutzer mit identischem Text: kein Treffer (Schlüssel enthält user_id).
    let r2 = post_json(&app, "/v1/chat/completions", &key2, &b).await;
    assert_eq!(hdr(&r2, "x-llmrouter-cache"), "MISS", "fremder Nutzer sieht keinen fremden Cache");
    let _ = r2.text().await;
    assert_eq!(*calls.lock().expect("lock"), 2);
    db::set_setting("response_cache", "optin");
}
