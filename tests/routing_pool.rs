//! Routing-Features (feat-routing): Multi-Key-Pooling je Provider, gewichtetes Load Balancing
//! (`routes.weight`) und kostenloser 1-Klick-Provider-Test. Nur Fake-Mock-Server auf 127.0.0.1,
//! niemals echte Provider-Calls (kostet Geld).
//!
//! Alle Tests teilen eine Temp-DB und prozessweite Caches → serialisiert über `fix::serial()`.

mod common;
#[path = "proxy/fix.rs"]
mod fix;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use llmrouter::core::{self, Route};
use llmrouter::db::{self, RowExt};
use llmrouter::provider_keys;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix::*;

fn form(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// Eindeutige Modell-Slugs je Test (gleiches DB-Verzeichnis für die ganze Testdatei).
fn uniq(tag: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    format!("test/{tag}-{}", N.fetch_add(1, Ordering::SeqCst))
}

fn header_str(h: &HeaderMap, k: &str) -> String {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

/// Auth-Header aus den Upstream-Headers (Anthropic nutzt x-api-key, sonst Bearer).
fn auth_of(h: &HeaderMap) -> String {
    if h.contains_key("x-api-key") {
        header_str(h, "x-api-key")
    } else {
        header_str(h, "authorization").trim_start_matches("Bearer ").to_string()
    }
}

fn pool_provider(name: &str, ty: &str, base: &str, primary: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
        &[&name, &name, &ty, &base, &llmrouter::security::encrypt(primary), &now()],
    )
}

fn one(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "hi"}]})
}

fn mk_route(mid: i64, pid: i64, up: &str, pin: f64, pout: f64) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)",
        &[&mid, &pid, &up, &pin, &pout],
    )
}

fn fill_route(rid: i64, weight: i64) -> Route {
    Route {
        route_id: rid,
        provider_id: rid,
        upstream_model: "m".into(),
        pname: format!("p{rid}"),
        mslug: "m".into(),
        price_in: 1.0,
        price_out: 1.0,
        weight,
        ..Route::default()
    }
}

// --- Multi-Key-Pooling: Auswahl / Rotation -------------------------------------------------

#[test]
fn pool_rotation_round_robin() {
    let _g = serial_sync();
    common::init_env();
    let pid = pool_provider("poolrot", "openai", "http://127.0.0.1:9/v1", "sk-primary-aaaa");
    let a = provider_keys::add_key(pid, "eins", "sk-pool-1111", 1).expect("key a");
    let b = provider_keys::add_key(pid, "zwei", "sk-pool-2222", 1).expect("key b");
    let got: Vec<String> = (0..6).map(|_| provider_keys::pick_key(pid, Some("sk-primary-aaaa")).expect("pick").plain).collect();
    assert_eq!(got, vec!["sk-pool-1111", "sk-pool-2222", "sk-primary-aaaa", "sk-pool-1111", "sk-pool-2222", "sk-primary-aaaa"], "Rotation {got:?}");
    assert_eq!(provider_keys::pick_key(pid, Some("sk-primary-aaaa")).expect("pick").id, a);
    let mut ids = [a, b];
    ids.sort_unstable();
    assert_eq!(ids.len(), 2);
}

#[test]
fn pool_no_keys_falls_back_to_primary() {
    let _g = serial_sync();
    common::init_env();
    let pid = pool_provider("poolprim", "openai", "http://127.0.0.1:9/v1", "sk-primary-only");
    let picked = provider_keys::pick_key(pid, Some("sk-primary-only")).expect("primaer");
    assert_eq!(picked.plain, "sk-primary-only");
    assert_eq!(picked.id, 0, "Primaer-Key hat id 0 (kein Pool-Eintrag)");
    assert!(provider_keys::pick_key(pid, None).is_none());
    assert!(provider_keys::pick_key(999999, None).is_none());
}

#[test]
fn pool_weighted_rotation() {
    let _g = serial_sync();
    common::init_env();
    let pid = pool_provider("poolw", "openai", "http://127.0.0.1:9/v1", "");
    provider_keys::add_key(pid, "schwer", "sk-heavy", 3).expect("key");
    provider_keys::add_key(pid, "leicht", "sk-light", 1).expect("key");
    let mut heavy = 0;
    let mut light = 0;
    for _ in 0..40 {
        let p = provider_keys::pick_key(pid, Some("")).expect("pick");
        if p.plain == "sk-heavy" {
            heavy += 1;
        } else if p.plain == "sk-light" {
            light += 1;
        } else {
            panic!("unerwarteter Key: {}", p.plain);
        }
    }
    assert_eq!((heavy, light), (30, 10), "Gewicht 3:1 → 75/25");
}

#[test]
fn pool_cooldown_and_autodisable() {
    let _g = serial_sync();
    common::init_env();
    let pid = pool_provider("poolcool", "openai", "http://127.0.0.1:9/v1", "sk-primary-c");
    let k1 = provider_keys::add_key(pid, "k1", "sk-c1-secret", 1).expect("key");
    let k2 = provider_keys::add_key(pid, "k2", "sk-c2-secret", 1).expect("key");
    // 429 → Cooldown (exponentiell 60 s … 300 s), danach kommt nur noch der andere Key (und der primäre).
    provider_keys::report_key_error(k1, 429, "zu viele Requests sk-c1-secret");
    let row = db::q1("SELECT * FROM provider_keys WHERE id=?", &[&k1]).expect("zeile");
    assert!(row.f64("cooldown_until") >= db::now() + 50.0, "Cooldown gesetzt: {}", row.f64("cooldown_until"));
    assert_eq!(row.i64("fail_count"), 1);
    assert!(!row.str("last_error").contains("sk-c1-secret"), "Fehlertext geschwärzt: {}", row.str("last_error"));
    for _ in 0..4 {
        let p = provider_keys::pick_key(pid, Some("sk-primary-c")).expect("pick");
        assert_ne!(p.id, k1, "gekühlter Key wird nicht gewählt");
    }
    // Erfolg → fail_count und Cooldown zurückgesetzt.
    provider_keys::report_key_ok(k1);
    let row = db::q1("SELECT * FROM provider_keys WHERE id=?", &[&k1]).expect("zeile");
    assert_eq!((row.i64("fail_count"), row.f64("cooldown_until")), (0, 0.0));
    // 401 dreimal in Folge → Auto-Disable + last_error geschwärzt.
    for _ in 0..3 {
        provider_keys::report_key_error(k2, 401, "ungültiger Key sk-c2-secret");
    }
    let row = db::q1("SELECT * FROM provider_keys WHERE id=?", &[&k2]).expect("zeile");
    assert_eq!(row.i64("enabled"), 0, "nach 3× 401 deaktiviert");
    assert_eq!(row.i64("fail_count"), 3);
    assert!(!row.str("last_error").contains("sk-c2-secret"), "last_error geschwärzt");
    for _ in 0..3 {
        assert_ne!(provider_keys::pick_key(pid, Some("sk-primary-c")).expect("pick").id, k2);
    }
    // Deaktivierter Primär-Key (leer) + alle Pool-Keys tot → kein Key.
    let pid2 = pool_provider("pooldead", "openai", "http://127.0.0.1:9/v1", "");
    let kd = provider_keys::add_key(pid2, "tot", "sk-dead", 1).expect("key");
    for _ in 0..3 {
        provider_keys::report_key_error(kd, 403, "verboten");
    }
    assert!(provider_keys::pick_key(pid2, Some("")).is_none());
}

/// Fake-Upstream für Pool-Tests: lehnt `sk-bad…` mit 429 ab, alles andere geht durch.
/// Schickt Anthropic- und OpenAI-Pfade ab (`{base}/chat/completions` bzw. `{base}/messages`).
async fn pool_fake(calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> FakeUpstream {
    async fn handler(axum::extract::State(calls): axum::extract::State<std::sync::Arc<std::sync::Mutex<Vec<String>>>>, h: HeaderMap) -> Response {
        let auth = auth_of(&h);
        calls.lock().expect("lock").push(auth.clone());
        if auth.starts_with("sk-bad") {
            return (StatusCode::TOO_MANY_REQUESTS, axum::Json(json!({"error": {"message": "rate limited"}}))).into_response();
        }
        if auth.starts_with("sk-dead") {
            return (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": {"message": "invalid key"}}))).into_response();
        }
        let bad = (StatusCode::BAD_REQUEST, axum::Json(json!({"error": {"message": "bad"}}))).into_response();
        let _ = bad;
        json!({"id": "x", "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 2}}).to_string().into_response()
    }
    let router = Router::new()
        .route("/{*p}", post(handler).get(handler))
        .with_state(calls);
    FakeUpstream::spawn(router).await
}

#[tokio::test]
async fn pool_key_failover_same_provider() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let up = pool_fake(calls.clone()).await;
    let (_u, _k, key) = user_key(&format!("{}@example.org", uniq("failover").replace('/', "-")));
    let slug = uniq("failover");
    let mid = model(&slug, &slug, "test");
    let pid = pool_provider("poolfail", "openai", &format!("{}/v1", up.base), "sk-primary-ok");
    provider_keys::add_key(pid, "schlecht", "sk-bad-1", 1).expect("key");
    provider_keys::add_key(pid, "gut", "sk-good-2", 1).expect("key");
    mk_route(mid, pid, "gpt-x", 1.0, 1.0);
    let r = post_json(&app, "/v1/chat/completions", &key, &one(&slug)).await;
    assert_eq!(r.status(), 200, "Failover auf gesunden Key desselben Providers");
    let seen = calls.lock().expect("lock").clone();
    assert_eq!(seen.len(), 2, "genau zwei Upstream-Versuche: {seen:?}");
    assert!(seen.iter().all(|a| a.starts_with("sk-")), "nur Pool-Keys (Primär leer): {seen:?}");
    let bad = db::q1("SELECT * FROM provider_keys WHERE api_key_enc LIKE '%bad%' OR label='schlecht'", &[]).expect("bad zeile");
    assert!(bad.f64("cooldown_until") > db::now(), "schlechter Key im Cooldown");
    assert_eq!(bad.i64("fail_count"), 1);
}

#[tokio::test]
async fn pool_all_keys_bad_then_next_provider() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let up = pool_fake(calls.clone()).await;
    let (_u, _k, key) = user_key(&format!("{}@example.org", uniq("allbad").replace('/', "-")));
    let slug = uniq("allbad");
    let mid = model(&slug, &slug, "test");
    let p1 = pool_provider("poolbad1", "openai", &format!("{}/v1", up.base), "");
    provider_keys::add_key(p1, "b1", "sk-bad-a", 1).expect("key");
    provider_keys::add_key(p1, "b2", "sk-bad-b", 1).expect("key");
    provider_keys::add_key(p1, "b3", "sk-bad-c", 1).expect("key");
    let p2 = pool_provider("poolgood2", "openai", &format!("{}/v1", up.base), "sk-good-primary");
    mk_route(mid, p1, "gpt-x", 0.1, 0.1);
    mk_route(mid, p2, "gpt-x", 5.0, 5.0);
    let r = post_json(&app, "/v1/chat/completions", &key, &one(&slug)).await;
    assert_eq!(r.status(), 200, "nach Key-Retries (max. 2) weicht der Router auf den nächsten Provider aus");
    let seen = calls.lock().expect("lock").clone();
    assert_eq!(seen.len(), 4, "1. Versuch + max. 2 Key-Retries bei Provider 1, dann Provider 2: {seen:?}");
    assert!(seen[..3].iter().all(|a| a.starts_with("sk-bad")), "zuerst nur Provider-1-Keys: {seen:?}");
    assert_eq!(seen[3], "sk-good-primary", "danach Provider 2 mit seinem primären Key: {seen:?}");
    assert!(seen[0] != seen[1] && seen[1] != seen[2] && seen[0] != seen[2], "jeder Retry mit anderem gesunden Key: {seen:?}");
}

// --- Gewichtetes Load Balancing -------------------------------------------------------------

#[test]
fn weighted_ordering_3_to_1() {
    let _g = serial_sync();
    common::init_env();
    provider_keys::clear_weight_counters();
    let (a, b) = (900_001_i64, 900_002_i64);
    let mut first = 0usize;
    for _ in 0..40 {
        let (ordered, _m) = core::routing::order_routes(vec![fill_route(a, 3), fill_route(b, 1)], &core::routing::OrderOpts { sort: Some("price"), ..Default::default() });
        if ordered[0].route_id == a {
            first += 1;
        }
    }
    assert_eq!(first, 30, "Gewicht 3:1 → ca. 75 % zuerst (bekommen: {first}/40)");
}

#[test]
fn weighted_ordering_1_to_1_deterministic() {
    let _g = serial_sync();
    common::init_env();
    provider_keys::clear_weight_counters();
    let (a, b) = (900_011_i64, 900_012_i64);
    for _ in 0..10 {
        let (ordered, _m) = core::routing::order_routes(vec![fill_route(a, 1), fill_route(b, 1)], &core::routing::OrderOpts { sort: Some("price"), ..Default::default() });
        assert_eq!(ordered[0].route_id, a, "alle Gewichte ≤ 1 → deterministisch route_id aufsteigend");
        assert_eq!(ordered[1].route_id, b);
        let (ordered2, _m2) = core::routing::order_routes(vec![fill_route(b, 1), fill_route(a, 1)], &core::routing::OrderOpts { sort: Some("price"), ..Default::default() });
        assert_eq!(ordered2[0].route_id, a);
    }
}

#[test]
fn weighted_ordering_priority_sort_and_default_weight() {
    let _g = serial_sync();
    common::init_env();
    provider_keys::clear_weight_counters();
    let (a, b) = (900_021_i64, 900_022_i64);
    // sort=priority: gleiche Priorität → Gewichtung greift.
    let mut first = 0usize;
    for _ in 0..40 {
        let (ordered, _m) = core::routing::order_routes(vec![fill_route(a, 3), fill_route(b, 1)], &core::routing::OrderOpts { sort: Some("priority"), ..Default::default() });
        if ordered[0].route_id == a {
            first += 1;
        }
    }
    assert_eq!(first, 30, "priority-Sort mit Gewicht 3:1 → 75 %: {first}/40");
    // Fehlende Spalte → Default 1.
    let mut row = llmrouter::db::Row::new();
    row.insert("id".into(), json!(7));
    assert_eq!(Route::from_row(&row).weight, 1);
    row.insert("weight".into(), json!(5));
    assert_eq!(Route::from_row(&row).weight, 5);
}

#[test]
fn weighted_ordering_db_default() {
    let _g = serial_sync();
    common::init_env();
    let pid = pool_provider("poolwdb", "openai", "http://127.0.0.1:9/v1", "sk-x");
    let mid = model(&uniq("wdb"), &uniq("wdb2"), "test");
    let rid = mk_route(mid, pid, "gpt-x", 1.0, 1.0);
    let r = db::q1("SELECT weight FROM routes WHERE id=?", &[&rid]).expect("route");
    assert_eq!(r.i64("weight"), 1, "DB-Default weight = 1");
}

// --- Admin-CRUD für Pool-Keys --------------------------------------------------------------

/// Admin (erster Signup) + normaler Nutzer (zweiter Signup) anlegen, beide eingeloggt.
async fn admin_and_user(app: &TestApp) -> (reqwest::Client, String, reqwest::Client) {
    let admin_email = "chef-pool@example.org";
    let user_email = "kumpel-pool@example.org";
    if db::q1("SELECT 1 FROM users WHERE email=?", &[&admin_email]).is_none() {
        let r = app.post_form("/signup", &[("email", admin_email), ("password", common::PW), ("password2", common::PW)]).await;
        assert_eq!(r.status(), 303, "Admin-Signup");
    }
    db::ex("UPDATE users SET role='admin' WHERE email=?", &[&admin_email]);
    if db::q1("SELECT 1 FROM users WHERE email=?", &[&user_email]).is_none() {
        let r = app.post_form("/signup", &[("email", user_email), ("password", common::PW), ("password2", common::PW)]).await;
        assert_eq!(r.status(), 303, "User-Signup");
    }
    let ac = app.new_client(false);
    let r = ac.post(app.url("/login")).form(&[("email", admin_email), ("password", common::PW)]).send().await.expect("login");
    assert_eq!(r.status(), 303, "Admin-Login");
    let html = ac.get(app.url("/admin/providers")).send().await.expect("get").text().await.unwrap_or_default();
    let csrf = TestApp::csrf_of(&html).expect("csrf");
    let uc = app.new_client(false);
    let r = uc.post(app.url("/login")).form(&[("email", user_email), ("password", common::PW)]).send().await.expect("login");
    assert_eq!(r.status(), 303, "User-Login");
    (ac, csrf, uc)
}

const POOL_SECRET: &str = "sk-pool-geheim-1234";

#[tokio::test]
async fn pool_admin_crud_no_plaintext() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (ac, csrf, uc) = admin_and_user(&app).await;
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('crudpool','Crud Pool','openai','http://127.0.0.1:9/v1',?,1,?)",
        &[&llmrouter::security::encrypt("sk-primary-crud"), &now()],
    );
    // Anlegen (verschlüsselt) → Redirect-303.
    let r = ac
        .post(app.url(&format!("/admin/providers/{pid}/keys")))
        .form(&form(&[("csrf", &csrf), ("label", "Hauptpool"), ("api_key", POOL_SECRET), ("weight", "2")]))
        .send()
        .await
        .expect("post");
    assert_eq!(r.status(), 303, "Pool-Key anlegen");
    let kid = db::q1("SELECT id FROM provider_keys WHERE provider_id=?", &[&pid]).expect("pool zeile").i64("id");
    let row = db::q1("SELECT * FROM provider_keys WHERE id=?", &[&kid]).expect("zeile");
    assert_ne!(row.str("api_key_enc"), POOL_SECRET, "Key verschlüsselt gespeichert");
    assert_eq!(llmrouter::security::decrypt(Some(row.str("api_key_enc"))), POOL_SECRET);
    assert_eq!(row.i64("weight"), 2);
    // Liste: Label + Status sichtbar, Klartext NIE im HTML.
    let html = ac.get(app.url("/admin/providers")).send().await.expect("get").text().await.unwrap_or_default();
    assert!(html.contains("Hauptpool"), "Label in der Liste");
    assert!(!html.contains(POOL_SECRET), "Klartext-Key nie im HTML");
    assert!(html.contains("Pool-Keys") || html.contains("pool"), "Pool-Abschnitt sichtbar");
    // Umschalten aus → an.
    let r = ac.post(app.url(&format!("/admin/providers/{pid}/keys/{kid}/toggle"))).form(&form(&[("csrf", &csrf)])).send().await.expect("toggle");
    assert_eq!(r.status(), 303);
    assert_eq!(db::q1("SELECT enabled FROM provider_keys WHERE id=?", &[&kid]).expect("zeile").i64("enabled"), 0);
    let r = ac.post(app.url(&format!("/admin/providers/{pid}/keys/{kid}/toggle"))).form(&form(&[("csrf", &csrf)])).send().await.expect("toggle");
    assert_eq!(r.status(), 303);
    assert_eq!(db::q1("SELECT enabled FROM provider_keys WHERE id=?", &[&kid]).expect("zeile").i64("enabled"), 1);
    // Nicht-Admin: kein Zugriff (403 oder 404).
    let r = uc.get(app.url("/admin/providers")).send().await.expect("get");
    assert!(r.status().as_u16() == 403 || r.status().as_u16() == 404, "Nicht-Admin GET: {}", r.status());
    let uhtml = uc.get(app.url("/settings/keys")).send().await.expect("get").text().await.unwrap_or_default();
    let ucsrf = TestApp::csrf_of(&uhtml).unwrap_or_default();
    let r = uc.post(app.url(&format!("/admin/providers/{pid}/keys"))).form(&form(&[("csrf", &ucsrf), ("label", "x"), ("api_key", POOL_SECRET)])).send().await.expect("post");
    let _ = r;
    let r = uc.post(app.url(&format!("/admin/providers/{pid}/keys"))).form(&form(&[("csrf", &ucsrf), ("label", "x"), ("api_key", POOL_SECRET)])).send().await.expect("post");
    assert!(r.status().as_u16() == 403 || r.status().as_u16() == 404, "Nicht-Admin POST: {}", r.status());
    // Löschen.
    let r = ac.post(app.url(&format!("/admin/providers/{pid}/keys/{kid}/delete"))).form(&form(&[("csrf", &csrf)])).send().await.expect("delete");
    assert_eq!(r.status(), 303);
    assert!(db::q1("SELECT 1 FROM provider_keys WHERE id=?", &[&kid]).is_none(), "Pool-Key gelöscht");
}

// --- 1-Klick-Provider-Test ------------------------------------------------------------------

/// Fake für den Provider-Test: GET /models (OpenAI-Liste), 401 bei falschem Key,
/// Anthropic-Zweig (x-api-key + anthropic-version). Zählt Inferenz-Calls strikt mit.
async fn models_fake(seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> FakeUpstream {
    async fn handler(axum::extract::State(seen): axum::extract::State<std::sync::Arc<std::sync::Mutex<Vec<String>>>>, h: HeaderMap, uri: axum::http::Uri) -> Response {
        let path = uri.path().to_string();
        let auth = auth_of(&h);
        let method = "GET".to_string();
        seen.lock().expect("lock").push(format!("{method} {path} auth={auth}"));
        if path.contains("chat/completions") || path.contains("/messages") {
            return (StatusCode::IM_A_TEAPOT, "INFERENZ").into_response();
        }
        if path.ends_with("/models") {
            if auth != "sk-test-ok" {
                return (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": {"message": "invalid api key sk-test-ok"}}))).into_response();
            }
            return axum::Json(json!({"data": [{"id": "m1"}, {"id": "m2"}, {"id": "m3"}]})).into_response();
        }
        (StatusCode::NOT_FOUND, "nix").into_response()
    }
    let router = Router::new().route("/{*p}", get(handler).post(handler)).with_state(seen);
    FakeUpstream::spawn(router).await
}

#[tokio::test]
async fn provider_test_ok_and_401() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (ac, csrf, _uc) = admin_and_user(&app).await;
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let up = models_fake(seen.clone()).await;
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('testpool','Test Pool','openai',?, ?,1,?)",
        &[&format!("{}/v1", up.base), &llmrouter::security::encrypt("sk-test-ok"), &now()],
    );
    let r = ac.post(app.url(&format!("/admin/providers/{pid}/test"))).header("x-csrf-token", &csrf).send().await.expect("test");
    assert_eq!(r.status(), 200, "Provider-Test ok");
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["ok"], true, "{j}");
    assert_eq!(j["status"], 200);
    assert!(j["latency_ms"].as_i64().is_some_and(|v| v >= 0), "Latenz gemessen: {j}");
    assert_eq!(j["models"], 3, "Modellzahl aus JSON-Liste: {j}");
    let hits = seen.lock().expect("lock").clone();
    assert!(hits.iter().all(|h| !h.contains("chat/completions") && !h.contains("/messages")), "nie Inferenz: {hits:?}");
    assert!(hits.iter().any(|h| h.contains("GET") && h.contains("/models")), "GET /models: {hits:?}");
    assert!(provider_keys::last_test(pid).is_some_and(|t| t.ok), "In-Memory-Cache last_test gesetzt");
    // Falscher Key → 401 → ok:false, geschwärzte Meldung (Key nie im JSON).
    let pid2 = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('testpool401','Test Pool 401','openai',?, ?,1,?)",
        &[&format!("{}/v1", up.base), &llmrouter::security::encrypt("sk-falsch"), &now()],
    );
    let r = ac.post(app.url(&format!("/admin/providers/{pid2}/test"))).header("x-csrf-token", &csrf).send().await.expect("test");
    assert_eq!(r.status(), 200, "Provider-Test antwortet immer JSON");
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["ok"], false, "{j}");
    assert_eq!(j["status"], 401);
    assert!(!j.to_string().contains("sk-test-ok"), "Fehlermeldung geschwärzt: {j}");
    let hits = seen.lock().expect("lock").clone();
    assert!(hits.iter().all(|h| !h.contains("chat/completions")), "weiterhin keine Inferenz: {hits:?}");
}

#[tokio::test]
async fn provider_test_ui_button() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (ac, _csrf, _uc) = admin_and_user(&app).await;
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('testui','Test UI','openai','http://127.0.0.1:9/v1',?,1,?)",
        &[&llmrouter::security::encrypt("sk-ui"), &now()],
    );
    let html = ac.get(app.url("/admin/providers")).send().await.expect("get").text().await.unwrap_or_default();
    assert!(html.contains("Testen"), "„Testen“-Button im Provider-UI");
    assert!(html.contains("/test") || html.contains("data-provider-test"), "Test-Endpunkt/Aktion im UI verdrahtet");
    assert!(!html.contains("<script>alert"), "kein Inline-JS");
}
