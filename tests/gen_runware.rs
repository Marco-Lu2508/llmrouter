//! Tests für den Runware-Treiber (`src/ext/genmedia/drivers/runware.rs`).
//!
//! Zustandsbehafteter Fake mit den Antwortformen der Doku: ein Endpunkt
//! (`POST /v1`, Array-Body), `data[]`/`errors[]`, `getResponse`-Polling,
//! gemeldete `cost`. Keine echten Aufrufe.
mod common;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};

use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::genmedia::caps::Caps;
use llmrouter::security;
use serde_json::{Value, json};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static GEN_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

fn now() -> f64 {
    llmrouter::core::now_ts()
}

fn gen_dir() -> std::path::PathBuf {
    GEN_DIR
        .get_or_init(|| {
            let d = tempfile::Builder::new().prefix("lr-gen-rw-").tempdir().expect("tempdir").keep();
            unsafe {
                std::env::set_var("LR_GENMEDIA_DIR", &d);
                std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1");
            }
            d
        })
        .clone()
}

fn clean() {
    init_env();
    gen_dir();
    for t in ["genmedia_outputs", "genmedia_webhook_events", "genmedia_jobs", "usage", "cost_checks", "videos", "routes", "audit"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    for t in ["models", "providers"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    if let Ok(rd) = std::fs::read_dir(gen_dir()) {
        for e in rd.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    db::set_setting("genmedia_storage_mb", "2048");
    db::set_setting("genmedia_retention_days", "30");
    llmrouter::core::reset_caches();
}

fn user_key(email: &str, monthly_limit: Option<f64>) -> (i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,monthly_cost_limit,created_at) VALUES(?,?,?,1,1,?,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &monthly_limit, &now()],
        ),
    };
    if monthly_limit.is_some() {
        db::ex("UPDATE users SET monthly_cost_limit=? WHERE id=?", &[&monthly_limit, &uid]);
    }
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, raw)
}

fn provider(base: &str, key: &str) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) VALUES(?,?,?,?,?, ?,1,?,?,'local',1,?,0)",
        &[&"rw-test", &"RW Test", &"runware", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(&json!({})), &now(), &5.5, &"eu"],
    )
}

fn model_route(slug: &str, kind: &str, pid: i64, upstream: &str, caps_o: &Caps, gen_price: Option<Value>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex(
            "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
            &[&slug, &slug, &"runware", &now(), &kind, &"text,image"],
        ),
    };
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!("runware"));
    mp.insert("gen_caps".into(), serde_json::to_value(caps_o).unwrap_or(Value::Null));
    if let Some(gp) = gen_price {
        mp.insert("gen_price".into(), gp);
    }
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&mid, &pid, &upstream, &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))],
    )
}

fn caps_img() -> Caps {
    Caps::from_json(&json!({
        "kind": "image", "modes": ["text-to-image", "image-to-image"],
        "inputs": [{"role": "reference", "min": 0, "max": 4, "field": "referenceImages"}],
        "params": [
            {"name": "width", "type": "integer", "min": 128, "max": 2048, "default": 1024},
            {"name": "height", "type": "integer", "min": 128, "max": 2048, "default": 1024},
            {"name": "numberResults", "type": "integer", "min": 1, "max": 4, "default": 1},
            {"name": "steps", "type": "integer", "min": 1, "max": 100, "default": 28}
        ],
        "endpoint": "bfl:flux@3-image-klein", "max_outputs": 4
    }))
    .expect("caps")
}

struct Env {
    app: TestApp,
    http: reqwest::Client,
    key: String,
}

impl Env {
    async fn new(email: &str) -> Env {
        Self::with_limit(email, None).await
    }
    async fn with_limit(email: &str, limit: Option<f64>) -> Env {
        let app = TestApp::spawn().await;
        let (_uid, key) = user_key(email, limit);
        Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key }
    }
    async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.http.post(self.app.url(path)).bearer_auth(&self.key).json(body).send().await.expect("POST")
    }
    async fn get(&self, path: &str) -> reqwest::Response {
        self.http.get(self.app.url(path)).bearer_auth(&self.key).send().await.expect("GET")
    }
    async fn get_as(&self, key: &str, path: &str) -> reqwest::Response {
        self.http.get(self.app.url(path)).bearer_auth(key).send().await.expect("GET")
    }
}

async fn jbody(r: reqwest::Response) -> (u16, Value) {
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v)
}

fn usage_of(gen_id: &str) -> Option<db::Row> {
    db::q1("SELECT * FROM usage WHERE gen_id=?", &[&gen_id])
}

async fn poll_until(env: &Env, id: &str, want: &[&str]) -> Value {
    for _ in 0..30 {
        let (_st, v) = jbody(env.get(&format!("/v1/media/generations/{id}")).await).await;
        let s = v.get("status").and_then(Value::as_str).unwrap_or("").to_string();
        if want.contains(&s.as_str()) {
            return v;
        }
        db::ex("UPDATE genmedia_jobs SET next_poll_at=?, checked_at=? WHERE id=?", &[&db::now(), &0.0, &id]);
        llmrouter::ext::genmedia::worker::run_once().await;
    }
    jbody(env.get(&format!("/v1/media/generations/{id}")).await).await.1
}

/// Zustandsbehafteter Runware-Fake: Array-Body, data/errors, getResponse.
#[derive(Default)]
struct RwFake {
    jobs: Mutex<HashMap<String, Value>>,
    unclear_first: Mutex<bool>,
}

fn err_body(code: &str, msg: &str, uuid: &str, task_type: &str, retry_after: Option<f64>) -> Value {
    let mut e = json!({"code": code, "message": msg, "taskUUID": uuid, "taskType": task_type});
    if let Some(r) = retry_after {
        e.as_object_mut().map(|o| o.insert("retryAfter".into(), json!(r as i64)));
    }
    json!({"data": [], "errors": [e]})
}

fn rw_router(fake: std::sync::Arc<RwFake>) -> Router {
    let f1 = fake.clone();
    let post_v1 = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let task = v.as_array().and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
            let tt = task.get("taskType").and_then(Value::as_str).unwrap_or("").to_string();
            let uuid = task.get("taskUUID").and_then(Value::as_str).unwrap_or("").to_string();
            if tt == "getResponse" {
                let g = f.jobs.lock().expect("lock");
                let Some(job) = g.get(&uuid) else {
                    return (StatusCode::NOT_FOUND, axum::Json(err_body("taskNotFound", "not found", &uuid, "getResponse", None))).into_response();
                };
                let polled = job.get("_polled").and_then(Value::as_bool).unwrap_or(false);
                let prompt = job.get("_prompt").and_then(Value::as_str).unwrap_or("").to_string();
                let fail = prompt.contains("__fail__");
                let block = job.get("_block").and_then(Value::as_bool).unwrap_or(false);
                drop(g);
                if block {
                    return axum::Json(err_body("rejectedContent", "blocked", &uuid, "videoInference", None)).into_response();
                }
                if fail {
                    return axum::Json(err_body("failedGeneration", "generation failed", &uuid, "videoInference", None)).into_response();
                }
                if !polled {
                    f.jobs.lock().expect("lock").get_mut(&uuid).map(|j| j.as_object_mut().map(|o| o.insert("_polled".into(), json!(true))));
                    return axum::Json(json!({"data": [{"taskType": "videoInference", "taskUUID": uuid, "status": "processing", "progress": 47}]})).into_response();
                }
                axum::Json(json!({"data": [{"taskType": "videoInference", "taskUUID": uuid, "status": "success", "videoURL": format!("http://{host}/file/clip.mp4"), "cost": 0.18}]})).into_response()
            } else {
                let prompt = task.get("positivePrompt").and_then(Value::as_str).unwrap_or("").to_string();
                if prompt.contains("ABLEHNEN") {
                    return (StatusCode::BAD_REQUEST, axum::Json(err_body("invalidValue", "prompt abgelehnt", &uuid, &tt, None))).into_response();
                }
                if prompt.contains("__guthaben__") {
                    return (StatusCode::PAYMENT_REQUIRED, axum::Json(err_body("insufficientBalance", "too low", &uuid, &tt, None))).into_response();
                }
                if prompt.contains("__toplimit__") {
                    return (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "30")], axum::Json(err_body("serviceOverloaded", "busy", &uuid, &tt, Some(30.0)))).into_response();
                }
                if prompt.contains("__block__") {
                    let mut g = f.jobs.lock().expect("lock");
                    g.insert(uuid.clone(), json!({"_block": true, "_prompt": prompt}));
                    drop(g);
                    return axum::Json(json!({"data": [{"taskType": tt, "taskUUID": uuid, "status": "processing"}]})).into_response();
                }
                // Unklarer Start: erste Einreichung ohne taskUUID (Antwort verloren).
                {
                    let mut first = f.unclear_first.lock().expect("lock");
                    if *first {
                        *first = false;
                        // Aufgabe existiert trotzdem (als wäre sie angekommen).
                        drop(first);
                        f.jobs.lock().expect("lock").insert(uuid.clone(), json!({"_prompt": prompt, "_polled": false}));
                        return axum::Json(json!({"data": [{"taskType": tt, "status": "processing"}]})).into_response();
                    }
                }
                {
                    let mut g = f.jobs.lock().expect("lock");
                    if g.contains_key(&uuid) {
                        return (StatusCode::CONFLICT, axum::Json(err_body("conflictTaskUUID", "exists", &uuid, &tt, None))).into_response();
                    }
                    g.insert(uuid.clone(), json!({"_prompt": prompt, "_polled": false}));
                }
                axum::Json(json!({"data": [{"taskType": tt, "taskUUID": uuid, "status": "processing"}]})).into_response()
            }
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let _ = name;
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", "video/mp4")], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/v1", post_v1)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "unknown"}))) }))
}

#[tokio::test]
async fn runware_success_cost_and_content() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwFake::default());
    let up = FakeUpstream::spawn(rw_router(fake.clone())).await;
    let pid = provider(&format!("{}/v1", up.base), "test-api-key");
    model_route("test/rw-bild", "image", pid, "bfl:flux@3-image-klein", &caps_img(), Some(json!({"amount": 0.10, "per": "request"})));
    let env = Env::new("rw1@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "Katze im Garten"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    // Anbieter meldet cost 0.18 → × 1,055 Gebühr.
    let u = usage_of(&id).expect("usage");
    assert!((u.f64("cost") - 0.1899).abs() < 1e-9, "cost={} {u:?}", u.f64("cost"));
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().await.expect("b").len(), 64);
    // Fremder Nutzer: 404.
    let (_uid2, key2) = user_key("rw-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn runware_reject_fail_block_and_credit() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwFake::default());
    let up = FakeUpstream::spawn(rw_router(fake.clone())).await;
    let pid = provider(&format!("{}/v1", up.base), "test-api-key");
    model_route("test/rw-bild", "image", pid, "bfl:flux@3-image-klein", &caps_img(), Some(json!({"amount": 0.10, "per": "request"})));
    let env = Env::new("rw2@example.com").await;

    // Ablehnung beim Start (400) → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "ABLEHNEN bitte"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);

    // Guthaben leer (402) beim Start → failed, Meldung nennt Guthaben.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "x __guthaben__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");

    // Blockiert beim Polling (rejectedContent) → blocked + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "x __block__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id3 = v["id"].as_str().expect("id3").to_string();
    let done3 = poll_until(&env, &id3, &["blocked"]).await;
    assert_eq!(done3["status"], "blocked", "{done3}");
    assert_eq!(usage_of(&id3).expect("u3").f64("cost"), 0.0);

    // Anbieter-Fehler beim Polling → failed.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "x __fail__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id4 = v["id"].as_str().expect("id4").to_string();
    let done4 = poll_until(&env, &id4, &["failed"]).await;
    assert_eq!(done4["status"], "failed", "{done4}");
}

#[tokio::test]
async fn runware_unclear_start_and_ref_input() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = RwFake::default();
    *fake.unclear_first.lock().expect("lock") = true;
    let fake = std::sync::Arc::new(fake);
    let up = FakeUpstream::spawn(rw_router(fake.clone())).await;
    let pid = provider(&format!("{}/v1", up.base), "test-api-key");
    model_route("test/rw-bild", "image", pid, "bfl:flux@3-image-klein", &caps_img(), Some(json!({"amount": 0.10, "per": "request"})));
    let env = Env::new("rw3@example.com").await;
    // Erster Start: Antwort ohne taskUUID → unklar. Der Worker bucht nach Frist
    // die Schätzung statt zu erstatten – hier prüfen wir nur: kein 500, Job
    // bleibt offen und wird NIE als "failed mit Erstattung" geschlossen,
    // bevor die Frist um ist. Wir beschleunigen: Job alt machen → Resubmit-Pfad.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "unklar"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    // Warten, bis Submit lief (unklar) – upstream weiterhin leer.
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        if db::q1("SELECT id FROM genmedia_jobs WHERE id=? AND booking_state='open'", &[&id]).is_some() {
            break;
        }
    }
    // Job künstlich altern (>600 s) und Submit fällig machen: Worker darf dann die
    // Schätzung buchen (nie 0-Erstattung für möglicherweise erzeugte Arbeit).
    let old_t = db::now() - 700.0;
    db::ex("UPDATE genmedia_jobs SET created_at=?, next_submit_at=? WHERE id=?", &[&old_t, &0.0, &id]);
    llmrouter::ext::genmedia::worker::run_once().await;
    let job = db::q1("SELECT booking_state FROM genmedia_jobs WHERE id=?", &[&id]).expect("job");
    assert_eq!(job.str("booking_state"), "booked", "unklarer Start: Schätzung buchen statt erstatten");
    // usage-Zeile existiert mit der Buchungsmeldung (Kosten 0 bei Fehlerstatus ist
    // die zentrale Buchungsregel – entscheidend ist: booked, nicht refunded).
    let u = usage_of(&id).expect("usage");
    assert!(u.str("error").contains("unklar"), "booking meldung fehlt: {u:?}");

    // Eingabebild (Referenz) wird angenommen (eigene https-URL über Fake-Datei) –
    // der Fake ist HTTP-127.0.0.1, im Test via LR_ALLOW_PRIVATE_FETCH erlaubt.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "mit Referenz", "mode": "image-to-image", "inputs": [{"role": "reference", "url": format!("{}/file/ref.png", up.base)}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    let done = poll_until(&env, &id2, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
}

#[tokio::test]
async fn runware_webhook_not_accepted_and_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwFake::default());
    let up = FakeUpstream::spawn(rw_router(fake.clone())).await;
    let pid = provider(&format!("{}/v1", up.base), "test-api-key");
    model_route("test/rw-bild", "image", pid, "bfl:flux@3-image-klein", &caps_img(), Some(json!({"amount": 5.0, "per": "request"})));
    let env = Env::with_limit("rw4@example.com", Some(0.01)).await;
    // Budget erschöpft → 429, kein Job.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
    assert!(db::q1("SELECT id FROM genmedia_jobs", &[]).is_none());
    // Webhook: keine Signatur in der Doku → wird nicht angenommen (kein 200).
    let r = env.http.post(env.app.url("/v1/media/webhooks/runware")).body("{}").send().await.expect("wh");
    assert_ne!(r.status().as_u16(), 200, "Webhook ohne Signatur darf nicht angenommen werden");
}

#[tokio::test]
async fn runware_cancel_reports_not_possible() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwFake::default());
    let up = FakeUpstream::spawn(rw_router(fake.clone())).await;
    let pid = provider(&format!("{}/v1", up.base), "test-api-key");
    model_route("test/rw-bild", "image", pid, "bfl:flux@3-image-klein", &caps_img(), Some(json!({"amount": 0.10, "per": "request"})));
    let env = Env::new("rw5@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rw-bild", "prompt": "Abbrechen"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    // Anbieter kann nicht abbrechen → 409, Job läuft weiter und wird gebucht.
    let (st, v) = jbody(env.http.post(env.app.url(&format!("/v1/media/generations/{id}/cancel"))).bearer_auth(&env.key).send().await.expect("c")).await;
    assert_eq!(st, 409, "{v}");
    assert!(usage_of(&id).is_none(), "keine Erstattung vor Abschluss");
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert!(usage_of(&id).expect("u").f64("cost") > 0.0);
}

/// Katalog: Der Schlüssel geht an keine Adresse aus dem Index, fremde Server werden nicht gefragt, jedes Schema nur einmal.
#[tokio::test]
async fn catalog_never_sends_the_key() {
    use axum::http::{HeaderMap, Uri};
    let _g = SERIAL.lock().await;
    clean();
    type Log = std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>;
    let (own, foreign): (Log, Log) = Default::default();
    let (l1, l2) = (own.clone(), foreign.clone());
    let evil = FakeUpstream::spawn(axum::Router::new().fallback(move |u: Uri| {
        l2.lock().expect("log").push((u.path().to_string(), false));
        async { axum::Json(json!({})) }
    }))
    .await;
    let evil_url = format!("{}/schema.json", evil.base);
    let docs = FakeUpstream::spawn(axum::Router::new().fallback(move |u: Uri, h: HeaderMap| {
        l1.lock().expect("log").push((u.path().to_string(), h.contains_key("authorization")));
        let host = h.get("host").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let evil_url = evil_url.clone();
        async move {
            axum::Json(if u.path().ends_with("index.json") {
                json!([
                    {"air": "a:1@1", "name": "A", "status": "live", "capabilities": ["text-to-image"], "schema": format!("http://{host}/docs/models/a/schema.json")},
                    {"air": "b:1@1", "name": "B", "status": "live", "capabilities": ["text-to-image"], "schema": evil_url},
                ])
            } else {
                json!({"info": {"x-pricing": {"rates": [{"amount": 0.02, "unit": "output"}]}},
                    "components": {"schemas": {"RequestBody": {"items": {"properties": {"width": {"type": "integer"}}}}}}})
            })
        }
    }))
    .await;
    let pid = provider(&format!("{}/v1", docs.base), "test-token");
    let route = db::q1("SELECT p.*, p.id AS provider_id FROM providers p WHERE p.id=?", &[&pid]).expect("route");
    let drv = llmrouter::ext::genmedia::driver::driver_for("runware").expect("treiber");
    let models = drv.models(&route).await.unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(models.len(), 2);
    assert!(models[0].caps.is_some() && models[0].gen_price == Some(json!({"amount": 0.02, "per": "request"})));
    assert!(models[1].caps.is_none());
    let seen = own.lock().expect("log").clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.iter().all(|(_, auth)| !auth), "{seen:?}");
    assert!(foreign.lock().expect("log").is_empty());
}
