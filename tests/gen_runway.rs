//! Tests für den Runway-Treiber (`src/ext/genmedia/drivers/runway.rs`).
//!
//! Zustandsbehafteter Fake mit den Formen der Doku: `POST /v1/text_to_video`
//! usw. → `{id, estimatedCost}`, `GET /v1/tasks/{id}` mit
//! `PENDING/RUNNING/SUCCEEDED/FAILED`, `output[]`, Credits. Keine echten Aufrufe.
mod common;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, delete, get, post};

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
            let d = tempfile::Builder::new().prefix("lr-gen-rwy-").tempdir().expect("tempdir").keep();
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
        &[&"rwy-test", &"RWY Test", &"runway", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(&json!({})), &now(), &5.5, &"eu"],
    )
}

fn model_route(slug: &str, kind: &str, pid: i64, upstream: &str, caps_o: &Caps, gen_price: Option<Value>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex(
            "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
            &[&slug, &slug, &"runway", &now(), &kind, &"text,image"],
        ),
    };
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!("runway"));
    mp.insert("gen_caps".into(), serde_json::to_value(caps_o).unwrap_or(Value::Null));
    if let Some(gp) = gen_price {
        mp.insert("gen_price".into(), gp);
    }
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&mid, &pid, &upstream, &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))],
    )
}

fn caps_video() -> Caps {
    Caps::from_json(&json!({
        "kind": "video", "modes": ["text-to-video", "image-to-video"],
        "inputs": [{"role": "start_frame", "min": 0, "max": 1, "field": "promptImage"}],
        "params": [
            {"name": "ratio", "type": "enum", "values": ["1280:720", "720:1280"], "default": "1280:720"},
            {"name": "duration", "type": "integer", "min": 2, "max": 10, "default": 5},
            {"name": "seed", "type": "integer", "min": 0, "max": 2147483647}
        ],
        "endpoint": "text_to_video", "prompt_field": "promptText", "max_outputs": 1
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

/// Zustandsbehafteter Runway-Fake (Formen aus der Doku/OpenAPI).
#[derive(Default)]
struct RwyFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
    unclear_first: Mutex<bool>,
}

impl RwyFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("00000000-0000-4000-8000-{:012}", *g)
    }
}

fn rwy_router(fake: std::sync::Arc<RwyFake>) -> Router {
    let f1 = fake.clone();
    let create = post(move |req: Request| {
        let f = f1.clone();
        async move {
            // Pflicht-Header prüfen (wie die echte API).
            let ver = req.headers().get("x-runway-version").and_then(|v| v.to_str().ok()).unwrap_or("");
            if ver.is_empty() {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "X-Runway-Version fehlt"}))).into_response();
            }
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = v.get("promptText").and_then(Value::as_str).unwrap_or("").to_string();
            if prompt.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "Prompt abgelehnt"}))).into_response();
            }
            if prompt.contains("__guthaben__") {
                return (StatusCode::PAYMENT_REQUIRED, axum::Json(json!({"error": "insufficient credits"}))).into_response();
            }
            let fail = prompt.contains("__fail__");
            let block = prompt.contains("__block__");
            let id = f.new_id();
            let job = json!({"id": id, "_prompt": prompt, "_fail": fail, "_block": block, "_polled": false});
            {
                let mut first = f.unclear_first.lock().expect("lock");
                if *first {
                    *first = false;
                    drop(first);
                    // Aufgabe angelegt, Antwort aber ohne ID.
                    f.jobs.lock().expect("lock").insert(id.clone(), job);
                    return axum::Json(json!({"estimatedCost": {"credits": 60}})).into_response();
                }
            }
            f.jobs.lock().expect("lock").insert(id.clone(), job.clone());
            axum::Json(json!({"id": id, "estimatedCost": {"credits": 60}})).into_response()
        }
    });
    let f2 = fake.clone();
    let get_task = get(move |Path(id): Path<String>, req: Request| {
        let f = f2.clone();
        async move {
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
            };
            if job.get("_block").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"id": id, "status": "FAILED", "failureCode": "SAFETY.INPUT.TEXT", "failure": "moderated", "estimatedCost": {"credits": 60}})).into_response();
            }
            if job.get("_cancelled").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"id": id, "status": "CANCELLED", "estimatedCost": {"credits": 60}})).into_response();
            }
            if !job.get("_polled").and_then(Value::as_bool).unwrap_or(false) {
                job.as_object_mut().map(|o| o.insert("_polled".into(), json!(true)));
                return axum::Json(json!({"id": id, "status": "RUNNING", "progress": 0.5, "estimatedCost": {"credits": 60}})).into_response();
            }
            if job.get("_fail").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"id": id, "status": "FAILED", "failureCode": "INTERNAL", "failure": "boom", "estimatedCost": {"credits": 60}})).into_response();
            }
            axum::Json(json!({"id": id, "status": "SUCCEEDED", "output": [format!("http://{host}/file/clip.mp4")], "cost": {"credits": 60}, "estimatedCost": {"credits": 60}})).into_response()
        }
    });
    let f3 = fake.clone();
    let del_task = delete(move |Path(id): Path<String>| {
        let f = f3.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
            };
            job.as_object_mut().map(|o| o.insert("_cancelled".into(), json!(true)));
            (StatusCode::OK, "").into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let _ = name;
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", "video/mp4")], Bytes::from(bytes)).into_response()
    });
    let upload_init = post(move |req: Request| {
        let f = fake.clone();
        async move {
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            assert_eq!(v.get("type").and_then(Value::as_str), Some("ephemeral"), "upload_init body: {v}");
            let id = f.new_id();
            axum::Json(json!({"uploadUrl": format!("http://{host}/upload-target"), "fields": {"key": "up"}, "runwayUri": format!("runway://image/{id}")})).into_response()
        }
    });
    let upload_target = post(|req: Request| async move {
        let (_p, body) = req.into_parts();
        let raw = axum::body::to_bytes(body, 2_000_000).await.unwrap_or_default();
        assert!(String::from_utf8_lossy(&raw).contains("name=\"file\""), "multipart ohne file-Feld");
        (StatusCode::OK, "").into_response()
    });
    Router::new()
        .route("/v1/text_to_video", create.clone())
        .route("/v1/image_to_video", create.clone())
        .route("/v1/text_to_image", create)
        .route("/v1/uploads", upload_init)
        .route("/upload-target", upload_target)
        .route("/v1/tasks/{id}", get_task.clone())
        .route("/v1/tasks/{id}", del_task)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"error": "unknown"}))) }))
}

#[tokio::test]
async fn runway_success_credits_and_content() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwyFake::default());
    let up = FakeUpstream::spawn(rwy_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    model_route("test/rwy-video", "video", pid, "gen4.5", &caps_video(), Some(json!({"amount": 0.12, "per": "second"})));
    let env = Env::new("rwy1@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "Welle", "params": {"duration": 5}})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    // 60 Credits × $0.01 × 1,055 = 0.633
    let u = usage_of(&id).expect("usage");
    assert!((u.f64("cost") - 0.633).abs() < 1e-9, "cost={} {u:?}", u.f64("cost"));
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    // Fremder Nutzer: 404.
    let (_uid2, key2) = user_key("rwy-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn runway_reject_fail_block_credit_and_cancel() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwyFake::default());
    let up = FakeUpstream::spawn(rwy_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    model_route("test/rwy-video", "video", pid, "gen4.5", &caps_video(), Some(json!({"amount": 0.12, "per": "second"})));
    let env = Env::new("rwy2@example.com").await;

    // Ablehnung → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "ABLEHNEN"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);

    // Guthaben leer → failed.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "x __guthaben__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");

    // Blockiert (SAFETY.INPUT.TEXT) → blocked + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "x __block__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id3 = v["id"].as_str().expect("id3").to_string();
    let done3 = poll_until(&env, &id3, &["blocked"]).await;
    assert_eq!(done3["status"], "blocked", "{done3}");
    assert_eq!(usage_of(&id3).expect("u3").f64("cost"), 0.0);

    // Anbieter-Fehler → failed.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "x __fail__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id4 = v["id"].as_str().expect("id4").to_string();
    let done4 = poll_until(&env, &id4, &["failed"]).await;
    assert_eq!(done4["status"], "failed", "{done4}");

    // Abbruch: DELETE beim Anbieter bestätigt → canceled (+ ggf. 0, Fake meldet keine Kosten).
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "Abbrechen"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id5 = v["id"].as_str().expect("id5").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id5]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let (st, v) = jbody(env.http.post(env.app.url(&format!("/v1/media/generations/{id5}/cancel"))).bearer_auth(&env.key).send().await.expect("c")).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["status"], "canceled");
}

#[tokio::test]
async fn runway_image_input_and_unclear_budget_webhook() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwyFake::default());
    *fake.unclear_first.lock().expect("lock") = true;
    let up = FakeUpstream::spawn(rwy_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    let mut caps = caps_video();
    caps.endpoint = "image_to_video".into();
    model_route("test/rwy-video", "video", pid, "gen4.5", &caps, Some(json!({"amount": 0.12, "per": "second"})));
    let env = Env::new("rwy3@example.com").await;
    // Eingabebild (Start-Frame) + unklarer erster Start: Job bleibt offen,
    // wird nach Frist auf die Schätzung gebucht (nie still erstattet).
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "mit Bild", "mode": "image-to-video", "params": {"duration": 5}, "inputs": [{"role": "start_frame", "url": format!("{}/file/start.png", up.base)}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let st2 = db::q1("SELECT status FROM genmedia_jobs WHERE id=?", &[&id]).map(|r| r.str("status").to_string());
        if st2.as_deref() == Some("queued") {
            break;
        }
    }
    // Kein sofortiger Verlust: Job ist offen (booking_state=open) oder gebucht nach Frist.
    let job = db::q1("SELECT booking_state FROM genmedia_jobs WHERE id=?", &[&id]).expect("job");
    assert!(job.str("booking_state") == "open" || job.str("booking_state") == "booked", "unklarer Start darf nicht erstattet sein: {job:?}");
    // Webhook wird nicht angenommen (keine Signatur in der Doku).
    let r = env.http.post(env.app.url("/v1/media/webhooks/runway")).body("{}").send().await.expect("wh");
    assert_ne!(r.status().as_u16(), 200);
    // Budget erschöpft → 429, kein neuer Job.
    clean();
    let fake2 = std::sync::Arc::new(RwyFake::default());
    let up2 = FakeUpstream::spawn(rwy_router(fake2)).await;
    let pid2 = provider(&up2.base, "test-api-key");
    model_route("test/rwy-video", "video", pid2, "gen4.5", &caps_video(), Some(json!({"amount": 5.0, "per": "request"})));
    let env2 = Env::with_limit("rwy4@example.com", Some(0.01)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
    assert!(db::q1("SELECT id FROM genmedia_jobs", &[]).is_none());
}

#[tokio::test]
async fn runway_upload_input_ephemeral() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RwyFake::default());
    let up = FakeUpstream::spawn(rwy_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    model_route("test/rwy-video", "video", pid, "gen4.5", &caps_video(), Some(json!({"amount": 0.12, "per": "second"})));
    // data:-Eingabe (≥512 Bytes) wird über upload_input hochgeladen → runway:// URI.
    let mut img = vec![0u8; 600];
    for (i, b) in img.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&img);
    let env = Env::new("rwy-upload@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rwy-video", "prompt": "mit Upload", "mode": "image-to-video", "inputs": [{"role": "start_frame", "url": format!("data:image/png;base64,{b64}")}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
}
