//! Tests für den Luma-Treiber (`src/ext/genmedia/drivers/luma.rs`).
//!
//! Zustandsbehafteter Fake mit den Formen der Doku: `POST /generations/video`
//! → `{id, state}`, `GET /generations/{id}` → `{state, assets, failure_reason}`.
//! Keine echten Aufrufe.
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
            let d = tempfile::Builder::new().prefix("lr-gen-lma-").tempdir().expect("tempdir").keep();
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
        &[&"lma-test", &"LMA Test", &"luma", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(&json!({})), &now(), &5.5, &"eu"],
    )
}

fn model_route(slug: &str, kind: &str, pid: i64, upstream: &str, caps_o: &Caps, gen_price: Option<Value>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex(
            "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
            &[&slug, &slug, &"luma", &now(), &kind, &"text,image"],
        ),
    };
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!("luma"));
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
        "inputs": [{"role": "start_frame", "min": 0, "max": 1, "field": "frame0"}, {"role": "end_frame", "min": 0, "max": 1, "field": "frame1"}],
        "params": [
            {"name": "aspect_ratio", "type": "enum", "values": ["16:9", "9:16", "1:1"], "default": "16:9"},
            {"name": "resolution", "type": "enum", "values": ["720p", "1080p"], "default": "720p"},
            {"name": "duration", "type": "integer", "min": 1, "max": 30, "default": 5}
        ],
        "endpoint": "generations/video", "camera": true, "max_outputs": 1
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

/// Zustandsbehafteter Luma-Fake (Formen aus der Doku).
#[derive(Default)]
struct LmaFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
    unclear_first: Mutex<bool>,
}

impl LmaFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("123e4567-e89b-12d3-a456-4266141740{:02}", *g)
    }
}

fn lma_router(fake: std::sync::Arc<LmaFake>) -> Router {
    let f1 = fake.clone();
    let create = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = v.get("prompt").and_then(Value::as_str).unwrap_or("").to_string();
            if prompt.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"detail": "Contains blacklisted words"}))).into_response();
            }
            let id = f.new_id();
            let job = json!({"id": id, "_prompt": prompt, "_polled": false});
            {
                let mut first = f.unclear_first.lock().expect("lock");
                if *first {
                    *first = false;
                    drop(first);
                    f.jobs.lock().expect("lock").insert(id.clone(), job);
                    return axum::Json(json!({"state": "queued"})).into_response();
                }
            }
            f.jobs.lock().expect("lock").insert(id.clone(), job.clone());
            axum::Json(json!({"id": id, "state": "queued", "model": v.get("model"), "request": v})).into_response()
        }
    });
    let f2 = fake.clone();
    let get_gen = get(move |Path(id): Path<String>, req: Request| {
        let f = f2.clone();
        async move {
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "not found"}))).into_response();
            };
            let prompt = job.get("_prompt").and_then(Value::as_str).unwrap_or("").to_string();
            if prompt.contains("__block__") {
                return axum::Json(json!({"id": id, "state": "failed", "failure_reason": "Advanced prompt moderation failed", "assets": {}})).into_response();
            }
            if prompt.contains("__fail__") {
                return axum::Json(json!({"id": id, "state": "failed", "failure_reason": "Job failed", "assets": {}})).into_response();
            }
            if !job.get("_polled").and_then(Value::as_bool).unwrap_or(false) {
                job.as_object_mut().map(|o| o.insert("_polled".into(), json!(true)));
                return axum::Json(json!({"id": id, "state": "dreaming", "assets": {"progress_video": format!("http://{host}/file/progress.mp4")}})).into_response();
            }
            axum::Json(json!({"id": id, "state": "completed", "failure_reason": null, "assets": {"video": format!("http://{host}/file/clip.mp4")}})).into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let _ = name;
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", "video/mp4")], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/dream-machine/v1/generations/video", create.clone())
        .route("/dream-machine/v1/generations/image", create)
        .route("/dream-machine/v1/generations/{id}", get_gen)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "unknown"}))) }))
}

#[tokio::test]
async fn luma_success_and_content() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(LmaFake::default());
    let up = FakeUpstream::spawn(lma_router(fake.clone())).await;
    let pid = provider(&format!("{}/dream-machine/v1", up.base), "test-api-key");
    model_route("test/lma-video", "video", pid, "ray-2", &caps_video(), Some(json!({"amount": 0.19, "per": "second"})));
    let env = Env::new("lma1@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/lma-video", "prompt": "See am Morgen", "params": {"duration": 5}})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    let u = usage_of(&id).expect("usage");
    assert!(u.f64("cost") > 0.0, "{u:?}");
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    let (_uid2, key2) = user_key("lma-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn luma_reject_block_fail_cancel() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(LmaFake::default());
    let up = FakeUpstream::spawn(lma_router(fake.clone())).await;
    let pid = provider(&format!("{}/dream-machine/v1", up.base), "test-api-key");
    model_route("test/lma-video", "video", pid, "ray-2", &caps_video(), Some(json!({"amount": 0.19, "per": "second"})));
    let env = Env::new("lma2@example.com").await;

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/lma-video", "prompt": "ABLEHNEN"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/lma-video", "prompt": "x __block__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    let done2 = poll_until(&env, &id2, &["blocked"]).await;
    assert_eq!(done2["status"], "blocked", "{done2}");
    assert_eq!(usage_of(&id2).expect("u2").f64("cost"), 0.0);

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/lma-video", "prompt": "x __fail__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id3 = v["id"].as_str().expect("id3").to_string();
    let done3 = poll_until(&env, &id3, &["failed"]).await;
    assert_eq!(done3["status"], "failed", "{done3}");

    // Abbruch: nur Löschen in der Doku → 409, Job läuft weiter.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/lma-video", "prompt": "Abbrechen"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id4 = v["id"].as_str().expect("id4").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id4]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let (st, v) = jbody(env.http.post(env.app.url(&format!("/v1/media/generations/{id4}/cancel"))).bearer_auth(&env.key).send().await.expect("c")).await;
    assert_eq!(st, 409, "{v}");
}

#[tokio::test]
async fn luma_image_input_unclear_webhook_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(LmaFake::default());
    *fake.unclear_first.lock().expect("lock") = true;
    let up = FakeUpstream::spawn(lma_router(fake.clone())).await;
    let pid = provider(&format!("{}/dream-machine/v1", up.base), "test-api-key");
    model_route("test/lma-video", "video", pid, "ray-2", &caps_video(), Some(json!({"amount": 0.19, "per": "second"})));
    let env = Env::new("lma3@example.com").await;
    // Eingabebild (Start-Frame) + unklarer Start: bleibt offen.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/lma-video", "prompt": "mit Bild", "mode": "image-to-video", "params": {"duration": 5}, "inputs": [{"role": "start_frame", "url": format!("{}/file/start.png", up.base)}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let bs = db::q1("SELECT booking_state FROM genmedia_jobs WHERE id=?", &[&id]).map(|r| r.str("booking_state").to_string());
        if bs.as_deref() == Some("open") {
            break;
        }
    }
    let job = db::q1("SELECT booking_state FROM genmedia_jobs WHERE id=?", &[&id]).expect("job");
    assert_eq!(job.str("booking_state"), "open", "unklarer Start bleibt offen: {job:?}");
    // Webhook nicht angenommen (keine Signatur in der Doku).
    let r = env.http.post(env.app.url("/v1/media/webhooks/luma")).body("{}").send().await.expect("wh");
    assert_ne!(r.status().as_u16(), 200);
    // Budget erschöpft → 429.
    clean();
    let fake2 = std::sync::Arc::new(LmaFake::default());
    let up2 = FakeUpstream::spawn(lma_router(fake2)).await;
    let pid2 = provider(&format!("{}/dream-machine/v1", up2.base), "test-api-key");
    model_route("test/lma-video", "video", pid2, "ray-2", &caps_video(), Some(json!({"amount": 5.0, "per": "request"})));
    let env2 = Env::with_limit("lma4@example.com", Some(0.01)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "test/lma-video", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
    assert!(db::q1("SELECT id FROM genmedia_jobs", &[]).is_none());
}
