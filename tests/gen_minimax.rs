//! Tests für den MiniMax-Treiber (`src/ext/genmedia/drivers/minimax.rs`).
//!
//! Zustandsbehafteter Fake mit den Formen der Doku: V2-Video
//! (`POST /v2/video_generation`, `GET /v2/query/...`), V1-Fallback,
//! synchrone H3-Bilder, TTS-async. Keine echten Aufrufe.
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
            let d = tempfile::Builder::new().prefix("lr-gen-mmx-").tempdir().expect("tempdir").keep();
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
        &[&"mmx-test", &"MMX Test", &"minimax", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(&json!({})), &now(), &5.5, &"eu"],
    )
}

fn model_route(slug: &str, kind: &str, pid: i64, upstream: &str, caps_o: &Caps, gen_price: Option<Value>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex(
            "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
            &[&slug, &slug, &"minimax", &now(), &kind, &"text,image"],
        ),
    };
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!("minimax"));
    mp.insert("gen_caps".into(), serde_json::to_value(caps_o).unwrap_or(Value::Null));
    if let Some(gp) = gen_price {
        mp.insert("gen_price".into(), gp);
    }
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&mid, &pid, &upstream, &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))],
    )
}

fn caps_v2() -> Caps {
    Caps::from_json(&json!({
        "kind": "video", "modes": ["text-to-video", "image-to-video"],
        "inputs": [{"role": "start_frame", "min": 0, "max": 1, "field": "first_frame"}, {"role": "end_frame", "min": 0, "max": 1, "field": "last_frame"}, {"role": "reference", "min": 0, "max": 9, "field": "reference_image"}],
        "params": [
            {"name": "resolution", "type": "enum", "values": ["768P", "2K"], "default": "768P"},
            {"name": "duration", "type": "integer", "min": 4, "max": 15, "default": 5},
            {"name": "ratio", "type": "enum", "values": ["16:9", "9:16", "adaptive"], "default": "16:9"},
            {"name": "generate_audio", "type": "boolean", "default": true}
        ],
        "endpoint": "/v2/video_generation", "audio": true, "camera": true, "max_outputs": 1
    }))
    .expect("caps")
}

fn caps_img() -> Caps {
    Caps::from_json(&json!({
        "kind": "image", "modes": ["text-to-image", "image-to-image", "edit"],
        "inputs": [{"role": "reference", "min": 0, "max": 16, "field": "images"}],
        "params": [
            {"name": "n", "type": "integer", "min": 1, "max": 10, "default": 1},
            {"name": "area", "type": "enum", "values": ["1K", "2K", "4K"], "default": "4K"}
        ],
        "endpoint": "/v1/images/generations", "max_outputs": 10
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

/// Zustandsbehafteter MiniMax-Fake (Formen aus der Doku).
#[derive(Default)]
struct MmxFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
    unclear_first: Mutex<bool>,
}

impl MmxFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("4240109857386{:02}", *g)
    }
}

fn prompt_of(v: &Value) -> String {
    if let Some(p) = v.get("prompt").and_then(Value::as_str) {
        return p.to_string();
    }
    if let Some(cs) = v.get("content").and_then(Value::as_array) {
        for c in cs {
            if c.get("type").and_then(Value::as_str) == Some("text")
                && let Some(t) = c.get("text").and_then(Value::as_str)
            {
                return t.to_string();
            }
        }
    }
    String::new()
}

fn oai_err(http: u16, ty: &str, msg: &str) -> (StatusCode, axum::Json<Value>) {
    (StatusCode::from_u16(http).unwrap_or(StatusCode::BAD_REQUEST), axum::Json(json!({"type": "error", "error": {"type": ty, "message": msg, "http_code": http.to_string()}, "request_id": "r1"})))
}

fn mmx_router(fake: std::sync::Arc<MmxFake>) -> Router {
    let f1 = fake.clone();
    let create_v2 = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = prompt_of(&v);
            if prompt.contains("ABLEHNEN") {
                let (s, j) = oai_err(422, "unprocessable_entity_error", "input content failed safety check: prompt (1026)");
                return (s, j).into_response();
            }
            if prompt.contains("__guthaben__") {
                let (s, j) = oai_err(402, "insufficient_balance_error", "insufficient balance (1008)");
                return (s, j).into_response();
            }
            let id = f.new_id();
            let job = json!({"id": id, "_prompt": prompt, "_polled": false, "_content": v.get("content")});
            {
                let mut first = f.unclear_first.lock().expect("lock");
                if *first {
                    *first = false;
                    drop(first);
                    f.jobs.lock().expect("lock").insert(id.clone(), job);
                    return axum::Json(json!({})).into_response();
                }
            }
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            axum::Json(json!({"task_id": id})).into_response()
        }
    });
    let f2 = fake.clone();
    let query_v2 = get(move |Path(id): Path<String>, req: Request| {
        let f = f2.clone();
        async move {
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"error": {"message": "invalid task_id (2013)"}}))).into_response();
            };
            let prompt = job.get("_prompt").and_then(Value::as_str).unwrap_or("").to_string();
            if prompt.contains("__block__") {
                return axum::Json(json!({"task": {"id": id, "model": "MiniMax-H3", "status": "failed", "error": {"code": "content_safety", "message": "video description contains sensitive content"}}}))
                    .into_response();
            }
            if prompt.contains("__fail__") {
                return axum::Json(json!({"task": {"id": id, "model": "MiniMax-H3", "status": "failed", "error": {"code": "internal", "message": "generation failed"}}})).into_response();
            }
            if job.get("_cancelled").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"task": {"id": id, "model": "MiniMax-H3", "status": "cancelled"}})).into_response();
            }
            if !job.get("_polled").and_then(Value::as_bool).unwrap_or(false) {
                job.as_object_mut().map(|o| o.insert("_polled".into(), json!(true)));
                return axum::Json(json!({"task": {"id": id, "model": "MiniMax-H3", "status": "running"}})).into_response();
            }
            axum::Json(json!({"task": {"id": id, "model": "MiniMax-H3", "status": "succeeded", "content": {"url": format!("http://{host}/file/clip.mp4")}, "duration": 5, "usage": {"total_seconds": 5, "output_seconds": 5}}})).into_response()
        }
    });
    let f3 = fake.clone();
    let del_v2 = delete(move |Path(id): Path<String>| {
        let f = f3.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"error": {"message": "not found (2013)"}}))).into_response();
            };
            job.as_object_mut().map(|o| o.insert("_cancelled".into(), json!(true)));
            axum::Json(json!({"task_id": id, "action": "cancelled", "status": "cancelled"})).into_response()
        }
    });
    let img_gen = post(move |req: Request| async move {
        let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
        let (_p, body) = req.into_parts();
        let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
        let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        let prompt = v.get("prompt").and_then(Value::as_str).unwrap_or("").to_string();
        if prompt.contains("ABLEHNEN") {
            let (s, j) = oai_err(422, "unprocessable_entity_error", "input content failed safety check: prompt (1026)");
            return (s, j).into_response();
        }
        axum::Json(json!({"created": 1792308678_i64, "data": [{"url": format!("http://{host}/file/bild.png"), "size": "1024x1024"}], "output_format": "jpeg", "usage": {"generated_images": 1}})).into_response()
    });
    let edits = post(move |req: Request| async move {
        let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
        let _ = req;
        axum::Json(json!({"created": 1792308678_i64, "data": [{"url": format!("http://{host}/file/edit.png")}], "output_format": "jpeg"})).into_response()
    });
    let file = get(|Path(name): Path<String>| async move {
        let _ = name;
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", "video/mp4")], Bytes::from(bytes)).into_response()
    });
    let upload_file = post(move |req: Request| {
        let f = fake.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 2_000_000).await.unwrap_or_default();
            let txt = String::from_utf8_lossy(&raw).to_string();
            assert!(txt.contains("video_generation_input") || txt.contains("image_generation_input"), "purpose fehlt: {txt}");
            let id = f.new_id();
            axum::Json(json!({"file": {"file_id": id.parse::<i64>().unwrap_or(0), "filename": "x.png", "purpose": "image_generation_input"}, "base_resp": {"status_code": 0, "status_msg": "success"}})).into_response()
        }
    });
    Router::new()
        .route("/v2/video_generation", create_v2)
        .route("/v2/query/video_generation/{id}", query_v2)
        .route("/v2/video_generation/{id}", del_v2)
        .route("/v1/images/generations", img_gen)
        .route("/v1/images/edits", edits)
        .route("/v1/files/upload", upload_file)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "unknown"}))) }))
}

#[tokio::test]
async fn minimax_v2_success_and_content() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MmxFake::default());
    let up = FakeUpstream::spawn(mmx_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    model_route("test/mmx-video", "video", pid, "MiniMax-H3", &caps_v2(), Some(json!({"amount": 0.13, "per": "second"})));
    let env = Env::new("mmx1@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "Junge am Meer", "params": {"duration": 5}})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    // Regel: 0.13 $/s × 5 s × 1,055.
    let u = usage_of(&id).expect("usage");
    assert!((u.f64("cost") - 0.68575).abs() < 1e-9, "cost={} {u:?}", u.f64("cost"));
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    let (_uid2, key2) = user_key("mmx-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn minimax_reject_block_fail_credit_cancel() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MmxFake::default());
    let up = FakeUpstream::spawn(mmx_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    model_route("test/mmx-video", "video", pid, "MiniMax-H3", &caps_v2(), Some(json!({"amount": 0.13, "per": "second"})));
    let env = Env::new("mmx2@example.com").await;

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "ABLEHNEN"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "x __guthaben__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "x __block__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id3 = v["id"].as_str().expect("id3").to_string();
    let done3 = poll_until(&env, &id3, &["blocked"]).await;
    assert_eq!(done3["status"], "blocked", "{done3}");
    assert_eq!(usage_of(&id3).expect("u3").f64("cost"), 0.0);

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "x __fail__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id4 = v["id"].as_str().expect("id4").to_string();
    let done4 = poll_until(&env, &id4, &["failed"]).await;
    assert_eq!(done4["status"], "failed", "{done4}");

    // Abbruch (V2-DELETE bestätigt) → canceled.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "Abbrechen"})).await).await;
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
async fn minimax_image_sync_unclear_webhook_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MmxFake::default());
    *fake.unclear_first.lock().expect("lock") = true;
    let up = FakeUpstream::spawn(mmx_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    model_route("test/mmx-video", "video", pid, "MiniMax-H3", &caps_v2(), Some(json!({"amount": 0.13, "per": "second"})));
    model_route("test/mmx-bild", "image", pid, "MiniMax-H3-Image", &caps_img(), Some(json!({"amount": 0.03, "per": "image"})));
    let env = Env::new("mmx3@example.com").await;
    // Unklarer Video-Start: bleibt offen.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "unklar", "params": {"duration": 5}})).await).await;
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
    // Synchrones Bild (H3 generations) kommt sofort fertig zurück.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-bild", "prompt": "Katze"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    let done = poll_until(&env, &id2, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    // Synchrones Ergebnis: Buchung erfolgt im Worker – kurz warten.
    for _ in 0..30 {
        llmrouter::ext::genmedia::worker::run_once().await;
        if usage_of(&id2).is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(usage_of(&id2).expect("u2").f64("cost") > 0.0);
    // Webhook nicht angenommen.
    let r = env.http.post(env.app.url("/v1/media/webhooks/minimax")).body("{}").send().await.expect("wh");
    assert_ne!(r.status().as_u16(), 200);
    // Budget erschöpft → 429.
    clean();
    let fake2 = std::sync::Arc::new(MmxFake::default());
    let up2 = FakeUpstream::spawn(mmx_router(fake2)).await;
    let pid2 = provider(&up2.base, "test-api-key");
    model_route("test/mmx-video", "video", pid2, "MiniMax-H3", &caps_v2(), Some(json!({"amount": 5.0, "per": "request"})));
    let env2 = Env::with_limit("mmx4@example.com", Some(0.01)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
    assert!(db::q1("SELECT id FROM genmedia_jobs", &[]).is_none());
}

#[tokio::test]
async fn minimax_upload_input_mm_file() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MmxFake::default());
    let up = FakeUpstream::spawn(mmx_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key");
    model_route("test/mmx-video", "video", pid, "MiniMax-H3", &caps_v2(), Some(json!({"amount": 0.13, "per": "second"})));
    let img: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&img);
    let env = Env::new("mmx-upload@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/mmx-video", "prompt": "mit Upload", "mode": "image-to-video", "inputs": [{"role": "start_frame", "url": format!("data:image/png;base64,{b64}")}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    // Der Fake muss die mm_file-Referenz in der Anfrage gesehen haben (content image_url).
    let saw = fake.jobs.lock().expect("lock").values().any(|j| j.to_string().contains("mm_file://"));
    assert!(saw, "mm_file-Referenz muss bei der Generierung ankommen");
}
