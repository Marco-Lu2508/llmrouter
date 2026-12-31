//! Tests für den Tripo-Treiber (`drivers/tripo.rs`).
//! Zustandsbehafteter Fake in Doku-Form (v2-Task-Objekt, `output.model_urls`).
mod common;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use serde_json::{Value, json};

use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::genmedia::caps::Caps;
use llmrouter::security;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static GEN_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

fn now() -> f64 {
    llmrouter::core::now_ts()
}

fn gen_dir() -> std::path::PathBuf {
    GEN_DIR
        .get_or_init(|| {
            let d = tempfile::Builder::new().prefix("lr-gen-tripo-").tempdir().expect("tempdir").keep();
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

fn user_key(email: &str, limit: Option<f64>) -> (i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,monthly_cost_limit,created_at) VALUES(?,?,?,1,1,?,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &limit, &now()],
        ),
    };
    if limit.is_some() {
        db::ex("UPDATE users SET monthly_cost_limit=? WHERE id=?", &[&limit, &uid]);
    }
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, raw)
}

fn provider(name: &str, base: &str, key: &str, extra: &Value) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) VALUES(?,?,?,?,?, ?,1,?,?,'local',1,?,0)",
        &[&name, &format!("{name} Label"), &"tripo", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(extra), &now(), &5.5, &"eu"],
    )
}

fn caps_text() -> Caps {
    Caps::from_json(&json!({
        "kind": "3d", "modes": ["text-to3d"],
        "inputs": [],
        "params": [
            {"name": "ai_model", "type": "enum", "values": ["latest","tripo-7.5"], "default": "latest"},
            {"name": "texture_model", "type": "enum", "values": ["tripo-7","tripo-n1"], "default": "tripo-7"},
            {"name": "should_texture", "type": "boolean", "default": true},
            {"name": "draft", "type": "boolean", "default": false}
        ],
        "endpoint": "/generation/text-to-model", "max_outputs": 1
    }))
    .expect("caps")
}

fn caps_image() -> Caps {
    Caps::from_json(&json!({
        "kind": "3d", "modes": ["image-to3d"],
        "inputs": [{"role": "start_frame", "min": 1, "max": 1, "field": "input"}],
        "params": [
            {"name": "texture_model", "type": "enum", "values": ["tripo-7"], "default": "tripo-7"}
        ],
        "endpoint": "/generation/image-to-model", "max_outputs": 1
    }))
    .expect("caps")
}

fn model_route(slug: &str, pid: i64, upstream: &str, caps_o: &Caps) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex(
            "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
            &[&slug, &slug, &slug.split('/').next().unwrap_or(""), &now(), &"", &"text,image"],
        ),
    };
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!("3d"));
    mp.insert("api".into(), json!("tripo"));
    mp.insert("gen_caps".into(), serde_json::to_value(caps_o).unwrap_or(Value::Null));
    mp.insert("gen_price".into(), json!({"amount": 0.30, "per": "request"}));
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&mid, &pid, &upstream, &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))],
    )
}

#[allow(dead_code)]
struct Env {
    app: TestApp,
    http: reqwest::Client,
    key: String,
    uid: i64,
}

impl Env {
    async fn new(email: &str) -> Env {
        Self::with_limit(email, None).await
    }
    async fn with_limit(email: &str, limit: Option<f64>) -> Env {
        let app = TestApp::spawn().await;
        let (uid, key) = user_key(email, limit);
        Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key, uid }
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


#[derive(Default)]
struct TripoFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
}

impl TripoFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("00000000-0000-4000-8000-{:012}", *g)
    }
}

fn tripo_router(fake: std::sync::Arc<TripoFake>) -> Router {
    let f1 = fake.clone();
    let create = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = v.pointer("/prompt").and_then(Value::as_str).unwrap_or("");
            let tp = v.pointer("/texture_prompt/text").and_then(Value::as_str).unwrap_or("");
            let marker = if !prompt.is_empty() { prompt } else { tp };
            if marker.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"code": 1004, "status": "error", "message": "Parameter ungültig"}))).into_response();
            }
            let id = f.new_id();
            let job = json!({"task_id": id, "status": "queued", "_fail": marker.contains("__fail__"), "_input": v});
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            axum::Json(json!({"code": 0, "status": "success", "data": {"task_id": id, "type": "text_to_model", "status": "queued"}})).into_response()
        }
    });
    let f2 = fake.clone();
    let get_task = get(move |Path(id): Path<String>, req: Request| {
        let f = f2.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"code": 2001, "message": "The task is not found"}))).into_response();
            };
            let cur = job.get("status").and_then(Value::as_str).unwrap_or("queued").to_string();
            if cur == "queued" {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("running")));
                return axum::Json(json!({"code": 0, "data": {"task_id": id, "status": "running", "progress": 40}})).into_response();
            }
            if job.get("_fail").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"code": 0, "data": {"task_id": id, "status": "failed", "error_code": 9999, "error_message": "Generierung fehlgeschlagen", "credits_consumed": 0}})).into_response();
            }
            let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
            axum::Json(json!({"code": 0, "data": {"task_id": id, "status": "success", "progress": 100,
                "output": {"model_url": format!("{base}/file/modell.glb"), "rendered_image_url": format!("{base}/file/vorschau.png")},
                "credits_consumed": 40, "cost_amount": "0.40", "currency": "USD", "files_expired": false,
                "files_expire_at": "2099-01-01T00:00:00Z"}})).into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let ct = if name.ends_with(".png") { "image/png" } else { "model/gltf-binary" };
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", ct)], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/v3/generation/text-to-model", create.clone())
        .route("/v3/generation/image-to-model", create)
        .route("/v3/tasks/{id}", get_task)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"code": 2001, "message": "unknown"}))) }))
}

fn sign_tripo(secret_b64part: &[u8], ts: &str, body: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(secret_b64part).expect("hmac");
    m.update(format!("{ts}.").as_bytes());
    m.update(body);
    hex::encode(m.finalize().into_bytes())
}

#[tokio::test]
async fn tripo_text_to_3d_success_and_cost() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(TripoFake::default());
    let up = FakeUpstream::spawn(tripo_router(fake.clone())).await;
    let pid = provider("tripo-test", &format!("{}/v3", up.base), "test-tripo-key", &json!({}));
    model_route("test/tripo-3d", pid, "v3.5-20261108", &caps_text());
    let env = Env::new("tripo1@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/tripo-3d", "prompt": "Holztruhe"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    // cost_amount 0.40 × Gebühr 1,055 = 0.422
    let u = usage_of(&id).expect("usage");
    assert!((u.f64("cost") - 0.422).abs() < 1e-9, "cost={} {u:?}", u.f64("cost"));
    assert_eq!(u.str("media_kind"), "3d");
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().await.expect("b").len(), 64);
    // Modellversion muss als `model` gesendet worden sein.
    let inputs: Vec<Value> = fake.jobs.lock().expect("lock").values().map(|j| j.get("_input").cloned().unwrap_or(Value::Null)).collect();
    assert!(inputs.iter().any(|i| i.get("model").and_then(Value::as_str) == Some("v3.5-20261108")), "{inputs:?}");
    // Fremder Nutzer 404.
    let (_u2, key2) = user_key("tripo-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn tripo_image_to_3d_multi_and_cancel_unsupported() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(TripoFake::default());
    let up = FakeUpstream::spawn(tripo_router(fake.clone())).await;
    let pid = provider("tripo-test", &format!("{}/v3", up.base), "test-tripo-key", &json!({}));
    model_route("test/tripo-bild", pid, "v3.5-20261108", &caps_image());
    let env = Env::new("tripo2@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/tripo-bild", "mode": "image-to-3d", "inputs": [{"role": "start_frame", "url": "https://example.com/bild.png"}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    // Cancel wird vom Anbieter nicht unterstützt → 409, Job läuft weiter.
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let (st, v) = jbody(env.http.post(env.app.url(&format!("/v1/media/generations/{id}/cancel"))).bearer_auth(&env.key).send().await.expect("c")).await;
    assert_eq!(st, 409, "{v}");
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    let inputs: Vec<Value> = fake.jobs.lock().expect("lock").values().map(|j| j.get("_input").cloned().unwrap_or(Value::Null)).collect();
    assert!(inputs.iter().any(|i| i.get("input").and_then(Value::as_str) == Some("https://example.com/bild.png")), "{inputs:?}");
}

#[tokio::test]
async fn tripo_failed_reject_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(TripoFake::default());
    let up = FakeUpstream::spawn(tripo_router(fake.clone())).await;
    let pid = provider("tripo-test", &format!("{}/v3", up.base), "test-tripo-key", &json!({}));
    model_route("test/tripo-3d", pid, "v3.5-20261108", &caps_text());
    let env = Env::new("tripo3@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/tripo-3d", "prompt": "x __fail__ y"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/tripo-3d", "prompt": "ABLEHNEN bitte"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");

    let env2 = Env::with_limit("tripo-budget@example.com", Some(0.001)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "test/tripo-3d", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
}

#[tokio::test]
async fn tripo_webhook_signature_and_restart() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(TripoFake::default());
    let up = FakeUpstream::spawn(tripo_router(fake.clone())).await;
    // Secret wie in genmedia-Tests: whsec_ + Base64 des Test-Schlüssels (harmlos).
    let secret_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"test-signing-key-0123456789abcd");
    let secret = format!("whsec_{secret_b64}");
    let pid = provider("tripo-test", &format!("{}/v3", up.base), "test-tripo-key", &json!({"webhook_secret": secret}));
    model_route("test/tripo-3d", pid, "v3.5-20261108", &caps_text());
    let env = Env::new("tripo4@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/tripo-3d", "prompt": "Webhook"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let up_id = db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).expect("job").str("upstream_id").to_string();
    let base = format!("http://{}", up.addr);
    let body = json!({"id": format!("evt_{up_id}_task_completed"), "type": "task.completed", "created_at": "2026-11-30T12:00:00Z",
        "data": {"task_id": up_id, "type": "text_to_model", "status": "success", "credits_consumed": 40, "cost_amount": "0.40", "currency": "USD",
        "output": {"model_url": format!("{base}/file/modell.glb"), "rendered_image_url": format!("{base}/file/vorschau.png")}}}).to_string();
    let ts = format!("{}", now() as i64);
    let good = sign_tripo(b"test-signing-key-0123456789abcd", &ts, body.as_bytes());
    let send = |sig: String, delivery: String| {
        let http = env.http.clone();
        let url = env.app.url("/v1/media/webhooks/tripo");
        let bod = body.clone();
        let tsc = ts.clone();
        async move {
            http.post(url).header("tripo-webhook-signature", format!("t={tsc},v1={sig}")).header("tripo-webhook-delivery", delivery.clone()).body(bod).send().await.expect("wh")
        }
    };
    let r = send("00".repeat(32), "del-1".to_string()).await;
    assert_eq!(r.status().as_u16(), 401);
    let r = send(good.clone(), "del-1".to_string()).await;
    assert_eq!(r.status().as_u16(), 200);
    let (_st, v2) = jbody(env.get(&format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(v2["status"], "completed", "{v2}");
    assert_eq!(db::q1("SELECT COUNT(*) n FROM usage WHERE gen_id=?", &[&id]).map_or(0, |r| r.i64("n")), 1);
    // Gleiche Delivery erneut → Dedupe, keine zweite Buchung.
    let r = send(sign_tripo(b"test-signing-key-0123456789abcd", &ts, body.as_bytes()), "del-1".to_string()).await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(db::q1("SELECT COUNT(*) n FROM usage WHERE gen_id=?", &[&id]).map_or(0, |r| r.i64("n")), 1);
}
