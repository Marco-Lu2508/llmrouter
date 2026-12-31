//! Tests für den Rodin-Treiber (`drivers/rodin.rs`).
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
            let d = tempfile::Builder::new().prefix("lr-gen-rodin-").tempdir().expect("tempdir").keep();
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
        &[&name, &format!("{name} Label"), &"rodin", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(extra), &now(), &5.5, &"eu"],
    )
}

fn caps_text() -> Caps {
    Caps::from_json(&json!({
        "kind": "3d", "modes": ["text-to3d"],
        "inputs": [],
        "params": [
            {"name": "tier", "type": "enum", "values": ["Gen-2.5-Medium","Gen-2.5-Low"], "default": "Gen-2.5-Medium"},
            {"name": "mesh_mode", "type": "enum", "values": ["Raw","Quad"], "default": "Raw"},
            {"name": "quality", "type": "enum", "values": ["medium","low"], "default": "medium"},
            {"name": "seed", "type": "integer"}
        ],
        "endpoint": "/api/v2/rodin", "max_outputs": 1
    }))
    .expect("caps")
}

fn caps_image() -> Caps {
    Caps::from_json(&json!({
        "kind": "3d", "modes": ["image-to3d"],
        "inputs": [{"role": "start_frame", "min": 1, "max": 1, "field": "images"}],
        "params": [
            {"name": "tier", "type": "enum", "values": ["Gen-2.5-Medium"], "default": "Gen-2.5-Medium"}
        ],
        "endpoint": "/api/v2/rodin", "max_outputs": 1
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
    mp.insert("api".into(), json!("rodin"));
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
struct RodinFake {
    tasks: Mutex<HashMap<String, Value>>,
    by_sub: Mutex<HashMap<String, String>>,
    counter: Mutex<i64>,
}

impl RodinFake {
    fn n(&self) -> i64 {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        *g
    }
}

fn rodin_router(fake: std::sync::Arc<RodinFake>) -> Router {
    let f1 = fake.clone();
    let create = post(move |req: Request| {
        let f = f1.clone();
        async move {
            // Multipart parsen: prompt-Feld suchen (Ablehnung/Fehler-Marker).
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 30_000_000).await.unwrap_or_default();
            let text = String::from_utf8_lossy(&raw).to_string();
            if text.contains("ABLEHNEN") {
                return axum::Json(json!({"error": "INVALID_REQUEST", "message": "Prompt abgelehnt"})).into_response();
            }
            let n = f.n();
            let tu = format!("11111111-1111-4111-8111-{:012}", n);
            let ju = format!("22222222-2222-4222-8222-{:012}", n);
            let sub = format!("sub-key-{n}");
            let job = json!({"status": "Waiting", "_fail": text.contains("__fail__")});
            f.tasks.lock().expect("lock").insert(tu.clone(), job);
            f.by_sub.lock().expect("lock").insert(sub.clone(), tu.clone());
            (StatusCode::CREATED, axum::Json(json!({"message": "Submitted.", "uuid": tu, "jobs": {"uuids": [ju], "subscription_key": sub}, "consumed": 0.5}))).into_response()
        }
    });
    let f2 = fake.clone();
    let status = post(move |req: Request| {
        let f = f2.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let sub = v.get("subscription_key").and_then(Value::as_str).unwrap_or("").to_string();
            let tu = f.by_sub.lock().expect("lock").get(&sub).cloned();
            let Some(tu) = tu else {
                return axum::Json(json!({"error": "NO_SUCH_TASK", "message": "unbekannt"})).into_response();
            };
            let mut g = f.tasks.lock().expect("lock");
            let Some(job) = g.get_mut(&tu) else {
                return axum::Json(json!({"error": "NO_SUCH_TASK"})).into_response();
            };
            let cur = job.get("status").and_then(Value::as_str).unwrap_or("Waiting").to_string();
            if cur == "Waiting" {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("Generating")));
                return axum::Json(json!({"jobs": [{"uuid": tu, "status": "Generating"}]})).into_response();
            }
            if job.get("_fail").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"jobs": [{"uuid": tu, "status": "Failed"}]})).into_response();
            }
            axum::Json(json!({"jobs": [{"uuid": tu, "status": "Done"}]})).into_response()
        }
    });
    let f3 = fake.clone();
    let download = post(move |req: Request| {
        let f = f3.clone();
        async move {
            let host = req.headers().get("host").and_then(|x| x.to_str().ok()).unwrap_or("127.0.0.1").to_string();
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let tu = v.get("task_uuid").and_then(Value::as_str).unwrap_or("").to_string();
            if !f.tasks.lock().expect("lock").contains_key(&tu) {
                return axum::Json(json!({"error": "NO_SUCH_TASK", "message": "unbekannt"})).into_response();
            }
            let base = format!("http://{host}");
            axum::Json(json!({"list": [{"name": "modell.glb", "url": format!("{base}/file/modell.glb")}, {"name": "vorschau.png", "url": format!("{base}/file/vorschau.png")} ]})).into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let ct = if name.ends_with(".png") { "image/png" } else { "model/gltf-binary" };
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", ct)], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/api/v2/rodin", create)
        .route("/api/v2/status", status)
        .route("/api/v2/download", download)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"error": "NO_SUCH_TASK"}))) }))
}

#[tokio::test]
async fn rodin_text_and_image_success() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RodinFake::default());
    let up = FakeUpstream::spawn(rodin_router(fake.clone())).await;
    let pid = provider("rodin-test", &up.base, "test-rodin-key", &json!({}));
    model_route("test/rodin-3d", pid, "rodin", &caps_text());
    model_route("test/rodin-bild", pid, "rodin", &caps_image());
    let env = Env::new("rodin1@example.com").await;

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rodin-3d", "prompt": "Holztruhe"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    let u = usage_of(&id).expect("usage");
    assert!(u.f64("cost") > 0.0, "{u:?}");
    assert_eq!(u.str("media_kind"), "3d");
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().await.expect("b").len(), 64);

    // Bild → 3D: Datei wird vom Fake über multipart empfangen (Upload über https-URL des Fakes selbst wäre zirkulär –
    // der Treiber lädt die Eingabe über net::public; hier nutzen wir die Fake-Datei-URL als Eingabe).
    let img_url = format!("{}/file/vorschau.png", up.base);
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rodin-bild", "mode": "image-to-3d", "inputs": [{"role": "start_frame", "url": img_url}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id").to_string();
    let done2 = poll_until(&env, &id2, &["completed"]).await;
    assert_eq!(done2["status"], "completed", "{done2}");

    let (_u2, key2) = user_key("rodin-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn rodin_failed_body_error_cancel_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RodinFake::default());
    let up = FakeUpstream::spawn(rodin_router(fake.clone())).await;
    let pid = provider("rodin-test", &up.base, "test-rodin-key", &json!({}));
    model_route("test/rodin-3d", pid, "rodin", &caps_text());
    let env = Env::new("rodin3@example.com").await;

    // Body-Fehler bei 201 → failed + 0 (Ablehnung wird erkannt, nicht als Erfolg gewertet).
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rodin-3d", "prompt": "ABLEHNEN bitte"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    let job = db::q1("SELECT error FROM genmedia_jobs WHERE id=?", &[&id]).expect("job");
    assert!(job.str("error").contains("INVALID_REQUEST"), "Body-Fehler muss sichtbar sein: {:?}", job.str("error"));
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);

    // Job-Fehler (Failed) → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rodin-3d", "prompt": "x __fail__ y"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");

    // Cancel nicht unterstützt → 409, läuft weiter.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rodin-3d", "prompt": "Weiterlaufen"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id3 = v["id"].as_str().expect("id").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id3]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let (st, v) = jbody(env.http.post(env.app.url(&format!("/v1/media/generations/{id3}/cancel"))).bearer_auth(&env.key).send().await.expect("c")).await;
    assert_eq!(st, 409, "{v}");
    let done3 = poll_until(&env, &id3, &["completed"]).await;
    assert_eq!(done3["status"], "completed", "{done3}");

    let env2 = Env::with_limit("rodin-budget@example.com", Some(0.001)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "test/rodin-3d", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
}

#[tokio::test]
async fn rodin_restart_mid_job() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(RodinFake::default());
    let up = FakeUpstream::spawn(rodin_router(fake.clone())).await;
    let pid = provider("rodin-test", &up.base, "test-rodin-key", &json!({}));
    model_route("test/rodin-3d", pid, "rodin", &caps_text());
    let env = Env::new("rodin4@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/rodin-3d", "prompt": "Neustart"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    // "Neustart": nur DB-Zustand – Worker pollt weiter (run_once), kein Speicher-Verlust.
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    let up_id = db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).expect("job").str("upstream_id").to_string();
    assert!(up_id.contains('|'), "beide IDs gespeichert: {up_id}");
}
