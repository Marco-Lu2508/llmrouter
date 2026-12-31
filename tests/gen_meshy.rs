//! Tests für den Meshy-Treiber (`drivers/meshy.rs`).
//! Zustandsbehafteter Fake in Doku-Form (v2-Task-Objekt, `output.model_urls`).
mod common;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, delete, get, post};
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
            let d = tempfile::Builder::new().prefix("lr-gen-meshy-").tempdir().expect("tempdir").keep();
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
        &[&name, &format!("{name} Label"), &"meshy", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(extra), &now(), &5.5, &"eu"],
    )
}

fn caps_text() -> Caps {
    Caps::from_json(&json!({
        "kind": "3d", "modes": ["text-to3d"],
        "inputs": [],
        "params": [
            {"name": "ai_model", "type": "enum", "values": ["latest","meshy-7.5"], "default": "latest"},
            {"name": "texture_model", "type": "enum", "values": ["meshy-7","meshy-n1"], "default": "meshy-7"},
            {"name": "should_texture", "type": "boolean", "default": true},
            {"name": "draft", "type": "boolean", "default": false}
        ],
        "endpoint": "/openapi/v2/text-to-3d", "max_outputs": 1, "draft": true
    }))
    .expect("caps")
}

fn caps_image() -> Caps {
    Caps::from_json(&json!({
        "kind": "3d", "modes": ["image-to3d"],
        "inputs": [{"role": "start_frame", "min": 1, "max": 1, "field": "image_url"}],
        "params": [
            {"name": "texture_model", "type": "enum", "values": ["meshy-7"], "default": "meshy-7"}
        ],
        "endpoint": "/openapi/v2/image-to-3d", "max_outputs": 1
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
    mp.insert("api".into(), json!("meshy"));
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
struct MeshyFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
}

impl MeshyFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("00000000-0000-4000-8000-{:012}", *g)
    }
}

fn meshy_router(fake: std::sync::Arc<MeshyFake>) -> Router {
    let f1 = fake.clone();
    let create = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = v.get("prompt").and_then(Value::as_str).unwrap_or("");
            if prompt.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"type": "invalid_request", "code": "bad_param", "message": "Prompt abgelehnt"}))).into_response();
            }
            let id = f.new_id();
            let job = json!({
                "id": id, "type": "text-to-3d", "status": "PENDING", "progress": 0,
                "created_at": 1791846275575i64, "started_at": Value::Null, "finished_at": Value::Null,
                "expires_at": Value::Null, "preceding_tasks": 1, "consumed_credits": Value::Null,
                "task_error": Value::Null, "input": v, "output": Value::Null,
                "_fail": prompt.contains("__fail__")
            });
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            (StatusCode::ACCEPTED, axum::Json(json!({"id": id, "status": "PENDING"}))).into_response()
        }
    });
    let f2 = fake.clone();
    let get_task = get(move |Path(id): Path<String>, req: Request| {
        let f = f2.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"type": "not_found", "code": "task_not_found", "message": "nicht gefunden"}))).into_response();
            };
            let cur = job.get("status").and_then(Value::as_str).unwrap_or("PENDING").to_string();
            if cur == "PENDING" {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("IN_PROGRESS")));
                job.as_object_mut().map(|o| o.insert("progress".into(), json!(45)));
                return axum::Json(json!({"id": id, "status": "IN_PROGRESS", "progress": 45, "output": Value::Null})).into_response();
            }
            if job.get("_fail").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"id": id, "status": "FAILED", "progress": 0, "task_error": {"type": "invalid_input", "code": "bad_image", "message": "Generierung fehlgeschlagen"}, "consumed_credits": 0})).into_response();
            }
            let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
            axum::Json(json!({
                "id": id, "status": "SUCCEEDED", "progress": 100,
                "created_at": 1791846275575i64, "finished_at": 1791846334536i64, "expires_at": 1792105534536i64,
                "consumed_credits": 30, "task_error": Value::Null,
                "output": {
                    "model_urls": {"glb": format!("{base}/file/modell.glb"), "usdz": format!("{base}/file/modell.usdz")},
                    "thumbnail_url": format!("{base}/file/vorschau.png"),
                    "alpha_thumbnail_url": Value::Null
                }
            })).into_response()
        }
    });
    let f3 = fake.clone();
    let del = delete(move |Path(id): Path<String>| {
        let f = f3.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"code": "task_not_found", "message": "nicht gefunden"}))).into_response();
            };
            let cur = job.get("status").and_then(Value::as_str).unwrap_or("PENDING").to_string();
            if cur == "IN_PROGRESS" {
                return (StatusCode::CONFLICT, axum::Json(json!({"code": "task_in_progress", "message": "läuft bereits"}))).into_response();
            }
            job.as_object_mut().map(|o| o.insert("status".into(), json!("CANCELED")));
            (StatusCode::OK, axum::Json(json!({"id": id, "status": "CANCELED"}))).into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let ct = if name.ends_with(".png") { "image/png" } else if name.ends_with(".usdz") { "model/vnd.usdz+zip" } else { "model/gltf-binary" };
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", ct)], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/openapi/v2/text-to-3d", create.clone())
        .route("/openapi/v2/image-to-3d", create)
        .route("/openapi/v2/tasks/{id}", get_task)
        .route("/openapi/v2/tasks/{id}", del)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"code": "task_not_found", "message": "unknown"}))) }))
}

#[tokio::test]
async fn meshy_text_to_3d_success_download() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MeshyFake::default());
    let up = FakeUpstream::spawn(meshy_router(fake.clone())).await;
    let pid = provider("meshy-test", &up.base, "test-meshy-key", &json!({}));
    model_route("test/meshy-3d", pid, "text-to-3d", &caps_text());
    let env = Env::new("meshy1@example.com").await;

    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/meshy-3d", "prompt": "kleine Holztruhe"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    let u = usage_of(&id).expect("usage");
    assert!(u.f64("cost") > 0.0, "{u:?}");
    assert_eq!(u.str("media_kind"), "3d");

    // GLB als Download (attachment, model/gltf-binary), Vorschaubild als Bild.
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let disp = r.headers().get("content-disposition").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(disp.starts_with("attachment"), "3D-Datei als Download: disp={disp}");
    assert!(ct.contains("octet-stream") || ct.contains("gltf"), "ct={ct}");
    assert_eq!(r.bytes().await.expect("b").len(), 64);
    // Fremder Nutzer: 404 auf Job und Inhalt.
    let (_u2, key2) = user_key("meshy-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
    let r3 = env.get_as(&key2, &format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r3.status().as_u16(), 404);
}

#[tokio::test]
async fn meshy_image_to_3d_and_draft_preview() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MeshyFake::default());
    let up = FakeUpstream::spawn(meshy_router(fake.clone())).await;
    let pid = provider("meshy-test", &up.base, "test-meshy-key", &json!({}));
    model_route("test/meshy-bild", pid, "image-to-3d", &caps_image());
    model_route("test/meshy-3d", pid, "text-to-3d", &caps_text());
    let env = Env::new("meshy2@example.com").await;

    // Bild → 3D (öffentliche https-Eingabe wird geprüft; im Debug-Test erlaubt der Schalter http-Fakes).
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/meshy-bild", "mode": "image-to-3d", "inputs": [{"role": "start_frame", "url": "https://example.com/bild.png"}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");

    // Entwurf (draft) → mode=preview an den Anbieter, ohne texture_model.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/meshy-3d", "prompt": "Entwurf", "params": {"draft": true}})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id").to_string();
    let done2 = poll_until(&env, &id2, &["completed"]).await;
    assert_eq!(done2["status"], "completed", "{done2}");
    let inputs: Vec<Value> = fake.jobs.lock().expect("lock").values().map(|j| j.get("input").cloned().unwrap_or(Value::Null)).collect();
    assert!(inputs.iter().any(|i| i.get("mode").and_then(Value::as_str) == Some("preview")), "draft muss preview senden: {inputs:?}");
    assert!(inputs.iter().any(|i| i.get("image_url").is_some()), "image-to-3d muss image_url senden: {inputs:?}");
}

#[tokio::test]
async fn meshy_cancel_failed_reject_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MeshyFake::default());
    let up = FakeUpstream::spawn(meshy_router(fake.clone())).await;
    let pid = provider("meshy-test", &up.base, "test-meshy-key", &json!({}));
    model_route("test/meshy-3d", pid, "text-to-3d", &caps_text());
    let env = Env::new("meshy3@example.com").await;

    // Abbruch: PENDING löschen geht; danach pollt der Fake CANCELED → 0-Buchung.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/meshy-3d", "prompt": "Abbrechen"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let (st, v) = jbody(env.http.post(env.app.url(&format!("/v1/media/generations/{id}/cancel"))).bearer_auth(&env.key).send().await.expect("c")).await;
    assert!(st == 200 || st == 409, "cancel st={st} {v}");
    let done = poll_until(&env, &id, &["canceled", "completed", "failed"]).await;
    assert!(done["status"] == "canceled" || done["status"] == "completed", "{done}");
    if done["status"] == "canceled" {
        let u = usage_of(&id).expect("usage cancel");
        assert_eq!(u.f64("cost"), 0.0);
    }

    // Anbieter-Fehler → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/meshy-3d", "prompt": "x __fail__ y"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");
    assert_eq!(usage_of(&id2).expect("u").f64("cost"), 0.0);

    // Ablehnung (400 mit Meshy-Fehlerform) → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/meshy-3d", "prompt": "ABLEHNEN bitte"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id3 = v["id"].as_str().expect("id").to_string();
    let done3 = poll_until(&env, &id3, &["failed"]).await;
    assert_eq!(done3["status"], "failed", "{done3}");
    assert_eq!(usage_of(&id3).expect("u").f64("cost"), 0.0);

    // Budget erschöpft → 429, kein Job.
    let env2 = Env::with_limit("meshy-budget@example.com", Some(0.001)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "test/meshy-3d", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
}

#[tokio::test]
async fn meshy_webhook_secret_and_restart() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(MeshyFake::default());
    let up = FakeUpstream::spawn(meshy_router(fake.clone())).await;
    let pid = provider("meshy-test", &up.base, "test-meshy-key", &json!({"webhook_secret": "test-webhook-secret"}));
    model_route("test/meshy-3d", pid, "text-to-3d", &caps_text());
    let env = Env::new("meshy4@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/meshy-3d", "prompt": "Webhook"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    // "Neustart mitten im Job": Poll ohne laufenden Worker – Zustand steht in der DB.
    let up_id = db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).expect("job").str("upstream_id").to_string();
    let base = format!("http://{}", up.addr);
    let body = json!({"id": up_id, "status": "SUCCEEDED", "progress": 100, "consumed_credits": 30,
        "output": {"model_urls": {"glb": format!("{base}/file/modell.glb")}, "thumbnail_url": format!("{base}/file/vorschau.png")}}).to_string();
    // Falsches Secret → 401.
    let r = env.http.post(env.app.url("/v1/media/webhooks/meshy")).header("x-meshy-api-webhook-secret-key", "falsch").body(body.clone()).send().await.expect("wh");
    assert_eq!(r.status().as_u16(), 401);
    // Richtiges Secret → 200, Job completed, genau eine Buchung.
    let r = env.http.post(env.app.url("/v1/media/webhooks/meshy")).header("x-meshy-api-webhook-secret-key", "test-webhook-secret").body(body.clone()).send().await.expect("wh");
    assert_eq!(r.status().as_u16(), 200);
    let (_st, v2) = jbody(env.get(&format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(v2["status"], "completed", "{v2}");
    let n = db::q1("SELECT COUNT(*) n FROM usage WHERE gen_id=?", &[&id]).map_or(0, |r| r.i64("n"));
    assert_eq!(n, 1);
    // Gleiche Lieferung erneut (gleiche Ereignis-ID) → dedupe, weiterhin 1 Buchung.
    let r = env.http.post(env.app.url("/v1/media/webhooks/meshy")).header("x-meshy-api-webhook-secret-key", "test-webhook-secret").body(body).send().await.expect("wh");
    assert_eq!(r.status().as_u16(), 200);
    let n2 = db::q1("SELECT COUNT(*) n FROM usage WHERE gen_id=?", &[&id]).map_or(0, |r| r.i64("n"));
    assert_eq!(n2, 1);
}
