//! Tests für den ComfyUI-Treiber + Workflows (`drivers/comfyui.rs`, `workflows.rs`).
//! Zustandsbehaftete Fakes in Doku-Form (lokal `server.py`, Cloud `openapi-cloud.yaml`).
mod common;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use serde_json::{Value, json};
use std::collections::HashMap as Map2;

use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::security;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static GEN_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

fn now() -> f64 {
    llmrouter::core::now_ts()
}

fn gen_dir() -> std::path::PathBuf {
    GEN_DIR
        .get_or_init(|| {
            let d = tempfile::Builder::new().prefix("lr-gen-comfy-").tempdir().expect("tempdir").keep();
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
    for t in ["genmedia_outputs", "genmedia_webhook_events", "genmedia_workflow_versions", "genmedia_workflows", "genmedia_jobs", "usage", "cost_checks", "videos", "routes", "audit"] {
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

fn user_key(email: &str, role: &str, limit: Option<f64>) -> (i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,monthly_cost_limit,created_at) VALUES(?,?,?,1,1,?,?)",
            &[&email, &security::hash_password("geheim1234"), &role, &limit, &now()],
        ),
    };
    db::ex("UPDATE users SET role=?, monthly_cost_limit=? WHERE id=?", &[&role, &limit, &uid]);
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, raw)
}

fn provider(name: &str, ty: &str, base: &str, key: &str) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) VALUES(?,?,?,?,?, ?,1,?,?,'local',1,?,0)",
        &[&name, &format!("{name} Label"), &ty, &base, &security::encrypt(key), &llmrouter::pyjson::dumps(&json!({})), &now(), &5.5, &"local"],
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
        let (uid, key) = user_key(email, "user", limit);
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
    for _ in 0..60 {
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

fn graph() -> Value {
    json!({
        "3": {"class_type": "KSampler", "inputs": {"seed": 42, "steps": 20}},
        "6": {"class_type": "CLIPTextEncode", "inputs": {"text": "alt"}},
        "10": {"class_type": "LoadImage", "inputs": {"image": "platzhalter.png"}},
        "9": {"class_type": "SaveImage", "inputs": {"filename_prefix": "ComfyUI", "images": ["3", 0]}}
    })
}

fn mappings() -> Vec<llmrouter::ext::genmedia::workflows::Mapping> {
    llmrouter::ext::genmedia::workflows::parse_mappings(&json!([
        {"kind": "param", "node": "6", "field": "text", "param": "prompt"},
        {"kind": "param", "node": "3", "field": "steps", "param": "steps"},
        {"kind": "input", "node": "10", "field": "image", "role": "start_frame"},
        {"kind": "output", "node": "9", "field": ""}
    ]).to_string()).expect("mappings")
}

fn save_workflow(route_api: &str, pid: i64) {
    let wid = llmrouter::ext::genmedia::workflows::save_version("txt2img", "Text to Image", "image", "Test", &graph(), &mappings(), 1).expect("wf");
    llmrouter::ext::genmedia::workflows::ensure_route(wid, pid, route_api, "txt2img", "Text to Image", Some(json!({"amount": 0.05, "per": "request"})), true).expect("route");
}

#[derive(Default)]
struct ComfyFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
    prompt: Mutex<Value>,
}

impl ComfyFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("00000000-0000-4000-8000-{:012}", *g)
    }
}

fn comfy_router(fake: std::sync::Arc<ComfyFake>) -> Router {
    let f1 = fake.clone();
    let prompt = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 5_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let text = v.pointer("/prompt/6/inputs/text").and_then(Value::as_str).unwrap_or("").to_string();
            if text.contains("__knotenfehler__") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": {"type": "prompt_outputs_failed_validation", "message": "Knotenfehler"}, "node_errors": {"6": {"errors": [{"message": "kaputt"}]}}}) )).into_response();
            }
            let id = f.new_id();
            let fail = text.contains("__fail__");
            {
                let mut p = f.prompt.lock().expect("lock");
                *p = v.clone();
            }
            let job = json!({"status": "pending", "fail": fail});
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            axum::Json(json!({"prompt_id": id, "number": 1, "node_errors": {}})).into_response()
        }
    });
    let f2 = fake.clone();
    let queue = move || {
        let f = f2.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            // Fake-Fortschritt: ein pending-Job startet beim ersten Queue-Poll.
            for j in g.values_mut() {
                if j.get("status").and_then(Value::as_str) == Some("pending") {
                    j.as_object_mut().map(|o| o.insert("status".into(), json!("running")));
                    break;
                }
            }
            let mut running: Vec<Value> = Vec::new();
            let mut pending: Vec<Value> = Vec::new();
            for (id, j) in g.iter() {
                let st = j.get("status").and_then(Value::as_str).unwrap_or("pending");
                if st == "running" {
                    running.push(json!([1, id, {}, [], {}]));
                } else if st == "pending" {
                    pending.push(json!([1, id, {}, [], {}]));
                }
            }
            axum::Json(json!({"queue_running": running, "queue_pending": pending, "exec_info": {"queue_remaining": pending.len()}}))
        }
    };
    let f3 = fake.clone();
    let history = get(move |Path(id): Path<String>, req: Request| {
        let f = f3.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return axum::Json(json!({})).into_response();
            };
            let cur = job.get("status").and_then(Value::as_str).unwrap_or("pending").to_string();
            if cur == "pending" {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("running")));
                return axum::Json(json!({})).into_response();
            }
            if cur == "canceled" {
                return axum::Json(json!({id: {"prompt": {}, "outputs": {}, "status": {"status_str": "error", "completed": false, "messages": [[ "execution_error", {"message": "interrupt"}]]}}})).into_response();
            }
            if cur == "running" && !job.get("_done").and_then(Value::as_bool).unwrap_or(false) {
                job.as_object_mut().map(|o| o.insert("_done".into(), json!(true)));
                job.as_object_mut().map(|o| o.insert("status".into(), json!("done")));
            }
            if job.get("fail").and_then(Value::as_bool).unwrap_or(false) && cur == "running" {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("fehler")));
                return axum::Json(json!({id: {"prompt": {}, "outputs": {}, "status": {"status_str": "error", "completed": false, "messages": [[ "execution_error", {"message": "Knotenfehler beim Ausführen"}]]}}})).into_response();
            }
            let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
            let _ = base;
            axum::Json(json!({id: {"prompt": {}, "outputs": {"9": {"images": [{"filename": "ComfyUI_00001_.png", "subfolder": "", "type": "output"}]}}, "status": {"status_str": "success", "completed": true, "messages": []}}})).into_response()
        }
    });
    let f4 = fake.clone();
    let interrupt = post(move |req: Request| {
        let f = f4.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let pid = v.get("prompt_id").and_then(Value::as_str).unwrap_or("").to_string();
            if !pid.is_empty() {
                let mut g = f.jobs.lock().expect("lock");
                if let Some(job) = g.get_mut(&pid) {
                    job.as_object_mut().map(|o| o.insert("status".into(), json!("canceled")));
                }
            }
            (StatusCode::OK, "").into_response()
        }
    });
    let f5 = fake.clone();
    let del_queue = post(move |req: Request| {
        let f = f5.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            if let Some(deletes) = v.get("delete").and_then(Value::as_array) {
                let mut g = f.jobs.lock().expect("lock");
                for d in deletes {
                    if let Some(pid) = d.as_str()
                        && let Some(job) = g.get_mut(pid)
                    {
                        job.as_object_mut().map(|o| o.insert("status".into(), json!("canceled")));
                    }
                }
            }
            (StatusCode::OK, "").into_response()
        }
    });
    let upload = post(|req: Request| async move {
        let (_p, body) = req.into_parts();
        let raw = axum::body::to_bytes(body, 30_000_000).await.unwrap_or_default();
        let text = String::from_utf8_lossy(&raw).to_string();
        let name = if text.contains("eingabe.png") { "eingabe.png" } else { "bild.png" };
        axum::Json(json!({"name": name, "subfolder": "", "type": "input"}))
    });
    let view = get(move |Query(q): Query<Map2<String, String>>| async move {
        let fname = q.get("filename").cloned().unwrap_or_default();
        if fname.contains("..") {
            return (StatusCode::BAD_REQUEST, "").into_response();
        }
        let ct = if fname.ends_with(".png") { "image/png" } else { "application/octet-stream" };
        let mut bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        if fname.ends_with(".png") {
            bytes[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        }
        (StatusCode::OK, [("content-type", ct)], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/prompt", prompt)
        .route("/queue", get(queue)).route("/queue", post(del_queue))
        .route("/history/{id}", history)
        .route("/interrupt", interrupt)
        .route("/upload/image", upload)
        .route("/view", view)
        .route("/file/{name}", get(|Path(name): Path<String>| async move {
            let ct = if name.ends_with(".png") { "image/png" } else { "application/octet-stream" };
            let mut bytes: Vec<u8> = (0..64u32).map(|i| (i % 239) as u8).collect();
            bytes[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
            (StatusCode::OK, [("content-type", ct)], Bytes::from(bytes)).into_response()
        }))
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"error": "unknown"}))) }))
}

#[derive(Default)]
struct CloudFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
}

impl CloudFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("00000000-0000-4000-8000-{:012}", *g)
    }
}

fn cloud_router(fake: std::sync::Arc<CloudFake>) -> Router {
    let f1 = fake.clone();
    let prompt = post(move |req: Request| {
        let f = f1.clone();
        async move {
            if req.headers().get("x-api-key").is_none() {
                return (StatusCode::UNAUTHORIZED, axum::Json(json!({"code": "unauthorized", "message": "kein Schlüssel"}))).into_response();
            }
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 5_000_000).await.unwrap_or_default();
            let _v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let id = f.new_id();
            f.jobs.lock().expect("lock").insert(id.clone(), json!({"status": "pending"}));
            axum::Json(json!({"prompt_id": id, "number": 1, "node_errors": {}})).into_response()
        }
    });
    let f2 = fake.clone();
    let job = get(move |Path(id): Path<String>| {
        let f = f2.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(j) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"code": "not_found", "message": "unbekannt"}))).into_response();
            };
            let cur = j.get("status").and_then(Value::as_str).unwrap_or("pending").to_string();
            if cur == "pending" {
                j.as_object_mut().map(|o| o.insert("status".into(), json!("in_progress")));
                return axum::Json(json!({"id": id, "status": "in_progress", "create_time": 1, "update_time": 1})).into_response();
            }
            if cur == "canceled" {
                return axum::Json(json!({"id": id, "status": "cancelled", "create_time": 1, "update_time": 1})).into_response();
            }
            axum::Json(json!({"id": id, "status": "completed", "create_time": 1, "update_time": 1,
                "outputs": {"9": {"images": [{"filename": "cloud_00001_.png", "subfolder": "", "type": "output"}]}}})).into_response()
        }
    });
    let f3 = fake.clone();
    let interrupt = post(move || {
        let f = f3.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            for j in g.values_mut() {
                if j.get("status").and_then(Value::as_str) == Some("in_progress") {
                    j.as_object_mut().map(|o| o.insert("status".into(), json!("canceled")));
                }
            }
            (StatusCode::OK, "").into_response()
        }
    });
    let upload = post(|_req: Request| async move {
        axum::Json(json!({"name": "cloud-bild.png", "subfolder": "", "type": "input"}))
    });
    let view = get(move |Query(q): Query<Map2<String, String>>| async move {
        let fname = q.get("filename").cloned().unwrap_or_default();
        let mut bytes: Vec<u8> = (0..64u32).map(|i| (i % 241) as u8).collect();
        bytes[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        let _ = fname;
        (StatusCode::OK, [("content-type", "image/png")], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/api/prompt", prompt)
        .route("/api/jobs/{id}", job)
        .route("/api/interrupt", interrupt)
        .route("/api/upload/image", upload)
        .route("/api/view", view)
        .route("/api/queue", get(|| async { axum::Json(json!({"queue_running": [], "queue_pending": []})) }))
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"code": "not_found"}))) }))
}

#[tokio::test]
async fn comfy_local_success_prompt_applied() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(ComfyFake::default());
    let up = FakeUpstream::spawn(comfy_router(fake.clone())).await;
    let pid = provider("comfy-lokal", "comfyui", &up.base, "");
    save_workflow("comfyui", pid);
    let env = Env::new("comfy1@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "comfyui/txt2img", "prompt": "ein Berg", "params": {"steps": 4}})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert!(usage_of(&id).expect("usage").f64("cost") > 0.0);
    // Prompt + steps typgerecht eingesetzt, seed unverändert.
    let sent = fake.prompt.lock().expect("lock").clone();
    assert_eq!(sent["prompt"]["6"]["inputs"]["text"], json!("ein Berg"), "{sent}");
    assert_eq!(sent["prompt"]["3"]["inputs"]["steps"], json!(4));
    assert_eq!(sent["prompt"]["3"]["inputs"]["seed"], json!(42));
    // Inhalt über unseren Proxy.
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().await.expect("b").len(), 64);
    // Fremder Nutzer 404.
    let (_u2, key2) = user_key("comfy-fremd@example.com", "user", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn comfy_node_error_and_reject() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(ComfyFake::default());
    let up = FakeUpstream::spawn(comfy_router(fake.clone())).await;
    let pid = provider("comfy-lokal", "comfyui", &up.base, "");
    save_workflow("comfyui", pid);
    let env = Env::new("comfy2@example.com").await;
    // Ablehnung beim Einreichen (400 mit error-Objekt) → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "comfyui/txt2img", "prompt": "__knotenfehler__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);
    // Fehler im Knoten während der Ausführung → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "comfyui/txt2img", "prompt": "x __fail__ y"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");
}

#[tokio::test]
async fn comfy_cancel_only_own_job() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(ComfyFake::default());
    let up = FakeUpstream::spawn(comfy_router(fake.clone())).await;
    let pid = provider("comfy-lokal", "comfyui", &up.base, "");
    save_workflow("comfyui", pid);
    let env = Env::new("comfy3@example.com").await;
    // Zwei Jobs: eigenen abbrechen, fremden (anderen Auftrag) unberührt lassen.
    let (st, v1) = jbody(env.post("/v1/media/generations", &json!({"model": "comfyui/txt2img", "prompt": "eigener"})).await).await;
    assert_eq!(st, 201, "{v1}");
    let (st, v2) = jbody(env.post("/v1/media/generations", &json!({"model": "comfyui/txt2img", "prompt": "fremder"})).await).await;
    assert_eq!(st, 201, "{v2}");
    let id1 = v1["id"].as_str().expect("id").to_string();
    let id2 = v2["id"].as_str().expect("id").to_string();
    for _ in 0..60 {
        let n = db::q1("SELECT COUNT(*) n FROM genmedia_jobs WHERE upstream_id IS NOT NULL AND upstream_id!=''", &[]).map_or(0, |r| r.i64("n"));
        if n >= 2 { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    let up1 = db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id1]).expect("j1").str("upstream_id").to_string();
    let up2 = db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id2]).expect("j2").str("upstream_id").to_string();
    // Laufend machen (ein Poll).
    db::ex("UPDATE genmedia_jobs SET next_poll_at=?, checked_at=? WHERE id=?", &[&db::now(), &0.0, &id1]);
    llmrouter::ext::genmedia::worker::run_once().await;
    let (st, v) = jbody(env.http.post(env.app.url(&format!("/v1/media/generations/{id1}/cancel"))).bearer_auth(&env.key).send().await.expect("c")).await;
    assert!(st == 200 || st == 409, "cancel st={st} {v}");
    // Fremder Auftrag im Fake darf NICHT canceled sein.
    {
        let g = fake.jobs.lock().expect("lock");
        let other = g.get(&up2).expect("fremd");
        assert_ne!(other.get("status").and_then(Value::as_str), Some("canceled"), "fremder Auftrag wurde mit-abgebrochen: {other}");
    }
    let _ = up1;
    // Eigener Job endet canceled oder completed (je nach Timing), fremder wird completed.
    let done2 = poll_until(&env, &id2, &["completed"]).await;
    assert_eq!(done2["status"], "completed", "{done2}");
}

#[tokio::test]
async fn comfy_workflow_validation_and_versioning() {
    let _g = SERIAL.lock().await;
    clean();
    // Direkte Validierung (Lib).
    let ui = json!({"nodes": [], "links": []});
    assert!(llmrouter::ext::genmedia::workflows::check_api_workflow(&ui).unwrap_err().contains("UI-Workflow"));
    let bad_map = llmrouter::ext::genmedia::workflows::parse_mappings(&json!([{"kind": "param", "node": "99", "field": "text", "param": "prompt"}]).to_string()).expect("m");
    assert!(llmrouter::ext::genmedia::workflows::validate_mapping(&graph(), &bad_map[0]).unwrap_err().contains("gibt es im Workflow nicht"));

    let fake = std::sync::Arc::new(ComfyFake::default());
    let up = FakeUpstream::spawn(comfy_router(fake.clone())).await;
    let pid = provider("comfy-lokal", "comfyui", &up.base, "");
    save_workflow("comfyui", pid);
    let env = Env::new("comfy4@example.com").await;
    // Laufender Job mit Fassung v1 starten.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "comfyui/txt2img", "prompt": "v1"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..50 {
        if db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).and_then(|r| r.opt_str("upstream_id").map(str::to_string)).is_some_and(|s| !s.is_empty()) { break; }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    // Neue Fassung v2 (anderer seed) speichern – laufende Jobs behalten v1.
    let mut g2 = graph();
    g2["3"]["inputs"]["seed"] = json!(99);
    let wid = llmrouter::ext::genmedia::workflows::by_slug("txt2img").expect("wf").i64("id");
    llmrouter::ext::genmedia::workflows::save_version("txt2img", "Text to Image", "image", "Test v2", &g2, &mappings(), 1).expect("v2");
    assert_eq!(llmrouter::ext::genmedia::workflows::by_id(wid).expect("wf").i64("version"), 2);
    let (g1, _m1, v1n) = llmrouter::ext::genmedia::workflows::version_of(wid, 1).map(|(a, b)| (a, b, 1)).expect("v1");
    assert_eq!(v1n, 1);
    assert_eq!(g1["3"]["inputs"]["seed"], json!(42), "alte Fassung unverändert");
    // Job mit v1 wird fertig (sein Request trägt die v1-Werte).
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    let sent = fake.prompt.lock().expect("lock").clone();
    assert_eq!(sent["prompt"]["3"]["inputs"]["seed"], json!(42), "{sent}");
}

#[tokio::test]
async fn comfy_cloud_success_and_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(CloudFake::default());
    let up = FakeUpstream::spawn(cloud_router(fake.clone())).await;
    let pid = provider("comfy-cloud", "comfyui-cloud", &up.base, "test-cloud-key");
    save_workflow("comfyui-cloud", pid);
    let env = Env::new("comfy5@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "comfyui-cloud/txt2img", "prompt": "Wolke"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert!(usage_of(&id).expect("u").f64("cost") > 0.0);
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);

    // Budget erschöpft → 429, kein Job.
    let env2 = Env::with_limit("comfy-budget@example.com", Some(0.001)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "comfyui-cloud/txt2img", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
}

#[tokio::test]
async fn comfy_admin_page_and_wrong_mapping_rejected() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(ComfyFake::default());
    let up = FakeUpstream::spawn(comfy_router(fake.clone())).await;
    let env = Env::new("comfy-adm@example.com").await;
    let (_aid, _k) = user_key("comfy-adm@example.com", "admin", None);
    db::ex("UPDATE users SET role='admin' WHERE email='comfy-adm@example.com'", &[]);
    let login = env.app.login("comfy-adm@example.com").await;
    assert!(login.status().is_redirection() || login.status().is_success(), "login {}", login.status());
    let html = env.app.get_text("/admin/genmedia/workflows").await;
    assert!(html.contains("ComfyUI") || html.contains("Workflow"), "admin page: {}", &html[..html.len().min(500)]);
    let csrf = TestApp::csrf_of(&html).expect("csrf");
    // Falsche Zuordnung (Knoten gibt es nicht) → Fehlermeldung, kein Workflow.
    let bad_maps = json!([{"kind": "param", "node": "999", "field": "text", "param": "prompt"}]).to_string();
    let resp = env.app.post_form("/admin/genmedia/workflows/save", &[
        ("csrf", csrf.as_str()), ("slug", "kaputt"), ("name", "Kaputt"), ("kind", "image"),
        ("graph", &graph().to_string()), ("mappings", bad_maps.as_str()),
    ]).await;
    assert!(resp.status().is_redirection(), "save {}", resp.status());
    assert!(db::q1("SELECT id FROM genmedia_workflows WHERE slug='kaputt'", &[]).is_none(), "falsche Zuordnung darf nicht speichern");
    // UI-Format → klare Ablehnung.
    let resp2 = env.app.post_form("/admin/genmedia/workflows/save", &[
        ("csrf", csrf.as_str()), ("slug", "uiwf"), ("name", "UI"), ("kind", "image"),
        ("graph", "{\"nodes\": [], \"links\": []}"), ("mappings", "[]"),
    ]).await;
    assert!(resp2.status().is_redirection(), "save2 {}", resp2.status());
    assert!(db::q1("SELECT id FROM genmedia_workflows WHERE slug='uiwf'", &[]).is_none());
    let _ = up;
}
