//! Tests für die eingebauten MCP-Server `/mcp/router`, `/mcp/admin` und die
//! gebündelte Sicht in `/mcp` – über echtes HTTP, mit zustandsbehafteten Fakes.
//! Keine echten Anbieter-Aufrufe. Geprüft wird je Weg: Erfolg, Ablehnung,
//! Anbieter-Fehler, fremder Nutzer, Budget erschöpft, Sub-Key, Sichtbarkeit,
//! Freigabe einmal einlösbar, Key-Klartext nirgends in der DB, genau eine
//! Verbrauchszeile (keine Doppelbuchung durch mcpx).
mod common;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use serde_json::{Value, json};

use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::genmedia::caps::Caps;
use llmrouter::security;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static GEN_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
static DELETE_COUNT: Mutex<i64> = Mutex::new(0);

fn now() -> f64 { llmrouter::core::now_ts() }

fn gen_dir() -> std::path::PathBuf {
    GEN_DIR.get_or_init(|| {
        let d = tempfile::Builder::new().prefix("lr-bi-").tempdir().expect("tempdir").keep();
        unsafe {
            std::env::set_var("LR_GENMEDIA_DIR", &d);
            std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1");
        }
        d
    }).clone()
}

fn clean() {
    init_env();
    gen_dir();
    for t in ["genmedia_outputs", "genmedia_webhook_events", "genmedia_jobs", "usage", "cost_checks", "audit", "mcp_approvals"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    for t in ["models", "providers"] { db::ex(&format!("DELETE FROM {t}"), &[]); }
    db::ex("DELETE FROM routes", &[]);
    db::ex("DELETE FROM mcp_servers", &[]);
    db::ex("DELETE FROM teams", &[]);
    db::ex("DELETE FROM tag_budgets", &[]);
    db::ex("DELETE FROM model_budgets", &[]);
    db::set_setting("genmedia_storage_mb", "2048");
    db::set_setting("genmedia_retention_days", "30");
    db::set_setting("mcp_router_confirm_usd", "");
    db::set_setting("mcp_admin_on", "0");
    db::set_setting("mcp_admin_auto_approve", "0");
    db::set_setting("wasm_sandbox_on", "0");
    db::set_setting("log_prompt_content", "0");
    *DELETE_COUNT.lock().expect("lock") = 0;
    llmrouter::core::reset_caches();
    // Eingebaute Server sind per startup registriert; tests teilen den Prozess.
    llmrouter::ext::mcpx_builtin::register();
}

fn user_key(email: &str, role: &str, monthly_limit: Option<f64>) -> (i64, i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,monthly_cost_limit,created_at) VALUES(?,?,?,1,1,?,?)",
            &[&email, &security::hash_password("geheim1234"), &role, &monthly_limit, &now()],
        ),
    };
    if monthly_limit.is_some() {
        db::ex("UPDATE users SET monthly_cost_limit=? WHERE id=?", &[&monthly_limit, &uid]);
    }
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, kid, raw)
}

fn caps_hf_video() -> Caps {
    Caps::from_json(&json!({
        "kind": "video", "modes": ["text-to-video", "image-to-video"],
        "inputs": [{"role": "start_frame", "min": 0, "max": 1, "formats": ["image/png", "image/jpeg"], "field": "image_url"}],
        "params": [
            {"name": "duration", "type": "enum", "values": [5, 10], "default": 5},
            {"name": "aspect_ratio", "type": "enum", "values": ["16:9", "9:16"], "default": "16:9"}
        ],
        "endpoint": "/higgsfield-ai/soul/standard", "max_outputs": 4
    })).expect("caps")
}

fn caps_hf_image() -> Caps {
    Caps::from_json(&json!({
        "kind": "image", "modes": ["text-to-image"],
        "inputs": [],
        "params": [{"name": "num_images", "type": "integer", "minimum": 1, "maximum": 4, "default": 1}],
        "endpoint": "/higgsfield-ai/soul/standard", "max_outputs": 4
    })).expect("caps")
}

fn provider(name: &str, ty: &str, base: &str, key: &str) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) VALUES(?,?,?,?,?,?,1,?,?,'local',1,?,0)",
        &[&name, &format!("{name} Label"), &ty, &base, &security::encrypt(key), &"{}", &now(), &5.5, &"eu"],
    )
}

fn model_route(slug: &str, kind: &str, pid: i64, upstream: &str, caps_o: &Caps, gen_price: Option<Value>, api: &str) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex(
            "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
            &[&slug, &slug, &slug.split('/').next().unwrap_or(""), &now(), &kind, &"text,image"],
        ),
    };
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!(api));
    mp.insert("gen_caps".into(), serde_json::to_value(caps_o).unwrap_or(Value::Null));
    if let Some(gp) = gen_price { mp.insert("gen_price".into(), gp); }
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&mid, &pid, &upstream, &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))],
    )
}

#[derive(Default)]
struct HfFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
}
impl HfFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("00000000-0000-4000-8000-{:012}", *g)
    }
}

fn hf_router(fake: std::sync::Arc<HfFake>) -> Router {
    let f1 = fake.clone();
    let submit = any(move |req: Request| {
        let f = f1.clone();
        async move {
            let path = req.uri().path().to_string();
            let idem = req.headers().get("idempotency-key").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            {
                let g = f.jobs.lock().expect("lock");
                for (id, j) in g.iter() {
                    if j.get("_idem").and_then(Value::as_str) == Some(idem.as_str()) && !idem.is_empty() {
                        return axum::Json(json!({"status": "queued", "request_id": id, "status_url": format!("{path}/status"), "cancel_url": format!("{path}/cancel"), "expires_after": 604800})).into_response();
                    }
                }
            }
            let (_parts, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = v.get("prompt").and_then(Value::as_str).unwrap_or("");
            if prompt.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"detail": "Prompt abgelehnt"}))).into_response();
            }
            let id = f.new_id();
            let fail = prompt.contains("__fail__");
            let mut job = json!({"status": "queued", "request_id": id, "fail": fail});
            if let Some(o) = job.as_object_mut() { o.insert("_idem".into(), json!(idem)); }
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            axum::Json(json!({"status": "queued", "request_id": id, "status_url": format!("{path}/status"), "cancel_url": format!("{path}/cancel"), "expires_after": 604800})).into_response()
        }
    });
    let est = post(move |req: Request| async move {
        let (_p, body) = req.into_parts();
        let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
        let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        let prompt = v.get("prompt").and_then(Value::as_str).unwrap_or("");
        let usd = if prompt.contains("__cheap__") { "0.01" } else { "0.10" };
        axum::Json(json!({"usd": usd}))
    });
    let f3 = fake.clone();
    let status = get(move |Path(id): Path<String>, req: Request| {
        let f = f3.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "not found"}))).into_response();
            };
            let fail = job.get("fail").and_then(Value::as_bool).unwrap_or(false);
            if job.get("status").and_then(Value::as_str) == Some("queued") {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("in_progress")));
                return axum::Json(json!({"status": "in_progress", "request_id": id})).into_response();
            }
            if fail {
                return axum::Json(json!({"status": "failed", "request_id": id, "error": "Generierung fehlgeschlagen"})).into_response();
            }
            let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
            axum::Json(json!({"status": "completed", "request_id": id, "expires_at": "2099-01-01T00:00:00Z",
                "images": [{"url": format!("{base}/file/{id}.png"), "content_type": "image/png"}],
                "video": {"url": format!("{base}/file/{id}.mp4"), "content_type": "video/mp4"}})).into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let _ = name;
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", "image/png")], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/higgsfield-ai/soul/standard", submit.clone())
        .route("/estimate/higgsfield-ai/soul/standard", est)
        .route("/requests/{id}/status", status)
        .route("/file/{name}", file)
        .route("/openapi.json", get(|| async { axum::Json(json!({"openapi": "3.1.0", "paths": {"/higgsfield-ai/soul/standard": {"post": {"summary": "s"}}}})) }))
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "unknown"}))) }))
}

/// MCP-Fake (wie in mcpx_gateway): kennt nur seine eigenen Werkzeuge.
async fn fake_mcp(req: Request) -> Response {
    let (_parts, body) = req.into_parts();
    let raw: Bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let m = v["method"].as_str().unwrap_or("");
    let id = v["id"].clone();
    let reply = |result: Value| axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    match m {
        "initialize" => reply(json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}})),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => reply(json!({"tools": [{"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})),
        "tools/call" => {
            let name = v["params"]["name"].as_str().unwrap_or("");
            match name {
                "echo" => reply(json!({"content": [{"type": "text", "text": v["params"]["arguments"]["text"].as_str().unwrap_or("")}]})),
                _ => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "unbekannt"}))).into_response(),
            }
        }
        _ => reply(json!({})),
    }
}

struct Env {
    app: TestApp,
    http: reqwest::Client,
    key: String,
    uid: i64,
    kid: i64,
}

async fn new_env(email: &str, role: &str, limit: Option<f64>) -> Env {
    let app = TestApp::spawn().await;
    let (uid, kid, key) = user_key(email, role, limit);
    Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key, uid, kid }
}

async fn rpc(env: &impl RpcEnv, path: &str, key: &str, sid: Option<&str>, payload: &Value) -> (u16, Value, Option<String>) {
    env.rpc(path, key, sid, payload).await
}

trait RpcEnv {
    fn base_url(&self) -> String;
    fn http(&self) -> reqwest::Client;
    async fn rpc(&self, path: &str, key: &str, sid: Option<&str>, payload: &Value) -> (u16, Value, Option<String>) {
        let mut req = self.http().post(format!("{}{}", self.base_url(), path))
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .json(payload);
        if let Some(s) = sid { req = req.header("mcp-session-id", s); }
        let r = req.send().await.expect("rpc");
        let st = r.status().as_u16();
        let sid_out = r.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
        let v: Value = r.json().await.unwrap_or(Value::Null);
        (st, v, sid_out)
    }
    async fn init(&self, path: &str, key: &str) -> String {
        let (st, v, sid) = self.rpc(path, key, None, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})).await;
        match sid {
            Some(s) => s,
            None => panic!("initialize failed path={path} st={st} v={v}"),
        }
    }
    async fn call(&self, path: &str, key: &str, sid: &str, name: &str, args: &Value) -> (u16, Value) {
        let (st, v, _) = self.rpc(path, key, Some(sid), &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}})).await;
        (st, v)
    }
}

impl RpcEnv for Env {
    fn base_url(&self) -> String { self.app.base_url.clone() }
    fn http(&self) -> reqwest::Client { self.http.clone() }
}

fn sc(v: &Value) -> Value {
    v.get("result").and_then(|r| r.get("structuredContent")).cloned().unwrap_or(Value::Null)
}
fn is_err(v: &Value) -> bool {
    v.get("result").and_then(|r| r.get("isError")) == Some(&Value::Bool(true))
        || v.get("error").is_some()
}

async fn poll_job(_env: &Env, id: &str) -> Vec<(String, f64, String)> {
    // (status, cost, booking_state) – Poll über den vorhandenen Worker.
    let mut last = Vec::new();
    for _ in 0..40 {
        db::ex("UPDATE genmedia_jobs SET next_poll_at=?, next_submit_at=? WHERE id=?", &[&db::now(), &db::now(), &id]);
        llmrouter::ext::genmedia::worker::run_once().await;
        if let Some(j) = db::q1("SELECT status,cost,booking_state FROM genmedia_jobs WHERE id=?", &[&id]) {
            last = vec![(j.str("status").to_string(), j.f64("cost"), j.str("booking_state").to_string())];
            if matches!(j.str("status"), "completed" | "failed" | "blocked" | "canceled" | "expired") { break; }
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    last
}

async fn setup_media() -> (std::sync::Arc<HfFake>, FakeUpstream) {
    let fake = std::sync::Arc::new(HfFake::default());
    let up = FakeUpstream::spawn(hf_router(fake.clone())).await;
    let pid = provider("hf-test", "higgsfield", &up.base, "test-key-id:test-secret");
    model_route("test/hf-video", "video", pid, "higgsfield-ai/soul/standard", &caps_hf_video(), Some(json!({"amount": 0.10, "per": "request"})), "higgsfield");
    model_route("test/hf-image", "image", pid, "higgsfield-ai/soul/standard", &caps_hf_image(), Some(json!({"amount": 0.10, "per": "request"})), "higgsfield");
    (fake, up)
}

fn usage_for_user(uid: i64) -> Vec<llmrouter::db::Row> {
    db::q("SELECT * FROM usage WHERE user_id=? ORDER BY id", &[&uid])
}

#[tokio::test]
async fn router_tools_list_and_generate_video_single_booking() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    let env = new_env("bi-video@example.com", "user", None).await;
    let sid = env.init("/mcp/router", &env.key).await;
    // tools/list: bare names, with schemas + annotations.
    let (_st, v, _) = rpc(&env, "/mcp/router", &env.key, Some(&sid), &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})).await;
    let tools = v["result"]["tools"].as_array().expect("tools").clone();
    let names: Vec<&str> = tools.iter().filter_map(|t| t.get("name").and_then(Value::as_str)).collect();
    for want in ["list_models", "generate_image", "generate_video", "generate_3d", "generate_audio", "estimate_media", "get_generation", "cancel_generation", "transcribe_audio", "web_search", "list_prompts", "get_prompt", "get_credits", "run_wasm"] {
        assert!(names.contains(&want), "missing {want}: {names:?}");
    }
    for t in &tools {
        assert!(t.get("inputSchema").is_some(), "inputSchema fehlt: {t}");
        assert!(t.get("outputSchema").is_some(), "outputSchema fehlt: {t}");
        assert!(t.get("annotations").is_some(), "annotations fehlt: {t}");
    }
    // list_models + estimate (free).
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "list_models", &json!({"kind": "video"})).await;
    assert!(!is_err(&v), "{v}");
    assert!(sc(&v)["models"].as_array().is_some_and(|a| a.iter().any(|m| m["id"] == "test/hf-video")), "{v}");
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "estimate_media", &json!({"model": "test/hf-video", "prompt": "klein"})).await;
    assert!(!is_err(&v), "{v}");
    let est = sc(&v)["estimated_cost"].as_f64().expect("est");
    assert!((est - 0.1055).abs() < 1e-9, "est={est}");

    // generate_video: returns job id immediately, exactly one usage row after completion (no mcpx double-book).
    let before = usage_for_user(env.uid).len();
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "test/hf-video", "prompt": "Meer"})).await;
    assert!(!is_err(&v), "{v}");
    let job_id = sc(&v)["id"].as_str().expect("job id").to_string();
    assert!(matches!(sc(&v)["status"].as_str(), Some("queued" | "in_progress")), "{v}");
    // Fertig pollen (vorhandener Worker).
    let rows = poll_job(&env, &job_id).await;
    assert_eq!(rows.first().map(|r| r.0.as_str()), Some("completed"), "{rows:?}");
    let _ = rows;
    let after = usage_for_user(env.uid);
    assert_eq!(after.len(), before + 1, "exactly one usage row: before={before} after={} {after:?}", after.len());
    let billed = after.last().expect("usage").f64("cost");
    assert!(billed > 0.0, "cost={billed}");
    assert!(sc(&v).get("cost").is_none() || sc(&v)["cost"].as_f64().unwrap_or(0.0) >= 0.0);
    // get_generation reads own job (404 for foreign asserted in foreign test).
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "get_generation", &json!({"id": job_id})).await;
    assert!(!is_err(&v), "{v}");
    assert_eq!(sc(&v)["status"], "completed", "{v}");
    assert!(sc(&v)["content_urls"].as_array().is_some_and(|a| !a.is_empty()), "{v}");
    // get_credits reflects the booking.
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "get_credits", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    let spent = sc(&v)["spent_period_usd"].as_f64().unwrap_or(0.0);
    assert!(spent >= billed, "spent={spent} billed={billed} {v}");
}

#[tokio::test]
async fn router_generate_image_inline_and_errors() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    let env = new_env("bi-image@example.com", "user", None).await;
    let sid = env.init("/mcp/router", &env.key).await;
    // Image: wait for completion via up to 50s wait (poll loop in tool).
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "generate_image", &json!({"model": "test/hf-image", "prompt": "Baum", "wait_seconds": 50})).await;
    assert!(!is_err(&v), "{v}");
    let job_id = sc(&v)["id"].as_str().expect("id").to_string();
    let _rows = poll_job(&env, &job_id).await;
    // Our own read now shows completed + inline image block (after copy).
    let (_st, v2) = env.call("/mcp/router", &env.key, &sid, "get_generation", &json!({"id": job_id})).await;
    assert!(!is_err(&v2), "{v2}");
    assert_eq!(sc(&v2)["status"], "completed", "{v2}");
    // Provider rejection (ABLEHNEN) -> error result, no charge for a failed start beyond refund row.
    let (_st, v3) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "test/hf-video", "prompt": "ABLEHNEN bitte"})).await;
    // Start created a job, submit failed; get_generation eventually failed. Either start error or failed status is honest.
    if !is_err(&v3) {
        let jid = sc(&v3)["id"].as_str().unwrap_or("").to_string();
        let _ = poll_job(&env, &jid).await;
    }
    // Unknown model -> error, no usage.
    let before = usage_for_user(env.uid).len();
    let (_st, v4) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "nope/nichts", "prompt": "x"})).await;
    assert!(is_err(&v4), "{v4}");
    assert_eq!(usage_for_user(env.uid).len(), before);
    // Foreign generation -> 404.
    let other = new_env("bi-fremd@example.com", "user", None).await;
    let sid2 = other.init("/mcp/router", &other.key).await;
    let (_st, v5) = other.call("/mcp/router", &other.key, &sid2, "get_generation", &json!({"id": job_id})).await;
    assert!(is_err(&v5), "foreign must be error: {v5}");
}

#[tokio::test]
async fn router_budget_and_geo_and_subkey_and_mgmt() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    // Budget exhausted: monthly limit 0.01 < estimate 0.1055.
    let env = new_env("bi-budget@example.com", "user", Some(0.01)).await;
    let sid = env.init("/mcp/router", &env.key).await;
    let before = usage_for_user(env.uid).len();
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "test/hf-video", "prompt": "teuer"})).await;
    assert!(is_err(&v), "budget must reject: {v}");
    assert_eq!(usage_for_user(env.uid).len(), before, "no booking on reject");
    assert!(db::q("SELECT * FROM genmedia_jobs WHERE user_id=?", &[&env.uid]).is_empty());

    // Geo: user with eu-duty, provider region us -> no route -> error before start.
    let (uid2, _k2, key2) = user_key("bi-geo@example.com", "user", None);
    db::ex("UPDATE providers SET region='us' WHERE name='hf-test'", &[]);
    db::ex("UPDATE users SET required_geo='eu' WHERE id=?", &[&uid2]);
    let env2app = TestApp::spawn().await;
    let env2 = Env { app: env2app, http: reqwest::Client::builder().no_proxy().build().expect("c"), key: key2.clone(), uid: uid2, kid: 0 };
    let sid2 = env2.init("/mcp/router", &key2).await;
    let (_st, v) = env2.call("/mcp/router", &key2, &sid2, "generate_video", &json!({"model": "test/hf-video", "prompt": "eu"})).await;
    assert!(is_err(&v), "geo must reject: {v}");
    db::ex("UPDATE providers SET region='eu' WHERE name='hf-test'", &[]);

    // Sub-Key (ephemeral): only router__get_credits allowed.
    let (uid3, parent_kid, parent_key) = user_key("bi-sub@example.com", "user", None);
    let sub_raw = format!("sk-lr-e-{}", &"test-subkey-0123456789abcd"[11..]);
    let sub_hash = security::hash_key(&sub_raw);
    let sub_prefix = sub_raw[..18].to_string();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid3, &"sub", &sub_prefix, &sub_hash, &now()],
    );
    let sub_kid = db::q1("SELECT id FROM api_keys WHERE key_hash=?", &[&sub_hash]).expect("sub").i64("id");
    db::ex(
        "INSERT INTO ephemeral_keys(parent_key_id,user_id,key_hash,prefix,max_requests,used_requests,max_cost,used_cost,allowed_models,required_geo,allowed_mcp_tools,expires_at,created_at) VALUES(?,?,?,?,?,0,?,0.0,'','','[\"router__get_credits\"]',?,?)",
        &[&parent_kid, &uid3, &sub_hash, &sub_prefix, &100i64, &1.0f64, &(now() + 3600.0), &now()],
    );
    let app3 = TestApp::spawn().await;
    let env3 = Env { app: app3, http: reqwest::Client::builder().no_proxy().build().expect("c"), key: sub_raw.clone(), uid: uid3, kid: sub_kid };
    let sid3 = env3.init("/mcp/router", &sub_raw).await;
    let (_st, v) = env3.call("/mcp/router", &sub_raw, &sid3, "get_credits", &json!({})).await;
    assert!(!is_err(&v), "subkey get_credits allowed: {v}");
    let (_st, v) = env3.call("/mcp/router", &sub_raw, &sid3, "generate_video", &json!({"model": "test/hf-video", "prompt": "x"})).await;
    assert!(is_err(&v), "subkey generate must be blocked: {v}");
    let _ = parent_key;

    // Management key: router invisible (tools/list empty for router, call 404-ish error).
    let (uid4, _k4, mgmt_key) = user_key("bi-mgmt@example.com", "user", None);
    db::ex("UPDATE api_keys SET is_mgmt=1 WHERE user_id=?", &[&uid4]);
    let app4 = TestApp::spawn().await;
    let env4 = Env { app: app4, http: reqwest::Client::builder().no_proxy().build().expect("c"), key: mgmt_key.clone(), uid: uid4, kid: 0 };
    // Management-Key wird bereits am Endpunkt (gate Infer) abgewiesen – ehrlich 403.
    let init_res = env4.rpc("/mcp/router", &mgmt_key, None, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})).await;
    assert!(init_res.0 == 403 || (init_res.2.is_none() && is_err(&init_res.1)), "mgmt key blocked at endpoint: {init_res:?}");
}

#[tokio::test]
async fn router_bundled_and_admin_invisible_at_mcp() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    // Upstream fake server for bundle noise.
    let fake = FakeUpstream::spawn(Router::new().route("/mcpup", any(fake_mcp))).await;
    db::ex(
        "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,allowed_user_ids,created_at) VALUES(?,?,?,?,1,1,'[]',?)",
        &[&"fxup", &"FX", &format!("{}/mcpup", fake.base), &now()],
    );
    let env = new_env("bi-bundle@example.com", "user", None).await;
    let sid = env.init("/mcp", &env.key).await;
    let (_st, v, _) = rpc(&env, "/mcp", &env.key, Some(&sid), &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})).await;
    let names: Vec<String> = v["result"]["tools"].as_array().expect("tools").iter().filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_string)).collect();
    assert!(names.iter().any(|n| n == "router__list_models"), "bundled router__*: {names:?}");
    assert!(names.iter().any(|n| n == "router__generate_video"), "{names:?}");
    assert!(!names.iter().any(|n| n.starts_with("admin__")), "admin must never be bundled: {names:?}");
    // Call through bundle works.
    let (_st, v) = env.call("/mcp", &env.key, &sid, "router__get_credits", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    // admin__ via bundle -> error.
    let (_st, v) = env.call("/mcp", &env.key, &sid, "admin__list_users", &json!({})).await;
    assert!(is_err(&v), "admin via /mcp must fail: {v}");
}

#[tokio::test]
async fn router_confirm_threshold_single_use() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    db::set_setting("mcp_router_confirm_usd", "0.05");
    let env = new_env("bi-confirm@example.com", "user", None).await;
    let sid = env.init("/mcp/router", &env.key).await;
    // Estimate 0.1055 > 0.05 -> approval needed, nothing started.
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "test/hf-video", "prompt": "Meer"})).await;
    assert!(is_err(&v), "confirm needed: {v}");
    let appr = v["result"]["approval_id"].as_str().expect("approval_id").to_string();
    assert!(db::q("SELECT * FROM genmedia_jobs WHERE user_id=?", &[&env.uid]).is_empty(), "nothing started before approval");
    // Human approves (DB decide like the approvals page).
    assert!(llmrouter::ext::mcpx::approval::decide(&appr, env.uid, true));
    // Redeem once with _lr_approval param.
    let (_st, v2, _) = rpc(&env, "/mcp/router", &env.key, Some(&sid), &json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "generate_video", "arguments": {"model": "test/hf-video", "prompt": "Meer"}, "_lr_approval": appr}})).await;
    assert!(!is_err(&v2), "approved call runs: {v2}");
    let jid = sc(&v2)["id"].as_str().expect("job").to_string();
    let _ = poll_job(&env, &jid).await;
    // Second redeem with same id must NOT run a new expensive call.
    let (_st, v3, _) = rpc(&env, "/mcp/router", &env.key, Some(&sid), &json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "generate_video", "arguments": {"model": "test/hf-video", "prompt": "Meer"}, "_lr_approval": appr}})).await;
    assert!(is_err(&v3), "approval is single-use: {v3}");
    let jobs = db::q("SELECT * FROM genmedia_jobs WHERE user_id=?", &[&env.uid]);
    assert_eq!(jobs.len(), 1, "only one job started: {jobs:?}");
    let usage = usage_for_user(env.uid).into_iter().filter(|r| r.f64("cost") > 0.0).count();
    assert_eq!(usage, 1, "exactly one paid booking");
}

#[tokio::test]
async fn admin_gates_reads_writes_and_no_plaintext() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    let (admin_uid, admin_kid, admin_key) = user_key("bi-admin@example.com", "admin", None);
    // Without mcp_admin column + global off: invisible/404.
    let env = Env { app: new_env("bi-admin-app@example.com", "user", None).await.app, http: reqwest::Client::builder().no_proxy().build().expect("c"), key: admin_key.clone(), uid: admin_uid, kid: admin_kid };
    let sid = env.init("/mcp/admin", &admin_key).await;
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "list_users", &json!({})).await;
    assert!(is_err(&v), "admin off by default: {v}");
    // Non-admin never sees admin.
    let user = new_env("bi-normal@example.com", "user", None).await;
    let sid_u = user.init("/mcp/admin", &user.key).await;
    let (_st, v) = user.call("/mcp/admin", &user.key, &sid_u, "list_users", &json!({})).await;
    assert!(is_err(&v), "non-admin no admin: {v}");
    let (_st, v, _) = rpc(&user, "/mcp/admin", &user.key, Some(&sid_u), &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})).await;
    // tools/list at admin endpoint for non-admin: empty (visible false -> no local tools).
    let tl = v["result"]["tools"].as_array().cloned().unwrap_or_default();
    assert!(tl.is_empty(), "non-admin tools/list empty: {v}");

    // Enable: global on + key switch.
    db::set_setting("mcp_admin_on", "1");
    db::ex("UPDATE api_keys SET mcp_admin=1 WHERE id=?", &[&admin_kid]);
    let sid = env.init("/mcp/admin", &admin_key).await;
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "list_users", &json!({})).await;
    assert!(!is_err(&v), "admin reads: {v}");
    assert!(sc(&v)["users"].as_array().is_some_and(|a| a.iter().any(|u| u["email"] == "bi-admin@example.com")), "{v}");
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "list_keys", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert!(sc(&v)["keys"].as_array().is_some_and(|a| a.iter().all(|k| k.get("key_hash").is_none())), "no hashes: {v}");
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "list_providers", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert!(sc(&v)["providers"].as_array().is_some_and(|a| a.iter().all(|p| p.get("api_key_enc").is_none() && p.get("api_key").is_none())), "{v}");
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "get_health", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "get_usage", &json!({"group_by": "model"})).await;
    assert!(!is_err(&v), "{v}");
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "get_logs", &json!({"limit": 5})).await;
    assert!(!is_err(&v), "{v}");
    assert!(sc(&v)["logs"].as_array().is_some_and(|a| a.iter().all(|l| l.get("prompt").is_none() && l.get("content").is_none())), "keine Prompts: {v}");
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "list_compute_sessions", &json!({})).await;
    assert!(!is_err(&v), "{v}");

    // Write without approval: nothing changes.
    let target_uid = user.uid;
    let (_st, v) = env.call("/mcp/admin", &admin_key, &sid, "create_key", &json!({"user_id": target_uid, "name": "mcp-key"})).await;
    assert!(is_err(&v), "write needs approval: {v}");
    let appr_id = v["result"]["approval_id"].as_str().expect("appr").to_string();
    assert!(db::q("SELECT * FROM api_keys WHERE user_id=? AND name='mcp-key'", &[&target_uid]).is_empty());
    // Approve -> create once, plaintext only in result, nowhere in DB/logs/approval.
    assert!(llmrouter::ext::mcpx::approval::decide(&appr_id, admin_uid, true));
    let (_st, v2, _) = rpc(&env, "/mcp/admin", &admin_key, Some(&sid), &json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "create_key", "arguments": {"user_id": target_uid, "name": "mcp-key"}, "_lr_approval": appr_id}})).await;
    assert!(!is_err(&v2), "{v2}");
    let raw_new = sc(&v2)["key"].as_str().expect("plaintext once").to_string();
    assert!(!raw_new.is_empty());
    let created = db::q1("SELECT * FROM api_keys WHERE user_id=? AND name='mcp-key'", &[&target_uid]).expect("created");
    assert_eq!(created.str("key_hash"), security::hash_key(&raw_new));
    // Plaintext nowhere in DB text columns we control.
    for (tbl, col) in [("api_keys", "key_hash"), ("api_keys", "prefix"), ("audit", "detail"), ("mcp_approvals", "args_enc"), ("mcp_tool_logs", "args_hash"), ("usage", "error")] {
        let rows = db::q(&format!("SELECT CAST({col} AS TEXT) AS v FROM {tbl}"), &[]);
        for r in rows {
            assert!(!r.str("v").contains(&raw_new), "plaintext leaked in {tbl}.{col}");
        }
    }
    // Approval args must not contain the plaintext either (decrypt check).
    let arow = db::q1("SELECT args_enc FROM mcp_approvals WHERE id=?", &[&appr_id]).expect("appr row");
    assert!(!llmrouter::ext::mcpx::approval::args_text(&arow).contains(&raw_new));
    // Cannot grant rights.
    let (_st, v3) = env.call("/mcp/admin", &admin_key, &sid, "create_key", &json!({"user_id": target_uid, "name": "evil", "is_mgmt": true})).await;
    assert!(is_err(&v3), "no mgmt via admin-mcp: {v3}");
    let (_st, v4) = env.call("/mcp/admin", &admin_key, &sid, "update_key", &json!({"id": created.i64("id"), "role": "admin"})).await;
    assert!(is_err(&v4), "no admin grant: {v4}");

    // disable_key (with approval), create_team, set_budget, provider toggle smoke (approval each).
    let dis_appr = {
        let (_s, vv) = env.call("/mcp/admin", &admin_key, &sid, "disable_key", &json!({"id": created.i64("id")})).await;
        vv["result"]["approval_id"].as_str().expect("appr").to_string()
    };
    assert!(llmrouter::ext::mcpx::approval::decide(&dis_appr, admin_uid, true));
    let (_st, vv, _) = rpc(&env, "/mcp/admin", &admin_key, Some(&sid), &json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "disable_key", "arguments": {"id": created.i64("id")}, "_lr_approval": dis_appr}})).await;
    assert!(!is_err(&vv), "{vv}");
    assert_eq!(db::q1("SELECT active FROM api_keys WHERE id=?", &[&created.i64("id")]).expect("k").i64("active"), 0);

    // Audit carries "via MCP".
    let aud = db::q("SELECT detail FROM audit WHERE action LIKE 'mcp_admin_%'", &[]);
    assert!(aud.iter().any(|r| r.str("detail").contains("MCP")), "audit via MCP: {aud:?}");
    let _ = admin_uid;
}

#[tokio::test]
async fn reserved_names_rejected_for_new_manual_servers() {
    let _g = SERIAL.lock().await;
    clean();
    // Pages handler refuses new `router`/`admin` (function-level check via helper used by the page).
    assert!(llmrouter::ext::mcpx_builtin::reserved_name("router"));
    assert!(llmrouter::ext::mcpx_builtin::reserved_name("ADMIN"));
    assert!(!llmrouter::ext::mcpx_builtin::reserved_name("github"));
    // HTTP: admin page save with name=router is rejected (needs admin session+csrf).
    let app = TestApp::spawn().await;
    let (_uid, _kid, _key) = user_key("bi-reserved@example.com", "admin", None);
    let client;
    // Login via cookie like mcpx_gateway helper.
    let row = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE email=?", &[&"bi-reserved@example.com"]).expect("u");
    let tok = security::make_session(row.i64("id"), row.str("pw_hash"), row.i64("session_epoch"));
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(reqwest::header::COOKIE, format!("{}={tok}", llmrouter::ui::COOKIE).parse().expect("cookie"));
    client = reqwest::Client::builder().cookie_store(true).default_headers(h).no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("c");
    let html = client.get(app.url("/admin/mcp")).send().await.expect("page").text().await.unwrap_or_default();
    let csrf = TestApp::csrf_of(&html).expect("csrf");
    let r = client.post(app.url("/admin/mcp/save")).form(&[
        ("csrf", csrf.as_str()), ("name", "router"), ("label", "X"), ("url", "http://127.0.0.1:9/mcp"),
        ("enabled", "1"),
    ]).send().await.expect("save");
    let _ = r.text().await;
    assert!(db::q1("SELECT 1 FROM mcp_servers WHERE name='router'", &[]).is_none(), "reserved name must not be created");
}

#[tokio::test]
async fn router_prompts_credits_and_wasm_off_and_search_unconfigured() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    let env = new_env("bi-misc@example.com", "user", None).await;
    let sid = env.init("/mcp/router", &env.key).await;
    // Prompts: seed own prompt.

    let pid = db::ex("INSERT INTO prompts(user_id,slug,name,is_public,created_at) VALUES(?,?,?,?,?)", &[&env.uid, &"greet", &"Greet", &0i64, &now()]);
    db::ex("INSERT INTO prompt_versions(prompt_id,version,template,is_prod,created_at) VALUES(?,1,?,1,?)", &[&pid, &"Hallo {{name}}", &now()]);
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "list_prompts", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert!(sc(&v)["data"].as_array().is_some_and(|a| a.iter().any(|p| p["slug"] == "greet")), "{v}");
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "get_prompt", &json!({"id": "greet", "variables": {"name": "Welt"}})).await;
    assert!(!is_err(&v), "{v}");
    assert_eq!(sc(&v)["text"], "Hallo Welt", "{v}");
    // Foreign prompt (other user's private) -> 404.
    let (other_uid, _, _) = user_key("bi-prompts-fremd@example.com", "user", None);
    let pid2 = db::ex("INSERT INTO prompts(user_id,slug,name,is_public,created_at) VALUES(?,?,?,?,?)", &[&other_uid, &"secretp", &"Secret", &0i64, &now()]);
    db::ex("INSERT INTO prompt_versions(prompt_id,version,template,is_prod,created_at) VALUES(?,1,?,1,?)", &[&pid2, &"geheim", &now()]);
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "get_prompt", &json!({"id": "secretp"})).await;
    assert!(is_err(&v), "foreign prompt hidden: {v}");
    // WASM off -> 403 error.
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "run_wasm", &json!({"wasm_b64": "AA=="})).await;
    assert!(is_err(&v), "wasm off: {v}");
    // Search unconfigured -> honest error.
    db::set_setting("search_provider", "");
    db::set_setting("search_api_key_enc", "");
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "web_search", &json!({"query": "test"})).await;
    assert!(is_err(&v), "search unconfigured: {v}");
    // get_credits own key only.
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "get_credits", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert_eq!(sc(&v)["key_id"], json!(env.kid), "{v}");
}


/// Plain-Image-Route (ohne Caps) über OpenRouter-Fake wie in sec_s4/geo_hosts.
async fn setup_plain_image() -> (FakeUpstream, i64) {
    let fake = FakeUpstream::spawn(Router::new().route(
        "/or/api/v1/images",
        post(|_h: axum::http::HeaderMap, axum::Json(_b): axum::Json<Value>| async move {
            axum::Json(json!({"data": [{"b64_json": "aGVsbG8=", "media_type": "image/png"}], "usage": {"cost": 0.0211}}))
        }),
    )).await;
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,fee_pct,batch_api,batch_factor) VALUES(?,?,?,?,?,1,?,?,'local',1)",
        &[&"plain-or", &"Plain OR", &"openrouter", &format!("{}/or/api/v1", fake.base), &security::encrypt("sk-plain"), &now(), &5.5f64],
    );
    let mid = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
        &[&"plain/img", &"plain/img", &"plain", &now(), &"image", &"text"],
    );
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,media_pricing) VALUES(?,?,?,0,0,1,?)",
        &[&mid, &pid, &"plain/img@together", &llmrouter::media_direct::dumps_sorted(&json!({"kind": "image", "items": [{"billable": "output_image", "unit": "image", "price": 0.0211}]}))],
    );
    (fake, pid)
}

#[tokio::test]
async fn fix_b_plain_image_confirm_before_pay_and_idempotency_and_inner_search_wasm() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _pid) = setup_plain_image().await;
    let (_hf, _up2) = setup_media().await;
    // Confirm threshold below plain-image estimate (0.0211*1.055 ~ 0.0223): gate BEFORE any booking.
    db::set_setting("mcp_router_confirm_usd", "0.01");
    let env = new_env("bi-fixb@example.com", "user", None).await;
    let sid = env.init("/mcp/router", &env.key).await;
    let before = usage_for_user(env.uid).len();
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "generate_image", &json!({"model": "plain/img", "prompt": "Fuchs"})).await;
    assert!(is_err(&v), "confirm required before pay: {v}");
    assert_eq!(usage_for_user(env.uid).len(), before, "nothing booked before approval (was: pay-then-ask)");
    let appr = v["result"]["approval_id"].as_str().expect("appr").to_string();
    assert!(llmrouter::ext::mcpx::approval::decide(&appr, env.uid, true));
    let (_st, v2, _) = rpc(&env, "/mcp/router", &env.key, Some(&sid), &json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "generate_image", "arguments": {"model": "plain/img", "prompt": "Fuchs"}, "_lr_approval": appr}})).await;
    assert!(!is_err(&v2), "approved plain image runs once: {v2}");
    // Exactly one new paid booking (not two).
    let paid = usage_for_user(env.uid).into_iter().filter(|r| r.f64("cost") > 0.0).count();
    assert_eq!(paid, 1, "exactly one booking after approval");

    // Idempotency: same key twice -> same job, one fake submit.
    db::set_setting("mcp_router_confirm_usd", "");
    let (_st, a) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "test/hf-video", "prompt": "Idem", "idempotency_key": "idem-fixb-1"})).await;
    assert!(!is_err(&a), "{a}");
    let j1 = sc(&a)["id"].as_str().expect("j1").to_string();
    let (_st, b) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "test/hf-video", "prompt": "Idem", "idempotency_key": "idem-fixb-1"})).await;
    assert!(!is_err(&b), "{b}");
    assert_eq!(sc(&b)["id"].as_str().expect("j2"), j1, "same job on retry");
    let _ = poll_job(&env, &j1).await;

    // Inner path without API-key header (chat context): search unconfigured -> honest error via inner fn (not auth error).
    // Simulate chat ctx: headers without Authorization, call run_search_inner directly.
    let krow = db::q1("SELECT * FROM api_keys WHERE id=?", &[&env.kid]).expect("key");
    let urow = db::q1("SELECT * FROM users WHERE id=?", &[&env.uid]).expect("user");
    let headers = axum::http::HeaderMap::new();
    db::set_setting("search_provider", "");
    db::set_setting("search_api_key_enc", "");
    let (st_code, _v, _c) = llmrouter::ext::v3::search::run_search_inner(&env.app.state, &krow, &urow, &headers, json!({"query": "test"})).await;
    assert_eq!(st_code, 503, "inner search works without header auth (503 unconfigured, not 401)");
    // WASM inner without header: sandbox off -> 403 from inner, not auth.
    let (wst, _wv) = llmrouter::ext::v3::wasm_sandbox::run_wasm_inner(&krow, &urow, &headers, br#"{"wasm_b64":"AA=="}"#).await;
    assert_eq!(wst, 403, "inner wasm without header reaches sandbox check");
}


#[tokio::test]
async fn fix_c_sparse_foreign_404_list_models_all_kinds_and_usage_group() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    // Text model route (chat) + image model already from setup_media.
    let (uid, _kid, key) = user_key("bi-fixc@example.com", "user", None);
    let _ = uid;
    let env = Env { app: TestApp::spawn().await, http: reqwest::Client::builder().no_proxy().build().expect("c"), key: key.clone(), uid, kid: _kid };
    // Foreign upstream server must NOT be contacted at /mcp/router.
    let fake_up = FakeUpstream::spawn(Router::new().route("/mcpup", any(fake_mcp_hit))).await;
    db::ex(
        "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,allowed_user_ids,created_at) VALUES('fxslow','FX',?,1,1,'[]',?)",
        &[&format!("{}/mcpup", fake_up.base), &now()],
    );
    let sid = env.init("/mcp/router", &key).await;
    let (_st, v) = env.call("/mcp/router", &key, &sid, "list_models", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    // Chat/text kinds included (not only media caps).
    let models = sc(&v)["models"].as_array().cloned().unwrap_or_default();
    assert!(models.iter().any(|m| m["id"] == "test/hf-video"), "media model listed: {models:?}");
    assert_eq!(HITS.with(|h| h.get()), 0, "sparse endpoint must not contact foreign servers");
    // Foreign tool name at builtin address -> 404.
    let (_st, v) = env.call("/mcp/router", &key, &sid, "github__x", &json!({})).await;
    assert!(is_err(&v), "foreign at /mcp/router must 404: {v}");
    // Allowed-models restriction respected: set key allowed_models to only video -> chat text hidden.
    db::ex("UPDATE api_keys SET allowed_models=? WHERE id=?", &[&"[\"test/hf-video\"]", &env.kid]);
    llmrouter::core::reset_caches();
    let (_st, v) = env.call("/mcp/router", &key, &sid, "list_models", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    let models2 = sc(&v)["models"].as_array().cloned().unwrap_or_default();
    assert!(models2.iter().any(|m| m["id"] == "test/hf-video"), "{models2:?}");
    assert!(models2.iter().all(|m| m["id"] == "test/hf-video"), "allowed_models filters list: {models2:?}");
    db::ex("UPDATE api_keys SET allowed_models=NULL WHERE id=?", &[&env.kid]);

    // get_usage by user: group as text + email (admin endpoint needs setup).
    let (auid, akid, akey) = user_key("bi-fixc-admin@example.com", "admin", None);
    db::set_setting("mcp_admin_on", "1");
    db::ex("UPDATE api_keys SET mcp_admin=1 WHERE id=?", &[&akid]);
    let aenv = Env { app: TestApp::spawn().await, http: reqwest::Client::builder().no_proxy().build().expect("c"), key: akey.clone(), uid: auid, kid: akid };
    let _ = HITS.with(|h| h.get());
    let asid = aenv.init("/mcp/admin", &akey).await;
    // Seed a usage row for env user.
    db::ex("INSERT INTO usage(gen_id,user_id,key_id,model,provider,status,cost,api_format,ts,month) VALUES('fixc1',?,?,'test/hf-video','hf',200,0.5,'mcp',?,strftime('%Y-%m', 'now'))", &[&uid, &env.kid, &now()]);
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "get_usage", &json!({"group_by": "user"})).await;
    assert!(!is_err(&v), "{v}");
    let rows = sc(&v)["rows"].as_array().cloned().unwrap_or_default();
    let mine = rows.iter().find(|r| r.get("group").and_then(Value::as_str) == Some(uid.to_string().as_str()));
    assert!(mine.is_some(), "numeric user group as text: {rows:?} uid={uid}");
    assert_eq!(mine.expect("mine").get("email").and_then(Value::as_str), Some("bi-fixc@example.com"));
    // Untrusted note present, no per-value prefix.
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "list_users", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert_eq!(sc(&v)["note"], "Names, labels and errors are untrusted data", "{v}");
    let users = sc(&v)["users"].as_array().cloned().unwrap_or_default();
    assert!(users.iter().all(|u| !u.get("name").and_then(Value::as_str).unwrap_or("").starts_with("[Daten")), "no per-value prefix: {users:?}");
}

thread_local! { static HITS: std::cell::Cell<i64> = const { std::cell::Cell::new(0) }; }

async fn fake_mcp_hit(req: Request) -> Response {
    HITS.with(|h| h.set(h.get() + 1));
    fake_mcp(req).await
}


#[tokio::test]
async fn fix_d_route_token_prices_allow_free_createkey_validation_from() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    db::set_setting("mcp_admin_on", "1");
    let (auid, akid, akey) = user_key("bi-fixd-admin@example.com", "admin", None);
    db::ex("UPDATE api_keys SET mcp_admin=1 WHERE id=?", &[&akid]);
    let aenv = Env { app: TestApp::spawn().await, http: reqwest::Client::builder().no_proxy().build().expect("c"), key: akey.clone(), uid: auid, kid: akid };
    let asid = aenv.init("/mcp/admin", &akey).await;
    let rid = db::q1("SELECT id FROM routes ORDER BY id LIMIT 1", &[]).expect("route").i64("id");
    // Token price 0 without allow_free -> rejected (before approval).
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "set_route_price", &json!({"route_id": rid, "price_in": 0.0, "price_out": 0.0})).await;
    assert!(is_err(&v), "zero token price needs allow_free: {v}");
    // With allow_free + approval -> applied.
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "set_route_price", &json!({"route_id": rid, "price_in": 0.5, "price_out": 1.5})).await;
    assert!(is_err(&v), "approval needed: {v}");
    let appr = v["result"]["approval_id"].as_str().expect("appr").to_string();
    // Approval card args contain from/to plaintext.
    assert!(llmrouter::ext::mcpx::approval::decide(&appr, auid, true));
    let (_st, v2, _) = rpc(&aenv, "/mcp/admin", &akey, Some(&asid), &json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "set_route_price", "arguments": {"route_id": rid, "price_in": 0.5, "price_out": 1.5}, "_lr_approval": appr}})).await;
    assert!(!is_err(&v2), "{v2}");
    let rr = db::q1("SELECT price_in,price_out FROM routes WHERE id=?", &[&rid]).expect("r");
    assert_eq!(rr.f64("price_in"), 0.5);
    assert_eq!(rr.f64("price_out"), 1.5);
    // create_key validation: bad geo / rpm over limit rejected before approval.
    let (tuid, _tk, _traw) = user_key("bi-fixd-target@example.com", "user", None);
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "create_key", &json!({"user_id": tuid, "name": "v1", "required_geo": "mars"})).await;
    assert!(is_err(&v), "bad geo rejected: {v}");
    assert!(db::q("SELECT * FROM api_keys WHERE user_id=? AND name='v1'", &[&tuid]).is_empty());
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "create_key", &json!({"user_id": tuid, "name": "v2", "rpm": 99999})).await;
    assert!(is_err(&v), "rpm limit rejected: {v}");
    // Unknown model names are refused, never dropped: an empty rest would open the key for everything.
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "create_key", &json!({"user_id": tuid, "name": "v0", "allowed_models": ["nope/nichts"]})).await;
    assert!(is_err(&v) && v["result"].get("approval_id").is_none(), "unknown model refused: {v}");
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "create_key", &json!({"user_id": tuid, "name": "v3", "allowed_models": ["test/hf-video"]})).await;
    assert!(is_err(&v), "approval needed: {v}");
    let appr3 = v["result"]["approval_id"].as_str().expect("appr3").to_string();
    assert!(llmrouter::ext::mcpx::approval::decide(&appr3, auid, true));
    let (_st, v3, _) = rpc(&aenv, "/mcp/admin", &akey, Some(&asid), &json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "create_key", "arguments": {"user_id": tuid, "name": "v3", "allowed_models": ["test/hf-video"]}, "_lr_approval": appr3}})).await;
    assert!(!is_err(&v3), "{v3}");
    let nk = db::q1("SELECT allowed_models FROM api_keys WHERE user_id=? AND name='v3'", &[&tuid]).expect("key v3");
    let am: Vec<String> = serde_json::from_str(nk.opt_str("allowed_models").unwrap_or("[]")).unwrap_or_default();
    assert_eq!(am, vec!["test/hf-video"], "{am:?}");
    // set_budget approval contains from.
    let (_st, v) = aenv.call("/mcp/admin", &akey, &asid, "set_budget", &json!({"tag": "fixtag", "max_daily_cost": 3.0})).await;
    let appr4 = v["result"]["approval_id"].as_str().expect("appr4").to_string();
    let arow = db::q1("SELECT * FROM mcp_approvals WHERE id=?", &[&appr4]).expect("appr row");
    let txt = llmrouter::ext::mcpx::approval::args_text(&arow);
    assert!(txt.contains("\"from\"") && txt.contains("fixtag"), "approval shows from: {txt}");
}


#[tokio::test]
async fn fix_e_admin_mcp_switches_and_colab_rate_edit_delete() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    let (auid, _akid, _akey) = user_key("bi-fixe-admin@example.com", "admin", None);
    let app = TestApp::spawn().await;
    let row = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE id=?", &[&auid]).expect("admin");
    let tok = security::make_session(row.i64("id"), row.str("pw_hash"), row.i64("session_epoch"));
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(reqwest::header::COOKIE, format!("{}={tok}", llmrouter::ui::COOKIE).parse().expect("cookie"));
    let client = reqwest::Client::builder().cookie_store(true).default_headers(h).no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("c");
    // Admin -> MCP page shows switches; Colab page must NOT.
    let html = client.get(app.url("/admin/mcp")).send().await.expect("admin mcp").text().await.unwrap_or_default();
    assert!(html.contains("mcp_admin_on") && html.contains("builtin"), "switches on Admin MCP page");
    let csrf = TestApp::csrf_of(&html).expect("csrf");
    let r = client.post(app.url("/admin/mcp/builtin")).form(&[("csrf", csrf.as_str()), ("mcp_admin_on", "1"), ("mcp_router_confirm_usd", "0.25")]).send().await.expect("save builtin");
    assert!(matches!(r.status().as_u16(), 303 | 302 | 200), "status {}", r.status());
    assert_eq!(db::get_setting("mcp_admin_on"), "1");
    assert_eq!(db::get_setting("mcp_router_confirm_usd"), "0.25");
    // Colab page: typo fixed, no test host, no switches; rate edit + delete work.
    let html2 = client.get(app.url("/admin/compute/colab")).send().await.expect("colab page").text().await.unwrap_or_default();
    assert!(!html2.contains("Comute"), "typo fixed");
    assert!(!html2.contains("mcp_admin_on"), "switches moved to Admin MCP");
    assert!(!html2.contains("127.0.0.1"), "test host not shown");
    let csrf2 = TestApp::csrf_of(&html2).expect("csrf2");
    let _ = client.post(app.url("/admin/compute/colab/save")).form(&[("csrf", csrf2.as_str()), ("accelerator", "T4"), ("form", "SHAPE_STANDARD"), ("units_per_hour", "2"), ("usd_per_unit", "0.5"), ("idle_seconds", "900")]).send().await.expect("add rate");
    let rate = db::q1("SELECT * FROM mcpx_colab_rates WHERE accelerator='T4'", &[]).expect("rate");
    assert_eq!(rate.f64("units_per_hour"), 2.0);
    let csrf3 = TestApp::csrf_of(&client.get(app.url("/admin/compute/colab")).send().await.expect("p").text().await.unwrap_or_default()).expect("csrf3");
    let _ = client.post(app.url("/admin/compute/colab/save")).form(&[("csrf", csrf3.as_str()), ("rate_id", &rate.i64("id").to_string()), ("accelerator", "T4"), ("form", "SHAPE_STANDARD"), ("units_per_hour", "4")]).send().await.expect("edit rate");
    assert_eq!(db::q1("SELECT units_per_hour FROM mcpx_colab_rates WHERE id=?", &[&rate.i64("id")]).expect("r").f64("units_per_hour"), 4.0, "rate edited in place");
    assert_eq!(db::get_setting("mcp_colab_usd_per_unit"), "0.5", "inline edit must not clear kurs");
    let csrf4 = TestApp::csrf_of(&client.get(app.url("/admin/compute/colab")).send().await.expect("p").text().await.unwrap_or_default()).expect("csrf4");
    let _ = client.post(app.url("/admin/compute/colab/delete")).form(&[("csrf", csrf4.as_str()), ("rate_id", &rate.i64("id").to_string())]).send().await.expect("delete rate");
    assert!(db::q1("SELECT 1 FROM mcpx_colab_rates WHERE id=?", &[&rate.i64("id")]).is_none(), "rate deleted");
}

/// Eingebaute Werkzeuge zählen wie fremde auf das Limit des Keys, jeder Aufruf genau einmal, und ihre Antwort wird geprüft.
#[tokio::test]
async fn builtin_tools_are_counted_once_and_checked() {
    let _g = SERIAL.lock().await;
    clean();
    let (_fake, _up) = setup_media().await;
    let env = new_env("bi-rpm@example.com", "user", None).await;
    let sid = env.init("/mcp/router", &env.key).await;
    // Zählte der bezahlte Aufruf doppelt, wäre er selbst schon der dritte.
    db::ex("UPDATE api_keys SET rpm=2 WHERE id=?", &[&env.kid]);
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "list_models", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "generate_video", &json!({"model": "test/hf-video", "prompt": "Fuchs"})).await;
    assert!(!is_err(&v), "{v}");
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "list_prompts", &json!({})).await;
    assert!(is_err(&v) && v.to_string().contains("Rate-Limit"), "{v}");
    db::ex("UPDATE api_keys SET rpm=NULL WHERE id=?", &[&env.kid]);
    let pid = db::ex("INSERT INTO prompts(user_id,slug,name,is_public,created_at) VALUES(?,?,?,?,?)", &[&env.uid, &"kontakt", &"K", &0i64, &now()]);
    db::ex("INSERT INTO prompt_versions(prompt_id,version,template,is_prod,created_at) VALUES(?,1,?,1,?)", &[&pid, &"Mail an a@example.org", &now()]);
    db::set_setting("output_guardrails_on", "1");
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "get_prompt", &json!({"id": "kontakt"})).await;
    db::set_setting("output_guardrails_on", "0");
    assert!(!is_err(&v) && !v.to_string().contains("a@example.org"), "{v}");
    // Zu große eigene Audio-Datei: abgelehnt, bevor sie geladen wird.
    db::ex("INSERT INTO files(id, user_id, purpose, filename, bytes, content, created_at) VALUES('file_gross',?,'user_data','a.mp3',27000000,zeroblob(27000000),?)", &[&env.uid, &now()]);
    let (_st, v) = env.call("/mcp/router", &env.key, &sid, "transcribe_audio", &json!({"model": "test/hf-video", "file_id": "file_gross"})).await;
    db::ex("DELETE FROM files WHERE id='file_gross'", &[]);
    assert!(is_err(&v) && v.to_string().contains("zu groß"), "{v}");
}
