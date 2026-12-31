//! Tests für den Kling-Treiber (`src/ext/genmedia/drivers/kling.rs`).
//!
//! Zustandsbehafteter Fake mit den neuen-API-Formen der Doku: Erstellen mit
//! `{prompt|contents, settings, options}` → `{code:0, data:{id}}`,
//! `GET /tasks?task_ids=` → `data[].outputs/billing`. Keine echten Aufrufe.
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
            let d = tempfile::Builder::new().prefix("lr-gen-klg-").tempdir().expect("tempdir").keep();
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

fn whsec_for_test() -> String {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    format!("whsec_{}", B64.encode(b"test-signing-key-0123456789abcd"))
}

fn provider(base: &str, key: &str, extra: &Value) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) VALUES(?,?,?,?,?, ?,1,?,?,'local',1,?,0)",
        &[&"klg-test", &"KLG Test", &"kling", &base, &security::encrypt(key), &llmrouter::pyjson::dumps(extra), &now(), &5.5, &"eu"],
    )
}

fn model_route(slug: &str, kind: &str, pid: i64, upstream: &str, caps_o: &Caps, gen_price: Option<Value>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex(
            "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)",
            &[&slug, &slug, &"kling", &now(), &kind, &"text,image"],
        ),
    };
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!("kling"));
    mp.insert("gen_caps".into(), serde_json::to_value(caps_o).unwrap_or(Value::Null));
    if let Some(gp) = gen_price {
        mp.insert("gen_price".into(), gp);
    }
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&mid, &pid, &upstream, &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))],
    )
}

fn caps_video(ep: &str) -> Caps {
    Caps::from_json(&json!({
        "kind": "video", "modes": ["text-to-video", "image-to-video"],
        "inputs": [{"role": "start_frame", "min": 0, "max": 1, "field": "first_frame"}],
        "params": [
            {"name": "resolution", "type": "enum", "values": ["720p", "1080p", "4k"], "default": "1080p"},
            {"name": "aspect_ratio", "type": "enum", "values": ["16:9", "9:16", "1:1"], "default": "16:9"},
            {"name": "duration", "type": "integer", "min": 3, "max": 30, "default": 5}
        ],
        "endpoint": ep, "max_outputs": 1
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

/// Zustandsbehafteter Kling-Fake (neue API-Formen aus der Doku).
#[derive(Default)]
struct KlgFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
    unclear_first: Mutex<bool>,
}

impl KlgFake {
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("8936059464028119{:02}", *g)
    }
}

fn prompt_of(v: &Value) -> String {
    if let Some(p) = v.get("prompt").and_then(Value::as_str) {
        return p.to_string();
    }
    if let Some(cs) = v.get("contents").and_then(Value::as_array) {
        for c in cs {
            if c.get("type").and_then(Value::as_str) == Some("prompt")
                && let Some(t) = c.get("text").and_then(Value::as_str)
            {
                return t.to_string();
            }
        }
    }
    String::new()
}

fn klg_router(fake: std::sync::Arc<KlgFake>) -> Router {
    let f1 = fake.clone();
    let create = post(move |req: Request| {
        let f = f1.clone();
        async move {
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = prompt_of(&v);
            let ext = v.pointer("/options/external_task_id").and_then(Value::as_str).unwrap_or("").to_string();
            if prompt.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"code": 1301, "message": "content blocked", "request_id": "r1"}))).into_response();
            }
            if prompt.contains("__guthaben__") {
                return (StatusCode::TOO_MANY_REQUESTS, axum::Json(json!({"code": 1102, "message": "resource pack exhausted", "request_id": "r1"}))).into_response();
            }
            let id = f.new_id();
            let job = json!({"id": id, "_prompt": prompt, "_polled": false, "_ext": ext});
            {
                let mut first = f.unclear_first.lock().expect("lock");
                if *first {
                    *first = false;
                    drop(first);
                    f.jobs.lock().expect("lock").insert(id.clone(), job);
                    // Antwort ohne data.id → unklarer Ausgang im Treiber.
                    return axum::Json(json!({"code": 0, "message": "SUCCEED", "request_id": "r1", "data": {"status": "submitted"}})).into_response();
                }
            }
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            axum::Json(json!({"code": 0, "message": "SUCCEED", "request_id": "r1", "data": {"id": id, "status": "submitted", "create_time": 1781080778802_i64, "update_time": 1781080794151_i64}})).into_response()
        }
    });
    let f2 = fake.clone();
    let query = get(move |req: Request| {
        let f = f2.clone();
        async move {
            let q = req.uri().query().unwrap_or("").to_string();
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1").to_string();
            let want = q.split("task_ids=").nth(1).map(|s| s.split('&').next().unwrap_or(s).to_string()).unwrap_or_default();
            let mut g = f.jobs.lock().expect("lock");
            // Auch per external_task_id auffindbar (unklarer Start).
            let key = if g.contains_key(&want) {
                want.clone()
            } else {
                g.iter().find(|(_, j)| j.get("_ext").and_then(Value::as_str) == Some(want.as_str())).map(|(k, _)| k.clone()).unwrap_or(want.clone())
            };
            let Some(job) = g.get_mut(&key) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"code": 1203, "message": "not found"}))).into_response();
            };
            let prompt = job.get("_prompt").and_then(Value::as_str).unwrap_or("").to_string();
            if prompt.contains("__block__") {
                return axum::Json(json!({"code": 0, "message": "SUCCEED", "data": [{"id": key, "status": "failed", "message": "content risk control", "outputs": [], "billing": []}]})).into_response();
            }
            if prompt.contains("__fail__") {
                return axum::Json(json!({"code": 0, "message": "SUCCEED", "data": [{"id": key, "status": "failed", "message": "generation failed", "outputs": [], "billing": []}]})).into_response();
            }
            if !job.get("_polled").and_then(Value::as_bool).unwrap_or(false) {
                job.as_object_mut().map(|o| o.insert("_polled".into(), json!(true)));
                return axum::Json(json!({"code": 0, "message": "SUCCEED", "data": [{"id": key, "status": "processing", "message": "", "outputs": []}]})).into_response();
            }
            axum::Json(json!({"code": 0, "message": "SUCCEED", "data": [{"id": key, "status": "succeeded", "message": "",
                "outputs": [{"type": "video", "id": "vid1", "url": format!("http://{host}/file/clip.mp4"), "duration": "5"}],
                "billing": [{"charge_type": "cash", "cash_type": "balance", "amount": "1.25", "currency": "USD", "list_price": "1.25"}]}]})).into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        let _ = name;
        let bytes: Vec<u8> = (0..64u32).map(|i| (i % 251) as u8).collect();
        (StatusCode::OK, [("content-type", "video/mp4")], Bytes::from(bytes)).into_response()
    });
    Router::new()
        .route("/text-to-video/kling-4.0", create.clone())
        .route("/image-to-video/kling-4.0", create.clone())
        .route("/text-to-video/kling-3.0-turbo", create)
        .route("/tasks", query)
        .route("/file/{name}", file)
        .fallback(any(|| async { (StatusCode::NOT_FOUND, axum::Json(json!({"code": 1203, "message": "unknown"}))) }))
}

#[tokio::test]
async fn kling_success_billing_usd_and_content() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(KlgFake::default());
    let up = FakeUpstream::spawn(klg_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key", &json!({}));
    model_route("test/klg-video", "video", pid, "kling-4.0", &caps_video("text-to-video/kling-4.0"), Some(json!({"amount": 0.235, "per": "second"})));
    let env = Env::new("klg1@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "Zugfahrt", "params": {"duration": 5}})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
    // billing cash/USD 1.25 × 1,055 Gebühr.
    let u = usage_of(&id).expect("usage");
    assert!((u.f64("cost") - 1.31875).abs() < 1e-9, "cost={} {u:?}", u.f64("cost"));
    let r = env.get(&format!("/v1/media/generations/{id}/content/0")).await;
    assert_eq!(r.status().as_u16(), 200);
    // Fremder Nutzer: 404.
    let (_uid2, key2) = user_key("klg-fremd@example.com", None);
    let (st, _) = jbody(env.get_as(&key2, &format!("/v1/media/generations/{id}")).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn kling_reject_fail_block_credit_cancel() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(KlgFake::default());
    let up = FakeUpstream::spawn(klg_router(fake.clone())).await;
    let pid = provider(&up.base, "test-api-key", &json!({}));
    model_route("test/klg-video", "video", pid, "kling-4.0", &caps_video("text-to-video/kling-4.0"), Some(json!({"amount": 0.235, "per": "second"})));
    let env = Env::new("klg2@example.com").await;

    // Inhalt blockiert beim Start (1301) → failed + 0.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "ABLEHNEN"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let done = poll_until(&env, &id, &["failed"]).await;
    assert_eq!(done["status"], "failed", "{done}");
    assert_eq!(usage_of(&id).expect("u").f64("cost"), 0.0);

    // Guthaben leer (1102) → failed.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "x __guthaben__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    let done2 = poll_until(&env, &id2, &["failed"]).await;
    assert_eq!(done2["status"], "failed", "{done2}");

    // Anbieter-Fehler beim Polling → failed.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "x __fail__"})).await).await;
    assert_eq!(st, 201, "{v}");
    let id3 = v["id"].as_str().expect("id3").to_string();
    let done3 = poll_until(&env, &id3, &["failed"]).await;
    assert_eq!(done3["status"], "failed", "{done3}");

    // Abbruch: kein Cancel-Endpunkt in der Doku → 409, Job läuft weiter.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "Abbrechen"})).await).await;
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
async fn kling_image_input_unclear_webhook_budget() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(KlgFake::default());
    *fake.unclear_first.lock().expect("lock") = true;
    let up = FakeUpstream::spawn(klg_router(fake.clone())).await;
    let secret = whsec_for_test();
    let pid = provider(&up.base, "test-api-key", &json!({"webhook_secret": secret}));
    model_route("test/klg-video", "video", pid, "kling-4.0", &caps_video("image-to-video/kling-4.0"), Some(json!({"amount": 0.235, "per": "second"})));
    let env = Env::new("klg3@example.com").await;
    // Eingabebild + unklarer Start: Job bleibt offen (keine Erstattung), external_task_id = Job-ID.
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "mit Bild", "mode": "image-to-video", "params": {"duration": 5}, "inputs": [{"role": "start_frame", "url": format!("{}/file/start.png", up.base)}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let bs = db::q1("SELECT booking_state FROM genmedia_jobs WHERE id=?", &[&id]).map(|r| r.str("booking_state").to_string());
        if bs.as_deref() == Some("open") {
            break;
        }
    }
    let job = db::q1("SELECT booking_state, upstream_id FROM genmedia_jobs WHERE id=?", &[&id]).expect("job");
    assert_eq!(job.str("booking_state"), "open", "unklarer Start bleibt offen: {job:?}");
    // Im Fake muss die external_task_id unsere Job-ID sein (Wiederauffindbarkeit).
    let ext_ok = fake.jobs.lock().expect("lock").values().any(|j| j.get("_ext").and_then(Value::as_str) == Some(id.as_str()));
    assert!(ext_ok, "external_task_id muss die Job-ID sein");
    // Falsche Webhook-Signatur → abgelehnt. Der Routenpfad sucht zuerst den Job
    // zur Aufgaben-ID (unser Job hat hier noch keine upstream_id, daher 404 –
    // in jedem Fall kein 200). Zusätzlich direkt am Treiber prüfen: 401.
    let known_up = fake.jobs.lock().expect("lock").keys().next().cloned().unwrap_or_default();
    let wh_body = json!({"id": known_up, "status": "processing", "outputs": []}).to_string();
    let r = env.http.post(env.app.url("/v1/media/webhooks/kling")).header("webhook-id", "evt-1").header("webhook-timestamp", format!("{}", now() as i64)).header("webhook-signature", "v1,AAAA").body(wh_body.clone()).send().await.expect("wh");
    assert_ne!(r.status().as_u16(), 200, "falsche Signatur darf nicht angenommen werden");
    {
        use axum::http::HeaderMap as HM;
        let route_row = db::q1("SELECT r.*, p.extra_headers, p.type type, p.id provider_id FROM routes r JOIN providers p ON p.id=r.provider_id LIMIT 1", &[]).expect("route");
        let mut hdrs = HM::new();
        hdrs.insert("webhook-id", "evt-1".parse().expect("h"));
        hdrs.insert("webhook-timestamp", format!("{}", now() as i64).parse().expect("h"));
        hdrs.insert("webhook-signature", "v1,AAAA".parse().expect("h"));
        let drv = llmrouter::ext::genmedia::driver::driver_for("kling").expect("driver");
        let e = drv.parse_webhook(&route_row, &hdrs, wh_body.as_bytes()).expect_err("401");
        assert_eq!(e.status, 401);
    }
    // Budget erschöpft → 429, kein Job.
    clean();
    let fake2 = std::sync::Arc::new(KlgFake::default());
    let up2 = FakeUpstream::spawn(klg_router(fake2)).await;
    let pid2 = provider(&up2.base, "test-api-key", &json!({}));
    model_route("test/klg-video", "video", pid2, "kling-4.0", &caps_video("text-to-video/kling-4.0"), Some(json!({"amount": 5.0, "per": "request"})));
    let env2 = Env::with_limit("klg4@example.com", Some(0.01)).await;
    let (st, v) = jbody(env2.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "teuer"})).await).await;
    assert_eq!(st, 429, "{v}");
    assert!(db::q1("SELECT id FROM genmedia_jobs", &[]).is_none());
}

#[tokio::test]
async fn kling_webhook_valid_signature_applies() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = std::sync::Arc::new(KlgFake::default());
    let up = FakeUpstream::spawn(klg_router(fake.clone())).await;
    let secret = whsec_for_test();
    let pid = provider(&up.base, "test-api-key", &json!({"webhook_secret": secret.clone()}));
    model_route("test/klg-video", "video", pid, "kling-4.0", &caps_video("image-to-video/kling-4.0"), Some(json!({"amount": 0.235, "per": "second"})));
    // Öffentliche URL setzen, damit Webhooks angemeldet werden (sonst kein callback_url).
    db::set_setting("public_url", "http://127.0.0.1:9");
    let env = Env::new("klg-webhook@example.com").await;
    let (st, v) = jbody(env.post("/v1/media/generations", &json!({"model": "test/klg-video", "prompt": "Webhook Test", "params": {"duration": 5}})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    // Auf upstream_id warten.
    let mut up_id = String::new();
    for _ in 0..50 {
        if let Some(r) = db::q1("SELECT upstream_id FROM genmedia_jobs WHERE id=?", &[&id])
            && let Some(s) = r.opt_str("upstream_id").map(str::to_string)
            && !s.is_empty()
        {
            up_id = s;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    assert!(!up_id.is_empty(), "upstream_id fehlt");
    // Korrekt signierter Callback (Standard Webhooks: v1,base64(HMAC-SHA256(secret, "id.ts.body"))).
    let ts = format!("{}", now() as i64);
    let body = json!({"id": up_id, "status": "succeeded", "message": "", "outputs": [{"type": "video", "id": "vid1", "url": format!("{}/file/clip.mp4", up.base), "duration": "5"}], "billing": [{"charge_type": "cash", "currency": "USD", "amount": "1.25"}]}).to_string();
    let sig = {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as B64;
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        let raw = B64.decode(secret.trim_start_matches("whsec_")).expect("b64");
        let msg = format!("evt-wh-1.{ts}.{body}");
        let mut mac = Hmac::<Sha256>::new_from_slice(&raw).expect("hmac");
        mac.update(msg.as_bytes());
        format!("v1,{}", B64.encode(mac.finalize().into_bytes()))
    };
    let r = env.http.post(env.app.url("/v1/media/webhooks/kling")).header("webhook-id", "evt-wh-1").header("webhook-timestamp", &ts).header("webhook-signature", &sig).body(body).send().await.expect("wh");
    assert_eq!(r.status().as_u16(), 200, "gültige Signatur muss angenommen werden");
    let done = poll_until(&env, &id, &["completed"]).await;
    assert_eq!(done["status"], "completed", "{done}");
}
