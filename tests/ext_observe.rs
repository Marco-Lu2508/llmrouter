//! Tests für ext::observe (Port von tests/test_ext_observe.py). Fake-Ziele laufen auf 127.0.0.1, keine echten Netz-Calls.
mod common;
#[path = "ext_observe/more.rs"]
mod more;
#[path = "ext_observe/rest.rs"]
mod rest;

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex as StdMutex;

use axum::Router;
use axum::body::Bytes;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::post;
use common::{FakeUpstream, PW, TestApp};
use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::observe::{agg, config, prom, queue};
use llmrouter::{core, security};
use serde_json::{Map, Value, json};

pub const ADMIN: &str = "obs-admin@example.org";
pub const USER: &str = "obs-user@example.org";

/// Tests teilen Datenbank und Export-Zustand → seriell ausführen.
pub static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Debug)]
pub struct Rec {
    pub path: String,
    pub headers: HashMap<String, String>,
    pub raw: Vec<u8>,
    pub json: Value,
}

/// Aufgezeichnete Anfragen je Fake-Endpunkt.
pub static OBS: StdMutex<Option<HashMap<&'static str, Vec<Rec>>>> = StdMutex::new(None);
pub static FLAKY: StdMutex<u32> = StdMutex::new(0);

pub fn obs_clear() {
    let mut g = OBS.lock().unwrap();
    *g = Some(HashMap::new());
    *FLAKY.lock().unwrap() = 0;
}

pub fn obs_get(name: &str) -> Vec<Rec> {
    OBS.lock().unwrap().as_ref().and_then(|m| m.get(name).cloned()).unwrap_or_default()
}

fn record(name: &'static str, path: &str, headers: &HeaderMap, body: &Bytes) {
    let hs = headers.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let rec = Rec { path: path.to_string(), headers: hs, raw: body.to_vec(), json: serde_json::from_slice(body).unwrap_or(Value::Null) };
    OBS.lock().unwrap().get_or_insert_with(HashMap::new).entry(name).or_default().push(rec);
}

/// Fake-Anbieter: Webhook, Langfuse (OTel + Legacy), OTLP, fehlerhafte und wackelige Endpunkte.
pub fn fake_router() -> Router {
    Router::new()
        .route("/obs/hook", post(|h: HeaderMap, b: Bytes| async move {
            record("hook", "/obs/hook", &h, &b);
            axum::Json(json!({"ok": true})).into_response()
        }))
        .route("/obs/flaky", post(|h: HeaderMap, b: Bytes| async move {
            let n = {
                let mut f = FLAKY.lock().unwrap();
                *f += 1;
                *f
            };
            if n <= 2 {
                return (axum::http::StatusCode::SERVICE_UNAVAILABLE, axum::Json(json!({"error": "später"}))).into_response();
            }
            record("hook", "/obs/flaky", &h, &b);
            axum::Json(json!({"ok": true})).into_response()
        }))
        .route("/obs/bad", post(|h: HeaderMap, b: Bytes| async move {
            record("bad", "/obs/bad", &h, &b);
            (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"error": "kaputt"}))).into_response()
        }))
        .route("/obs/lf/api/public/otel/v1/traces", post(|h: HeaderMap, b: Bytes| async move {
            record("lf", "/obs/lf/api/public/otel/v1/traces", &h, &b);
            axum::Json(json!({})).into_response()
        }))
        .route("/obs/lf/api/public/ingestion", post(|h: HeaderMap, b: Bytes| async move {
            record("lf_legacy", "/obs/lf/api/public/ingestion", &h, &b);
            let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            let batch = v["batch"].as_array().cloned().unwrap_or_default();
            let mut ok = Vec::new();
            let mut errs = Vec::new();
            for e in &batch {
                let bad = e["type"] == "generation-create" && e["body"]["model"] == "reject-me";
                if bad {
                    errs.push(json!({"id": e["id"], "status": 400, "message": "invalid model"}));
                } else {
                    ok.push(json!({"id": e["id"], "status": 201}));
                }
            }
            (axum::http::StatusCode::MULTI_STATUS, axum::Json(json!({"successes": ok, "errors": errs}))).into_response()
        }))
        .route("/obs/otel/v1/traces", post(|h: HeaderMap, b: Bytes| async move {
            record("otel", "/obs/otel/v1/traces", &h, &b);
            axum::Json(json!({})).into_response()
        }))
}

/// Test-Umgebung: App, Fake-Anbieter, Admin-Konto, Export-Client registriert, Zustand zurückgesetzt.
pub struct Env {
    pub app: TestApp,
    pub up: String,
    _fake: FakeUpstream,
}

pub async fn setup() -> Env {
    // Die Fake-Ziele laufen auf 127.0.0.1
    unsafe { std::env::set_var("LR_FETCH_ALLOW_HOSTS", "127.0.0.1") };
    let app = TestApp::spawn().await;
    // Hinweis: /login ist im Port noch nicht portiert (pages.rs = W6-Stub) → Session direkt signieren.
    let fake = FakeUpstream::spawn(fake_router()).await;
    let up = fake.base.clone();
    queue::set_client(app.state.client.clone());
    for (email, role) in [(ADMIN, "admin"), (USER, "user")] {
        db::ex(
            "INSERT OR IGNORE INTO users(email, pw_hash, role, active, created_at) VALUES(?,?,?,1,?)",
            &[&email, &security::hash_password(PW), &role, &db::now()],
        );
    }
    *queue::BACKOFF_BASE_MS.lock() = 10.0;
    *queue::QUEUE_MAX.lock() = queue::QUEUE_MAX_DEFAULT;
    *queue::WAKE.lock() = true;
    queue::reset_stats();
    agg::reset_frozen();
    for k in ["obs_webhook_on", "obs_langfuse_on", "obs_otel_on"] {
        db::set_setting(k, "0");
    }
    db::set_setting("metrics_token", "");
    config::invalidate();
    prom::clear_cache();
    obs_clear();
    let mut env = Env { app, up, _fake: fake };
    login(&mut env.app, ADMIN);
    env
}

/// Session für `email` direkt signieren (wie ui::current sie erwartet) und als Cookie an den Client hängen.
pub fn login(app: &mut TestApp, email: &str) {
    let row = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE email=?", &[&email]).expect("Nutzer existiert");
    let tok = security::make_session(row.i64("id"), row.str("pw_hash"), row.i64("session_epoch"));
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(reqwest::header::COOKIE, format!("{}={tok}", llmrouter::ui::COOKIE).parse().expect("Cookie-Header"));
    app.client = reqwest::Client::builder()
        .default_headers(h)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
}

pub async fn page(app: &TestApp) -> String {
    let r = app.get("/admin/observability").await;
    assert_eq!(r.status().as_u16(), 200, "admin page");
    r.text().await.unwrap_or_default()
}

pub async fn save(app: &TestApp, target: &str, data: &[(&str, &str)]) -> reqwest::Response {
    let html = page(app).await;
    let tok = TestApp::csrf_of(&html).unwrap_or_default();
    let mut form: Vec<(&str, &str)> = vec![("csrf", tok.as_str())];
    form.extend_from_slice(data);
    app.post_form(&format!("/admin/observability/target/{target}"), &form).await
}

pub async fn flush() -> Value {
    queue::flush(30.0).await
}

pub fn uid(email: &str) -> i64 {
    db::q1("SELECT id FROM users WHERE email=?", &[&email]).map(|r| r.i64("id")).unwrap_or(0)
}

/// Eine usage-Zeile über core::record_usage schreiben (Standardwerte wie im Python-Test).
pub fn usage(model: &str, provider: &str, extra: &[(&str, Value)]) -> Row {
    let mut kw: Row = Map::new();
    for (k, v) in [
        ("user_id", json!(uid(ADMIN))),
        ("key_id", Value::Null),
        ("model", json!(model)),
        ("provider", json!(provider)),
        ("upstream_model", json!(format!("up-{}", model.rsplit('/').next().unwrap_or("")))),
        ("api_format", json!("openai>openai")),
        ("prompt_tokens", json!(1000)),
        ("completion_tokens", json!(200)),
        ("cached_tokens", json!(600)),
        ("cache_write_tokens", json!(100)),
        ("reasoning_tokens", json!(50)),
        ("cost", json!(0.0123)),
        ("status", json!(200)),
        ("latency_ms", json!(1500)),
        ("ttft_ms", json!(300)),
        ("gen_ms", json!(1200)),
        ("tps", json!(40.0)),
        ("stream", json!(1)),
        ("finish_reason", json!("stop")),
        ("app_name", json!("ObsTest")),
        ("route_why", json!("price")),
        ("route_note", json!("günstigster")),
        ("service_tier", json!("standard")),
        ("gen_id", json!(format!("gen-obs-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()))),
    ] {
        kw.insert(k.into(), v);
    }
    for (k, v) in extra {
        kw.insert((*k).into(), v.clone());
    }
    let id = core::record_usage(kw);
    db::q1("SELECT * FROM usage WHERE id=?", &[&id]).expect("usage row")
}

/// Vorwärts-Test für Zähler: Prometheus-Textzeilen → (Name, Labels, Wert) + TYPE-Map.
pub struct Prom {
    pub samples: Vec<(String, BTreeMap<String, String>, f64)>,
    pub types: HashMap<String, String>,
}

pub fn parse_prom(text: &str) -> Prom {
    assert!(text.ends_with('\n'));
    let mut samples = Vec::new();
    let mut types = HashMap::new();
    for ln in text.lines() {
        if ln.is_empty() || ln.starts_with("# HELP ") {
            continue;
        }
        if let Some(rest) = ln.strip_prefix("# TYPE ") {
            let mut it = rest.splitn(2, ' ');
            let name = it.next().unwrap().to_string();
            let typ = it.next().unwrap().to_string();
            assert!(["counter", "gauge", "histogram", "summary", "untyped"].contains(&typ.as_str()));
            assert!(!types.contains_key(&name), "doppelter TYPE {name}");
            types.insert(name, typ);
            continue;
        }
        let (head, val) = ln.rsplit_once(' ').expect("Zeile mit Wert");
        let (name, labels) = match head.find('{') {
            Some(i) => {
                let body = &head[i + 1..head.len() - 1];
                (head[..i].to_string(), parse_labels(body))
            }
            None => (head.to_string(), BTreeMap::new()),
        };
        let v: f64 = match val {
            "NaN" => f64::NAN,
            "+Inf" => f64::INFINITY,
            "-Inf" => f64::NEG_INFINITY,
            other => other.parse().unwrap_or_else(|_| panic!("ungültiger Wert: {ln}")),
        };
        samples.push((name, labels, v));
    }
    Prom { samples, types }
}

fn parse_labels(body: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut rest = body;
    while !rest.is_empty() {
        let eq = rest.find("=\"").expect("label");
        let key = rest[..eq].to_string();
        let mut val = String::new();
        let mut chars = rest[eq + 2..].char_indices();
        let mut end = 0;
        while let Some((i, c)) = chars.next() {
            if c == '\\' {
                if let Some((_, n)) = chars.next() {
                    val.push(if n == 'n' { '\n' } else { n });
                }
            } else if c == '"' {
                end = i;
                break;
            } else {
                val.push(c);
            }
        }
        out.insert(key, val);
        rest = &rest[eq + 2 + end + 1..];
        rest = rest.strip_prefix(',').unwrap_or(rest);
    }
    out
}

pub fn val(p: &Prom, name: &str, lb: &[(&str, &str)]) -> f64 {
    p.samples
        .iter()
        .filter(|(n, labels, _)| n == name && lb.iter().all(|(k, v)| labels.get(*k).map(String::as_str) == Some(*v)))
        .map(|(_, _, v)| *v)
        .sum()
}

pub async fn new_token(app: &TestApp) -> String {
    let html = page(app).await;
    let tok = TestApp::csrf_of(&html).unwrap_or_default();
    let r = app.post_form("/admin/observability/token", &[("csrf", tok.as_str()), ("action", "new")]).await;
    assert_eq!(r.status().as_u16(), 200);
    let body = r.text().await.unwrap_or_default();
    let key = "<code id=\"obs-token\">";
    let i = body.find(key).expect("token im HTML") + key.len();
    let t = body[i..].split('<').next().unwrap().to_string();
    assert!(t.starts_with("lrm_"));
    t
}

pub async fn metrics(app: &TestApp, tok: &str) -> Prom {
    prom::clear_cache();
    let r = app.client.get(app.url("/metrics")).header("authorization", format!("Bearer {tok}")).send().await.expect("GET /metrics");
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/plain; version=0.0.4"));
    parse_prom(&r.text().await.unwrap())
}

#[allow(dead_code)]
pub fn json_of(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

#[tokio::test]
async fn test_metrics_auth() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    assert_eq!(app.get("/metrics").await.status().as_u16(), 404);
    let r = app.post_form("/admin/observability/token", &[("csrf", "falsch"), ("action", "new")]).await;
    assert_eq!(r.status().as_u16(), 403);
    let tok = new_token(app).await;
    let stored = db::get_setting("metrics_token");
    assert!(stored.starts_with("sha256:") && !stored.contains(&tok));
    assert_eq!(app.get("/metrics").await.status().as_u16(), 401);
    let bad = app.client.get(app.url("/metrics")).header("authorization", "Bearer falsch").send().await.unwrap();
    assert_eq!(bad.status().as_u16(), 401);
    let ok = app.client.get(app.url("/metrics")).header("authorization", format!("Bearer {tok}")).send().await.unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    // Rotieren: alter Token ungültig
    let tok2 = new_token(app).await;
    assert_ne!(tok2, tok);
    let old = app.client.get(app.url("/metrics")).header("authorization", format!("Bearer {tok}")).send().await.unwrap();
    assert_eq!(old.status().as_u16(), 401);
    let html = page(app).await;
    assert!(!html.contains(&tok2) && html.contains(&tok2[tok2.len() - 4..]));
    // Löschen → deaktiviert
    let csrf = TestApp::csrf_of(&html).unwrap_or_default();
    app.post_form("/admin/observability/token", &[("csrf", csrf.as_str()), ("action", "delete")]).await;
    let gone = app.client.get(app.url("/metrics")).header("authorization", format!("Bearer {tok2}")).send().await.unwrap();
    assert_eq!(gone.status().as_u16(), 404);
}
