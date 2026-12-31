//! Harness für Compute-Tests: DB + Nutzer/Key + Vorlage + App auf Zufallsport (wie `tests/common/mod.rs`).
#![allow(dead_code)]

use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::json;

use crate::common::{FakeUpstream, TestApp};

/// Alle Tests teilen eine Temp-DB und prozessweite Zustände → seriell.
/// Asynchrone Tests halten den tokio-Guard; synchrone zusätzlich den parking_lot-Guard.
/// Reihenfolge ist immer tokio → parking_lot, damit es keinen Deadlock gibt.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub static SERIAL_SYNC: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Async-Guard + Sync-Guard (Reihenfolge tokio → parking_lot). Rückgabe als Tupel halten.
pub async fn serial() -> (tokio::sync::MutexGuard<'static, ()>, parking_lot::MutexGuard<'static, ()>) {
    crate::common::init_env();
    let g = SERIAL.lock().await;
    let sync = SERIAL_SYNC.lock();
    allow_fakes();
    llmrouter::core::reset_caches();
    llmrouter::proxy::models::invalidate();
    (g, sync)
}

/// Nur der Sync-Guard (für synchrone Treiber-Tests, die keinen tokio-Guard nehmen können).
pub fn serial_sync_guard() -> parking_lot::MutexGuard<'static, ()> {
    crate::common::init_env();
    llmrouter::core::reset_caches();
    let sync = SERIAL_SYNC.lock();
    allow_fakes();
    sync
}

/// Die Treiber prüfen ihre Zieladresse. Jeder Test gibt die Fakes auf 127.0.0.1 selbst frei, sonst hinge er davon ab, welcher
/// Test zuerst läuft.
fn allow_fakes() {
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
}

/// Nutzer (exempt) + Roh-API-Key → (uid, key_id, raw). Idempotent je E-Mail (wie media_api-Fix).
pub fn user_key(email: &str, role: &str) -> (i64, i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &role, &db::now()],
        ),
    };
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    );
    (uid, kid, raw)
}

/// Leere Tabellen (Test startet sauber; Nutzer bleiben, werden wiederverwendet).
pub fn clean() {
    crate::common::init_env();
    for t in ["usage", "compute_sessions", "compute_templates", "compute_orphans", "cost_checks", "videos", "routes", "models", "providers", "audit"] {
        let _ = db::try_ex(&format!("DELETE FROM {t}"), &[]);
    }
    for p in ["runpod", "vast", "lambda", "modal", "cloudrun"] {
        db::set_setting(&format!("compute_{p}_base"), "");
        db::set_setting(&format!("compute_{p}_api_key_enc"), "");
    }
    crate::fakes::reset_flags();
    llmrouter::core::reset_caches();
    llmrouter::proxy::models::invalidate();
}

/// Vorlage in der DB anlegen und ihre ID zurückgeben.
pub fn make_template(
    provider: &str,
    gpu: &str,
    image: &str,
    max_price: f64,
    max_seconds: i64,
    extra: &str,
) -> i64 {
    make_template_inner(provider, gpu, image, max_price, max_seconds, extra, "global", 0, "")
}

#[allow(clippy::too_many_arguments)]
pub fn make_template_geo(
    provider: &str,
    gpu: &str,
    image: &str,
    max_price: f64,
    max_seconds: i64,
    extra: &str,
    geo: &str,
    zdr: i64,
    model: &str,
) -> i64 {
    make_template_inner(provider, gpu, image, max_price, max_seconds, extra, geo, zdr, model)
}

#[allow(clippy::too_many_arguments)]
fn make_template_inner(
    provider: &str,
    gpu: &str,
    image: &str,
    max_price: f64,
    max_seconds: i64,
    extra: &str,
    geo: &str,
    zdr: i64,
    model: &str,
) -> i64 {
    let now = db::now();
    let name = format!("tpl-{}-{}-{}", provider, gpu.replace([' ', '/'], "-"), db::now() as i64);
    db::ex(
        "INSERT INTO compute_templates(name, label, provider, gpu, image, command, environment, ports, disk_gb, health_path, max_price_per_hour, max_seconds, idle_seconds, region, geo, zdr, model, extra, allowed_user_ids, allowed_team_ids, created_at, updated_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &name,
            &"Testvorlage",
            &provider,
            &gpu,
            &image,
            &"",
            &"{}",
            &"[8000]",
            &20.0f64,
            &"/health",
            &max_price,
            &max_seconds,
            &0i64,
            &"",
            &geo,
            &zdr,
            &model,
            &extra,
            &"[]",
            &"[]",
            &now,
            &now,
        ],
    )
}

pub fn set_provider(base: &str, provider: &str) {
    db::set_setting(&format!("compute_{provider}_base"), base);
    db::set_setting(&format!("compute_{provider}_api_key_enc"), &security::encrypt("test-token"));
}

pub fn usage_count(model: &str) -> i64 {
    db::q1("SELECT COUNT(*) n FROM usage WHERE model=?", &[&model]).map(|r| r.i64("n")).unwrap_or(0)
}

pub fn usage_sum(model: &str) -> f64 {
    db::q1("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE model=?", &[&model]).map(|r| r.f64("c")).unwrap_or(0.0)
}

pub struct Env {
    pub app: TestApp,
    pub http: reqwest::Client,
    pub key: String,
    pub uid: i64,
    pub kid: i64,
}

impl Env {
    pub async fn new(email: &str) -> Env {
        crate::common::init_env();
        let app = TestApp::spawn().await;
        let (uid, kid, key) = user_key(email, "user");
        Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key, uid, kid }
    }
    pub async fn post(&self, path: &str, body: &serde_json::Value) -> reqwest::Response {
        self.http.post(self.app.url(path)).bearer_auth(&self.key).json(body).send().await.expect("POST")
    }
    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.http.get(self.app.url(path)).bearer_auth(&self.key).send().await.expect("GET")
    }
    pub fn j(v: serde_json::Value) -> serde_json::Value {
        json!(v)
    }
}

/// Router mit eigenem State sind bereits per `with_state` gebunden → Router<()>.
pub async fn spawn_fake(router: axum::Router) -> FakeUpstream {
    FakeUpstream::spawn(router).await
}

pub fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

// Damit `crate::fakes` in clean() erreichbar ist (Modulbaum: tests/compute.rs → crate::fakes), kein Re-Export nötig.
