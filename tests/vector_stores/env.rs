//! Gemeinsame Test-Umgebung: OpenAI-nativ + Azure + EU-OpenAI, Nutzer/Keys.
//! Übernimmt das Muster aus tests/fees/env.rs, zeigt auf den eigenen Fake.
#![allow(dead_code)]
use std::sync::atomic::{AtomicUsize, Ordering};

use llmrouter::db::{self, RowExt};
use serde_json::Value;
use llmrouter::{core, security};
use parking_lot::Mutex;


use crate::common::{FakeUpstream, TestApp};
use crate::fake;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static UP_BASE: Mutex<String> = Mutex::new(String::new());
static SEQ: AtomicUsize = AtomicUsize::new(0);

pub struct Env {
    pub app: TestApp,
    pub key: String,
    pub uid: i64,
    pub kid: i64,
    pub key2: String,
    pub uid2: i64,
    pub kid2: i64,
    pub base: String,
    _up: FakeUpstream,
    _g: tokio::sync::MutexGuard<'static, ()>,
}

fn now() -> f64 {
    core::now_ts()
}

fn provider(name: &str, ty: &str, base: &str, upstream_api: Option<&str>, geo: Option<&str>) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage,geo) VALUES(?,?,?,?,?,1,?,1,?)",
        &[&name, &format!("L-{name}").to_uppercase(), &ty, &base, &security::encrypt("sk-test"), &now(), &geo],
    );
    let _ = upstream_api;
    db::q1("SELECT id FROM providers WHERE name=?", &[&name]).map(|r| r.i64("id")).unwrap_or(0)
}

fn model(slug: &str, pid: i64, up: &str, pin: f64, pout: f64, max_out: i64, upstream_api: Option<&str>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => {
            let (author, name) = slug.rsplit_once('/').unwrap_or(("x", slug));
            db::ex(
                "INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)",
                &[&slug, &name, &author, &now()],
            )
        }
    };
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,max_output,enabled,upstream_api) VALUES(?,?,?,?,?,?,1,?)",
        &[&mid, &pid, &up, &pin, &pout, &max_out, &upstream_api],
    );
    mid
}

fn user_key(email: &str, key_name: &str) -> (i64, String, i64) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &now()],
        ),
    };
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &key_name, &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, raw, kid)
}

/// Frischer Nutzer mit eigenem Key (für Container-/Limit-Tests ohne Altlasten).
pub fn fresh_user(_e: &Env, tag: &str) -> (i64, String, i64) {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    user_key(&format!("vs-{tag}-{n}@example.org"), &format!("k-{tag}-{n}"))
}

/// Datei in der Router-DB anlegen (wie POST /v1/files, purpose user_data).
pub fn add_file(uid: i64, name: &str) -> String {
    let fid = format!("file_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
    db::ex(
        "INSERT INTO files(id,user_id,purpose,filename,bytes,content,created_at) VALUES(?,?,?,?,?,?,?)",
        &[&fid, &uid, &"user_data", &name, &10i64, &"aGVsbG8=", &now()],
    );
    fid
}

pub async fn env() -> Env {
    crate::common::init_env();
    let g = SERIAL.lock().await;
    core::reset_caches();
    core::set_now_override(None);
    llmrouter::proxy::models::invalidate();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    llmrouter::core::fees::clear_containers();
    // Stores früherer Tests gehören zu nicht mehr laufenden Fakes – schließen, damit der globale Abrechnungs-Job
    // (bill_once) in diesem Test nur die eigenen Stores sieht (Testreihenfolge ist beliebig).
    db::ex("UPDATE oai_vector_stores SET deleted_at=0, cleanup_pending=0 WHERE deleted_at IS NULL", &[]);
    fake::clear();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(fake::router()).await;
    *UP_BASE.lock() = up.base.clone();
    // OpenAI nativ: pname "openai" genügt für is_native (base_url ist der Fake).
    let oa = provider("openai", "openai", &format!("{}/oa/v1", up.base), None, None);
    // Zweite globale OpenAI-Route (Datenresidenz eu): gleicher Fake, Geo eu.
    let eu = provider("openai-eu", "openai", &format!("{}/oa/v1", up.base), None, Some("eu"));
    // Azure (OpenAI-v1-Dialekt): ohne Doku-Beleg für Vector Stores/Containers → 400.
    let az = provider("azure-vs", "azure", &format!("{}/az", up.base), None, None);
    model("openai/gpt-vs", oa, "gpt-vs-up", 8.0, 40.0, 8000, None);
    model("openai-eu/gpt-vs", eu, "gpt-vs-up", 8.0, 40.0, 8000, None);
    llmrouter::core::reset_caches();
    llmrouter::proxy::models::invalidate();
    model("azure/gpt-vs", az, "gpt-vs-up", 8.0, 40.0, 8000, Some("azure-openai"));
    let (uid, key, kid) = user_key("vs-main@example.org", "vs-main");
    let (uid2, key2, kid2) = user_key("vs-second@example.org", "vs-second");
    Env { app, key, uid, kid, key2, uid2, kid2, base: up.base.clone(), _up: up, _g: g }
}

impl Env {
    pub async fn req(&self, method: &str, path: &str, k: &str, body: Option<&Value>) -> reqwest::Response {
        let mut b = match method {
            "GET" => self.app.client.get(self.app.url(path)),
            "DELETE" => self.app.client.delete(self.app.url(path)),
            "POST" => self.app.client.post(self.app.url(path)),
            _ => self.app.client.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), self.app.url(path)),
        };
        b = b.header("Authorization", format!("Bearer {k}"));
        if let Some(v) = body {
            b = b.json(v);
        }
        b.send().await.expect("REQ")
    }

    pub async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        let r = self.req("POST", path, &self.key, Some(body)).await;
        let st = r.status().as_u16();
        (st, r.json().await.unwrap_or(Value::Null))
    }

    pub async fn post_k(&self, path: &str, body: &Value, k: &str) -> (u16, Value) {
        let r = self.req("POST", path, k, Some(body)).await;
        let st = r.status().as_u16();
        (st, r.json().await.unwrap_or(Value::Null))
    }

    pub async fn get_k(&self, path: &str, k: &str) -> (u16, Value) {
        let r = self.req("GET", path, k, None).await;
        let st = r.status().as_u16();
        (st, r.json().await.unwrap_or(Value::Null))
    }

    pub async fn del_k(&self, path: &str, k: &str) -> (u16, Value) {
        let r = self.req("DELETE", path, k, None).await;
        let st = r.status().as_u16();
        (st, r.json().await.unwrap_or(Value::Null))
    }
}

pub fn approx(a: f64, b: f64, tol: f64) -> bool {
    (a - b).abs() <= tol
}
