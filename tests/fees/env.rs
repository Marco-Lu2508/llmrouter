//! Gemeinsame Test-Umgebung: OpenAI-nativ + Anthropic-nativ + Nicht-nativ (hx), Nutzer/Keys.
#![allow(dead_code)]
use std::sync::atomic::{AtomicUsize, Ordering};

use llmrouter::db::{self, Row, RowExt};
use llmrouter::{core, security};
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fake;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static UP_BASE: Mutex<String> = Mutex::new(String::new());
static SEQ: AtomicUsize = AtomicUsize::new(0);

pub struct Env {
    pub app: TestApp,
    pub key: String,
    pub uid: i64,
    pub uid2: i64,
    pub key2: String,
    pub oai_key: String,
    _up: FakeUpstream,
    _g: tokio::sync::MutexGuard<'static, ()>,
}

fn now() -> f64 { core::now_ts() }

fn provider(name: &str, ty: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
        &[&name, &name.to_uppercase(), &ty, &base, &security::encrypt("sk-test"), &now()],
    )
}

fn model(slug: &str, pid: i64, up: &str, pin: f64, pout: f64, max_out: i64) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => {
            let (author, name) = slug.rsplit_once('/').unwrap_or(("x", slug));
            db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)",
                &[&slug, &name, &author, &now()])
        }
    };
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,max_output,enabled) VALUES(?,?,?,?,?,?,1)",
        &[&mid, &pid, &up, &pin, &pout, &max_out]);
    mid
}

fn user_key(email: &str, key_name: &str) -> (i64, String, i64) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex("INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &now()]),
    };
    let raw = security::new_api_key();
    let kid = db::ex("INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &key_name, &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()]);
    (uid, raw, kid)
}

/// Frischer Nutzer mit eigenem Key (für Container-/Limit-Tests ohne Altlasten).
pub fn fresh_user(_e: &Env, tag: &str) -> (i64, String, i64) {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    user_key(&format!("{}-{n}@example.org", tag), &format!("k-{tag}-{n}"))
}

pub async fn env() -> Env {
    crate::common::init_env();
    let g = SERIAL.lock().await;
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    fake::clear();
    *fake::AN_USAGE.lock() = Value::Null;
    *fake::AN_CONTENT.lock() = Value::Null;
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(fake::router()).await;
    *UP_BASE.lock() = up.base.clone();
    // OpenAI nativ: pname "openai" genügt für is_native (base_url ist der Fake).
    let oa = provider("openai", "openai", &format!("{}/oa/v1", up.base));
    // Anthropic nativ (direkt): pname "anthropic", Basis …/an/v1 (/messages beim Fake).
    let an = provider("anthropic", "anthropic", &format!("{}/an/v1", up.base));
    // Anthropic-Route mit Abbruch-Stream (gleiche Preise).
    let an_abort = provider("anthropic-abort", "anthropic", &format!("{}/an-abort/v1", up.base));
    // Nicht-nativ (hx): OpenAI-kompatibler Anbieter ohne Responses-nativ.
    let hx = provider("fees-hx", "openai", &format!("{}/oa/v1", up.base));
    model("openai/gpt-6.3-astra", oa, "gpt-6.3-astra", 8.0, 40.0, 8000);
    model("openai/gpt-ctrl", oa, "gpt-ctrl", 8.0, 40.0, 8000);
    model("anthropic/claude-opus-5-5", an, "claude-opus-5-5", 5.0, 25.0, 32000);
    model("anthropic/claude-abort", an_abort, "claude-opus-5-5", 5.0, 25.0, 32000);
    model("hx/fees-model", hx, "oa-up", 8.0, 40.0, 8000);
    let (uid, key, _) = user_key("fees@example.org", "fees-main");
    let (uid2, key2, _) = user_key("fees2@example.org", "fees-second");
    Env { app, key: key.clone(), uid, uid2, key2, oai_key: key, _up: up, _g: g }
}

impl Env {
    pub async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.app.client.post(self.app.url(path))
            .header("Authorization", format!("Bearer {}", self.key)).json(body).send().await.expect("POST")
    }
    pub async fn post_k(&self, path: &str, body: &Value, k: &str) -> reqwest::Response {
        self.app.client.post(self.app.url(path))
            .header("Authorization", format!("Bearer {k}")).json(body).send().await.expect("POST")
    }
    pub async fn get_k(&self, path: &str, k: &str) -> reqwest::Response {
        self.app.client.get(self.app.url(path)).header("Authorization", format!("Bearer {k}")).send().await.expect("GET")
    }
    pub async fn post_an(&self, body: &Value) -> reqwest::Response {
        self.post_an_k(body, &self.key).await
    }
    pub async fn post_an_k(&self, body: &Value, k: &str) -> reqwest::Response {
        self.post_an_beta(body, k, None).await
    }
    pub async fn post_an_beta(&self, body: &Value, k: &str, beta: Option<&str>) -> reqwest::Response {
        let mut b = self.app.client.post(self.app.url("/v1/messages"))
            .header("x-api-key", k).header("anthropic-version", "2023-06-01");
        if let Some(beta) = beta { b = b.header("anthropic-beta", beta); }
        b.json(body).send().await.expect("POST an")
    }
    pub async fn post_an_stream(&self, body: &Value) -> reqwest::Response {
        self.post_an(body).await
    }
}

pub fn usage_of(gen_id: &str) -> Row {
    db::q1("SELECT * FROM usage WHERE gen_id=? ORDER BY id DESC LIMIT 1", &[&gen_id]).expect("usage-Zeile")
}

pub fn approx(a: f64, b: f64, tol: f64) -> bool { (a - b).abs() <= tol }

pub fn msg_block(text: &str) -> Value {
    json!({"id": "msg_1", "type": "message", "status": "completed", "role": "assistant",
        "content": [{"type": "output_text", "text": text, "annotations": []}]})
}

pub fn base_an() -> Value {
    json!({"model": "anthropic/claude-opus-5-5", "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}]})
}
