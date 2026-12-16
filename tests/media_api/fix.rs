//! Fixtures für die End-to-End-Tests: App + Fake-Anbieter auf 127.0.0.1, Nutzer/Key, Provider/Modell/Route mit Medien-Preisliste.
#![allow(dead_code)]
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp, init_env};

/// Alle Tests teilen eine Temp-DB und prozessweite Zustände → seriell.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn now() -> f64 {
    llmrouter::core::now_ts()
}

/// Leere Tabellen (jeder Test startet sauber).
pub fn clean() {
    init_env();
    for t in ["usage", "cost_checks", "videos", "routes", "models", "providers", "audit"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    llmrouter::core::reset_caches();
}

pub fn provider(name: &str, label: &str, ty: &str, base: &str, key: &str, fee: Option<f64>) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,fee_pct,batch_api,batch_factor) VALUES(?,?,?,?,?,1,?,?,'local',1)",
        &[&name, &label, &ty, &base, &security::encrypt(key), &now(), &fee],
    )
}

pub fn model(slug: &str, kind: &str) -> i64 {
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,'text,image')",
        &[&slug, &slug, &slug.split('/').next().unwrap_or(""), &now(), &kind],
    )
}

/// Medien-Route mit Preisliste (`media_pricing` als JSON).
pub fn mroute(mid: i64, pid: i64, up: &str, mp: &Value) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,media_pricing) VALUES(?,?,?,0,0,1,?)",
        &[&mid, &pid, &up, &llmrouter::media_direct::dumps_sorted(mp)],
    )
}

/// Nutzer (exempt) + Roh-API-Key → (uid, key_id, raw).
pub fn user_key(email: &str, role: &str) -> (i64, i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &role, &now()],
        ),
    };
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, kid, raw)
}

pub struct Env {
    pub app: TestApp,
    pub http: reqwest::Client,
    pub key: String,
    pub uid: i64,
}

impl Env {
    pub async fn new(email: &str) -> Env {
        let app = TestApp::spawn().await;
        let (uid, _kid, key) = user_key(email, "user");
        Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key, uid }
    }

    pub async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.http.post(self.app.url(path)).bearer_auth(&self.key).json(body).send().await.expect("POST")
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.http.get(self.app.url(path)).bearer_auth(&self.key).send().await.expect("GET")
    }

    pub async fn post_multipart(&self, path: &str, form: reqwest::multipart::Form) -> reqwest::Response {
        self.http.post(self.app.url(path)).bearer_auth(&self.key).multipart(form).send().await.expect("POST")
    }
}

/// Letzte usage-Zeile zu einer gen_id.
pub fn usage_of(gen_id: &str) -> db::Row {
    db::q1("SELECT * FROM usage WHERE gen_id=?", &[&gen_id]).expect("usage-Zeile")
}

pub fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

/// WAV, 16 kHz 16 Bit mono, `secs` Sekunden Stille (wie `struct.pack` im Python-Test).
pub fn wav(secs: f64) -> Vec<u8> {
    let n = (32000.0 * secs) as u32;
    let mut w = b"RIFF".to_vec();
    w.extend((36 + n).to_le_bytes());
    w.extend(b"WAVEfmt ");
    w.extend(16u32.to_le_bytes());
    w.extend(1u16.to_le_bytes());
    w.extend(1u16.to_le_bytes());
    w.extend(16000u32.to_le_bytes());
    w.extend(32000u32.to_le_bytes());
    w.extend(2u16.to_le_bytes());
    w.extend(16u16.to_le_bytes());
    w.extend(b"data");
    w.extend(n.to_le_bytes());
    w.extend(vec![0u8; n as usize]);
    w
}

pub async fn spawn(router: axum::Router) -> FakeUpstream {
    FakeUpstream::spawn(router).await
}

pub fn j(v: Value) -> Value {
    json!(v)
}
