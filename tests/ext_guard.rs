//! Tests für ext::gw_guard, gw_guard_ui und gw_realtime (Port der Guard-/Moderation-/Realtime-Tests aus
//! tests/test_ext_gateway_extra.py). Fake-OpenAI und Fake-WebSocket-Upstream laufen auf 127.0.0.1.
mod common;
#[path = "ext_guard/checks.rs"]
mod checks;
#[path = "ext_guard/moderation.rs"]
mod moderation;
#[path = "ext_guard/pii.rs"]
mod pii;
#[path = "ext_guard/realtime.rs"]
mod realtime;
#[path = "ext_guard/ui.rs"]
mod ui;

use std::collections::HashMap;
use std::sync::Mutex as StdMutex;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post as route_post;
use common::{FakeUpstream, PW, TestApp};
use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::gw_guard::store;
use llmrouter::security;
use serde_json::{Value, json};

/// Tests teilen Datenbank und Caches → seriell ausführen.
pub static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Debug)]
pub struct Seen {
    pub headers: HashMap<String, String>,
    pub body: Value,
}

/// Aufgezeichnete Moderations-Requests am Fake-OpenAI.
pub static MOD: StdMutex<Vec<Seen>> = StdMutex::new(Vec::new());

pub fn mod_last() -> Seen {
    MOD.lock().unwrap().last().cloned().expect("kein Moderations-Request")
}

pub fn mod_len() -> usize {
    MOD.lock().unwrap().len()
}

/// Fake-OpenAI: /gwoa/v1/moderations (Key sk-gw-oa) und /gwbad/v1/moderations (immer 401).
fn fake_router() -> Router {
    Router::new()
        .route(
            "/gwoa/v1/moderations",
            route_post(|h: HeaderMap, b: Bytes| async move {
                let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                let hs = h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
                MOD.lock().unwrap().push(Seen { headers: hs, body: body.clone() });
                if h.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer sk-gw-oa") {
                    return (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": {"message": "bad key sk-gw-oa"}}))).into_response();
                }
                let inp = match &body["input"] {
                    Value::Array(a) => a.clone(),
                    x => vec![x.clone()],
                };
                let res: Vec<Value> = inp
                    .iter()
                    .map(|x| {
                        let t = x.as_str().map(String::from).unwrap_or_else(|| x["text"].as_str().unwrap_or("").to_string());
                        let bad = t.contains("BÖSE");
                        json!({"flagged": bad, "categories": {"violence": bad, "hate": false}, "category_scores": {"violence": if bad {0.9} else {0.01}}})
                    })
                    .collect();
                axum::Json(json!({"id": "modr-123", "model": body["model"], "results": res})).into_response()
            }),
        )
        .route(
            "/gwbad/v1/moderations",
            route_post(|| async {
                (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": {"message": "Incorrect API key provided: sk-xyz"}}))).into_response()
            }),
        )
}

pub const ADMIN: &str = "gwadmin@example.org";
pub const USER: &str = "gwuser@example.org";
pub const OTHER: &str = "gwother@example.org";

static KEYS: StdMutex<Vec<(String, i64, String)>> = StdMutex::new(Vec::new());

pub struct Env {
    pub app: TestApp,
    pub up: String,
    pub admin: i64,
    pub user: i64,
    pub other: i64,
    pub ukey: String,
    pub ukey_id: i64,
    pub akey: String,
    pub okey: String,
    _fake: FakeUpstream,
}

fn mkuser(email: &str, role: &str) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return r.i64("id");
    }
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &security::hash_password(PW), &role, &db::now()],
    )
}

/// Provider anlegen oder aktualisieren (ID bleibt stabil, damit Realtime-Modelle gültig bleiben).
pub fn mkprov(name: &str, base: &str, key: &str, owner: Option<i64>) -> i64 {
    let enc = security::encrypt(key);
    let hint = security::hint(key);
    if let Some(p) = db::q1("SELECT id FROM providers WHERE name=?", &[&name]) {
        let id = p.i64("id");
        db::ex(
            "UPDATE providers SET base_url=?, api_key_enc=?, key_hint=?, enabled=1, owner_user_id=?, type='openai' WHERE id=?",
            &[&base, &enc, &hint, &owner, &id],
        );
        return id;
    }
    db::ex(
        "INSERT INTO providers(name, label, type, base_url, api_key_enc, key_hint, enabled, owner_user_id, created_at) VALUES(?,?,?,?,?,?,1,?,?)",
        &[&name, &name.to_uppercase(), &"openai", &base, &enc, &hint, &owner, &db::now()],
    )
}

/// Neuer API-Key eines Nutzers → (id, Roh-Key).
pub fn mkkey(uid: i64, name: &str) -> (i64, String) {
    let raw = security::new_api_key();
    let id = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &name, &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    );
    (id, raw)
}

fn key_for(email: &str, uid: i64) -> (i64, String) {
    let mut ks = KEYS.lock().unwrap();
    if let Some((_, id, raw)) = ks.iter().find(|(e, _, _)| e == email) {
        return (*id, raw.clone());
    }
    let (id, raw) = mkkey(uid, "t");
    ks.push((email.to_string(), id, raw.clone()));
    (id, raw)
}

pub async fn setup() -> Env {
    let app = TestApp::spawn().await;
    let fake = FakeUpstream::spawn(fake_router()).await;
    let up = fake.base.clone();
    let admin = mkuser(ADMIN, "admin");
    let user = mkuser(USER, "user");
    let other = mkuser(OTHER, "user");
    mkprov("gw-openai", &format!("{up}/gwoa/v1"), "sk-gw-oa", None);
    mkprov("gw-bad", &format!("{up}/gwbad/v1"), "sk-gw-oa", None);
    mkprov("gw-privat", &format!("{up}/gwoa/v1"), "sk-gw-oa", Some(other));
    db::set_setting("gw_moderation_provider", "gw-openai");
    // S4: Host-Erkennung ist jetzt exakt per URL-Host – der Fake-OpenAI-Host wird als erlaubt eingetragen.
    llmrouter::ext::gw_guard::add_openai_host("127.0.0.1/gwoa/");
    let (ukey_id, ukey) = key_for(USER, user);
    let (_, akey) = key_for(ADMIN, admin);
    let (_, okey) = key_for(OTHER, other);
    store::invalidate();
    MOD.lock().unwrap().clear();
    Env { app, up, admin, user, other, ukey, ukey_id, akey, okey, _fake: fake }
}

/// Client mit signierter Session von `email` (kein Login-Formular nötig).
pub fn client_for(email: &str) -> reqwest::Client {
    let row = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE email=?", &[&email]).expect("Nutzer existiert");
    let tok = security::make_session(row.i64("id"), row.str("pw_hash"), row.i64("session_epoch"));
    let mut h = reqwest::header::HeaderMap::new();
    h.insert(reqwest::header::COOKIE, format!("{}={tok}", llmrouter::ui::COOKIE).parse().expect("Cookie-Header"));
    reqwest::Client::builder().default_headers(h).no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("client")
}

pub async fn get(app: &TestApp, c: &reqwest::Client, path: &str) -> (u16, String) {
    let r = c.get(app.url(path)).send().await.expect("GET");
    (r.status().as_u16(), r.text().await.unwrap_or_default())
}

/// POST-Formular → (Status, Location-Header).
pub async fn post(app: &TestApp, c: &reqwest::Client, path: &str, form: &[(&str, &str)]) -> (u16, String) {
    let r = c.post(app.url(path)).form(form).send().await.expect("POST");
    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    (r.status().as_u16(), loc)
}

pub fn u(id: i64) -> Row {
    db::q1("SELECT * FROM users WHERE id=?", &[&id]).expect("user")
}

pub fn k(id: i64) -> Row {
    db::q1("SELECT * FROM api_keys WHERE id=?", &[&id]).expect("key")
}

pub fn clear_guardrails() {
    db::ex("DELETE FROM guardrails", &[]);
    store::invalidate();
}

/// Keine Inline-Handler / Inline-Skripte im HTML.
pub fn no_inline(html: &str) {
    let on = regex::Regex::new(r"<[^>]+\son[a-z]+=").unwrap();
    assert!(!on.is_match(html), "Inline-Handler: {:?}", on.find(html).map(|m| m.as_str().to_string()));
    let sc = regex::Regex::new(r"<script\b[^>]*>").unwrap();
    for m in sc.find_iter(html) {
        let t = m.as_str();
        assert!(t.contains(" src=") || t.contains("type=\"application/json\""), "{t}");
    }
}
