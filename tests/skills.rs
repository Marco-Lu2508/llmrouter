//! Tests für `src/ext/skills/` (Registry, Prompt-Compiler, Entwurf-Prüfung-Endfassung).
//!
//! Anbieter sind zustandsbehaftete Fakes (`common::FakeUpstream`): Chat-Fake
//! kennt nur seine eigenen Antworten (Markierungen im Prompt steuern
//! bestanden/abgelehnt), Medien-Fake (Higgsfield-Formen) kennt nur selbst
//! vergebene IDs. Keine echten Aufrufe. Geprüft: Erfolg, Ablehnung,
//! Anbieter-Fehler, Abbruch, fremder Nutzer, Budget, Neustart (DB-Zustand).
mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use serde_json::{Value, json};

use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::genmedia::caps::Caps;
use llmrouter::security;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static GEN_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

fn gen_dir() -> std::path::PathBuf {
    GEN_DIR
        .get_or_init(|| {
            let d = tempfile::Builder::new().prefix("lr-sk-\u{2d}").tempdir().expect("tempdir").keep();
            // SAFETY: einmalig, bevor Tests parallel laufen (serialisiert über SERIAL).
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
    for t in ["skill_pipelines", "skills", "skill_versions", "genmedia_outputs", "genmedia_webhook_events", "genmedia_jobs", "usage", "cost_checks", "videos", "routes", "audit", "ephemeral_keys", "team_members"] {
        let _ = db::q(&format!("SELECT name FROM sqlite_master WHERE type='table' AND name='{t}'"), &[]);
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    db::ex("DELETE FROM teams", &[]);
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

fn user_key(email: &str, role: &str) -> (i64, i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex("INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)", &[&email, &security::hash_password("geheim1234"), &role, &db::now()]),
    };
    let raw = security::new_api_key();
    let kid = db::ex("INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)", &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()]);
    (uid, kid, raw)
}

/// 68-Byte-PNG (1x1) — der Medien-Fake liefert genau diese Bytes als Ergebnis;
/// der Vision-Fake vergleicht sie Byte für Byte mit dem, was er bekommt.
fn fake_png() -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=").expect("png")
}

/// Chat-Log des Vision-Fakes: empfangene Bild-Bytes (dekodiert), Headers, Texte.
#[derive(Default)]
struct ChatLog {
    images: Mutex<Vec<Vec<u8>>>,
    headers: Mutex<Vec<(String, String)>>,
    texts: Mutex<Vec<String>>,
}

/// Chat-Fake: Planner liefert Prompt-Text; Prüfer (Vision) bekommt echte
/// `data:`-Bildteile und antwortet erst „bestanden“, wenn die Bytes dem
/// Fake-PNG entsprechen und die Checkliste keinen Fehlermarkierer enthält.
/// `__garbage__` im Checklisten-Text → kein JSON. `__fail__` → abgelehnt.
fn chat_router(log: Arc<ChatLog>) -> Router {
    Router::new().fallback(move |req: Request| {
        let log = log.clone();
        async move {
            let (parts, body) = req.into_parts();
            let hdr = |k: &str| parts.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            log.headers.lock().expect("lock").push((hdr("x-lr-tags"), hdr("x-lr-project")));
            log.headers.lock().expect("lock").push((hdr("x-lr-geo"), hdr("host")));
            let raw = axum::body::to_bytes(body, 4_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let mut texts: Vec<String> = Vec::new();
            let mut images: Vec<Vec<u8>> = Vec::new();
            if let Some(arr) = v.get("messages").and_then(Value::as_array) {
                for m in arr {
                    match m.get("content") {
                        Some(Value::String(s)) => texts.push(s.clone()),
                        Some(Value::Array(parts)) => {
                            for part in parts {
                                if let Some(t) = part.get("text").and_then(Value::as_str) {
                                    texts.push(t.to_string());
                                }
                                if let Some(url) = part.get("image_url").and_then(|iu| iu.get("url")).and_then(Value::as_str) {
                                    if let Some(b64) = url.strip_prefix("data:image/png;base64,") {
                                        use base64::Engine;
                                        if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(b64) {
                                            images.push(b);
                                        }
                                    } else {
                                        texts.push(format!("IMAGE_URL:{url}"));
                                    }
                                }
                                if let Some(url) = part.get("video_url").and_then(|vu| vu.get("url")).and_then(Value::as_str) {
                                    texts.push(format!("VIDEO_URL:{url}"));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let joined = texts.join("\n");
            if !images.is_empty() {
                let mut g = log.images.lock().expect("lock");
                for im in &images {
                    g.push(im.clone());
                }
            }
            log.texts.lock().expect("lock").push(joined.clone());
            let is_checker = joined.contains("strenger Prüfer") || joined.contains("Prüfe das Ergebnis");
            if is_checker && joined.contains("__down__") {
                return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": {"message": "kaputt"}}))).into_response();
            }
            if is_checker && joined.contains("__slow__") {
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            }
            let content = if joined.contains("__garbage__") {
                "Das ist kein JSON, leider.".to_string()
            } else if is_checker {
                let want = fake_png();
                // „fakevideo“ ist der Inhalt, den der Medien-Fake als Video ausliefert.
                let got_ok = images.contains(&want) || joined.contains("VIDEO_URL:data:video/mp4;base64,ZmFrZXZpZGVv");
                if joined.contains("Prüfpunkt-Fehler") {
                    "{\"passed\": false, \"defects\": [\"Mangel\"], \"hint\": \"Besser machen\"}".to_string()
                } else if got_ok {
                    "{\"passed\": true, \"defects\": [], \"hint\": \"\"}".to_string()
                } else {
                    // Kein echtes Bild gesehen -> ablehnen (der Test würde sonst
                    // auch ohne echte Vision-Bilder grün laufen).
                    "{\"passed\": false, \"defects\": [\"Kein echtes Bild erhalten\"], \"hint\": \"Bild als data-Teil senden\"}".to_string()
                }
            } else {
                "ein roter Fuchs im Schnee, Kamera schwenkt langsam".to_string()
            };
            axum::Json(json!({
                "id": "chatcmpl-fake-1", "object": "chat.completion", "model": "up",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}
            }))
            .into_response()
        }
    })
}

fn chat_model(slug: &str, up_base: &str, pid_out: &mut i64) -> i64 {
    let now = db::now();
    let pid = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,fee_pct) VALUES(?,?,?,?,?,1,?,'0')", &[&slug, &slug, &"openai", &format!("{up_base}/v1"), &security::encrypt("test-token"), &now]);
    *pid_out = pid;
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at,input_modalities,output_modalities) VALUES(?,?,?,1,?,?,?)", &[&slug, &slug, &"t", &now, &"text,image", &"text"]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,max_output) VALUES(?,?,'up',1.0,5.0,1,1000)", &[&mid, &pid]);
    mid
}

fn media_model(slug: &str, up_base: &str, caps_o: &Caps) -> i64 {
    media_model_kind(slug, up_base, caps_o, "video")
}

fn media_model_kind(slug: &str, up_base: &str, caps_o: &Caps, kind: &str) -> i64 {
    let now = db::now();
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,extra_headers,enabled,created_at,fee_pct,batch_api,batch_factor,region,zdr) VALUES(?,?,?,?,?,?,1,?,?,'local',1,?,0)",
        &[&slug, &format!("{slug} Label"), &"higgsfield", &up_base, &security::encrypt("test-token"), &llmrouter::pyjson::dumps(&json!({})), &now, &5.5, &"eu"],
    );
    let out_mod = if kind == "image" { "image" } else { kind };
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES(?,?,?,1,?,?,?)", &[&slug, &slug, &"t", &now, &out_mod, &"text,image"]);
    let mut mp = serde_json::Map::new();
    mp.insert("kind".into(), json!(kind));
    mp.insert("api".into(), json!(""));
    mp.insert("gen_caps".into(), serde_json::to_value(caps_o).unwrap_or(Value::Null));
    mp.insert("gen_price".into(), json!({"amount": 0.10, "per": "request"}));
    let upstream = if kind == "image" { "/bild/modell" } else { "/higgsfield-ai/soul/standard" };
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,media_pricing) VALUES(?,?,?,0,1,0,0,?)", &[&mid, &pid, &upstream, &llmrouter::media_direct::dumps_sorted(&Value::Object(mp))]);
    mid
}

fn caps_image() -> Caps {
    Caps::from_json(&json!({
        "kind": "image", "modes": ["text-to-image", "image-to-image"],
        "inputs": [{"role": "start_frame", "min": 0, "max": 1, "formats": ["image/png", "image/jpeg"], "field": "image_url"}],
        "params": [
            {"name": "aspect_ratio", "type": "enum", "values": ["16:9", "9:16", "1:1"], "default": "16:9"}
        ],
        "endpoint": "/bild/modell", "max_outputs": 4
    }))
    .expect("caps")
}

fn caps_hf() -> Caps {
    Caps::from_json(&json!({
        "kind": "video", "modes": ["text-to-video", "image-to-video"],
        "inputs": [{"role": "start_frame", "min": 0, "max": 1, "formats": ["image/png", "image/jpeg"], "field": "image_url"}],
        "params": [
            {"name": "duration", "type": "enum", "values": [5, 10], "default": 5},
            {"name": "aspect_ratio", "type": "enum", "values": ["16:9", "9:16"], "default": "16:9"}
        ],
        "endpoint": "/higgsfield-ai/soul/standard", "max_outputs": 4
    }))
    .expect("caps")
}

/// Minimaler zustandsbehafteter Higgsfield-Fake (Submit/Status/Estimate/Cancel).
#[derive(Default)]
struct HfFake {
    jobs: Mutex<HashMap<String, Value>>,
    counter: Mutex<i64>,
    seen_prompts: Mutex<Vec<String>>,
}

impl HfFake {
    fn by_idem(&self, idem: &str) -> Option<String> {
        if idem.is_empty() {
            return None;
        }
        let g = self.jobs.lock().expect("lock");
        g.iter().find(|(_, j)| j.get("_idem").and_then(Value::as_str) == Some(idem)).map(|(id, _)| id.clone())
    }
    fn new_id(&self) -> String {
        let mut g = self.counter.lock().expect("lock");
        *g += 1;
        format!("00000000-0000-4000-8000-{:012}", *g)
    }
}

fn hf_router(fake: Arc<HfFake>) -> Router {
    let f1 = fake.clone();
    let submit = any(move |req: Request| {
        let f = f1.clone();
        async move {
            let path = req.uri().path().to_string();
            let idem = req.headers().get("idempotency-key").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            // Idempotenz (Doku): gleicher Schlüssel -> gleicher Auftrag, kein Doppel-Render.
            if let Some(existing) = f.by_idem(&idem) {
                return axum::Json(json!({"status": "queued", "request_id": existing})).into_response();
            }
            let (_p, body) = req.into_parts();
            let raw = axum::body::to_bytes(body, 1_000_000).await.unwrap_or_default();
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            let prompt = v.get("prompt").and_then(Value::as_str).unwrap_or("").to_string();
            f.seen_prompts.lock().expect("lock").push(prompt.clone());
            if prompt.contains("ABLEHNEN") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"detail": "Prompt abgelehnt"}))).into_response();
            }
            let id = f.new_id();
            let kind_s = if path.starts_with("/bild/") { "image" } else { "video" };
            let mut job = json!({"status": "queued", "fail": prompt.contains("__fail__"), "kind": kind_s});
            if let Some(o) = job.as_object_mut() {
                o.insert("_path".into(), json!(path));
                o.insert("_idem".into(), json!(idem));
                o.insert("_body".into(), v.clone());
            }
            f.jobs.lock().expect("lock").insert(id.clone(), job);
            axum::Json(json!({"status": "queued", "request_id": id})).into_response()
        }
    });
    let f_status = fake.clone();
    let status = get(move |Path(id): Path<String>, req: Request| {
        let f = f_status.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "not found"}))).into_response();
            };
            if job.get("status").and_then(Value::as_str) == Some("queued") {
                job.as_object_mut().map(|o| o.insert("status".into(), json!("in_progress")));
                return axum::Json(json!({"status": "in_progress", "request_id": id})).into_response();
            }
            if job.get("fail").and_then(Value::as_bool).unwrap_or(false) {
                return axum::Json(json!({"status": "failed", "request_id": id})).into_response();
            }
            let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
            let is_image_job = job.get("kind").and_then(Value::as_str) == Some("image");
            if is_image_job {
                axum::Json(json!({"status": "completed", "request_id": id, "expires_at": "2099-01-01T00:00:00Z", "images": [{"url": format!("{base}/file/{id}.png"), "content_type": "image/png"}]})).into_response()
            } else {
                axum::Json(json!({"status": "completed", "request_id": id, "expires_at": "2099-01-01T00:00:00Z", "video": {"url": format!("{base}/file/{id}.mp4"), "content_type": "video/mp4"}})).into_response()
            }
        }
    });
    let est = post(|_req: Request| async move { axum::Json(json!({"usd": "0.10"})) });
    let f_cancel = fake.clone();
    let cancel = post(move |Path(id): Path<String>| {
        let f = f_cancel.clone();
        async move {
            let mut g = f.jobs.lock().expect("lock");
            let Some(job) = g.get_mut(&id) else {
                return (StatusCode::NOT_FOUND, axum::Json(json!({"detail": "not found"}))).into_response();
            };
            if job.get("status").and_then(Value::as_str) == Some("in_progress") {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"detail": "schon gestartet"}))).into_response();
            }
            job.as_object_mut().map(|o| o.insert("status".into(), json!("canceled")));
            (StatusCode::ACCEPTED, "").into_response()
        }
    });
    let file = get(|Path(name): Path<String>| async move {
        if name.ends_with(".png") {
            (StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "image/png")], Bytes::from(fake_png())).into_response()
        } else {
            (StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "video/mp4")], Bytes::from_static(b"fakevideo")).into_response()
        }
    });
    let genup = post(move |req: Request| async move {
        let base = format!("http://{}", req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1"));
        axum::Json(json!({"public_url": format!("{base}/file/hochgeladen.png"), "upload_url": format!("{base}/put"), "upload_headers": {}}))
    });
    let putup = any(|_req: Request| async move { StatusCode::OK });
    Router::new()
        .route("/files/generate-upload-url", genup)
        .route("/put", putup)
        .route("/bild/modell", submit.clone())
        .route("/higgsfield-ai/soul/standard", submit.clone())
        .route("/requests/{id}/status", status)
        .route("/requests/{id}/cancel", cancel)
        .route("/estimate/higgsfield-ai/soul/standard", est.clone())
        .route("/estimate/bild/modell", est)
        .route("/file/{name}", file)
}

struct Env {
    app: TestApp,
    http: reqwest::Client,
    key: String,
    uid: i64,
}

impl Env {
    async fn new(email: &str) -> Env {
        let app = TestApp::spawn().await;
        let (uid, _kid, key) = user_key(email, "user");
        Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key, uid }
    }
    async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.http.post(self.app.url(path)).bearer_auth(&self.key).json(body).send().await.expect("POST")
    }
    async fn post_as(&self, key: &str, path: &str, body: &Value) -> reqwest::Response {
        self.http.post(self.app.url(path)).bearer_auth(key).json(body).send().await.expect("POST")
    }
    async fn get(&self, path: &str) -> reqwest::Response {
        self.http.get(self.app.url(path)).bearer_auth(&self.key).send().await.expect("GET")
    }
    async fn get_as(&self, key: &str, path: &str) -> reqwest::Response {
        self.http.get(self.app.url(path)).bearer_auth(key).send().await.expect("GET")
    }
    async fn delete_as(&self, key: &str, path: &str) -> reqwest::Response {
        self.http.delete(self.app.url(path)).bearer_auth(key).send().await.expect("DELETE")
    }
}

async fn jbody(r: reqwest::Response) -> (u16, Value) {
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v)
}

async fn drive_pipeline(env: &Env, id: &str, rounds: usize) -> Value {
    for _round in 0..rounds {
        // Fälligkeit freigeben (Worker-Takt/Wiederholungs-Abstand in Tests überspringen)
        db::ex("UPDATE skill_pipelines SET next_at=NULL, lease_owner=NULL, lease_until=NULL WHERE id=?", &[&id]);
        db::ex("UPDATE genmedia_jobs SET next_poll_at=?, checked_at=? WHERE status NOT IN ('completed','failed','blocked','canceled','expired')", &[&db::now(), &0.0]);
        llmrouter::ext::genmedia::worker::run_once().await;
        llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
        small_sleep().await;
        let (_s, v) = jbody(env.get(&format!("/v1/media/pipelines/{id}")).await).await;
        let ph = v.get("phase").and_then(Value::as_str).unwrap_or("").to_string();
        if ["completed", "failed", "canceled", "budget_exceeded", "awaiting_confirmation"].contains(&ph.as_str()) {
            return v;
        }
    }
    for _ in 0..10 {
        db::ex("UPDATE genmedia_jobs SET next_poll_at=?, checked_at=? WHERE status NOT IN ('completed','failed','blocked','canceled','expired')", &[&db::now(), &0.0]);
        llmrouter::ext::genmedia::worker::run_once().await;
    }
    jbody(env.get(&format!("/v1/media/pipelines/{id}")).await).await.1
}

async fn small_sleep() {
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
}

#[tokio::test]
async fn registry_visibility_private_team_public_and_admin_gate() {
    let _g = SERIAL.lock().await;
    clean();
    let app = TestApp::spawn().await;
    let http = reqwest::Client::builder().no_proxy().build().expect("client");
    let (_ua, _ka, key_a) = user_key("sk-a@example.org", "user");
    let (_ub, _kb, key_b) = user_key("sk-b@example.org", "user");
    let (_uadm, _kadm, key_admin) = user_key("sk-admin@example.org", "admin");
    let post = |key: &str, body: Value| {
        let http = http.clone();
        let base = app.base_url.clone();
        let key = key.to_string();
        async move { http.post(format!("{base}/v1/skills")).bearer_auth(&key).json(&body).send().await.expect("POST") }
    };
    let get = |key: &str, path: &str| {
        let http = http.clone();
        let base = app.base_url.clone();
        let key = key.to_string();
        let path = path.to_string();
        async move { http.get(format!("{base}{path}")).bearer_auth(&key).send().await.expect("GET") }
    };

    // Privater Skill von A: B sieht ihn nicht (404), A schon.
    let (st, v) = jbody(post(&key_a, json!({"slug": "privat", "name": "Privat", "instructions": "Geheim."})).await).await;
    assert_eq!(st, 201, "{v}");
    let (st, _) = jbody(get(&key_b, "/v1/skills/privat").await).await;
    assert_eq!(st, 404, "fremder privater Skill muss 404 sein");
    let (st, v) = jbody(get(&key_a, "/v1/skills/privat").await).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["instructions"], json!("Geheim."));

    // Sichtbarkeit „alle“ nur für Admins.
    let (st, v) = jbody(post(&key_a, json!({"slug": "offen", "name": "Offen", "visibility": "all", "instructions": "X."})).await).await;
    assert_eq!(st, 403, "{v}");
    let (st, _) = jbody(post(&key_admin, json!({"slug": "oeffentlich", "name": "Öffentlich", "visibility": "all", "instructions": "Für alle."})).await).await;
    assert_eq!(st, 201);
    let (st, _) = jbody(get(&key_b, "/v1/skills/oeffentlich").await).await;
    assert_eq!(st, 200, "öffentlicher Skill für jeden lesbar");

    // Team-Skill: Mitglied liest, Fremder nicht (404).
    let tid = db::ex("INSERT INTO teams(name, slug, created_at) VALUES('T1','t1',?)", &[&db::now()]);
    let ua = db::q1("SELECT id FROM users WHERE email='sk-a@example.org'", &[]).expect("a").i64("id");
    let ub = db::q1("SELECT id FROM users WHERE email='sk-b@example.org'", &[]).expect("b").i64("id");
    db::ex("INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?,?, 'owner', ?)", &[&tid, &ua, &db::now()]);
    let (st, v) = jbody(post(&key_a, json!({"slug": "team-skill", "name": "Team", "visibility": "team", "team_id": tid, "instructions": "Team-Text."})).await).await;
    assert_eq!(st, 201, "{v}");
    let (st, _) = jbody(get(&key_b, "/v1/skills/team-skill").await).await;
    assert_eq!(st, 404, "Nicht-Mitglied sieht Team-Skill nicht");
    db::ex("INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?,?, 'member', ?)", &[&tid, &ub, &db::now()]);
    let (st, _) = jbody(get(&key_b, "/v1/skills/team-skill").await).await;
    assert_eq!(st, 200, "Mitglied liest Team-Skill");

    // Liste enthält nur Sichtbares.
    let (st, v) = jbody(get(&key_b, "/v1/skills").await).await;
    assert_eq!(st, 200);
    let slugs: Vec<String> = v["data"].as_array().expect("data").iter().filter_map(|s| s["slug"].as_str().map(str::to_string)).collect();
    assert!(slugs.contains(&"oeffentlich".to_string()) && slugs.contains(&"team-skill".to_string()) && !slugs.contains(&"privat".to_string()), "{slugs:?}");
}

#[tokio::test]
async fn registry_versions_rollback_and_delete_foreign() {
    let _g = SERIAL.lock().await;
    clean();
    let env = Env::new("sk-ver@example.org").await;
    let (_ub, _kb, key_b) = user_key("sk-ver-b@example.org", "user");
    let (st, v) = jbody(env.post("/v1/skills", &json!({"slug": "versioniert", "name": "V", "instructions": "Fassung 1"})).await).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["version"], json!(1));
    let (st, v) = jbody(env.post("/v1/skills", &json!({"slug": "versioniert", "instructions": "Fassung 2"})).await).await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["version"], json!(2));
    // Rollback auf v1 durch Besitzer.
    let (st, v) = jbody(env.post("/v1/skills/versioniert/rollback", &json!({"version": 1})).await).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = jbody(env.get("/v1/skills/versions-test".replace("versions-test", "versioniert").as_str()).await).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["instructions"], json!("Fassung 1"));
    let (st, v) = jbody(env.get("/v1/skills/versioniert/versions").await).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["data"].as_array().expect("data").len(), 2);
    // Fremder schreibt nicht (Rollback/Löschen → 404/403, nie Erfolg).
    let (st, _) = jbody(env.post_as(&key_b, "/v1/skills/versioniert/rollback", &json!({"version": 2})).await).await;
    assert!(st == 404 || st == 403, "fremdes Rollback muss scheitern, war {st}");
    let r = env.delete_as(&key_b, "/v1/skills/versioniert").await;
    assert!(r.status().as_u16() == 404 || r.status().as_u16() == 403, "fremdes Löschen muss scheitern");
    // Rollback auf unbekannte Version → 404.
    let (st, _) = jbody(env.post("/v1/skills/versioniert/rollback", &json!({"version": 99})).await).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn skill_chat_field_and_subkey_intersection() {
    let _g = SERIAL.lock().await;
    clean();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(chat_router(Arc::new(ChatLog::default()))).await;
    // Zwei Chat-Modelle: erlaubt (alpha) und verboten (beta, per Key-Allowlists).
    let mut pid = 0;
    chat_model("sk/alpha", &up.base, &mut pid);
    chat_model("sk/beta", &up.base, &mut pid);
    let (uid, kid, key) = user_key("sk-chat@example.org", "user");
    // Key darf nur sk/alpha.
    db::ex("UPDATE api_keys SET allowed_models=? WHERE id=?", &[&llmrouter::pyjson::dumps(&json!(["sk/alpha"])), &kid]);
    let (st, v) = jbody(app.client.post(app.url("/v1/skills")).bearer_auth(&key).json(&json!({
        "slug": "helfer", "name": "Helfer", "instructions": "Antworte als Fuchs: {{tier}}",
        "variables": [{"name": "tier", "required": true}],
        "model_roles": {"planner": "sk/alpha", "vision_qa": "sk/beta"},
        "tools": ["search"]
    })).send().await.expect("POST")).await;
    assert_eq!(st, 201, "{v}");

    // Resolve über Python-ähnliche Nutzung: direkt via registry::resolve.
    let key_row = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]).expect("key");
    let user_row = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
    let mut ctx = llmrouter::ext::skills::registry::ResolveCtx::new(key_row.clone(), user_row.clone());
    let mut vars = serde_json::Map::new();
    vars.insert("tier".into(), json!("Rotfuchs"));
    let resolved = llmrouter::ext::skills::registry::resolve(&ctx, "helfer", &vars).expect("resolve");
    assert!(resolved.instructions.contains("Rotfuchs"), "{}", resolved.instructions);
    assert_eq!(resolved.model_roles.get("planner").and_then(Value::as_str), Some("sk/alpha"));
    assert!(resolved.model_roles.get("vision_qa").is_none(), "beta darf der Key nicht bekommen: {:?}", resolved.model_roles);
    assert_eq!(resolved.tools, vec!["search".to_string()]);
    // Fehlende Pflicht-Variable → Fehler.
    assert!(llmrouter::ext::skills::registry::resolve(&ctx, "helfer", &serde_json::Map::new()).is_err());
    // Werkzeug-Schnittmenge: Wunsch ohne search → leer.
    ctx.wanted_tools = vec!["andere".into()];
    let r2 = llmrouter::ext::skills::registry::resolve(&ctx, "helfer", &vars).expect("resolve2");
    assert!(r2.tools.is_empty(), "tools schnittmenge: {:?}", r2.tools);

    // Echter Chat-Aufruf mit skill-Feld: Skill-Text muss beim Anbieter ankommen.
    // (Der Fake antwortet über den Router; wir prüfen über den Log-Pfad indirekt
    // durch den Erfolg und die System-Nachricht im Fake ist nicht einsehbar —
    // daher hier nur der Status; der Inhalt ist über resolve oben belegt.)
    let http = reqwest::Client::builder().no_proxy().build().expect("client");
    let (st, _) = jbody(http.post(app.url("/v1/chat/completions")).bearer_auth(&key).json(&json!({
        "model": "sk/alpha", "skill": {"slug": "helfer", "variables": {"tier": "Rotfuchs"}},
        "messages": [{"role": "user", "content": "Hallo"}]
    })).send().await.expect("POST")).await;
    assert_eq!(st, 200, "Chat mit skill-Feld muss laufen");
    // Unbekannter Skill → 400.
    let (st, _) = jbody(http.post(app.url("/v1/chat/completions")).bearer_auth(&key).json(&json!({
        "model": "sk/alpha", "skill": "gibt-es-nicht",
        "messages": [{"role": "user", "content": "Hallo"}]
    })).send().await.expect("POST")).await;
    assert_eq!(st, 400);
    // Stream-Chat (SSE) mit skill: muss ebenfalls durchlaufen (Body wird genutzt).
    let (st, _) = jbody(http.post(app.url("/v1/chat/completions")).bearer_auth(&key).json(&json!({
        "model": "sk/alpha", "stream": true, "skill": {"slug": "helfer", "variables": {"tier": "Rotfuchs"}},
        "messages": [{"role": "user", "content": "Hallo"}]
    })).send().await.expect("POST")).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn pack_import_export_roundtrip_and_evil_zips() {
    let _g = SERIAL.lock().await;
    clean();
    let env = Env::new("sk-pack@example.org").await;
    // Skill anlegen, exportieren, als ZIP zurückspielen (anderer Slug via Frontmatter bleibt gleich → neue Fassung).
    let (st, v) = jbody(env.post("/v1/skills", &json!({"slug": "pack-skill", "name": "Pack", "instructions": "Pack-Anleitung.", "references": [{"name": "notizen.md", "text": "Notizen hier."}]})).await).await;
    assert_eq!(st, 201, "{v}");
    let r = env.get("/v1/skills/pack-skill/export").await;
    assert_eq!(r.status().as_u16(), 200);
    let bytes = r.bytes().await.expect("bytes");
    let (st, v) = jbody(env.http.post(env.app.url("/v1/skills/import")).bearer_auth(&env.key).body(bytes.to_vec()).send().await.expect("import")).await;
    assert_eq!(st, 201, "{v}");
    let (st, v) = jbody(env.get("/v1/skills/pack-skill").await).await;
    assert_eq!(st, 200, "{v}");
    let refs = v["references"].as_array().expect("refs");
    assert!(refs.iter().any(|x| x["text"] == json!("Notizen hier.")), "{v}");

    // Böse ZIPs: Traversal-Pfad, fremde Datei, riesiger Eintrag-Behauptung,
    // fehlende SKILL.md, zwei SKILL.md.
    let evil1 = llmrouter::ext::skills::pack::zip_write(&[llmrouter::ext::skills::pack::PackEntry { path: "../evil.md".into(), text: "x".into() }]);
    assert!(evil1.is_err(), "Traversal muss abgelehnt werden");
    let evil2 = llmrouter::ext::skills::pack::zip_write(&[
        llmrouter::ext::skills::pack::PackEntry { path: "SKILL.md".into(), text: "---\nname: X\n---\nText".into() },
        llmrouter::ext::skills::pack::PackEntry { path: "evil.bin".into(), text: "x".into() },
    ])
    .expect("pack evil2");
    let (st, v) = jbody(env.http.post(env.app.url("/v1/skills/import")).bearer_auth(&env.key).body(evil2).send().await.expect("import")).await;
    assert_eq!(st, 400, "fremde Datei im ZIP muss 400 sein: {v}");
    let evil3 = llmrouter::ext::skills::pack::zip_write(&[llmrouter::ext::skills::pack::PackEntry { path: "references/a.md".into(), text: "x".into() }]).expect("pack evil3");
    let (st, _) = jbody(env.http.post(env.app.url("/v1/skills/import")).bearer_auth(&env.key).body(evil3).send().await.expect("import")).await;
    assert_eq!(st, 400, "fehlende SKILL.md muss 400 sein");
    let evil4 = llmrouter::ext::skills::pack::zip_write(&[llmrouter::ext::skills::pack::PackEntry { path: "SKILL.md".into(), text: "x".repeat(llmrouter::ext::skills::pack::MAX_ENTRY_BYTES + 1) }]);
    assert!(evil4.is_err(), "überlanger Eintrag muss abgelehnt werden");
}

#[tokio::test]
async fn compile_api_free_and_family_rules() {
    let _g = SERIAL.lock().await;
    clean();
    let env = Env::new("sk-compile@example.org").await;
    let shot = json!({
        "subject": "a red fox in a snowy forest", "action": "it trots between the pines",
        "camera_move": "push_in", "aspect_ratio": "16:9", "duration": 10,
        "negative": "blurry", "timeline": [{"at": 0, "event": "enter"}, {"at": 4, "event": "stop"}]
    });
    let (st, v) = jbody(env.post("/v1/media/compile", &json!({"shot": shot, "family": "minimax"})).await).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["prompt"].as_str().expect("prompt").contains("[Push in]"), "{v}");
    assert_eq!(v["family"], json!("minimax"));
    let (st, v) = jbody(env.post("/v1/media/compile", &json!({"shot": shot, "family": "kling"})).await).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["prompt"].as_str().expect("prompt").contains("Negative: blurry"), "{v}");
    let (st, v) = jbody(env.post("/v1/media/compile", &json!({"shot": json!({})})).await).await;
    assert_eq!(st, 400, "ohne subject muss 400 kommen: {v}");
    // Kostenlos: keine usage-Zeile durch den Compile-Aufruf.
    let n: i64 = db::q1("SELECT COUNT(*) c FROM usage WHERE user_id=?", &[&env.uid]).map(|r| r.i64("c")).unwrap_or(0);
    assert_eq!(n, 0, "compile darf nichts buchen");
}

#[tokio::test]
async fn pipeline_pass_confirm_and_final_job() {
    let _g = SERIAL.lock().await;
    clean();
    let app = TestApp::spawn().await;
    let clog = Arc::new(ChatLog::default());
    let chat_up = FakeUpstream::spawn(chat_router(clog.clone())).await;
    let mut pid = 0;
    chat_model("sk/plan", &chat_up.base, &mut pid);
    chat_model("sk/check", &chat_up.base, &mut pid);
    let fake = Arc::new(HfFake::default());
    let mup = FakeUpstream::spawn(hf_router(fake.clone())).await;
    media_model_kind("sk/bildentwurf", &mup.base, &caps_image(), "image");
    media_model_kind("sk/finale", &mup.base, &caps_image(), "image");
    let (uid, _kid, key) = user_key("sk-pipe1@example.org", "user");
    let http = reqwest::Client::builder().no_proxy().build().expect("client");
    let env = Env { app, http, key: key.clone(), uid };

    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({
        "planner_model": "sk/plan",
        "draft_model": "sk/bildentwurf", "check_model": "sk/check", "final_model": "sk/finale",
        "checklist": ["Fuchs ist rot"], "max_attempts": 2, "max_cost": 50.0,
        "prompt": "Schreibe einen Fuchs-Prompt", "require_confirmation": true,
        "media": {"mode": "text-to-image"}, "draft_media": {"mode": "text-to-image"}
    })).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();

    let fin = drive_pipeline(&env, &id, 24).await;
    assert_eq!(fin["phase"], json!("awaiting_confirmation"), "{fin}");
    // Echter Entwurf wurde gerendert und der Vision-Fake hat die echten PNG-Bytes gesehen.
    let draft_job = fin["draft_job_id"].as_str().expect("draft job").to_string();
    assert!(draft_job.starts_with("gen_"), "{fin}");
    let imgs = clog.images.lock().expect("lock").clone();
    assert!(!imgs.is_empty() && imgs.iter().all(|b| *b == fake_png()), "Vision-Fake muss die echten PNG-Bytes bekommen haben: {} Bilder", imgs.len());
    // Ohne Bestätigung keine Endfassung: genau ein Submit (Entwurf) bisher.
    assert_eq!(fake.seen_prompts.lock().expect("lock").len(), 1, "nur der Entwurf darf ohne Bestätigung laufen");
    assert!(fin["final_job_id"].is_null(), "{fin}");

    let (st, v) = jbody(env.post(&format!("/v1/media/pipelines/{id}/confirm"), &json!({})).await).await;
    assert_eq!(st, 200, "{v}");
    let fin = drive_pipeline(&env, &id, 24).await;
    assert_eq!(fin["phase"], json!("completed"), "{fin}");
    assert!(fin["final_job_id"].as_str().is_some_and(|s| s.starts_with("gen_")), "{fin}");
    assert_eq!(fake.seen_prompts.lock().expect("lock").len(), 2, "Entwurf + genau eine Endfassung");
    // Fremder Nutzer sieht die Pipeline nicht.
    let (_ub, _kb, key_b) = user_key("sk-pipe1-b@example.org", "user");
    let (st, _) = jbody(env.get_as(&key_b, &format!("/v1/media/pipelines/{id}")).await).await;
    assert_eq!(st, 404);
    // Endjob ist wirklich fertig (nicht nur gestartet) und hat Kosten gebucht.
    let jid = fin["final_job_id"].as_str().expect("jid").to_string();
    let job = db::q1("SELECT * FROM genmedia_jobs WHERE id=?", &[&jid]).expect("job");
    assert_eq!(job.str("status"), "completed");
    assert!(job.opt_f64("cost").is_some_and(|c| c > 0.0), "kosten gebucht: {:?}", job.opt_f64("cost"));
    // Pipeline-Kosten sind die gebuchten Beträge (usage), nicht die Schätzung.
    let usage_sum: f64 = db::q1("SELECT COALESCE(SUM(cost),0) s FROM usage WHERE user_id=? AND gen_id LIKE 'gen_%'", &[&uid]).map(|r| r.f64("s")).unwrap_or(0.0);
    assert!(fin["spent_cost"].as_f64().expect("spent") >= usage_sum - 0.05, "spent {} vs usage {}", fin["spent_cost"], usage_sum);
}

#[tokio::test]
async fn pipeline_fail_and_garbage_and_attempts() {
    let _g = SERIAL.lock().await;
    clean();
    let app = TestApp::spawn().await;
    let clog = Arc::new(ChatLog::default());
    let chat_up = FakeUpstream::spawn(chat_router(clog.clone())).await;
    let mut pid = 0;
    chat_model("sk/check2", &chat_up.base, &mut pid);
    let fake = Arc::new(HfFake::default());
    let mup = FakeUpstream::spawn(hf_router(fake.clone())).await;
    media_model_kind("sk/bildentwurf2", &mup.base, &caps_image(), "image");
    media_model_kind("sk/finale2", &mup.base, &caps_image(), "image");
    let (uid, _kid, key) = user_key("sk-pipe2@example.org", "user");
    let env = Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key: key.clone(), uid };

    // Prüfer lehnt ab (Checkliste enthält den Fehlermarkierer) → failed nach max_attempts, keine Endfassung.
    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({
        "draft_model": "sk/bildentwurf2", "check_model": "sk/check2", "final_model": "sk/finale2",
        "checklist": ["Prüfpunkt-Fehler: Fuchs muss blau sein"], "max_attempts": 2, "prompt": "ein Fuchs"
    })).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let fin = drive_pipeline(&env, &id, 30).await;
    assert_eq!(fin["phase"], json!("failed"), "{fin}");
    assert_eq!(fake.seen_prompts.lock().expect("lock").len(), 2, "zwei Entwürfe, keine Endfassung");

    // Unlesbare Antwort zählt als nicht bestanden.
    let parsed = llmrouter::ext::skills::pipeline::parse_check("kein json hier");
    assert_eq!(parsed["passed"], json!(false));
    let parsed2 = llmrouter::ext::skills::pipeline::parse_check("Text davor {\"passed\": true, \"defects\": [], \"hint\": \"ok\"} Text danach");
    assert_eq!(parsed2["passed"], json!(true));

    // Endgültiger Fehler (unbekanntes Chat-Modell beim Anlegen) -> klar, kein Lauf.
    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({
        "draft_model": "sk/bildentwurf2", "check_model": "sk/gibt-es-nicht", "final_model": "sk/finale2", "prompt": "x"
    })).await).await;
    assert_eq!(st, 404, "{v}");
}

#[tokio::test]
async fn pipeline_budget_exceeded_and_cancel_and_restart() {
    let _g = SERIAL.lock().await;
    clean();
    let app = TestApp::spawn().await;
    let clog = Arc::new(ChatLog::default());
    let chat_up = FakeUpstream::spawn(chat_router(clog.clone())).await;
    let mut pid = 0;
    chat_model("sk/check3", &chat_up.base, &mut pid);
    let fake = Arc::new(HfFake::default());
    let mup = FakeUpstream::spawn(hf_router(fake.clone())).await;
    media_model_kind("sk/bildentwurf3", &mup.base, &caps_image(), "image");
    media_model_kind("sk/finale3", &mup.base, &caps_image(), "image");
    let (uid, _kid, key) = user_key("sk-pipe3@example.org", "user");
    let env = Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key: key.clone(), uid };

    // Winziges max_cost → Gesamtschätzung (alle Versuche + Endfassung) darüber → 402, keine Pipeline.
    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({
        "draft_model": "sk/bildentwurf3", "check_model": "sk/check3", "final_model": "sk/finale3",
        "max_cost": 0.0001, "prompt": "x"
    })).await).await;
    assert_eq!(st, 402, "Budget zu klein muss 402 sein: {v}");
    let (st, v) = jbody(env.get("/v1/media/pipelines").await).await;
    assert_eq!(st, 200);
    assert_eq!(v["data"].as_array().expect("data").len(), 0);

    // Normale Pipeline anlegen, einen Schritt laufen lassen (Entwurf startet),
    // dann abbrechen — der laufende Entwurf-Job wird über genmedia abgebrochen.
    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({
        "draft_model": "sk/bildentwurf3", "check_model": "sk/check3", "final_model": "sk/finale3",
        "prompt": "ein Fuchs", "max_cost": 50.0
    })).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let row = db::q1("SELECT phase FROM skill_pipelines WHERE id=?", &[&id]).expect("row");
    assert_eq!(row.str("phase"), "drafting");
    // Einen Worker-Schritt: Entwurf-Job startet (Idempotenz-Kennung greift).
    llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
    small_sleep().await;
    let row = db::q1("SELECT draft_job_id, phase FROM skill_pipelines WHERE id=?", &[&id]).expect("row2");
    assert!(row.opt_str("draft_job_id").is_some(), "Entwurf-Job muss gespeichert sein: {:?}", row.opt_str("draft_job_id"));
    assert_eq!(fake.seen_prompts.lock().expect("lock").len(), 1, "genau ein Entwurf-Submit");

    let (st, v) = jbody(env.post(&format!("/v1/media/pipelines/{id}/cancel"), &json!({})).await).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["phase"], json!("canceled"), "{v}");
    // Nach Abbruch läuft kein Schritt mehr weiter (Neustart-Simulation über Worker).
    let fin = drive_pipeline(&env, &id, 6).await;
    assert_eq!(fin["phase"], json!("canceled"), "{fin}");
    assert_eq!(fake.seen_prompts.lock().expect("lock").len(), 1, "nach Abbruch kein weiterer Submit");
}

#[tokio::test]
async fn pipeline_lease_retry_idempotenz_und_kontext() {
    let _g = SERIAL.lock().await;
    clean();
    let app = TestApp::spawn().await;
    let clog = Arc::new(ChatLog::default());
    let chat_up = FakeUpstream::spawn(chat_router(clog.clone())).await;
    let mut pid = 0;
    chat_model("sk/check4", &chat_up.base, &mut pid);
    let fake = Arc::new(HfFake::default());
    let mup = FakeUpstream::spawn(hf_router(fake.clone())).await;
    media_model_kind("sk/bildentwurf4", &mup.base, &caps_image(), "image");
    media_model_kind("sk/finale4", &mup.base, &caps_image(), "image");
    let (uid, kid, key) = user_key("sk-pipe4@example.org", "user");
    let env = Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key: key.clone(), uid };

    // Mit Tags/Projekt/Geo anlegen.
    let (st, v) = jbody(env.http.post(env.app.url("/v1/media/pipelines")).bearer_auth(&key).header("x-lr-tags", "kunde-a,aktion").json(&json!({
        "draft_model": "sk/bildentwurf4", "check_model": "sk/check4", "final_model": "sk/finale4",
        "prompt": "ein Fuchs", "max_cost": 50.0, "checklist": ["ok"]
    })).send().await.expect("POST")).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();

    // Lease: fremde Sperre blockiert den Schritt (zwei Worker laufen nicht beide los).
    db::ex("UPDATE skill_pipelines SET lease_owner='anderer:999', lease_until=? WHERE id=?", &[&(db::now() + 600.0), &id]);
    llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
    assert!(fake.seen_prompts.lock().expect("lock").is_empty(), "mit fremdem Lease darf kein Schritt laufen");
    db::ex("UPDATE skill_pipelines SET lease_owner=NULL, lease_until=NULL WHERE id=?", &[&id]);

    // Erster Schritt startet den Entwurf genau einmal; zweiter Lauf (Neustart)
    // verfolgt denselben Job (Idempotenz, kein Doppel-Render).
    llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
    small_sleep().await;
    assert_eq!(fake.seen_prompts.lock().expect("lock").len(), 1);
    let row = db::q1("SELECT draft_job_id FROM skill_pipelines WHERE id=?", &[&id]).expect("row");
    let dj = row.opt_str("draft_job_id").expect("draft job");
    llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
    small_sleep().await;
    let row2 = db::q1("SELECT draft_job_id FROM skill_pipelines WHERE id=?", &[&id]).expect("row2");
    assert_eq!(row2.opt_str("draft_job_id"), Some(dj), "gleicher Entwurf-Job nach Neustart");
    assert_eq!(fake.seen_prompts.lock().expect("lock").len(), 1, "kein Doppel-Render");

    // Bis zur Prüfung treiben: Vision-Fake muss echte Bytes + Tags/Geo gesehen haben.
    let fin = drive_pipeline(&env, &id, 30).await;
    assert_eq!(fin["phase"], json!("completed"), "{fin}");
    let imgs = clog.images.lock().expect("lock").clone();
    assert!(imgs.iter().any(|b| *b == fake_png()), "Prüfer muss echte Bytes gesehen haben");
    // Tags stehen in der Auftrags-Zeile und werden je Schritt in den
    // v3-Kontext gestellt (Abrechnung/Budgets) — Beleg an der DB-Zeile.
    let trow = db::q1("SELECT lr_tags FROM skill_pipelines WHERE id=?", &[&id]).expect("trow");
    let stored_tags = trow.str("lr_tags");
    assert!(stored_tags.contains("kunde-a"), "Tags aus dem Auftrag müssen gespeichert sein: {stored_tags}");
    // Geo-Wunsch wird gespeichert und als Header wiederhergestellt (eigener Lauf oben ohne Geo-Route
    // würde sonst leer laufen — hier direkt an der DB-Zeile belegt).
    let grow = db::q1("SELECT lr_geo, lr_tags, lr_host FROM skill_pipelines WHERE id=?", &[&id]).expect("grow");
    assert_eq!(grow.opt_str("lr_geo"), None, "ohne Geo-Header kein lr_geo");
    let _ = kid;

    // Gelöschter Key beendet den Lauf (kein ewiges Offenbleiben).
    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({
        "draft_model": "sk/bildentwurf4", "check_model": "sk/check4", "final_model": "sk/finale4",
        "prompt": "ein zweiter Fuchs", "max_cost": 50.0
    })).await).await;
    assert_eq!(st, 201, "{v}");
    let id2 = v["id"].as_str().expect("id2").to_string();
    db::ex("UPDATE api_keys SET active=0 WHERE id=?", &[&kid]);
    llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
    let row3 = db::q1("SELECT phase, error FROM skill_pipelines WHERE id=?", &[&id2]).expect("row3");
    assert_eq!(row3.str("phase"), "failed", "deaktivierter Key muss den Lauf beenden: {:?}", row3.opt_str("error"));
}

/// Umgebung mit Bild-Entwurf, Video-Entwurf und Video-Endfassung.
async fn video_env(email: &str) -> (Env, Arc<ChatLog>, Arc<HfFake>) {
    clean();
    let app = TestApp::spawn().await;
    let clog = Arc::new(ChatLog::default());
    let chat_up = FakeUpstream::spawn(chat_router(clog.clone())).await;
    let mut pid = 0;
    chat_model("sk/siehtbild", &chat_up.base, &mut pid);
    chat_model("sk/siehtvideo", &chat_up.base, &mut pid);
    db::ex("UPDATE models SET input_modalities='text,video' WHERE slug='sk/siehtvideo'", &[]);
    let fake = Arc::new(HfFake::default());
    let mup = FakeUpstream::spawn(hf_router(fake.clone())).await;
    media_model("sk/video", &mup.base, &caps_hf());
    media_model_kind("sk/bild", &mup.base, &caps_image(), "image");
    // Die Fakes laufen bis zum Ende des Testprogramms.
    std::mem::forget((chat_up, mup));
    let (uid, _, key) = user_key(email, "user");
    let env = Env { app, http: reqwest::Client::builder().no_proxy().build().expect("client"), key, uid };
    (env, clog, fake)
}

fn submits(fake: &HfFake) -> usize {
    fake.seen_prompts.lock().expect("lock").len()
}

/// Der Prüfer sieht das echte Video. Kann er das nicht, wird der Lauf abgelehnt statt Ersatzbilder zu prüfen.
#[tokio::test]
async fn pipeline_checks_the_real_video() {
    let _g = SERIAL.lock().await;
    let (env, clog, fake) = video_env("sk-pipe5@example.org").await;
    let body = |check: &str| json!({"draft_model": "sk/video", "check_model": check, "final_model": "sk/video", "prompt": "ein Fuchs", "checklist": ["ok"], "max_attempts": 1});
    let (st, v) = jbody(env.post("/v1/media/pipelines", &body("sk/siehtbild")).await).await;
    assert!(st == 400 && v["error"]["message"].as_str().unwrap_or("").contains("keine Videos"), "{st} {v}");
    let (st, v) = jbody(env.post("/v1/media/pipelines", &body("sk/siehtvideo")).await).await;
    assert_eq!(st, 201, "{v}");
    let fin = drive_pipeline(&env, v["id"].as_str().expect("id"), 40).await;
    assert_eq!(fin["phase"], json!("completed"), "{fin}");
    assert_eq!(submits(&fake), 2, "ein Entwurf, eine Endfassung, keine Ersatzbilder");
    assert!(clog.texts.lock().expect("lock").iter().any(|t| t.contains("VIDEO_URL:data:video/mp4;base64,ZmFrZXZpZGVv")));
    // Ausgewiesene Kosten = gebuchte Kosten.
    let booked = db::q1("SELECT SUM(cost) c FROM usage WHERE user_id=?", &[&env.uid]).map_or(0.0, |r| r.f64("c"));
    assert!(booked > 0.0 && (fin["spent_cost"].as_f64().unwrap_or(0.0) - booked).abs() < 1e-9, "{} statt {booked}", fin["spent_cost"]);
}

/// Geprüftes Bild als Start-Frame der teuren Videofassung.
#[tokio::test]
async fn pipeline_hero_frame_becomes_start_frame() {
    let _g = SERIAL.lock().await;
    let (env, _, fake) = video_env("sk-pipe6@example.org").await;
    let body = |role: &str| json!({"draft_model": "sk/bild", "check_model": "sk/siehtbild", "final_model": "sk/video", "prompt": "ein Fuchs", "use_draft_as": role, "media": {"mode": "image-to-video"}, "draft_media": {"mode": "text-to-image"}});
    let (st, v) = jbody(env.post("/v1/media/pipelines", &body("end_frame")).await).await;
    assert!(st == 400 && v["error"]["message"].as_str().unwrap_or("").contains("use_draft_as"), "{st} {v}");
    let (st, v) = jbody(env.post("/v1/media/pipelines", &body("start_frame")).await).await;
    assert_eq!(st, 201, "{v}");
    let fin = drive_pipeline(&env, v["id"].as_str().expect("id"), 40).await;
    assert_eq!(fin["phase"], json!("completed"), "{fin}");
    // Der Anbieter bekam das hochgeladene Entwurfsbild als Start-Frame.
    let sent: Vec<Value> = fake.jobs.lock().expect("lock").values().filter(|j| j["kind"] == json!("video")).map(|j| j["_body"].clone()).collect();
    assert!(sent.len() == 1 && sent[0]["image_url"].as_str().is_some_and(|u| u.ends_with("/file/hochgeladen.png")), "{sent:?}");
}

/// Fällt der Prüfer aus, wird nur die Prüfung wiederholt, nie der bezahlte Entwurf.
#[tokio::test]
async fn pipeline_checker_outage_never_pays_twice() {
    let _g = SERIAL.lock().await;
    let (env, _, fake) = video_env("sk-pipe7@example.org").await;
    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({"draft_model": "sk/bild", "check_model": "sk/siehtbild", "final_model": "sk/bild", "prompt": "ein Fuchs", "checklist": ["__down__"], "max_attempts": 3})).await).await;
    assert_eq!(st, 201, "{v}");
    let fin = drive_pipeline(&env, v["id"].as_str().expect("id"), 60).await;
    assert_eq!(fin["phase"], json!("failed"), "{fin}");
    assert_eq!(submits(&fake), 1, "genau ein Entwurf");
}

/// Abbruch während der Prüfung: Das späte Ergebnis setzt den Lauf nicht wieder in Gang.
#[tokio::test]
async fn pipeline_cancel_during_step_stays_canceled() {
    let _g = SERIAL.lock().await;
    let (env, _, fake) = video_env("sk-pipe8@example.org").await;
    let (st, v) = jbody(env.post("/v1/media/pipelines", &json!({"draft_model": "sk/bild", "check_model": "sk/siehtbild", "final_model": "sk/bild", "prompt": "ein Fuchs", "checklist": ["__slow__"]})).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    for _ in 0..40 {
        if db::q1("SELECT phase FROM skill_pipelines WHERE id=?", &[&id]).is_some_and(|r| r.str("phase") == "checking") {
            break;
        }
        db::ex("UPDATE genmedia_jobs SET next_poll_at=0, checked_at=0", &[]);
        llmrouter::ext::genmedia::worker::run_once().await;
        llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
        small_sleep().await;
    }
    let state = env.app.state.clone();
    let step = tokio::spawn(async move { llmrouter::ext::skills::pipeline::run_once(state).await });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (st, v) = jbody(env.post(&format!("/v1/media/pipelines/{id}/cancel"), &json!({})).await).await;
    assert!(st == 200 && v["phase"] == json!("canceled"), "{st} {v}");
    assert_eq!(step.await.expect("Schritt"), 1, "die Prüfung lief wirklich noch");
    let fin = drive_pipeline(&env, &id, 6).await;
    assert_eq!(fin["phase"], json!("canceled"), "{fin}");
    assert_eq!(submits(&fake), 1, "keine Endfassung nach dem Abbruch");
}

/// Alle Schritte laufen unter dem Endpoint der Anfrage. Wird er abgeschaltet, endet der Lauf.
#[tokio::test]
async fn pipeline_steps_keep_their_endpoint() {
    let _g = SERIAL.lock().await;
    let (env, _, fake) = video_env("sk-pipe9@example.org").await;
    db::ex("DELETE FROM endpoints WHERE slug='skep'", &[]);
    db::ex("INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at) VALUES('skep','SK','sk.example.org','',1,1,0,0,0)", &[]);
    llmrouter::core::endpoints::invalidate();
    let start = || async {
        let body = json!({"draft_model": "sk/bild", "check_model": "sk/siehtbild", "final_model": "sk/bild", "prompt": "ein Fuchs"});
        jbody(env.http.post(env.app.url("/v1/media/pipelines")).bearer_auth(&env.key).header("host", "sk.example.org").json(&body).send().await.expect("POST")).await
    };
    let (st, v) = start().await;
    assert_eq!(st, 201, "{v}");
    let fin = drive_pipeline(&env, v["id"].as_str().expect("id"), 40).await;
    assert_eq!(fin["phase"], json!("completed"), "{fin}");
    let rows = db::q("SELECT model, endpoint FROM usage WHERE user_id=?", &[&env.uid]);
    assert!(rows.len() == 3 && rows.iter().all(|r| r.opt_str("endpoint") == Some("skep")), "{rows:?}");
    let (st, v) = start().await;
    assert_eq!(st, 201, "{v}");
    db::ex("UPDATE endpoints SET enabled=0 WHERE slug='skep'", &[]);
    llmrouter::core::endpoints::invalidate();
    let fin = drive_pipeline(&env, v["id"].as_str().expect("id"), 6).await;
    assert_eq!(fin["phase"], json!("failed"), "{fin}");
    assert_eq!(submits(&fake), 2, "der zweite Lauf hat nichts gestartet");
    db::ex("DELETE FROM endpoints WHERE slug='skep'", &[]);
    llmrouter::core::endpoints::invalidate();
}

#[tokio::test]
async fn skill_page_and_save_form_csrf() {
    let _g = SERIAL.lock().await;
    clean();
    let app = TestApp::spawn().await;
    let r = app.get("/skills").await;
    assert!(r.status().as_u16() == 303 || r.status().as_u16() == 200, "{}", r.status());
    let _html0 = app.get_text("/skills").await;
    // Ohne Login 303 → /login (client folgt nicht). Mit Session-Login erreichbar:
    app.signup("sk-page@example.org", common::PW).await;
    app.login("sk-page@example.org").await;
    let html = app.get_text("/skills").await;
    assert!(html.contains("Skills"), "Seite muss Skills zeigen");
    let Some(csrf) = TestApp::csrf_of(&html) else {
        panic!("kein CSRF-Token auf der Seite");
    };
    let r = app.post_form("/skills/save", &[("csrf", &csrf), ("slug", "seiten-skill"), ("name", "Seite"), ("instructions", "Seiten-Text."), ("promote", "1")]).await;
    assert!(r.status().is_success() || r.status().as_u16() == 303, "{}", r.status());
    let html2 = app.get_text("/skills").await;
    assert!(html2.contains("seiten-skill"), "gespeicherter Skill muss auf der Seite stehen");
    // Die Knöpfe der Seite gehen mit der Sitzung, nicht nur mit einem API-Key.
    let r = app.get("/skills/seiten-skill/export").await;
    assert_eq!((r.status().as_u16(), r.headers()["content-type"].to_str().unwrap()), (200, "application/zip"));
    app.post_form("/skills/seiten-skill/delete", &[("csrf", "falsch")]).await;
    let left = || db::q1("SELECT COUNT(*) n FROM skills WHERE slug='seiten-skill'", &[]).unwrap().i64("n");
    assert_eq!(left(), 1, "ohne gültiges CSRF-Token passiert nichts");
    app.post_form("/skills/seiten-skill/delete", &[("csrf", &csrf)]).await;
    assert_eq!(left(), 0);
}

/// Gesperrter Key beendet den Lauf sofort. Eine zu große Datei wird vor der Prüfung abgelehnt, nicht erst nach dem Lesen.
#[tokio::test]
async fn pipeline_stops_for_locked_keys_and_huge_files() {
    let _g = SERIAL.lock().await;
    let (env, _, fake) = video_env("sk-pipe10@example.org").await;
    let body = json!({"draft_model": "sk/video", "check_model": "sk/siehtvideo", "final_model": "sk/video", "prompt": "ein Fuchs", "max_attempts": 1});
    let (st, v) = jbody(env.post("/v1/media/pipelines", &body).await).await;
    assert_eq!(st, 201, "{v}");
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE user_id=?", &[&env.uid]);
    let id = v["id"].as_str().expect("id").to_string();
    let n = submits(&fake);
    for _ in 0..3 {
        db::ex("UPDATE skill_pipelines SET next_at=NULL, lease_owner=NULL, lease_until=NULL WHERE id=?", &[&id]);
        llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
    }
    assert_eq!(db::q1("SELECT phase FROM skill_pipelines WHERE id=?", &[&id]).expect("p").str("phase"), "failed");
    assert_eq!(submits(&fake), n);
    db::ex("UPDATE api_keys SET org_disabled=0 WHERE user_id=?", &[&env.uid]);

    // 300 MB ohne Inhalt auf der Platte; eingesetzt, sobald der Entwurf fertig ist.
    let (st, v) = jbody(env.post("/v1/media/pipelines", &body).await).await;
    assert_eq!(st, 201, "{v}");
    let id = v["id"].as_str().expect("id").to_string();
    let path = gen_dir().join("riesig.mp4");
    std::fs::File::create(&path).expect("datei").set_len(300 << 20).expect("len");
    let row = || db::q1("SELECT * FROM skill_pipelines WHERE id=?", &[&id]).expect("p");
    for _ in 0..40 {
        if row().str("phase") == "checking" {
            break;
        }
        db::ex("UPDATE skill_pipelines SET next_at=NULL, lease_owner=NULL, lease_until=NULL WHERE id=?", &[&id]);
        db::ex("UPDATE genmedia_jobs SET next_poll_at=0", &[]);
        llmrouter::ext::genmedia::worker::run_once().await;
        llmrouter::ext::skills::pipeline::run_once(env.app.state.clone()).await;
        small_sleep().await;
    }
    assert_eq!(row().str("phase"), "checking");
    db::ex("UPDATE genmedia_outputs SET file_path=?", &[&path.to_string_lossy().to_string()]);
    let fin = drive_pipeline(&env, &id, 6).await;
    assert!(row().str("error").contains("zu groß"), "{fin}");
    let _ = std::fs::remove_file(&path);
}
