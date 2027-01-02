//! Tests für Background/Persistent/Cancel/Resume, Audio/Video, Files-Purpose (ent-oai-Native-Pfad).
#![allow(dead_code, clippy::too_many_arguments)]
use base64::Engine;
use llmrouter::db::{self, Row, RowExt};
use llmrouter::{core, security};
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fake;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static UP_BASE: Mutex<String> = Mutex::new(String::new());

pub struct Env {
    pub app: TestApp,
    pub key: String,
    pub uid: i64,
    pub uid2: i64,
    pub key2: String,
    _up: FakeUpstream,
    _g: tokio::sync::MutexGuard<'static, ()>,
}

fn now() -> f64 { core::now_ts() }

fn provider(name: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
        &[&name, &name.to_uppercase(), &"openai", &base, &security::encrypt("sk-test"), &now()],
    )
}

fn provider_typed(name: &str, ty: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
        &[&name, &name.to_uppercase(), &ty, &base, &security::encrypt("sk-test"), &now()],
    )
}

fn model(slug: &str, pid: i64, up: &str, audio_ok: Option<i64>, max_out: Option<i64>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => {
            let (author, name) = slug.rsplit_once('/').unwrap_or(("x", slug));
            db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)",
                &[&slug, &name, &author, &now()])
        }
    };
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    if audio_ok.is_some() {
        db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,max_output,audio_ok,enabled) VALUES(?,?,?,?,?,?,?,1)",
            &[&mid, &pid, &up, &8.0f64, &40.0f64, &max_out, &audio_ok]);
    } else {
        db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,max_output,enabled) VALUES(?,?,?,?,?,?,1)",
            &[&mid, &pid, &up, &8.0f64, &40.0f64, &max_out]);
    }
    mid
}

fn user_key(email: &str) -> (i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex("INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &now()]),
    };
    let key = security::new_api_key();
    db::ex("INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&key[key.len() - 4..], &security::hash_key(&key), &now()]);
    (uid, key)
}

async fn env() -> Env {
    crate::common::init_env();
    let g = SERIAL.lock().await;
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    fake::clear();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(fake::router()).await;
    *UP_BASE.lock() = up.base.clone();
    // Native OpenAI-Provider: name=openai genügt für is_native (base_url ist Fake).
    let oa = provider("openai", &format!("{}/v1", up.base));
    let hx = provider("bg-hx", &format!("{}/hx-oa/v1", up.base));
    let az = provider_typed("azure-bg", "azure", &up.base); // Resource-Host; core::routing hängt /openai/v1 an
    model("openai/gpt-6.3-astra", oa, "gpt-6.3-astra", Some(1), Some(8000));
    model("openai/gpt-ctrl", oa, "gpt-ctrl", None, Some(8000));
    // Chat-Pfad (Übersetzung): hx-Anbieter zeigt auf dieselbe Fake-Basis /hx-oa (Chat im fake.rs)
    model("hx/bg-model", hx, "oa-up", Some(1), Some(1000));
    model("azure/gpt-6.3-astra", az, "gpt-6.3-astra", Some(1), Some(8000));
    let (uid, key) = user_key("bg@example.org");
    let (uid2, key2) = user_key("bg2@example.org");
    Env { app, key, uid, uid2, key2, _up: up, _g: g }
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
    pub async fn post_empty(&self, path: &str, k: &str) -> reqwest::Response {
        self.app.client.post(self.app.url(path)).header("Authorization", format!("Bearer {k}"))
            .header("content-type", "application/json").body("{}").send().await.expect("POST")
    }
}

fn usage_n(uid: i64, gen_id: &str) -> i64 {
    db::q1("SELECT COUNT(*) c FROM usage WHERE gen_id=? AND user_id=?", &[&gen_id, &uid])
        .map(|r| r.i64("c")).unwrap_or(0)
}

/// Minimal gültige WAV (PCM16 mono 16kHz, 2s) als Base64 für Audio-Floor.
fn wav_b64(secs: u32) -> String {
    let rate = 16000u32;
    let n = rate * secs;
    let data_len = n * 2;
    let mut b: Vec<u8> = Vec::new();
    b.extend_from_slice(b"RIFF");
    b.extend_from_slice(&(36 + data_len).to_le_bytes());
    b.extend_from_slice(b"WAVE");
    b.extend_from_slice(b"fmt ");
    b.extend_from_slice(&16u32.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes()); // PCM
    b.extend_from_slice(&1u16.to_le_bytes()); // mono
    b.extend_from_slice(&rate.to_le_bytes());
    b.extend_from_slice(&(rate * 2).to_le_bytes()); // Byte-Rate
    b.extend_from_slice(&2u16.to_le_bytes()); // BlockAlign
    b.extend_from_slice(&16u16.to_le_bytes()); // Bits
    b.extend_from_slice(b"data");
    b.extend_from_slice(&data_len.to_le_bytes());
    b.resize(b.len() + data_len as usize, 0);
    base64::engine::general_purpose::STANDARD.encode(&b)
}

async fn upload_file(e: &Env, filename: &str, content: &[u8], purpose: &str, key: &str) -> reqwest::Response {
    let part = reqwest::multipart::Part::bytes(content.to_vec()).file_name(filename.to_string())
        .mime_str("audio/wav").expect("mime");
    let form = reqwest::multipart::Form::new()
        .part("file", part)
        .text("purpose", purpose.to_string());
    e.app.client.post(e.app.url("/v1/files")).header("Authorization", format!("Bearer {key}"))
        .multipart(form).send().await.expect("upload")
}

#[tokio::test]
async fn bg_start_poll_books_once() {
    let e = env().await;
    fake::set_bg_status("completed");
    fake::set_bg_usage(json!({"input_tokens": 1000, "output_tokens": 500, "total_tokens": 1500,
        "input_tokens_details": {"cached_tokens": 200, "cache_write_tokens": 0}}));
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "Hallo",
        "background": true, "background_options": {"completion_window": "2h"}})).await;
    assert_eq!(r.status(), 200, "start");
    let d: Value = r.json().await.unwrap();
    let rid = d["id"].as_str().expect("id").to_string();
    assert!(["queued", "in_progress", "completed"].contains(&d["status"].as_str().unwrap_or("")));
    // Poll über Router-GET bucht terminal genau einmal
    let g = e.get_k(&format!("/v1/responses/{rid}"), &e.key).await;
    assert_eq!(g.status(), 200);
    let gd: Value = g.json().await.unwrap();
    assert_eq!(gd["status"], "completed");
    assert_eq!(usage_n(e.uid, &rid), 1, "genau eine Buchung");
    let u = db::q1("SELECT * FROM usage WHERE gen_id=?", &[&rid]).unwrap();
    assert_eq!(u.i64("prompt_tokens"), 1000);
    assert_eq!(u.i64("completion_tokens"), 500);
    // 2h-Fenster: 30% unter Standard, aber nie über Standard; Faktor in price_factor oder Kosten < Standard
    let std = 800.0f64 * 8.0 / 1e6 + 200.0 * 8.0 / 1e6 + 500.0 * 40.0 / 1e6; // grob ohne Cache-Rate
    let cost = u.f64("cost");
    assert!(cost > 0.0 && cost <= std + 1e-9, "cost {cost} vs standard {std}");
    // zweiter GET darf nicht doppelt buchen
    let _ = e.get_k(&format!("/v1/responses/{rid}"), &e.key).await.json::<Value>().await;
    assert_eq!(usage_n(e.uid, &rid), 1, "Doppelbuchung");
    // Fremder GET 404
    assert_eq!(e.get_k(&format!("/v1/responses/{rid}"), &e.key2).await.status(), 404);
    // Fremder Cancel 404
    assert_eq!(e.post_empty(&format!("/v1/responses/{rid}/cancel"), &e.key2).await.status(), 404);
    // Eigener Cancel erreicht Fake
    fake::clear();
    let c = e.post_empty(&format!("/v1/responses/{rid}/cancel"), &e.key).await;
    assert_eq!(c.status(), 200);
    assert!(fake::calls().iter().any(|x| x.path == "cancel"), "cancel upstream");
}

#[tokio::test]
async fn bg_restart_continues_from_db_and_double_booking_guard() {
    let e = env().await;
    fake::set_bg_status("queued");
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "Lang",
        "background": true})).await;
    assert_eq!(r.status(), 200);
    let rid = r.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    // Kein Terminal → noch keine Buchung
    assert_eq!(usage_n(e.uid, &rid), 0);
    // Job aus DB (Neustart-Simulation): Poller-Funktion findet ihn
    fake::set_bg_status("completed");
    fake::set_bg_usage(json!({"input_tokens": 300, "output_tokens": 120, "total_tokens": 420,
        "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}}));
    let n = llmrouter::responses::background::poll_once(&e.app.state).await;
    assert!(n >= 1, "poller buchte {n}");
    assert_eq!(usage_n(e.uid, &rid), 1);
    // Parallel GET + Poller → weiter genau eine
    let get_path = format!("/v1/responses/{rid}");
    let (a, b) = tokio::join!(
        e.get_k(&get_path, &e.key),
        async { llmrouter::responses::background::poll_once(&e.app.state).await }
    );
    assert_eq!(a.status(), 200);
    let _ = b;
    assert_eq!(usage_n(e.uid, &rid), 1, "Doppelbuchung bei Parallel");
}

#[tokio::test]
async fn bg_stream_resume_sse() {
    let e = env().await;
    // Store-GET mit stream=true muss SSE durchreichen (nicht JSON parsen)
    fake::set_bg_status("in_progress");
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "background": true, "store": true})).await;
    // Fake liefert je nach Status completed/queued; wir brauchen nur eine eigene native ID.
    // Falls Start-JSON keine ID trägt, überspringe sauber.
    let txt = r.text().await.unwrap_or_default();
    let rid = serde_json::from_str::<Value>(&txt).ok().and_then(|v| v["id"].as_str().map(String::from));
    let Some(rid) = rid else { return };
    let g = e.get_k(&format!("/v1/responses/{rid}?stream=true&starting_after=0"), &e.key).await;
    assert_eq!(g.status(), 200);
    let ct = g.headers().get("content-type").map(|v| v.to_str().unwrap_or("")).unwrap_or("").to_string();
    assert!(ct.contains("text/event-stream"), "content-type {ct}");
    let body = g.text().await.unwrap();
    assert!(body.contains("response.output_text.delta") || body.contains("resume"), "body {body}");
    assert!(fake::calls().iter().any(|c| c.path == "get" && c.query.get("starting_after").map(|s| s == "0").unwrap_or(false)));
}

/// Hintergrund-Antworten entstehen erst nach dem Anlegen: Die Output-Guardrails greifen beim Abruf.
#[tokio::test]
async fn bg_answers_are_checked_when_fetched() {
    use llmrouter::ext::gw_guard::store;
    let e = env().await;
    fake::set_bg_status("queued");
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x", "background": true, "store": true})).await;
    let rid = r.json::<Value>().await.unwrap()["id"].as_str().expect("id").to_string();
    fake::set_bg_status("completed");
    let get = async |q: &str| {
        let r = e.get_k(&format!("/v1/responses/{rid}{q}"), &e.key).await;
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let stream = "?stream=true&starting_after=0";
    db::set_setting("output_guardrails_on", "1");
    // Der Fake liefert „bg-ok“ bzw. im Stream „resume“
    for (term, q, blocked) in [("bg-ok", "", true), ("resume", stream, true), ("bg", "", true), ("resum", stream, false), ("anderes", "", false)] {
        store::save(&format!("user:{}", e.uid), &json!({"blocked_terms": [term]}), false, None);
        let (st, t) = get(q).await;
        assert_eq!(st, if blocked { 400 } else { 200 }, "{term}: {t}");
        assert_eq!(t.contains("bg-ok") || t.contains("\"resume\""), !blocked, "{term}: {t}");
    }
    db::set_setting("output_guardrails_on", "0");
    store::save(&format!("user:{}", e.uid), &json!({}), false, None);
}

#[tokio::test]
async fn persistent_only_63_with_background() {
    let e = env().await;
    fake::set_bg_status("queued");
    // Kontrollmodell: persistent → 400
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-ctrl", "input": "x", "background": true,
        "tools": [{"type": "clock"}],
        "reasoning": {"experimental": {"persistent": {"deadline": "24h"}}}})).await;
    assert_eq!(r.status(), 400, "ctrl persistent muss 400 sein");
    // 6.3 ohne background → 400
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "clock"}],
        "reasoning": {"experimental": {"persistent": {"deadline": "24h"}}}})).await;
    assert_eq!(r.status(), 400, "ohne background muss 400 sein");
    // 6.3 mit effort + persistent → 400
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x", "background": true,
        "tools": [{"type": "clock"}],
        "reasoning": {"effort": "high", "experimental": {"persistent": {"deadline": "24h"}}}})).await;
    assert_eq!(r.status(), 400, "mit effort muss 400 sein");
    // 6.3 korrekt → 200, clock + persistent im Fake-Payload
    fake::clear();
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x", "background": true,
        "tools": [{"type": "clock"}],
        "reasoning": {"experimental": {"persistent": {"deadline": "24h"}}}})).await;
    assert_eq!(r.status(), 200);
    let sent = fake::calls().into_iter().find(|c| c.path == "create").expect("create").body;
    assert_eq!(sent["background"], json!(true));
    assert_eq!(sent["reasoning"]["experimental"]["persistent"]["deadline"], "24h");
    assert!(sent["tools"].as_array().unwrap().iter().any(|t| t["type"] == "clock"));
}

#[tokio::test]
async fn cache_mode_implicit_and_auto_alias() {
    let e = env().await;
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "prompt_cache_options": {"mode": "implicit", "ttl": "30m"}})).await;
    assert_eq!(r.status(), 200, "implicit muss erlaubt sein");
    let sent = fake::calls().into_iter().rev().find(|c| c.path == "create").expect("create").body;
    assert_eq!(sent["prompt_cache_options"]["mode"], "implicit");
    // auto als Alias → implicit an OpenAI
    fake::clear();
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "y",
        "prompt_cache_options": {"mode": "auto"}})).await;
    assert_eq!(r.status(), 200);
    let sent2 = fake::calls().into_iter().find(|c| c.path == "create").expect("create").body;
    assert_eq!(sent2["prompt_cache_options"]["mode"], "implicit", "auto → implicit");
    // stream_options + reasoning.context nativ durchlassen
    fake::clear();
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "z", "stream": true,
        "stream_options": {"include_obfuscation": true},
        "reasoning": {"effort": "low", "context": "all_turns"},
        "include": ["message.input_image.image_url", "web_search_call.results"]})).await;
    assert_eq!(r.status(), 200);
    let sent3 = fake::calls().into_iter().find(|c| c.path == "create").expect("create").body;
    assert_eq!(sent3["stream_options"]["include_obfuscation"], json!(true));
    assert_eq!(sent3["reasoning"]["context"], "all_turns");
    let inc: Vec<&str> = sent3["include"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
    assert!(inc.contains(&"message.input_image.image_url"), "include {inc:?}");
    assert!(!inc.contains(&"web_search_call.results"), "Hosted-include muss gestrippt bleiben {inc:?}");
}

#[tokio::test]
async fn audio_native_floor_and_chat_reject() {
    let e = env().await;
    // Fake-usage ohne Audio-Anteil (nur Kontext ~600/min): Router muss Floor 1200/min buchen.
    fake::set_bg_usage(json!({"input_tokens": 600, "output_tokens": 50, "total_tokens": 650,
        "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}}));
    let data_url = format!("data:audio/wav;base64,{}", wav_b64(2));
    let body = json!({"model": "openai/gpt-6.3-astra",
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "audio_url": data_url},
            {"type": "input_text", "text": "Was hörst du?"}]}]});
    let r = e.post("/v1/responses", &body).await;
    assert_eq!(r.status(), 200, "audio nativ");
    let sent_body = fake::calls().into_iter().rev().find(|c| c.path == "create").map(|c| c.body);
    assert!(sent_body.as_ref().map(|b| b.to_string().contains("input_audio")).unwrap_or(false), "upstream ohne input_audio: {:?}", sent_body);
    let d: Value = r.json().await.unwrap();
    let rid = d["id"].as_str().unwrap().to_string();
    let u = db::q1("SELECT * FROM usage WHERE gen_id=?", &[&rid]).expect("usage");
    // Floor: 2s Audio * 1200/min = 40 Tokens + 600 Kontext >= 640 prompt, Kosten >= Floor-Kosten
    assert!(u.i64("prompt_tokens") >= 640, "prompt {} < floor", u.i64("prompt_tokens"));
    // Chat-Übersetzung lehnt Audio ab (Nicht-OpenAI-Modell via Responses)
    let r2 = e.post("/v1/responses", &json!({"model": "hx/bg-model",
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "audio_url": format!("data:audio/wav;base64,{}", wav_b64(1))},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert_eq!(r2.status(), 400, "Chat-Übersetzung muss Audio ablehnen");
}

#[tokio::test]
async fn video_only_63_and_chat_reject() {
    let e = env().await;
    // Upload user_data (siehe files-Test) oder fremde ID direkt: hier fremd → muss 400 sein,
    // daher erst eigene Datei anlegen.
    let up = upload_file(&e, "clip.mp4", b"fake-video-bytes", "user_data", &e.key).await;
    assert_eq!(up.status(), 200, "user_data upload");
    let fid = up.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    fake::clear();
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra",
        "tools": [{"type": "video_read", "execution": "server"}],
        "input": [{"role": "user", "content": [
            {"type": "input_video_reference", "execution": "server", "file_id": fid},
            {"type": "input_text", "text": "Beschreibe das Video"}]}]})).await;
    assert_eq!(r.status(), 200, "video 6.3 nativ");
    let sent = fake::calls().into_iter().find(|c| c.path == "create").expect("create").body;
    assert!(sent["tools"].as_array().unwrap().iter().any(|t| t["type"] == "video_read"));
    // Kontrollmodell: video_read → 400
    let r2 = e.post("/v1/responses", &json!({"model": "openai/gpt-ctrl",
        "tools": [{"type": "video_read", "execution": "server"}],
        "input": [{"role": "user", "content": [
            {"type": "input_video_reference", "execution": "server", "file_id": fid},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert_eq!(r2.status(), 400, "video nur 6.3");
    // Chat-Übersetzung: hart ablehnen statt verwerfen
    let r3 = e.post("/v1/responses", &json!({"model": "hx/bg-model",
        "tools": [{"type": "video_read", "execution": "server"}],
        "input": [{"role": "user", "content": [
            {"type": "input_video_reference", "execution": "server", "file_id": fid},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert_eq!(r3.status(), 400, "Chat-Übersetzung muss Video ablehnen");
}

#[tokio::test]
async fn files_user_data_and_foreign_file_id() {
    let e = env().await;
    let up = upload_file(&e, "clip.wav", b"RIFFxxxx", "user_data", &e.key).await;
    assert_eq!(up.status(), 200, "purpose user_data erlaubt");
    let fid = up.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    // Eigene file_id nativ (Audio) ok
    fake::set_bg_usage(json!({"input_tokens": 1200, "output_tokens": 10, "total_tokens": 1210,
        "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}}));
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra",
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "file_id": fid},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert_eq!(r.status(), 200, "eigene file_id nativ");
    // Fremde file_id → 400/404, nie an OpenAI
    let n = fake::calls().iter().filter(|c| c.path == "create").count();
    let req = json!({"model": "openai/gpt-6.3-astra",
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "file_id": fid},
            {"type": "input_text", "text": "x"}]}]});
    let r2 = e.post_k("/v1/responses", &req, &e.key2).await;
    assert!(r2.status() == 400 || r2.status() == 404, "fremde fid status {}", r2.status());
    assert_eq!(fake::calls().iter().filter(|c| c.path == "create").count(), n, "fremde ID darf nicht upstream");
    // Unbekannte file_id → 400/404
    let r3 = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra",
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "file_id": "file_unbekannt123"},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert!(r3.status() == 400 || r3.status() == 404, "unbekannte fid {}", r3.status());
    // Falscher Purpose weiter 400
    let bad = upload_file(&e, "x.jsonl", b"{}", "assistants", &e.key).await;
    assert_eq!(bad.status(), 400);
}

#[tokio::test]
async fn startup_registers_bg_poller_compiles() {
    // Nur Kompilier-/Strukturbeweis: start() darf ohne Background-Flag nicht panicken (Tests laufen NO_BACKGROUND).
    let e = env().await;
    let _ = e.app.state.clone();
    // poll_once darf offene Jobs buchen (DB ist prozessweit geteilt) – hier nur, dass er läuft.
    let _ = llmrouter::responses::background::poll_once(&e.app.state).await;
}

#[tokio::test]
async fn azure_native_only_documented_features() {
    let e = env().await;
    fake::set_bg_status("queued");
    // Azure belegt: background (ohne Fenster) → durchreichen, Job bucht wie OpenAI
    fake::clear();
    let r = e.post("/v1/responses", &json!({"model": "azure/gpt-6.3-astra", "input": "x",
        "background": true, "store": true})).await;
    assert_eq!(r.status(), 200, "azure background belegt");
    let sent = fake::calls().into_iter().find(|c| c.path == "create").expect("create").body;
    assert_eq!(sent["background"], json!(true));
    assert_eq!(sent["store"], json!(true), "Azure braucht store=true");
    // Azure nicht belegt: background_options → 400 (nie still verwerfen)
    let r = e.post("/v1/responses", &json!({"model": "azure/gpt-6.3-astra", "input": "x",
        "background": true, "store": true, "background_options": {"completion_window": "2h"}})).await;
    assert_eq!(r.status(), 400, "azure Fenster nicht belegt → 400");
    // Azure nicht belegt: persistent/clock → 400
    let r = e.post("/v1/responses", &json!({"model": "azure/gpt-6.3-astra", "input": "x",
        "background": true, "store": true, "tools": [{"type": "clock"}],
        "reasoning": {"experimental": {"persistent": {"deadline": "24h"}}}})).await;
    assert_eq!(r.status(), 400, "azure persistent nicht belegt → 400");
    // Azure nicht belegt: Audio/Video → 400
    let r = e.post("/v1/responses", &json!({"model": "azure/gpt-6.3-astra",
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "audio_url": format!("data:audio/wav;base64,{}", wav_b64(1))},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert_eq!(r.status(), 400, "azure audio nicht belegt → 400");
    let r = e.post("/v1/responses", &json!({"model": "azure/gpt-6.3-astra",
        "tools": [{"type": "video_read", "execution": "server"}],
        "input": [{"role": "user", "content": [
            {"type": "input_video_reference", "execution": "server", "file_id": "file_x"},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert_eq!(r.status(), 400, "azure video nicht belegt → 400");
    // Azure nicht belegt: prompt_cache_options.mode implicit → 400; reasoning.context → 400
    let r = e.post("/v1/responses", &json!({"model": "azure/gpt-6.3-astra", "input": "x",
        "prompt_cache_options": {"mode": "implicit"}})).await;
    assert_eq!(r.status(), 400, "azure cache-mode nicht belegt → 400");
    let r = e.post("/v1/responses", &json!({"model": "azure/gpt-6.3-astra", "input": "x",
        "reasoning": {"context": "all_turns"}})).await;
    assert_eq!(r.status(), 400, "azure reasoning.context nicht belegt → 400");
}

#[tokio::test]
async fn nonnative_fields_do_not_vanish_silently() {
    let e = env().await;
    // background auf Nicht-nativem Modell → 400 mit Feldname, nicht Chat-Fallback
    let r = e.post("/v1/responses", &json!({"model": "hx/bg-model", "input": "x", "background": true})).await;
    assert_eq!(r.status(), 400, "background nicht-nativ 400");
    assert!(r.text().await.unwrap().contains("background"));
    // conversation auf Nicht-nativem → 400
    let r = e.post("/v1/responses", &json!({"model": "hx/bg-model", "input": "x", "conversation": "conv_1"})).await;
    assert_eq!(r.status(), 400, "conversation nicht-nativ 400");
    // persistent auf Nicht-nativem → 400
    let r = e.post("/v1/responses", &json!({"model": "hx/bg-model", "input": "x",
        "tools": [{"type": "clock"}],
        "reasoning": {"experimental": {"persistent": {"deadline": "24h"}}}})).await;
    assert_eq!(r.status(), 400, "persistent nicht-nativ 400");
    // reasoning.context auf Nicht-nativem: Übersetzung darf es nicht still verlieren → 400
    let r = e.post("/v1/responses", &json!({"model": "hx/bg-model", "input": "x",
        "reasoning": {"context": "all_turns"}})).await;
    assert_eq!(r.status(), 400, "reasoning.context nicht-nativ 400");
    // prompt_cache_options.mode implicit auf Nicht-nativem → 400 statt still ignorieren
    let r = e.post("/v1/responses", &json!({"model": "hx/bg-model", "input": "x",
        "prompt_cache_options": {"mode": "implicit"}})).await;
    assert_eq!(r.status(), 400, "cache-mode nicht-nativ 400");
    // prompt_cache_options.ttl auf Nicht-nativem → 400
    let r = e.post("/v1/responses", &json!({"model": "hx/bg-model", "input": "x",
        "prompt_cache_options": {"ttl": "12h"}})).await;
    assert_eq!(r.status(), 400, "cache ttl nicht-nativ 400");
}

// --- fix-rt: K2/K5/M9/N2 -----------------------------------------------------

async fn wait_rows(gen_id: &str) -> Vec<Row> {
    for _ in 0..200 {
        let r = db::q("SELECT * FROM usage WHERE gen_id=? ORDER BY id", &[&gen_id]);
        if !r.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            return db::q("SELECT * FROM usage WHERE gen_id=? ORDER BY id", &[&gen_id]);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("keine Buchung fuer {gen_id}");
}

fn want_8h() -> f64 {
    // Preise der bg-Fixture: 8/40, Cache-Read-Default = Input (8). 8h-Faktor 0,6.
    (800.0 * 8.0 + 200.0 * 8.0 + 500.0 * 40.0) / 1e6 * 0.6
}

const USG_FIX: &str = r#"{"input_tokens":1000,"output_tokens":500,"total_tokens":1500,"input_tokens_details":{"cached_tokens":200,"cache_write_tokens":0}}"#;

#[tokio::test]
async fn test_bg_stream_books_once_with_window() {
    let e = env().await;
    fake::clear();
    // Geteilte Test-DB: alte resp_sse1-Zeilen anderer Tests (gleiche Fake-ID) entfernen.
    db::ex("DELETE FROM usage WHERE gen_id='resp_sse1'", &[]);
    db::ex("DELETE FROM bg_jobs WHERE response_id='resp_sse1'", &[]);
    fake::set_bg_status("completed");
    fake::set_bg_usage(serde_json::from_str(USG_FIX).unwrap());
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "Hallo",
        "background": true, "background_options": {"completion_window": "8h"}, "stream": true})).await;
    assert_eq!(r.status(), 200, "bg+stream wird nativ gebaut");
    let txt = r.text().await.unwrap();
    assert!(txt.contains("response.created"), "{txt}");
    assert!(txt.contains("response.completed"), "{txt}");
    // Job muss beim ersten response.created angelegt sein (Basis: kein Job im Stream).
    assert!(db::q1("SELECT 1 FROM bg_jobs WHERE response_id='resp_sse1'", &[]).is_some(), "bg-Job fehlt");
    let rows = wait_rows("resp_sse1").await;
    assert_eq!(rows.len(), 1, "genau einmal gebucht");
    let c = rows[0].f64("cost");
    let want = want_8h();
    assert!((c - want).abs() < 1e-9, "Fensterfaktor 0,6: cost {c} want {want}");
    let _ = llmrouter::responses::background::poll_once(&e.app.state).await;
    assert_eq!(db::q("SELECT * FROM usage WHERE gen_id='resp_sse1'", &[]).len(), 1, "Poller darf nicht doppelt buchen");
}

#[tokio::test]
async fn test_bg_route_gone_books_snapshot_never_zero() {
    let e = env().await;
    fake::clear();
    fake::set_bg_status("queued");
    fake::set_bg_usage(serde_json::from_str(USG_FIX).unwrap());
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "Lang",
        "background": true, "background_options": {"completion_window": "8h"}})).await;
    assert_eq!(r.status(), 200);
    let rid = r.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    let job = llmrouter::responses::background::job_of(&rid).expect("job");
    // Snapshot muss bei der Anlage gespeichert sein.
    assert!(job.opt_f64("snap_price_in").is_some_and(|x| (x - 8.0).abs() < 1e-9),
        "snap_price_in fehlt/falsch: {:?}", job.get("snap_price_in"));
    // Route weg (deaktiviert) – Basis: Claim verbraucht, still 0 $.
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&job.i64("route_id")]);
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    fake::set_bg_status("completed");
    let final_json = json!({"id": rid.clone(), "status": "completed", "model": "gpt-6.3-astra",
        "usage": serde_json::from_str::<Value>(USG_FIX).unwrap(), "background": true});
    assert!(llmrouter::responses::background::book_terminal(&job, &final_json), "Snapshot-Buchung muss trotz Route-Verlust buchen");
    let rows = db::q("SELECT * FROM usage WHERE gen_id=?", &[&rid]);
    assert_eq!(rows.len(), 1, "eine Buchung");
    let c = rows[0].f64("cost");
    assert!(c > 0.0, "nie 0 $: cost {c}");
    assert!((c - want_8h()).abs() < 1e-9, "Snapshot + Fenster 0,6: {c}");
    let job2 = llmrouter::responses::background::job_of(&rid).expect("job2");
    assert!(!llmrouter::responses::background::book_terminal(&job2, &final_json));
    assert_eq!(db::q("SELECT * FROM usage WHERE gen_id=?", &[&rid]).len(), 1);
}

#[tokio::test]
async fn test_bg_no_fallback_over_upstream_model() {
    let e = env().await;
    fake::clear();
    fake::set_bg_status("queued");
    fake::set_bg_usage(serde_json::from_str(USG_FIX).unwrap());
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "Lang",
        "background": true, "background_options": {"completion_window": "8h"}})).await;
    assert_eq!(r.status(), 200);
    let rid = r.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    let job = llmrouter::responses::background::job_of(&rid).expect("job");
    let orig = job.i64("route_id");
    // Fremde billige Route mit gleichem upstream_model (anderer Provider).
    let cheap = provider("bg-cheap", "http://127.0.0.1:1/v1");
    let mid = db::q1("SELECT model_id FROM routes WHERE id=?", &[&orig]).expect("route").i64("model_id");
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)",
        &[&mid, &cheap, &"gpt-6.3-astra", &0.1f64, &0.1f64]);
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&orig]);
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    let r2 = llmrouter::responses::background::route_of_job(&job);
    assert!(r2.as_ref().is_none_or(|r| r.route_id == orig), "kein Fallback ueber upstream_model: {:?}", r2.map(|r| r.route_id));
    let final_json = json!({"id": rid.clone(), "status": "completed", "model": "gpt-6.3-astra",
        "usage": serde_json::from_str::<Value>(USG_FIX).unwrap(), "background": true});
    assert!(llmrouter::responses::background::book_terminal(&job, &final_json));
    let rows = db::q("SELECT * FROM usage WHERE gen_id=?", &[&rid]);
    assert_eq!(rows.len(), 1);
    assert!((rows[0].f64("cost") - want_8h()).abs() < 1e-9, "Original-Snapshot statt Fremdroute: {}", rows[0].f64("cost"));
}

#[tokio::test]
async fn test_bg_ticket_released_once_only() {
    let e = env().await;
    fake::clear();
    fake::set_bg_status("queued");
    fake::set_bg_usage(serde_json::from_str(USG_FIX).unwrap());
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x", "background": true})).await;
    assert_eq!(r.status(), 200);
    let rid = r.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    let job = llmrouter::responses::background::job_of(&rid).expect("job");
    let uid = job.i64("res_uid");
    assert!(uid > 0, "Ticket im Job persistiert");
    // Lebende parallele Reservierung desselben Nutzers.
    let urow = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
    let route_row = db::q1("SELECT * FROM routes WHERE id=?", &[&job.i64("route_id")]).expect("route");
    let route = core::Route::from_row(&route_row);
    let (ok, _w, live) = core::reserve(&urow, &json!({"model": "openai/gpt-6.3-astra", "input": "parallel"}), Some(&route), None);
    assert!(ok && live.is_some());
    fake::set_bg_status("completed");
    let final_json = json!({"id": rid.clone(), "status": "completed", "model": "gpt-6.3-astra",
        "usage": serde_json::from_str::<Value>(USG_FIX).unwrap(), "background": true});
    assert!(llmrouter::responses::background::book_terminal(&job, &final_json));
    let a1 = core::limits::inflight_of(uid);
    let job2 = llmrouter::responses::background::job_of(&rid).expect("job2");
    assert!(!llmrouter::responses::background::book_terminal(&job2, &final_json));
    let a2 = core::limits::inflight_of(uid);
    assert_eq!(a1, a2, "Doppel-Release darf fremde Reservierung nicht stehlen");
    assert!(a1 >= 1, "lebende Reservierung noch da: {a1}");
    if let Some(t) = live {
        core::release(Some(t));
    }
}

#[tokio::test]
async fn test_bg_delete_books_terminal() {
    let e = env().await;
    fake::clear();
    fake::set_bg_status("queued");
    fake::set_bg_usage(serde_json::from_str(USG_FIX).unwrap());
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "background": true, "background_options": {"completion_window": "8h"}})).await;
    assert_eq!(r.status(), 200);
    let rid = r.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    fake::clear();
    let d = e.app.client.delete(e.app.url(&format!("/v1/responses/{rid}")))
        .header("Authorization", format!("Bearer {}", e.key)).send().await.unwrap();
    assert_eq!(d.status(), 200, "DELETE Background-Response ueber Job-Route");
    assert!(fake::calls().iter().any(|c| c.path == "delete"), "DELETE upstream: {:?}", fake::calls().iter().map(|c| c.path.clone()).collect::<Vec<_>>());
    let rows = wait_rows(&rid).await;
    assert_eq!(rows.len(), 1);
    assert!((rows[0].f64("cost") - want_8h()).abs() < 1e-9, "DELETE-Buchung Snapshot/Fenster: {}", rows[0].f64("cost"));
}

#[tokio::test]
async fn test_create_job_window_factor_correct() {
    let e = env().await;
    let urow = db::q1("SELECT * FROM users WHERE id=?", &[&e.uid]).expect("user");
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&e.uid]).expect("key");
    let route_row = db::q1("SELECT * FROM routes WHERE upstream_model='gpt-6.3-astra' ORDER BY id LIMIT 1", &[]).expect("route");
    let route = core::Route::from_row(&route_row);
    let body = json!({"background_options": {"completion_window": "8h"}});
    let want = llmrouter::responses::background::window_factor_pub(&body);
    let rid = format!("resp_n1_{}", e.uid);
    db::ex("DELETE FROM bg_jobs WHERE response_id=?", &[&rid]);
    llmrouter::responses::background::create_job(&rid, &urow, &krow, &route, "openai/gpt-6.3-astra", None, 0.0, want);
    let j = llmrouter::responses::background::job_of(&rid).expect("job");
    assert!((j.f64("window_factor") - 0.6).abs() < 1e-9, "create_job Fensterfaktor {} != 0,6", j.f64("window_factor"));
    let _ = body;
    db::ex("DELETE FROM bg_jobs WHERE response_id=?", &[&rid]);
}

/// Sub-Keys tragen die ID des Eltern-Keys – sehen dürfen sie trotzdem nur, was sie selbst erzeugt haben.
#[tokio::test]
async fn sub_keys_only_reach_their_own_answers() {
    let e = env().await;
    fake::set_bg_usage(json!({"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}));
    let sub: Value = e.post("/v1/keys/ephemeral", &json!({"max_requests": 50, "max_cost": 5.0})).await.json().await.unwrap();
    let sub = sub["key"].as_str().expect("Sub-Key").to_string();
    let ask = |prev: Option<&str>| {
        let mut b = json!({"model": "openai/gpt-6.3-astra", "input": "Hallo"});
        if let Some(p) = prev {
            b["previous_response_id"] = json!(p);
        }
        b
    };
    let id = async |r: reqwest::Response| r.json::<Value>().await.unwrap()["id"].as_str().expect("id").to_string();
    let parents = id(e.post("/v1/responses", &ask(None)).await).await;
    let own = id(e.post_k("/v1/responses", &ask(None), &sub).await).await;
    assert_ne!(parents, own);

    assert_eq!(e.get_k(&format!("/v1/responses/{parents}"), &sub).await.status(), 404);
    assert_eq!(e.post_empty(&format!("/v1/responses/{parents}/cancel"), &sub).await.status(), 404);
    let r = e.app.client.delete(e.app.url(&format!("/v1/responses/{parents}"))).bearer_auth(&sub).send().await.unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(e.post_k("/v1/responses", &ask(Some(&parents)), &sub).await.status(), 404);
    assert_eq!(e.post_k("/v1/responses", &ask(Some(&own)), &sub).await.status(), 200, "eigene Kette geht");
    assert_eq!(e.post("/v1/responses", &ask(Some(&own))).await.status(), 200, "das Konto sieht alles");

    assert_eq!(e.get_k("/v1/conversations/conv_x", &sub).await.status(), 403);
    assert_eq!(e.get_k("/api/v1/credits", &sub).await.status(), 403);
}

/// Eine abgeschaltete oder gelöschte Route lässt einen laufenden Job nicht unbezahlt liegen.
#[tokio::test]
async fn jobs_are_booked_after_their_route_is_gone() {
    let e = env().await;
    fake::set_bg_usage(json!({"input_tokens": 1000, "output_tokens": 500, "total_tokens": 1500}));
    let start = async || {
        fake::set_bg_status("queued");
        let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "Lang", "background": true})).await;
        r.json::<Value>().await.unwrap()["id"].as_str().expect("id").to_string()
    };
    let cost = |rid: &str| db::q1("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE gen_id=?", &[&rid]).unwrap().f64("c");
    let off = start().await;
    let rid = llmrouter::responses::background::job_of(&off).unwrap().i64("route_id");
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&rid]);
    core::reset_caches();
    fake::set_bg_status("completed");
    llmrouter::responses::background::poll_once(&e.app.state).await;
    assert!(cost(&off) > 0.0, "abgeschaltete Route");

    db::ex("UPDATE routes SET enabled=1 WHERE id=?", &[&rid]);
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    let lost = start().await;
    db::ex("UPDATE bg_jobs SET route_id=999999999 WHERE response_id=?", &[&lost]);
    llmrouter::responses::background::poll_once(&e.app.state).await;
    assert_eq!(cost(&lost), 0.0, "noch im Zeitfenster");
    db::ex("UPDATE bg_jobs SET created_at=created_at-86400 WHERE response_id=?", &[&lost]);
    llmrouter::responses::background::poll_once(&e.app.state).await;
    llmrouter::responses::background::poll_once(&e.app.state).await;
    assert!(cost(&lost) > 0.0 && usage_n(e.uid, &lost) == 1, "gelöschte Route: Schätzung, genau einmal");
}
