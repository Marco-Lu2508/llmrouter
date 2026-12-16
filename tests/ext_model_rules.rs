//! Modell-Regeln pro Abteilung und Nutzer (ent-mrules): Sperr-/Freigabe-Muster, Vererbung,
//! alle Eingänge. Testlauf rot: 2026-12-16 gegen Basis 069315d:
//! `cargo-slot.sh test --test ext_model_rules` → Compile-Fehler: Spalten blocked_models/allowed_tiers
//! an departments + users.blocked_models fehlen, core::models::{model_rule,permitted_filter,
//! allowed_tiers_for,parse_patterns,validate_patterns,invalidate_rule_cache} fehlen.
mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "batch/fake.rs"]
mod bfake;

use std::collections::HashMap;
use std::sync::Mutex;

use axum::{Json, Router, http::HeaderMap};
use futures::StreamExt;
use llmrouter::core;
use llmrouter::core::models::{clean_slug, model_rule, parse_patterns};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::org::model as orgmodel;
use llmrouter::security;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;

use common::TestApp;
use fix::*;


fn login_user(tag: &str) -> String {
    format!("mr-{tag}@firma.de")
}

/// Nutzer mit exempt + Key anlegen; Abteilung setzen; Spalten geben.
fn user(tag: &str, role: &str, dept: Option<i64>, allowed: Option<&str>, blocked: Option<&str>, tiers: Option<&str>) -> (i64, String) {
    let email = login_user(tag);
    let uid = db::ex(
        "INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at,department_id,allowed_models,blocked_models,allowed_tiers) VALUES(?,?,?,?,1,1,?,?,?,?,?)",
        &[&email, &security::hash_password(common::PW), &format!("MR {tag}"), &role, &db::now(), &dept, &allowed, &blocked, &tiers],
    );
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    );
    (uid, raw)
}

fn dept(tag: &str, name: &str, parent: Option<i64>, allowed: Option<&str>, blocked: Option<&str>, tiers: Option<&str>) -> i64 {
    let id = orgmodel::create(&format!("{name} {tag}"), parent, None).expect("dept");
    db::ex(
        "UPDATE departments SET allowed_models=?, blocked_models=?, allowed_tiers=? WHERE id=?",
        &[&allowed, &blocked, &tiers, &id],
    );
    id
}

fn pats(list: &[&str]) -> String {
    json!(list).to_string()
}

fn set_user_patterns(uid: i64, allowed: Option<&str>, blocked: Option<&str>) {
    db::ex("UPDATE users SET allowed_models=?, blocked_models=? WHERE id=?", &[&allowed, &blocked, &uid]);
    core::models::invalidate_rule_cache();
    llmrouter::proxy::models::invalidate();
    llmrouter::pages::cache::invalidate();
}

fn set_dept_patterns(did: i64, allowed: Option<&str>, blocked: Option<&str>, tiers: Option<&str>) {
    db::ex(
        "UPDATE departments SET allowed_models=?, blocked_models=?, allowed_tiers=? WHERE id=?",
        &[&allowed, &blocked, &tiers, &did],
    );
    core::models::invalidate_rule_cache();
    llmrouter::proxy::models::invalidate();
    llmrouter::pages::cache::invalidate();
}

async fn get_j(app: &TestApp, path: &str, key: &str) -> (u16, Value) {
    let r = app.client.get(app.url(path)).header("Authorization", format!("Bearer {key}")).send().await.expect("GET");
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

fn chat_body(model: &str) -> Value {
    json!({"model": model, "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]})
}

#[tokio::test]
async fn test_user_block_wildcard() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, raw) = user("ub", "user", None, None, Some(&pats(&["openai/gpt-*"])), None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("openai/gpt-x")).await;
    assert_eq!(r.status(), 403, "Nutzer-Sperre muss 403 geben");
    let t = r.text().await.unwrap();
    assert!(t.contains("gesperrt"), "Meldung: {t}");
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("anthropic/claude-sonnet-4.5")).await;
    assert_eq!(r.status(), 200, "nicht gesperrtes Modell geht");
    // Direkt: case-insensitive + Slug-Normalform
    let u = db::q1("SELECT * FROM users WHERE id=?", &[&db::q1("SELECT id FROM users WHERE email=?", &[&login_user("ub")]).unwrap().i64("id")]).unwrap();
    assert!(model_rule(Some(&u), "OpenAI/gpt-1mini").is_err());
    assert!(model_rule(Some(&u), "openai/text-embedding-3-small").is_ok());
    let _ = parse_patterns("openai/gpt-1*\nbad line!!");
}

#[tokio::test]
async fn test_dept_allow_prefix() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let d = dept("da", "MR-AbtA", None, Some(&pats(&["anthropic/*"])), None, None);
    let (_uid, raw) = user("da", "user", Some(d), None, None, None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("openai/gpt-x")).await;
    assert_eq!(r.status(), 403);
    assert!(r.text().await.unwrap().contains("Abteilung"));
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("anthropic/claude-sonnet-4.5")).await;
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn test_dept_block_and_message() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let d = dept("db", "MR-Absperr", None, None, Some(&pats(&["anthropic/claude-sonnet*"])), None);
    let (_uid, raw) = user("db", "user", Some(d), None, None, None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("anthropic/claude-sonnet-4.5")).await;
    assert_eq!(r.status(), 403);
    { let t = r.text().await.unwrap(); assert!(t.contains("Abteilung") && t.contains("gesperrt"), "{t}"); }
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("openai/gpt-x")).await;
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn test_inheritance_block_parent() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let parent = dept("inh", "MR-Ober", None, None, Some(&pats(&["openai/*"])), None);
    let child = dept("inh", "MR-Unter", Some(parent), Some(&pats(&["openai/*", "anthropic/*"])), None, None);
    let (_uid, raw) = user("inh", "user", Some(child), None, None, None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("openai/gpt-x")).await;
    assert_eq!(r.status(), 403, "Ober-Sperre gilt in Unterabteilung, Freigabe der Unterabteilung hebt sie nicht auf");
    assert!(r.text().await.unwrap().contains("Abteilung"));
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("anthropic/claude-sonnet-4.5")).await;
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn test_intersection_user_dept() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let d = dept("ix", "MR-Schnitt", None, Some(&pats(&["anthropic/*", "openai/gpt-*"])), None, None);
    let (uid, raw) = user("ix", "user", Some(d), Some(&pats(&["openai/gpt-x"])), None, None);
    // Nutzer erlaubt nur gpt-x, Abteilung erlaubt anthropic/* + openai/gpt-* → Schnittmenge = {gpt-x}
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("anthropic/claude-sonnet-4.5")).await;
    assert_eq!(r.status(), 403);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("openai/gpt-x")).await;
    assert_eq!(r.status(), 200);
    // Nutzer-Freigabeliste mit Wildcard
    set_user_patterns(uid, Some(&pats(&["openai/*"])), None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat_body("anthropic/claude-sonnet-4.5")).await;
    assert_eq!(r.status(), 403, "Nutzer-Wildcard ersetzt Dept-Freigabe nicht");
}

#[tokio::test]
async fn test_models_list_filtered_and_cache() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let d = dept("ml", "MR-Liste", None, None, Some(&pats(&["openai/gpt-x"])), None);
    let (uid, raw) = user("ml", "user", Some(d), None, None, None);
    let (s, j) = get_j(&app, "/v1/models", &raw).await;
    assert_eq!(s, 200);
    let ids: Vec<String> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids.iter().any(|i| i == "openai/gpt-x"), "gesperrtes Modell nicht in /v1/models: {ids:?}");
    assert!(ids.iter().any(|i| i == "anthropic/claude-sonnet-4.5"));
    // Anthropic-Format ebenfalls gefiltert
    let r = app.client.get(app.url("/v1/models")).header("Authorization", format!("Bearer {raw}")).header("anthropic-version", "2023-06-01").send().await.unwrap();
    let j2: Value = r.json().await.unwrap();
    let ids2: Vec<String> = j2["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids2.iter().any(|i| i == "openai/gpt-x"), "{ids2:?}");
    // Regel ändern → sofort aktuell (Cache ungültig)
    set_dept_patterns(d, None, Some(&pats(&["anthropic/claude-sonnet-4.5"])), None);
    let (s, j) = get_j(&app, "/v1/models", &raw).await;
    assert_eq!(s, 200);
    let ids: Vec<String> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(ids.iter().any(|i| i == "openai/gpt-x"));
    assert!(!ids.iter().any(|i| i == "anthropic/claude-sonnet-4.5"));
    let _ = uid;
}

#[tokio::test]
async fn test_cache_hit_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, raw) = user("ch", "user", None, None, None, None);
    db::ex("DELETE FROM response_cache", &[]);
    let b = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "mr-cache-hit-unique"}]});
    let send = |bb: Value, raw: String, appb: String| async move {
        reqwest::Client::new().post(format!("{appb}/v1/chat/completions")).header("Authorization", format!("Bearer {raw}")).header("x-llmrouter-cache", "true").json(&bb).send().await.unwrap()
    };
    let r1 = send(b.clone(), raw.clone(), app.base_url.clone()).await;
    assert_eq!(r1.headers().get("x-llmrouter-cache").map(|v| v.to_str().unwrap()), Some("MISS"));
    let r1j: Value = r1.json().await.unwrap();
    assert_eq!(r1j["choices"][0]["message"]["content"], "ok-oa");
    // jetzt das Modell sperren → Cache-Treffer darf nicht ausgespielt werden
    set_user_patterns(uid, None, Some(&pats(&["openai/gpt-x"])));
    let r2 = send(b.clone(), raw.clone(), app.base_url.clone()).await;
    assert_eq!(r2.status(), 403, "Cache-Treffer auf gesperrtem Modell");
    assert!(r2.text().await.unwrap().contains("gesperrt"));
}

#[tokio::test]
async fn test_fallback_filtered() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, raw) = user("fb", "user", None, None, Some(&pats(&["openai/gpt-x"])), None);
    // models-Fallback: anthropic zuerst (down? nein: anthropic geht) – wir prüfen: alle gesperrt → 403
    let b = json!({"model": "openai/gpt-x", "models": ["openai/gpt-x"], "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]});
    let r = post_json(&app, "/v1/chat/completions", &raw, &b).await;
    assert_eq!(r.status(), 403);
    // Fallback mit einem erlaubten Eintrag: down-Provider erzwingen wir nicht; stattdessen:
    // model=gpt-x (gesperrt) + models=[anthropic] → gesperrter Eintrag entfernt, anthropic läuft
    let b2 = json!({"model": "openai/gpt-x", "models": ["anthropic/claude-sonnet-4.5"], "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]});
    let r = post_json(&app, "/v1/chat/completions", &raw, &b2).await;
    assert_eq!(r.status(), 200, "Fallback auf erlaubtes Modell");
    let j: Value = r.json().await.unwrap();
    assert!(j["model"].as_str().unwrap_or("").contains("claude"), "{j}");
}

#[tokio::test]
async fn test_preset_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, raw) = user("pr", "user", None, None, Some(&pats(&["openai/gpt-x"])), None);
    db::ex(
        "INSERT INTO presets(user_id,slug,name,config,created_at,updated_at) VALUES(?,?,?,?,?,?)",
        &[&uid, &"mrp", &"mrp", &json!({"model": "openai/gpt-x"}).to_string(), &db::now(), &db::now()],
    );
    let r = post_json(&app, "/v1/chat/completions", &raw, &json!({"model": "@preset/mrp", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]})).await;
    assert_eq!(r.status(), 403, "Preset auf gesperrtem Modell → 403");
}

#[tokio::test]
async fn test_autorouter_only_allowed() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    // beiden Modellen AA geben
    db::ex("UPDATE models SET aa_intel=60 WHERE slug IN ('anthropic/claude-sonnet-4.5','openai/gpt-x')", &[]);
    llmrouter::autorouter::clear_cache();
    let (_uid, raw) = user("ar", "user", None, None, Some(&pats(&["openai/gpt-x"])), None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &json!({"model": "auto", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_ne!(j["model"], "gpt-x");
    assert!(j["model"].as_str().unwrap_or("").contains("claude"));
    // alle gesperrt → 403/404 aus Auto-Router (pre_route → 404 wie bisher bei leerer Auswahl)
    let (_u2, raw2) = user("ar2", "user", None, None, Some(&pats(&["*"])), None);
    let r = post_json(&app, "/v1/chat/completions", &raw2, &json!({"model": "auto", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]})).await;
    assert!(r.status() == 403 || r.status() == 404, "leere Auto-Auswahl: {}", r.status());
}

#[tokio::test]
async fn test_tier_dept_intersection() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    // Anthropic fast: Route anthropic base_url /an/v1 (nicht api.anthropic.com) → factors? Anthropic braucht api.anthropic.com im base. Unsere Fake-base ist /an/v1 → kein fast-Faktor. Erwartung: Tier wird durch Dept-Tiers geschnitten → 403 statt 400.
    let d = dept("td", "MR-Tiers", None, None, None, Some(&pats(&["standard"])));
    let (_uid, raw) = user("td", "user", Some(d), None, None, Some(&pats(&["standard", "fast"])));
    let b = json!({"model": "anthropic/claude-sonnet-4.5", "service_tier": "fast", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]});
    let r = post_json(&app, "/v1/chat/completions", &raw, &b).await;
    assert_eq!(r.status(), 403, "Dept-Tiers schneiden Nutzer-Tiers: fast nicht erlaubt");
    assert!(r.text().await.unwrap().contains("Service-Tier"));
    // Admin-Ausnahme bleibt: Admin mit Dept, das fast verbietet, darf fast… Basis: factors-fehlt → 400. Wir prüfen nur: kein 403-Tierfehler vom User-Pfad. (Admin bekommt alle Tiers aus allowed_for.)
    let (_au, araw) = user("tda", "admin", Some(d), None, None, None);
    let r = post_json(&app, "/v1/chat/completions", &araw, &b).await;
    assert_ne!(r.status(), 200);
    let t = r.text().await.unwrap();
    assert!(!t.contains("nicht freigeschaltet"), "Admin-Ausnahme: {t}");
}

#[tokio::test]
async fn test_batch_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let bu = common::FakeUpstream::spawn(bfake::router()).await;
    db::ex("UPDATE providers SET base_url=? WHERE name='openai'", &[&format!("{}/oaB/v1", bu.base)]);
    db::ex("UPDATE providers SET batch_api='openai', batch_factor=0.5 WHERE name='openai'", &[]);
    let (_uid, raw) = user("ba", "user", None, None, Some(&pats(&["openai/gpt-x"])), None);
    let lines = "{\"custom_id\":\"r1\",\"method\":\"POST\",\"url\":\"/v1/chat/completions\",\"body\":{\"model\":\"openai/gpt-x\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"max_tokens\":5}}\n";
    let form = reqwest::multipart::Form::new().part("file", reqwest::multipart::Part::bytes(lines.as_bytes()).file_name("in.jsonl").mime_str("application/jsonl").unwrap()).part("purpose", reqwest::multipart::Part::text("batch"));
    let r = app.client.post(app.url("/v1/files")).header("Authorization", format!("Bearer {raw}")).multipart(form).send().await.unwrap();
    let fid: Value = r.json().await.unwrap_or(Value::Null);
    let fid = fid["id"].as_str().unwrap_or("").to_string();
    assert!(!fid.is_empty(), "file upload: {fid}");
    let r = app.client.post(app.url("/v1/batches")).header("Authorization", format!("Bearer {raw}")).json(&json!({"input_file_id": fid, "endpoint": "/v1/chat/completions"})).send().await.unwrap();
    assert_eq!(r.status(), 400, "Batch-Item mit gesperrtem Modell scheitert");
    assert!(r.text().await.unwrap().contains("gesperrt"));
}

#[tokio::test]
async fn test_media_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let up = img_upstream().await;
    // Provider + Bildmodell
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,batch_api,batch_factor) VALUES('mr-or','MR OR','openrouter',?, ?,1,?,'local',1)",
        &[&format!("{}/or/api/v1", up.base), &security::encrypt("sk-x"), &db::now()],
    );
    let mid = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES('acme/mr-img','Img','acme',1,?,'image','text,image')",
        &[&db::now()],
    );
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,media_pricing) VALUES(?,?,?,0,0,1,?)",
        &[&mid, &pid, &"acme/mr-img@together", &json!({"kind": "image", "items": [{"billable": "output_image", "unit": "image", "variant": null, "price": 0.0211}]}).to_string()],
    );
    let (_uid, raw) = user("md", "user", None, None, Some(&pats(&["acme/mr-img"])), None);
    let r = app.client.post(app.url("/v1/images")).header("Authorization", format!("Bearer {raw}")).json(&json!({"model": "acme/mr-img", "prompt": "x"})).send().await.unwrap();
    assert_eq!(r.status(), 403, "Medien-Modell gesperrt");
    assert!(r.text().await.unwrap().contains("gesperrt"));
    // Discovery filtert
    let r = app.client.get(app.url("/v1/images/models")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap();
    let j: Value = r.json().await.unwrap();
    let ids: Vec<String> = j["data"].as_array().cloned().unwrap_or_default().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids.iter().any(|i| i == "acme/mr-img"), "{ids:?}");
}

async fn img_upstream() -> common::FakeUpstream {
    let router = Router::new().route(
        "/or/api/v1/images",
        axum::routing::post(|_h: HeaderMap, Json(_b): Json<Value>| async move {
            Json(json!({"created": 1, "data": [{"b64_json": "aGVsbG8="}], "usage": {"cost": 0.01}}))
        }),
    );
    common::FakeUpstream::spawn(router).await
}

fn rt_prices() -> Value {
    json!({"text_in": 4.0, "text_cached_in": 0.4, "text_out": 16.0, "audio_in": 8.0, "audio_cached_in": 0.8, "audio_out": 16.0, "image_in": 4.0})
}

#[tokio::test]
async fn test_realtime_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let pid = db::q1("SELECT id FROM providers WHERE name='openai'", &[]).unwrap().i64("id");
    db::ex(
        "INSERT INTO realtime_models(slug,provider_id,upstream_model,prices,fee_pct,enabled,created_at) VALUES('openai/gpt-rt',?, 'gpt-rt-up', ?, 5.5, 1, ?)",
        &[&pid, &rt_prices().to_string(), &db::now()],
    );
    let (_uid, raw) = user("rt", "user", None, None, Some(&pats(&["openai/gpt-rt"])), None);
    let url = app.url("/v1/realtime?model=openai/gpt-rt").replacen("http://", "ws://", 1);
    let mut req = url.clone().into_client_request().expect("req");
    req.headers_mut().insert("authorization", format!("Bearer {raw}").parse().unwrap());
    let (mut ws, _resp) = tokio_tungstenite::connect_async(req).await.expect("ws connect");
    // erstes Event muss Fehler sein (reject mit Close 1008 + error-Event)
    let mut found_err = false;
    for _ in 0..4 {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                if v["type"] == "error" {
                    let msg = v["error"]["message"].as_str().unwrap_or("");
                    assert!(msg.contains("gesperrt"), "{msg}");
                    found_err = true;
                    break;
                }
            }
            Ok(Some(Ok(Message::Close(_)))) => break,
            other => panic!("ws: {other:?}"),
        }
    }
    assert!(found_err, "Realtime-Handshake muss gesperrtes Modell ablehnen");
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn test_playground_list() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, _raw) = user("pg", "user", None, None, Some(&pats(&["openai/gpt-x"])), None);
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", login_user("pg").as_str()), ("password", common::PW)]).send().await.unwrap();
    assert_eq!(r.status(), 303);
    // Chat-Seite: gesperrtes Modell taucht in chat_models nicht auf
    let html = c.get(app.url("/chat")).send().await.unwrap().text().await.unwrap();
    assert!(!html.contains("openai/gpt-x"), "Playground/chat listet gesperrtes Modell nicht");
    assert!(html.contains("anthropic/claude-sonnet-4.5"), "erlaubtes Modell sichtbar");
}

#[tokio::test]
async fn test_admin_forms() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (admin_uid, _araw) = user("adm", "admin", None, None, None, None);
    let (uid, _raw) = user("adm2", "user", None, None, None, None);
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", login_user("adm").as_str()), ("password", common::PW)]).send().await.unwrap();
    assert_eq!(r.status(), 303);
    let _ = admin_uid;
    // Nutzer-Sperre speichern (über /admin/users/{id})
    let html = c.get(app.url(&format!("/admin/users/{uid}"))).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).expect("csrf");
    let mut form: Vec<(&str, &str)> = vec![
        ("csrf", t.as_str()), ("name", "MR adm2"), ("role", "user"),
        ("blocked_models", "openai/gpt-x"), ("blocked_patterns", "anthropic/claude-sonnet*"),
    ];
    let r = c.post(app.url(&format!("/admin/users/{uid}"))).form(&form).send().await.unwrap();
    assert!(r.status() == 302 || r.status() == 303, "Admin speichert Nutzer-Sperre: {}", r.status());
    let row = db::q1("SELECT blocked_models FROM users WHERE id=?", &[&uid]).unwrap();
    let v: Value = serde_json::from_str(row.str("blocked_models")).unwrap();
    assert!(v.as_array().unwrap().iter().any(|x| x.as_str() == Some("openai/gpt-x")));
    assert!(v.as_array().unwrap().iter().any(|x| x.as_str() == Some("anthropic/claude-sonnet*")));
    // ungültiges Muster → Fehler-Redirect, DB unverändert
    form[3] = ("blocked_models", "bad!!");
    let before = row.str("blocked_models").to_string();
    let r = c.post(app.url(&format!("/admin/users/{uid}"))).form(&form).send().await.unwrap();
    assert_eq!(r.status(), 303);
    let u2 = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(u2.contains("err=") || u2.contains("blocked"), "{u2}");
    let row2 = db::q1("SELECT blocked_models FROM users WHERE id=?", &[&uid]).unwrap();
    assert_eq!(row2.str("blocked_models"), before);
    // Nicht-Admin: kein Zugriff auf /admin/org und /admin/users
    let c2 = app.new_client(false);
    c2.post(app.url("/login")).form(&[("email", login_user("adm2").as_str()), ("password", common::PW)]).send().await.unwrap();
    let r = c2.get(app.url("/admin/org")).send().await.unwrap();
    assert!(r.status() == 403 || r.status() == 404 || r.status() == 303 || r.status() == 302, "/admin/org für Nicht-Admin: {}", r.status());
    let r = c2.get(app.url(&format!("/admin/users/{uid}"))).send().await.unwrap();
    assert!(r.status() == 403 || r.status() == 404 || r.status() == 303 || r.status() == 302);
    // Abteilungs-Formular: Muster speichern + ungültig ablehnen
    let d = dept("adm", "MR-Form", None, None, None, None);
    let html = c.get(app.url("/admin/org")).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).expect("csrf org");
    let r = c.post(app.url(&format!("/admin/org/depts/{d}"))).form(&[
        ("csrf", t.as_str()), ("name", "MR-Form adm"), ("parent_id", ""),
        ("allowed_models_text", "anthropic/*"), ("blocked_models_text", "openai/gpt-*"), ("allowed_tiers", "fast"),
    ]).send().await.unwrap();
    assert!(r.status() == 302 || r.status() == 303, "Dept-Formular speichert: {}", r.status());
    let row = db::q1("SELECT allowed_models, blocked_models, allowed_tiers FROM departments WHERE id=?", &[&d]).unwrap();
    let av: Value = serde_json::from_str(row.str("allowed_models")).unwrap();
    assert_eq!(av, json!(["anthropic/*"]));
    let bv: Value = serde_json::from_str(row.str("blocked_models")).unwrap();
    assert_eq!(bv, json!(["openai/gpt-*"]));
    let tv: Value = serde_json::from_str(row.str("allowed_tiers")).unwrap();
    assert!(tv.as_array().unwrap().iter().any(|x| x.as_str() == Some("fast")));
    // ungültig
    let r = c.post(app.url(&format!("/admin/org/depts/{d}"))).form(&[
        ("csrf", t.as_str()), ("name", "MR-Form adm"), ("parent_id", ""),
        ("blocked_models_text", "x y!!"),
    ]).send().await.unwrap();
    assert_eq!(r.status(), 303);
    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(loc.contains("err="), "{loc}");
    let row2 = db::q1("SELECT blocked_models FROM departments WHERE id=?", &[&d]).unwrap();
    assert_eq!(row2.str("blocked_models"), row.str("blocked_models"));
    let _ = HashMap::<String, String>::new();
    let _ = Mutex::new(());
}

#[tokio::test]
async fn test_org_dept_rules_shown() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let parent = dept("ov", "MR-OberSicht", None, None, Some(&pats(&["openai/gpt-*"])), None);
    let child = dept("ov", "MR-UnterSicht", Some(parent), Some(&pats(&["anthropic/*"])), None, Some(&pats(&["standard"])));
    // Manager in child sehen (dept_roles) + eigenen Nutzer in child
    let (mgr, _r) = user("ovm", "user", Some(child), None, None, None);
    db::ex(
        "INSERT INTO dept_roles(user_id, department_id, role, source, created_at) VALUES(?,?,'manager','manual',?)",
        &[&mgr, &child, &db::now()],
    );
    db::set_setting("org_user_detail", "1");
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", login_user("ovm").as_str()), ("password", common::PW)]).send().await.unwrap();
    assert_eq!(r.status(), 303);
    let html = c.get(app.url(&format!("/org/d/{child}"))).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("MR-OberSicht") || html.contains("openai/gpt-*"), "geerbte Regeln sichtbar");
    assert!(html.contains("anthropic/*"), "eigene Freigabe sichtbar: {html:.2000}");
    let _ = clean_slug(Some("a/b"));
}
