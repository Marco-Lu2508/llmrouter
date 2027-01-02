//! Port von test_mgmt_key_ui_and_inference_block, test_keys_api_crud, test_keys_api_rights_and_validation,
//! test_credits, test_tpm_field.
use crate::common::TestApp;
use crate::{LOCK, get_k, h, js, mkkey, mkuser, world};
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::ext::api_extra;
use llmrouter::security::hash_key;
use reqwest::Method;
use serde_json::{Value, json};

/// Request mit Bearer-Key und optionalem JSON-Body.
pub async fn rq(app: &TestApp, m: Method, path: &str, key: Option<&str>, body: Option<Value>) -> reqwest::Response {
    let mut r = app.client.request(m, app.url(path));
    if let Some(k) = key {
        r = r.header("authorization", h(k));
    }
    if let Some(b) = body {
        r = r.json(&b);
    }
    r.send().await.expect("Request")
}

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

fn iso_in(secs: f64) -> String {
    let t = chrono::DateTime::from_timestamp((db::now() + secs) as i64, 0).expect("ts");
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[tokio::test]
async fn test_mgmt_key_ui_and_inference_block() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let w = world();
    // UI-Teil (pages): Formular nennt den Management-Key, Anlegen über /settings/keys liefert den Roh-Key
    crate::login(&mut app, crate::B);
    let page = app.get_text("/settings/keys").await;
    assert!(page.contains("Management-Key (nur Key-Verwaltung per API, keine Modell-Requests)"));
    let t = TestApp::csrf_of(&page).unwrap_or_default();
    let html = app.post_form("/settings/keys", &[("csrf", &t), ("name", "Verwaltung"), ("is_mgmt", "1")]).await.text().await.unwrap_or_default();
    let nk = html.split("<code id=\"nk\">").nth(1).and_then(|x| x.split('<').next()).expect("neuer Key").to_string();
    let ui_row = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&hash_key(&nk)]).expect("UI-Key");
    assert_eq!(ui_row.i64("is_mgmt"), 1);
    assert!(app.get_text("/settings/keys").await.contains("Management"));
    let row = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&hash_key(&w.mb)]).expect("mgmt-key");
    assert_eq!(row.i64("is_mgmt"), 1);
    let msg = api_extra::inference_block(Some(&row)).expect("Block");
    assert!(msg.contains("Management"));
    let normal = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&hash_key(&w.kb)]).expect("key");
    assert!(normal.i64("is_mgmt") == 0 && api_extra::inference_block(Some(&normal)).is_none() && api_extra::inference_block(None).is_none());
    for (_, v) in [("never", "never"), ("daily", "daily"), ("weekly", "weekly"), ("monthly", "monthly")] {
        assert!(core::KEY_RESETS.iter().any(|(k, _)| *k == v));
    }
    // Proxy-Pfad: Management-Key darf keine Modell-Requests (403 management_key)
    let r = rq(&app, Method::POST, "/v1/chat/completions", Some(&w.mb), Some(json!({"model": "apxtest/chat-1", "messages": []}))).await;
    assert_eq!(st(&r), 403);
    assert!(js(r).await["error"]["message"].as_str().unwrap_or("").contains("Management-Keys"));
}

#[tokio::test]
async fn test_keys_api_crud() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let w = world();
    let mk = w.mb.as_str();
    assert_eq!(st(&get_k(&app, "/api/v1/keys", None).await), 401);
    let r = get_k(&app, "/api/v1/keys", Some(&w.kb)).await;
    assert_eq!(st(&r), 403);
    assert!(js(r).await["error"]["message"].as_str().unwrap_or("").contains("Management-Key"));
    let lst = js(get_k(&app, "/api/v1/keys", Some(mk)).await).await["data"].clone();
    let arr = lst.as_array().unwrap();
    assert!(!arr.is_empty() && arr.iter().all(|k| k["hash"] != hash_key(mk).as_str())); // Management-Keys nicht in der Liste
    assert!(!lst.to_string().contains(&w.kb));
    // anlegen
    let exp = iso_in(86400.0 * 3.0);
    let r = rq(&app, Method::POST, "/api/v1/keys", Some(mk), Some(json!({"name": "CI 1", "limit": 5, "limit_reset": "monthly", "expires_at": exp}))).await;
    assert_eq!(st(&r), 201);
    let j = js(r).await;
    let (raw, d) = (j["key"].as_str().unwrap().to_string(), j["data"].clone());
    assert!(raw.starts_with("sk-lr-v1-") && d["hash"].as_str().unwrap().len() == 64 && d["hash"] == hash_key(&raw).as_str());
    assert!(d["name"] == "CI 1" && d["limit"] == 5.0 && d["limit_remaining"] == 5.0 && d["limit_reset"] == "monthly");
    assert!(d["disabled"] == false && d["usage"] == 0.0 && d["expires_at"].as_str().unwrap().starts_with(&exp[..16]));
    assert!(d["label"].as_str().unwrap().starts_with("sk-lr-v1-") && !d["label"].as_str().unwrap().contains(&raw));
    let hash = d["hash"].as_str().unwrap().to_string();
    let row = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&hash]).expect("Zeile");
    assert!(row.i64("user_id") == w.ub && row.i64("is_mgmt") == 0 && row.str("limit_reset") == "monthly");
    assert_eq!(st(&get_k(&app, "/api/v1/key", Some(&raw)).await), 200); // neuer Key funktioniert
    // lesen – nie den Roh-Key
    let g = get_k(&app, &format!("/api/v1/keys/{hash}"), Some(mk)).await;
    assert_eq!(st(&g), 200);
    let gt = g.text().await.unwrap_or_default();
    assert!(gt.contains("\"CI 1\"") && !gt.contains(&raw));
    assert!(!get_k(&app, "/api/v1/keys", Some(mk)).await.text().await.unwrap_or_default().contains(&raw));
    // ändern
    let p = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(mk), Some(json!({"name": "CI 1b", "disabled": true, "limit": null, "limit_reset": null}))).await;
    assert_eq!(st(&p), 200);
    let pd = js(p).await["data"].clone();
    assert!(pd["disabled"] == true && pd["limit"].is_null() && pd["limit_reset"].is_null() && !pd["updated_at"].is_null());
    let row = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&hash]).expect("Zeile");
    assert!(row.i64("active") == 0 && row.str("name") == "CI 1b" && row.str("limit_reset") == "never" && row.opt_f64("limit_cost").is_none());
    let hashes = |v: Value| -> Vec<String> { v["data"].as_array().unwrap().iter().map(|k| k["hash"].as_str().unwrap().to_string()).collect() };
    assert!(!hashes(js(get_k(&app, "/api/v1/keys", Some(mk)).await).await).contains(&hash));
    assert!(hashes(js(get_k(&app, "/api/v1/keys?include_disabled=true", Some(mk)).await).await).contains(&hash));
    assert_eq!(js(get_k(&app, "/api/v1/keys?offset=1000", Some(mk)).await).await["data"], json!([]));
    for bad in [json!({"limit_reset": "yearly"}), json!({"limit": -1}), json!({"disabled": "ja"})] {
        let r = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(mk), Some(bad)).await;
        assert_eq!(st(&r), 400);
    }
    // löschen
    let r = rq(&app, Method::DELETE, &format!("/api/v1/keys/{hash}"), Some(mk), None).await;
    assert_eq!(js(r).await, json!({"deleted": true}));
    assert_eq!(st(&get_k(&app, &format!("/api/v1/keys/{hash}"), Some(mk)).await), 404);
    assert!(db::q1("SELECT 1 FROM api_keys WHERE key_hash=?", &[&hash]).is_none());
}

#[tokio::test]
async fn test_keys_api_rights_and_validation() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let w = world();
    let mk = w.mb.as_str();
    let post = |b: Value| rq(&app, Method::POST, "/api/v1/keys", Some(mk), Some(b));
    // keine weiteren Management-Keys per API
    assert_eq!(st(&post(json!({"name": "x", "is_management": true})).await), 403);
    assert_eq!(st(&post(json!({"limit": 1})).await), 400); // name fehlt
    assert_eq!(st(&post(json!({"name": "x", "limit_reset": "hourly"})).await), 400);
    assert_eq!(st(&post(json!({"name": "x", "limit_reset": ["daily"]})).await), 400);
    assert_eq!(st(&post(json!({"name": "x", "expires_at": "gestern"})).await), 400);
    assert_eq!(st(&post(json!({"name": "x", "expires_at": "2001-01-01T00:00:00Z"})).await), 400);
    let r = app.client.post(app.url("/api/v1/keys")).header("authorization", h(mk)).body("kein json").send().await.expect("POST");
    assert_eq!(st(&r), 400);
    // fremde Keys (Nutzer A) und der Management-Key selbst sind nicht erreichbar
    let ha = hash_key(&w.ka);
    for m in [Method::GET, Method::DELETE] {
        assert_eq!(st(&rq(&app, m, &format!("/api/v1/keys/{ha}"), Some(mk), None).await), 404);
    }
    assert_eq!(st(&rq(&app, Method::PATCH, &format!("/api/v1/keys/{ha}"), Some(mk), Some(json!({"disabled": true}))).await), 404);
    assert_eq!(db::q1("SELECT active FROM api_keys WHERE key_hash=?", &[&ha]).unwrap().i64("active"), 1);
    assert_eq!(st(&rq(&app, Method::DELETE, &format!("/api/v1/keys/{}", hash_key(mk)), Some(mk), None).await), 404);
    assert_eq!(st(&get_k(&app, "/api/v1/keys/nicht-hex", Some(mk)).await), 404);
    // abgelaufener Management-Key
    let hm = hash_key(mk);
    db::ex("UPDATE api_keys SET expires_at=? WHERE key_hash=?", &[&(db::now() - 5.0), &hm]);
    let s = st(&get_k(&app, "/api/v1/keys", Some(mk)).await);
    db::ex("UPDATE api_keys SET expires_at=NULL WHERE key_hash=?", &[&hm]);
    assert_eq!(s, 401);
}

fn usage(uid: i64, ts: f64, cost: f64, status: i64, ct: i64) {
    crate::ins(
        "usage",
        &[
            ("ts", ts.into()),
            ("month", core::month_of(Some(ts)).into()),
            ("user_id", uid.into()),
            ("model", "apxtest/chat-1".into()),
            ("provider", "apx-pub".into()),
            ("status", status.into()),
            ("prompt_tokens", 100.into()),
            ("completion_tokens", ct.into()),
            ("cost", cost.into()),
        ],
    );
}

#[tokio::test]
async fn test_credits() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let _ = world();
    let uid = mkuser("apx-credits@example.org", "user");
    let (_, k) = mkkey(uid, "t", false);
    let (_, mk) = mkkey(uid, "Verwaltung", true);
    let now = db::now();
    let prev = if core::month_of(Some(now - 40.0 * 86400.0)) != core::month_of(None) { now - 40.0 * 86400.0 } else { now - 70.0 * 86400.0 };
    usage(uid, prev, 2.0, 200, 10);
    usage(uid, now, 1.5, 200, 10);
    usage(uid, now, 0.0, 500, 0); // Fehler ohne Kosten → nicht abgerechnet
    usage(uid, now, 0.25, 499, 0); // abgebrochen, aber vom Anbieter berechnet → zählt
    crate::ins("payments", &[("user_id", uid.into()), ("month", core::month_of(Some(prev)).into()), ("amount", 2.5.into()), ("created_at", now.into())]);
    let r = get_k(&app, "/api/v1/credits", Some(&k)).await;
    assert_eq!(st(&r), 200);
    let rj = js(r).await;
    let d = &rj["data"];
    let f = |k: &str| d[k].as_f64().unwrap();
    assert!((f("total_usage") - 3.75).abs() < 1e-9 && (f("total_credits") - 2.0).abs() < 1e-9);
    assert!((f("open_usage") - 1.75).abs() < 1e-9 && (f("paid_eur") - 2.5).abs() < 1e-9);
    assert!(["postpaid", "prepaid"].contains(&d["billing_mode"].as_str().unwrap()));
    assert_eq!(js(get_k(&app, "/v1/credits", Some(&k)).await).await, rj);
    assert_eq!(st(&get_k(&app, "/api/v1/credits", None).await), 401);
    let m = js(get_k(&app, "/api/v1/credits", Some(&mk)).await).await;
    assert!((m["data"]["total_usage"].as_f64().unwrap() - 3.75).abs() < 1e-9);
}

#[tokio::test]
async fn test_tpm_field() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let w = world();
    crate::login(&mut app, crate::A);
    let page = app.get_text("/settings/keys").await;
    assert!(page.contains("Tokens pro Minute") && page.contains("name=\"tpm\""));
    let t = TestApp::csrf_of(&page).unwrap_or_default();
    let r = app.post_form("/settings/keys", &[("csrf", &t), ("name", "tpm-test"), ("rpm", "10"), ("tpm", "50000")]).await;
    assert_eq!(st(&r), 200);
    let k = db::q1("SELECT * FROM api_keys WHERE user_id=? AND name='tpm-test'", &[&w.ua]).expect("Key");
    assert!(k.i64("tpm") == 50000 && k.i64("rpm") == 10 && k.i64("is_mgmt") == 0);
}

#[tokio::test]
async fn test_docs_section() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let t = app.get_text("/docs").await;
    assert!(t.contains("id=\"keys-api\"") && t.contains("Keys-API &amp; OAuth") && t.contains("/api/v1/auth/keys") && t.contains("/api/v1/credits"));
    assert!(t.contains("href=\"#keys-api\""));
    crate::no_inline(&t);
}
