//! Endpoints mit eigenem Host (früher Einstellung `geo_hosts`): Host-Pflicht über den Host-Header bzw.
//! `X-Forwarded-Host` nur bei nachgewiesenem Proxy (LR_PROXY_SECRET), Doku zeigt beide URLs, Admin-Formular prüft.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::{Value, json};

use common::TestApp;
use fix::*;

fn email(tag: &str) -> String {
    format!("gh-{tag}@firma.de")
}

fn user(tag: &str, role: &str, user_geo: Option<&str>) -> (i64, String) {
    let e = email(tag);
    if let Some(r) = db::q1("SELECT id FROM users WHERE email=?", &[&e]) {
        let uid = r.i64("id");
        db::ex("UPDATE users SET role=?, required_geo=? WHERE id=?", &[&role, &user_geo, &uid]);
        let raw = security::new_api_key();
        db::ex(
            "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
            &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
        );
        return (uid, raw);
    }
    let uid = db::ex(
        "INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at,required_geo) VALUES(?,?,?,?,1,1,?,?)",
        &[&e, &security::hash_password(common::PW), &format!("GH {tag}"), &role, &db::now(), &user_geo],
    );
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    );
    (uid, raw)
}

async fn geo_setup() -> (i64, i64, i64) {
    let up = upstream().await;
    std::mem::forget(up);
    let base = db::q1("SELECT base_url FROM providers WHERE name='openai'", &[]).map(|r| r.str("base_url").to_string()).unwrap_or_default();
    let port = base.trim_start_matches("http://127.0.0.1:").split('/').next().unwrap_or("0").to_string();
    let eu = provider("gh-eu", "openai", &format!("http://127.0.0.1:{port}/oa/v1"), "sk-eu");
    let gl = provider("gh-global", "openai", &format!("http://127.0.0.1:{port}/oa/v1"), "sk-gl");
    db::ex("UPDATE providers SET region='eu', geo='eu' WHERE id=?", &[&eu]);
    db::ex("UPDATE providers SET region='global', geo='global' WHERE id=?", &[&gl]);
    let mid = model("acme/gh", "GH", "acme");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    core::models::invalidate_rule_cache();
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id IN (?,?)", &[&mid, &eu, &gl]);
    route(mid, gl, "gp-up", 0.1, 0.2);
    route(mid, eu, "gp-up", 3.0, 15.0);
    (eu, gl, mid)
}

/// Zwei Endpoints mit eigenem Host: EU (Pflicht eu) und Global (ohne Pflicht).
fn set_hosts() {
    db::ex("DELETE FROM endpoints", &[]);
    for (slug, name, host, geo) in [("eu", "EU", "eu.llm.firma.de", "eu"), ("global", "Global", "global.llm.firma.de", "")] {
        db::ex(
            "INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at) VALUES(?,?,?,?,1,1,0,?,?)",
            &[&slug, &name, &host, &geo, &db::now(), &db::now()],
        );
    }
    llmrouter::core::endpoints::invalidate();
    db::set_setting("default_required_geo", "");
    db::set_setting("keys_self_service", "1");
    db::set_setting("max_keys_per_user", "");
    llmrouter::proxy::models::invalidate();
    llmrouter::pages::cache::invalidate();
}

fn clear_hosts() {
    db::ex("DELETE FROM endpoints", &[]);
    llmrouter::core::endpoints::invalidate();
    llmrouter::proxy::models::invalidate();
    llmrouter::pages::cache::invalidate();
}

async fn chat_host(app: &TestApp, host: &str, raw: &str) -> reqwest::Response {
    let url = app.url("/v1/chat/completions");
    app.client
        .post(url)
        .header("Authorization", format!("Bearer {raw}"))
        .header("Host", host)
        .json(&json!({"model": "acme/gh", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("POST")
}

fn last_provider() -> String {
    db::q1("SELECT provider FROM usage ORDER BY id DESC LIMIT 1", &[]).map(|r| r.str("provider").to_string()).unwrap_or_default()
}

#[tokio::test]
async fn test_host_eu_vs_global() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    let (_uid, raw) = user("plain", "user", None);
    // EU-Host → nur eu-Route (teuer), Global-Host → günstigste (global)
    let r = chat_host(&app, "eu.llm.firma.de", &raw).await;
    assert_eq!(r.status(), 200, "EU-Host-Anfrage geht");
    assert_eq!(last_provider(), "gh-eu", "EU-Host nutzt nur EU-Anbieter");
    let r = chat_host(&app, "global.llm.firma.de", &raw).await;
    assert_eq!(r.status(), 200);
    assert_eq!(last_provider(), "gh-global", "Global-Host nutzt günstigste Route");
    clear_hosts();
}

#[tokio::test]
async fn test_host_global_does_not_loosen_user_eu() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    let (_uid, raw) = user("euuser", "user", Some("eu"));
    let r = chat_host(&app, "global.llm.firma.de", &raw).await;
    assert_eq!(r.status(), 200);
    assert_eq!(last_provider(), "gh-eu", "Nutzer-Pflicht eu bleibt über Global-Host bestehen");
    clear_hosts();
}

#[tokio::test]
async fn test_host_no_eu_route_errors() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, _gl, _mid) = geo_setup().await;
    db::ex("UPDATE routes SET enabled=0 WHERE provider_id=?", &[&eu]);
    let (_uid, raw) = user("noeu", "user", None);
    let r = chat_host(&app, "eu.llm.firma.de", &raw).await;
    assert_eq!(r.status(), 404, "EU-Host ohne EU-Route → Fehler statt Fallback");
    let t = r.text().await.unwrap();
    assert!(t.contains("Datenresidenz"), "{t}");
    clear_hosts();
}

#[tokio::test]
async fn test_forwarded_host_requires_proxy_secret() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    let (_uid, raw) = user("fwd", "user", None);
    // Ohne LR_PROXY_SECRET (Test-Env hat keins): X-Forwarded-Host wird ignoriert → Host-Header (App-Port) zählt nicht als Geo-Host → günstigste Route.
    let r = app
        .client
        .post(app.url("/v1/chat/completions"))
        .header("Authorization", format!("Bearer {raw}"))
        .header("X-Forwarded-Host", "eu.llm.firma.de")
        .json(&json!({"model": "acme/gh", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(last_provider(), "gh-global", "X-Forwarded-Host ohne Proxy-Secret ignoriert");
    clear_hosts();
}

#[tokio::test]
async fn test_models_per_host() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, _gl, _mid) = geo_setup().await;
    let (_uid, raw) = user("ml", "user", None);
    let get = |host: &'static str, key: String, appb: String| async move {
        reqwest::Client::builder().no_proxy().build().unwrap()
            .get(format!("{appb}/v1/models"))
            .header("Authorization", format!("Bearer {key}"))
            .header("Host", host)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let j = get("eu.llm.firma.de", raw.clone(), app.base_url.clone()).await;
    let gh = j["data"].as_array().unwrap().iter().find(|m| m["id"] == "acme/gh").cloned().unwrap_or(Value::Null);
    assert!(!gh.is_null(), "EU-Host listet Modell mit EU-Route");
    assert_eq!(gh["regions"], json!(["eu"]), "regions am EU-Host nur eu: {}", gh["regions"]);
    // EU-Route weg → am EU-Host verschwindet das Modell, am Global-Host bleibt es
    db::ex("UPDATE routes SET enabled=0 WHERE provider_id=?", &[&eu]);
    llmrouter::proxy::models::invalidate();
    let j = get("eu.llm.firma.de", raw.clone(), app.base_url.clone()).await;
    let ids: Vec<String> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids.iter().any(|i| i == "acme/gh"), "EU-Host ohne EU-Route listet nicht: {ids:?}");
    let j = get("global.llm.firma.de", raw.clone(), app.base_url.clone()).await;
    let ids: Vec<String> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(ids.iter().any(|i| i == "acme/gh"), "Global-Host listet weiterhin");
    clear_hosts();
}

#[tokio::test]
async fn test_endpoint_admin_form_validation() {
    let _g = serial().await;
    clear_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_auid, _araw) = user("adm", "admin", None);
    let c = app.new_client(false);
    c.post(app.url("/login")).form(&[("email", email("adm")), ("password", common::PW.to_string())]).send().await.unwrap();
    let post = |form: Vec<(&'static str, String)>| {
        let c = c.clone();
        let url = app.url("/admin/endpoints");
        let new_url = app.url("/admin/endpoints/new");
        async move {
            let html = c.get(new_url).send().await.unwrap().text().await.unwrap();
            let t = TestApp::csrf_of(&html).unwrap();
            let mut f = vec![("csrf", t)];
            f.extend(form);
            c.post(url).form(&f).send().await.unwrap()
        }
    };
    let count = || db::q1("SELECT COUNT(*) n FROM endpoints", &[]).map(|r| r.i64("n")).unwrap_or(-1);
    // gültig: Pfad aus dem Namen, Host klein, Geo normalisiert
    let r = post(vec![("name", "EU".into()), ("slug", "".into()), ("host", "EU.LLM.firma.de".into()), ("geo", "EU".into()), ("providers_mode", "all".into()), ("enabled", "1".into()), ("public", "1".into())]).await;
    assert!(r.status() == 302 || r.status() == 303 || r.url().path() == "/admin/endpoints", "{}", r.status());
    let e = db::q1("SELECT * FROM endpoints WHERE slug='eu'", &[]).expect("angelegt");
    assert_eq!(e.str("host"), "eu.llm.firma.de");
    assert_eq!(e.str("geo"), "eu");
    assert_eq!(count(), 1);
    // ungültige Geo, ungültiger Host, reservierter Pfad, doppelter Pfad/Host, leere Anbieterauswahl → 400, nichts angelegt
    for (form, needle) in [
        (vec![("name", "Mond".to_string()), ("geo", "mond".to_string())], "Unbekannte Datenresidenz"),
        (vec![("name", "Bad".to_string()), ("host", "-bad-.example.org".to_string())], "Ungültiger Hostname"),
        (vec![("name", "Admin".to_string()), ("slug", "admin".to_string())], "schon belegt"),
        (vec![("name", "EU 2".to_string()), ("slug", "eu".to_string())], "hat schon ein anderer Endpoint"),
        (vec![("name", "EU 3".to_string()), ("host", "eu.llm.firma.de".to_string())], "hat schon ein anderer Endpoint"),
        (vec![("name", "Leer".to_string()), ("providers_mode", "only".to_string())], "mindestens einen Anbieter"),
        (vec![("name", "Muster".to_string()), ("models_allow", "an*thropic".to_string())], "Modell-Muster"),
    ] {
        let r = post(form).await;
        assert_eq!(r.status(), 400, "{needle}");
        let t = r.text().await.unwrap();
        assert!(t.contains(needle), "Meldung „{needle}“ fehlt");
    }
    assert_eq!(count(), 1, "nach Fehlern nichts angelegt");
    // Nicht-Admin: kein Zugriff
    let (_tuid, _traw) = user("tgt", "user", None);
    let c2 = app.new_client(false);
    c2.post(app.url("/login")).form(&[("email", email("tgt")), ("password", common::PW.to_string())]).send().await.unwrap();
    let r = c2.get(app.url("/admin/endpoints")).send().await.unwrap();
    assert!(r.status() == 403 || r.status() == 404 || r.url().path() != "/admin/endpoints", "{}", r.status());
    clear_hosts();
}

#[tokio::test]
async fn test_docs_show_both_geo_urls() {
    let _g = serial().await;
    set_hosts();
    db::set_setting("public_url", "https://llm.firma.de");
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    let html = app.client.get(app.url("/docs")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("eu.llm.firma.de"), "EU-Host in /docs");
    assert!(html.contains("global.llm.firma.de"), "Global-Host in /docs");
    let html = app.client.get(app.url("/docs/clients")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("eu.llm.firma.de"), "EU-Host in /docs/clients");
    db::set_setting("public_url", "");
    clear_hosts();
}

/// Responses-API über den EU-Host hält die Host-Pflicht genauso ein; ein vom Client mitgeschicktes `_lr_host`
/// zählt nie (der Router überschreibt es mit dem echten Host).
#[tokio::test]
async fn test_host_eu_responses_and_body_spoof_ignored() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    let (_uid, raw) = user("resp", "user", None);
    let r = app
        .client
        .post(app.url("/v1/responses"))
        .header("Authorization", format!("Bearer {raw}"))
        .header("Host", "eu.llm.firma.de")
        .json(&json!({"model": "acme/gh", "input": "hi", "max_output_tokens": 5}))
        .send()
        .await
        .expect("POST");
    let st = r.status();
    let t = r.text().await.unwrap_or_default();
    assert_eq!(st, 200, "{t}");
    assert_eq!(last_provider(), "gh-eu", "Responses über den EU-Host nur über EU-Anbieter");
    // Spoof: Client legt `_lr_host` auf den Global-Host – zählt nicht
    let r = app
        .client
        .post(app.url("/v1/chat/completions"))
        .header("Authorization", format!("Bearer {raw}"))
        .header("Host", "eu.llm.firma.de")
        .json(&json!({"model": "acme/gh", "max_tokens": 5, "_lr_host": "global.llm.firma.de",
            "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("POST");
    assert_eq!(r.status(), 200);
    assert_eq!(last_provider(), "gh-eu", "_lr_host aus dem Body wird ignoriert");
    clear_hosts();
}

// --- Abschluss-Review-Fixes (H1, M1, M2, N1): Host/Pflicht nie aus dem Body, überall serverseitig ---

static IMG_HITS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static CT_HITS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static VID_HITS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn hits(s: &std::sync::Mutex<Vec<String>>) -> Vec<String> {
    s.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn clear_hits(s: &std::sync::Mutex<Vec<String>>) {
    s.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

async fn img_eu() -> axum::response::Response {
    use axum::response::IntoResponse;
    IMG_HITS.lock().unwrap_or_else(|e| e.into_inner()).push("eu".to_string());
    ([("x-generation-id", "gen-img-eu")], axum::Json(json!({"created": 1, "data": [{"b64_json": "aGVsbG8="}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 0, "total_tokens": 1, "cost": 0.02}})))
        .into_response()
}

async fn img_us() -> axum::response::Response {
    use axum::response::IntoResponse;
    IMG_HITS.lock().unwrap_or_else(|e| e.into_inner()).push("us".to_string());
    ([("x-generation-id", "gen-img-us")], axum::Json(json!({"created": 1, "data": [{"b64_json": "aGVsbG8="}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 0, "total_tokens": 1, "cost": 0.02}})))
        .into_response()
}

async fn ct_eu() -> axum::response::Response {
    use axum::response::IntoResponse;
    CT_HITS.lock().unwrap_or_else(|e| e.into_inner()).push("eu".to_string());
    axum::Json(json!({"input_tokens": 4242})).into_response()
}

async fn ct_us() -> axum::response::Response {
    use axum::response::IntoResponse;
    CT_HITS.lock().unwrap_or_else(|e| e.into_inner()).push("us".to_string());
    axum::Json(json!({"input_tokens": 1111})).into_response()
}

async fn vid_eu() -> axum::response::Response {
    use axum::response::IntoResponse;
    VID_HITS.lock().unwrap_or_else(|e| e.into_inner()).push("eu".to_string());
    (axum::http::StatusCode::ACCEPTED, axum::Json(json!({"id": "job-eu", "status": "pending"}))).into_response()
}

async fn vid_us() -> axum::response::Response {
    use axum::response::IntoResponse;
    VID_HITS.lock().unwrap_or_else(|e| e.into_inner()).push("us".to_string());
    (axum::http::StatusCode::ACCEPTED, axum::Json(json!({"id": "job-us", "status": "pending"}))).into_response()
}

/// H1: `_lr_host` im Body darf die Host-Pflicht des echten Host-Headers nie aushebeln (Bilder-API).
#[tokio::test]
async fn test_images_body_host_spoof_ignored() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let eu_up = common::FakeUpstream::spawn(axum::Router::new().route("/api/v1/images", axum::routing::post(img_eu))).await;
    let us_up = common::FakeUpstream::spawn(axum::Router::new().route("/api/v1/images", axum::routing::post(img_us))).await;
    let pe = provider("gh-eu-img", "openrouter", &format!("{}/api/v1", eu_up.base), "sk-eu-img");
    let pu = provider("gh-us-img", "openrouter", &format!("{}/api/v1", us_up.base), "sk-us-img");
    db::ex("UPDATE providers SET geo='eu', region='eu-central-1' WHERE id=?", &[&pe]);
    db::ex("UPDATE providers SET geo='us', region='us-east-1' WHERE id=?", &[&pu]);
    let mid = model("acme/img", "IMG", "acme");
    db::ex("UPDATE models SET output_modalities='image' WHERE id=?", &[&mid]);
    let pricing = |p: f64| {
        llmrouter::media_direct::dumps_sorted(&json!({"kind": "image", "items": [{"billable": "output_image", "unit": "image", "price": p}]}))
    };
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,media_pricing) VALUES(?,?,?,0,0,1,?)",
        &[&mid, &pe, &"acme/img@together", &pricing(0.05)],
    );
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,media_pricing) VALUES(?,?,?,0,0,1,?)",
        &[&mid, &pu, &"acme/img@together", &pricing(0.001)],
    );
    let (_uid, raw) = user("imgspoof", "user", None);
    for spoof in ["", "global.llm.firma.de"] {
        clear_hits(&IMG_HITS);
        let r = app
            .client
            .post(app.url("/v1/images/generations"))
            .header("Authorization", format!("Bearer {raw}"))
            .header("Host", "eu.llm.firma.de")
            .json(&json!({"model": "acme/img", "prompt": "Fuchs", "_lr_host": spoof}))
            .send()
            .await
            .expect("POST");
        assert_eq!(r.status(), 200, "Spoof {_spoof:?}", _spoof = spoof);
        let j: Value = r.json().await.expect("json");
        assert_eq!(j["provider"], "GH-EU-IMG", "_lr_host={spoof:?} im Body darf die EU-Host-Pflicht nicht aushebeln: {j}");
        assert_eq!(hits(&IMG_HITS), vec!["eu".to_string()], "nur der EU-Anbieter darf laufen");
    }
    clear_hosts();
}

/// M1: `count_tokens` reicht Inhalte nur an Anbieter, die die Datenresidenz-Pflicht erfüllen – sonst Schätzung.
#[tokio::test]
async fn test_count_tokens_geo_filter() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let eu_up = common::FakeUpstream::spawn(axum::Router::new().route("/an/v1/messages/count_tokens", axum::routing::post(ct_eu))).await;
    let us_up = common::FakeUpstream::spawn(axum::Router::new().route("/an/v1/messages/count_tokens", axum::routing::post(ct_us))).await;
    let pe = provider("ct-eu", "anthropic", &format!("{}/an/v1", eu_up.base), "***");
    let pu = provider("ct-us", "anthropic", &format!("{}/an/v1", us_up.base), "***");
    db::ex("UPDATE providers SET geo='eu', region='eu-central-1' WHERE id=?", &[&pe]);
    db::ex("UPDATE providers SET geo='us', region='us-east-1' WHERE id=?", &[&pu]);
    let mid = model("anthropic/claude-x", "Claude X", "anthropic");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    let r_eu = route(mid, pe, "claude-x", 9.0, 9.0);
    route(mid, pu, "claude-x", 0.1, 0.1); // US billiger: ohne Geo-Filter zuerst versucht
    let (uid, raw) = user("cteu", "user", None);
    db::ex("UPDATE api_keys SET required_geo='eu' WHERE user_id=? AND name='t'", &[&uid]);
    async fn post_ct(app: &TestApp, raw: String) -> reqwest::Response {
        app.client
            .post(app.url("/v1/messages/count_tokens"))
            .header("Authorization", format!("Bearer {raw}"))
            .header("anthropic-version", "2023-06-01")
            .header("Host", "eu.llm.firma.de")
            .json(&json!({"model": "anthropic/claude-x", "messages": [{"role": "user", "content": "sensible Daten"}]}))
            .send()
            .await
            .expect("POST")
    }
    clear_hits(&CT_HITS);
    let r = post_ct(&app, raw.clone()).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert_eq!(j["input_tokens"], 4242, "EU-Pflicht: nur der EU-Anbieter zählt: {j}");
    assert_eq!(hits(&CT_HITS), vec!["eu".to_string()]);
    // Ohne EU-Route: nur schätzen, nie an die US-Route senden.
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&r_eu]);
    clear_hits(&CT_HITS);
    let r = post_ct(&app, raw).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert!(j["input_tokens"] != 1111 && j["input_tokens"] != 4242, "Schätzung statt US-Zählung: {j}");
    assert!(hits(&CT_HITS).is_empty(), "US-Anbieter darf bei EU-Pflicht nie kontaktiert werden");
    clear_hosts();
}

/// M2: Video-Anlage und -Discovery respektieren die Host-Geo (EU-Host → nur EU).
#[tokio::test]
async fn test_video_geo_host() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let eu_up = common::FakeUpstream::spawn(axum::Router::new().route("/api/v1/videos", axum::routing::post(vid_eu))).await;
    let us_up = common::FakeUpstream::spawn(axum::Router::new().route("/api/v1/videos", axum::routing::post(vid_us))).await;
    let pe = provider("gh-eu-vid", "openrouter", &format!("{}/api/v1", eu_up.base), "sk-eu-vid");
    let pu = provider("gh-us-vid", "openrouter", &format!("{}/api/v1", us_up.base), "sk-us-vid");
    db::ex("UPDATE providers SET geo='eu', region='eu-central-1' WHERE id=?", &[&pe]);
    db::ex("UPDATE providers SET geo='us', region='us-east-1' WHERE id=?", &[&pu]);
    let vid_pricing = |p: f64| {
        llmrouter::media_direct::dumps_sorted(&json!({"kind": "video", "durations": [4],
            "skus": {"duration_seconds_720p": {"price": p, "unit": "second"}}}))
    };
    let mk_vid = |slug: &str, with_eu: bool| {
        let m = model(slug, slug, "acme");
        db::ex("UPDATE models SET output_modalities='video' WHERE id=?", &[&m]);
        if with_eu {
            db::ex(
                "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,media_pricing) VALUES(?,?,?,0,0,1,?)",
                &[&m, &pe, &"up@together", &vid_pricing(1.0)],
            );
        }
        db::ex(
            "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,media_pricing) VALUES(?,?,?,0,0,1,?)",
            &[&m, &pu, &"up@together", &vid_pricing(0.1)],
        );
        m
    };
    mk_vid("acme/vid", true);
    mk_vid("acme/vid-usonly", false);
    let (_uid, raw) = user("vidhost", "user", None);
    clear_hits(&VID_HITS);
    let r = app
        .client
        .post(app.url("/v1/videos"))
        .header("Authorization", format!("Bearer {raw}"))
        .header("Host", "eu.llm.firma.de")
        .json(&json!({"model": "acme/vid", "prompt": "Wellen", "duration": 4, "resolution": "720p"}))
        .send()
        .await
        .expect("POST");
    assert_eq!(r.status(), 202, "Video-Anlage über EU-Host");
    assert_eq!(hits(&VID_HITS), vec!["eu".to_string()], "Job muss beim EU-Anbieter angelegt werden");
    // Anlage eines Modells ohne EU-Route: 404 statt US-Senden.
    clear_hits(&VID_HITS);
    let r = app
        .client
        .post(app.url("/v1/videos"))
        .header("Authorization", format!("Bearer {raw}"))
        .header("Host", "eu.llm.firma.de")
        .json(&json!({"model": "acme/vid-usonly", "prompt": "Wellen", "duration": 4}))
        .send()
        .await
        .expect("POST");
    assert_eq!(r.status(), 404, "ohne EU-Route kein US-Auftrag");
    assert!(hits(&VID_HITS).is_empty());
    // Discovery am EU-Host: nur EU-Endpunkte, US-only-Modell fehlt.
    let j: Value = app
        .client
        .get(app.url("/v1/videos/models"))
        .header("Authorization", format!("Bearer {raw}"))
        .header("Host", "eu.llm.firma.de")
        .send()
        .await
        .expect("GET")
        .json()
        .await
        .expect("json");
    let data = j["data"].as_array().expect("data");
    let m = data.iter().find(|x| x["id"] == "acme/vid").expect("EU-Video-Modell gelistet");
    let eps: Vec<&str> = m["endpoints"].as_array().expect("endpoints").iter().filter_map(|e| e["provider_name"].as_str()).collect();
    assert_eq!(eps, vec!["GH-EU-VID"], "Discovery am EU-Host nur EU: {eps:?}");
    assert!(!data.iter().any(|x| x["id"] == "acme/vid-usonly"), "US-only-Modell am EU-Host unterschlagen");
    clear_hosts();
}

/// N1: `/v1/models/{author}/{slug}/endpoints` filtert nach der Datenresidenz wie die Modellliste.
#[tokio::test]
async fn test_model_endpoints_geo_filter() {
    let _g = serial().await;
    set_hosts();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    let (_uid, raw) = user("n1e", "user", Some("eu"));
    let j: Value = app
        .client
        .get(app.url("/v1/models/acme/gh/endpoints"))
        .header("Authorization", format!("Bearer {raw}"))
        .header("Host", "eu.llm.firma.de")
        .send()
        .await
        .expect("GET")
        .json()
        .await
        .expect("json");
    let eps: Vec<&str> = j["data"]["endpoints"]
        .as_array()
        .expect("endpoints")
        .iter()
        .filter_map(|e| e["provider_name"].as_str())
        .collect();
    assert_eq!(eps, vec!["GH-EU"], "EU-Pflicht: nur EU-Endpunkte auflisten: {eps:?}");
    clear_hosts();
}

// --- M4 / Kandidat 6 / Kandidat 5: Key-Sperren und Key-Regel auf allen Wegen ---

/// Management-Key-API: Stale-Login (und Org-Sperre) des Nutzers sperrt auch die Key-Verwaltung (M4).
#[tokio::test]
async fn test_mgmt_key_stale_login_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    set_hosts();
    let (uid, raw) = user("mgmtstale", "user", None);
    let kid = db::q1("SELECT id FROM api_keys WHERE user_id=? AND name='t'", &[&uid]).expect("key").i64("id");
    db::ex("UPDATE api_keys SET is_mgmt=1 WHERE id=?", &[&kid]);
    let idp = db::ex(
        "INSERT INTO idps(slug,kind,label,enabled,created_at,key_max_age_days) VALUES('mgmt-test','oidc','MgmtTest',1,?,30)",
        &[&db::now()],
    );
    db::ex("UPDATE users SET auth_source=?, sso_login_at=?, last_login_at=? WHERE id=?", &[&format!("idp:{idp}"), &(db::now() - 40.0 * 86400.0), &(db::now() - 40.0 * 86400.0), &uid]);
    llmrouter::ext::org::groups::invalidate_freshness();
    // Stale-Login: Anlegen und Lesen per Management-Key abweisen.
    let r = app.client.post(app.url("/api/v1/keys")).header("Authorization", format!("Bearer {raw}")).json(&json!({"name": "Neu"})).send().await.unwrap();
    assert_eq!(r.status(), 401, "Stale-Login blockiert Key-Anlage per Mgmt-Key");
    let r = app.client.get(app.url("/api/v1/keys")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap();
    assert_eq!(r.status(), 401, "Stale-Login blockiert Key-Liste per Mgmt-Key");
    // Frischer Login: wieder erlaubt (Gegenprobe).
    db::ex("UPDATE users SET sso_login_at=?, last_login_at=? WHERE id=?", &[&db::now(), &db::now(), &uid]);
    llmrouter::ext::org::groups::invalidate_freshness();
    let r = app.client.get(app.url("/api/v1/keys")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap();
    assert_eq!(r.status(), 200, "frischer Login: Mgmt-Key-API geht wieder");
    clear_hosts();
}

/// M4: PATCH darf bei gesperrter Selbstbedienung den Key nicht verbessern (Limit/Ablauf/Reaktivierung).
#[tokio::test]
async fn test_mgmt_patch_no_improvement_when_locked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    set_hosts();
    db::set_setting("keys_self_service", "0");
    let (uid, raw) = user("mgmtlock", "user", None);
    let kid = db::q1("SELECT id FROM api_keys WHERE user_id=? AND name='t'", &[&uid]).expect("key").i64("id");
    db::ex("UPDATE api_keys SET is_mgmt=1 WHERE id=?", &[&kid]);
    let target_raw = security::new_api_key();
    let exp = db::now() + 86400.0;
    let tid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,limit_cost,expires_at) VALUES(?,?,?,?,0,?,?,?)",
        &[&uid, &"Ziel", &&target_raw[target_raw.len() - 4..], &security::hash_key(&target_raw), &db::now(), &5.0, &exp],
    );
    let th = security::hash_key(&target_raw);
    for body in [
        json!({"limit": 1000000.0}),
        json!({"limit": null}),
        json!({"expires_at": null}),
        json!({"disabled": false}),
    ] {
        let r = app
            .client
            .patch(app.url(&format!("/api/v1/keys/{th}")))
            .header("Authorization", format!("Bearer {raw}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "Verbesserung {body} bei gesperrter Selbstbedienung abgewiesen");
    }
    let row = db::q1("SELECT * FROM api_keys WHERE id=?", &[&tid]).expect("ziel");
    assert_eq!(row.i64("active"), 0, "Reaktivierung abgewiesen");
    assert_eq!(row.opt_f64("limit_cost"), Some(5.0), "Limit unverändert");
    assert_eq!(row.opt_f64("expires_at"), Some(exp), "Ablauf unverändert");
    // Verschlechterung (sperren) bleibt erlaubt.
    let r = app
        .client
        .patch(app.url(&format!("/api/v1/keys/{th}")))
        .header("Authorization", format!("Bearer {raw}"))
        .json(&json!({"disabled": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "Sperren bleibt erlaubt");
    db::set_setting("keys_self_service", "1");
    clear_hosts();
}

/// Playground-Key (interner Web-Chat-Key): inaktiv, Rohwert existiert nirgends → außerhalb der eingeloggten Sitzung
/// nicht nutzbar. Deshalb entsteht er auch bei vollem Key-Kontingent, zählt nicht mit, und der Web-Chat läuft.
#[tokio::test]
async fn test_playground_key_outside_quota() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    set_hosts();
    // Kontingent voll: 1 echter Key + max_keys_per_user=1
    db::set_setting("keys_self_service", "1");
    db::set_setting("max_keys_per_user", "1");
    let (uid, _raw) = user("pgcount", "user", None);
    db::ex("DELETE FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid]);
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", "gh-pgcount@firma.de"), ("password", common::PW)]).send().await.unwrap();
    assert_eq!(r.status(), 303, "Login als Nutzer");
    let html = c.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap_or_default();
    let csrf = TestApp::csrf_of(&html).unwrap_or_default();
    assert!(!csrf.is_empty(), "CSRF aus der Keys-Seite");
    let r = c
        .post(app.url("/api/chat"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"model": "acme/gh", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    let body = r.text().await.unwrap_or_default();
    assert_eq!(st, 200, "Web-Chat läuft trotz vollem Kontingent: {body}");
    let pg = db::q1("SELECT * FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid]).expect("Playground-Key");
    assert_eq!(pg.i64("active"), 0, "Playground-Key bleibt inaktiv (extern nicht nutzbar)");
    // Er zählt nicht ins Kontingent: das Kontingent ist mit dem einen echten Key weiterhin genau voll
    let user_row = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("Nutzer");
    assert!(llmrouter::core::geo::check_key_create(&user_row).is_err(), "1 echter Key = Maximum erreicht");
    db::set_setting("max_keys_per_user", "2");
    assert!(llmrouter::core::geo::check_key_create(&user_row).is_ok(), "Playground-Key zählt nicht mit");
    db::set_setting("max_keys_per_user", "");
    db::set_setting("keys_self_service", "1");
    clear_hosts();
}
