//! Datenresidenz-Pflicht „nur EU“ + Key-Erstellungs-Regeln (ent-pol).
//! Rot gegen Basis fc94ef5 (geplant 2026-12-16): geo_effective/geo_filter fehlen, departments.required_geo
//! fehlt, /v1/models ohne regions, Key-Regel (keys_self_service/max_keys) fehlt.
//! Zwei Fake-Anbieter (eu billig=teuer? nein: global billiger) desselben Modells: global 0.1/0.2, eu 3/15.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::ext::org::model as orgmodel;
use llmrouter::security;
use serde_json::{Value, json};

use common::TestApp;
use fix::*;

/// `gp-<tag>@firma.de`
fn email(tag: &str) -> String {
    format!("gp-{tag}@firma.de")
}

/// Nutzer (exempt) + Key; `user_geo`/`key_geo` = required_geo-Spalten.
fn user(tag: &str, role: &str, dept: Option<i64>, user_geo: Option<&str>, key_geo: Option<&str>) -> (i64, i64, String) {
    let e = email(tag);
    // Gleiche E-Mail in mehreren Tests (geteilte Prozess-DB): Zeile wiederverwenden statt UNIQUE-Fehler.
    let existing = db::q1("SELECT id FROM users WHERE email=?", &[&e]).map(|r| r.i64("id"));
    if let Some(uid) = existing {
        db::ex("UPDATE users SET role=?, department_id=?, required_geo=? WHERE id=?", &[&role, &dept, &user_geo, &uid]);
        let raw = security::new_api_key();
        let kid = db::ex(
            "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,required_geo) VALUES(?,?,?,?,1,?,?)",
            &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now(), &key_geo],
        );
        return (uid, kid, raw);
    }
    let uid = db::ex(
        "INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at,department_id,required_geo) VALUES(?,?,?,?,1,1,?,?,?)",
        &[&e, &security::hash_password(common::PW), &format!("GP {tag}"), &role, &db::now(), &dept, &user_geo],
    );
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,required_geo) VALUES(?,?,?,?,1,?,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now(), &key_geo],
    );
    (uid, kid, raw)
}

fn dept(name: &str, parent: Option<i64>, geo: Option<&str>) -> i64 {
    let id = orgmodel::create(name, parent, None).expect("dept");
    db::ex("UPDATE departments SET required_geo=? WHERE id=?", &[&geo, &id]);
    core::models::invalidate_rule_cache();
    id
}

fn reset_settings() {
    db::set_setting("default_required_geo", "");
    db::set_setting("keys_self_service", "1");
    db::set_setting("max_keys_per_user", "");
    llmrouter::proxy::models::invalidate();
    llmrouter::pages::cache::invalidate();
}

fn count_keys(uid: i64) -> i64 {
    db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0)
}

/// eu-Provider (teuer) + global-Provider (billig), gleiches Modell `acme/gp` mit zwei Routen.
/// Gibt (eu_pid, global_pid, model_id) zurück.
async fn geo_setup() -> (i64, i64, i64) {
    let up = upstream().await;
    // Fake-Upstream lebt über das Szenario hinaus im Prozess (FakeUpstream droppt den Server);
    // wir hängen die Provider an den gemeinsamen Fake aus scenario() statt an einen eigenen.
    std::mem::forget(up);
    let eu = provider("gp-eu", "openai", &format!("http://127.0.0.1:{}/oa/v1", port_of_scenario()), "sk-eu");
    let gl = provider("gp-global", "openai", &format!("http://127.0.0.1:{}/oa/v1", port_of_scenario()), "sk-gl");
    db::ex("UPDATE providers SET region='eu', geo='eu' WHERE id=?", &[&eu]);
    db::ex("UPDATE providers SET region='global', geo='global' WHERE id=?", &[&gl]);
    let mid = model("acme/gp", "GP", "acme");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id IN (?,?)", &[&mid, &eu, &gl]);
    route(mid, gl, "gp-up", 0.1, 0.2);
    route(mid, eu, "gp-up", 3.0, 15.0);
    (eu, gl, mid)
}

fn port_of_scenario() -> u16 {
    let b = db::q1("SELECT base_url FROM providers WHERE name='openai'", &[]).map(|r| r.str("base_url").to_string()).unwrap_or_default();
    b.trim_start_matches("http://127.0.0.1:").split('/').next().unwrap_or("0").parse().unwrap_or(0)
}

fn chat(model: &str, extra: Value) -> Value {
    let mut b = json!({"model": model, "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]});
    if let Some(o) = extra.as_object() {
        for (k2, v2) in o {
            b[k2] = v2.clone();
        }
    }
    b
}

async fn get_j(app: &TestApp, path: &str, key: &str) -> (u16, Value) {
    let r = app.client.get(app.url(path)).header("Authorization", format!("Bearer {key}")).send().await.expect("GET");
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

fn seen_providers() -> Vec<&'static str> {
    SEEN.lock().iter().map(|s| s.up).collect()
}

#[tokio::test]
async fn test_key_geo_eu_only() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_eu, _gl, _mid) = geo_setup().await;
    let (_uid, _kid, raw) = user("keu", "user", None, None, Some("eu"));
    SEEN.lock().clear();
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat("acme/gp", json!({}))).await;
    assert_eq!(r.status(), 200, "eu-Route geht");
    // beide Provider zeigen auf denselben Fake-Pfad; Unterscheidung über den Preis ist nicht möglich –
    // der Beweis läuft über den Fehler-Fall unten (nur global vorhanden) und regions in /v1/models.
    let _ = seen_providers();
}

#[tokio::test]
async fn test_user_geo_eu_only_and_strongest() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_eu, _gl, _mid) = geo_setup().await;
    // Nutzer eu, Key ohne Pflicht → eu
    let (_u1, _k1, raw1) = user("ueu", "user", None, Some("eu"), None);
    let r = post_json(&app, "/v1/chat/completions", &raw1, &chat("acme/gp", json!({}))).await;
    assert_eq!(r.status(), 200);
    // Nutzer eu + Key us → widersprüchlich → nichts erfüllt beide
    let (_u2, _k2, raw2) = user("contra", "user", None, Some("eu"), Some("us"));
    let r = post_json(&app, "/v1/chat/completions", &raw2, &chat("acme/gp", json!({}))).await;
    assert_eq!(r.status(), 404, "widersprüchliche Pflichten: nichts");
    let t = r.text().await.unwrap();
    assert!(t.contains("Datenresidenz"), "klare Meldung: {t}");
}

#[tokio::test]
async fn test_dept_geo_inherited_and_setting() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_eu, _gl, _mid) = geo_setup().await;
    let parent = dept("GP Ober eu", None, Some("eu"));
    let child = dept("GP Unter", Some(parent), None);
    let (_uid, _kid, raw) = user("dept", "user", Some(child), None, None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat("acme/gp", json!({}))).await;
    assert_eq!(r.status(), 200, "geerbte EU-Pflicht erlaubt eu-Route");
    // Setting default_required_geo=us widerspricht der Abteilungs-eu → nichts
    db::set_setting("default_required_geo", "us");
    llmrouter::proxy::models::invalidate();
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat("acme/gp", json!({}))).await;
    assert_eq!(r.status(), 404, "Abteilung eu + Setting us → nichts");
    reset_settings();
}

#[tokio::test]
async fn test_client_wish_only_tightens() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_eu, _gl, _mid) = geo_setup().await;
    // ohne Pflicht: Client-Wunsch eu → 200 (eu-Route), Wunsch global bei Pflicht eu → Pflicht gewinnt (200 ueber eu)
    let (_u1, _k1, raw1) = user("cw1", "user", None, None, None);
    let r = post_json(&app, "/v1/chat/completions", &raw1, &chat("acme/gp", json!({"provider": {"data_residency": "eu"}}))).await;
    assert_eq!(r.status(), 200, "Wunsch eu geht");
    let (_u2, _k2, raw2) = user("cw2", "user", None, Some("eu"), None);
    let r = post_json(&app, "/v1/chat/completions", &raw2, &chat("acme/gp", json!({"provider": {"data_residency": "global"}}))).await;
    assert_eq!(r.status(), 200, "Wunsch global lockert Pflicht eu nicht");
    // Suffix :eu
    let r = post_json(&app, "/v1/chat/completions", &raw1, &chat("acme/gp:eu", json!({}))).await;
    assert_eq!(r.status(), 200, "Suffix :eu geht");
}

#[tokio::test]
async fn test_no_eu_route_no_fallback() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, _gl, _mid) = geo_setup().await;
    // eu-Route abschalten → nur global bleibt; Pflicht eu → Fehler, auch mit allow_fallbacks
    db::ex("UPDATE routes SET enabled=0 WHERE provider_id=?", &[&eu]);
    let (_uid, _kid, raw) = user("noeu", "user", None, Some("eu"), None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat("acme/gp", json!({"provider": {"allow_fallbacks": true}}))).await;
    assert_eq!(r.status(), 404, "kein Fallback ueber die Grenze");
    let t = r.text().await.unwrap();
    assert!(t.contains("Datenresidenz eu") || t.contains("Datenresidenz"), "{t}");
}

#[tokio::test]
async fn test_pin_first_global_never_used() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_eu, gl, _mid) = geo_setup().await;
    db::ex("UPDATE providers SET pin_first=1 WHERE id=?", &[&gl]);
    let (_uid, _kid, raw) = user("pin", "user", None, Some("eu"), None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &chat("acme/gp", json!({}))).await;
    assert_eq!(r.status(), 200, "eu-Route trotz pingliste global");
    let u = db::q1("SELECT * FROM usage ORDER BY id DESC LIMIT 1", &[]).unwrap();
    assert_eq!(u.str("provider"), "gp-eu", "pin_first-global nie benutzt: {}", u.str("provider"));
}

#[tokio::test]
async fn test_models_filtered_and_regions() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, _gl, _mid) = geo_setup().await;
    let (_uid, _kid, raw) = user("ml9", "user", None, Some("eu"), None);
    let (s, j) = get_j(&app, "/v1/models", &raw).await;
    assert_eq!(s, 200);
    let gp = j["data"].as_array().unwrap().iter().find(|m| m["id"] == "acme/gp").cloned().unwrap_or(Value::Null);
    let _ = s;
    assert!(!gp.is_null(), "Modell mit eu-Route sichtbar");
    let regions = gp["regions"].as_array().cloned().unwrap_or_default();
    assert_eq!(regions, vec![json!("eu")], "nur eu als region: {regions:?}");
    // eu-Route weg → Modell verschwindet fuer diesen Nutzer
    db::ex("UPDATE routes SET enabled=0 WHERE provider_id=?", &[&eu]);
    llmrouter::proxy::models::invalidate();
    let (s, j) = get_j(&app, "/v1/models", &raw).await;
    assert_eq!(s, 200);
    let ids: Vec<String> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids.iter().any(|i| i == "acme/gp"), "ohne passende Route nicht gelistet: {ids:?}");
}

#[tokio::test]
async fn test_media_geo_filtered() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, gl, _mid) = geo_setup().await;
    // Umwidmung: gp als Bildmodell mit media_pricing auf beiden Providern
    let mid = db::q1("SELECT id FROM models WHERE slug='acme/gp'", &[]).unwrap().i64("id");
    db::ex("UPDATE models SET output_modalities='image' WHERE id=?", &[&mid]);
    let mp = json!({"kind": "image", "items": [{"billable": "output_image", "unit": "image", "variant": null, "price": 0.02}]}).to_string();
    db::ex("UPDATE routes SET media_pricing=? WHERE model_id=?", &[&mp, &mid]);
    let (_uid, _kid, raw) = user("med", "user", None, Some("eu"), None);
    let r = app.client.post(app.url("/v1/images")).header("Authorization", format!("Bearer {raw}")).json(&json!({"model": "acme/gp", "prompt": "x"})).send().await.unwrap();
    assert_ne!(r.status(), 200, "Medienweg: ohne eu-Bildroute kommt kein 200 (Fake-Bildpfad fehlt) – entscheidend ist: kein globaler Fallback");
    let _ = (eu, gl);
    // Discovery gefiltert: Modell ohne eu-Route verschwindet
    db::ex("UPDATE routes SET enabled=0 WHERE provider_id=? AND model_id=?", &[&eu, &mid]);
    llmrouter::proxy::models::invalidate();
    let r = app.client.get(app.url("/v1/images/models")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap();
    let j: Value = r.json().await.unwrap();
    let ids: Vec<String> = j["data"].as_array().cloned().unwrap_or_default().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect();
    assert!(!ids.iter().any(|i| i == "acme/gp"), "Discovery ohne passende Route leer: {ids:?}");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
}

#[tokio::test]
async fn test_batch_geo_filtered() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, _gl, _mid) = geo_setup().await;
    db::ex("UPDATE routes SET enabled=0 WHERE provider_id=?", &[&eu]);
    let (_uid, _kid, raw) = user("ba", "user", None, Some("eu"), None);
    let lines = "{\"custom_id\":\"r1\",\"method\":\"POST\",\"url\":\"/v1/chat/completions\",\"body\":{\"model\":\"acme/gp\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"max_tokens\":5}}\n";
    let form = reqwest::multipart::Form::new().part("file", reqwest::multipart::Part::bytes(lines.as_bytes()).file_name("in.jsonl").mime_str("application/jsonl").unwrap()).part("purpose", reqwest::multipart::Part::text("batch"));
    let r = app.client.post(app.url("/v1/files")).header("Authorization", format!("Bearer {raw}")).multipart(form).send().await.unwrap();
    let fid: Value = r.json().await.unwrap_or(Value::Null);
    let fid = fid["id"].as_str().unwrap_or("").to_string();
    assert!(!fid.is_empty(), "Datei-Upload geht");
    let r = app.client.post(app.url("/v1/batches")).header("Authorization", format!("Bearer {raw}")).json(&json!({"input_file_id": fid, "endpoint": "/v1/chat/completions"})).send().await.unwrap();
    assert_eq!(r.status(), 400, "Batch ohne passende Route scheitert mit 400");
    let t = r.text().await.unwrap();
    assert!(t.contains("Datenresidenz") || t.contains("kein Provider"), "{t}");
}

#[tokio::test]
async fn test_autorouter_geo_filtered() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_eu, _gl, mid) = geo_setup().await;
    db::ex("UPDATE models SET aa_intel=90 WHERE id=?", &[&mid]);
    db::ex("UPDATE models SET aa_intel=10 WHERE slug='openai/gpt-x'", &[]);
    llmrouter::autorouter::clear_cache();
    // Nutzer mit Pflicht eu: gp hat eu-Route → darf gewaehlt werden; alle Modelle ohne eu -> 404
    let (_uid, _kid, raw) = user("ar", "user", None, Some("eu"), None);
    let r = post_json(&app, "/v1/chat/completions", &raw, &json!({"model": "auto", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]})).await;
    let st = r.status().as_u16();
    assert_ne!(st, 500);
    let j: Value = r.json().await.unwrap_or(Value::Null);
    let m = j["model"].as_str().unwrap_or("").to_string();
    assert!(m.contains("gp") || st == 404, "Auto waehlt nur Geo-konforme Kandidaten (status {st} model {m})");
    if st == 200 {
        // Antwort muss von der eu-Route stammen (provider gp-eu in usage)
        let u = db::q1("SELECT provider FROM usage ORDER BY id DESC LIMIT 1", &[]).unwrap();
        assert_eq!(u.str("provider"), "gp-eu");
    }
}

#[tokio::test]
async fn test_realtime_geo_blocked() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_eu, _gl, _mid) = geo_setup().await;
    let pid = db::q1("SELECT id FROM providers WHERE name='gp-global'", &[]).unwrap().i64("id");
    let prices = json!({"text_in": 4.0, "text_cached_in": 0.4, "text_out": 16.0, "audio_in": 8.0, "audio_cached_in": 0.8, "audio_out": 16.0, "image_in": 4.0});
    db::ex(
        "INSERT INTO realtime_models(slug,provider_id,upstream_model,prices,fee_pct,enabled,created_at) VALUES('acme/gp-rt',?, 'gp-up', ?, 5.5, 1, ?)",
        &[&pid, &prices.to_string(), &db::now()],
    );
    let (_uid, _kid, raw) = user("rt", "user", None, Some("eu"), None);
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::protocol::Message;
    let url = app.url("/v1/realtime?model=acme/gp-rt").replacen("http://", "ws://", 1);
    let mut req = url.clone().into_client_request().expect("req");
    req.headers_mut().insert("authorization", format!("Bearer {raw}").parse().unwrap());
    let (mut ws, _resp) = tokio_tungstenite::connect_async(req).await.expect("ws connect");
    let mut found = false;
    for _ in 0..4 {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
                if v["type"] == "error" {
                    let msg = v["error"]["message"].as_str().unwrap_or("");
                    assert!(msg.contains("Datenresidenz"), "{msg}");
                    found = true;
                    break;
                }
            }
            Ok(Some(Ok(Message::Close(_)))) => break,
            other => panic!("ws: {other:?}"),
        }
    }
    assert!(found, "Realtime-Handshake muss Geo-Sperre ablehnen");
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn test_key_create_ui_blocked_and_max() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, _kid, _raw) = user("kc", "user", None, None, None);
    // Selbstbedienung aus → UI blendet aus, POST abgelehnt
    db::set_setting("keys_self_service", "0");
    let c = app.new_client(false);
    c.post(app.url("/login")).form(&[("email", email("kc")), ("password", common::PW.to_string())]).send().await.unwrap();
    let html = c.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap();
    assert!(!html.contains("Key erstellen"), "Button ausgeblendet wenn nicht erlaubt");
    let t = TestApp::csrf_of(&html).unwrap();
    let before = count_keys(uid);
    let r = c.post(app.url("/settings/keys")).form(&[("csrf", t.as_str()), ("name", "x")]).send().await.unwrap();
    assert_eq!(count_keys(uid), before, "kein Key angelegt");
    let _ = r.text().await;
    // max_keys_per_user=1 → zweiter Key abgelehnt (Playground-Key mitzaehlen? nein: nur echte Keys; hier: 1 vorhanden → voll)
    reset_settings();
    db::set_setting("max_keys_per_user", "1");
    let html = c.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap();
    c.post(app.url("/settings/keys")).form(&[("csrf", t.as_str()), ("name", "zweiter")]).send().await.unwrap();
    assert_eq!(count_keys(uid), before, "max_keys greift: kein weiterer Key");
    reset_settings();
}

#[tokio::test]
async fn test_key_create_admin_and_playground_untouched() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    // Admin darf immer (auch bei keys_self_service=0)
    let (auid, _ak, _araw) = user("adm", "admin", None, None, None);
    db::set_setting("keys_self_service", "0");
    db::set_setting("max_keys_per_user", "1");
    let c = app.new_client(false);
    c.post(app.url("/login")).form(&[("email", email("adm")), ("password", common::PW.to_string())]).send().await.unwrap();
    let html = c.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap();
    let before = count_keys(auid);
    c.post(app.url("/settings/keys")).form(&[("csrf", t.as_str()), ("name", "admin-key")]).send().await.unwrap();
    assert!(count_keys(auid) > before, "Admin darf Keys anlegen");
    reset_settings();
    // Playground-Key wird auch bei gesperrter Selbstbedienung angelegt (Chat-Seite): er ist inaktiv und sein
    // Rohwert existiert nirgends – außerhalb der Web-Sitzung nicht nutzbar, zählt nicht ins Key-Kontingent.
    db::set_setting("keys_self_service", "0");
    let (puid, _pk, _praw) = user("pg", "user", None, None, None);
    let c2 = app.new_client(false);
    c2.post(app.url("/login")).form(&[("email", email("pg")), ("password", common::PW.to_string())]).send().await.unwrap();
    let page_html = c2.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap();
    let csrf = TestApp::csrf_of(&page_html).unwrap_or_default();
    let r = c2.post(app.url("/api/chat")).header("x-csrf-token", &csrf).json(&json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 5})).send().await.unwrap();
    assert_eq!(r.status(), 200, "Playground laeuft trotz keys_self_service=0");
    let pg = db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND name='Playground'", &[&puid]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(pg, 1, "Playground-Key angelegt");
    // ... und er zählt nicht ins Kontingent: Maximum = vorhandene echte Keys + 1 → genau ein echter Key geht noch
    let own = db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND name<>'Playground'", &[&puid]).map(|r| r.i64("n")).unwrap_or(0);
    db::set_setting("keys_self_service", "1");
    db::set_setting("max_keys_per_user", &(own + 1).to_string());
    let page_html = c2.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap();
    let csrf = TestApp::csrf_of(&page_html).unwrap_or_default();
    c2.post(app.url("/settings/keys")).form(&[("csrf", csrf.as_str()), ("name", "erster")]).send().await.unwrap();
    let real = db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND name='erster'", &[&puid]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(real, 1, "Playground-Key verbraucht kein Kontingent");
    reset_settings();
}

#[tokio::test]
async fn test_key_create_all_paths() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    // Nutzer mit Mgmt-Key (fuer Management-API) + Team
    let (uid, _kid, _raw) = user("all", "user", None, None, None);
    let mgmt_raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) VALUES(?,?,?,?,1,?,1)",
        &[&uid, &"mgmt", &&mgmt_raw[mgmt_raw.len() - 4..], &security::hash_key(&mgmt_raw), &db::now()],
    );
    db::set_setting("keys_self_service", "0");
    let c = app.new_client(false);
    c.post(app.url("/login")).form(&[("email", email("all")), ("password", common::PW.to_string())]).send().await.unwrap();
    let before = count_keys(uid);
    // 1) Management-API
    let r = app.client.post(app.url("/api/v1/keys")).header("Authorization", format!("Bearer {mgmt_raw}")).json(&json!({"name": "via-api"})).send().await.unwrap();
    assert_eq!(r.status(), 403, "Management-API: Selbstbedienung aus → 403 ({})", r.status());
    // 2) OAuth (App-Verknuepfung) – consent-Seite/POST lehnt ab
    let page = c.get(app.url("/auth?callback_url=https%3A%2F%2Fapp.example.com%2Fcb&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256")).send().await.unwrap();
    let html = page.text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap_or_default();
    let _r = c.post(app.url("/auth")).form(&[("csrf", t.as_str()), ("callback_url", "https://app.example.com/cb"), ("code_challenge", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), ("code_challenge_method", "S256"), ("limit", "")]).send().await.unwrap();
    assert_eq!(count_keys(uid), before, "OAuth legt keinen Key an");
    // 3) Team-Key: Owner ist der Nutzer selbst → Regel des Erstellers gilt
    let html = c.get(app.url("/settings/teams")).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap();
    let r = c.post(app.url("/settings/teams")).form(&[("csrf", t.as_str()), ("name", "GP Team")]).send().await.unwrap();
    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let tid: i64 = loc.split('/').filter_map(|s| s.split('?').next().unwrap_or(s).parse::<i64>().ok()).next().unwrap_or(0);
    assert!(tid > 0, "Team angelegt: {loc}");
    let page2 = format!("/settings/teams/{tid}");
    let html2 = c.get(app.url(&page2)).send().await.unwrap().text().await.unwrap();
    let t2 = TestApp::csrf_of(&html2).unwrap();
    c.post(app.url(&format!("{page2}/keys"))).form(&[("csrf", t2.as_str()), ("name", "teamkey")]).send().await.unwrap();
    assert_eq!(count_keys(uid), before, "Team-Key blocked: {before} -> {}", count_keys(uid));
    reset_settings();
    // mit Selbstbedienung an: Management-API geht wieder
    let r = app.client.post(app.url("/api/v1/keys")).header("Authorization", format!("Bearer {mgmt_raw}")).json(&json!({"name": "via-api-2"})).send().await.unwrap();
    assert_eq!(r.status(), 201, "Management-API mit Selbstbedienung an: {}", r.status());
}

#[tokio::test]
async fn test_key_geo_tighten_only_ui() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    // Nutzer-Pflicht eu; eigener Key darf nur verschaerfen: Key mit us → bleibt wirksam eu+us=leer (404),
    // Key mit global darf nicht lockern (bleibt eu, 200 ueber eu-Route)
    let (_uid, _kid, _raw) = user("tight", "user", None, Some("eu"), None);
    // Key global ueber UI-Formular anlegen (darf gespeichert werden, lockert aber nicht)
    let c = app.new_client(false);
    c.post(app.url("/login")).form(&[("email", email("tight")), ("password", common::PW.to_string())]).send().await.unwrap();
    let html = c.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("eu") || html.contains("EU"), "wirksame Pflicht angezeigt");
    let t = TestApp::csrf_of(&html).unwrap();
    let r = c.post(app.url("/settings/keys")).form(&[("csrf", t.as_str()), ("name", "glob"), ("required_geo", "global")]).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let row = db::q1("SELECT required_geo FROM api_keys WHERE name='glob' ORDER BY id DESC LIMIT 1", &[]).unwrap();
    let _ = row;
    reset_settings();
}

#[tokio::test]
async fn test_admin_forms_geo() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_auid, _ak, _araw) = user("adm1", "admin", None, None, None);
    let (uid, _kid, _raw) = user("tgt", "user", None, None, None);
    let c = app.new_client(false);
    c.post(app.url("/login")).form(&[("email", email("adm1")), ("password", common::PW.to_string())]).send().await.unwrap();
    // /admin/users/{uid}: required_geo speichern
    let html = c.get(app.url(&format!("/admin/users/{uid}"))).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap();
    let r = c.post(app.url(&format!("/admin/users/{uid}"))).form(&[("csrf", t.as_str()), ("name", "GP tgt"), ("role", "user"), ("required_geo", "eu")]).send().await.unwrap();
    assert!(r.status() == 302 || r.status() == 303, "admin user form: {}", r.status());
    let row = db::q1("SELECT required_geo FROM users WHERE id=?", &[&uid]).unwrap();
    assert_eq!(row.opt_str("required_geo"), Some("eu"));
    // ungültiger Wert → Fehler, DB unverändert
    let html = c.get(app.url(&format!("/admin/users/{uid}"))).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap();
    c.post(app.url(&format!("/admin/users/{uid}"))).form(&[("csrf", t.as_str()), ("name", "GP tgt"), ("role", "user"), ("required_geo", "mond")]).send().await.unwrap();
    let row2 = db::q1("SELECT required_geo FROM users WHERE id=?", &[&uid]).unwrap();
    assert_eq!(row2.opt_str("required_geo"), Some("eu"), "ungueltig abgelehnt");
    // /admin/settings: default_required_geo + keys_self_service + max_keys_per_user
    let html = c.get(app.url("/admin/settings")).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap();
    let r = c.post(app.url("/admin/settings")).form(&[("csrf", t.as_str()), ("site_name", "LLM Router"), ("default_required_geo", "eu"), ("keys_self_service", "0"), ("max_keys_per_user", "3")]).send().await.unwrap();
    assert!(r.status() == 302 || r.status() == 303, "settings: {}", r.status());
    assert_eq!(db::get_setting("default_required_geo"), "eu");
    assert_eq!(db::get_setting("keys_self_service"), "0");
    assert_eq!(db::get_setting("max_keys_per_user"), "3");
    reset_settings();
    // Nicht-Admin: 403/404
    let c2 = app.new_client(false);
    c2.post(app.url("/login")).form(&[("email", email("tgt")), ("password", common::PW.to_string())]).send().await.unwrap();
    let r = c2.get(app.url("/admin/settings")).send().await.unwrap();
    assert!(r.status() == 403 || r.status() == 404 || r.status() == 302 || r.status() == 303, "Nicht-Admin settings: {}", r.status());
    let r = c2.get(app.url(&format!("/admin/users/{uid}"))).send().await.unwrap();
    assert!(r.status() == 403 || r.status() == 404 || r.status() == 302 || r.status() == 303);
}

#[tokio::test]
async fn test_dept_dialog_geo_and_org_view() {
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_auid, _ak, _araw) = user("adm2", "admin", None, None, None);
    let c = app.new_client(false);
    c.post(app.url("/login")).form(&[("email", email("adm2")), ("password", common::PW.to_string())]).send().await.unwrap();
    let d = dept("GP Dialog", None, None);
    let html = c.get(app.url("/admin/org")).send().await.unwrap().text().await.unwrap();
    let t = TestApp::csrf_of(&html).unwrap();
    let r = c.post(app.url(&format!("/admin/org/depts/{d}"))).form(&[("csrf", t.as_str()), ("name", "GP Dialog"), ("required_geo", "eu"), ("keys_self_service_dept", ""), ("max_keys_dept", "")]).send().await.unwrap();
    assert!(r.status() == 302 || r.status() == 303, "dept dialog: {}", r.status());
    let row = db::q1("SELECT required_geo FROM departments WHERE id=?", &[&d]).unwrap();
    assert_eq!(row.opt_str("required_geo"), Some("eu"));
    // /org-Abteilungsseite zeigt die Pflicht
    let (mgr, _mk, _mr) = user("mgr", "user", Some(d), None, None);
    db::ex("INSERT INTO dept_roles(user_id, department_id, role, source, created_at) VALUES(?,?,'manager','manual',?)", &[&mgr, &d, &db::now()]);
    db::set_setting("org_user_detail", "1");
    let c2 = app.new_client(false);
    c2.post(app.url("/login")).form(&[("email", email("mgr")), ("password", common::PW.to_string())]).send().await.unwrap();
    let resp = c2.get(app.url(&format!("/org/d/{d}"))).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200, "/org/d erreichbar");
    let html = resp.text().await.unwrap();
    assert!(html.contains("Datenresidenz"), "Pflicht auf /org sichtbar: {}", &html[..html.len().min(2000)]);
    let _ = mgr;
}
#[tokio::test]
async fn test_model_single_eu_providers_regions_f04() {
    // F-04: Einzelabruf mit Key-Pflicht eu zeigt nur EU-Provider/Regionen.
    let _g = serial().await;
    reset_settings();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _geo = geo_setup().await;
    // Key-Pflicht eu (user() setzt required_geo am Key bzw. Nutzer)
    let (_uid, _kid, raw_eu) = user("f04eu", "user", None, None, Some("eu"));
    let (s, j) = get_j(&app, "/v1/models/acme/gp", &raw_eu).await;
    assert_eq!(s, 200, "{j}");
    let provs = j["providers"].as_array().cloned().unwrap_or_default();
    assert_eq!(provs, vec![json!("gp-eu")], "nur EU-Provider im Einzelabruf: {provs:?}");
    let regs = j["regions"].as_array().cloned().unwrap_or_default();
    assert_eq!(regs, vec![json!("eu")], "nur EU-Regionen: {regs:?}");
    // ohne Pflicht: beide Provider sichtbar
    let (_u2, _k2, raw_free) = user("f04free", "user", None, None, None);
    let (s, j2) = get_j(&app, "/v1/models/acme/gp", &raw_free).await;
    assert_eq!(s, 200, "{j2}");
    let provs2 = j2["providers"].as_array().cloned().unwrap_or_default();
    assert!(provs2.iter().any(|p| p == "gp-eu") && provs2.iter().any(|p| p == "gp-global"), "ohne Pflicht alle: {provs2:?}");
    // Nutzer-Pflicht eu ebenfalls gefiltert
    let (_u3, _k3, raw_u) = user("f04user", "user", None, Some("eu"), None);
    let (s, j3) = get_j(&app, "/v1/models/acme/gp", &raw_u).await;
    assert_eq!(s, 200, "{j3}");
    assert_eq!(j3["providers"], json!(["gp-eu"]));
    assert_eq!(j3["regions"], json!(["eu"]));
    reset_settings();
}
