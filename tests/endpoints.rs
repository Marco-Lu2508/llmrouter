//! Eigene Endpoints (core::endpoints): Pfad-Präfix `/<slug>/…` und eigener Host, Regeln für Datenresidenz,
//! Modelle, Anbieter und ZDR an allen Eingängen, Spoofing-Schutz des internen Headers, Abschalten, Buchung je Endpoint,
//! Doku und Migration der alten Geo-Hosts.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::{Value, json};

use common::TestApp;
use fix::*;

fn user(tag: &str) -> (i64, String) {
    let e = format!("ep-{tag}@firma.de");
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&e]) {
        Some(r) => r.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at) VALUES(?,?,?,?,1,1,?)",
            &[&e, &security::hash_password(common::PW), &format!("EP {tag}"), &"user", &db::now()],
        ),
    };
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    );
    (uid, raw)
}

/// Zwei Anbieter für dasselbe Modell: EU (teuer) und global (billig); dazu ein zweites Modell nur global.
async fn setup() -> (i64, i64) {
    let up = upstream().await;
    std::mem::forget(up);
    let base = db::q1("SELECT base_url FROM providers WHERE name='openai'", &[]).map(|r| r.str("base_url").to_string()).unwrap_or_default();
    let port = base.trim_start_matches("http://127.0.0.1:").split('/').next().unwrap_or("0").to_string();
    let eu = provider("ep-eu", "openai", &format!("http://127.0.0.1:{port}/oa/v1"), "sk-eu");
    let gl = provider("ep-global", "openai", &format!("http://127.0.0.1:{port}/oa/v1"), "sk-gl");
    db::ex("UPDATE providers SET region='eu', geo='eu', zdr=0 WHERE id=?", &[&eu]);
    db::ex("UPDATE providers SET region='global', geo='global', zdr=0 WHERE id=?", &[&gl]);
    for slug in ["acme/ep", "acme/ep-other"] {
        let mid = model(slug, slug, "acme");
        db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
        db::ex("DELETE FROM routes WHERE model_id=? AND provider_id IN (?,?)", &[&mid, &eu, &gl]);
        route(mid, gl, "gp-up", 0.1, 0.2);
        if slug == "acme/ep" {
            route(mid, eu, "gp-up", 3.0, 15.0);
        }
    }
    core::models::invalidate_rule_cache();
    llmrouter::proxy::models::invalidate();
    (eu, gl)
}

fn endpoint(slug: &str, f: Value) -> i64 {
    let s = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let l = |k: &str| f.get(k).cloned().unwrap_or(json!([])).to_string();
    let id = db::ex(
        "INSERT INTO endpoints(slug,name,host,geo,models_allow,models_block,providers_only,providers_ignore,sort,zdr,enabled,public,position,created_at,updated_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,0,0)",
        &[
            &slug, &f.get("name").and_then(Value::as_str).unwrap_or(slug), &s("host"), &s("geo"), &l("models_allow"), &l("models_block"),
            &l("providers_only"), &l("providers_ignore"), &s("sort"), &f.get("zdr").and_then(Value::as_i64).unwrap_or(0),
            &f.get("enabled").and_then(Value::as_i64).unwrap_or(1), &f.get("public").and_then(Value::as_i64).unwrap_or(1),
        ],
    );
    core::endpoints::invalidate();
    llmrouter::proxy::models::invalidate();
    id
}

fn clear() {
    db::ex("DELETE FROM endpoints", &[]);
    core::endpoints::invalidate();
    llmrouter::proxy::models::invalidate();
    llmrouter::pages::cache::invalidate();
}

fn last() -> db::Row {
    db::q1("SELECT * FROM usage ORDER BY id DESC LIMIT 1", &[]).expect("usage")
}

async fn chat(app: &TestApp, path: &str, raw: &str, model: &str, extra: &[(&str, &str)]) -> reqwest::Response {
    let mut rq = app.client.post(app.url(path)).header("Authorization", format!("Bearer {raw}"));
    for (k, v) in extra {
        rq = rq.header(*k, *v);
    }
    rq.json(&json!({"model": model, "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]})).send().await.expect("POST")
}

#[tokio::test]
async fn test_path_endpoint_applies_data_residency() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _p = setup().await;
    let (_uid, raw) = user("geo");
    endpoint("eu", json!({"name": "EU", "geo": "eu"}));
    // Standard-Adresse: günstigster Anbieter (global)
    let r = chat(&app, "/v1/chat/completions", &raw, "acme/ep", &[]).await;
    assert_eq!(r.status(), 200);
    assert_eq!(last().str("provider"), "ep-global");
    assert!(last().opt_str("endpoint").is_none(), "Standard-Adresse ohne Endpoint");
    // Über den Endpoint – alle API-Wurzeln: nur EU, Buchung trägt den Endpoint
    for path in ["/eu/v1/chat/completions", "/eu/api/v1/chat/completions", "/eu/chat/completions"] {
        let r = chat(&app, path, &raw, "acme/ep", &[]).await;
        assert_eq!(r.status(), 200, "{path}");
        assert_eq!(r.headers().get("x-llmrouter-endpoint").and_then(|v| v.to_str().ok()), Some("eu"), "{path}");
        let u = last();
        assert_eq!(u.str("provider"), "ep-eu", "{path}: nur EU-Anbieter");
        assert_eq!(u.str("endpoint"), "eu", "{path}: Buchung je Endpoint");
    }
    // Streaming bucht ebenfalls mit Endpoint
    let r = app
        .client
        .post(app.url("/eu/v1/chat/completions"))
        .header("Authorization", format!("Bearer {raw}"))
        .json(&json!({"model": "acme/ep", "stream": true, "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let _ = r.text().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let u = last();
    assert_eq!((u.str("provider"), u.str("endpoint")), ("ep-eu", "eu"), "Stream über den Endpoint");
    // Modell nur global erreichbar → am EU-Endpoint 404 mit Datenresidenz-Hinweis, Liste ohne es
    let r = chat(&app, "/eu/v1/chat/completions", &raw, "acme/ep-other", &[]).await;
    assert_eq!(r.status(), 404);
    assert!(r.text().await.unwrap().contains("Datenresidenz"));
    let j: Value = app.client.get(app.url("/eu/v1/models")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap().json().await.unwrap();
    let ids: Vec<&str> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str()).collect();
    assert!(ids.contains(&"acme/ep") && !ids.contains(&"acme/ep-other"), "{ids:?}");
    let m = j["data"].as_array().unwrap().iter().find(|m| m["id"] == "acme/ep").unwrap();
    assert_eq!(m["regions"], json!(["eu"]));
    let j: Value = app.client.get(app.url("/v1/models")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap().json().await.unwrap();
    assert!(j["data"].as_array().unwrap().iter().any(|m| m["id"] == "acme/ep-other"), "Standard-Liste unverändert");
    // Anthropic-Format über den Endpoint
    let r = app
        .client
        .post(app.url("/eu/v1/messages"))
        .header("x-api-key", &raw)
        .header("anthropic-version", "2023-06-01")
        .json(&json!({"model": "acme/ep", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(last().str("provider"), "ep-eu");
    clear();
}

#[tokio::test]
async fn test_endpoint_model_and_provider_rules() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, gl) = setup().await;
    let (_uid, raw) = user("rules");
    endpoint("coding", json!({"models_allow": ["acme/ep"]}));
    endpoint("noep", json!({"models_block": ["acme/ep*"]}));
    endpoint("gonly", json!({"providers_only": [gl]}));
    endpoint("noglobal", json!({"providers_ignore": [gl]}));
    endpoint("zdr", json!({"zdr": 1}));
    // Modell-Freigabe
    let r = chat(&app, "/coding/v1/chat/completions", &raw, "acme/ep-other", &[]).await;
    assert_eq!(r.status(), 403);
    assert!(r.text().await.unwrap().contains("Endpoint"), "Meldung nennt den Endpoint");
    assert_eq!(chat(&app, "/coding/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 200);
    let j: Value = app.client.get(app.url("/coding/v1/models")).header("Authorization", format!("Bearer {raw}")).send().await.unwrap().json().await.unwrap();
    let ids: Vec<&str> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str()).collect();
    assert_eq!(ids, vec!["acme/ep"], "Liste nur freigegebene Modelle");
    // Sperrmuster
    assert_eq!(chat(&app, "/noep/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 403);
    assert_eq!(chat(&app, "/noep/v1/chat/completions", &raw, "acme/ep-other", &[]).await.status(), 403, "Präfix-Muster acme/ep*");
    // Nur ein Anbieter / ein Anbieter ausgenommen
    assert_eq!(chat(&app, "/gonly/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 200);
    assert_eq!(last().str("provider"), "ep-global");
    assert_eq!(chat(&app, "/noglobal/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 200);
    assert_eq!(last().str("provider"), "ep-eu", "global ausgenommen → teurer EU-Anbieter");
    let r = chat(&app, "/noglobal/v1/chat/completions", &raw, "acme/ep-other", &[]).await;
    assert_eq!(r.status(), 404, "kein erlaubter Anbieter");
    // ZDR: erst kein Anbieter, dann nur der markierte
    assert_eq!(chat(&app, "/zdr/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 404);
    db::ex("UPDATE providers SET zdr=1 WHERE id=?", &[&eu]);
    core::reset_caches();
    assert_eq!(chat(&app, "/zdr/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 200);
    assert_eq!(last().str("provider"), "ep-eu", "nur der Anbieter mit ZDR-Zusage");
    db::ex("UPDATE providers SET zdr=0 WHERE id=?", &[&eu]);
    clear();
}

#[tokio::test]
async fn test_endpoint_header_spoof_disabled_and_host() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _p = setup().await;
    let (_uid, raw) = user("spoof");
    let id = endpoint("eu", json!({"geo": "eu", "host": "eu.ep.firma.de"}));
    // Client-Header x-lr-endpoint zählt nie (würde hier nur verschärfen, aber auch das nicht)
    let r = chat(&app, "/v1/chat/completions", &raw, "acme/ep", &[("x-lr-endpoint", "eu")]).await;
    assert_eq!(r.status(), 200);
    assert_eq!(last().str("provider"), "ep-global", "interner Header vom Client wird verworfen");
    // Eigener Host
    let r = chat(&app, "/v1/chat/completions", &raw, "acme/ep", &[("Host", "eu.ep.firma.de")]).await;
    assert_eq!(r.status(), 200);
    assert_eq!((last().str("provider"), last().str("endpoint")), ("ep-eu", "eu"));
    // Ausgeschaltet: Pfad 404, eigener Host 403 (fail-closed)
    db::ex("UPDATE endpoints SET enabled=0 WHERE id=?", &[&id]);
    core::endpoints::invalidate();
    assert_eq!(chat(&app, "/eu/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 404);
    let r = chat(&app, "/v1/chat/completions", &raw, "acme/ep", &[("Host", "eu.ep.firma.de")]).await;
    assert_eq!(r.status(), 403);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["error"]["code"], "endpoint_disabled");
    // Zwei-Segment-Seiten (Modellseiten) bleiben unberührt, auch wenn ein Endpoint wie der Autor heißt
    db::ex("UPDATE endpoints SET enabled=1, slug='acme' WHERE id=?", &[&id]);
    core::endpoints::invalidate();
    let r = app.client.get(app.url("/acme/ep")).send().await.unwrap();
    assert_eq!(r.status(), 200, "Modellseite /acme/ep");
    clear();
}

#[tokio::test]
async fn test_endpoints_in_docs_and_admin() {
    let _g = serial().await;
    clear();
    db::set_setting("public_url", "https://llm.firma.de");
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _p = setup().await;
    endpoint("eu", json!({"name": "EU-Zugang", "geo": "eu"}));
    endpoint("intern", json!({"name": "Geheim", "public": 0}));
    let docs = app.client.get(app.url("/docs")).send().await.unwrap().text().await.unwrap();
    assert!(docs.contains("https://llm.firma.de/eu/api/v1") && docs.contains("EU-Zugang"), "öffentlicher Endpoint in /docs");
    assert!(!docs.contains("Geheim"), "versteckter Endpoint nicht in /docs");
    let clients = app.client.get(app.url("/docs/clients")).send().await.unwrap().text().await.unwrap();
    assert!(clients.contains("https://llm.firma.de/eu/api/v1"));
    let (aid, _) = user("adm");
    db::ex("UPDATE users SET role='admin' WHERE id=?", &[&aid]);
    let admin = app.new_client(true);
    admin.post(app.url("/login")).form(&[("email", "ep-adm@firma.de"), ("password", common::PW)]).send().await.unwrap();
    let html = admin.get(app.url("/admin/endpoints")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("EU-Zugang") && html.contains("Geheim") && html.contains("https://llm.firma.de/intern/api/v1"));
    let set = admin.get(app.url("/admin/settings")).send().await.unwrap().text().await.unwrap();
    assert!(set.contains("https://llm.firma.de/eu"), "Kurzliste in den Einstellungen");
    db::set_setting("public_url", "");
    clear();
}

/// Alte Einstellung `geo_hosts` wird einmalig zu Endpoints (EU mit Pflicht, Global ohne) und danach geleert.
#[test]
fn test_geo_hosts_migrate_to_endpoints() {
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT);
         CREATE TABLE endpoints(id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
           host TEXT NOT NULL DEFAULT '', geo TEXT NOT NULL DEFAULT '', models_allow TEXT NOT NULL DEFAULT '[]', models_block TEXT NOT NULL DEFAULT '[]',
           providers_only TEXT NOT NULL DEFAULT '[]', providers_ignore TEXT NOT NULL DEFAULT '[]', sort TEXT NOT NULL DEFAULT '', zdr INTEGER NOT NULL DEFAULT 0,
           enabled INTEGER NOT NULL DEFAULT 1, public INTEGER NOT NULL DEFAULT 1, position INTEGER NOT NULL DEFAULT 0, created_at REAL, updated_at REAL);",
    )
    .unwrap();
    c.execute("INSERT INTO settings VALUES('geo_hosts', ?)", ["eu.llm.firma.de = eu\nglobal.llm.firma.de = global\n# Kommentar\nadmin.firma.de = local"]).unwrap();
    core::endpoints::migrate_geo_hosts(&c).unwrap();
    let rows: Vec<(String, String, String)> = c
        .prepare("SELECT slug, host, geo FROM endpoints ORDER BY position")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let s = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
    assert_eq!(rows, vec![s("eu", "eu.llm.firma.de", "eu"), s("global", "global.llm.firma.de", ""), s("admin-host", "admin.firma.de", "local")]);
    let left: String = c.query_row("SELECT v FROM settings WHERE k='geo_hosts'", [], |r| r.get(0)).unwrap();
    assert_eq!(left, "", "Einstellung danach leer (zweiter Lauf legt nichts doppelt an)");
    core::endpoints::migrate_geo_hosts(&c).unwrap();
    let n: i64 = c.query_row("SELECT COUNT(*) FROM endpoints", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 3);
}
