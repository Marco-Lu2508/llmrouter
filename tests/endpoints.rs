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

/// Key auf Endpoints festlegen (Reihenfolge wie angegeben).
fn bind(raw: &str, ids: &[i64]) {
    db::ex("UPDATE api_keys SET endpoints=? WHERE key_hash=?", &[&json!(ids).to_string(), &security::hash_key(raw)]);
}

#[tokio::test]
async fn test_key_uses_its_endpoints_in_order() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, gl) = setup().await;
    let (_uid, raw) = user("chain");
    let e_eu = endpoint("eu", json!({"name": "EU", "geo": "eu"}));
    let e_gl = endpoint("global", json!({"name": "Global"}));
    let e_no = endpoint("aus", json!({"name": "Aus", "enabled": 0}));
    let url = "/v1/chat/completions";

    // EU ist teurer, steht aber vorn; „Kein Failover“ des Anbieters bricht die gewählte Kette nicht ab
    bind(&raw, &[e_eu, e_gl]);
    db::ex("UPDATE providers SET no_fallback=1 WHERE id=?", &[&eu]);
    let order = [("provider-wunsch", json!({"order": ["ep-global"]})), ("ohne", json!({}))];
    for (what, prefs) in order {
        let b = json!({"model": "acme/ep", "max_tokens": 5, "provider": prefs, "messages": [{"role": "user", "content": "hi"}]});
        let r = app.client.post(app.url(url)).bearer_auth(&raw).json(&b).send().await.unwrap();
        assert_eq!(r.status(), 200, "{what}");
        assert_eq!((last().str("provider"), last().str("endpoint")), ("ep-eu", "eu"), "{what}");
    }
    let base = db::q1("SELECT base_url b FROM providers WHERE id=?", &[&eu]).unwrap().str("b").to_string();
    db::ex("UPDATE providers SET base_url='http://127.0.0.1:1/v1' WHERE id=?", &[&eu]);
    assert_eq!(chat(&app, url, &raw, "acme/ep", &[]).await.status(), 200, "EU fällt aus → Global");
    assert_eq!((last().str("provider"), last().str("endpoint")), ("ep-global", "global"));
    // Nur EU erlaubt: Ausfall bleibt ein Fehler, nie Global
    bind(&raw, &[e_eu]);
    let before = last().i64("id");
    assert!(chat(&app, url, &raw, "acme/ep", &[]).await.status().as_u16() >= 500);
    let leaked = db::q1("SELECT COUNT(*) n FROM usage WHERE id>? AND provider='ep-global'", &[&before]).unwrap().i64("n");
    assert_eq!(leaked, 0);
    db::ex("UPDATE providers SET base_url=?, no_fallback=0 WHERE id=?", &[&base, &eu]);
    db::ex("UPDATE usage SET status=200 WHERE provider='ep-eu'", &[]);

    // Modell fehlt beim ersten Endpoint → nächster; ohne weiteren 404
    let r = chat(&app, url, &raw, "acme/ep-other", &[]).await;
    assert_eq!(r.status(), 404);
    assert!(r.text().await.unwrap().contains("Endpoints dieses API-Keys (EU)"));
    bind(&raw, &[e_eu, e_gl]);
    assert_eq!(chat(&app, url, &raw, "acme/ep-other", &[]).await.status(), 200);
    assert_eq!(last().str("provider"), "ep-global");

    // Andere Adresse als erlaubt: 403; die eigene geht, und die Modell-Liste passt dazu
    bind(&raw, &[e_eu]);
    let r = chat(&app, "/global/v1/chat/completions", &raw, "acme/ep", &[]).await;
    assert_eq!(r.status(), 403);
    assert_eq!(chat(&app, "/eu/v1/chat/completions", &raw, "acme/ep", &[]).await.status(), 200);
    let j: Value = app.client.get(app.url("/v1/models")).bearer_auth(&raw).send().await.unwrap().json().await.unwrap();
    let ids: Vec<&str> = j["data"].as_array().unwrap().iter().filter_map(|m| m["id"].as_str()).collect();
    assert!(ids.contains(&"acme/ep") && !ids.contains(&"acme/ep-other"), "{ids:?}");

    // Ausgeschaltet, gelöscht oder unlesbar: gesperrt statt frei – auch wenn danach ein neuer Endpoint entsteht
    for v in [json!([e_no]).to_string(), "kaputt".to_string()] {
        db::ex("UPDATE api_keys SET endpoints=? WHERE key_hash=?", &[&v, &security::hash_key(&raw)]);
        assert_eq!(chat(&app, url, &raw, "acme/ep", &[]).await.status(), 404, "{v}");
    }
    let top = db::q1("SELECT MAX(id) i FROM endpoints", &[]).unwrap().i64("i");
    bind(&raw, &[top]);
    core::endpoints::delete(top);
    let input = core::endpoints::Input { slug: "neu".into(), name: "Neu".into(), enabled: true, public: true, ..Default::default() };
    let new = core::endpoints::save(&core::endpoints::validate(&input, None).ok().unwrap(), None);
    assert!(new > top, "gelöschte ID wieder vergeben");
    assert_eq!(chat(&app, url, &raw, "acme/ep", &[]).await.status(), 404);
    let _ = gl;
    clear();
}

#[tokio::test]
async fn test_key_endpoints_via_api_rotation_and_sub_key() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _p = setup().await;
    let (uid, mgmt) = user("keyapi");
    db::ex("UPDATE api_keys SET is_mgmt=1 WHERE key_hash=?", &[&security::hash_key(&mgmt)]);
    endpoint("eu", json!({"name": "EU", "geo": "eu"}));
    endpoint("global", json!({"name": "Global"}));
    endpoint("intern", json!({"name": "Intern", "public": 0}));
    let post = |b: Value| app.client.post(app.url("/api/v1/keys")).bearer_auth(&mgmt).json(&b).send();
    for bad in [json!(["gibtsnicht"]), json!(["intern"]), json!("eu")] {
        assert_eq!(post(json!({"name": "x", "endpoints": bad})).await.unwrap().status(), 400, "{bad}");
    }
    let j: Value = post(json!({"name": "kette", "endpoints": ["eu", "global"]})).await.unwrap().json().await.unwrap();
    assert_eq!(j["data"]["endpoints"], json!(["eu", "global"]));
    let (raw, hash) = (j["key"].as_str().unwrap().to_string(), j["data"]["hash"].as_str().unwrap().to_string());
    let patch = |b: Value| app.client.patch(app.url(&format!("/api/v1/keys/{hash}"))).bearer_auth(&mgmt).json(&b).send();
    let j: Value = patch(json!({"endpoints": ["eu"]})).await.unwrap().json().await.unwrap();
    assert_eq!(j["data"]["endpoints"], json!(["eu"]));

    // Rotation und Sub-Key erben die Festlegung
    let kid = db::q1("SELECT id FROM api_keys WHERE key_hash=?", &[&security::hash_key(&raw)]).unwrap().i64("id");
    let of = |id: i64| db::q1("SELECT endpoints e FROM api_keys WHERE id=?", &[&id]).unwrap().str("e").to_string();
    let r = app.client.post(app.url("/v1/keys/ephemeral")).bearer_auth(&raw).json(&json!({"ttl_seconds": 300})).send().await.unwrap();
    if r.status().is_success() {
        let t = r.text().await.unwrap();
        let v: Value = serde_json::from_str(&t).unwrap();
        let sub = ["key", "api_key", "token"].iter().find_map(|k| v[*k].as_str()).expect(&t).to_string();
        assert_eq!(chat(&app, "/v1/chat/completions", &sub, "acme/ep-other", &[]).await.status(), 404);
    } else {
        panic!("Sub-Key: {}", r.text().await.unwrap());
    }
    let was = of(kid);
    let rot = llmrouter::ext::v3::key_rotation::rotate_key(kid, uid, 0.0).ok().unwrap();
    assert_eq!(of(rot.new_key_id), was);

    // Gesperrte Selbstbedienung: enger ja, weiter nein
    let e_hash = db::q1("SELECT key_hash h FROM api_keys WHERE id=?", &[&rot.new_key_id]).unwrap().str("h").to_string();
    db::set_setting("keys_self_service", "0");
    let r = app.client.patch(app.url(&format!("/api/v1/keys/{e_hash}"))).bearer_auth(&mgmt).json(&json!({"endpoints": null})).send().await.unwrap();
    db::set_setting("keys_self_service", "1");
    assert_eq!(r.status(), 403);
    clear();
}

#[tokio::test]
async fn test_key_form_offers_only_created_endpoints() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let (uid, _raw) = user("form");
    app.login("ep-form@firma.de").await;
    let page = async || app.get_text("/settings/keys").await;
    let html = page().await;
    assert!(!html.contains("name=\"endpoint\""), "ohne Endpoints keine Auswahl");
    let a = endpoint("lokal", json!({"name": "Hauslokal", "geo": "local"}));
    let b = endpoint("usa", json!({"name": "Amerika", "geo": "us"}));
    endpoint("intern", json!({"name": "Geheimnis", "public": 0}));
    let html = page().await;
    assert!(html.contains("Hauslokal") && html.contains("Amerika") && !html.contains("Geheimnis"));
    let csrf = TestApp::csrf_of(&html).expect("csrf");
    let kid = db::q1("SELECT id FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&uid]).unwrap().i64("id");
    let save = async |extra: &[(&str, String)]| {
        let mut f = vec![("csrf", csrf.clone()), ("name", "k".to_string()), ("expires", "keep".to_string())];
        f.extend(extra.iter().cloned());
        app.client.post(app.url(&format!("/settings/keys/{kid}/edit"))).header("origin", app.url("")).form(&f).send().await.unwrap();
        db::q1("SELECT endpoints e FROM api_keys WHERE id=?", &[&kid]).unwrap().opt_str("e").map(str::to_string)
    };
    let two = Some(json!([b, a]).to_string());
    assert_eq!(save(&[("endpoint", b.to_string()), ("endpoint", String::new()), ("endpoint", a.to_string())]).await, two);
    assert!(page().await.contains("Endpoints: Amerika → Hauslokal"));
    assert_eq!(save(&[]).await, two, "Formular ohne Auswahl ändert nichts");
    core::endpoints::delete(b);
    assert!(page().await.contains(&format!("<option value=\"{b}\" selected>")), "gelöschter Endpoint bleibt gewählt");
    assert_eq!(save(&[("endpoint", String::new())]).await, None);
    clear();
}

#[tokio::test]
async fn test_substitute_model_is_optional_and_keeps_every_rule() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, _gl) = setup().await;
    let (_uid, raw) = user("ersatz");
    // Modell nur bei einem Anbieter, und der ist ausgefallen
    let mid = model("acme/ep-lokal", "acme/ep-lokal", "acme");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    route(mid, eu, "gp-up", 1.0, 1.0);
    let base = db::q1("SELECT base_url b FROM providers WHERE id=?", &[&eu]).unwrap().str("b").to_string();
    db::ex("UPDATE providers SET base_url='http://127.0.0.1:1/v1' WHERE id=?", &[&eu]);
    llmrouter::proxy::models::invalidate();
    let subs = |v: Option<&str>| {
        db::ex("UPDATE models SET fallback_models=? WHERE id=?", &[&v.map(str::to_string), &mid]);
    };
    let url = "/v1/chat/completions";
    let sent = || db::q1("SELECT COUNT(*) n FROM usage WHERE provider='ep-global'", &[]).unwrap().i64("n");

    // Ohne Einstellung wie bisher: Fehler, kein anderes Modell
    subs(None);
    let n = sent();
    assert!(chat(&app, url, &raw, "acme/ep-lokal", &[]).await.status().as_u16() >= 500);
    assert_eq!(sent(), n);

    subs(Some("acme/gibtsnicht, acme/ep-other"));
    let r = chat(&app, url, &raw, "acme/ep-lokal", &[]).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-llmrouter-substitute-for"], "acme/ep-lokal");
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["model"], "acme/ep-other");
    assert_eq!((last().str("model"), last().str("route_why")), ("acme/ep-other", "fallback"));
    // Alle Formate, auch als Stream
    let msgs = json!([{"role": "user", "content": "hi"}]);
    for (path, body) in [
        ("/v1/messages", json!({"model": "acme/ep-lokal", "max_tokens": 5, "messages": msgs})),
        ("/v1/responses", json!({"model": "acme/ep-lokal", "input": "hi"})),
        ("/v1/responses", json!({"model": "acme/ep-lokal", "input": "hi", "stream": true})),
        (url, json!({"model": "acme/ep-lokal", "stream": true, "messages": msgs})),
        (url, json!({"model": "acme/ep-lokal", "stream": true, "cache": true, "messages": msgs})),
    ] {
        let r = app.client.post(app.url(path)).bearer_auth(&raw).json(&body).send().await.unwrap();
        let ok = r.status() == 200 && r.headers().contains_key("x-llmrouter-substitute-for");
        let t = r.text().await.unwrap();
        assert!(ok, "{path} {body}: {t}");
        assert!(!body["stream"].as_bool().unwrap_or(false) || t.contains("data:"), "{path}: kein Stream: {t}");
    }

    // Kein Ersatz: strikter Modus, Residenz-Suffix, Header, Key-Freigabe und Endpoints des Keys
    let n = sent();
    for (m, h) in [
        ("acme/ep-lokal", vec![("x-lr-no-fallback", "1")]),
        ("acme/ep-lokal:eu", vec![]),
        ("acme/ep-lokal", vec![("x-lr-geo", "eu")]),
    ] {
        let st = chat(&app, url, &raw, m, &h).await.status().as_u16();
        assert!(st >= 500, "{m} {h:?}: {st}");
    }
    for p in ["/v1/responses"] {
        let r = app.client.post(app.url(p)).bearer_auth(&raw).json(&json!({"model": "acme/ep-lokal:eu", "input": "hi"})).send().await.unwrap();
        assert!(r.status().as_u16() >= 500, "{p}: {}", r.status());
    }
    let kh = security::hash_key(&raw);
    db::ex("UPDATE api_keys SET allowed_models='[\"acme/ep-lokal\"]' WHERE key_hash=?", &[&kh]);
    assert!(chat(&app, url, &raw, "acme/ep-lokal", &[]).await.status().as_u16() >= 500);
    db::ex("UPDATE api_keys SET allowed_models=NULL WHERE key_hash=?", &[&kh]);
    bind(&raw, &[endpoint("eu", json!({"name": "EU", "geo": "eu"}))]);
    assert!(chat(&app, url, &raw, "acme/ep-lokal", &[]).await.status().as_u16() >= 500);
    db::ex("UPDATE api_keys SET endpoints=NULL WHERE key_hash=?", &[&kh]);
    // Auch eine Liste des Clients verliert den Residenz-Wunsch des ersten Modells nicht
    let b = json!({"model": "acme/ep-lokal:eu", "models": ["acme/ep-other"], "messages": msgs});
    let r = app.client.post(app.url(url)).bearer_auth(&raw).json(&b).send().await.unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(sent(), n, "nichts davon darf den globalen Anbieter erreichen");

    // Läuft das Modell wieder, antwortet es selbst – auch mit Antwort-Cache
    db::ex("UPDATE providers SET base_url=? WHERE id=?", &[&base, &eu]);
    db::ex("UPDATE usage SET status=200 WHERE provider='ep-eu'", &[]);
    let b = json!({"model": "acme/ep-lokal", "stream": true, "cache": true, "messages": msgs});
    let r = app.client.post(app.url(url)).bearer_auth(&raw).json(&b).send().await.unwrap();
    assert!(r.status() == 200 && !r.headers().contains_key("x-llmrouter-substitute-for"));
    assert!(r.text().await.unwrap().contains("acme/ep-lokal"));
    clear();
}

/// Mehrere Endpoints am Key: Regeln und Batches sehen die Alternativen, die Quittung die ZDR-Zusage; Grenzen des Requests
/// überspringen ein zu teures Ersatzmodell.
#[tokio::test]
async fn test_key_endpoints_in_rules_receipts_and_limits() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (eu, gl) = setup().await;
    let (_uid, raw) = user("policy");
    let url = "/v1/chat/completions";
    let (e_lo, e_eu, e_gl) = (endpoint("lokal", json!({"geo": "local"})), endpoint("eu", json!({"geo": "eu", "zdr": 1})), endpoint("global", json!({})));
    db::ex("UPDATE providers SET zdr=1 WHERE id=?", &[&eu]);
    db::ex("DELETE FROM cel_rules", &[]);
    let rule = db::ex("INSERT INTO cel_rules(name, expr, action, enabled, priority, created_at) VALUES('ohne-ort','geo == \"\"','block',1,1,0)", &[]);
    let policy = || {
        let k = db::q1("SELECT * FROM api_keys WHERE key_hash=?", &[&security::hash_key(&raw)]);
        llmrouter::proxy::prepare::effective_with_host_duties(None, k.as_ref(), None, "").policy()
    };
    assert_eq!(chat(&app, url, &raw, "acme/ep", &[]).await.status(), 403, "ohne Festlegung ist jeder Ort möglich");
    bind(&raw, &[e_lo, e_eu]);
    assert_eq!(policy(), "eu|local");
    let r = chat(&app, url, &raw, "acme/ep", &[("x-lr-receipt", "1")]).await;
    assert_eq!(r.status(), 200);
    let jws = r.headers()["x-lr-receipt"].to_str().unwrap().to_string();
    assert_eq!(llmrouter::ext::v3::receipts::verify_receipt(&jws).unwrap()["zdr"], true);
    bind(&raw, &[e_eu, e_gl]);
    assert_eq!(policy(), "");
    assert_eq!(chat(&app, url, &raw, "acme/ep", &[]).await.status(), 403);
    db::ex("DELETE FROM cel_rules WHERE id=?", &[&rule]);
    bind(&raw, &[e_gl]);
    let r = chat(&app, url, &raw, "acme/ep", &[("x-lr-receipt", "1")]).await;
    let jws = r.headers()["x-lr-receipt"].to_str().unwrap().to_string();
    assert_eq!(llmrouter::ext::v3::receipts::verify_receipt(&jws).unwrap()["zdr"], false);

    // Gespeicherte Alternativen eines Batches
    let batch: db::Row = [("lr_geo".to_string(), json!("eu|local"))].into_iter().collect();
    let at = |geo: &str| core::Route { pgeo: Some(geo.into()), ..Default::default() };
    let ok = |geo: &str| llmrouter::batch::common::route_geo_ok(&batch, &at(geo));
    assert!(ok("eu") && ok("local") && !ok("us") && !ok("global"));

    // Erstes Ersatzmodell sprengt X-LR-Max-Cost → das zweite antwortet; passt keines, bleibt der Fehler des Originals
    db::ex("UPDATE api_keys SET endpoints=NULL WHERE key_hash=?", &[&security::hash_key(&raw)]);
    let (aus, teuer) = (model("acme/ep-aus", "acme/ep-aus", "acme"), model("acme/ep-teuer", "acme/ep-teuer", "acme"));
    db::ex("DELETE FROM routes WHERE model_id IN (?,?)", &[&aus, &teuer]);
    route(aus, eu, "gp-up", 1.0, 1.0);
    route(teuer, gl, "gp-up", 100_000.0, 100_000.0);
    db::ex("UPDATE providers SET base_url='http://127.0.0.1:1/v1' WHERE id=?", &[&eu]);
    llmrouter::proxy::models::invalidate();
    for (subs, want) in [("acme/ep-teuer, acme/ep-other", 200), ("acme/ep-teuer", 502)] {
        db::ex("UPDATE models SET fallback_models=? WHERE id=?", &[&subs, &aus]);
        let r = chat(&app, url, &raw, "acme/ep-aus", &[("x-lr-max-cost", "0.01")]).await;
        assert_eq!(r.status(), want, "{subs}");
    }
    clear();
}

#[tokio::test]
async fn test_admin_sets_substitute_models() {
    let _g = serial().await;
    clear();
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let _p = setup().await;
    let (uid, _raw) = user("ersatz-admin");
    db::ex("UPDATE users SET role='admin' WHERE id=?", &[&uid]);
    app.login("ep-ersatz-admin@firma.de").await;
    let id = |slug: &str| db::q1("SELECT id FROM models WHERE slug=?", &[&slug]).unwrap().i64("id");
    let (a, b) = (id("acme/ep"), id("acme/ep-other"));
    let csrf = TestApp::csrf_of(&app.get_text(&format!("/admin/models/{a}")).await).expect("csrf");
    let save = async |mid: i64, slug: &str, subs: Option<&str>| {
        let mut f = vec![("csrf", csrf.as_str()), ("slug", slug), ("name", slug), ("enabled", "1"), ("input_modalities", "text")];
        f.extend(subs.map(|s| ("fallback_models", s)));
        app.client.post(app.url(&format!("/admin/models/{mid}"))).header("origin", app.url("")).form(&f).send().await.unwrap();
        db::q1("SELECT fallback_models f FROM models WHERE id=?", &[&a]).unwrap().opt_str("f").map(str::to_string)
    };
    let set = Some("acme/ep-other".to_string());
    assert_eq!(save(a, "acme/ep", Some("acme/ep-other, acme/ep-other")).await, set);
    assert_eq!(save(a, "acme/ep", None).await, set, "ohne Feld bleibt der Bestand");
    assert_eq!(save(a, "acme/ep", Some("acme/gibtsnicht")).await, set);
    assert_eq!(save(a, "acme/ep", Some("acme/ep")).await, set, "nicht sich selbst");
    assert_eq!(save(b, "acme/ep-neu", None).await.as_deref(), Some("acme/ep-neu"), "Umbenennen zieht mit");
    save(b, "acme/ep-other", None).await;
    assert_eq!(save(a, "acme/ep", Some("")).await, None);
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
