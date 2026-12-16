//! Gegenstücke zu tests/test_direct_sync.py und den DeepInfra-/Provider-Tests aus tests/test_app.py (gleiche Namen).
use llmrouter::db::{self, RowExt};
use llmrouter::openrouter::util::now;
use llmrouter::{admin_upstream, direct_sync as ds, provider_sync, security};
use serde_json::{Value, json};

use super::fix::*;
use super::vectors::{SERIAL, fake};
use crate::common::FakeUpstream;

fn ep(tag: &str, pr: Value) -> Value {
    let mut p = json!({"prompt": "0.000001", "completion": "0.000004", "input_cache_read": "0.0000001"});
    for (k, v) in pr.as_object().into_iter().flatten() {
        p[k] = v.clone();
    }
    json!({"tag": tag, "context_length": 200000, "max_completion_tokens": 32000, "pricing": p})
}

/// Antworten des Fake-Anbieters `dst` (Modell-Liste + OpenRouter-Endpoints), `ids` = Liste beim Anbieter.
fn dst_resp(ids: &[&str], new_price: Option<&str>) -> Value {
    let mut new = vec![ep("other", json!({"prompt": "0.0000001"})), ep("dst-vendor/flex", json!({"prompt": "0.0000005"})), ep("dst-vendor", json!({}))];
    if let Some(p) = new_price {
        new[2]["pricing"]["prompt"] = json!(p);
    }
    let e = |eps: Vec<Value>| json!({"json": {"data": {"endpoints": eps}}});
    json!({
        "/dst/v1/models": {"json": {"data": ids.iter().map(|i| json!({"id": i})).collect::<Vec<_>>()}},
        "/api/v1/models/dst/m-new/endpoints": e(new),
        "/api/v1/models/dst/m-noprice/endpoints": e(vec![ep("other", json!({}))]),
        "/api/v1/models/dst/m-img/endpoints": e(vec![ep("dst-vendor", json!({"image": "0.01"}))]),
    })
}

struct Ds {
    _f: FakeUpstream,
    resp: super::vectors::Resp,
    state: llmrouter::state::AppState,
    pid: i64,
    mids: std::collections::HashMap<&'static str, i64>,
    rids: std::collections::HashMap<&'static str, i64>,
}

const DS_IDS: [&str; 6] = ["m-new", "m-old-2026-01-01", "m-kept", "m-noprice", "m-img", "m-unknown"];

/// pytest-Fixture `env` aus test_direct_sync.py.
async fn ds_env() -> Ds {
    let e = env();
    let _ = e;
    reset_all();
    let (f, resp) = fake().await;
    // SAFETY: nur unter SERIAL.
    unsafe { std::env::set_var("LR_OR_SITE", &f.base) };
    ds::EXTRA_PLAN.lock().insert("ds-test".into(), (Some("dst".into()), vec!["dst-vendor".into()], true));
    let pid = prov("ds-test", "openai", &format!("{}/dst/v1", f.base), None, None, None);
    db::ex("UPDATE providers SET api_key_enc=? WHERE id=?", &[&security::encrypt("sk-ds"), &pid]);
    let mut mids = std::collections::HashMap::new();
    for n in ["m-new", "m-noprice", "m-img", "m-kept", "m-gone", "m-old"] {
        mids.insert(n, model(&format!("dst/{n}"), "text"));
    }
    let mut rids = std::collections::HashMap::new();
    for n in ["m-kept", "m-gone", "m-old"] {
        rids.insert(n, route(mids[n], pid, n, 1.0, 1.0));
    }
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    Ds { _f: f, resp, state, pid, mids, rids }
}

fn reset_all() {
    for t in ["usage", "routes", "models", "providers", "audit", "provider_days", "provider_meter"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
}

async fn run(d: &Ds, ids: &[&str], price: Option<&str>) -> Value {
    *d.resp.lock() = dst_resp(ids, price);
    ds::sync(&d.state).await
}

fn enabled(rid: i64) -> i64 {
    db::q1("SELECT enabled FROM routes WHERE id=?", &[&rid]).map(|r| r.i64("enabled")).unwrap_or(-1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_new_model_added_with_official_price_and_gone_disabled() {
    let _g = SERIAL.lock().await;
    let d = ds_env().await;
    let res = run(&d, &DS_IDS, None).await;
    assert!(res["new_routes"] == 1 && res["gone_off"] == 1, "{res}");
    let r = db::q1("SELECT * FROM routes WHERE provider_id=? AND upstream_model='m-new'", &[&d.pid]).expect("Route m-new");
    assert!(r.i64("model_id") == d.mids["m-new"] && r.i64("enabled") == 1);
    assert!((r.f64("price_in") - 1.0).abs() < 1e-9 && (r.f64("price_out") - 4.0).abs() < 1e-9 && (r.f64("price_cache_read") - 0.1).abs() < 1e-9);
    assert!(r.i64("context_length") == 200000 && r.i64("max_output") == 32000); // Endpoint des Anbieters selbst, nicht flex/other
    assert!(db::q1("SELECT 1 FROM routes WHERE provider_id=? AND upstream_model='m-old-2026-01-01'", &[&d.pid]).is_none()); // Snapshot
    assert_eq!(enabled(d.rids["m-gone"]), 0);
    assert_eq!(enabled(d.rids["m-kept"]), 1);
    let gaps = ds::open_gaps();
    let why: std::collections::BTreeMap<String, String> = gaps["open"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|g| g["provider"] == "ds-test")
        .map(|g| (g["upstream"].as_str().unwrap_or("").to_string(), g["why"].as_str().unwrap_or("").to_string()))
        .collect();
    let want: std::collections::BTreeMap<String, String> = [
        ("m-noprice", "kein offizieller Preis bei OpenRouter"),
        ("m-img", "Preis mit Bild/Audio/Request-Anteil"),
        ("m-unknown", "nicht im Katalog"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(why, want);
    assert_eq!(run(&d, &DS_IDS, None).await["new_routes"], 0); // kein Duplikat
    // Anbieter ändert den Preis → nachziehen
    assert_eq!(run(&d, &DS_IDS, Some("0.000002")).await["price_changes"], 1);
    let pin = db::q1("SELECT price_in FROM routes WHERE provider_id=? AND upstream_model='m-new'", &[&d.pid]).map(|r| r.f64("price_in"));
    assert!((pin.unwrap_or(0.0) - 2.0).abs() < 1e-9);
    // Anbieter hat es wieder
    let mut back = DS_IDS.to_vec();
    back.push("m-gone");
    run(&d, &back, None).await;
    assert_eq!(enabled(d.rids["m-gone"]), 1);
    ds::EXTRA_PLAN.lock().clear();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_list_broken_disables_nothing() {
    let _g = SERIAL.lock().await;
    let d = ds_env().await;
    // 3 von 3 Routen „weg“ → Liste kaputt
    assert_eq!(run(&d, &["m-new"], None).await["gone_off"], 0);
    let n = db::q1("SELECT COUNT(*) n FROM routes WHERE provider_id=? AND enabled=1 AND upstream_model!='m-new'", &[&d.pid]).map(|r| r.i64("n"));
    assert_eq!(n, Some(3));
    ds::EXTRA_PLAN.lock().clear();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_overview_shows_gaps() {
    let _g = SERIAL.lock().await;
    let d = ds_env().await;
    run(&d, &DS_IDS, None).await;
    let app = crate::common::TestApp::spawn().await;
    if db::q1("SELECT 1 FROM users WHERE email='chef@example.org'", &[]).is_none() {
        // Admin direkt anlegen (die Nutzer der Fixture existieren schon → Signup würde keinen Admin ergeben); Login ist echt.
        db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES('chef@example.org',?,'admin',1,1,?)",
            &[&llmrouter::security::hash_password(crate::common::PW), &llmrouter::core::now_ts()],
        );
    }
    let r = app.login("chef@example.org").await;
    assert_eq!(r.status().as_u16(), 303, "Login");
    let html = app.get_text("/admin").await;
    assert!(html.contains("Provider-Abgleich") && html.contains("m-noprice") && html.contains("kein offizieller Preis"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_deepinfra_style_models_parse() {
    let _g = SERIAL.lock().await;
    let (f, resp) = fake().await;
    *resp.lock() = json!({"/models": {"json": {"data": [
        {"id": "zai-org/GLM-5.2", "metadata": {"context_length": 1048576, "pricing": {"input_tokens": 0.75, "output_tokens": 2.4, "cache_read_tokens": 0.14},
                                               "discount": 0.25, "tags": ["chat", "prompt_cache", "reasoning"]}},
        {"id": "BAAI/bge-m3", "metadata": {"pricing": {"input_tokens": 0.01}, "tags": ["embed"]}},
        {"id": "black-forest-labs/FLUX-2-pro", "metadata": {"pricing": {"per_image_unit": 0.03}, "tags": ["image-gen"]}}]}}});
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    let mut p = llmrouter::db::Row::new();
    for (k, v) in [("base_url", json!(f.base)), ("type", json!("openai")), ("api_key_enc", Value::Null), ("extra_headers", Value::Null)] {
        p.insert(k.into(), v);
    }
    let (items, err) = admin_upstream::fetch_upstream_models(&state, &p).await;
    assert!(err.is_none(), "{err:?}");
    let by = |id: &str| items.iter().find(|i| i["id"] == id).cloned().unwrap_or(Value::Null);
    let g = by("zai-org/GLM-5.2");
    // Listenpreis, kein Rabatt
    assert!(g["pin"] == 0.75 && g["pout"] == 2.4 && g["pcr"] == 0.14 && g["kind"] == "chat" && g["discount"] == 0.25, "{g}");
    assert!(by("BAAI/bge-m3")["kind"] == "embed" && by("black-forest-labs/FLUX-2-pro")["kind"] == "other");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_deepinfra_sync_parses_list() {
    let _g = SERIAL.lock().await;
    let _e = env();
    let (f, resp) = fake().await;
    let pid = prov("di3", "openai", "https://api.deepinfra.com/v1/openai", None, None, None);
    db::ex("UPDATE providers SET api_key_enc=NULL WHERE id=?", &[&pid]);
    let mid = model("x/di3", "text");
    route(mid, pid, "deepseek-ai/DeepSeek-V4.1-Flash-1017", 1.0, 1.0);
    *resp.lock() = json!({"/di/models/list": {"json": [{"model_name": "deepseek-ai/DeepSeek-V4.1-Flash-1017", "pricing": {"type": "tokens", "discount": 0.51,
        "cents_per_input_token": 2e-05, "cents_per_output_token": 6e-05, "rate_per_input_token_cached": 0.03}}]}});
    provider_sync::set_di_list(Some(format!("{}/di/models/list", f.base)));
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    let res = provider_sync::sync_deepinfra(&state).await;
    provider_sync::set_di_list(None);
    let rt = db::q1("SELECT * FROM routes WHERE model_id=?", &[&mid]).expect("Route");
    assert!((rt.f64("price_in") - 0.2).abs() < 1e-9 && (rt.f64("price_out") - 0.6).abs() < 1e-9 && (rt.f64("price_cache_read") - 0.006).abs() < 1e-9);
    assert!(rt.f64("discount") == 0.51 && res["discounts"].as_i64().unwrap_or(0) >= 1, "{res}");
    let r = llmrouter::core::routing::routes_for(mid, None, None).remove(0);
    let ep = llmrouter::core::prices::effective_prices_r(&r, 0, None, false, None);
    assert!((ep.in_ - 0.098).abs() < 1e-9, "{}", ep.in_);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_deepinfra_sync_adds_direct_route_for_known_model() {
    let _g = SERIAL.lock().await;
    crate::common::init_env();
    reset_all();
    let t = now();
    let pid = prov("di-add", "openai", "https://api.deepinfra.com/v1/openai", None, None, None);
    let mid = model("tencent/hy9-flash", "text");
    model("tencent/hy9-free", "text");
    model("tencent/hy9-old", "text");
    let base = json!({"type": "text-generation", "tags": ["openai", "tools", "reasoning"], "max_tokens": 1048576, "quantization": "fp4",
        "pricing": {"type": "tokens", "cents_per_input_token": 7e-06, "cents_per_output_token": 2.81e-05, "rate_per_input_token_cached": 0.5}});
    let with = |extra: Value| {
        let mut b = base.clone();
        for (k, v) in extra.as_object().into_iter().flatten() {
            b[k] = v.clone();
        }
        b
    };
    let items = vec![
        with(json!({"model_name": "tencent/Hy9-flash"})),
        with(json!({"model_name": "unknown/Not-in-catalog"})), // kein Modell bei uns → nichts raten
        with(json!({"model_name": "tencent/Hy9-free", "pricing": {"type": "tokens"}})), // ohne Preis → nie
        with(json!({"model_name": "tencent/Hy9-old", "deprecated": t - 10.0})), // abgekündigt → nie
    ];
    let p = provider_row(pid);
    assert_eq!(provider_sync::add_direct_chat(&p, &items, t), 1);
    let rs = db::q("SELECT * FROM routes WHERE provider_id=?", &[&pid]);
    assert_eq!(rs.len(), 1);
    let r = &rs[0];
    assert!(r.i64("model_id") == mid && r.str("upstream_model") == "tencent/Hy9-flash" && r.i64("context_length") == 1048576);
    assert!((r.f64("price_in") - 0.07).abs() < 1e-9 && (r.f64("price_out") - 0.281).abs() < 1e-9 && (r.f64("price_cache_read") - 0.035).abs() < 1e-9);
    let caps: Value = serde_json::from_str(r.str("reasoning_caps")).unwrap_or(Value::Null);
    assert_eq!(caps, json!({"effort": false, "reasoning": true, "off": false}));
    assert_eq!(provider_sync::add_direct_chat(&p, &items, t), 0); // kein Duplikat
}

#[test]
fn test_deepinfra_deprecated_iso() {
    assert_eq!(provider_sync::dep_ts(Some(&json!("2026-02-26T08:32:52+00:00"))), Some(1772094772.0));
    assert_eq!(provider_sync::dep_ts(Some(&json!(1000))), Some(1000.0));
    assert!(provider_sync::dep_ts(None).is_none() && provider_sync::dep_ts(Some(&json!("kaputt"))).is_none());
    assert!(provider_sync::dep_ts(Some(&json!(true))).is_none() && provider_sync::dep_ts(Some(&json!(0))).is_none());
}

/// DeepInfra-Katalog: Abkündigung (Datum + Nachfolger) übernehmen, zum Zeitpunkt abschalten; can-disable-reasoning → an/aus.
/// Die HTML-/`/v1/models`-Teile des Python-Tests gehören zu pages/proxy (nicht zu diesem Modul).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_deepinfra_lifecycle_and_disable_reasoning() {
    let _g = SERIAL.lock().await;
    let _e = env();
    let (f, resp) = fake().await;
    let t = now();
    let pid = prov("di4", "openai", "https://api.deepinfra.com/v1/openai", None, None, None);
    db::ex("UPDATE providers SET api_key_enc=NULL WHERE id=?", &[&pid]);
    let (old, new) = (model("tencent/hy-old", "text"), model("tencent/hy-new", "text"));
    let mk = |mid: i64, up: &str| {
        db::ex(
            "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,reasoning_caps) VALUES(?,?,?,1,1,1,?)",
            &[&mid, &pid, &up, &json!({"effort": false, "reasoning": true}).to_string()],
        )
    };
    let (ro, _rn) = (mk(old, "tencent/Hy-old"), mk(new, "tencent/Hy-new"));
    provider_sync::set_di_list(Some(format!("{}/di/models/list", f.base)));
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    let pr = json!({"type": "tokens", "cents_per_input_token": 1e-4, "cents_per_output_token": 1e-4});
    let list = |when: f64| {
        json!({"/di/models/list": {"json": [
            {"model_name": "tencent/Hy-old", "deprecated": when, "replaced_by": "tencent/Hy-new", "pricing": pr, "tags": ["reasoning"]},
            {"model_name": "tencent/Hy-new", "pricing": pr, "tags": ["reasoning", "can-disable-reasoning"]}]}})
    };
    let when = t + 86400.0;
    *resp.lock() = list(when);
    provider_sync::sync_deepinfra(&state).await;
    let route = |mid: i64| llmrouter::core::routing::routes_for(mid, None, None).remove(0);
    let (r_old, r_new) = (route(old), route(new));
    assert!(r_old.deprecated_at == Some(when) && r_old.replaced_by.as_deref() == Some("tencent/Hy-new") && r_old.enabled == 1);
    assert!(llmrouter::reasoning::levels::levels(Some(&r_old)).is_none()); // denkt immer, nicht abschaltbar
    let lv = llmrouter::reasoning::levels::levels(Some(&r_new)).unwrap_or(Value::Null);
    assert!(lv["mode"] == "toggle" && lv["can_off"] == true, "{lv}");
    // Abschalt-Zeitpunkt erreicht
    *resp.lock() = list(t - 60.0);
    provider_sync::sync_deepinfra(&state).await;
    provider_sync::set_di_list(None);
    assert_eq!(enabled(ro), 0);
    assert!(db::q1("SELECT 1 FROM audit WHERE action='route_deprecated_off' ORDER BY id DESC LIMIT 1", &[]).is_some());
}

/// DeepInfra-Medien über provider_sync (Zähler in `res["media"]`, Anlage der Medien-Routen); Detail siehe tests/media_direct.rs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_deepinfra_media() {
    let _g = SERIAL.lock().await;
    let _e = env();
    let (f, resp) = fake().await;
    let pid = prov("di-media", "openai", "https://api.deepinfra.com/v1/openai", None, None, Some("x"));
    db::ex("UPDATE providers SET billing_key_enc=NULL, api_key_enc=? WHERE id=?", &[&security::encrypt("di-key"), &pid]);
    provider_sync::set_di_list(Some(format!("{}/di/models/list", f.base)));
    llmrouter::media_direct::set_di_api(Some(format!("{}/di", f.base)));
    let schema = json!({"required": ["prompt"], "properties": {"prompt": {"type": "string"}}});
    *resp.lock() = json!({
        "/di/models/list": {"json": [
            {"model_name": "black-forest-labs/FLUX-9-test", "type": "text-to-image", "description": "Flux Test",
             "pricing": {"type": "image_units", "cents_per_image_unit": 0.5, "default_width": 1024, "default_height": 1024, "default_iterations": 4}},
            {"model_name": "Acme/Free-Img", "type": "text-to-image", "pricing": {"type": "image_units", "cents_per_image_unit": 0}}]},
        "/di/models/black-forest-labs/FLUX-9-test": {"json": {"in_schema": schema}},
        "/di/models/Acme/Free-Img": {"json": {"in_schema": schema}},
    });
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    let res = provider_sync::sync_deepinfra(&state).await;
    let again = provider_sync::sync_deepinfra(&state).await;
    provider_sync::set_di_list(None);
    llmrouter::media_direct::set_di_api(None);
    assert!(res["media"]["image"] == 1 && res["media"]["new_models"] == 1 && res["media"]["skipped"] == 1, "{res}");
    assert!(again["media"]["image"] == 1 && again["media"]["new_models"] == 0, "{again}");
    let rt = db::q1("SELECT * FROM routes WHERE upstream_model='black-forest-labs/FLUX-9-test'", &[]).expect("Medien-Route");
    let mp: Value = serde_json::from_str(rt.str("media_pricing")).unwrap_or(Value::Null);
    assert!(mp["api"] == "deepinfra" && mp["items"][0]["price"] == 0.005, "{mp}");
    assert!(db::q1("SELECT 1 FROM models WHERE slug='acme/free-img'", &[]).is_none()); // 0 Cent → nie
}

/// run_once ruft die Medien-Syncs der direkten Provider (OpenAI, Google, Xiaomi, Meta) und Bedrock auf – Fehler/leere Antworten
/// eines Anbieters stoppen den Durchlauf nicht. OpenAI läuft hier gegen ein Fake (Host-Teil „api.openai.com“ im Pfad).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_run_once_calls_direct_media_syncs() {
    let _g = SERIAL.lock().await;
    let _e = env();
    let (f, resp) = fake().await;
    let oai = prov("oai-media", "openai", &format!("{}/api.openai.com/v1", f.base), None, None, None);
    let gg = prov("gg-media", "openai", &format!("{}/generativelanguage.googleapis.com/v1beta/openai", f.base), None, None, None);
    let _ = (oai, gg);
    *resp.lock() = json!({
        "/api.openai.com/v1/models": {"json": {"data": [{"id": "gpt-image-1.5"}, {"id": "tts-1"}, {"id": "whisper-1"}]}},
        "/generativelanguage.googleapis.com/v1beta/models": {"status": 500, "json": {}},
    });
    provider_sync::set_di_list(Some(format!("{}/di/models/list", f.base)));
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    provider_sync::run_once(&state).await;
    provider_sync::set_di_list(None);
    let kinds: Vec<String> = db::q("SELECT upstream_model FROM routes WHERE provider_id=? ORDER BY 1", &[&oai])
        .iter()
        .map(|r| r.str("upstream_model").to_string())
        .collect();
    assert!(kinds.contains(&"gpt-image-1.5".to_string()) && kinds.contains(&"tts-1".to_string()), "{kinds:?}");
    // Google-Fehler (500) hat OpenAI nicht gestoppt und keinen Audit-Fehler erzeugt (kein Panic/Exception)
    assert!(db::q1("SELECT 1 FROM audit WHERE action='media_direct_sync_error'", &[]).is_none());
}
