//! Tests für openrouter (Vergleichsvektoren aus gen_w2_openrouter_vectors.py), media-Sync und catalog.
//! Der Sync läuft gegen einen Fake-OpenRouter auf 127.0.0.1 mit denselben Antworten wie der Python-Lauf.

mod common;
#[path = "w2_openrouter/fake.rs"]
mod fake;
#[path = "w2_openrouter/ported.rs"]
mod ported;

use llmrouter::db::{self, RowExt};
use llmrouter::openrouter as OR;
use serde_json::{json, Map, Value};

pub fn fixture() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/w2_openrouter_fixture.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("fixture")).expect("json")
}

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/w2_openrouter_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("json")
}

fn arr(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// Fake-Daten aus der Fixture (wie `FakeClient` im Python-Generator).
pub fn fake_from(fx: &Value) -> fake::Fake {
    let mut all = arr(&fx["models"]);
    all.extend(arr(&fx["media_models"]));
    fake::Fake {
        text_models: arr(&fx["models"]),
        all_models: all,
        providers: arr(&fx["providers"]),
        videos: arr(&fx["videos"]),
        speech: arr(&fx["speech"]),
        endpoints: fx["endpoints"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default(),
        pages: fx["pages"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default(),
        seen: vec![],
    }
}

/// Vorbelegung wie `seed()` im Generator: direkt angebundene Anbieter, vorhandene Modelle und Routen.
pub fn seed(fx: &Value) {
    let s = &fx["seed"];
    let mut pid = std::collections::HashMap::new();
    for p in arr(&s["providers"]) {
        let (n, bu, ty) = (p["name"].as_str().unwrap_or(""), p["base_url"].as_str().unwrap_or(""), p["type"].as_str().unwrap_or(""));
        let id = db::ex("INSERT INTO providers(name, label, type, base_url, api_key_enc, enabled, created_at) VALUES(?,?,?,?,'x',1,0)", &[&n, &n, &ty, &bu]);
        pid.insert(n.to_string(), id);
    }
    let mut mid = std::collections::HashMap::new();
    for m in arr(&s["models"]) {
        let (sl, na, au, om) = (m["slug"].as_str().unwrap_or(""), m["name"].as_str().unwrap_or(""), m["author"].as_str().unwrap_or(""), m["output_modalities"].as_str().unwrap_or(""));
        let al = m["aliases"].as_str();
        let id = db::ex(
            "INSERT INTO models(slug, name, author, aliases, enabled, created_at, output_modalities) VALUES(?,?,?,?,1,0,?)",
            &[&sl, &na, &au, &al, &om],
        );
        mid.insert(sl.to_string(), id);
    }
    for r in arr(&s["routes"]) {
        let (m, p) = (mid[r["model"].as_str().unwrap_or("")], pid[r["provider"].as_str().unwrap_or("")]);
        let (up, pi, po) = (r["upstream_model"].as_str().unwrap_or(""), r["price_in"].as_f64().unwrap_or(0.0), r["price_out"].as_f64().unwrap_or(0.0));
        db::ex("INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, enabled) VALUES(?,?,?,?,?,1)", &[&m, &p, &up, &pi, &po]);
    }
}

/// Eltern-Zugang anlegen (wie im Generator). → Provider-ID.
pub fn make_parent(fx: &Value, base: &str) -> i64 {
    let par = &fx["parent"];
    db::ex(
        "INSERT INTO providers(name, label, type, base_url, api_key_enc, enabled, created_at, fee_pct, or_scope, or_exclude, or_opts, batch_api, batch_factor) \
         VALUES(?,?,'openrouter',?,'x',1,0,?,?,?,?,'local',1.0)",
        &[
            &par["name"].as_str().unwrap_or("openrouter"),
            &par["label"].as_str().unwrap_or("OpenRouter"),
            &format!("{base}/or/api/v1"),
            &par["fee_pct"].as_f64().unwrap_or(5.5),
            &par["or_scope"].as_str(),
            &par["or_exclude"].as_str(),
            &par["or_opts"].as_str(),
        ],
    )
}

/// DB-Inhalt wie im Python-Generator (models, routes, providers, audit ohne Sekunden).
pub fn dump_db() -> Value {
    let rows = |sql: &str| -> Vec<Value> { db::q(sql, &[]).into_iter().map(Value::Object).collect() };
    let models = rows(
        "SELECT slug, name, author, description, input_modalities, output_modalities, supported_params, reasoning_info, \
         aliases, enabled, released_at FROM models ORDER BY slug",
    );
    let routes = rows(
        "SELECT m.slug AS model, p.name AS provider, r.upstream_model, r.price_in, r.price_out, \
         r.price_cache_read, r.price_cache_write, r.long_threshold, r.price_in_long, r.price_out_long, \
         r.price_cache_read_long, r.price_cache_write_long, r.quant, r.context_length, r.max_output, r.params, \
         r.tier_rates, r.or_status, r.or_uptime, r.implicit_cache, r.max_prompt, r.time_pricing_route, r.or_discount, \
         r.or_batch, r.media_pricing, r.priority, r.enabled, r.sync_off IS NOT NULL AS off \
         FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id \
         ORDER BY m.slug, p.name, r.upstream_model",
    );
    let providers = rows(
        "SELECT name, label, type, or_slug, enabled, batch_api, batch_factor, token_field, stream_usage, \
         (via_id IS NOT NULL) AS child FROM providers ORDER BY name",
    );
    let audit: Vec<Value> = db::q("SELECT action, detail FROM audit WHERE action LIKE 'openrouter%' ORDER BY id", &[])
        .into_iter()
        .map(|a| {
            let mut d: Value = serde_json::from_str(a.str("detail")).unwrap_or(json!({}));
            if let Some(o) = d.as_object_mut() {
                o.remove("secs");
            }
            json!({"action": a.str("action"), "detail": d})
        })
        .collect();
    json!({"models": models, "routes": routes, "providers": providers, "audit": audit})
}

/// Zeile für Zeile vergleichen, damit ein Unterschied lesbar bleibt.
fn assert_rows(got: &Value, want: &Value, key: &[&str], what: &str) {
    let (g, w) = (arr(got), arr(want));
    let k = |v: &Value| key.iter().map(|c| v[*c].to_string()).collect::<Vec<_>>().join("|");
    for (a, b) in g.iter().zip(w.iter()) {
        assert_eq!(a, b, "{what}: Zeile {} weicht ab", k(b));
    }
    assert_eq!(g.len(), w.len(), "{what}: Zeilenzahl");
}

#[tokio::test]
async fn openrouter_sync_matches_python_vectors() {
    common::init_env();
    let _s = fake::SERIAL.lock().await;
    fake::reset_db();
    let fx = fixture();
    let fk = std::sync::Arc::new(parking_lot::Mutex::new(fake_from(&fx)));
    let up = common::FakeUpstream::spawn(fake::router(fk.clone())).await;
    fake::set_env(&up.base, fx["min_models"].as_u64().unwrap_or(1));
    seed(&fx);
    let pid = make_parent(&fx, &up.base);

    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    let res = OR::sync::sync(&state, Some(pid)).await;
    let mut got: Map<String, Value> = res[&pid.to_string()].as_object().cloned().unwrap_or_default();
    for k in ["ts", "secs", "webnames_ts"] {
        got.remove(k);
    }
    let want = vectors();
    let wres = want["result"].as_object().cloned().unwrap_or_default();
    for (k, w) in &wres {
        assert_eq!(got.get(k), Some(w), "Sync-Ergebnis: {k}");
    }
    assert_eq!(got.len(), wres.len(), "Sync-Ergebnis: Schlüssel {:?}", got.keys().collect::<Vec<_>>());
    let db = dump_db();
    assert_rows(&db["models"], &want["db"]["models"], &["slug"], "models");
    assert_rows(&db["routes"], &want["db"]["routes"], &["model", "provider", "upstream_model"], "routes");
    assert_rows(&db["providers"], &want["db"]["providers"], &["name"], "providers");
    assert_eq!(db["audit"], want["db"]["audit"], "audit");
}
