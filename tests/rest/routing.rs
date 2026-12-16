//! Preisplan, Rabatt, Zeittarif je Route, Tiers, Reasoning-Stufen laut Doku, Katalog-Zuordnung (tests/test_app.py).
use llmrouter::core::prices::effective_prices_r;
use llmrouter::core::routing::{OrderOpts, order_routes, preferred_route, routes_for};
use llmrouter::core::stats::{Profile, est_cost};
use llmrouter::core::{self, Route};
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::fix::{serial, serial_sync};
use crate::pricing::ts;

fn now() -> f64 {
    core::now_ts()
}

fn prov(name: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,'openai',?,'x',1,?)",
        &[&name, &name.to_uppercase(), &base, &now()],
    )
}

fn model(slug: &str, name: &str, author: &str) -> i64 {
    db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
    db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)", &[&slug, &name, &author, &now()])
}

fn by_name(rs: &[Route], n: &str) -> Route {
    rs.iter().find(|r| r.pname == n).cloned().unwrap_or_else(|| panic!("Route {n} fehlt"))
}

#[test]
fn test_cache_write_never_below_input_gemini_vertex() {
    let _g = serial_sync();
    let pv = prov("vtx-t", "https://v");
    let pg = prov("gst-t", "https://g");
    let mid = model("x/gemtest", "Gem Test", "google");
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,price_cache_write,implicit_cache,enabled)\
         VALUES(?,?,'google/gem@google-vertex/global',1.5825,7.9125,0.0792,0.088,0,1)",
        &[&mid, &pv],
    );
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,price_cache_write,enabled)\
         VALUES(?,?,'gem',1.5,7.5,0.075,0.0833,1)",
        &[&mid, &pg],
    );
    let rs = routes_for(mid, None, None);
    let vx = by_name(&rs, "vtx-t");
    let ep = |r: &Route| effective_prices_r(r, 0, None, false, None);
    assert!((ep(&vx).cache_write - (1.5825 + 0.088)).abs() < 1e-9);
    let prof = Profile { prompt: 240_000, prefix: 240_000, out: 400, cc: true, rate: 0.97, rate_src: "", raw: 0 };
    assert!(est_cost(&vx, &prof, None, true, false) > est_cost(&by_name(&rs, "gst-t"), &prof, None, true, false));
    let o = OrderOpts { sort: Some("price"), prof: Some(&prof), ..Default::default() };
    assert_eq!(order_routes(rs.clone(), &o).0[0].pname, "gst-t");
    assert_eq!(preferred_route(&rs).expect("route").pname, "gst-t");
    // Anthropic-artig (Write teurer als Input) bleibt unverändert
    let mut an = vx.clone();
    an.price_cache_write = Some(1.25 * 1.5825);
    assert!((ep(&an).cache_write - 1.25 * 1.5825).abs() < 1e-9);
}

#[test]
fn test_provider_discount_and_floor() {
    let _g = serial_sync();
    let t = now();
    let pid = prov("di2", "https://api.deepinfra.com/v1/openai");
    let mid = model("x/disc", "Disc", "x");
    let rid = db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,enabled,discount,discount_checked)\
         VALUES(?,?,'d',0.2,0.6,0.006,1,0.51,?)",
        &[&mid, &pid, &t],
    );
    let r = routes_for(mid, None, None).remove(0);
    let ep = effective_prices_r(&r, 0, None, false, None);
    assert!((ep.in_ - 0.098).abs() < 1e-9 && (ep.out - 0.294).abs() < 1e-9 && ep.discount == 0.51);
    db::ex("UPDATE routes SET discount_checked=? WHERE id=?", &[&(t - 4.0 * 3600.0), &rid]); // Abgleich veraltet → Listenpreis
    let r = routes_for(mid, None, None).remove(0);
    let ep = effective_prices_r(&r, 0, None, false, None);
    assert!(ep.in_ == 0.2 && ep.discount == 0.0);
    let b = llmrouter::core::cost::cost_breakdown_r(&r, 1_000_000, 0, 0, 0, 0, None, false, None); // 0.20 $ nach unserer Rechnung
    assert_eq!(llmrouter::core::cost::floor_upstream(b.clone(), Some(0.30)).total, 0.30); // Provider meldet mehr → hoch
    assert_eq!(llmrouter::core::cost::floor_upstream(b.clone(), Some(0.10)).total, b.total); // nie runter
}

#[test]
fn test_route_level_time_pricing() {
    let _g = serial_sync();
    let pid = prov("qtp", "https://x");
    let mid = model("x/qtp-ds", "QTP DS", "x");
    let preset = llmrouter::admin::time_pricing_preset("qwencloud-deepseek").expect("preset");
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,time_pricing_route) VALUES(?,?,'ds',0.15,0.6,1,?)",
        &[&mid, &pid, &preset.to_string()],
    );
    let r = routes_for(mid, None, None).remove(0);
    let (noon_bj, night_bj) = (ts("2026-11-18T04:00:00"), ts("2026-11-18T16:00:00")); // 12:00 Peking = Peak, 00:00 = Off-Peak
    assert_eq!(effective_prices_r(&r, 0, Some(noon_bj), false, None).in_, 0.3);
    assert_eq!(effective_prices_r(&r, 0, Some(night_bj), false, None).in_, 0.15);
}

#[test]
fn test_service_tier_permissions() {
    let _g = serial_sync();
    let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<std::collections::BTreeSet<_>>();
    for (e, role) in [("tier-u@x.de", "user"), ("tier-a@x.de", "admin")] {
        db::ex("DELETE FROM users WHERE email=?", &[&e]);
        db::ex("INSERT INTO users(email,pw_hash,role,active,created_at) VALUES(?,'x',?,1,?)", &[&e, &role, &now()]);
    }
    let get = |e: &str| db::q1("SELECT * FROM users WHERE email=?", &[&e]).expect("user");
    let u = get("tier-u@x.de");
    let uid = u.i64("id");
    db::ex("UPDATE users SET allowed_tiers=NULL WHERE id=?", &[&uid]);
    assert_eq!(llmrouter::tiers::allowed_for(Some(&get("tier-u@x.de"))), set(&["standard", "flex"])); // Standard-Freigabe ohne Einstellung
    db::ex("UPDATE users SET allowed_tiers=? WHERE id=?", &[&"[\"standard\",\"fast\"]", &uid]);
    assert_eq!(llmrouter::tiers::allowed_for(Some(&get("tier-u@x.de"))), set(&["standard", "fast"]));
    assert!(llmrouter::tiers::allowed_for(Some(&get("tier-a@x.de"))).contains("ultrafast"));
    db::ex("UPDATE users SET allowed_tiers=NULL WHERE id=?", &[&uid]);
}

/// Python `R(up, api, base)` aus test_reasoning_levels_official_docs.
fn rr(up: &str, api: Option<&str>) -> Route {
    Route {
        base_url: "https://api.openai.com/v1".into(),
        upstream_model: up.into(),
        ptype: "openai".into(),
        pname: "openai".into(),
        upstream_api: api.map(String::from),
        reasoning_info: Some(json!({"supported": true, "api_efforts": ["low", "medium", "high", "xhigh"]}).to_string()),
        max_output: Some(8192),
        token_field: Some("max_completion_tokens".into()),
        stream_usage: Some(1),
        ..Route::default()
    }
}

#[test]
fn test_reasoning_levels_official_docs() {
    use llmrouter::reasoning as rz;
    let _g = serial_sync();
    let lv = rz::levels(Some(&rr("gpt-5.5-pro", Some("responses")))).expect("levels");
    assert!(lv["levels"] == json!(["medium", "high", "xhigh"]) && lv["default"] == json!("high") && lv["can_off"] == json!(false), "{lv}");
    assert_eq!(rz::levels(Some(&rr("gpt-5-pro", Some("responses")))).expect("levels")["levels"], json!(["high"]));
    // max über Responses (Router stellt um)
    assert_eq!(rz::levels(Some(&rr("gpt-6.1-sol", None))).expect("levels")["levels"], json!(["low", "medium", "high", "xhigh", "max"]));
    let mut p = serde_json::Map::new();
    rz::apply::apply_oa(&mut p, &json!({"reasoning_effort": "low"}), "openai", &rr("gpt-5.5-pro", Some("responses")));
    assert_eq!(p["reasoning_effort"], "medium"); // nie unter die kleinste echte Stufe
    let mut p = serde_json::Map::new();
    rz::apply::apply_oa(&mut p, &json!({"reasoning_effort": "max"}), "openai", &rr("gpt-6.1-sol", Some("responses"))); // _via=responses
    assert_eq!(p["reasoning_effort"], "max"); // Responses/Ultrafast kann max
    let g = Route {
        base_url: "https://generativelanguage.googleapis.com/v1beta/openai".into(),
        upstream_model: "gemini-3-flash-preview".into(),
        ptype: "openai".into(),
        pname: "google".into(),
        reasoning_info: Some(json!({"supported": true, "supported_efforts": ["high", "medium", "low", "minimal"]}).to_string()),
        ..Route::default()
    };
    assert_eq!(rz::levels(Some(&g)).expect("levels")["can_off"], json!(false));
}

#[tokio::test]
async fn test_catalog_slug_beats_canonical_slug() {
    use axum::{Router, routing::get};
    use llmrouter::catalog;
    let _g = serial().await;
    let data = json!({"data": [
        {"id": "deepseek/deepseek-v4-pro-0813", "canonical_slug": "deepseek/deepseek-v4-pro", "name": "V4 Pro 0813"},
        {"id": "deepseek/deepseek-v4-pro", "canonical_slug": "deepseek/deepseek-v4-pro-20260423", "name": "V4 Pro 0423"}]});
    let up = crate::common::FakeUpstream::spawn(Router::new().route("/api/v1/models", get(move || {
        let d = data.clone();
        async move { axum::Json::<Value>(d) }
    })))
    .await;
    let state = llmrouter::state::AppState::new(llmrouter::config::get().clone());
    let old = catalog::cache_get();
    let old_url = catalog::CATALOG_URL.read().clone();
    catalog::cache_set(catalog::Cat::default());
    *catalog::CATALOG_URL.write() = format!("{}/api/v1/models", up.base);
    let cat = catalog::load(&state).await;
    let a = catalog::match_entry(&cat, "deepseek-ai/DeepSeek-V4-Pro").expect("match");
    let b = catalog::match_entry(&cat, "deepseek-ai/DeepSeek-V4-Pro-0813").expect("match");
    *catalog::CATALOG_URL.write() = old_url;
    catalog::cache_set((*old).clone());
    assert_eq!(a.str("slug"), "deepseek/deepseek-v4-pro");
    assert_eq!(b.str("slug"), "deepseek/deepseek-v4-pro-0813");
}
