//! Modellseite: Preise, Zeittarif, Kopf = Routing (tests/test_app.py: test_model_page_*).
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use serde_json::Value;

use crate::common::TestApp;
use crate::fix::*;
use crate::pricing::ts;

fn prov(name: &str, label: &str, base: &str, tp: Option<&str>) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,time_pricing) VALUES(?,?,'openai',?,'x',1,?,?)",
        &[&name, &label, &base, &now(), &tp],
    )
}

fn mdl(slug: &str, name: &str) -> i64 {
    db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
    db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'x',1,?)", &[&slug, &name, &now()])
}

async fn page(app: &TestApp, path: &str) -> String {
    llmrouter::pages::invalidate();
    app.get_text(path).await.replace('\u{a0}', " ")
}

#[tokio::test]
async fn test_model_page_prices_and_localtime() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let preset = llmrouter::admin::time_pricing_preset("deepseek").expect("preset");
    db::ex("UPDATE providers SET time_pricing=?, batch_api='openai', batch_factor=0.5 WHERE name='openai'", &[&preset.to_string()]);
    db::ex("UPDATE routes SET long_threshold=200000, price_in_long=2.5, price_out_long=20 WHERE provider_id=(SELECT id FROM providers WHERE name='openai')", &[]);
    let h = page(&app, "/openai/gpt-x").await;
    db::ex("UPDATE providers SET time_pricing=NULL, batch_api='local', batch_factor=1 WHERE name='openai'", &[]);
    db::ex("UPDATE routes SET long_threshold=NULL, price_in_long=NULL, price_out_long=NULL", &[]);
    assert!(h.contains("Langer Kontext") && h.contains("Batch-API") && h.contains("data-tpwin") && h.contains("data-tpwin-data") && h.contains("Feiertage hinterlegt"));
}

#[tokio::test]
async fn test_model_page_price_follows_peak() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let preset = llmrouter::admin::time_pricing_preset("deepseek").expect("preset");
    let pa = prov("dspk", "DSPK", "https://x", Some(&preset.to_string()));
    let pb = prov("dinf", "DINF", "https://y", None);
    let mid = mdl("x/peaktest", "Peak Test");
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'a',0.15,0.6,1)", &[&mid, &pa]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'b',0.2,0.6,1)", &[&mid, &pb]);
    let (peak, off) = (ts("2026-11-18T02:00:00"), ts("2026-11-18T05:00:00")); // Mi 02:00 UTC = Peak
    core::set_now_override(Some(peak));
    let h1 = page(&app, "/x/peaktest").await;
    core::set_now_override(Some(off));
    let h2 = page(&app, "/x/peaktest").await;
    core::set_now_override(None);
    assert!(h1.contains("$0.20 / $0.60"), "Peak: günstigster ist DINF");
    assert!(h2.contains("$0.15 / $0.60"));
}

#[tokio::test]
async fn test_model_page_header_matches_routing_with_cache() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let pa = prov("cheaplist", "CheapList", "https://a", None);
    let pb = prov("cheapcache", "CheapCache", "https://b", None);
    let mid = mdl("x/cachetest", "Cache Test");
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,enabled) VALUES(?,?,'a',0.0376,0.086,0.0317,1)", &[&mid, &pa]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,enabled) VALUES(?,?,'b',0.0396,0.1319,0.008,1)", &[&mid, &pb]);
    let rs = core::routing::routes_for(mid, None, None);
    let best = core::routing::preferred_route(&rs).expect("best");
    let o = core::routing::OrderOpts { sort: Some("price"), ..Default::default() };
    assert!(best.pname == "cheapcache" && core::routing::order_routes(rs.clone(), &o).0[0].pname == "cheapcache");
    let h = page(&app, "/x/cachetest").await;
    assert!(h.contains("bei CheapCache") && h.contains("$0.04 / $0.132"), "{}", &h[..h.len().min(300)]);
    let re = regex::Regex::new(r#"<td class="num r eff[^"]*">\$([0-9.]+)</td>"#).expect("re");
    let effs: Vec<f64> = re.captures_iter(&h).filter_map(|c| c[1].parse().ok()).collect();
    let mut sorted = effs.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    assert!(effs.len() == 2 && effs == sorted, "{effs:?}");
    assert!(!h.contains("Effektiv</span>") || h.contains("aus dem Cache"));
    let tab = llmrouter::stats::model_routes_table(mid, "p50", "price", None);
    let name = |t: &Value| t["r"]["pname"].as_str().unwrap_or("").to_string();
    assert!(name(&tab[0]) == "cheapcache" && tab[0]["eff"].as_f64() < tab[1]["eff"].as_f64());
    llmrouter::pages::invalidate();
    let cat = llmrouter::pages::catalog::build(None);
    let card = cat.by_slug("x/cachetest").expect("card");
    assert!((card.f64("price_in") - 0.0396).abs() < 1e-9, "{}", card.f64("price_in"));
}
