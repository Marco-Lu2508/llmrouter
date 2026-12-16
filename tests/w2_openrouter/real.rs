//! Port von `test_openrouter_real_providers` (tests/test_app.py), Teil 1: Sync-Ergebnis, Kind-Provider, Preise × Gebühr,
//! Zeitpreise, Tier-Varianten, Routing-Reihenfolge. Der Python-Test lief durch die Weboberfläche; hier wird direkt
//! mit DB + Sync gearbeitet. Direkt angebundenes DeepInfra: statt Monkeypatch ein echter Provider mit deepinfra.com-URL.

use llmrouter::core::order::{order_routes, OrderOpts};
use llmrouter::core::prices::effective_prices_r;
use llmrouter::db::{self, RowExt};
use llmrouter::tiers;
use serde_json::{json, Value};

use super::{data, j, pnames, route_by_up, routes_for, rrow, run_sync, setup, slug_id, Shared};

/// Zustand für Teil 2.
pub struct St {
    pub pid: i64,
    pub ds: i64,
    pub fk: Shared,
    pub _up: crate::common::FakeUpstream,
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[tokio::test]
async fn test_openrouter_real_providers() {
    crate::common::init_env();
    let _s = crate::fake::SERIAL.lock().await;
    crate::fake::reset_db();
    let now = db::now();
    let ds = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,reasoning_info) VALUES('deepseek/ds-test','DS Test','deepseek',1,?,?)",
        &[&now, &json!({"supported": true, "supported_efforts": ["high", "low", "none"], "mandatory": false}).to_string()],
    );
    // DeepInfra gilt als direkt angebunden; ds-test haben wir dort direkt, acme/direct-only nicht
    let direct = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('ds-direct','DeepSeek','openai','https://api.deepinfra.com/v1/openai',NULL,1,?)",
        &[&now],
    );
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'gpt-x',0.66,1.98,1)", &[&ds, &direct]);
    let (up, fk, pid) = setup(data::base_fake(), "openrouter", Some("[\"deepinfra\"]")).await;
    let par = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]).unwrap_or_default();
    assert!(close(par.f64("fee_pct"), 5.5) && par.str("batch_api") == "local" && par.opt_i64("owner_user_id").is_none());

    let res = run_sync(pid).await;
    let n = |k: &str| res.get(k).and_then(Value::as_i64).unwrap_or(-1);
    assert!(n("new_models") == 2 && n("routes") == 5 && n("tier_variants") == 3 && n("aliases") == 1, "{res:?}");
    // Modell gibt es bei OpenRouter nur beim direkt angebundenen DeepInfra (bei uns nicht direkt) → trotzdem über OpenRouter
    let dop = slug_id("acme/direct-only");
    assert!(dop != 0 && ["deepinfra", "deepinfra-or"].contains(&pnames(&routes_for(dop))[0].as_str()));
    assert!(route_by_up("deepseek/ds-test@deepinfra/fp8").is_none(), "ds-test: DeepInfra direkt da");
    // Alias ~…-latest zeigt auf das Zielmodell
    let (m, _) = llmrouter::core::models::resolve_model("~deepseek/ds-latest").expect("Alias");
    assert_eq!(m.str("slug"), "deepseek/ds-test");
    // Zeitpreise: Together nachts (14–24 Uhr UTC) −50 % → Basis = Höchstpreis, Off-Peak-Tarif an der Route; Aktion nur Anzeige
    let tg = route_by_up("newco/new-model@together").expect("together");
    let tpj = j(&tg, "time_pricing_route");
    assert!(tpj["factor"] == 0.5 && tpj["windows"] == json!([{"days": [0, 1, 2, 3, 4, 5, 6], "from": "14:00", "to": "00:00"}]));
    assert!(close(tg.f64("price_in"), 1.055) && close(tg.f64("or_discount"), 0.2));
    let ts = |h: u32| chrono::NaiveDate::from_ymd_opt(2026, 11, 23).and_then(|d| d.and_hms_opt(h, 0, 0)).map(|d| d.and_utc().timestamp() as f64).unwrap_or(0.0);
    let nid = slug_id("newco/new-model");
    let rts = routes_for(nid);
    let rtg = rts.iter().find(|x| x.pname == "together").expect("rtg");
    assert!(close(effective_prices_r(rtg, 0, Some(ts(15)), false, None).in_, 0.5275));
    assert!(close(effective_prices_r(rtg, 0, Some(ts(9)), false, None).in_, 1.055));
    assert!(close(effective_prices_r(rtg, 0, None, false, None).deal, 0.2));
    // TODO(W6): Modellseite /newco/new-model: „−20 % · statt <s>“ und „ OR</sup>“ (pages.rs)
    let kids: std::collections::BTreeMap<String, db::Row> =
        db::q("SELECT * FROM providers WHERE via_id=?", &[&pid]).into_iter().map(|k| (k.str("or_slug").to_string(), k)).collect();
    assert_eq!(kids.keys().cloned().collect::<Vec<_>>(), ["baidu", "deepinfra", "morph", "together", "wafer"]);
    assert_eq!(kids["baidu"].str("name"), "baidu");
    assert!(kids["baidu"].str("label") == "Baidu Qianfan" && kids["wafer"].str("label") == "Wafer"); // Name wie auf der Website
    // Flex/Fast-Varianten: als Tier an der Standard-Route (eigener Tag + eigene Preise × Gebühr) …
    let rds = routes_for(ds);
    let rbf = rds.iter().find(|x| x.upstream_model == "deepseek/ds-test@baidu/fp8").expect("baidu");
    assert_eq!(rbf.tier_rates_json().unwrap_or(Value::Null),
        json!({"flex": {"tag": "baidu/fp8/flex", "in": 0.1055, "out": 0.211, "cache_read": null, "cache_write": null}}));
    let fx = tiers::factors(rbf, "flex", None).expect("flex");
    assert!(close(fx.in_, 0.1055 / 0.1393) && close(fx.out, 0.211 / 0.4178));
    assert_eq!(tiers::available(&rrow(rbf), None), ["standard", "flex"]);
    let get = |p: &str| rts.iter().find(|x| x.pname == p).expect("route");
    assert_eq!(tiers::available(&rrow(get("together")), None), ["standard", "fast"]);
    assert!(close(tiers::factors(get("together"), "fast", None).map(|f| f.out).unwrap_or(0.0), 6.33 / 3.165));
    // … ohne Standard-Endpoint = eigene Route NUR für dieses Tier; OpenRouter-Status < 0 → nach hinten
    assert_eq!(tiers::available(&rrow(get("morph")), None), ["fast"]);
    assert!(tiers::factors(get("morph"), "standard", None).is_none());
    assert!(get("morph").or_status == Some(-2.0) && get("together").or_uptime == Some(99.5));
    super::real2::rest(St { pid, ds, fk, _up: up }).await;
}

/// Teil 1b: Preise der Baidu-Route, gefilterte Endpoints, neues Modell, Routing-Reihenfolge.
pub fn prices_and_order(ds: i64) {
    let rb = route_by_up("deepseek/ds-test@baidu/fp8").expect("rb");
    assert!(close(rb.f64("price_in"), 0.1393) && close(rb.f64("price_out"), 0.4178) && close(rb.f64("price_cache_read"), 0.0045)); // × 1,055, aufgerundet
    assert!(rb.str("quant") == "fp8" && rb.i64("context_length") == 131072 && rb.i64("max_output") == 32768 && rb.i64("model_id") == ds);
    assert!(db::q1("SELECT 1 FROM routes WHERE upstream_model LIKE '%flex%' OR upstream_model LIKE '%gratis%' OR upstream_model LIKE 'deepseek/ds-test@deepinfra%'", &[]).is_none());
    assert!(!route_by_up("newco/new-model@morph/fast").expect("morph").str("tier_rates").is_empty());
    assert!(db::q1("SELECT 1 FROM models WHERE slug IN ('acme/img-out','deepseek/ds-test:free','openrouter/auto')", &[]).is_none());
    let nm = db::q1("SELECT * FROM models WHERE slug='newco/new-model'", &[]).expect("nm");
    assert!(nm.str("name") == "NewCo: New Model" && nm.str("input_modalities").contains("image") && nm.str("author") == "newco");
    let rt = db::q1("SELECT * FROM routes WHERE model_id=?", &[&nm.i64("id")]).expect("rt");
    assert!(close(rt.f64("price_out"), 3.165) && rt.i64("long_threshold") == 200000 && close(rt.f64("price_in_long"), 2.11) && rt.opt_str("quant").is_none());
    // Routing: billigster echter Anbieter zuerst, direkte Route bleibt als Fallback
    let (ordered, _) = order_routes(routes_for(ds), &OrderOpts { sort: Some("price"), ..Default::default() });
    let order = pnames(&ordered);
    assert!(order[0] == "baidu" && order.contains(&"ds-direct".to_string()), "{order:?}");
}
