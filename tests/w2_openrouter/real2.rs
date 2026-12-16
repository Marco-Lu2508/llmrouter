//! Port von `test_openrouter_real_providers`, Teil 2: Not-Aus, verschwundene Endpoints, 4-Bit-Option, Batch-Preise,
//! Ausschluss im Admin, Untergrenze usage.cost × Gebühr. Oberflächen-/Proxy-Teile: TODO(W3/W6) wie markiert.

use llmrouter::core::cost::upstream_cost;
use llmrouter::core::order::{order_routes, OrderOpts};
use llmrouter::core::prices::{batch_only, effective_prices, effective_prices_r};
use llmrouter::core::{routing::route_price, Route};
use llmrouter::db::{self, RowExt};
use llmrouter::tiers;
use serde_json::{json, Value};

use super::real::{prices_and_order, St};
use super::{j, pnames, route_by_up, routes_for, rrow, run_sync};

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn enabled(up: &str) -> i64 {
    db::q1("SELECT enabled FROM routes WHERE upstream_model=?", &[&up]).map(|r| r.i64("enabled")).unwrap_or(-1)
}

pub async fn rest(st: St) {
    let (pid, ds) = (st.pid, st.ds);
    prices_and_order(ds);
    // TODO(W3): Chat-Requests über /v1/chat/completions (Pinning provider.order, Reasoning-Stufe, usage.cost-Untergrenze,
    //   Flex/Fast, Stream, Tools-Filter, 402/400/429-Fallback, Alias-Request) – proxy.rs ist noch Stub.
    // TODO(W6): Admin-Seiten /admin/providers, /admin/providers/<id>/openrouter, Modellseite, /v1/models mit Alias-Preis.
    // Not-Aus: Zugang aus → alle OpenRouter-Routen weg, Modell nur über OpenRouter verschwindet
    db::ex("UPDATE providers SET enabled=0 WHERE id=?", &[&pid]);
    assert_eq!(pnames(&routes_for(ds)), ["ds-direct"]);
    assert!(routes_for(super::slug_id("newco/new-model")).is_empty());
    db::ex("UPDATE providers SET enabled=1 WHERE id=?", &[&pid]);
    let rs = routes_for(ds);
    assert!(rs.iter().filter(|r| !r.batch_only()).count() == 3 && rs.len() == 4, "{:?}", pnames(&rs)); // + nur-Batch
    // Endpoint verschwindet → Route aus; kommt zurück → wieder an
    st.fk.lock().endpoints = super::data::or_eps(false);
    assert_eq!(run_sync(pid).await.get("off").and_then(Value::as_i64), Some(1));
    let w = db::q1("SELECT enabled, sync_off FROM routes WHERE upstream_model='deepseek/ds-test@wafer/us'", &[]).unwrap_or_default();
    assert_eq!(w.i64("enabled"), 0);
    st.fk.lock().endpoints = super::data::or_eps(true);
    run_sync(pid).await;
    assert_eq!(enabled("deepseek/ds-test@wafer/us"), 1);
    // Client-Wünsche wie bei OpenRouter: Endpoint-Tag in order, Quantisierungs-Filter
    let rs: Vec<Route> = routes_for(ds).into_iter().filter(|r| !r.batch_only()).collect();
    let o = |prefs: Value| {
        let (v, _) = order_routes(rs.clone(), &OrderOpts { sort: Some("price"), prefs: Some(&prefs), ..Default::default() });
        pnames(&v)
    };
    assert_eq!(o(json!({"order": ["wafer/us"]}))[0], "wafer");
    assert_eq!(o(json!({"quantizations": ["fp8"]})), ["baidu"]);
    assert!(!o(json!({"ignore": ["wafer"]})).contains(&"wafer".to_string()));
    // 4-Bit weglassen (Admin-Option) → Wafer (mxfp4) aus
    db::ex("UPDATE providers SET or_opts=? WHERE id=?", &[&json!({"no4bit": 1}).to_string(), &pid]);
    run_sync(pid).await;
    assert_eq!(enabled("deepseek/ds-test@wafer/us"), 0);
    db::ex("UPDATE providers SET or_opts=NULL WHERE id=?", &[&pid]);
    run_sync(pid).await;
    assert_eq!(enabled("deepseek/ds-test@wafer/us"), 1);
    batch_part(ds);
    // Anbieter im Admin ausschließen → Provider + Routen aus
    db::ex("UPDATE providers SET or_exclude=? WHERE id=?", &[&json!(["baidu", "deepinfra"]).to_string(), &pid]);
    run_sync(pid).await;
    assert_eq!(db::q1("SELECT enabled FROM providers WHERE or_slug='baidu'", &[]).map(|r| r.i64("enabled")), Some(0));
    assert!(!pnames(&routes_for(ds)).contains(&"baidu".to_string()));
    // Helfer: Untergrenze auch ohne Stream-Kontext
    let or_route = Route { ptype: "openrouter".into(), or_fee: Some(5.5), ..Default::default() };
    assert!(close(upstream_cost(&or_route, &json!({"cost": 1})).unwrap_or(0.0), 1.055));
    assert!(upstream_cost(&Route { ptype: "openai".into(), ..Default::default() }, &json!({"cost": 1})).is_none());
}

/// OpenRouter-Batch: `:batch`-Preise an der Route, nur-Batch-Route für Anbieter ohne Standard-Endpoint.
fn batch_part(ds: i64) {
    let rb = route_by_up("deepseek/ds-test@baidu/fp8").expect("rb");
    assert_eq!(j(&rb, "or_batch"), json!({"in": 0.0528, "out": 0.211, "cache_read": 0.0022, "cache_write": null}));
    let rs = routes_for(ds);
    let rbf = rs.iter().find(|x| x.route_id == rb.i64("id")).expect("rbf");
    let bpp = effective_prices_r(rbf, 0, None, true, None);
    assert!(bpp.in_ == 0.0528 && bpp.out == 0.211 && bpp.or_batch);
    assert!(effective_prices_r(rbf, 0, None, false, None).in_ == rb.f64("price_in"));
    let n = db::q1("SELECT COUNT(*) n FROM routes WHERE or_batch IS NOT NULL", &[]).map(|r| r.i64("n"));
    assert_eq!(n, Some(2)); // 0-$-Endpoint nie batch-fähig
    // Together gibt es für ds-test nur im Batch → eigene Route, nie für normale Requests, nie „ab“-Preis
    let ro = route_by_up("deepseek/ds-test@together").expect("ro");
    let rof = rs.iter().find(|x| x.route_id == ro.i64("id")).expect("rof");
    assert!(rof.batch_only() && batch_only(&rrow(rof)) && tiers::factors(rof, "standard", None).is_none());
    assert!(close(j(&ro, "or_batch")["in"].as_f64().unwrap_or(0.0), 0.1055));
    assert!(route_price(rof) > 1e5);
    // TODO(W6): Modellseite zeigt „nur Batch“ ≥ 2× und „meist in Minuten“.
    // TODO(W3): /v1/chat/completions mit provider.only=[together] bzw. Modell „…:batch“ → 400 mit /v1/batches;
    //   /v1/files + /v1/batches + batch.run_once → OpenRouter-Batch gepinnt, Kosten ≥ usage.cost × Gebühr (batch.rs, proxy.rs Stub).
    let _ = effective_prices; // Row-Variante bleibt für Templates (media/ui) gebunden
}
