//! OpenRouter-Gratis-Endpoints (`:free`) als Zusatz-Route unter dem normalen Modell: regulärer Preis, Routing
//! zuerst, Abschalten wenn weg, keine Gratis-only-Modelle.

use llmrouter::core::order::{order_routes, OrderOpts};
use llmrouter::db::{self, RowExt};
use serde_json::json;

use super::{data, pnames, route_by_up, routes_for, run_sync, setup, slug_id};

#[tokio::test]
async fn test_free_endpoints_as_extra_route() {
    crate::common::init_env();
    let _s = crate::fake::SERIAL.lock().await;
    crate::fake::reset_db();
    // bezahlt direkt: 0,2 / 0,8 $ (+ Cache 0,01); günstigere bezahlte Route über einen zweiten Anbieter: 0,15 / 0,6
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('acme/fr-model','FR','acme',1,0)", &[]);
    let d1 = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('fr-direct','FR Direkt','openai','https://fr.invalid/v1','x',1,0)", &[]);
    let d2 = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('fr-cheap','FR Cheap','openai','https://frc.invalid/v1','x',1,0)", &[]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,enabled) VALUES(?,?,'fr',0.2,0.8,0.01,1)", &[&mid, &d1]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,long_threshold,price_in_long,price_out_long,enabled) VALUES(?,?,'frc',0.15,0.6,0.005,200000,0.3,1.2,1)", &[&mid, &d2]);
    let mut fk = data::base_fake();
    let fm = |id: &str| json!({"id": id, "name": id, "architecture": {"input_modalities": ["text"], "output_modalities": ["text"]}});
    // wie echt: links.details eines :free-Modells zeigt auf die Endpoints des BEZAHLTEN Modells
    let mut frm = fm("acme/fr-model:free");
    frm["links"] = json!({"details": "/api/v1/models/acme/fr-model/endpoints"});
    fk.text_models.push(frm);
    fk.text_models.push(fm("acme/only-free:free")); // kein bezahltes Gegenstück → nicht übernehmen
    let ep = json!([{"provider_name": "Google", "tag": "google-vertex/global", "context_length": 131072, "max_completion_tokens": 8192,
        "pricing": {"prompt": "0", "completion": "0"}, "status": 0, "uptime_last_30m": 99.0},
        // bezahlter Endpoint in der Gratis-Liste → nie als Gratis-Route
        {"provider_name": "Paid", "tag": "paidco", "context_length": 131072, "pricing": {"prompt": "0.0000001", "completion": "0.0000004"}, "status": 0}]);
    fk.endpoints.insert("/api/v1/models/acme/fr-model/endpoints".into(), json!([{"provider_name": "Wrong", "tag": "wrongco",
        "pricing": {"prompt": "0.000001", "completion": "0.000002"}, "status": 0}]));
    fk.endpoints.insert("/api/v1/models/acme/fr-model:free/endpoints".into(), ep.clone());
    fk.endpoints.insert("/api/v1/models/acme/only-free:free/endpoints".into(), ep);
    let (_up, fk, pid) = setup(fk, "openrouter", None).await;
    let res = run_sync(pid).await;
    assert_eq!(res.get("free_routes").and_then(|v| v.as_i64()), Some(1), "{res:?}");
    assert_eq!(res.get("free_skipped_no_model").and_then(|v| v.as_i64()), Some(1), "{res:?}");
    assert_eq!(res.get("free_skipped_paid_endpoint").and_then(|v| v.as_i64()), Some(1), "{res:?}");
    assert!(route_by_up("acme/fr-model:free@wrongco").is_none() && route_by_up("acme/fr-model:free@paidco").is_none());
    assert_eq!(slug_id("acme/only-free"), 0, "Gratis-only-Modell darf nicht angelegt werden");
    // Route unter dem normalen Modell, Preise = günstigste bezahlte Route (nie 0 $), Kontext vom Gratis-Endpoint
    let r = route_by_up("acme/fr-model:free@google-vertex/global").expect("Gratis-Route");
    assert_eq!(r.i64("model_id"), mid);
    assert_eq!((r.f64("price_in"), r.f64("price_out"), r.f64("price_cache_read")), (0.15, 0.6, 0.005));
    assert_eq!((r.i64("long_threshold"), r.f64("price_in_long"), r.f64("price_out_long")), (200000, 0.3, 1.2));
    assert_eq!(r.i64("context_length"), 131072);
    // Routing: Gratis-Route zuerst, obwohl gleicher/teurerer Listenpreis
    let rs = routes_for(mid);
    let free = rs.iter().find(|x| x.upstream_model.contains(":free@")).expect("aktiv");
    assert!(free.is_free());
    let (ordered, _) = order_routes(rs.clone(), &OrderOpts { sort: None, prefs: None, prof: None, tier: None, warm_route: None, probe: false, ctx: None, no_fallback: false });
    assert_eq!(ordered[0].route_id, free.route_id, "{:?}", pnames(&ordered));
    assert_eq!(ordered[1].upstream_model, "frc");
    // OpenRouter nimmt den Gratis-Endpoint raus → Route aus
    fk.lock().text_models.retain(|m| m["id"] != "acme/fr-model:free");
    let _ = run_sync(pid).await;
    let r = route_by_up("acme/fr-model:free@google-vertex/global").expect("Route bleibt als Zeile");
    assert!(!r.bool("enabled") && r.opt_f64("sync_off").is_some());
    // … wieder da → wieder an
    fk.lock().text_models.push(fm("acme/fr-model:free"));
    let _ = run_sync(pid).await;
    assert!(route_by_up("acme/fr-model:free@google-vertex/global").expect("Route").bool("enabled"));
}

#[test]
fn test_free_pause_rules() {
    use llmrouter::proxy::attempt::free_pause_until;
    let t = db::now();
    // Tageslimit ohne Header → bis nächste 00:00 UTC
    let d = free_pause_until(429, "Rate limit exceeded: free-models-per-day. Add 10 credits", None);
    assert_eq!(d, ((t / 86400.0).floor() + 1.0) * 86400.0);
    // Tageslimit mit Reset-Header (ms)
    let h = format!("{}", ((t + 5000.0) * 1000.0) as i64);
    assert!((free_pause_until(429, "free-models-per-day", Some(&h)) - (t + 5000.0)).abs() < 1.0);
    // Minutenlimit → 60 s
    assert!((free_pause_until(429, "Rate limit exceeded: free-models-per-min", None) - (t + 60.0)).abs() < 1.0);
    // Datenrichtlinie (404) → 1 h
    assert!((free_pause_until(404, "No endpoints found matching your data policy", None) - (t + 3600.0)).abs() < 1.0);
}
