//! ARM-Import + Retail-Preise (§2.8-3/4, §2.3–2.5): nur Succeeded, Deployment-Typ → Geo/Preis-Typ,
//! Meter-Mapping (Input/Output/Cache/Batch getrennt, PTU ignoriert, LongCo nur mit Schwelle),
//! Pagination, Reprice ändert nur Geändertes, kein Preis → nicht importiert, Claude manuell.
use llmrouter::db::{self, RowExt};
use serde_json::Value;

use crate::common::TestApp;
use crate::fakes::*;

fn entra_arm() -> String {
    entra_json(
        "az-tenant",
        "aztest-client",
        "s3cret",
        r#","subscription_id":"sub-1","resource_group":"rg-1","account_name":"acc1""#,
    )
}

fn find<'a>(items: &'a [Value], id: &str) -> &'a Value {
    items.iter().find(|i| i["id"] == id).unwrap_or_else(|| panic!("Item {id} fehlt in {items:?}"))
}

#[tokio::test]
async fn test_azure_arm_import_and_retail_prices() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (up, st) = spawn().await;
    llmrouter::azure::clear_caches();
    unsafe { std::env::set_var("LR_AZURE_TOKEN_BASE", &up.base) };
    let pid = entra_provider("az-arm", &up.base, "germanywestcentral", &entra_arm());
    let mid = model("openai/gpt-4o");
    // Claude-Katalogeintrag selbst anlegen (nicht auf data_plane.rs verlassen – Testreihenfolge ist beliebig)
    model("anthropic/claude-sonnet-4.5");

    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let map = |u: &str| -> String {
        u.replace("https://management.azure.com", &up.base)
            .replace("https://login.microsoftonline.com", &up.base)
            .replace("https://prices.azure.com", &up.base)
    };
    let (items, err) = llmrouter::azure::list_deployments_via(&client, &entra_arm(), "germanywestcentral", &map).await;
    assert!(err.is_none(), "ARM-Import-Fehler: {err:?}");

    // nur Succeeded; Failed raus
    assert!(find(&items, "gpt-main")["id"] == "gpt-main");
    assert!(items.iter().all(|i| i["id"] != "gpt-broken"), "Failed wird übersprungen");
    assert!(items.iter().all(|i| i["id"] != "gpt-pty"), "PTU nicht automatisch bepreist");
    assert!(items.iter().all(|i| i["id"] != "gpt-dev"), "Developer nicht automatisch bepreist");

    // Deployment-Typ → Geo/Preistyp; Slug-Vorschlag aus dem Modell, NIE der Deployment-Name.
    let g = find(&items, "gpt-main");
    assert_eq!(g["match_id"], "openai/gpt-4o");
    assert_eq!(g["geo"], "global");
    assert_eq!(g["sku"], "GlobalStandard");
    assert!(!g["match_id"].as_str().unwrap().contains("gpt-main"), "Deployment-Name nie als Slug");
    let dz = find(&items, "gpt-eu");
    assert_eq!(dz["geo"], "eu", "DataZone in germanywestcentral → eu");
    assert_eq!(dz["sku"], "DataZoneStandard");
    let reg = find(&items, "gpt-reg");
    assert_eq!(reg["geo"], "eu", "Standard/regional → geo_of_region(germanywestcentral) = eu");
    assert_eq!(reg["sku"], "Standard");

    // Preise aus der Retail-API: global vs. Data Zone korrekt getrennt ($/1M).
    assert_eq!(g["pin"].as_f64().unwrap(), 2.5);
    assert_eq!(g["pout"].as_f64().unwrap(), 10.0);
    assert_eq!(g["pcr"].as_f64().unwrap(), 1.25);
    assert_eq!(g["price_source"], "Retail-API");
    assert_eq!(dz["pin"].as_f64().unwrap(), 2.75);
    assert_eq!(dz["pout"].as_f64().unwrap(), 11.0);
    assert_eq!(reg["pin"].as_f64().unwrap(), 2.75, "Regional ohne eigenen Meter: DataZone-Obergrenze (nie zu niedrig, kein Global-Preis)");

    // Batch-Meter getrennt (eigene price_key-Felder), PTU/PP ignoriert.
    let own = &g["own"];
    assert_eq!(own["price_in"].as_f64().unwrap(), 2.5);
    assert!(own.get("batch_in").is_some(), "Batch getrennt: {own}");
    assert_eq!(own["batch_in"].as_f64().unwrap(), 1.25);
    assert_eq!(own["batch_out"].as_f64().unwrap(), 5.0);

    // Modell ohne Katalog-Slug: match_id leer, Admin wählt (Item trotzdem da, ohne Preis-Import?)
    let mys = find(&items, "mystery");
    assert_eq!(mys["match_id"], Value::Null);
    // Modell ohne Preis: nicht importierbar (Grund), pin/pout null – Import-UI markiert es.
    let np = find(&items, "gpt-noprice");
    assert!(np["pin"].is_null() && np["pout"].is_null(), "kein Preis → null: {np}");
    assert!(np["price_reason"].as_str().unwrap_or("").contains("kein Preis"), "{np}");

    // Claude in Foundry: keine Retail-Meter → „manuell setzen“.
    let cl = find(&items, "claude-main");
    assert_eq!(cl["match_id"], "anthropic/claude-sonnet-4-5");
    assert!(cl["pin"].is_null(), "Claude ohne Meter: {cl}");
    assert!(cl["price_reason"].as_str().unwrap_or("").contains("manuell"), "{cl}");

    // ARM-Token-Scope war management, Daten-Scope ai.azure.com.
    let hits = st.authority_hits();
    assert!(hits.iter().any(|s| s == "https://management.azure.com/.default"), "ARM-Scope: {hits:?}");

    // Modell/Route per Import-Logik anlegen (wie admin/import): Route mit upstream_api aus format,
    // routes.geo, price_key; manuelle Route ohne ARM geht (regulärer Insert).
    route(mid, pid, "gpt-main", None, Some("global"), 2.5, 10.0);
    db::ex("UPDATE routes SET price_key=?, price_cache_read=1.25 WHERE provider_id=? AND upstream_model='gpt-main'", &[&"m-glbl-in", &pid]);
    route(mid, pid, "gpt-eu", None, Some("eu"), 2.75, 11.0);
    db::ex("UPDATE routes SET price_cache_read=1.375 WHERE provider_id=? AND upstream_model='gpt-eu'", &[&pid]);

    // Reprice: Fixture-Preise schon gleich → 0 Änderungen; dann Preis im Fake ändern → nur diese Route.
    let res = llmrouter::azure::sync_prices_via(&client, &map).await;
    assert_eq!(res["price_changes"], 0, "unverändert: {res}");
    // Jetzt Route-Preis von Hand senken (simuliert alten Stand) → Reprice stellt Retail-Preis wieder her.
    db::ex("UPDATE routes SET price_in=1.0 WHERE provider_id=? AND upstream_model='gpt-eu'", &[&pid]);
    llmrouter::azure::clear_caches();
    let res = llmrouter::azure::sync_prices_via(&client, &map).await;
    assert_eq!(res["price_changes"], 1, "nur geänderte Route: {res}");
    let dzr = db::q1("SELECT price_in FROM routes WHERE provider_id=? AND upstream_model='gpt-eu'", &[&pid]).unwrap();
    assert_eq!(dzr.f64("price_in"), 2.75);
    let gl = db::q1("SELECT price_in FROM routes WHERE provider_id=? AND upstream_model='gpt-main'", &[&pid]).unwrap();
    assert_eq!(gl.f64("price_in"), 2.5, "unveränderte Route bleibt");

    db::ex("UPDATE providers SET enabled=0 WHERE name='az-arm'", &[]);
    let _ = app;
}

#[tokio::test]
async fn test_azure_retail_meter_mapping_unit() {
    let _g = serial().await;
    #[allow(unused_imports)]
    use llmrouter::azure as az;
    // Direkte Meter-Analyse: Richtung/Typ/Batch/LongCo/PTU/PP aus skuName+unitOfMeasure.
    let parse = |sku: &str, unit: &str, price: f64| az::parse_meter(sku, "gpt 4o 1120 Inp glbl Tokens", unit, price);
    let m = parse("gpt 4o 1120 Inp glbl", "1K", 0.0025);
    assert_eq!(m.kind, az::MeterKind::Input);
    assert_eq!(m.scope, az::MeterScope::Global);
    assert!(!m.batch && !m.long);
    assert_eq!(m.per_m(), 2.5);
    let m = parse("gpt 4o 1120 cached Inp Data Zone", "1K", 0.001375);
    assert_eq!(m.kind, az::MeterKind::Cached);
    assert_eq!(m.scope, az::MeterScope::DataZone);
    assert_eq!(m.per_m(), 1.375);
    let m = parse("gpt 4o 1120 Batch Outp glbl", "1K", 0.005);
    assert_eq!(m.kind, az::MeterKind::Output);
    assert!(m.batch);
    let m = parse("5.6 luna LongCo Inp Std DZ", "1K", 0.02);
    assert!(m.long);
    let m = parse("gpt 4o 1120 Provisioned Managed Unit", "1/Hour", 0.10);
    assert_eq!(m.kind, az::MeterKind::Ignore);
    let m = parse("gpt 4o 1120 PP Inp glbl", "1K", 0.005);
    assert_eq!(m.kind, az::MeterKind::Ignore, "PP (Priority) ignorieren");
    // Modell-Schlüssel: Datum weg, normalisiert gegen Slug-Kern.
    assert_eq!(az::meter_model_key("gpt 4o 1120"), "gpt4o");
    assert_eq!(az::meter_model_key("gpt 5 mini"), "gpt5mini");
}
