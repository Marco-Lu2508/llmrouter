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
    assert!((reg["pin"].as_f64().unwrap() - 3.025).abs() < 1e-9, "Regional ohne eigenen Eintrag: Data Zone + 10 %, wie in Azures Preisliste: {reg}");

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
    assert!(cl["price_source"] == "Anthropic" && cl["catalog_factor"] == 1.0, "Claude zum Listenpreis von Anthropic: {cl}");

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

/// Echte Einträge aus Microsofts Preisliste (swedencentral, 02.01.2027): [Produkt, skuName, Einheit, Preis].
fn real_table() -> llmrouter::azure::prices::PriceTable {
    let raw: Vec<(String, String, String, f64)> = serde_json::from_str(include_str!("retail_swedencentral.json")).expect("Preisliste");
    let items: Vec<Value> = raw
        .iter()
        .enumerate()
        .map(|(i, (p, s, u, v))| serde_json::json!({"productName": p, "skuName": s, "unitOfMeasure": u, "retailPrice": v, "meterId": format!("m{i}")}))
        .collect();
    let mut t = Default::default();
    llmrouter::azure::prices::ingest(&mut t, &items);
    t
}

#[test]
fn test_azure_real_price_names() {
    use llmrouter::azure::{MeterScope as S, prices::prices_for};
    let t = real_table();
    let near = |a: Option<f64>, b: f64| a.is_some_and(|a| (a - b).abs() < 1e-9);
    for (name, version, scope, pin, pout, cached) in [
        ("gpt-6.2-sol", "2026-11-17", S::Global, 2.0, 10.0, Some(0.1)),
        ("gpt-6.2-sol", "2026-11-17", S::DataZone, 2.4, 12.0, Some(0.12)),
        ("gpt-5.6-luna", "2026-06-25", S::Global, 0.2, 1.2, None),
        // Das Datum entscheidet: 0513 kostet doppelt so viel wie 1120. Ohne Datum zählt der höhere Preis.
        ("gpt-4o", "2024-11-20", S::Global, 2.5, 10.0, Some(1.25)),
        ("gpt-4o", "2024-05-13", S::Global, 5.0, 15.0, None),
        ("gpt-4o", "", S::Global, 5.0, 15.0, None),
        ("gpt-4o", "2024-11-20", S::Regional, 3.025, 12.1, Some(1.513)),
        ("o4-mini", "2025-04-16", S::Global, 1.1, 4.4, Some(0.275)),
        ("grok-4.7", "1", S::Global, 2.0, 6.0, Some(0.5)),
        ("DeepSeek-V4.1-Flash", "1", S::Global, 0.3, 1.2, Some(0.006)),
        ("DeepSeek-V4.1-Flash-1017", "1", S::DataZone, 0.36, 1.44, Some(0.0072)),
        ("DeepSeek-V4-Flash-0731", "1", S::Global, 0.44, 1.32, Some(0.014)),
        ("Mistral-Large-4", "1", S::Global, 0.7, 2.1, Some(0.07)),
        ("Kimi-K3.1-Pro", "1", S::DataZone, 2.76, 13.8, Some(0.276)),
        ("Kimi-K2.5", "1", S::Global, 0.6, 3.0, Some(0.1)),
        ("FW-GLM-5.3", "1", S::DataZone, 2.1, 6.6, Some(0.39)),
        ("text-embedding-3-small", "1", S::DataZone, 0.022, 0.0, None),
    ] {
        let c = prices_for(&t, name, version, scope, false).unwrap_or_else(|| panic!("{name}: kein Preis"));
        assert!(near(c.get("input"), pin) && near(c.get("output"), pout), "{name} {scope:?}: {c:?}");
        if let Some(x) = cached {
            assert!(near(c.get("cache_read"), x), "{name}: {c:?}");
        }
    }
    let gpt = prices_for(&t, "gpt-6.2-sol", "", S::Global, false).expect("Preis");
    assert_eq!((gpt.long_threshold, gpt.get("input_long"), gpt.get("output_long")), (Some(272_000), Some(4.0), Some(15.0)));
    // Der 12-Stunden-Cache kostet mehr und darf nicht als normaler Preis gelten.
    assert!(near(gpt.get("cache_write"), 2.5), "{gpt:?}");
    let grok = prices_for(&t, "grok-4.7", "", S::Global, false).expect("Preis");
    assert_eq!((grok.long_threshold, grok.get("input_long")), (Some(200_000), Some(4.0)));
    // Batch nur, wenn es einen Batch-Preis gibt; unbekannte Modelle nie raten.
    assert!(near(prices_for(&t, "gpt-4o", "2024-11-20", S::Global, true).expect("Batch").get("input"), 1.25));
    for n in ["gpt-6.2", "gpt-6.2-sol-pro", "grok-4", "GLM-5.3", "gpt-5.6"] {
        assert!(prices_for(&t, n, "", S::Global, false).is_none(), "{n}");
    }
}

/// Eine abgebrochene Preisliste ist keine Preisliste, und ohne Region wird nichts als EU ausgegeben.
#[tokio::test]
async fn test_azure_partial_price_list_and_unknown_region() {
    let _g = serial().await;
    let (up, _st) = spawn().await;
    llmrouter::azure::clear_caches();
    unsafe { std::env::set_var("LR_AZURE_TOKEN_BASE", &up.base) };
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let broken = |u: &str| if u.contains("page=2") { format!("{}/gibtsnicht", up.base) } else { u.replace("https://prices.azure.com", &up.base) };
    let t = llmrouter::azure::prices::price_table_via(&client, "germanywestcentral", &broken).await;
    assert!(t.is_empty(), "halbe Liste: {} Modelle", t.len());
    let map = |u: &str| u.replace("https://management.azure.com", &up.base).replace("https://login.microsoftonline.com", &up.base).replace("https://prices.azure.com", &up.base);
    let t = llmrouter::azure::prices::price_table_via(&client, "germanywestcentral", &map).await;
    assert!(!t.is_empty(), "der Fehler bleibt nicht hängen");
    let (items, _) = llmrouter::azure::list_deployments_via(&client, &entra_arm(), "", &map).await;
    assert_eq!(find(&items, "gpt-eu")["geo"], "global", "unbekannte Region: keine Zusage, nie EU");
    assert_eq!(find(&items, "gpt-main")["geo"], "global");
    assert_eq!(llmrouter::azure::deployments::resource_region(&client, &entra_arm(), &map).await.as_deref(), Some("eastus2"));
    llmrouter::azure::clear_caches();
}
