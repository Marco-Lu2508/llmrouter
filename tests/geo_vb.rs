//! W-VB: Vertex Multi-Region/Region je Einrichtung (+10 % Non-global), Bedrock eu./global.-Profile
//! mit getrennten Preisen und routes.geo, Backfill von region/geo aus base_url.
//! Geprüft gegen die offiziellen Docs (Locations/Preise Vertex, Cross-Region Bedrock, 16.12.2026).
mod common;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use llmrouter::bedrock::{self, Entry};
use llmrouter::db::{self, RowExt};
use llmrouter::vertex;
use serde_json::{Value, json};

use crate::common::FakeUpstream;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    crate::common::init_env();
    SERIAL.lock().await
}

fn now() -> f64 {
    llmrouter::core::now_ts()
}

fn model(slug: &str) -> i64 {
    db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
    db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'t',1,?)", &[&slug, &slug, &now()])
}

fn provider(name: &str, ty: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex("INSERT INTO providers(name,label,type,base_url,enabled,created_at) VALUES(?,?,?,?,1,?)", &[&name, &name, &ty, &base, &now()])
}

fn prov_geo(name: &str) -> Option<(Option<String>, Option<String>)> {
    db::q1("SELECT region, geo FROM providers WHERE name=?", &[&name]).map(|r| (r.opt_str("region").map(str::to_string), r.opt_str("geo").map(str::to_string)))
}

// --- Vertex: Bases, Namen, Verfügbarkeit, Preise -------------------------------------------------------------------

#[test]
fn test_vertex_bases_multi_region_and_names() {
    let g = vertex::bases("proj", "global");
    assert_eq!(g[0].0, "vertex");
    assert_eq!(g[1].0, "vertex-claude");
    assert_eq!(g[2].0, "vertex-meta");
    assert!(g[0].3.starts_with("https://aiplatform.googleapis.com/"), "{}", g[0].3);
    assert!(g[0].3.contains("/locations/global/"), "{}", g[0].3);

    let eu = vertex::bases("proj", "eu");
    assert_eq!((eu[0].0.as_str(), eu[1].0.as_str(), eu[2].0.as_str()), ("vertex-eu", "vertex-claude-eu", "vertex-meta-eu"));
    assert!(eu[0].3.starts_with("https://aiplatform.eu.rep.googleapis.com/"), "{}", eu[0].3);
    assert!(eu[0].3.contains("/locations/eu/"), "{}", eu[0].3);
    assert!(eu[1].3.contains("/locations/eu/publishers/anthropic"), "{}", eu[1].3);

    let us = vertex::bases("proj", "us");
    assert_eq!(us[0].0, "vertex-us");
    assert!(us[0].3.starts_with("https://aiplatform.us.rep.googleapis.com/"), "{}", us[0].3);

    let w3 = vertex::bases("proj", "europe-west3");
    assert_eq!(w3[0].0, "vertex-europe-west3");
    assert!(w3[0].3.starts_with("https://europe-west3-aiplatform.googleapis.com/"), "{}", w3[0].3);
    assert!(w3[0].3.contains("/locations/europe-west3/"), "{}", w3[0].3);

    // zwei Einrichtungen nebeneinander: keine Namenskollision
    let names: Vec<&str> = g.iter().chain(eu.iter()).chain(us.iter()).chain(w3.iter()).map(|b| b.0.as_str()).collect();
    let uniq: std::collections::HashSet<&&str> = names.iter().collect();
    assert_eq!(names.len(), uniq.len(), "{names:?}");
}

#[test]
fn test_vertex_availability_and_non_global_prices() {
    // Verfügbarkeit laut Locations-Doc (aria-Labels, geprüft 16.12.2026)
    assert!(vertex::available("google/gemini-4-neon", "eu"));
    assert!(vertex::available("google/gemini-4-neon", "us"));
    assert!(!vertex::available("google/gemini-4-neon", "europe-west3"), "Neon nur global/multi-region");
    assert!(vertex::available("google/gemini-4-argon", "europe-west2"), "Argon in Europa nur europe-west2 (Doc-Muster 1000000000)");
    assert!(!vertex::available("google/gemini-4-argon", "europe-west3"), "Argon nicht in Frankfurt");
    assert!(vertex::available("google/gemini-3.5-flash", "europe-west3"), "3.5 Flash in Frankfurt+London (Doc-Muster 1000100000)");
    assert!(!vertex::available("google/gemini-3.5-flash", "europe-west4"), "3.5 Flash nicht in NL");
    assert!(!vertex::available("google/gemini-3.5-flash-lite", "europe-west2"), "3.5 Flash-Lite in Europa gar nicht (Doc 0000000000)");
    assert!(!vertex::available("google/gemini-3.8-flash", "europe-west3"), "3.8 Flash nur global/us/eu");
    assert!(vertex::available("google/gemini-3.8-flash", "eu"));
    assert!(!vertex::available("google/gemini-omni-1.2-flash", "eu"), "Omni nur global");
    assert!(!vertex::available("google/gemini-3.1-pro-preview", "eu"), "3.1 Pro nur global");
    assert!(vertex::available("anthropic/claude-haiku-5.5", "eu"));
    assert!(vertex::available("anthropic/claude-sonnet-5.5", "us"));
    assert!(!vertex::available("anthropic/claude-haiku-5.5", "europe-west3"), "Claude keine Einzelregionen");
    assert!(vertex::available("x-ai/grok-4.7", "us"));
    assert!(!vertex::available("x-ai/grok-4.7", "eu"), "Grok 4.7/4.6 nur US multi-region");
    assert!(!vertex::available("deepseek/deepseek-v4.1-flash", "eu"), "Open-MaaS nur global");
    assert!(!vertex::available("meta/muse-ember-1.1", "eu"), "Muse nicht in Locations-Doc → nicht anlegen");
    assert!(vertex::available("google/gemini-4-neon", "global"));

    // Non-global +10 % (Preisseite: Global vs. Non-global, Gemini 3+)
    let base = vertex::table();
    let neon = base.iter().find(|e| e.slug == "google/gemini-4-neon").unwrap();
    let ng = vertex::scaled(neon, true);
    assert!((ng.pin - 3.30).abs() < 1e-9 && (ng.pout - 16.5).abs() < 1e-9, "Neon non-global 3.30/16.50");
    assert!((ng.cache_read.unwrap() - 0.165).abs() < 1e-12);
    let g3 = base.iter().find(|e| e.slug == "google/gemini-3.1-pro-preview").unwrap();
    let ng3 = vertex::scaled(g3, true);
    assert!((ng3.pin - 2.20).abs() < 1e-9 && (ng3.long.unwrap().1 - 4.40).abs() < 1e-9, "3.1 Pro +10 % inkl. Long");
    let same = vertex::scaled(neon, false);
    assert_eq!(same.pin, neon.pin);
    // Partner (Claude/Grok/Muse): keine Non-global-Zeile auf der Preisseite → Faktor 1,0 bleibt
    let cl = base.iter().find(|e| e.slug == "anthropic/claude-haiku-5.5").unwrap();
    assert_eq!(vertex::scaled(cl, true).pin, cl.pin);
}

#[tokio::test]
async fn test_vertex_sync_two_setups_and_backfill() {
    let _g = serial().await;
    // Einrichtung global (Bestandsnamen) + Einrichtung eu nebeneinander
    for (name, _, ptype, base) in vertex::bases("p", "global") {
        let id = provider(&name, ptype, &base);
        db::ex("UPDATE providers SET region=NULL, geo=NULL WHERE id=?", &[&id]);
    }
    for (name, _, ptype, base) in vertex::bases("p", "eu") {
        let id = provider(&name, ptype, &base);
        db::ex("UPDATE providers SET region=NULL, geo=NULL WHERE id=?", &[&id]);
    }
    // eine einzelne Region ohne geo (Backfill-Pfad)
    let w3 = vertex::bases("p", "europe-west3")[0].clone();
    let wid = provider(&w3.0, w3.2, &w3.3);
    db::ex("UPDATE providers SET region=NULL, geo=NULL WHERE id=?", &[&wid]);

    let (mg, mc, mm) = (model("google/gemini-3.5-flash"), model("anthropic/claude-haiku-5.5"), model("meta/muse-ember-1.1"));
    let res = vertex::sync();
    // Nur die drei eigenen Modelle zählen (andere Tests derselben Binary legen weitere Katalog-Modelle an):
    // Gemini: vertex, vertex-eu, vertex-europe-west3 (3) · Claude Haiku: vertex-claude, vertex-claude-eu (2) ·
    // Muse: nur vertex-meta (global; nicht in eu) (1) → 6
    let own = db::q1(
        "SELECT COUNT(*) n FROM routes r JOIN providers p ON p.id=r.provider_id WHERE p.name LIKE 'vertex%' AND r.model_id IN (?,?,?)",
        &[&mg, &mc, &mm],
    )
    .map(|r| r.i64("n"))
    .unwrap_or(0);
    assert_eq!(own, 6, "{res}");
    assert!(res["new"].as_i64().unwrap_or(0) >= 6, "{res}");

    // region/geo je Einrichtung
    assert_eq!(prov_geo("vertex"), Some((Some("global".into()), Some("global".into()))));
    assert_eq!(prov_geo("vertex-eu"), Some((Some("eu".into()), Some("eu".into()))));
    assert_eq!(prov_geo("vertex-europe-west3"), Some((Some("europe-west3".into()), Some("eu".into()))));

    let route = |pname: &str, mid: i64| {
        db::q1(
            "SELECT r.* FROM routes r JOIN providers p ON p.id=r.provider_id WHERE p.name=? AND r.model_id=?",
            &[&pname, &mid],
        )
    };
    // Gemini 3.5 Flash: global 1,50/9,00 · eu +10 % · europe-west3 +10 %
    let rg = route("vertex", mg).expect("global Gemini");
    assert!((rg.f64("price_in") - 1.5).abs() < 1e-9 && (rg.f64("price_out") - 9.0).abs() < 1e-9);
    let re = route("vertex-eu", mg).expect("eu Gemini");
    assert!((re.f64("price_in") - 1.65).abs() < 1e-9 && (re.f64("price_out") - 9.9).abs() < 1e-9, "EU +10 %: {}", re.f64("price_in"));
    let rw = route("vertex-europe-west3", mg).expect("Frankfurt Gemini");
    assert!((rw.f64("price_in") - 1.65).abs() < 1e-9, "Region +10 %");
    // Claude eu: Preis unverändert (kein Non-global-Aufschlag Partner), Route existiert
    let rc = route("vertex-claude-eu", mc).expect("eu Claude");
    assert!((rc.f64("price_in") - 0.10).abs() < 1e-9);
    // Muse nur global: in eu kein Eintrag, in europe-west3 kein Eintrag
    assert!(route("vertex-meta", mm).is_some());
    assert!(route("vertex-meta-eu", mm).is_none(), "Muse-Verfügbarkeit unklar → keine EU-Route");
    assert!(route("vertex-europe-west3", mm).is_none());
    // Provider ohne Routen-Treffer in dieser Einrichtung bleiben leer (kein Crash)
    let _ = vertex::sync();
    assert!(route("vertex-meta-eu", mm).is_none());
}

// --- Bedrock: Fake-Control-Plane + Preislisten ----------------------------------------------------------------------

#[derive(Clone, Default)]
struct FakeAws {
    routes: Arc<HashMap<String, (u16, String)>>,
}

async fn handle(axum::extract::State(f): axum::extract::State<FakeAws>, req: Request) -> Response {
    let path = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    let rest = path.strip_prefix("/__h/").unwrap_or("");
    let (host, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (p, _q) = tail.split_once('?').unwrap_or((tail, ""));
    for h in [host, "*"] {
        if let Some((st, text)) = f.routes.get(&format!("GET {h} {p} *")) {
            let code = StatusCode::from_u16(*st).unwrap_or(StatusCode::OK);
            return (code, text.clone()).into_response();
        }
    }
    (StatusCode::NOT_FOUND, "not found").into_response()
}

fn aws_fake(routes: Value) -> FakeAws {
    let mut m = HashMap::new();
    for (k, v) in routes.as_object().unwrap() {
        m.insert(k.clone(), (v[0].as_u64().unwrap_or(200) as u16, v[1].as_str().unwrap_or("").to_string()));
    }
    FakeAws { routes: Arc::new(m) }
}

fn mapper(fake: String) -> impl Fn(&str) -> String + Send + Sync {
    move |u: &str| match url::Url::parse(u) {
        Ok(p) => {
            let q = p.query().map(|q| format!("?{q}")).unwrap_or_default();
            format!("{fake}/__h/{}{}{q}", p.host_str().unwrap_or(""), p.path())
        }
        Err(_) => u.to_string(),
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().expect("client")
}

/// Preis-Doc im AWS-Shape: Anthropic Geo (`_standard`, Input 3,30) + Global (`_global_standard`, Input 3,00),
/// Open-Modell ohne Global-Meter.
fn price_doc(with_global: bool) -> Value {
    let sku = |model: &str, ut: &str| json!({"attributes": {"model": model, "usagetype": ut}});
    let term = |usd: f64| json!({"t": {"priceDimensions": {"x": {"unit": "1M tokens", "pricePerUnit": {"USD": usd.to_string()}}}}});
    let mut products = json!({});
    let mut ondemand = json!({});
    let mut add = |id: &str, model: &str, ut: &str, usd: f64| {
        products[id] = sku(model, ut);
        ondemand[id] = term(usd);
    };
    add("a0", "Claude Sonnet 5.5", "EUC1-MP:EUC1_input_tokens_standard-Units", 3.3);
    add("a1", "Claude Sonnet 5.5", "EUC1-MP:EUC1_output_tokens_standard-Units", 16.5);
    add("a2", "Claude Sonnet 5.5", "EUC1-MP:EUC1_cache_read_tokens_standard-Units", 0.33);
    if with_global {
        add("a3", "Claude Sonnet 5.5", "EUC1-MP:EUC1_input_tokens_global_standard-Units", 3.0);
        add("a4", "Claude Sonnet 5.5", "EUC1-MP:EUC1_output_tokens_global_standard-Units", 15.0);
        add("a5", "Claude Sonnet 5.5", "EUC1-MP:EUC1_cache_read_tokens_global_standard-Units", 0.30);
    }
    add("b0", "gpt-oss-120b", "EUC1-gpt-oss-120b-input-tokens", 0.20);
    add("b1", "gpt-oss-120b", "EUC1-gpt-oss-120b-output-tokens", 0.80);
    json!({"products": products, "terms": {"OnDemand": ondemand}})
}

fn aws_routes(with_global: bool) -> Value {
    let profiles = json!({"inferenceProfileSummaries": [
        {"inferenceProfileId": "eu.anthropic.claude-sonnet-5-5-v1:0", "inferenceProfileName": "EU Anthropic Claude Sonnet 5.5", "status": "ACTIVE", "models": [{"modelArn": "arn:aws:bedrock:eu-central-1::foundation-model/anthropic.claude-sonnet-5-5-v1:0"}]},
        {"inferenceProfileId": "global.anthropic.claude-sonnet-5-5-v1:0", "inferenceProfileName": "Global Anthropic Claude Sonnet 5.5", "status": "ACTIVE", "models": [{"modelArn": "arn:aws:bedrock:eu-central-1::foundation-model/anthropic.claude-sonnet-5-5-v1:0"}]},
        {"inferenceProfileId": "us.anthropic.claude-sonnet-5-5-v1:0", "inferenceProfileName": "US Anthropic Claude Sonnet 5.5", "status": "ACTIVE", "models": [{"modelArn": "arn:aws:bedrock:eu-central-1::foundation-model/anthropic.claude-sonnet-5-5-v1:0"}]},
        {"inferenceProfileId": "anthropic.claude-sonnet-5-5-v1:0", "inferenceProfileName": "Anthropic Claude Sonnet 5.5", "status": "ACTIVE", "models": [{"modelArn": "arn:aws:bedrock:eu-central-1::foundation-model/anthropic.claude-sonnet-5-5-v1:0"}]}
    ]});
    let foundations = json!({"modelSummaries": [
        {"modelId": "anthropic.claude-sonnet-5-5-v1:0", "modelName": "Claude Sonnet 5.5", "outputModalities": ["TEXT"], "inputModalities": ["TEXT", "IMAGE"], "inferenceTypesSupported": ["INFERENCE_PROFILE", "ON_DEMAND"], "modelLifecycle": {"status": "ACTIVE"}, "converse": {"maxTokensMaximum": 64000}},
        {"modelId": "openai.gpt-oss-120b-1:0", "modelName": "gpt-oss-120b", "outputModalities": ["TEXT"], "inferenceTypesSupported": ["ON_DEMAND"], "modelLifecycle": {"status": "ACTIVE"}}
    ]});
    json!({
        "GET * /inference-profiles *": [200, profiles.to_string()],
        "GET * /foundation-models *": [200, foundations.to_string()],
        "GET * /offers/v1.0/aws/AmazonBedrockFoundationModels/current/region_index.json *": [200, json!({"regions": {"eu-central-1": {"currentVersionUrl": "/offers/v1.0/aws/AmazonBedrockFoundationModels/20261101/eu-central-1/index.json"}}}).to_string()],
        "GET * /offers/v1.0/aws/AmazonBedrockFoundationModels/20261101/eu-central-1/index.json *": [200, price_doc(with_global).to_string()],
        "GET * /offers/v1.0/aws/AmazonBedrock/current/region_index.json *": [404, "no"],
        "GET * /offers/v1.0/aws/AmazonBedrock/current/eu-central-1/index.json *": [404, "no"]
    })
}

async fn spawn_aws(routes: Value) -> FakeUpstream {
    FakeUpstream::spawn(Router::new().fallback(handle).with_state(aws_fake(routes))).await
}

#[tokio::test]
async fn test_bedrock_import_geo_option_and_prices() {
    let _g = serial().await;
    let base = "https://bedrock-runtime.eu-central-1.amazonaws.com";
    let fake = spawn_aws(aws_routes(true)).await;
    let map = mapper(fake.base.clone());

    // Option AUS (Default): nur Geo-Profil der Provider-Region (eu.), kein global., kein us.
    bedrock::clear_price_cache();
    let (items, err) = bedrock::list_models_via_opts(&client(), "k", base, &map, false).await;
    assert!(err.is_none(), "{err:?}");
    let ids: Vec<&str> = items.iter().filter_map(|i| i["id"].as_str()).collect();
    assert!(ids.contains(&"eu.anthropic.claude-sonnet-5-5-v1:0"), "{ids:?}");
    assert!(!ids.iter().any(|i| i.starts_with("global.")), "global aus: {ids:?}");
    assert!(!ids.iter().any(|i| i.starts_with("us.")), "fremde Geo aus: {ids:?}");
    let eu = items.iter().find(|i| i["id"] == "eu.anthropic.claude-sonnet-5-5-v1:0").unwrap();
    assert_eq!(eu["geo"], "eu");
    assert_eq!(eu["pin"], 3.3);
    assert_eq!(eu["price_key"], "Claude Sonnet 5.5");

    // Option AN: eu. + global. (+ In-Region ohne Präfix), us. bleibt draußen; getrennte Preise
    bedrock::clear_price_cache();
    let (items, err) = bedrock::list_models_via_opts(&client(), "k", base, &map, true).await;
    assert!(err.is_none(), "{err:?}");
    let find = |id: &str| items.iter().find(|i| i["id"] == id).unwrap().clone();
    let gl = find("global.anthropic.claude-sonnet-5-5-v1:0");
    assert_eq!(gl["geo"], "global");
    assert_eq!(gl["pin"], 3.0);
    assert_eq!(gl["price_key"], "Claude Sonnet 5.5@global");
    let ir = find("anthropic.claude-sonnet-5-5-v1:0");
    assert_eq!(ir["geo"], "eu", "ohne Präfix → Geo der Provider-Region");
    assert!(!items.iter().any(|i| i["id"].as_str().is_some_and(|s| s.starts_with("us."))), "us. nicht importieren");
    let oss = find("openai.gpt-oss-120b-1:0");
    assert_eq!(oss["geo"], "eu");

    // Global-Meter als eigene Tabelle (Basis-Parser-Verhalten bleibt: geo ohne global)
    let t = bedrock::parse_price_file(&price_doc(true));
    assert_eq!(t.get("Claude Sonnet 5.5").and_then(|e| e.get("input")), Some(3.3));
    let gt = bedrock::parse_price_file_global(&price_doc(true));
    assert_eq!(gt.get("Claude Sonnet 5.5").and_then(|e| e.get("input")), Some(3.0));

    // Fehlender Global-Preis → Geo-Preis (sicherer Fall), price_key bleibt der Geo-Schlüssel
    let fake2 = spawn_aws(aws_routes(false)).await;
    let map2 = mapper(fake2.base.clone());
    bedrock::clear_price_cache();
    let (items, _) = bedrock::list_models_via_opts(&client(), "k", base, &map2, true).await;
    let gl2 = items.iter().find(|i| i["id"] == "global.anthropic.claude-sonnet-5-5-v1:0").unwrap();
    assert_eq!(gl2["pin"], 3.3, "kein Global-Preis → Geo-Preis");
    assert_eq!(gl2["price_key"], "Claude Sonnet 5.5@global");
}

#[tokio::test]
async fn test_bedrock_sync_prices_per_geo_and_backfill() {
    let _g = serial().await;
    let base = "https://bedrock-runtime.eu-central-1.amazonaws.com";
    let pid = provider("bedrock-geo-test", "bedrock", base);
    db::ex("UPDATE providers SET region=NULL, geo=NULL WHERE id=?", &[&pid]);
    let m = model("anthropic/claude-sonnet-5.5");
    let mk = |up: &str, key: &str, geo: Option<&str>| {
        db::ex("DELETE FROM routes WHERE provider_id=? AND upstream_model=?", &[&pid, &up]);
        db::ex(
            "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_key,geo,enabled) VALUES(?,?,?,0,0,?,?,1)",
            &[&m, &pid, &up, &key, &geo],
        )
    };
    let eu_id = mk("eu.anthropic.claude-sonnet-5-5-v1:0", "Claude Sonnet 5.5", Some("eu"));
    let gl_id = mk("global.anthropic.claude-sonnet-5-5-v1:0", "Claude Sonnet 5.5@global", Some("global"));
    let ir_id = mk("anthropic.claude-sonnet-5-5-v1:0", "Claude Sonnet 5.5", None);

    let fake = spawn_aws(aws_routes(true)).await;
    let map = mapper(fake.base.clone());
    bedrock::clear_price_cache();
    let res = bedrock::sync_prices_via(&client(), &map).await;
    assert_eq!(res["price_changes"], 3, "{res}");
    let prices = |id: i64| {
        let r = db::q1("SELECT price_in, price_out FROM routes WHERE id=?", &[&id]).unwrap();
        (r.f64("price_in"), r.f64("price_out"))
    };
    assert_eq!(prices(eu_id), (3.3, 16.5));
    assert_eq!(prices(gl_id), (3.0, 15.0), "Global-Route bekommt Global-Pres, nie den Geo-Preis gemischt");
    assert_eq!(prices(ir_id), (3.3, 16.5));
    // Backfill: Provider-Region/Geo aus base_url
    assert_eq!(prov_geo("bedrock-geo-test"), Some((Some("eu-central-1".into()), Some("eu".into()))));

    // Ohne Global-Meter: Global-Route fällt auf den Geo-Pres zurück (nie umgekehrt billiger)
    let fake2 = spawn_aws(aws_routes(false)).await;
    bedrock::clear_price_cache();
    let _ = bedrock::sync_prices_via(&client(), &mapper(fake2.base.clone())).await;
    assert_eq!(prices(gl_id), (3.3, 16.5), "fehlender Global-Preis → Geo-Preis");
}

#[test]
fn test_backfill_unknown_stays_null() {
    // fail-closed: unbekannte base_url bleibt NULL (nie als EU markieren)
    assert_eq!(vertex::region_of_base("https://example.com/x"), None);
    assert_eq!(vertex::region_of_base("https://aiplatform.googleapis.com/v1/projects/p/locations/global/endpoints/openapi").as_deref(), Some("global"));
    assert_eq!(vertex::region_of_base("https://aiplatform.eu.rep.googleapis.com/v1/projects/p/locations/eu/endpoints/openapi").as_deref(), Some("eu"));
    assert_eq!(bedrock::region_of_base("https://example.com"), None);
    assert_eq!(bedrock::region_of_base("https://bedrock-runtime.us-east-1.amazonaws.com").as_deref(), Some("us-east-1"));
    let _ = Entry::default();
    let _z: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
    let _a: Arc<()> = Arc::default();
}
