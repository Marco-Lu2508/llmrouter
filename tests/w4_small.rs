//! W4 (klein): Tests für funds, aa, or_icons, harnesses. Gegenstücke zu tests/test_funds.py und den
//! aa/or_icons/harness-Tests aus tests/test_app.py. Netz-Pfade laufen gegen FakeUpstream (127.0.0.1).
//! Vergleichsvektoren: tests/fixtures/w4_small_vectors.json (tests/fixtures/gen_w4_small_vectors.py).
mod common;

use std::sync::atomic::Ordering;

use axum::Json;
use axum::Router;
use axum::extract::Query;
use axum::http::HeaderMap;
use axum::routing::get;
use llmrouter::db::{self, RowExt};
use llmrouter::{aa, funds, harnesses, or_icons, security};
use serde_json::{Value, json};

use common::FakeUpstream;

/// Netz-/Globalzustand-Tests (aa::URL, or_icons::OR_BASE, PAGE_PAUSE) laufen nacheinander.
static NET: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn model(slug: &str, name: &str) -> i64 {
    let author = slug.split('/').next().unwrap_or("");
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)",
        &[&slug, &name, &author, &db::now()],
    )
}

fn intel(id: i64) -> Option<f64> {
    db::q1("SELECT aa_intel FROM models WHERE id=?", &[&id]).and_then(|r| r.opt_f64("aa_intel"))
}

// --- test_aa_name_matching / test_aa_effort_suffixes --------------------------------------------------------------

#[test]
fn test_aa_name_matching() {
    assert_eq!(aa::norm("anthropic/claude-opus-5.5"), aa::norm("Claude Opus 5.5 (max)"));
    assert_eq!(aa::norm("Claude Opus 5.5 (max)"), aa::norm("claude-opus-5-5"));
    assert_eq!(aa::norm("anthropic/claude-haiku-4-5-20251001"), aa::norm("claude-haiku-4-5"));
    assert_eq!(aa::norm("openai/gpt-6.1-sol"), aa::norm("gpt-6-1-sol-xhigh"));
    assert_eq!(aa::loose("meta/muse-ember-1.0"), aa::loose("muse-ember"));
    assert_eq!(aa::loose("deepseek/deepseek-v4-pro-0813"), aa::loose("deepseek-v4-pro"));
}

#[test]
fn test_aa_effort_suffixes() {
    assert_eq!(aa::norm("claude-fable-5-2-medium"), aa::norm("anthropic/claude-fable-5.2"));
    assert_eq!(aa::norm("gpt-6-astra-xhigh"), aa::norm("openai/gpt-6-astra"));
    assert_eq!(aa::norm("gpt-6-1-terra-non-reasoning"), aa::norm("openai/gpt-6.1-terra"));
    assert_eq!(aa::norm("claude-opus-4-7-non-reasoning"), aa::norm("anthropic/claude-opus-4.7"));
    assert_eq!(aa::norm("claude-4-5-haiku-reasoning"), aa::norm("anthropic/claude-haiku-4.5"));
    assert_eq!(aa::norm("gemma-4-31b"), aa::norm("google/gemma-4-31b-it"));
    assert_eq!(aa::norm("muse-spark-1-3"), aa::norm("meta/muse-spark-1.3-contributor"));
}

// --- test_aa_cost_per_task ----------------------------------------------------------------------------------------

#[test]
fn test_aa_cost_per_task() {
    common::init_env();
    let _g = NET.blocking_lock(); // aa::apply teilt sich die models-Zeilen mit test_artificial_analysis_scores
    let mid = model("google/gemini-9-test", "Gemini 9 Test");
    let data = vec![
        json!({"slug": "gemini-9-test-low", "name": "Gemini 9 Test (Low)",
               "evaluations": {"artificial_analysis_intelligence_index": 40},
               "artificial_analysis_intelligence_index_cost": {"cost_per_task": {"total_cost": 0.75}}}),
        json!({"slug": "gemini-9-test-xhigh", "name": "Gemini 9 Test (xhigh)",
               "evaluations": {"artificial_analysis_intelligence_index": 60},
               "artificial_analysis_intelligence_index_cost": {"cost_per_task": {"total_cost": 6.44}}}),
    ];
    aa::apply(Some(data));
    let m = db::q1("SELECT aa_intel, aa_cost_task FROM models WHERE id=?", &[&mid]).expect("model");
    assert_eq!(m.f64("aa_intel"), 60.0);
    assert_eq!(m.f64("aa_cost_task"), 6.44); // Kosten passen zur gezeigten (höchsten) Stufe
    assert_eq!(aa::_cost_task(&json!({"cost_task": 1.5})), Some(1.5));
    assert_eq!(aa::_cost_task(&json!({})), None);
}

// --- test_aa_no_cross_match_between_snapshots --------------------------------------------------------------------

#[test]
fn test_aa_no_cross_match_between_snapshots() {
    common::init_env();
    let _g = NET.blocking_lock(); // siehe test_aa_cost_per_task
    let a = model("deepseek/x-v9-flash", "DeepSeek: X V9 Flash");
    let b = model("deepseek/x-v9-flash-1017", "DeepSeek: X V9 Flash 1017");
    let c = model("deepseek/x-v9-pro-0813", "DeepSeek: X V9 Pro 0813");
    aa::apply(Some(vec![
        json!({"slug": "x-v9-flash", "name": "X V9 Flash (Max)", "evaluations": {"artificial_analysis_intelligence_index": null}}),
        json!({"slug": "x-v9-flash-1017", "name": "X V9 Flash 1017 (Max)", "evaluations": {"artificial_analysis_intelligence_index": 32.6}}),
        json!({"slug": "x-v9-pro", "name": "X V9 Pro (Max)", "evaluations": {"artificial_analysis_intelligence_index": 50}}),
    ]));
    // V4.1 Flash bleibt leer: AA kennt das Modell, nur der Snapshot hat Werte
    assert_eq!(intel(a), None);
    assert_eq!(intel(b), Some(32.6));
    // AA kennt den Snapshot gar nicht → Basis-Modell ist der beste Treffer
    assert_eq!(intel(c), Some(50.0));
}

// --- vectors_match_python -----------------------------------------------------------------------------------------

#[test]
fn vectors_match_python() {
    let v: Value = serde_json::from_str(include_str!("fixtures/w4_small_vectors.json")).expect("vectors");
    for (s, exp) in v["norm"].as_object().expect("norm") {
        assert_eq!(&aa::norm(s), exp.as_str().unwrap(), "norm({s:?})");
    }
    for (s, exp) in v["loose"].as_object().expect("loose") {
        assert_eq!(&aa::loose(s), exp.as_str().unwrap(), "loose({s:?})");
    }
    let costs = [json!({"cost_task": 1.5}), json!({}), json!({"cost_task": null})];
    for (m, exp) in costs.iter().zip(v["cost_task"].as_array().expect("cost")) {
        assert_eq!(aa::_cost_task(m), exp.as_f64(), "cost_task({m})");
    }
    // Platzhalter: Instanz-Name → Kurzname/Umgebungsvariable (Python kannte nur den festen Namen)
    let snip = "export B={BASE} A={API} S={SITE} K={KEY} E={ENV} P={ENVP} L={SLUG} {BASE}/x {{BASE}}";
    assert_eq!(
        harnesses::render_snippet(snip, "https://lr.example", "Acme Gateway"),
        "export B=https://lr.example A=https://lr.example/api/v1 S=Acme Gateway K=$ACMEGATEWAY_API_KEY \
         E=ACMEGATEWAY_API_KEY P=ACMEGATEWAY L=acmegateway https://lr.example/x {https://lr.example}"
    );
    // ohne eigene CA (LR_CA_CERT): CA-Zeilen und reine CA-Absätze fallen weg
    let ca = "export X=1\nexport NODE_EXTRA_CA_CERTS=\"$HOME/.config/{CA}\"\n\n# eigene CA für den Container\nservices:\n  a: {CA}\n\nENDE";
    assert_eq!(harnesses::render_snippet(ca, "https://lr.example", "LLM Router"), "export X=1\n\nENDE");
    let cat = harnesses::catalog("https://lr.example", "LLM Router");
    assert_eq!(cat.len() as u64, v["catalog_count"].as_u64().unwrap());
    for h in &cat {
        let txt = h.values().filter_map(Value::as_str).collect::<Vec<_>>().join(" ");
        for ph in ["{BASE}", "{API}", "{KEY}", "{SITE}", "{ENV}", "{ENVP}", "{SLUG}", "{CA}", "{CA_BUNDLE}"] {
            assert!(!txt.contains(ph), "Platzhalter {ph} in {}", h.str("id"));
        }
        assert_eq!(h.str("cert_text"), "", "Zertifikat-Hinweis ohne eigene CA in {}", h.str("id"));
    }
    assert!(cat.iter().any(|h| h.str("snippet").contains("LLMROUTER_API_KEY")));
}

// --- Harness-Daten: IDs eindeutig, Pflichtfelder (Python: test_docs_clients_page, reine Teile) ----------------------

#[test]
fn harness_catalog_is_complete() {
    let hs = harnesses::harnesses();
    assert!(hs.len() >= 40, "{} Einträge", hs.len());
    let mut ids: Vec<&str> = hs.iter().map(|h| h.str("id")).collect();
    ids.sort();
    let n = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), n, "doppelte IDs");
    let cats: Vec<String> = harnesses::cats().into_iter().map(|c| c.0).collect();
    for h in hs {
        assert!(cats.iter().any(|c| c == h.str("cat")), "cat {}", h.str("id"));
        assert!(harnesses::status_label().contains_key(h.str("status")), "status {}", h.str("id"));
    }
    for h in harnesses::catalog("https://lr.example", "https://site.example") {
        let txt = h.values().filter_map(Value::as_str).collect::<Vec<_>>().join(" ");
        assert!(!txt.contains("{BASE}") && !txt.contains("{API}") && !txt.contains("{KEY}") && !txt.contains("{SITE}"));
    }
}

// --- security-Hilfen für funds/aa: Key-Verschlüsselung round-trip ---------------------------------------------------

#[test]
fn aa_key_roundtrip_is_encrypted() {
    common::init_env();
    aa::set_key("  aa_testkey_123  ");
    assert!(aa::has_key());
    assert_eq!(aa::_key().as_deref(), Some("aa_testkey_123"));
    let stored = db::get_setting("aa_key_enc");
    assert!(!stored.contains("aa_testkey_123"));
    assert_eq!(security::decrypt(Some(&stored)), "aa_testkey_123");
    aa::set_key("");
    assert!(!aa::has_key());
}

// --- aa::fetch gegen FakeUpstream (test_artificial_analysis_scores, Teil Abruf/Zuordnung) ------------------------

static AA_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

async fn aa_models(Query(q): Query<std::collections::HashMap<String, String>>, h: HeaderMap) -> Result<Json<Value>, axum::http::StatusCode> {
    AA_CALLS.fetch_add(1, Ordering::SeqCst);
    if h.get("x-api-key").and_then(|v| v.to_str().ok()) != Some("aa_testkey_123") {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    if q.get("page").map(String::as_str) == Some("2") {
        return Ok(Json(json!({"pagination": {"page": 2, "has_more": false}, "data": [
            {"slug": "gpt-x-xhigh", "name": "GPT-X (Xhigh)", "evaluations": {"artificial_analysis_intelligence_index": 63.0}}]})));
    }
    Ok(Json(json!({"pagination": {"page": 1, "has_more": true}, "data": [
        {"slug": "claude-sonnet-4-5", "name": "Claude Sonnet 4.5 (Max, Default Fallback)", "evaluations": {"artificial_analysis_intelligence_index": 48.2, "artificial_analysis_coding_index": 51.0}},
        {"slug": "claude-sonnet-4-5-low", "name": "Claude Sonnet 4.5 (low)", "evaluations": {"artificial_analysis_intelligence_index": 40.0}},
        {"slug": "gpt-x", "name": "GPT-X (high)", "evaluations": {"artificial_analysis_intelligence_index": 61.5, "artificial_analysis_agentic_index": 55.0}},
        {"slug": "ohne-score", "evaluations": {}}]})))
}

#[tokio::test]
async fn test_artificial_analysis_scores() {
    common::init_env();
    let _g = NET.lock().await;
    let up = FakeUpstream::spawn(Router::new().route("/aa/models", get(aa_models))).await;
    let sonnet = model("anthropic/claude-sonnet-4.5", "Claude Sonnet 4.5");
    let gpt = model("openai/gpt-x", "GPT-X");
    let client = reqwest::Client::new();
    *aa::URL.lock() = format!("{}/aa/models", up.base);

    aa::set_key("falsch_falsch_x");
    let (n, err) = aa::fetch(&client).await;
    assert_eq!((n, err.as_deref()), (0, Some("Key ungültig oder ohne Zugriff (401/403)")));

    aa::set_key("aa_testkey_123");
    assert!(!db::get_setting("aa_key_enc").contains("aa_testkey_123")); // verschlüsselt
    AA_CALLS.store(0, Ordering::SeqCst);
    let (_, err) = aa::fetch(&client).await;
    assert!(err.is_none(), "{err:?}");
    let m = db::q1("SELECT * FROM models WHERE id=?", &[&sonnet]).expect("sonnet");
    assert_eq!(m.f64("aa_intel"), 48.2);            // beste Reasoning-Stufe
    assert_eq!(m.f64("aa_coding"), 51.0);
    assert_eq!(intel(gpt), Some(63.0));             // Seite 2, -xhigh
    assert_eq!(AA_CALLS.load(Ordering::SeqCst), 2); // zwei Seiten

    aa::set_key("");
    *aa::URL.lock() = "https://artificialanalysis.ai/api/v2/language/models/free".into();
}

// --- funds: Guthaben-Abfrage (OpenRouter-Fake) und 402-Sperre ohne API ----------------------------------------------

static FD: parking_lot::Mutex<(f64, f64)> = parking_lot::Mutex::new((8.0, 8.003));

async fn fd_credits() -> Json<Value> {
    let (c, u) = *FD.lock();
    Json(json!({"data": {"total_credits": c, "total_usage": u}}))
}

fn prov(name: &str, ptype: &str, base: &str, via: Option<i64>) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    let id = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,key_hint,enabled,created_at,via_id) VALUES(?,?,?,?,?,?,1,?,?)",
        &[&name, &name.to_uppercase(), &ptype, &base, &security::encrypt("sk-fd"), &"…fd", &db::now(), &via],
    );
    funds::forget(id); // wiederverwendete ID eines gelöschten Test-Anbieters darf keinen Sperrzustand erben
    id
}

fn funds_row(pid: i64) -> llmrouter::db::Row {
    db::q1("SELECT funds_ok, funds_info FROM providers WHERE id=?", &[&pid]).expect("provider")
}

/// Teil von test_empty_openrouter_hides_routes_and_comes_back: Guthaben leer/aufgeladen (Routen-/HTTP-Teil: W6).
#[tokio::test]
async fn test_empty_openrouter_hides_routes_and_comes_back() {
    common::init_env();
    let _g = NET.lock().await;
    // S4: funds akzeptiert Fake-Hosts nur mit dem Test-Schalter.
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
    let up = FakeUpstream::spawn(Router::new().route("/fd-or/api/v1/credits", get(fd_credits))).await;
    let orp = prov("fd-or", "openrouter", &format!("{}/fd-or/api/v1", up.base), None);
    let client = reqwest::Client::new();
    *FD.lock() = (8.0, 8.003);
    funds::tick(&client).await;
    let p = funds_row(orp);
    assert_eq!(p.opt_i64("funds_ok"), Some(0));
    assert!(p.str("funds_info").contains("-0.00"), "{}", p.str("funds_info"));
    *FD.lock() = (30.0, 8.003);
    funds::tick(&client).await;
    assert_eq!(funds_row(orp).opt_i64("funds_ok"), Some(1));
    // Nur die Ereignisse DIESES Anbieters: parallel laufende Tests schreiben eigene funds_*-Einträge ins Audit
    let ev: Vec<String> = db::q("SELECT action FROM audit WHERE action LIKE 'funds_%' AND detail LIKE ? ORDER BY id DESC LIMIT 2", &[&"%\"fd-or\"%"])
        .iter()
        .map(|r| r.str("action").to_string())
        .collect();
    assert_eq!(ev, ["funds_ok", "funds_empty"]);
    db::ex("DELETE FROM providers WHERE id=?", &[&orp]);
    unsafe { std::env::remove_var("LR_ALLOW_PRIVATE_FETCH") };
}

/// test_no_api_provider_402_retry_window (ohne Guthaben-API: 402 sperrt, nach RETRY_S wieder frei).
#[tokio::test]
async fn test_no_api_provider_402_retry_window() {
    common::init_env();
    let other = prov("fd-other", "openai", "https://fd-x.invalid/v1", None);
    let client = reqwest::Client::new();
    let route = db::q1("SELECT NULL AS via_id, ? AS provider_id", &[&other]).expect("row");
    funds::on_402(&client, &route);
    assert_eq!(funds_row(other).opt_i64("funds_ok"), Some(0));
    db::ex("UPDATE providers SET funds_checked=? WHERE id=?", &[&(db::now() - funds::RETRY_S - 1.0), &other]);
    funds::tick(&client).await;
    db::ex("UPDATE providers SET funds_ok=NULL WHERE id=?", &[&other]);
    assert_eq!(funds_row(other).opt_i64("funds_ok"), None); // darf wieder probieren
    db::ex("DELETE FROM providers WHERE id=?", &[&other]);
}

/// test_402_triggers_check: 402 bei OpenRouter stößt sofort eine Guthaben-Prüfung im Hintergrund an,
/// danach keine weiteren Requests gegen das leere Konto (hier: Status auf 0 gesetzt, Prüfung läuft einmal).
#[tokio::test]
async fn test_402_triggers_check() {
    common::init_env();
    let _g = NET.lock().await;
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
    let up = FakeUpstream::spawn(Router::new().route("/fd-or/api/v1/credits", get(fd_credits))).await;
    let orp = prov("fd-or402", "openrouter", &format!("{}/fd-or/api/v1", up.base), None);
    db::ex("UPDATE providers SET funds_ok=1 WHERE id=?", &[&orp]);
    *FD.lock() = (8.0, 8.5); // Konto ist inzwischen leer, Status steht noch auf ok
    let client = reqwest::Client::new();
    let route = db::q1("SELECT NULL AS via_id, ? AS provider_id", &[&orp]).expect("row");
    funds::on_402(&client, &route);
    let mut ok = None;
    for _ in 0..50 {
        ok = funds_row(orp).opt_i64("funds_ok");
        if ok == Some(0) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(ok, Some(0), "Hintergrund-Prüfung hat das Konto nicht als leer markiert");
    db::ex("DELETE FROM providers WHERE id=?", &[&orp]);
    unsafe { std::env::remove_var("LR_ALLOW_PRIVATE_FETCH") };
}

// --- or_icons: Nachladen gegen FakeUpstream (test_openrouter_icons, Teil Nachladen) ----------------------------------

const PAGE_NEU: &str = r#"<div class="overflow-hidden rounded-full dark:invert"><picture class="x"><img alt="Favicon for neuautor" src="/images/icons/Neu.svg"/></picture></div>"#;
const PAGE_BOESE: &str = r#"<div class="overflow-hidden rounded-full"><picture class="x"><img alt="Favicon for boese" src="/images/icons/Boese.svg"/></picture></div>"#;
const SVG_OK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#123"/></svg>"##;
const SVG_BAD: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="10" height="10"/></svg>"#;

async fn or_page_neu() -> axum::response::Html<&'static str> {
    axum::response::Html(PAGE_NEU)
}
async fn or_page_boese() -> axum::response::Html<&'static str> {
    axum::response::Html(PAGE_BOESE)
}
async fn or_svg_ok() -> impl axum::response::IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "image/svg+xml")], SVG_OK)
}
async fn or_svg_bad() -> impl axum::response::IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "image/svg+xml")], SVG_BAD)
}

#[tokio::test]
async fn test_openrouter_icons() {
    common::init_env();
    let _g = NET.lock().await;
    // S4: Icon-Downloads laufen über den öffentlichen Client – Fake-Server nur mit Test-Schalter.
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
    let up = FakeUpstream::spawn(
        Router::new()
            .route("/neuautor", get(or_page_neu))
            .route("/boese", get(or_page_boese))
            .route("/images/icons/Neu.svg", get(or_svg_ok))
            .route("/images/icons/Boese.svg", get(or_svg_bad)),
    )
    .await;
    *or_icons::OR_BASE.lock() = up.base.clone();
    *or_icons::PAGE_PAUSE.lock() = 0.0;
    model("neuautor/m1", "Neu");
    model("boese/m1", "Böse");
    let client = reqwest::Client::builder().no_proxy().build().expect("client");

    assert!(llmrouter::logos::logo_file(Some("neuautor"), true).is_none());
    let res = or_icons::refresh(&client).await;
    assert!(res.new >= 1, "{res:?}");
    let f = llmrouter::logos::logo_file(Some("neuautor"), true).expect("neuautor-Icon");
    assert!(f.starts_with("orx/") && llmrouter::logos::is_mono(Some(&f)));
    let bytes = std::fs::read(or_icons::dir().join(f.trim_start_matches("orx/"))).expect("Icon-Datei");
    assert_eq!(bytes, SVG_OK.as_bytes());
    // bösartiges SVG wird verworfen → Fehlschlag gemerkt, kein Icon
    assert!(llmrouter::logos::logo_file(Some("boese"), true).is_none());
    assert!(or_icons::load().get("boese").and_then(|e| e.get("miss")).is_some());
    // Fehlschlag und Erfolg werden beim zweiten Lauf nicht erneut versucht
    let res2 = or_icons::refresh(&client).await;
    assert_eq!(res2.new, 0);
    assert!(llmrouter::logos::logo_file(Some("boese"), true).is_none());

    unsafe { std::env::remove_var("LR_ALLOW_PRIVATE_FETCH") };
    *or_icons::OR_BASE.lock() = "https://openrouter.ai".into();
    *or_icons::PAGE_PAUSE.lock() = 1.0;
}


/// Vereinzelte 402 ohne Guthaben-API (Meta `billing_not_configured` mitten zwischen 200ern): erster wird einmal
/// wiederholt, Sperre gestaffelt 2 → 10 → 30 min statt sofort 30 min, Freigabe pünktlich zum Ende der Pause.
#[tokio::test]
async fn test_no_api_402_transient_and_staged() {
    common::init_env();
    let pid = prov("fd-meta", "openai", "https://fd-meta.invalid/v1", None);
    let client = reqwest::Client::new();
    let route = db::q1("SELECT NULL AS via_id, ? AS provider_id", &[&pid]).expect("row");
    // erster 402 → Wiederholung erlaubt, direkt der nächste nicht mehr
    assert!(funds::transient_402(&route));
    assert!(!funds::transient_402(&route));
    // Konten MIT Guthaben-API (OpenRouter) prüfen stattdessen das Guthaben → keine Blind-Wiederholung
    let orp = prov("fd-or-tr", "openrouter", "https://fd-or.invalid/api/v1", None);
    assert!(!funds::transient_402(&db::q1("SELECT NULL AS via_id, ? AS provider_id", &[&orp]).expect("row")));
    let t0 = db::now();
    let s1 = funds::on_402(&client, &route);
    assert_eq!(s1, funds::BLOCK_STEPS[0]);
    assert_eq!(funds_row(pid).opt_i64("funds_ok"), Some(0));
    assert!(funds_row(pid).str("funds_info").contains("Pause 2 min"), "{}", funds_row(pid).str("funds_info"));
    let until = funds::blocked_until(pid).expect("Pause");
    assert!((until - t0 - 120.0).abs() < 2.0);
    assert!(!funds::release_if_due(pid, until - 1.0), "zu früh freigegeben");
    assert!(funds::release_if_due(pid, until + 0.1));
    assert_eq!(funds_row(pid).opt_i64("funds_ok"), None);
    // erneut innerhalb des Fensters → länger
    assert_eq!(funds::on_402(&client, &route), funds::BLOCK_STEPS[1]);
    assert_eq!(funds::on_402(&client, &route), funds::RETRY_S);
    assert_eq!(funds::on_402(&client, &route), funds::RETRY_S); // gedeckelt
    let ev: Vec<String> = db::q("SELECT action FROM audit WHERE detail LIKE '%fd-meta%' ORDER BY id", &[]).iter().map(|r| r.str("action").to_string()).collect();
    assert_eq!(ev, ["funds_empty", "funds_ok", "funds_empty"]);
    db::ex("DELETE FROM providers WHERE id IN (?,?)", &[&pid, &orp]);
}
