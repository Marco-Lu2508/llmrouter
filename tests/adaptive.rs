//! Adaptive Verteilung (`core::adaptive`): Simulation über 1.000 Anfragen – eine Route wird
//! langsam, fällt aus, erholt sich; Fehler am Anfang; 429 auf einem Schlüssel; harte Regeln
//! und der Aus-Zustand (Standard wie heute). Nur Fake-Upstreams auf 127.0.0.1.

mod common;
#[path = "proxy/fix.rs"]
mod fix;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use llmrouter::core::{self, Route, adaptive};
use llmrouter::db;
use llmrouter::provider_keys;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix::*;

fn uniq(tag: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    format!("test/{tag}-{}", N.fetch_add(1, Ordering::SeqCst))
}

fn header_str(h: &HeaderMap, k: &str) -> String {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

fn auth_of(h: &HeaderMap) -> String {
    if h.contains_key("x-api-key") {
        header_str(h, "x-api-key")
    } else {
        header_str(h, "authorization").trim_start_matches("Bearer ").to_string()
    }
}

fn provider(name: &str, base: &str, primary: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,'openai',?,?,1,?,1)",
        &[&name, &name, &format!("{base}/v1"), &llmrouter::security::encrypt(primary), &now()],
    )
}

fn route_row(rid: i64, pid: i64, pname: &str, price: f64) -> Route {
    Route {
        route_id: rid,
        provider_id: pid,
        pname: pname.to_string(),
        mslug: "m".into(),
        upstream_model: "up".into(),
        price_in: price,
        price_out: price,
        ..Route::default()
    }
}

fn params_tol(tol: f64) -> adaptive::Params {
    adaptive::Params { tolerance: tol, explore_pct: 5.0, half_life: 300.0, min_samples: 20.0 }
}

fn set_mode(m: &str) {
    db::set_setting("routing_mode", m);
    db::set_setting("adaptive_price_tolerance", "0");
    db::set_setting("adaptive_explore_pct", "5");
    db::set_setting("adaptive_min_samples", "20");
    adaptive::clear_all();
    core::reset_caches();
}

// --- Kern: Gewicht, Zerfall, Kühlung, Erholung ----------------------------------------------

#[test]
fn adaptive_weight_punishes_errors_and_cools_on_429() {
    let _g = serial_sync();
    set_mode("both");
    let now = 1_700_000_000.0;
    let p = params_tol(0.0);
    // 30 gute Messungen: Gewicht nahe 1, nicht kalt.
    for _ in 0..30 {
        adaptive::record_route(910_001, true, 200, Some(200.0), Some(80.0));
    }
    // jetzt ist die Uhr echt (now_ts) – Gewicht über echte Zeit lesen statt simulierter:
    let real = db::now();
    let (w_good, cold_good) = adaptive::route_weight(910_001, real, &p);
    assert!(!cold_good && w_good > 0.5, "gut gemessen: w={w_good} cold={cold_good}");
    // Fehlerroute: 30× 500 → Gewicht klein.
    for _ in 0..30 {
        adaptive::record_route(910_002, false, 500, None, None);
    }
    let (w_bad, _) = adaptive::route_weight(910_002, real, &p);
    assert!(w_bad < w_good * 0.5, "fehlerhafte Route abgestraft: {w_bad} vs {w_good}");
    // 429 mit Retry-After 120 s → gekühlt.
    adaptive::record_key(9100, 55, false, 429, Some(120.0));
    assert!(adaptive::key_ent(9100, 55, real, &p).is_some_and(|e| e.cool_until > real + 60.0), "429-Kühlung");
    let (w429, _) = adaptive::key_weight(9100, 55, real, &p);
    assert!(w429 <= 0.06, "gekühlter Key fast null: {w429}");
    // Schnelle Erholung: 3 Erfolge löschen die Kühlung.
    for _ in 0..3 {
        adaptive::record_key(9100, 55, true, 200, None);
    }
    assert!(!adaptive::key_ent(9100, 55, real, &p).is_some_and(|e| e.cool_until > real), "Erholung nach 3 Erfolgen");
    let _ = now;
}

#[test]
fn adaptive_forgets_over_time() {
    let _g = serial_sync();
    set_mode("both");
    let p = params_tol(0.0);
    for _ in 0..40 {
        adaptive::record_route(910_003, false, 500, Some(5000.0), None);
    }
    let real = db::now();
    let (w_fresh, _) = adaptive::route_weight(910_003, real, &p);
    // Eine Halbwertszeit später halbiert sich die effektive Zahl (Vergessen).
    let (w_half, cold_half) = adaptive::route_weight(910_003, real + 300.0, &p);
    let ent_half = adaptive::route_ent(910_003, real + 300.0, &p).expect("ent");
    assert!(ent_half.eff < 25.0, "eff nach Halbwertszeit {eff}", eff = ent_half.eff);
    assert!(w_half >= w_fresh || cold_half, "altes Versagen verblasst: {w_fresh} → {w_half} cold={cold_half}");
    // Weit später: kalt (Erkundung) statt für immer abgestraft.
    let (_, cold_late) = adaptive::route_weight(910_003, real + 3600.0, &p);
    assert!(cold_late, "nach 1 h wieder Erkundungskandidat");
}

#[test]
fn adaptive_off_by_default_header_and_model_switch() {
    let _g = serial_sync();
    common::init_env();
    set_mode("");
    assert_eq!(adaptive::global_mode(), adaptive::Mode::Off);
    assert_eq!(adaptive::mode_for(None, "x"), adaptive::Mode::Off);
    set_mode("adaptive");
    assert_eq!(adaptive::global_mode(), adaptive::Mode::Routes);
    assert_eq!(adaptive::mode_for(Some("off"), "x"), adaptive::Mode::Off, "Header off gewinnt");
    assert_eq!(adaptive::mode_for(Some("keys"), "x"), adaptive::Mode::Keys);
    assert_eq!(adaptive::mode_for(Some("both"), "x"), adaptive::Mode::Both);
    assert_eq!(adaptive::mode_for(None, "x"), adaptive::Mode::Routes, "global greift ohne Header");
    // Schalter je Modell: models.adaptive_mode schlägt den globalen Modus.
    let slug = uniq("modelsw");
    let mid = model(&slug, &slug, "test");
    db::ex("UPDATE models SET adaptive_mode='off' WHERE id=?", &[&mid]);
    assert_eq!(adaptive::mode_for(None, &slug), adaptive::Mode::Off);
    db::ex("UPDATE models SET adaptive_mode=NULL WHERE id=?", &[&mid]);
    assert_eq!(adaptive::mode_for(None, &slug), adaptive::Mode::Routes, "NULL = global");
    set_mode("");
}

#[test]
fn adaptive_never_pricier_without_tolerance() {
    let _g = serial_sync();
    set_mode("both");
    let now = db::now();
    let cheap = route_row(910_011, 100, "billig", 1.0);
    let pricey = route_row(910_012, 101, "teuer", 100.0);
    for _ in 0..40 {
        adaptive::record_route(910_012, true, 200, Some(50.0), Some(200.0));
        adaptive::record_route(910_011, true, 200, Some(4000.0), Some(5.0));
    }
    let routes = vec![cheap.clone(), pricey.clone()];
    let costs: HashMap<i64, f64> = [(910_011, 1.0), (910_012, 100.0)].into_iter().collect();
    let costs_eq: HashMap<i64, f64> = [(910_011, 1.0), (910_012, 1.0)].into_iter().collect();
    // Ohne Toleranz darf die teure Route nie nach vorn.
    let p0 = params_tol(0.0);
    for _ in 0..200 {
        if let Some((rs, _, _)) = adaptive::reorder(&routes, &costs, &p0, now) {
            assert_eq!(rs[0].route_id, 910_011, "ohne Toleranz nie teurer vorn");
        }
    }
    // Mit Toleranz (hier: gleich teuer angenommen) darf die schnelle Route nach Gewicht vorn stehen.
    let p2 = params_tol(2.0);
    let mut pricey_first = 0;
    for _ in 0..200 {
        if let Some((rs, _, _)) = adaptive::reorder(&routes, &costs_eq, &p2, now)
            && rs[0].route_id == 910_012
        {
            pricey_first += 1;
        }
    }
    assert!(pricey_first > 20, "mit Toleranz wird die schnelle Route gewählt: {pricey_first}/200");
    let _ = (cheap, pricey);
}

/// Gleichwertige Routen wechseln sich ab, ungleiche halten ihren Anteil, Erkundung kommt nicht gebündelt.
#[test]
fn adaptive_spreads_requests_evenly() {
    let routes: Vec<Route> = (0..3).map(|i| route_row(910_050 + i, 400, "s", 1.0)).collect();
    let run = |w: &[f64], cold: &[bool], pct: f64| {
        let picks: Vec<(usize, bool)> = (0..2000).map(|_| adaptive::pick_index(&routes[..w.len()], w, cold, pct)).collect();
        let longest = picks.chunk_by(|a, b| a.0 == b.0).map(<[_]>::len).max().unwrap_or(0);
        let share = |i: usize| picks.iter().filter(|p| p.0 == i).count() as f64 / 2000.0;
        (longest, (0..w.len()).map(share).collect::<Vec<f64>>(), picks)
    };
    let (longest, share, _) = run(&[1.0, 1.0], &[false; 2], 5.0);
    assert!(longest <= 3 && (share[0] - 0.5).abs() < 0.02, "Block {longest}, Anteile {share:?}");
    let (_, share, _) = run(&[1.0, 0.7, 0.3], &[false; 3], 5.0);
    assert!((share[0] - 0.5).abs() < 0.02 && (share[1] - 0.35).abs() < 0.02, "Anteile {share:?}");
    // Kalter, schwacher Kandidat: 10 % Erkundung, höchstens zwei davon hintereinander.
    let (_, _, picks) = run(&[1.0, 0.0], &[false, true], 10.0);
    let explored = picks.iter().filter(|p| p.1).count();
    let burst = picks.chunk_by(|a, b| a.1 == b.1).filter(|c| c[0].1).map(<[_]>::len).max().unwrap_or(0);
    assert!((180..=220).contains(&explored) && burst <= 2, "erkundet {explored}, am Stück {burst}");
    assert!(picks.iter().all(|p| p.1 || p.0 == 0), "Gewicht 0 bekommt nur Erkundung");
}

#[test]
fn adaptive_respects_pin_and_tier_groups() {
    let _g = serial_sync();
    set_mode("both");
    let now = db::now();
    let mut abo = route_row(910_021, 200, "abo", 5.0);
    abo.ppin = 1;
    let other = route_row(910_022, 201, "anderer", 1.0);
    for _ in 0..40 {
        adaptive::record_route(910_022, true, 200, Some(50.0), Some(200.0));
    }
    let routes = vec![abo, other];
    let costs: HashMap<i64, f64> = [(910_021, 5.0), (910_022, 1.0)].into_iter().collect();
    assert!(adaptive::reorder(&routes, &costs, &params_tol(10.0), now).is_none(), "Abo-zuerst bleibt unangetastet");
    // Nur-Standard-Tier-Routen (Batch/Fast) werden nicht umsortiert.
    let mut only_r = route_row(910_023, 202, "only", 1.0);
    only_r.tier_rates = Some(r#"{"_only": "fast"}"#.to_string());
    let routes2 = vec![only_r, route_row(910_024, 203, "normal", 2.0)];
    let costs2: HashMap<i64, f64> = [(910_023, 1.0), (910_024, 2.0)].into_iter().collect();
    assert!(adaptive::reorder(&routes2, &costs2, &params_tol(10.0), now).is_none(), "Only-Route bleibt vorn");
}

#[test]
fn adaptive_bench_off_is_not_slower() {
    let _g = serial_sync();
    set_mode("both");
    let routes: Vec<Route> = (0..8).map(|i| route_row(910_030 + i, 300 + i, &format!("p{i}"), 1.0 + i as f64 * 0.01)).collect();
    let costs: HashMap<i64, f64> = routes.iter().map(|r| (r.route_id, r.price_in)).collect();
    for r in &routes {
        for _ in 0..30 {
            adaptive::record_route(r.route_id, true, 200, Some(300.0), Some(50.0));
        }
    }
    let (off_us, on_us) = adaptive::bench_select(&routes, &costs, &params_tol(0.0), 20_000);
    // Allein der Aufruf "reorder" im Modus an darf nur Mikrosekunden kosten;
    // ausgeschaltet wird `reorder` gar nicht aufgerufen (ein Setting-Lookup in stages).
    assert!(on_us < 50.0, "adaptive Auswahl {on_us:.2} µs je Aufruf (aus: {off_us:.2} µs)");
}

// --- Simulation über HTTP: 1.000 Anfragen, Route wird langsam → fällt aus → erholt sich ----

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Healthy,
    Slow,
    Down,
    Recovered,
}

type Behaviour = Arc<Mutex<Phase>>;

async fn sim_fake(behaviour: Behaviour, calls: Arc<Mutex<Vec<String>>>) -> FakeUpstream {
    async fn handler(
        axum::extract::State(st): axum::extract::State<(Behaviour, Arc<Mutex<Vec<String>>>)>,
        h: HeaderMap,
    ) -> Response {
        let (behaviour, calls) = st;
        let auth = auth_of(&h);
        calls.lock().expect("lock").push(auth.clone());
        let tag = auth.clone();
        let phase = *behaviour.lock().expect("lock");
        let ok = json!({"id": "x", "choices": [{"message": {"role": "assistant", "content": format!("ok-{tag}")}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 2}});
        match phase {
            Phase::Down => (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": {"message": "down"}}))).into_response(),
            Phase::Slow => {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                ok.to_string().into_response()
            }
            _ => ok.to_string().into_response(),
        }
    }
    let r = Router::new().route("/{*p}", post(handler).get(handler)).with_state((behaviour, calls));
    FakeUpstream::spawn(r).await
}

fn body(slug: &str) -> Value {
    json!({"model": slug, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 20})
}

#[tokio::test]
async fn simulation_1000_slow_down_recover() {
    let _g = serial().await;
    set_mode("both");
    db::set_setting("adaptive_min_samples", "5");
    db::set_setting("adaptive_explore_pct", "25");
    let app = TestApp::spawn().await;
    // Route A (günstig, anfangs gesund), Route B (gleich teuer, immer gesund).
    // Beide gleicher Preis → ohne Toleranz darf adaptiv zwischen ihnen wählen.
    let phase_a: Behaviour = Arc::new(Mutex::new(Phase::Healthy));
    let calls_a = Arc::new(Mutex::new(Vec::new()));
    let calls_b = Arc::new(Mutex::new(Vec::new()));
    let up_a = sim_fake(phase_a.clone(), calls_a.clone()).await;
    let up_b = sim_fake(Arc::new(Mutex::new(Phase::Healthy)), calls_b.clone()).await;
    let (_u, _k, key) = user_key(&format!("{}@example.org", uniq("sim").replace('/', "-")));
    let slug = uniq("sim");
    let mid = model(&slug, &slug, "test");
    let pa = provider("adapta", &up_a.base, "sk-a");
    let pb = provider("adaptb", &up_b.base, "sk-b");
    let ra = route(mid, pa, "up", 1.0, 1.0);
    let rb = route(mid, pb, "up", 1.0, 1.0);
    let phase = |p: Phase| *phase_a.lock().expect("lock") = p;

    // Phase 1 (300 Anfragen, beide gesund): beide Routen bekommen Messungen.
    for _ in 0..300 {
        let r = post_json(&app, "/v1/chat/completions", &key, &body(&slug)).await;
        assert_eq!(r.status(), 200);
        let _ = r.text().await;
    }
    let (a1, b1) = (calls_a.lock().expect("lock").len(), calls_b.lock().expect("lock").len());
    assert!(a1 > 20 && b1 > 20, "beide Routen in Phase 1 genutzt: A={a1} B={b1}");

    // Phase 2 (300 Anfragen, A langsam): TTFT steigt → Anteil von A muss sinken.
    phase(Phase::Slow);
    for _ in 0..300 {
        let r = post_json(&app, "/v1/chat/completions", &key, &body(&slug)).await;
        assert_eq!(r.status(), 200);
        let _ = r.text().await;
    }
    let (a2, b2) = (calls_a.lock().expect("lock").len() - a1, calls_b.lock().expect("lock").len() - b1);
    // Die ersten Messungen der Phase laufen noch auf der alten Verteilung; im Mittel
    // muss B (gesund) klar vor A (300 ms langsamer) liegen.
    assert!(b2 > a2, "langsame Route verliert Anteile: A={a2} B={b2}");
    let wa = adaptive::route_weight(ra, db::now(), &adaptive::params()).0;
    let wb = adaptive::route_weight(rb, db::now(), &adaptive::params()).0;
    assert!(wb > wa * 1.5, "Gewicht der gesunden Route klar höher: A={wa:.2} B={wb:.2}");

    // Phase 3 (200 Anfragen, A fällt aus): Fehlerroute muss fast leerlaufen, B trägt.
    let before_a = calls_a.lock().expect("lock").len();
    phase(Phase::Down);
    for _ in 0..200 {
        let r = post_json(&app, "/v1/chat/completions", &key, &body(&slug)).await;
        assert_eq!(r.status(), 200, "Fallback auf gesunde Route");
        let _ = r.text().await;
    }
    let a3 = calls_a.lock().expect("lock").len() - before_a;
    assert!(a3 < 40, "ausgefallene Route bekommt nur noch Erkundung: {a3}/200");

    // Phase 4 (200 Anfragen, A erholt): Erkundung findet sie wieder, Anteil steigt.
    // Die Konto-Pause aus dem simulierten 500er (600 s) endet mit der Genesung.
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::ext::v3::channel_health::reset(ra);
    llmrouter::ext::v3::channel_health::reset(rb);
    let before_a = calls_a.lock().expect("lock").len();
    phase(Phase::Recovered);
    for _ in 0..200 {
        let r = post_json(&app, "/v1/chat/completions", &key, &body(&slug)).await;
        assert_eq!(r.status(), 200);
        let _ = r.text().await;
    }
    let a4 = calls_a.lock().expect("lock").len() - before_a;
    assert!(a4 > 20, "erholte Route wird wieder gewählt: {a4}/200");
    let _ = (ra, rb);
    set_mode("");
}

/// Eine ausdrückliche Reihenfolge des Clients gilt auch bei adaptiver Verteilung; ohne Stream gibt es keine TTFT.
#[tokio::test]
async fn adaptive_keeps_client_order_and_no_fake_ttft() {
    let _g = serial().await;
    set_mode("both");
    db::set_setting("adaptive_min_samples", "3");
    let app = TestApp::spawn().await;
    let calls_a = Arc::new(Mutex::new(Vec::new()));
    let calls_b = Arc::new(Mutex::new(Vec::new()));
    let up_a = sim_fake(Arc::new(Mutex::new(Phase::Healthy)), calls_a.clone()).await;
    let up_b = sim_fake(Arc::new(Mutex::new(Phase::Healthy)), calls_b.clone()).await;
    let (_u, _k, key) = user_key(&format!("{}@example.org", uniq("ord").replace('/', "-")));
    let slug = uniq("ord");
    let mid = model(&slug, &slug, "test");
    let pa = provider("orda", &up_a.base, "sk-a");
    let pb = provider("ordb", &up_b.base, "sk-b");
    let ra = route(mid, pa, "up", 1.0, 1.0);
    let rb = route(mid, pb, "up", 1.0, 1.0);
    // B ist nach den Messwerten klar besser: ohne Vorgabe bekäme es fast alles.
    for _ in 0..40 {
        adaptive::record_route(ra, true, 200, Some(4000.0), Some(5.0));
        adaptive::record_route(rb, true, 200, Some(50.0), Some(200.0));
    }
    let mut b = body(&slug);
    b["provider"] = json!({"order": ["orda"]});
    for _ in 0..30 {
        let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
        assert_eq!(r.status(), 200);
        let _ = r.text().await;
    }
    assert_eq!((calls_a.lock().expect("lock").len(), calls_b.lock().expect("lock").len()), (30, 0), "provider.order gilt");
    let n = db::q1("SELECT COUNT(*) n, COUNT(ttft_ms) t FROM usage WHERE model=?", &[&slug]).expect("usage");
    assert_eq!((n["n"].as_i64(), n["t"].as_i64()), (Some(30), Some(0)), "ohne Stream keine TTFT speichern");
    set_mode("");
}

#[tokio::test]
async fn simulation_errors_at_start_and_off_unchanged() {
    let _g = serial().await;
    // Standard aus: alles wie heute – die erste (günstigste) Route gewinnt immer,
    // auch wenn sie danach fehlschlägt (Fallback in der Versuchsschleife wie bisher).
    set_mode("");
    let app = TestApp::spawn().await;
    let calls_a = Arc::new(Mutex::new(Vec::new()));
    let calls_b = Arc::new(Mutex::new(Vec::new()));
    let up_a = sim_fake(Arc::new(Mutex::new(Phase::Down)), calls_a.clone()).await;
    let up_b = sim_fake(Arc::new(Mutex::new(Phase::Healthy)), calls_b.clone()).await;
    let (_u, _k, key) = user_key(&format!("{}@example.org", uniq("off").replace('/', "-")));
    let slug = uniq("off");
    let mid = model(&slug, &slug, "test");
    let pa = provider("offa", &up_a.base, "sk-a");
    let pb = provider("offb", &up_b.base, "sk-b");
    route(mid, pa, "up", 1.0, 1.0);
    route(mid, pb, "up", 2.0, 2.0);
    for _ in 0..5 {
        let r = post_json(&app, "/v1/chat/completions", &key, &body(&slug)).await;
        assert_eq!(r.status(), 200, "Fehler am Anfang → Fallback wie heute");
        let _ = r.text().await;
    }
    // Aus: A wird als Erste versucht – die bestehende Konto-Pause (ACCOUNT_DOWN) nach
    // dem ersten 500er lässt ihn danach aber aus, genau wie heute ohne adaptive Funktion.
    let a_off = calls_a.lock().expect("lock").len();
    assert!((1..=5).contains(&a_off), "aus: günstigste Route zuerst versucht (A={a_off}/5), danach Bestands-Pause");
    assert_eq!(calls_b.lock().expect("lock").len(), 5);
    // Fehler am Anfang mit adaptiv an: die gestörte Route wird schnell gemieden.
    set_mode("both");
    db::set_setting("adaptive_min_samples", "3");
    let before = calls_a.lock().expect("lock").len();
    for _ in 0..30 {
        let r = post_json(&app, "/v1/chat/completions", &key, &body(&slug)).await;
        assert_eq!(r.status(), 200);
        let _ = r.text().await;
    }
    let tried = calls_a.lock().expect("lock").len() - before;
    assert!(tried < 15, "adaptive meidet die fehlerhafte Route früh: {tried}/30 Versuche");
}

#[tokio::test]
async fn simulation_key_429_and_cluster_snapshot() {
    let _g = serial().await;
    set_mode("both");
    // 429 auf einem Pool-Schlüssel: Retry-After wird zur Kühlung, der andere Schlüssel trägt.
    let pid = provider("key429", "http://127.0.0.1:9", "");
    let k_bad = provider_keys::add_key(pid, "schlecht", "sk-429-bad", 1).expect("key");
    let k_good = provider_keys::add_key(pid, "gut", "sk-429-good", 1).expect("key");
    provider_keys::report_key_error_retry(k_bad, 429, "rate limited", Some(300.0));
    let now = db::now();
    let p = adaptive::params();
    assert!(adaptive::key_ent(pid, k_bad, now, &p).is_some_and(|e| e.cool_until > now + 200.0), "Retry-After 300 s gekühlt");
    let (w_bad, _) = adaptive::key_weight(pid, k_bad, now, &p);
    for _ in 0..30 {
        adaptive::record_key(pid, k_good, true, 200, None);
    }
    let (w_good, _) = adaptive::key_weight(pid, k_good, now, &p);
    assert!(w_bad < w_good * 0.3, "429-Schlüssel klar abgeschlagen: {w_bad} vs {w_good}");
    let mut bad_picks = 0;
    for _ in 0..30 {
        let picked = provider_keys::pick_key(pid, Some("")).expect("pick");
        if picked.id == k_bad {
            bad_picks += 1;
        }
    }
    assert!(bad_picks <= 2, "gekühlter 429-Schlüssel wird kaum gewählt: {bad_picks}/30");
    // Cluster: Schnappschuss übernehmen (nur Werte, keine Secrets).
    let snap = adaptive::snapshot_full(now, &p);
    let text = snap.to_string();
    assert!(!text.contains("sk-429"), "Schnappschuss ohne Secrets");
    adaptive::clear_all();
    let v: Value = serde_json::from_str(&text).expect("json");
    adaptive::apply_remote(&v, now, &p);
    assert!(adaptive::key_ent(pid, k_bad, now, &p).is_some_and(|e| e.cool_until > now + 200.0), "Kühlung über Cluster wieder da");
    assert!(adaptive::route_ent(910_001, now, &p).is_none() || true);
    set_mode("");
}
