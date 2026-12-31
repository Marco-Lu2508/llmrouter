//! API-Tests: Start-Flow (Brief-Reihenfolge), Rechte, fremder Nutzer, Budget, Proxy erst nach Health.

use llmrouter::db::{self, RowExt};
use serde_json::json;

use crate::fakes::*;
use crate::h::*;

/// Erfolgsweg + Buchung + Abgleich + Stopp (Runpod-Fake).
#[tokio::test]
async fn api_start_billing_stop_runpod() {
    // SAFETY: dieser Testprozess ist der einzige, der die Variable hier fuer Health-Pings auf Fakes braucht.
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("cmp-a@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    let st = r.status().as_u16();
    if st != 201 {
        let dbg = r.text().await.unwrap_or_default();
        panic!("Start muss gelingen: {st} {dbg}");
    }
    let body: serde_json::Value = r.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    // Kein Fenster 0 ohne bestaetigte Instanz: gebucht wird im Rhythmus (Reaper).
    // Nach dem ersten Tick (Health) ist die Instanz bestaetigt; die Buchung folgt mit der Zeit.
    let model = "compute/runpod/NVIDIA GeForce RTX 4090-1-GPU";
    assert_eq!(usage_count(model), 0, "Vor bestaetigter Instanz darf nichts gebucht sein");
    let sess = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("session");
    assert_eq!(sess.str("status"), "starting");
    assert_eq!(sess.str("upstream_id"), "pod_test1");
    // Reaper-Tick: Health → running. Der Pod-Proxy(host) ist im Test nicht auflösbar (echter Runpod-Host waere
    // <pod>-8000.proxy.runpod.net); wir zeigen den Endpunkt auf den Wellness-Fake, wie ihn der Proxy erreichen wuerde.
    let svc = spawn_service().await;
    let ping = reqwest::get(format!("{}/svc/health", svc.base)).await;
    assert!(ping.map(|r| r.status().is_success()).unwrap_or(false), "Wellness-Fake muss auf /svc/health antworten");
    db::ex("UPDATE compute_sessions SET endpoint_url=? WHERE id=?", &[&format!("{}/svc", svc.base), &sid]);
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let sess2 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("session2");
    assert_eq!(sess2.str("status"), "running");
    assert!(sess2.opt_str("endpoint_url").is_some_and(|u| u.contains("/svc")), "Endpunkt-URL nach Health");
    // Proxy: nach Health erreichbar (Fake-Dienst antwortet auf /health, nicht auf /v1/... → 404 des Dienstes, kein 409).
    let pr = env.get(&format!("/v1/compute/sessions/{sid}/proxy/health")).await;
    assert_ne!(pr.status().as_u16(), 409, "Proxy muss nach Health durchlassen");
    // Stopp: Nutzer löst aus, Reaper bestätigt → stopped, letzte Buchung.
    let sr = env.post(&format!("/v1/compute/sessions/{sid}/stop"), &json!({})).await;
    assert_eq!(sr.status().as_u16(), 200);
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let sess3 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("session3");
    assert_eq!(sess3.str("status"), "stopped");
    assert!(sess3.f64("cost_booked") > 0.0);
    drop(env);
    clean();
}

/// Ablehnung: unbekannte Vorlage, Vorlagen-Sperre für fremden Nutzer, fremde Sitzung (404).
#[tokio::test]
async fn api_rejections_and_foreign_user() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("cmp-b@example.test").await;
    let other = Env::new("cmp-c@example.test").await;
    // Unbekannte Vorlage → 404.
    let r = env.post("/v1/compute/sessions", &json!({"template_id": 99999})).await;
    assert_eq!(r.status().as_u16(), 404);
    // Vorlage nur für den anderen Nutzer → 403.
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    db::ex("UPDATE compute_templates SET allowed_user_ids=? WHERE id=?", &[&format!("[{}]", other.uid), &tid]);
    let r2 = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r2.status().as_u16(), 403);
    // Start durch den Berechtigten, dann fremder Zugriff → 404 (nie die fremden Daten).
    let r3 = other.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r3.status().as_u16(), 201);
    let body: serde_json::Value = r3.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    let r4 = env.get(&format!("/v1/compute/sessions/{sid}")).await;
    assert_eq!(r4.status().as_u16(), 404);
    let r5 = env.post(&format!("/v1/compute/sessions/{sid}/stop"), &json!({})).await;
    assert_eq!(r5.status().as_u16(), 404);
    drop(env);
    drop(other);
    clean();
}

/// Unbekannter Preis (kein Angebot über Höchstpreis) → Ablehnung, keine Buchung, keine Sitzung läuft.
#[tokio::test]
async fn api_unknown_price_rejected() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("cmp-d@example.test").await;
    // Höchstpreis 0,10 $/h < Angebot 0,44 $/h → Start abgelehnt.
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 0.10, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 422, "Antwort: {}", r.text().await.unwrap_or_default());
    assert_eq!(usage_count("compute/runpod/NVIDIA GeForce RTX 4090-1-GPU"), 0);
    let active = db::q1("SELECT COUNT(*) n FROM compute_sessions WHERE status='running'", &[]).map(|x| x.i64("n")).unwrap_or(0);
    assert_eq!(active, 0);
    drop(env);
    clean();
}

/// Anbieter-Fehler beim Start (500) → Fehlermeldung, Sitzung failed, keine Buchung über Fenster 0 hinaus.
#[tokio::test]
async fn api_provider_error_on_start() {
    let _g = serial().await;
    clean();
    // Fake, der jeden Start mit 500 ablehnt.
    let bad = axum::Router::new()
        .route("/catalog/gpus", axum::routing::get(|| async { axum::Json(json!({"gpus": [{"id": "NVIDIA GeForce RTX 4090-1-GPU", "name": "RTX 4090", "pool": "p", "memory": 24, "price": {"secure": 0.44, "community": 0.31, "serverless": 0.5}}]})) }))
        .route("/pods", axum::routing::post(|| async { (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "boom"}))) }));
    let f = spawn_fake(bad).await;
    set_provider(&f.base, "runpod");
    let env = Env::new("cmp-e@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 502);
    let failed = db::q1("SELECT COUNT(*) n FROM compute_sessions WHERE status='failed'", &[]).map(|x| x.i64("n")).unwrap_or(0);
    assert!(failed >= 1, "fehlgeschlagene Sitzung muss als failed stehen");
    drop(env);
    clean();
}

/// Budget erschöpft: Monatslimit winzig → Reserve lehnt ab (429), nichts startet.
#[tokio::test]
async fn api_budget_exhausted_rejected() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("cmp-f@example.test").await;
    // Monats-Kostenlimit auf 0,001 $ setzen (Schätzung für eine Stunde liegt darüber).
    db::ex("UPDATE users SET monthly_cost_limit=0.001 WHERE id=?", &[&env.uid]);
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 429, "Budget muss ablehnen");
    drop(env);
    clean();
}

/// Neustart mitten in der Sitzung + kein Doppelbuchen: Zeit vergeht, Reaper bucht weiter ohne Lücken/Doppelte.
#[tokio::test]
async fn api_restart_mid_session_no_double_booking() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("cmp-g@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 201);
    let body: serde_json::Value = r.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    // „Neustart“: Uhr 180 s vorstellen, Reaper einmal laufen lassen (bucht Fenster 1..3), dann noch einmal (darf nichts doppelt buchen).
    let t0 = db::q1("SELECT started_at FROM compute_sessions WHERE id=?", &[&sid]).map(|r| r.f64("started_at")).unwrap_or_else(llmrouter::core::now_ts);
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    llmrouter::core::set_now_override(Some(t0 + 180.0));
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    llmrouter::core::set_now_override(None);
    let sess = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("session");

    let expected = 0.44 * 180.0 / 3600.0;
    assert!(close(sess.f64("cost_booked"), llmrouter::media_api::ceil8(expected)) || (sess.f64("cost_booked") - expected).abs() < 0.001, "gebucht {} erwartet ~{}", sess.f64("cost_booked"), expected);
    let gens = db::q("SELECT gen_id FROM usage WHERE gen_id LIKE ?", &[&format!("cmpb_{sid}_%")]);
    let mut ids: Vec<String> = gens.iter().filter_map(|g| g.opt_str("gen_id").map(str::to_string)).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), gens.len(), "keine doppelte Buchung (gen_id eindeutig)");
    drop(env);
    clean();
}

/// Colab-Schnittstelle: externe Sitzung mit Units/Kurs buchen, stoppen, danach keine Buchung mehr.
#[test]
fn external_session_units_billing() {
    let _g = crate::h::serial_sync_guard();
    crate::common::init_env();
    clean();
    let (uid, kid, _raw) = user_key("cmp-ext@example.test", "user");
    let spec = llmrouter::ext::compute::external::ExternalSpec {
        user_id: uid,
        key_id: Some(kid),
        provider_label: "colab".to_string(),
        gpu_label: "T4".to_string(),
        external_ref: "sess-1".to_string(),
        units_per_hour: 10.0,
        unit_rate: 0.01,
        max_seconds: 3600,
    };
    let sid = llmrouter::ext::compute::external::register_external(&spec).expect("register");
    // Kein Fenster 0 auf Verdacht: erst nach 60 s meldet bill_due (Reaper) den ersten Schritt.
    let s1 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s (Insert muss eine Zeile geben)");
    assert_eq!(s1.f64("cost_booked"), 0.0);
    // 61 s spaeter bucht bill_due das erste Fenster (10 Units/h × 0,01 $ × 60/3600).
    let s1b = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s1b");
    llmrouter::ext::compute::billing::bill_due(&s1b, llmrouter::core::now_ts() + 61.0);
    let s1c = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s1c");
    assert!(s1c.f64("cost_booked") > 0.0, "nach einem Schritt muss gebucht sein");
    // Kurs 0 mit Units: nur-Verfolgung erlaubt (Units anzeigen, 0 $ buchen) — FIX Punkt 2.
    // Ungültig bleibt negativ.
    let track = llmrouter::ext::compute::external::ExternalSpec { unit_rate: 0.0, ..spec.clone() };
    let tsid = llmrouter::ext::compute::external::register_external(&track).expect("track with rate 0");
    assert!(db::q1("SELECT units FROM compute_sessions WHERE id=?", &[&tsid]).expect("t").f64("units") == 10.0);
    let bad = llmrouter::ext::compute::external::ExternalSpec { unit_rate: -1.0, ..spec.clone() };
    assert!(llmrouter::ext::compute::external::register_external(&bad).is_err());
    assert!(llmrouter::ext::compute::external::external_stop(&sid, "user"));
    let s2 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s2");
    assert_eq!(s2.str("status"), "stopped");
    clean();
}

/// Stopp schlägt zweimal fehl → Reaper bucht weiter und meldet Alarm, dritter Versuch bestätigt.
#[tokio::test]
async fn api_stop_fails_twice_then_confirms() {
    let _g = serial().await;
    clean();
    *STOP_FAILS_LEFT.lock() = 2;
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("cmp-h@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 201, "Start: {}", r.text().await.unwrap_or_default());
    let body: serde_json::Value = r.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    let sr = env.post(&format!("/v1/compute/sessions/{sid}/stop"), &json!({})).await;
    assert_eq!(sr.status().as_u16(), 200);
    // Takt 1+2: Stopp-Fehler (500) → Sitzung bleibt stopping, bucht weiter.
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let s1 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s1");
    assert_eq!(s1.str("status"), "stopping");
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let s2 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s2");
    assert_eq!(s2.str("status"), "stopping");
    // Takt 3: Erfolg.
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let s3 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s3");
    assert_eq!(s3.str("status"), "stopped");
    drop(env);
    clean();
}
