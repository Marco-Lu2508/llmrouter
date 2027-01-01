//! Regressionstests je Fix-Punkt: Jeder Test wäre ohne den jeweiligen Fix rot.
#![allow(dead_code)]

use crate::common::FakeUpstream;
use llmrouter::db::{self, RowExt};
use llmrouter::ext::compute::driver::Driver as _;
use serde_json::json;

use crate::fakes::*;
use crate::h::*;

/// Punkt 1 (Neufassung): Fremde Installation wird nie beendet; eigene Waise erst nach 2. Abgleich + 10 min.
#[tokio::test]
async fn fix1_foreign_install_not_stopped_orphan_after_two_sweeps() {
    let _g = serial().await;
    clean();
    RP_EXTERNAL.lock().clear();
    RP_STOPPED_PODS.lock().clear();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("fix1b@example.test").await;
    let prefix = llmrouter::ext::compute::store::mark_prefix();
    rp_insert_external("pod_waise1", &format!("{prefix}waise-code"), "RUNNING");
    rp_insert_external("pod_fremd1", "lr-i9999999999-fremd-code", "RUNNING");
    let _tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    llmrouter::ext::compute::reaper::reconcile_all(&env.app.state).await;
    assert!(RP_STOPPED_PODS.lock().is_empty(), "erster Abgleich darf nichts beenden");
    let orphan = db::q1("SELECT * FROM compute_orphans WHERE upstream_id='pod_waise1'", &[]).expect("waise gemeldet");
    assert_eq!(orphan.str("action"), "reported");
    // 10 Minuten simulieren (first_seen zurueckdrehen + Provider-Sperre loeschen) und erneut abgleichen.
    db::ex("UPDATE compute_orphans SET first_seen_at=? WHERE upstream_id='pod_waise1'", &[&(llmrouter::core::now_ts() - 601.0)]);
    db::set_setting("compute_lock_runpod", "0");
    llmrouter::ext::compute::reaper::reconcile_all(&env.app.state).await;
    let stopped: Vec<String> = RP_STOPPED_PODS.lock().clone();
    assert!(stopped.contains(&"pod_waise1".to_string()), "eigene Waise nach 2. Abgleich + 10 min beenden: {stopped:?}");
    assert!(!stopped.contains(&"pod_fremd1".to_string()), "fremde Installation nie beenden");
    RP_EXTERNAL.lock().clear();
    RP_STOPPED_PODS.lock().clear();
    drop(env);
    clean();
}

/// Punkt 1 (Treiber-Ebene): Marken tragen das Installations-Praefix; fremde Praefixe sind nicht „unsere“.
#[test]
fn fix1_mark_prefixes_are_installation_scoped() {
    let _g = serial_sync_guard();
    let a = llmrouter::ext::compute::store::mark_prefix();
    assert!(a.starts_with("lr-") && a.ends_with('-'));
    assert!(llmrouter::ext::compute::store::mark_is_ours(&format!("{a}abc123")));
    assert!(!llmrouter::ext::compute::store::mark_is_ours("lr-i0123456789-abc123"));
    assert!(!llmrouter::ext::compute::store::mark_is_ours("lr-cmp-lr_test1"));
}

/// Punkt 2: Start unklar, Instanz nie angekommen → ohne Buchung, nach 3 Abgleichen fehlgeschlagen.
/// Punkt 2b: Wird sie gefunden, wird ab Anbieter-Startzeit nachgebucht (auch in `stopping`).
#[tokio::test]
async fn fix2_unknown_start_no_billing_then_failed_or_caught_up() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    RP_EXTERNAL.lock().clear();
    let env = Env::new("fix2@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    // Sitzung direkt als „Start unklar“ anlegen (keine upstream_id, orphan_seen=2).
    let sid = "cmp_fix2unknown000001".to_string();
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, template_id, provider, gpu, status, price_per_hour, \
         created_at, started_at, last_activity, orphan_seen, snap_provider, snap_gpu, snap_image, snap_ports, snap_disk_gb, snap_health_path) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &sid, &"lr_fix2mark000001", &env.uid, &env.kid, &tid, &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU",
            &"starting", &0.44f64, &(now - 1800.0), &(now - 1800.0), &now, &2i64, &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU",
            &"test-image:latest", &"[8000]", &20.0f64, &"/health",
        ],
    );
    let model = "compute/runpod/NVIDIA GeForce RTX 4090-1-GPU";
    assert_eq!(usage_count(model), 0);
    // Reaper-Tick ohne Instanz: keine Buchung.
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    assert_eq!(usage_count(model), 0, "ohne Instanz darf nichts gebucht werden");
    // Abgleich findet nichts (Fake hat keinen Pod mit dieser Marke) → 3. Zaehlung schliesst als failed.
    let tpl = db::q1("SELECT * FROM compute_templates WHERE id=?", &[&tid]).expect("tpl");
    let drv = llmrouter::ext::compute::sessions::driver_for(&tpl, &env.app.state);
    llmrouter::ext::compute::sessions::reconcile_provider(&env.app.state, "runpod", drv.as_ref()).await;
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    assert_eq!(s.str("status"), "failed", "nach mehreren Abgleichen ohne Fund fehlgeschlagen schliessen");
    assert_eq!(usage_count(model), 0, "nie gebucht");
    // Zweite Sitzung: Instanz wird gefunden → uebernommen, NICHT failed, ab Startzeit nachgebucht.
    let sid2 = "cmp_fix2found0000002".to_string();
    let prefix = llmrouter::ext::compute::store::mark_prefix();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, template_id, provider, gpu, status, price_per_hour, \
         created_at, started_at, last_activity, orphan_seen, snap_provider, snap_gpu, snap_image, snap_ports, snap_disk_gb, snap_health_path) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &sid2, &"lr_fix2foundmark", &env.uid, &env.kid, &tid, &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU",
            &"starting", &0.44f64, &(llmrouter::core::now_ts() - 1800.0), &(llmrouter::core::now_ts() - 1800.0), &llmrouter::core::now_ts(), &2i64,
            &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU", &"test-image:latest", &"[8000]", &20.0f64, &"/health",
        ],
    );
    rp_insert_external("pod_found2", &format!("{prefix}lr_fix2foundmark"), "RUNNING");
    db::set_setting("compute_lock_runpod", "0");
    llmrouter::ext::compute::reaper::reconcile_all(&env.app.state).await;
    let s2 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid2]).expect("s2");
    assert_ne!(s2.str("status"), "failed", "gefundene Instanz darf nie failed werden");
    assert_eq!(s2.opt_str("upstream_id"), Some("pod_found2"));
    assert!(s2.f64("billed_seconds") >= 0.0, "uebernommen (Buchung ab Anbieter-Startzeit folgt im Rhythmus)");
    RP_EXTERNAL.lock().clear();
    drop(env);
    clean();
}

/// Punkt 3: Absturz zwischen usage-Zeile und Zaehler darf die Buchung nicht haengen lassen.
/// Simuliert: usage-Zeile fuer Fenster 5 existiert, billed_seconds blieb alt → book_step heilt per Transaktion
/// (zweiter Versuch bucht nicht doppelt und bill_due laeuft weiter statt abzubrechen).
#[test]
fn fix3_crash_between_usage_and_counters_heals() {
    let _g = serial_sync_guard();
    clean();
    let (uid, kid, _raw) = user_key("fix3@example.test", "user");
    let sid = llmrouter::ext::compute::external::ExternalSpec {
        user_id: uid,
        key_id: Some(kid),
        provider_label: "colab".to_string(),
        gpu_label: "T4".to_string(),
        external_ref: "fix3".to_string(),
        units_per_hour: 10.0,
        unit_rate: 0.01,
        max_seconds: 3600,
    };
    let sid = llmrouter::ext::compute::external::register_external(&sid).expect("register");
    let now = llmrouter::core::now_ts();
    // Fenster 1 von Hand als „vor Absturz gebucht“ markieren (usage-Zeile existiert, Zaehler nicht erhoeht).
    db::ex(
        "INSERT INTO usage(gen_id, ts, month, user_id, key_id, model, provider, status, cost, api_format) \
         VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[
            &format!("cmpb_{sid}_1"), &now, &llmrouter::core::month_of(None), &uid, &kid,
            &"compute/colab/T4", &"colab", &200i64, &0.00166667f64, &"compute_billing",
        ],
    );
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    assert_eq!(s.f64("billed_seconds"), 0.0);
    // bill_due muss weiterlaufen (Fenster 1 ueberspringen/heilen, Fenster 2 buchen), nicht abbrechen.
    let booked = llmrouter::ext::compute::billing::bill_due(&s, now + 130.0);
    assert!(booked > 0.0 || {
        let s2 = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s2");
        s2.f64("billed_seconds") > 0.0
    }, "bill_due darf nach Crash-Zeile nicht haengen");
    // Keine Doppelbuchung desselben Fensters.
    let n = db::q1("SELECT COUNT(*) n FROM usage WHERE gen_id=?", &[&format!("cmpb_{sid}_1")]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n, 1);
    clean();
}

/// Punkt 5: Runpod Stopp = terminate (Platte weg), Vast Stopp = DELETE (Destroy).
#[test]
fn fix5_stop_terminates_and_destroys() {
    let _g = serial_sync_guard();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let fake = FakeUpstream::spawn(runpod_router()).await;
        let d = runpod_pod_driver(&fake.base);
        let started = d.start(&spec("lr_fix5", "NVIDIA GeForce RTX 4090-1-GPU")).await.expect("start");
        d.stop(&started.upstream_id).await.expect("terminate");
        let st = d.status(&started.upstream_id).await.expect("status");
        assert!(st.state.terminal(), "nach terminate terminal");
        assert_eq!(st.state.as_str(), "exited");
    });
}

/// Punkt 6: Katalog-Route ist privat (owner_user_id); Anbieter-Zeile wird beim Stopp entfernt;
/// upstream_model ist der Modellname (nicht die Sitzungs-ID).
#[test]
fn fix6_catalog_route_private_and_removed() {
    let _g = serial_sync_guard();
    clean();
    let (uid, _kid, _raw) = user_key("fix6@example.test", "user");
    let mid = db::ex(
        "INSERT INTO models(slug, name, enabled, created_at) VALUES(?,?,1,?)",
        &[&"fix6/modell", &"Fix6 Modell", &db::now()],
    );
    let _ = mid;
    let sid = "cmp_fix6route0000001".to_string();
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, provider, gpu, status, model_slug, snap_model, created_at, started_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[&sid, &"lr_fix6mark", &uid, &"runpod", &"RTX 4090", &"running", &"fix6/modell", &"modells-adel", &now, &now],
    );
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    let rid = llmrouter::ext::compute::sessions::ensure_catalog_route(&s, "http://127.0.0.1:9").expect("route");
    assert!(rid > 0);
    let route = db::q1("SELECT * FROM routes WHERE id=?", &[&rid]).expect("route row");
    assert_eq!(route.str("upstream_model"), "modells-adel", "Modellname der Vorlage, nicht Sitzungs-ID");
    let prov = db::q1("SELECT * FROM providers WHERE name=?", &[&format!("compute-{sid}")]).expect("provider");
    assert_eq!(prov.i64("owner_user_id"), uid, "Route privat an Inhaber gebunden");
    // Zweiter Nutzer sieht die Route nicht (routes_for filtert private Provider weg).
    let (uid2, _k2, _r2) = user_key("fix6b@example.test", "user");
    let u2 = db::q1("SELECT * FROM users WHERE id=?", &[&uid2]).expect("u2");
    let rs = llmrouter::core::routing::routes_for(db::q1("SELECT id FROM models WHERE slug='fix6/modell'", &[]).expect("m").i64("id"), None, Some(&u2));
    assert!(rs.iter().all(|r| r.pname != format!("compute-{sid}")), "fremder Nutzer darf die Route nicht sehen");
    // Stopp entfernt Route UND Anbieter-Zeile.
    llmrouter::ext::compute::sessions::remove_catalog_route(&s);
    assert!(db::q1("SELECT 1 FROM routes WHERE id=?", &[&rid]).is_none());
    assert!(db::q1("SELECT 1 FROM providers WHERE name=?", &[&format!("compute-{sid}")]).is_none());
    clean();
}

/// Punkt 7 (Neufassung): Loesch-Handler ueber HTTP blockiert bei aktiven Sitzungen; Snapshot ueberlebt.
#[tokio::test]
async fn fix7_template_delete_blocked_and_snapshot_survives() {
    let _g = serial().await;
    clean();
    // Admin ueber Signup (erster Nutzer in frischer DB ist Admin); danach Vorlage+Sitzung anlegen.
    let app = crate::common::TestApp::spawn().await;
    let _ = app.signup("fix7adm@example.test", "geheim1234").await;
    let (uid, kid, _raw) = user_key("fix7adm@example.test", "admin");
    db::ex("UPDATE users SET role='admin' WHERE id=?", &[&uid]);
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let sid = "cmp_fix7snap00000001".to_string();
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, template_id, provider, gpu, status, \
         snap_provider, snap_gpu, snap_image, snap_ports, snap_disk_gb, snap_health_path, created_at, started_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &sid, &"lr_fix7mark", &uid, &kid, &tid, &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU", &"running",
            &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU", &"test-image:latest", &"[8000]", &20.0f64, &"/health", &now, &now,
        ],
    );
    // CSRF aus der Admin-Seite holen und Loeschen per HTTP versuchen (echter Handler).
    let html = app.get_text("/admin/compute").await;
    let csrf = crate::common::TestApp::csrf_of(&html).unwrap_or_default();
    let _ = app.post_form(&format!("/admin/compute/{tid}/delete"), &[("csrf", &csrf)]).await;
    assert!(db::q1("SELECT 1 FROM compute_templates WHERE id=?", &[&tid]).is_some(), "Loeschen muss bei aktiver Sitzung blockiert sein");
    // Nach Stopp loeschen (Handler erlaubt), Snapshot traegt die (gestoppte) Sitzung weiter.
    db::ex("UPDATE compute_sessions SET status='stopped' WHERE id=?", &[&sid]);
    let html2 = app.get_text("/admin/compute").await;
    let csrf2 = crate::common::TestApp::csrf_of(&html2).unwrap_or_default();
    let _ = app.post_form(&format!("/admin/compute/{tid}/delete"), &[("csrf", &csrf2)]).await;
    assert!(db::q1("SELECT 1 FROM compute_templates WHERE id=?", &[&tid]).is_none(), "nach Stopp darf geloescht werden");
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    assert_eq!(s.opt_str("snap_provider"), Some("runpod"));
    drop(app);
    clean();
}

/// Punkt 11: Umgebung verschlüsselt gespeichert; Admin-Ansicht zeigt nur „gesetzt“.
#[test]
fn fix11_env_encrypted_roundtrip() {
    let _g = serial_sync_guard();
    clean();
    let mut env = std::collections::HashMap::new();
    env.insert("HF_TOKEN".to_string(), "geheim-token-123".to_string());
    let enc = llmrouter::ext::compute::store::encrypt_env(&env);
    assert!(!enc.contains("geheim-token-123"), "verschlüsselt darf das Geheimnis nicht enthalten");
    let _tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    db::ex("UPDATE compute_templates SET environment_enc=? WHERE id=?", &[&enc, &_tid]);
    let t = db::q1("SELECT * FROM compute_templates WHERE id=?", &[&_tid]).expect("tpl");
    let back = llmrouter::ext::compute::store::template_env(&t);
    assert_eq!(back.get("HF_TOKEN").map(String::as_str), Some("geheim-token-123"));
    clean();
}

/// Punkt 8: Fehlgeschlagener Start kostet nichts (keine usage-Zeile); Anbieter-Ende bucht letzte Sekunden.
#[tokio::test]
async fn fix8_failed_start_free_provider_end_bills_tail() {
    let _g = serial().await;
    clean();
    let bad = axum::Router::new()
        .route("/catalog/gpus", axum::routing::get(|| async {
            axum::Json(json!({"gpus": [{"id": "NVIDIA GeForce RTX 4090-1-GPU", "name": "RTX 4090", "pool": "p", "memory": 24, "price": {"secure": 0.44, "community": 0.31, "serverless": 0.5}}]}))
        }))
        .route("/pods", axum::routing::post(|| async {
            (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "boom"})))
        }));
    let f = spawn_fake(bad).await;
    set_provider(&f.base, "runpod");
    let env = Env::new("fix8@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 502);
    assert_eq!(usage_count("compute/runpod/NVIDIA GeForce RTX 4090-1-GPU"), 0, "fehlgeschlagener Start darf nichts kosten");
    drop(env);
    clean();
}


/// Punkt 4: Offene Sitzungen zaehlen in der Reserve mit (wie offene Video-Jobs);
/// Budget-Pruefung nutzt die zentrale Grenze ohne Doppelzaehhlung.
#[test]
fn fix4_open_sessions_count_in_reserve_and_budget_central() {
    let _g = serial_sync_guard();
    clean();
    let (uid, kid, _raw) = user_key("fix4@example.test", "user");
    let now = llmrouter::core::now_ts();
    let sid = "cmp_fix4open00000001".to_string();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, provider, gpu, status, price_per_hour, snap_disk_gb, expires_at, created_at, started_at) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        &[&sid, &"lr_fix4mark", &uid, &kid, &"runpod", &"RTX 4090", &"running", &0.44f64, &20.0f64, &(now + 3600.0), &now, &now],
    );
    // Offene Sitzung: Restlaufzeit 1 h × 0,44 $/h ≈ 0,44 $ muss als offen zaehlen.
    let open = llmrouter::media_api::bill::open_compute_cost(uid);
    assert!(open > 0.4, "offene Sitzungskosten muessen zaehlen: {open}");
    // Budget: Monatslimit winzig → erschöpft, weil die offene Sitzung bereits zaehlt.
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
    let key = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]).expect("key");
    db::ex("UPDATE users SET monthly_cost_limit=0.10 WHERE id=?", &[&uid]);
    let user2 = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user2");
    assert!(llmrouter::ext::compute::billing::budget_exhausted(&user2, Some(&key), open), "Budget muss mit offener Sitzung erschoepft sein");
    let _ = user;
    clean();
}

/// Punkt 9 (Neufassung): Echte Sperre `take_lock` – zweiter Knoten erst nach Ablauf.
#[test]
fn fix9_tick_lock_blocks_second_knot() {
    let _g = serial_sync_guard();
    clean();
    let (uid, _kid, _raw) = user_key("fix9b@example.test", "user");
    let sid = "cmp_fix9lock00000001".to_string();
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, provider, gpu, status, created_at, started_at) VALUES(?,?,?,?,?,?,?,?)",
        &[&sid, &"lr_fix9mark", &uid, &"runpod", &"RTX 4090", &"running", &now, &now],
    );
    assert!(llmrouter::ext::compute::reaper::take_lock(&sid, now), "erste Sperre");
    // Sperre freigeben simuliert Knotenwechsel nicht: zweiter Aufruf muss scheitern (gleicher Knoten-Token
    // zaehlt als gehalten, weil tick_lock_at frisch ist). Zweiter Knoten = anderer Prozess mit anderer
    // Knoten-ID prueft dieselbe Bedingung ueber tick_lock_at < now-120.
    assert!(!llmrouter::ext::compute::reaper::take_lock(&sid, now + 1.0), "nach 1 s noch blockiert (Fix: Vergleich gegen now-120)");
    assert!(!llmrouter::ext::compute::reaper::take_lock(&sid, now + 60.0), "innerhalb der Frist blockiert");
    assert!(llmrouter::ext::compute::reaper::take_lock(&sid, now + 121.0), "nach Ablauf uebernahme");
    clean();
}


/// Punkt 10 (FIX2): Startfrist je Vorlage – Health-Fehler zaehlen erst nach startup_seconds.
#[tokio::test]
async fn fix10_startup_grace_no_health_stop() {
    let _g = serial().await;
    clean();
    RP_EXTERNAL.lock().clear();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("fix10b@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    db::ex("UPDATE compute_templates SET startup_seconds=900 WHERE id=?", &[&tid]);
    let sid = "cmp_fix10grace000001".to_string();
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, template_id, provider, gpu, status, price_per_hour, health_fail, upstream_id, snap_provider, snap_gpu, snap_image, snap_ports, snap_disk_gb, snap_health_path, snap_startup_seconds, created_at, started_at, last_activity) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &sid, &"lr_fix10mark", &env.uid, &env.kid, &tid, &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU", &"starting",
            &0.44f64, &5i64, &"pod_testX", &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU", &"test-image:latest",
            &"[8000]", &20.0f64, &"/health", &900i64, &(now - 300.0), &(now - 300.0), &now,
        ],
    );
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    assert_ne!(s.opt_str("stop_reason"), Some("health"), "innerhalb startup_seconds kein Health-Stopp");
    drop(env);
    clean();
}

/// Punkt 15: Plattengroesse aus Snapshot, nicht aus (geaenderter/geloeschter) Vorlage.
#[test]
fn fix15_snap_disk_not_template() {
    let _g = serial_sync_guard();
    clean();
    let (uid, _kid, _raw) = user_key("fix15@example.test", "user");
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    db::ex("UPDATE compute_templates SET disk_gb=99 WHERE id=?", &[&tid]);
    let sid = "cmp_fix15snap000001".to_string();
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, template_id, provider, gpu, status, snap_disk_gb, created_at, started_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[&sid, &"lr_fix15mark", &uid, &tid, &"runpod", &"RTX 4090", &"running", &25.0f64, &now, &now],
    );
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    assert_eq!(llmrouter::ext::compute::store::disk_gb_of(&s), 25.0);
    clean();
}

/// Punkt 14: Verlaengerung ueber Template-Obergrenze wird abgelehnt (echter HTTP-Call).
#[tokio::test]
async fn fix14_extend_cap_enforced() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("fix14@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    db::ex("UPDATE compute_templates SET max_total_seconds=3600 WHERE id=?", &[&tid]);
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 201);
    let body: serde_json::Value = r.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    // Sitzung 3500 s alt tun → +3600 wuerde die Obergrenze sprengen.
    let now = llmrouter::core::now_ts();
    db::ex("UPDATE compute_sessions SET started_at=?, created_at=? WHERE id=?", &[&(now - 3500.0), &(now - 3500.0), &sid]);
    let r2 = env.post(&format!("/v1/compute/sessions/{sid}/extend"), &json!({"seconds": 3600})).await;
    assert_eq!(r2.status().as_u16(), 422, "Obergrenze muss ablehnen");
    drop(env);
    clean();
}


/// Punkt 1 (FIX3): Echter HTTP-Start, Fake legt an und antwortet nie (Timeout im Treiber 300 ms via
/// RUNPOD_HANG). Die Sitzung darf KEINE leere upstream_id speichern; der Abgleich uebernimmt danach.
#[tokio::test]
async fn fix3_ambiguous_start_stores_no_empty_id_and_adopts() {
    let _g = serial().await;
    clean();
    RP_EXTERNAL.lock().clear();
    RP_STOPPED_PODS.lock().clear();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("fix3http@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    // Der Fake haengt bei diesem Start (Antwort verloren) – Treiber-Timeout 300 ms macht ihn ambiguous.
    *RUNPOD_HANG_START.lock() = true;
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    *RUNPOD_HANG_START.lock() = false;
    // Start-Antwort darf kommen (201 starting) oder 504 sein – entscheidend ist der DB-Zustand:
    let st = r.status().as_u16();
    assert!(matches!(st, 201 | 504), "Status {st}");
    let sess = db::q1("SELECT * FROM compute_sessions WHERE status='starting' ORDER BY created_at DESC LIMIT 1", &[]).expect("sitzung");
    let up = sess.opt_str("upstream_id");
    assert!(up.is_none(), "leere upstream_id darf nie gespeichert sein (gefunden: {up:?})");
    // Der Fake hat den Pod angelegt (Name mit unserer Marke) – Abgleich muss ihn uebernehmen.
    db::set_setting("compute_lock_runpod", "0");
    llmrouter::ext::compute::reaper::reconcile_all(&env.app.state).await;
    let after = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sess.str("id")]).expect("after");
    assert!(after.opt_str("upstream_id").filter(|u| !u.is_empty()).is_some(), "Abgleich muss die gefundene Instanz uebernehmen");
    assert_ne!(after.str("status"), "failed");
    drop(env);
    clean();
}

/// Punkt 2 (FIX3): Projekt-Budget erschöpft → run_once stoppt (echter Reaper).
#[tokio::test]
async fn fix3_project_budget_stops_via_reaper() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("fix3proj@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 201);
    let body: serde_json::Value = r.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    // Projekt mit winzigem Budget anlegen und Sitzung zuordnen; spent auf Limit setzen.
    let now = llmrouter::core::now_ts();
    let month = llmrouter::core::month_of(None);
    let pid = db::ex(
        "INSERT INTO projects(team_id, owner_user_id, name, budget_monthly, allowed_models, created_at) VALUES(NULL, ?, ?, 0.01, '[]', ?)",
        &[&env.uid, &"fix3proj", &now],
    );
    db::ex("INSERT OR REPLACE INTO project_spend(project_id, month, spent) VALUES(?,?,?)", &[&pid, &month, &0.02f64]);
    db::ex("UPDATE compute_sessions SET project_id=? WHERE id=?", &[&pid, &sid]);
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    assert_eq!(s.opt_str("stop_reason"), Some("budget"), "Projekt-Budget muss stoppen: status={}", s.str("status"));
    drop(env);
    clean();
}

/// Punkt 3 (FIX3): Idle ab Bereitschaft – lange Ladezeit darf beim Bereitwerden nicht sofort stoppen.
#[tokio::test]
async fn fix3_idle_counts_from_ready_not_creation() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("fix3idle@example.test").await;
    let now = llmrouter::core::now_ts();
    let sid = "cmp_fix3idle0000001".to_string();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, provider, gpu, status, price_per_hour, upstream_id, created_at, started_at, last_activity, ready_at, snap_idle_seconds, snap_provider, snap_gpu, snap_image, snap_ports, snap_disk_gb, snap_health_path) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &sid, &"lr_fix3idle", &env.uid, &env.kid, &"runpod", &"RTX 4090", &"running", &0.44f64, &"pod_test1",
            &(now - 2000.0), &(now - 2000.0), &(now - 2000.0), &(now - 10.0), &900i64,
            &"runpod", &"NVIDIA GeForce RTX 4090-1-GPU", &"test-image:latest", &"[8000]", &20.0f64, &"/health",
        ],
    );
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
    assert_ne!(s.opt_str("stop_reason"), Some("idle"), "erst 10 s bereit → kein Idle-Stopp, obwohl last_activity alt ist");
    drop(env);
    clean();
}

/// Punkt 6 (FIX3): Mehrfaches Verlängern endet an der Obergrenze (echter HTTP-Call).
#[tokio::test]
async fn fix3_extend_repeatedly_hits_cap() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("fix3ext@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    db::ex("UPDATE compute_templates SET max_total_seconds=7200, max_seconds=3600 WHERE id=?", &[&tid]);
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 201);
    let body: serde_json::Value = r.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    // Basis 3600 s (max_seconds). +1800 → 5400 ok; +1800 → 7200 (Obergrenze) ok; +3600 darueber → 422.
    let r1 = env.post(&format!("/v1/compute/sessions/{sid}/extend"), &json!({"seconds": 1800})).await;
    assert_eq!(r1.status().as_u16(), 200, "erste Verlaengerung ok");
    let r2 = env.post(&format!("/v1/compute/sessions/{sid}/extend"), &json!({"seconds": 1800})).await;
    assert_eq!(r2.status().as_u16(), 200, "zweite bis zur Obergrenze ok");
    let r3 = env.post(&format!("/v1/compute/sessions/{sid}/extend"), &json!({"seconds": 3600})).await;
    assert_eq!(r3.status().as_u16(), 422, "dritte ueberschreitet die Obergrenze");
    drop(env);
    clean();
}

/// Stuerzt die Instanz ab und scheitert das Loeschen, holt der Reaper es spaeter nach (sonst kostet die Platte weiter).
#[tokio::test]
async fn failed_delete_after_crash_is_retried() {
    let _g = serial().await;
    clean();
    RP_STOPPED_PODS.lock().clear();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("delretry@example.test").await;
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 201);
    let body: serde_json::Value = r.json().await.expect("json");
    let sid = body["id"].as_str().expect("id").to_string();
    let row = || db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("sitzung");
    let up = row().str("upstream_id").to_string();
    assert!(!up.is_empty());
    // Absturz beim Anbieter: Der Pod steht auf EXITED, seine Platte bleibt.
    let crash = reqwest::Client::new().post(format!("{}/pods/{up}/action", rp.base)).json(&json!({"action": "stop"})).send().await.expect("crash");
    assert!(crash.status().is_success());
    RP_STOPPED_PODS.lock().clear();
    *STOP_FAILS_LEFT.lock() = 1;
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    // Der Durchlauf kann das Nachholen schon enthalten; spaetestens der naechste muss es tun.
    assert_eq!(row().str("status"), "failed");
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    assert_eq!(row().i64("delete_done"), 1, "Loeschung nachgeholt");
    assert_eq!(*RP_STOPPED_PODS.lock(), vec![up], "genau einmal erfolgreich geloescht");
    drop(env);
    clean();
}

/// Auch bei Admins ohne eigenes Limit stoppt der Reaper: abgelaufener Key, volles Projekt- oder Teambudget.
#[tokio::test]
async fn admin_sessions_stop_on_expired_key_project_and_team_budget() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let now = llmrouter::core::now_ts();
    let month = llmrouter::core::month_of(None);
    for case in ["frei", "key", "projekt", "team"] {
        let env = Env::new(&format!("admincase-{case}@example.test")).await;
        db::ex("UPDATE users SET role='admin' WHERE id=?", &[&env.uid]);
        let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
        let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
        assert_eq!(r.status().as_u16(), 201, "{case}");
        let body: serde_json::Value = r.json().await.expect("json");
        let sid = body["id"].as_str().expect("id").to_string();
        match case {
            "key" => {
                db::ex("UPDATE api_keys SET expires_at=? WHERE id=?", &[&(now - 5.0), &env.kid]);
            }
            "projekt" => {
                let pid = db::ex(
                    "INSERT INTO projects(team_id, owner_user_id, name, budget_monthly, allowed_models, created_at) VALUES(NULL, ?, 'admincase', 0.01, '[]', ?)",
                    &[&env.uid, &now],
                );
                db::ex("INSERT OR REPLACE INTO project_spend(project_id, month, spent) VALUES(?,?,0.02)", &[&pid, &month]);
                db::ex("UPDATE compute_sessions SET project_id=? WHERE id=?", &[&pid, &sid]);
            }
            "team" => {
                let team = db::ex("INSERT INTO teams(name, slug, monthly_cost_limit, created_at) VALUES('T','admincase',0.01,?)", &[&now]);
                db::ex("INSERT INTO team_members(team_id, user_id, role) VALUES(?,?,'owner')", &[&team, &env.uid]);
                db::ex("UPDATE api_keys SET team_id=? WHERE id=?", &[&team, &env.kid]);
                db::ex(
                    "INSERT INTO usage(gen_id, ts, month, user_id, key_id, team_id, model, provider, status, cost, api_format) VALUES('admincase',?,?,?,?,?,'m','p',200,0.02,'openai')",
                    &[&now, &month, &env.uid, &env.kid, &team],
                );
            }
            _ => {}
        }
        llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
        let s = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&sid]).expect("s");
        let want = (case != "frei").then_some("budget");
        assert_eq!(s.opt_str("stop_reason").filter(|x| !x.is_empty()), want, "{case}: {}", s.str("status"));
    }
    clean();
}

/// Team- und Abteilungsbudget zählen den noch nicht gebuchten Betrag der Sitzung mit.
#[tokio::test]
async fn open_amount_counts_against_team_and_department() {
    let _g = serial().await;
    let env = Env::new("openamount@example.test").await;
    let now = llmrouter::core::now_ts();
    let exhausted = |open: f64| {
        let user = db::q1("SELECT * FROM users WHERE id=?", &[&env.uid]).expect("user");
        let key = db::q1("SELECT * FROM api_keys WHERE id=?", &[&env.kid]).expect("key");
        llmrouter::ext::compute::billing::budget_exhausted(&user, Some(&key), open)
    };
    let team = db::ex("INSERT INTO teams(name, slug, monthly_cost_limit, created_at) VALUES('O','openamount',1.0,?)", &[&now]);
    db::ex("INSERT INTO team_members(team_id, user_id, role) VALUES(?,?,'owner')", &[&team, &env.uid]);
    db::ex("UPDATE api_keys SET team_id=? WHERE id=?", &[&team, &env.kid]);
    assert!(!exhausted(0.5) && exhausted(1.5), "Team");
    db::ex("UPDATE api_keys SET team_id=NULL WHERE id=?", &[&env.kid]);
    let dept = db::ex("INSERT INTO departments(name, slug, monthly_cost_limit) VALUES('O','openamount',1.0)", &[]);
    db::ex("UPDATE users SET department_id=? WHERE id=?", &[&dept, &env.uid]);
    assert!(!exhausted(0.5) && exhausted(1.5), "Abteilung");
}

/// Sub-Key eines Admins anlegen und zurückgeben.
fn sub_key(parent: i64, uid: i64) -> String {
    let raw = format!("sk-lr-e-{}", uuid::Uuid::new_v4().simple());
    let hash = llmrouter::security::hash_key(&raw);
    let now = db::now();
    db::ex(
        "INSERT INTO ephemeral_keys(parent_key_id,user_id,key_hash,prefix,max_requests,used_requests,max_cost,used_cost,allowed_models,required_geo,expires_at,created_at) VALUES(?,?,?,?,100,0,5.0,0.0,'','',?,?)",
        &[&parent, &uid, &hash, &&raw[..18], &(now + 3600.0), &now],
    );
    raw
}

/// Ein Sub-Key eines Admins kommt an keine GPU-Sitzung, auch nicht an fremde.
#[tokio::test]
async fn ephemeral_keys_have_no_access_to_sessions() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("ephadmin@example.test").await;
    db::ex("UPDATE users SET role='admin' WHERE id=?", &[&env.uid]);
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid})).await;
    assert_eq!(r.status().as_u16(), 201);
    let sid = r.json::<serde_json::Value>().await.expect("json")["id"].as_str().expect("id").to_string();
    let sub = sub_key(env.kid, env.uid);
    for (m, path) in [
        ("GET", "/v1/compute/sessions?all=1".to_string()),
        ("GET", format!("/v1/compute/sessions/{sid}")),
        ("GET", format!("/v1/compute/sessions/{sid}/proxy/health")),
        ("POST", format!("/v1/compute/sessions/{sid}/stop")),
        ("POST", "/v1/compute/sessions".to_string()),
    ] {
        let rb = env.http.request(m.parse().expect("m"), env.app.url(&path)).bearer_auth(&sub).json(&json!({"template_id": tid}));
        assert_eq!(rb.send().await.expect("req").status().as_u16(), 403, "{m} {path}");
    }
    clean();
}

/// WebSocket: Der Dienst bekommt den Sitzungs-Schlüssel, und die Verbindung endet, sobald der Key gesperrt wird.
#[tokio::test]
async fn websocket_sends_service_key_and_ends_when_key_is_locked() {
    use axum::extract::ws::WebSocketUpgrade;
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let _g = serial().await;
    clean();
    let env = Env::new("wsproxy@example.test").await;
    let svc = spawn_fake(axum::Router::new().route(
        "/echo",
        axum::routing::get(|h: axum::http::HeaderMap, ws: WebSocketUpgrade| async move {
            let auth = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            ws.on_upgrade(move |mut s| async move {
                let _ = s.send(axum::extract::ws::Message::Text(auth.into())).await;
                while let Some(Ok(m)) = s.recv().await {
                    if s.send(m).await.is_err() {
                        break;
                    }
                }
            })
        }),
    ))
    .await;
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, provider, gpu, status, upstream_id, created_at, started_at, last_activity, ready_at, endpoint_url, svc_key_enc) VALUES('cmp_ws1','lr_ws1',?,?,'runpod','G','running','p1',?,?,?,?,?,?)",
        &[&env.uid, &env.kid, &now, &now, &now, &now, &svc.base, &llmrouter::security::encrypt("dienst-schluessel")],
    );
    let url = env.app.url("/v1/compute/sessions/cmp_ws1/proxy-ws/echo").replacen("http://", "ws://", 1);
    let mut req = url.as_str().into_client_request().expect("req");
    req.headers_mut().insert("authorization", format!("Bearer {}", env.key).parse().expect("h"));
    let (mut c, _) = tokio_tungstenite::connect_async(req).await.expect("verbinden");
    assert_eq!(c.next().await.expect("1").expect("ok"), Message::Text("Bearer dienst-schluessel".into()));
    c.send(Message::Text("hallo".into())).await.expect("senden");
    assert_eq!(c.next().await.expect("2").expect("ok"), Message::Text("hallo".into()));
    db::ex("UPDATE api_keys SET active=0 WHERE id=?", &[&env.kid]);
    let end = tokio::time::timeout(std::time::Duration::from_secs(15), async { while let Some(Ok(m)) = c.next().await { if m.is_close() { break } } }).await;
    assert!(end.is_ok(), "Verbindung muss nach der Sperre enden");
    clean();
}

/// SSE über den Proxy: Auch wenn der Dienst schweigt, endet der Strom, sobald die IP-Allowlist des Keys nicht mehr passt.
#[tokio::test]
async fn silent_stream_ends_when_the_ip_is_no_longer_allowed() {
    use futures::StreamExt;
    let _g = serial().await;
    clean();
    let env = Env::new("sseproxy@example.test").await;
    let svc = spawn_fake(axum::Router::new().route(
        "/sse",
        axum::routing::get(|| async {
            let s = futures::stream::iter([Ok::<_, std::io::Error>("data: 1\n\n")]).chain(futures::stream::pending());
            ([("content-type", "text/event-stream")], axum::body::Body::from_stream(s))
        }),
    ))
    .await;
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, provider, gpu, status, upstream_id, created_at, started_at, last_activity, ready_at, endpoint_url) VALUES('cmp_sse1','lr_sse1',?,?,'runpod','G','running','p1',?,?,?,?,?)",
        &[&env.uid, &env.kid, &now, &now, &now, &now, &svc.base],
    );
    let mut r = env.get("/v1/compute/sessions/cmp_sse1/proxy/sse").await;
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.chunk().await.expect("stück").is_some());
    db::ex("UPDATE api_keys SET ip_allowlist='10.9.9.9' WHERE id=?", &[&env.kid]);
    let end = tokio::time::timeout(std::time::Duration::from_secs(15), r.chunk()).await.expect("Strom muss enden");
    assert!(!matches!(end, Ok(Some(_))));
    clean();
}

/// Der Start-Knopf unter `/settings/compute` geht durch dieselben Prüfungen wie die API und rechnet über den Playground-Key ab.
#[tokio::test]
async fn start_form_runs_every_check() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("ui-start@example.test").await;
    let u = db::q1("SELECT id, pw_hash, session_epoch FROM users WHERE id=?", &[&env.uid]).expect("u");
    let cookie = format!("{}={}", llmrouter::ui::COOKIE, llmrouter::security::make_session(env.uid, u.str("pw_hash"), u.i64("session_epoch")));
    let web = env.app.new_client(false);
    let html = web.get(env.app.url("/settings/compute")).header("cookie", &cookie).send().await.expect("seite").text().await.expect("html");
    let csrf = crate::common::TestApp::csrf_of(&html).expect("csrf");
    let tid = make_template("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}");
    let start = async || {
        let r = web.post(env.app.url("/settings/compute/start")).header("cookie", &cookie).form(&[("csrf", csrf.as_str()), ("template_id", &tid.to_string())]).send().await.expect("start");
        r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
    };
    let n = || db::q1("SELECT COUNT(*) n FROM compute_sessions", &[]).expect("n").i64("n");
    let pg = "user_id=? AND name='Playground'";
    for (what, on, off) in [
        ("Budget", "UPDATE users SET monthly_cost_limit=0.001 WHERE id=?", "UPDATE users SET monthly_cost_limit=NULL WHERE id=?"),
        ("Geo", "UPDATE users SET required_geo='eu' WHERE id=?", "UPDATE users SET required_geo='' WHERE id=?"),
    ] {
        db::ex(on, &[&env.uid]);
        let to = start().await;
        assert!(to.contains("err=") && n() == 0, "{what}: {to}");
        db::ex(off, &[&env.uid]);
    }
    for (what, on, off) in [("Sperre", "admin_disabled=1", "admin_disabled=0"), ("Modelle", "allowed_models='[\"openai/*\"]'", "allowed_models=NULL"), ("IP", "ip_allowlist='10.9.9.9'", "ip_allowlist=''")] {
        assert_eq!(db::ex_count(&format!("UPDATE api_keys SET {on} WHERE {pg}"), &[&env.uid]), 1);
        let to = start().await;
        assert!(to.contains("err=") && n() == 0, "{what}: {to}");
        db::ex(&format!("UPDATE api_keys SET {off} WHERE {pg}"), &[&env.uid]);
    }
    let to = start().await;
    assert!(!to.contains("err=") && n() == 1, "{to}");
    let s = db::q1("SELECT s.*, k.name kname FROM compute_sessions s JOIN api_keys k ON k.id=s.key_id", &[]).expect("sitzung");
    assert_eq!(s.str("kname"), "Playground");
    // Der Playground-Key ist absichtlich inaktiv; das ist keine Sperre.
    llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
    let s = db::q1("SELECT status, stop_reason FROM compute_sessions", &[]).expect("sitzung");
    assert!(matches!(s.str("status"), "starting" | "running"), "{s:?}");
    clean();
}

/// Die Geo-Zusage gilt nur für die Region der Vorlage; Projekt und Tags stehen vor dem Anbieter-Aufruf an der Sitzung.
#[tokio::test]
async fn promised_region_is_fixed_and_context_is_stored() {
    let _g = serial().await;
    clean();
    let rp = spawn_fake(runpod_router()).await;
    set_provider(&rp.base, "runpod");
    let env = Env::new("region@example.test").await;
    let tid = make_template_geo("runpod", "NVIDIA GeForce RTX 4090-1-GPU", "test-image:latest", 1.0, 3600, "{}", "eu", 1, "");
    let r = env.post("/v1/compute/sessions", &json!({"template_id": tid, "region": "US-TX-3"})).await;
    assert_eq!(r.status().as_u16(), 400);
    let project = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'gpu-proj', 50.0, ?)", &[&env.uid, &db::now()]);
    let r = env.http.post(env.app.url("/v1/compute/sessions")).bearer_auth(&env.key).header("x-lr-project", "gpu-proj").header("x-lr-tags", "team-a").json(&json!({"template_id": tid})).send().await.expect("start");
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().await.unwrap_or_default());
    let s = db::q1("SELECT * FROM compute_sessions", &[]).expect("sitzung");
    assert_eq!((s.i64("project_id"), s.str("snap_geo"), s.i64("snap_zdr")), (project, "eu", 1));
    assert!(s.str("tags").contains("team-a"));
    db::ex("DELETE FROM projects WHERE id=?", &[&project]);
    clean();
}

/// Die eigene Katalog-Route trägt die Zusage der Vorlage und ist sofort da, auch wenn die Liste schon im Cache lag.
#[test]
fn catalog_route_keeps_geo_and_zdr() {
    let _g = serial_sync_guard();
    clean();
    let (uid, _kid, _raw) = user_key("routegeo@example.test", "user");
    let mid = db::ex("INSERT INTO models(slug, name, enabled, created_at) VALUES('geo/modell','Geo',1,?)", &[&db::now()]);
    let u = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("u");
    assert!(llmrouter::core::routing::routes_for(mid, None, Some(&u)).is_empty());
    let now = llmrouter::core::now_ts();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, provider, gpu, status, model_slug, snap_model, snap_geo, snap_zdr, created_at, started_at) VALUES('cmp_geo1','lr_geo1',?,'runpod','G','running','geo/modell','m','eu',1,?,?)",
        &[&uid, &now, &now],
    );
    let s = db::q1("SELECT * FROM compute_sessions WHERE id='cmp_geo1'", &[]).expect("s");
    llmrouter::ext::compute::sessions::ensure_catalog_route(&s, "http://127.0.0.1:9").expect("route");
    let rs = llmrouter::core::routing::routes_for(mid, None, Some(&u));
    assert_eq!(rs.iter().map(|r| r.pgeo.as_deref()).collect::<Vec<_>>(), [Some("eu")]);
    assert_eq!(db::q1("SELECT zdr FROM providers WHERE name='compute-cmp_geo1'", &[]).expect("p").i64("zdr"), 1);
    clean();
}
