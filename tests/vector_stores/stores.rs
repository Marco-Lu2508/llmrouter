//! Vector Stores: CRUD + Ownership (fremd 404, nie upstream), nur eigene
//! Dateien, Listen gefiltert, Speicher-Abrechnung (GB-Tage, Neustart,
//! Löschen bucht Rest), Datenresidenz, Azure-400 ohne Beleg.
#![allow(dead_code)]
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::oai_store;
use serde_json::json;

use crate::env::{add_file, approx, env, fresh_user};
use crate::fake;

fn usage_sum(uid: i64) -> f64 {
    db::q1("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND media_kind IN ('vector_storage','container_fee')", &[&uid])
        .map(|r| r.f64("c"))
        .unwrap_or(0.0)
}

#[tokio::test]
async fn vs_crud_and_ownership() {
    let e = env().await;
    // Erstellen (eigene Datei darf mitgeliefert werden)
    let fid = add_file(e.uid, "wissen.txt");
    let fremd_fid = add_file(e.uid2, "fremd.txt");
    let (st, vs) = e.post("/v1/vector_stores", &json!({"name": "Wissen", "file_ids": [fid]})).await;
    assert_eq!(st, 200, "{vs}");
    let vsid = vs["id"].as_str().unwrap().to_string();
    assert!(vsid.starts_with("vs_"), "{vs}");
    let (st, got) = e.get_k(&format!("/v1/vector_stores/{vsid}"), &e.key).await;
    assert_eq!(st, 200);
    assert_eq!(got["id"], vsid);
    // Modify
    let (st, modd) = e.post_k(&format!("/v1/vector_stores/{vsid}"), &json!({"name": "Neu"}), &e.key).await;
    assert_eq!(st, 200, "{modd}");
    // Fremder Nutzer: Retrieval/Modify/Delete/Search → 404, nie upstream mit der ID
    let before = fake::calls().len();
    for (m, p, b) in [
        ("GET", format!("/v1/vector_stores/{vsid}"), None),
        ("POST", format!("/v1/vector_stores/{vsid}"), Some(json!({"name": "x"}))),
        ("POST", format!("/v1/vector_stores/{vsid}/search"), Some(json!({"query": "q"}))),
        ("DELETE", format!("/v1/vector_stores/{vsid}"), None),
    ] {
        let (st, _) = match m {
            "GET" => e.get_k(&p, &e.key2).await,
            "DELETE" => e.del_k(&p, &e.key2).await,
            _ => e.post_k(&p, &b.unwrap(), &e.key2).await,
        };
        assert_eq!(st, 404, "{m} {p} muss fremd 404 sein");
    }
    let after = fake::calls();
    assert!(
        !after[before..].iter().any(|c| c.path.contains(&vsid)),
        "fremde Store-ID wurde upstream gesendet: {:?}",
        &after[before..]
    );
    // Liste zeigt nur eigene
    let (st, list) = e.get_k("/v1/vector_stores", &e.key).await;
    assert_eq!(st, 200);
    let ids: Vec<&str> = list["data"].as_array().unwrap().iter().filter_map(|v| v["id"].as_str()).collect();
    assert!(ids.contains(&vsid.as_str()), "eigener Store in Liste: {list}");
    let (st, list2) = e.get_k("/v1/vector_stores", &e.key2).await;
    assert_eq!(st, 200);
    let ids2: Vec<&str> = list2["data"].as_array().unwrap().iter().filter_map(|v| v["id"].as_str()).collect();
    assert!(!ids2.contains(&vsid.as_str()), "fremder Store in Liste: {list2}");
    // Datei-Anhang: nur eigene Dateien
    let (st, vf) = e.post_k(&format!("/v1/vector_stores/{vsid}/files"), &json!({"file_id": fid}), &e.key).await;
    assert_eq!(st, 200, "{vf}");
    let (st, _) = e.post_k(&format!("/v1/vector_stores/{vsid}/files"), &json!({"file_id": fremd_fid}), &e.key).await;
    assert_eq!(st, 400, "fremde Datei darf nicht in den Store");
    let (st, _) = e.post_k(&format!("/v1/vector_stores/{vsid}/files"), &json!({"file_id": "file_gibtsnicht"}), &e.key).await;
    assert_eq!(st, 400, "unbekannte Datei muss 400 sein");
    // Upgrade über PUT (OpenAI: POST) – Router akzeptiert beides nicht nötig; POST oben genügt.
    // file_batches: create/list/get/cancel
    let (st, batch) = e.post_k(&format!("/v1/vector_stores/{vsid}/file_batches"), &json!({"file_ids": [fid]}), &e.key).await;
    assert_eq!(st, 200, "{batch}");
    let bid = batch["id"].as_str().unwrap().to_string();
    let (st, bl) = e.get_k(&format!("/v1/vector_stores/{vsid}/file_batches"), &e.key).await;
    assert_eq!(st, 200);
    assert!(bl["data"].as_array().is_some_and(|a| a.iter().any(|x| x["id"] == bid)), "{bl}");
    let (st, bg) = e.get_k(&format!("/v1/vector_stores/{vsid}/file_batches/{bid}"), &e.key).await;
    assert_eq!(st, 200, "{bg}");
    let (st, bc) = e.post_k(&format!("/v1/vector_stores/{vsid}/file_batches/{bid}/cancel"), &json!({}), &e.key).await;
    assert_eq!(st, 200, "{bc}");
    // fremder Nutzer: Batch-Endpoints 404
    let (st, _) = e.get_k(&format!("/v1/vector_stores/{vsid}/file_batches/{bid}"), &e.key2).await;
    assert_eq!(st, 404);
    // Search durchreichen
    let (st, sr) = e.post_k(&format!("/v1/vector_stores/{vsid}/search"), &json!({"query": "was ist?"}), &e.key).await;
    assert_eq!(st, 200, "{sr}");
    assert_eq!(sr["object"], "vector_store.search_results.page");
    // Files list/get/update/delete
    let (st, fl) = e.get_k(&format!("/v1/vector_stores/{vsid}/files"), &e.key).await;
    assert_eq!(st, 200, "{fl}");
    let (st, fg) = e.get_k(&format!("/v1/vector_stores/{vsid}/files/{fid}"), &e.key).await;
    assert_eq!(st, 200, "{fg}");
    let (st, fu) = e.post_k(&format!("/v1/vector_stores/{vsid}/files/{fid}"), &json!({"attributes": {"k": "v"}}), &e.key).await;
    assert_eq!(st, 200, "{fu}");
    // fremde Datei im Store: 404 (nie upstream)
    let (st, _) = e.get_k(&format!("/v1/vector_stores/{vsid}/files/{fremd_fid}"), &e.key).await;
    assert_eq!(st, 404);
    let (st, fd) = e.del_k(&format!("/v1/vector_stores/{vsid}/files/{fid}"), &e.key).await;
    assert_eq!(st, 200, "{fd}");
    // Management-Key darf keine Stores anlegen (Use::Files-Gate)
    let raw = llmrouter::security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) VALUES(?,'mgmt',?,?,1,?,1)",
        &[&e.uid, &&raw[raw.len() - 4..], &llmrouter::security::hash_key(&raw), &core::now_ts()],
    );
    let (st, _) = e.post_k("/v1/vector_stores", &json!({"name": "x"}), &raw).await;
    assert_eq!(st, 403, "Management-Key darf keine Vector Stores anlegen");
}

#[tokio::test]
async fn vs_quota_counts_active_rows_only() {
    let e = env().await;
    let (uid, key, kid) = fresh_user(&e, "quota");
    let now = core::now_ts();
    for i in 0..50 {
        db::ex(
            "INSERT INTO oai_vector_stores(id,user_id,key_id,created_at,last_billed_at,billed_bytes) VALUES(?,?,?,?,?,0)",
            &[&format!("vs_quota_{uid}_{i}"), &uid, &kid, &now, &now],
        );
    }
    // Gelöschter Store zählt nicht mit (hier schon 50 aktive -> 429).
    let (st, body) = e.post_k("/v1/vector_stores", &json!({"name": "overflow"}), &key).await;
    assert_eq!(st, 429, "50 aktive Stores in oai_vector_stores müssen blocken: {body}");
    // Einen auf deleted_at setzen -> Kontingent frei -> 200.
    db::ex("UPDATE oai_vector_stores SET deleted_at=? WHERE id=?", &[&now, &format!("vs_quota_{uid}_0")]);
    let (st, body) = e.post_k("/v1/vector_stores", &json!({"name": "ok"}), &key).await;
    assert_eq!(st, 200, "Gelöschte Stores dürfen Kontingent nicht belegen: {body}");
}

#[tokio::test]
async fn vs_storage_billing_gb_days() {
    let e = env().await;
    let (uid, key, _kid) = fresh_user(&e, "stor");
    let t0 = 1_700_000_000.0_f64;
    core::set_now_override(Some(t0));
    let (st, vs) = e.post_k("/v1/vector_stores", &json!({"name": "S"}), &key).await;
    assert_eq!(st, 200, "{vs}");
    let vsid = vs["id"].as_str().unwrap().to_string();
    // 2 GiB usage_bytes beim Fake
    fake::set_usage_bytes(2 * 1024 * 1024 * 1024);
    // +2,5 Tage → Job bucht 2 GB × 2,5 Tage × $0,10 = $0,50 (aufrunden auf Cent-Einheiten:
    // ceil8(0.5) = 0.5)
    core::set_now_override(Some(t0 + 2.5 * 86400.0));
    let n = oai_store::billing::bill_once(&e.app.state).await;
    assert_eq!(n, 1, "ein Abschnitt gebucht");
    let sum = usage_sum(uid);
    assert!(approx(sum, 0.50, 1e-9), "GB-Tage falsch: {sum} != 0.50");
    // Zweiter Lauf ohne Zeitfortschritt bucht nichts (lückenlos, kein Doppel)
    let n2 = oai_store::billing::bill_once(&e.app.state).await;
    assert_eq!(n2, 0, "Doppelbuchung ohne Zeitfortschritt");
    // +1 Tag → +$0,20 (2 GB × 1 Tag × 0,10), Summe $0,70
    core::set_now_override(Some(t0 + 3.5 * 86400.0));
    let n3 = oai_store::billing::bill_once(&e.app.state).await;
    assert_eq!(n3, 1);
    assert!(approx(usage_sum(uid), 0.70, 1e-9), "Summe {}", usage_sum(uid));
    // Neustart-Fortsetzung: last_billed_at aus DB, Job läuft von dort weiter (kein Neuanfang ab t0)
    core::set_now_override(Some(t0 + 4.5 * 86400.0));
    let n4 = oai_store::billing::bill_once(&e.app.state).await;
    assert_eq!(n4, 1);
    assert!(approx(usage_sum(uid), 0.90, 1e-9), "Neustart-Fortsetzung falsch: {}", usage_sum(uid));
    // Löschen bucht den Restabschnitt bis jetzt (0,5 Tag × 2 GB × 0,10 = $0,10) und löscht upstream
    core::set_now_override(Some(t0 + 5.0 * 86400.0));
    let (st, d) = e.del_k(&format!("/v1/vector_stores/{vsid}"), &key).await;
    assert_eq!(st, 200, "{d}");
    assert!(approx(usage_sum(uid), 1.00, 1e-9), "Restabschnitt beim Löschen fehlt: {}", usage_sum(uid));
    // danach läuft nichts mehr
    let n5 = oai_store::billing::bill_once(&e.app.state).await;
    assert_eq!(n5, 0);
    core::set_now_override(None);
}

#[tokio::test]
async fn vs_storage_rounds_up_and_no_free_quota() {
    let e = env().await;
    let (uid, key, _kid) = fresh_user(&e, "round");
    let t0 = 1_700_000_000.0_f64;
    core::set_now_override(Some(t0));
    let (st, vs) = e.post_k("/v1/vector_stores", &json!({"name": "R"}), &key).await;
    assert_eq!(st, 200);
    let _vsid = vs["id"].as_str().unwrap().to_string();
    // 0,5 GiB, 1 Tag → 0,5 × 0,10 = $0,05 exakt; mit 1,5 GiB × 1 Tag = $0,15.
    // Winziger Abschnitt: 1 GiB × 1 Stunde = 0,10/24 = $0,004166… → aufgerundet auf 1e-8: $0,00416667 (nie weniger).
    fake::set_usage_bytes(1024 * 1024 * 1024);
    core::set_now_override(Some(t0 + 3600.0));
    let n = oai_store::billing::bill_once(&e.app.state).await;
    assert_eq!(n, 1);
    let sum = usage_sum(uid);
    let day = 0.10_f64;
    let exact = day / 24.0;
    assert!(sum >= exact - 1e-12 && sum < exact + 1e-7, "aufgerundet statt abgerundet: {sum} vs {exact}");
    // Kein Freikontingent: auch < 1 GB wird voll abgerechnet (Org-Freibetrag gilt nicht pro Nutzer)
    fake::set_usage_bytes(100 * 1024 * 1024);
    core::set_now_override(Some(t0 + 3600.0 + 86400.0));
    let n2 = oai_store::billing::bill_once(&e.app.state).await;
    assert_eq!(n2, 1);
    let sum2 = usage_sum(uid);
    let want2 = sum + (100.0 * 1024.0 * 1024.0 / 1073741824.0) * day;
    assert!(sum2 >= want2 - 1e-9, "Freikontingent wurde abgezogen: {sum2} < {want2}");
    core::set_now_override(None);
}

#[tokio::test]
async fn vs_data_residency_and_azure() {
    let e = env().await;
    let (uid, key, kid) = fresh_user(&e, "resid");
    // Nutzer mit EU-Pflicht: Store nur auf EU-Route anlegen
    db::ex("UPDATE users SET required_geo='eu' WHERE id=?", &[&uid]);
    let (st, vs) = e.post_k("/v1/vector_stores", &json!({"name": "EU-Store"}), &key).await;
    assert_eq!(st, 200, "{vs}");
    let row = db::q1("SELECT * FROM oai_vector_stores WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&uid]).expect("Store-Zeile");
    let route = llmrouter::batch::common::route_of(row.i64("route_id")).expect("Route");
    assert_eq!(route.pname, "openai-eu", "Store muss auf der EU-Route liegen: {}", route.pname);
    // Azure ohne Doku-Beleg → 400 (nur Azure-Route verfügbar machen: EU/global deaktivieren)
    let (_u2, k2, _k2) = fresh_user(&e, "az");
    db::ex("UPDATE providers SET enabled=0 WHERE name IN ('openai','openai-eu')", &[]);
    let (st, j) = e.post_k("/v1/vector_stores", &json!({"name": "AZ"}), &k2).await;
    assert_eq!(st, 400, "Azure ohne Beleg muss 400 sein: {j}");
    db::ex("UPDATE providers SET enabled=1 WHERE name IN ('openai','openai-eu')", &[]);
    llmrouter::core::reset_caches();
    llmrouter::proxy::models::invalidate();
    let _ = kid;
}


/// Nachprüfung Orchestrator: Ein Nutzer mit offenen Vector Stores lässt sich nicht löschen (die Stores würden per
/// ON DELETE CASCADE aus der Buchhaltung verschwinden und bei OpenAI unberechnet weiterkosten). Das Aufräumen
/// schließt einen Store lokal erst, wenn OpenAI ihn wirklich gelöscht hat.
#[tokio::test]
async fn vs_user_delete_waits_for_cleanup() {
    use std::sync::atomic::Ordering;
    let e = env().await;
    let (uid, key, _) = fresh_user(&e, "del");
    let (st, vs) = e.post_k("/v1/vector_stores", &json!({"name": "weg"}), &key).await;
    assert_eq!(st, 200, "{vs}");
    let vsid = vs["id"].as_str().unwrap().to_string();
    // Admin anlegen + anmelden
    let admin_mail = "vs-admin-del@example.org";
    if db::q1("SELECT id FROM users WHERE email=?", &[&admin_mail]).is_none() {
        db::ex(
            "INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at) VALUES(?,?,?,?,1,1,?)",
            &[&admin_mail, &llmrouter::security::hash_password(crate::common::PW), &"Admin", &"admin", &db::now()],
        );
    }
    e.app.login(admin_mail).await;
    let page = e.app.get_text(&format!("/admin/users/{uid}")).await;
    let csrf = crate::common::TestApp::csrf_of(&page).expect("csrf");
    e.app.post_form(&format!("/admin/users/{uid}/delete"), &[("csrf", &csrf)]).await;
    assert!(db::q1("SELECT id FROM users WHERE id=?", &[&uid]).is_some(), "Nutzer mit offenem Store bleibt bestehen");
    let row = db::q1("SELECT * FROM oai_vector_stores WHERE id=?", &[&vsid]).expect("Store-Zeile");
    assert_eq!(row.i64("cleanup_pending"), 1, "Aufräumen vorgemerkt");
    // OpenAI-Löschen schlägt fehl → Store bleibt offen (wird erneut versucht)
    fake::FAIL_DELETE.store(true, Ordering::SeqCst);
    oai_store::billing::bill_once(&e.app.state).await;
    fake::FAIL_DELETE.store(false, Ordering::SeqCst);
    let row = db::q1("SELECT * FROM oai_vector_stores WHERE id=?", &[&vsid]).expect("Store-Zeile");
    assert!(row.opt_f64("deleted_at").is_none() && row.i64("cleanup_pending") == 1, "nicht lokal geschlossen: {row:?}");
    // Löschen klappt → Store zu, danach lässt sich der Nutzer löschen
    oai_store::billing::bill_once(&e.app.state).await;
    let row = db::q1("SELECT * FROM oai_vector_stores WHERE id=?", &[&vsid]).expect("Store-Zeile");
    assert!(row.opt_f64("deleted_at").is_some(), "nach erfolgreichem Löschen geschlossen: {row:?}");
    let page = e.app.get_text(&format!("/admin/users/{uid}")).await;
    let csrf = crate::common::TestApp::csrf_of(&page).expect("csrf");
    e.app.post_form(&format!("/admin/users/{uid}/delete"), &[("csrf", &csrf)]).await;
    assert!(db::q1("SELECT id FROM users WHERE id=?", &[&uid]).is_none(), "jetzt gelöscht");
}
