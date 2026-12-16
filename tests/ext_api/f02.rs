//! F-02 (fix-files): ein limit_reset-Wechsel, der das Gesamtlimit verbessert
//! (never → daily u. a.), ist im gesperrten Zustand (keys_self_service=0)
//! → 403; nur verschlechtern (→ never/null oder gleich) ist erlaubt.
//! Management-API und UI gleich.
use crate::common::TestApp;
use crate::{LOCK, world};
use crate::keys::rq;
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use reqwest::Method;
use serde_json::json;

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

fn mk_reset_key(uid: i64, name: &str, limit: f64, reset: &str) -> (i64, String) {
    let raw = security::new_api_key();
    let prefix = format!("{}…{}", raw.chars().take(13).collect::<String>(), &raw[raw.len() - 4..]);
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,limit_cost,limit_reset) VALUES(?,?,?,?,1,?,?,?)",
        &[&uid, &name, &prefix, &security::hash_key(&raw), &db::now(), &limit, &reset],
    );
    (kid, raw)
}

#[tokio::test]
async fn f02_limit_reset_locked_api() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let w = world();
    let mk = w.mb.clone();
    // Zielkey: Gesamtlimit 0.5, reset never
    let (kid, _raw) = mk_reset_key(w.ub, "F02 API", 0.5, "never");
    let hash = db::q1("SELECT key_hash FROM api_keys WHERE id=?", &[&kid]).unwrap().str("key_hash").to_string();
    db::set_setting("keys_self_service", "0");
    // Verbesserung never → daily: 403
    let r = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(&mk), Some(json!({"limit_reset": "daily"}))).await;
    assert_eq!(st(&r), 403, "never→daily im Lock muss 403 sein: {}", r.text().await.unwrap_or_default());
    let row = db::q1("SELECT limit_reset FROM api_keys WHERE id=?", &[&kid]).unwrap();
    assert_eq!(row.str("limit_reset"), "never");
    // gleicher Wert: erlaubt (keine Verbesserung)
    let r = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(&mk), Some(json!({"limit_reset": null}))).await;
    assert_eq!(st(&r), 200, "never→never ok: {}", r.text().await.unwrap_or_default());
    // Verschlechterung daily → never: erlaubt
    db::ex("UPDATE api_keys SET limit_reset='daily' WHERE id=?", &[&kid]);
    let r = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(&mk), Some(json!({"limit_reset": null}))).await;
    assert_eq!(st(&r), 200, "daily→never ok: {}", r.text().await.unwrap_or_default());
    assert_eq!(db::q1("SELECT limit_reset FROM api_keys WHERE id=?", &[&kid]).unwrap().str("limit_reset"), "never");
    // weekly → monthly ist eine Verschlechterung (längerer Zeitraum) → erlaubt;
    // monthly → daily ist eine Verbesserung → 403.
    db::ex("UPDATE api_keys SET limit_reset='monthly' WHERE id=?", &[&kid]);
    let r = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(&mk), Some(json!({"limit_reset": "weekly"}))).await;
    assert_eq!(st(&r), 403, "monthly→weekly ist Verbesserung (kürzerer Reset = mehr Budget)");
    db::ex("UPDATE api_keys SET limit_reset='weekly' WHERE id=?", &[&kid]);
    let r = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(&mk), Some(json!({"limit_reset": "monthly"}))).await;
    assert_eq!(st(&r), 200, "weekly→monthly (Verschlechterung) erlaubt");
    db::set_setting("keys_self_service", "1");
    // ohne Lock: Wechsel frei
    let r = rq(&app, Method::PATCH, &format!("/api/v1/keys/{hash}"), Some(&mk), Some(json!({"limit_reset": "daily"}))).await;
    assert_eq!(st(&r), 200);
}

#[tokio::test]
async fn f02_limit_reset_locked_ui() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let w = world();
    let (kid, _raw) = mk_reset_key(w.ub, "F02 UI", 0.5, "never");
    crate::login(&mut app, crate::B);
    db::set_setting("keys_self_service", "0");
    let page = app.get_text("/settings/keys").await;
    let t = TestApp::csrf_of(&page).expect("csrf");
    // UI-Edit mit limit_reset daily (Verbesserung) → DB unverändert never
    app.post_form(
        &format!("/settings/keys/{kid}/edit"),
        &[("csrf", &t), ("name", "F02 UI"), ("limit_cost", "0.5"), ("limit_reset", "daily"), ("expires", "keep")],
    )
    .await;
    let row = db::q1("SELECT limit_reset FROM api_keys WHERE id=?", &[&kid]).unwrap();
    assert_eq!(row.str("limit_reset"), "never", "UI-Verbesserung darf nicht speichern");
    // Setze DB auf daily, dann UI auf never (Verschlechterung) → erlaubt
    db::ex("UPDATE api_keys SET limit_reset='daily' WHERE id=?", &[&kid]);
    app.post_form(
        &format!("/settings/keys/{kid}/edit"),
        &[("csrf", &t), ("name", "F02 UI"), ("limit_cost", "0.5"), ("limit_reset", "never"), ("expires", "keep")],
    )
    .await;
    let row = db::q1("SELECT limit_reset FROM api_keys WHERE id=?", &[&kid]).unwrap();
    assert_eq!(row.str("limit_reset"), "never", "UI-Verschlechterung erlaubt");
    db::set_setting("keys_self_service", "1");
}
