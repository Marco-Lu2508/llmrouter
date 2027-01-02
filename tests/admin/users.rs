//! Nutzer, Zahlungen, Übersicht (Gegenstücke zu tests/test_app.py, test_billing_sync.py, test_direct_sync.py).
use axum::Router;
use axum::extract::Path;
use axum::response::IntoResponse;
use axum::routing::get;
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::direct_sync as ds;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix;
use crate::h::*;

fn user_id() -> i64 {
    db::q1("SELECT id FROM users WHERE role='user' ORDER BY id LIMIT 1", &[]).expect("Nutzer").i64("id")
}

#[tokio::test]
async fn test_manual_adjust() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let (c, _t) = admin(&app).await;
    let uid = user_id();
    let before = core::month_usage(uid, None).f64("cost");
    let t = csrf(&text(&c, &app, &format!("/admin/users/{uid}")).await);
    let path = format!("/admin/users/{uid}/adjust");
    let r = post(&c, &app, &path, &[("csrf", &t), ("amount", "9,65"), ("currency", "eur"), ("rate", "1.1"), ("note", "Startwert")]).await;
    assert!(loc(&r).contains("msg="), "{}", loc(&r));
    assert!((core::month_usage(uid, None).f64("cost") - before - 10.615).abs() < 1e-9);
    for bad in [
        vec![("amount", "abc")],
        vec![("amount", "1e400")],
        vec![("amount", "nan")],
        vec![("amount", "5"), ("currency", "eur"), ("rate", "9")],
    ] {
        let mut f = vec![("csrf", t.as_str())];
        f.extend(bad.iter().copied());
        let r = post(&c, &app, &path, &f).await;
        assert!(loc(&r).contains("err="), "{bad:?}: {}", loc(&r));
    }
    let slugs: Vec<String> = llmrouter::stats::leaderboard("week", 50).iter().filter_map(|x| x["slug"].as_str().map(String::from)).collect();
    assert!(!slugs.iter().any(|s| s == "manual"));
    assert!(text(&c, &app, &format!("/admin/users/{uid}")).await.contains("Startwert"));
}

#[tokio::test]
async fn test_postpaid_admin_flow() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let old = db::get_setting("billing_mode");
    db::set_setting("billing_mode", "postpaid");
    let (c, _t) = admin(&app).await;
    let h = text(&c, &app, "/admin/payments").await;
    assert!(h.contains("läuft") && h.contains("nach Monatsende"));
    let t = csrf(&h);
    let uid = user_id();
    let uids = uid.to_string();
    let now_m = core::month_of(None);
    db::ex("DELETE FROM payments WHERE user_id=? AND month=?", &[&uid, &now_m]);
    let r = post(&c, &app, "/admin/payments/toggle", &[("csrf", &t), ("user_id", &uids), ("month", &now_m)]).await;
    assert!(loc(&r).contains("err="), "laufender Monat nicht abrechenbar");
    let prev = core::prev_month(&now_m);
    db::ex("DELETE FROM payments WHERE user_id=? AND month=?", &[&uid, &prev]); // andere Tests füllen Zahlungen
    let r = post(&c, &app, "/admin/payments/toggle", &[("csrf", &t), ("user_id", &uids), ("month", &prev), ("amount", "abc")]).await;
    assert!(loc(&r).contains("err="));
    for p in ["/admin".to_string(), format!("/admin/users/{uid}"), "/admin/settings".to_string()] {
        assert_eq!(status(&c, &app, &p).await, 200, "{p}");
    }
    let k = login(&app, USER).await;
    assert!(text(&k, &app, "/settings/credits").await.contains("Rechnungen"));
    db::set_setting("billing_mode", &old);
}

#[tokio::test]
async fn test_admin_payments_page_renders() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let (c, _t) = admin(&app).await;
    let r = c.get(app.url("/admin/payments")).send().await.expect("GET");
    assert_eq!(st(&r), 200);
    assert!(r.text().await.unwrap_or_default().contains("Anbieter-Abgleich"));
}

// --- Übersicht: Provider-Abgleich (Lücken) -------------------------------------------------------------------------
async fn dst_models() -> axum::response::Response {
    let ids = ["m-new", "m-old-2026-01-01", "m-kept", "m-noprice", "m-img", "m-unknown"];
    let data: Vec<Value> = ids.iter().map(|i| json!({"id": i})).collect();
    ([("content-type", "application/json")], json!({"data": data}).to_string()).into_response()
}

async fn dst_endpoints(Path(name): Path<String>) -> axum::response::Response {
    let ep = |tag: &str, extra: Value| {
        let mut pr = json!({"prompt": "0.000001", "completion": "0.000004", "input_cache_read": "0.0000001"});
        if let (Some(m), Some(e)) = (pr.as_object_mut(), extra.as_object()) {
            m.extend(e.clone());
        }
        json!({"tag": tag, "context_length": 200000, "max_completion_tokens": 32000, "pricing": pr})
    };
    let eps = match name.as_str() {
        "m-new" => vec![ep("other", json!({"prompt": "0.0000001"})), ep("dst-vendor/flex", json!({"prompt": "0.0000005"})), ep("dst-vendor", json!({}))],
        "m-noprice" => vec![ep("other", json!({}))],
        "m-img" => vec![ep("dst-vendor", json!({"image": "0.01"}))],
        _ => vec![],
    };
    ([("content-type", "application/json")], json!({"data": {"endpoints": eps}}).to_string()).into_response()
}

/// Fake-Anbieter `dst` + OpenRouter-Endpoints; Provider `ds-test` mit 3 Routen (kept/gone/old) im Plan.
async fn ds_env() -> (FakeUpstream, i64) {
    let router = Router::new()
        .route("/dst/v1/models", get(dst_models))
        .route("/api/v1/models/dst/{name}/endpoints", get(dst_endpoints));
    let up = FakeUpstream::spawn(router).await;
    // SAFETY: Tests laufen serialisiert (`fix::serial`), gleiche Konvention wie tests/w2_openrouter.
    unsafe { std::env::set_var("LR_OR_SITE", &up.base) };
    ds::EXTRA_PLAN.lock().insert("ds-test".into(), (Some("dst".into()), vec!["dst-vendor".into()], true));
    let pid = fix::provider("ds-test", "openai", &format!("{}/dst/v1", up.base), "sk-ds");
    for n in ["m-new", "m-noprice", "m-img", "m-kept", "m-gone", "m-old"] {
        fix::model(&format!("dst/{n}"), n, "dst");
    }
    for n in ["m-kept", "m-gone", "m-old"] {
        let mid = db::q1("SELECT id FROM models WHERE slug=?", &[&format!("dst/{n}")]).expect("Modell").i64("id");
        fix::route(mid, pid, n, 1.0, 1.0);
    }
    (up, pid)
}

#[tokio::test]
async fn test_overview_shows_gaps() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let (_up, _pid) = ds_env().await;
    let res = ds::sync(&app.state).await;
    assert_eq!(res["new_routes"], 1);
    let (c, _t) = admin(&app).await;
    let html = text(&c, &app, "/admin").await;
    assert!(html.contains("Provider-Abgleich") && html.contains("m-noprice") && html.contains("kein offizieller Preis"), "{html}");
    ds::EXTRA_PLAN.lock().remove("ds-test");
}

/// Wer nichts zahlt, hat nichts offen. Was für Admins nicht gilt, steht nicht als Einstellung da, geht beim Speichern aber nicht verloren.
#[tokio::test]
async fn test_free_users_have_nothing_open() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let (c, _t) = admin(&app).await;
    db::set_setting("billing_mode", "postpaid");
    let uid = user_id();
    let last = core::prev_month(&core::month_of(None));
    db::ex("DELETE FROM payments WHERE user_id=?", &[&uid]); // aus anderen Tests
    db::ex("UPDATE users SET exempt=0, role='user', monthly_cost_limit=5, allowed_tiers='[\"standard\",\"fast\"]' WHERE id=?", &[&uid]);
    db::ex("INSERT INTO usage(ts,month,user_id,model,status,cost) VALUES(?,?,?,'acme/alt',200,20)", &[&(db::now() - 40.0 * 86400.0), &last, &uid]);
    let path = format!("/admin/users/{uid}");
    let row = || db::q1("SELECT * FROM users WHERE id=?", &[&uid]).unwrap();
    let h = text(&c, &app, &path).await;
    assert!(h.contains("bcell open") && core::open_months(&row()).contains(&last));
    for (role, exempt) in [("user", 1i64), ("admin", 0)] {
        db::ex("UPDATE users SET role=?, exempt=? WHERE id=?", &[&role, &exempt, &uid]);
        let h = text(&c, &app, &path).await;
        assert!(!h.contains("bcell open") && !h.contains("bcell run") && h.contains("<span>frei</span>"), "{role}/{exempt}");
        assert!(core::open_months(&row()).is_empty(), "{role}/{exempt}");
    }
    // Ausgeblendete Felder schickt der Browser weiter mit: unverändert speichern ändert nichts.
    let t = csrf(&text(&c, &app, &path).await);
    let f = [("csrf", t.as_str()), ("name", "N"), ("role", "admin"), ("active", "1"), ("monthly_cost_limit", "5"), ("allowed_tiers", "fast")];
    assert!(loc(&post(&c, &app, &path, &f).await).contains("msg="));
    assert_eq!((row().f64("monthly_cost_limit"), row().str("allowed_tiers").contains("fast")), (5.0, true));
    db::set_setting("billing_mode", "prepaid");
    db::ex("UPDATE users SET role='user', monthly_cost_limit=NULL, allowed_tiers=NULL WHERE id=?", &[&uid]);
    db::ex("DELETE FROM usage WHERE model='acme/alt'", &[]);
}
