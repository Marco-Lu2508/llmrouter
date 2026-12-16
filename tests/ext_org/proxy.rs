//! Budget → Proxy 402 (Fake-Upstream) und interner Modus → kein 402 wegen offener Monate.

use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use llmrouter::core;
use llmrouter::db;
use llmrouter::ext::org::{budget as org_budget, model};
use llmrouter::security;
use serde_json::json;

use crate::common::{FakeUpstream, PW, TestApp};
use crate::{email, fix, get, login, seed_usage};

async fn fake_chat() -> Response {
    axum::Json(json!({
        "id": "x", "object": "chat.completion", "model": "gpt-x",
        "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    }))
    .into_response()
}

fn mk_api_user(email: &str, dept: Option<i64>, exempt: bool) -> (i64, String) {
    let uid = db::ex(
        "INSERT INTO users(email, pw_hash, name, role, active, exempt, created_at) VALUES(?,?,?,?,1,?,?)",
        &[&email, &security::hash_password(PW), &"Proxy", &"user", &(exempt as i64), &db::now()],
    );
    if let Some(d) = dept {
        model::set_user_dept(uid, Some(d), "manual");
    }
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    );
    (uid, raw)
}

async fn chat(app: &TestApp, key: &str) -> (u16, String) {
    let r = app
        .client
        .post(app.url("/v1/chat/completions"))
        .header("Authorization", format!("Bearer {key}"))
        .json(&json!({"model": "test/orgbudget", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("chat");
    let st = r.status().as_u16();
    (st, r.text().await.unwrap_or_default())
}

#[tokio::test]
async fn org_budget_proxy_402_and_internal_no_lockout() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    db::set_setting("billing_mode", "postpaid");
    db::set_setting("org_user_detail", "1");

    // Fake-Upstream + Provider/Modell/Route (wie tests/proxy, minimal)
    let up = FakeUpstream::spawn(Router::new().route("/oa/v1/chat/completions", post(fake_chat))).await;
    db::ex("DELETE FROM providers WHERE name='orgprov'", &[]);
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('orgprov','OrgProv','openai',?,?,1,?)",
        &[&format!("{}/oa/v1", up.base), &security::encrypt("sk-t"), &db::now()],
    );
    db::ex("DELETE FROM models WHERE slug='test/orgbudget'", &[]);
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('test/orgbudget','OrgBudget','test',1,?)", &[&db::now()]);
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)",
        &[&mid, &pid, &"gpt-x", &0.1f64, &0.1f64]);

    let dept = model::create("ProxyBudget p6", None, Some("KS-P6")).expect("dept");
    db::ex("UPDATE departments SET monthly_cost_limit=100 WHERE id=?", &[&dept]);
    let (_uid, key) = mk_api_user(&email("p6", "budget"), Some(dept), true);
    let (st, body) = chat(&app, &key).await;
    assert_eq!(st, 200, "unter Budget läuft der Request: {body}");

    // Budget reißen: Limit senken + Verbrauch drüber, dann 402 durch den Proxy-Hook
    seed_usage(_uid, 50.0, "test/orgbudget");
    db::ex("UPDATE departments SET monthly_cost_limit=10 WHERE id=?", &[&dept]);
    org_budget::invalidate();
    let (st, body) = chat(&app, &key).await;
    assert_eq!(st, 402, "Budget erreicht -> 402: {body}");
    assert!(body.contains("Budget"), "{body}");
    db::ex("UPDATE departments SET monthly_cost_limit=NULL WHERE id=?", &[&dept]);
    org_budget::invalidate();

    // Interner Modus: offener Vormonat sperrt nicht mehr, Credits ohne Rechnungen
    let (uid2, key2) = mk_api_user(&email("p6", "open"), Some(dept), false);
    let prev = core::prev_month(&core::month_of(None));
    db::ex(
        "INSERT INTO usage(gen_id, ts, month, user_id, department_id, model, provider, api_format, prompt_tokens, completion_tokens, cost, status) \
         VALUES(?,?,?,?,?,'test/orgbudget','t','openai',0,0,5,200)",
        &[&format!("org-open-{uid2}"), &db::now(), &prev, &uid2, &dept],
    );
    db::set_setting("billing_mode", "internal");
    assert!(core::access_state(&db::q1("SELECT * FROM users WHERE id=?", &[&uid2]).expect("u")).0);
    let (st, body) = chat(&app, &key2).await;
    assert_eq!(st, 200, "interner Modus sperrt nicht wegen offener Monate: {body}");

    let c2 = login(&app, &email("p6", "open")).await;
    let (st, html) = get(&c2, &app, "/settings/credits").await;
    assert_eq!(st, 200);
    assert!(html.contains("Abrechnung über Kostenstelle"), "Kostenstellen-Hinweis auf Credits");
    assert!(html.contains("ProxyBudget p6"), "Abteilung auf Credits");
    assert!(!html.contains("Rechnungen</h2>"), "keine Rechnungssektion im internen Modus");

    db::set_setting("billing_mode", "postpaid");
}
