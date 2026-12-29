//! Regressionstests für die Enterprise-Admin-API: CSRF, Validierung, Access Groups, Schadensfolgen kaputter Regeln.
mod common;

use axum::Router;
use axum::routing::post;
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::{access_groups, receipts, subscriptions_api};
use llmrouter::security;
use serde_json::{Value, json};

const API: &str = "/api/v1/admin/enterprise";

fn mkuser(email: &str, role: &str) -> i64 {
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &security::hash_password(common::PW), &role, &db::now()],
    )
}

fn mkkey(uid: i64) -> (i64, String) {
    let raw = security::new_api_key();
    let id = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,'t','test',?,1,?)",
        &[&uid, &security::hash_key(&raw), &db::now()],
    );
    (id, raw)
}

/// Modell mit einer Route auf den Fake-Upstream.
fn mkmodel(slug: &str, base: &str) {
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,'openai',?,?,1,?,1)",
        &[&slug, &slug, &base, &security::encrypt("sk-up"), &db::now()],
    );
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'t',1,?)", &[&slug, &slug, &db::now()]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,max_output) VALUES(?,?,'up',1000.0,1000.0,1,1000)",
        &[&mid, &pid],
    );
}

fn upstream() -> Router {
    Router::new().fallback(post(|| async {
        axum::Json(json!({
            "id": "x", "object": "chat.completion", "model": "up",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        }))
    }))
}

async fn chat(app: &TestApp, key: &str, model: &str) -> (u16, String) {
    let r = reqwest::Client::new()
        .post(app.url("/v1/chat/completions"))
        .bearer_auth(key)
        .json(&json!({"model": model, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 100}))
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

#[tokio::test]
async fn session_cookie_needs_csrf_token() {
    init_env();
    let app = TestApp::spawn().await;
    let admin = mkuser("csrf-admin@example.org", "admin");
    let (_, key) = mkkey(admin);
    assert_eq!(app.login("csrf-admin@example.org").await.status().as_u16(), 303);
    let url = app.url(&format!("{API}/tag-budgets"));
    let count = || db::q1("SELECT COUNT(*) n FROM tag_budgets WHERE tag LIKE 'csrf%'", &[]).unwrap().i64("n");

    // Angriff: fremde Seite, Cookie automatisch dabei, text/plain (kein CORS-Preflight)
    let evil = app.client.post(&url).header("content-type", "text/plain").header("origin", "https://evil.example");
    let r = evil.body(r#"{"tag":"csrf-evil","max_daily_cost":1}"#).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let r = app.client.post(&url).header("x-csrf-token", "falsch").json(&json!({"tag": "csrf-evil", "max_daily_cost": 1})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert_eq!(count(), 0, "ohne Token darf nichts gespeichert werden");

    // Lesen bleibt ohne Token möglich, das UI schickt es bei Änderungen mit
    assert_eq!(app.get(&format!("{API}/access-groups")).await.status().as_u16(), 200);
    let html = app.get_text("/admin/enterprise").await;
    let token = TestApp::csrf_of(&html).expect("csrf im Formular");
    let r = app.client.post(&url).header("x-csrf-token", &token).json(&json!({"tag": "CSRF-Ok", "max_daily_cost": 1})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(db::q1("SELECT 1 FROM tag_budgets WHERE tag='csrf-ok'", &[]).is_some(), "Tag wird wie im Request normalisiert");
    assert_eq!(app.client.delete(format!("{url}/csrf-ok")).send().await.unwrap().status().as_u16(), 403);
    assert_eq!(count(), 1);
    assert_eq!(app.client.delete(format!("{url}/csrf-ok")).header("x-csrf-token", &token).send().await.unwrap().status().as_u16(), 200);

    // API-Key braucht kein Token
    let r = reqwest::Client::new().post(&url).bearer_auth(&key).json(&json!({"tag": "csrf-key", "max_daily_cost": 1})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
}

#[tokio::test]
async fn invalid_input_is_rejected_and_slugs_with_slash_work() {
    init_env();
    let app = TestApp::spawn().await;
    let admin = mkuser("val-admin@example.org", "admin");
    let (kid, key) = mkkey(admin);
    let cl = reqwest::Client::new();
    let send = async |path: &str, body: Value| cl.post(app.url(&format!("{API}/{path}"))).bearer_auth(&key).json(&body).send().await.unwrap().status().as_u16();
    let del = async |path: &str| cl.delete(app.url(&format!("{API}/{path}"))).bearer_auth(&key).send().await.unwrap().status().as_u16();

    for expr in ["model = 'x'", "modell == 'x'", "model == 'x", "est_cost", "prompt_chars / est_cost > 1"] {
        assert_eq!(send("cel-rules", json!({"name": format!("bad {expr}"), "expr": expr, "action": "block"})).await, 400, "{expr}");
    }
    assert!(db::q1("SELECT 1 FROM cel_rules WHERE name LIKE 'bad %'", &[]).is_none());

    let agent = json!({"slug": "val-agent", "name": "A", "endpoint_url": "https://agent.example.org/a2a"});
    assert_eq!(send("a2a-agents", json!({"slug": "a/b c", "name": "A", "endpoint_url": "https://agent.example.org/a2a"})).await, 400);
    assert_eq!(send("a2a-agents", agent.clone()).await, 201);
    assert_eq!(send("a2a-agents", agent).await, 409, "doppelter Slug darf nicht als Erfolg gemeldet werden");
    assert_eq!(send("a2a-grants", json!({"agent_id": 999_999, "key_id": kid})).await, 404);
    assert_eq!(send("team-keys", json!({"team_id": 999_999, "provider": "openai", "api_key": "k"})).await, 400);
    assert_eq!(send("subscriptions", json!({"user_id": 999_999, "plan_name": "p", "monthly_quota_usd": 1})).await, 404);
    assert_eq!(send("shadow-rules", json!({"source_model": "a/b", "target_model": "c/d", "max_daily_cost": 0})).await, 400);
    assert_eq!(send("alert-rules", json!({"channel": "pagerduty", "url": "https://events.pagerduty.com/v2/enqueue"})).await, 400);

    for path_slug in ["openai/gpt-5", "openai%2Fgpt-5"] {
        assert_eq!(send("model-budgets", json!({"key_id": kid, "model_slug": "openai/gpt-5", "max_daily_cost": 5})).await, 200);
        assert_eq!(del(&format!("model-budgets/{kid}/{path_slug}")).await, 200, "{path_slug}");
    }
    assert_eq!(send("user-groups", json!({"name": "a/b", "ratio": 1.0})).await, 200);
    assert_eq!(del("user-groups/a/b").await, 200);
}

#[tokio::test]
async fn access_groups_apply_to_chat_and_fail_closed() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(upstream()).await;
    mkmodel("ag/erlaubt", &up.base);
    mkmodel("ag/gesperrt", &up.base);
    let admin = mkuser("ag-admin@example.org", "admin");
    let (_, admin_key) = mkkey(admin);
    let uid = mkuser("ag-user@example.org", "user");
    let (kid, key) = mkkey(uid);
    let cl = reqwest::Client::new();
    let api = |p: &str| app.url(&format!("{API}/{p}"));

    assert_eq!(chat(&app, &key, "ag/gesperrt").await.0, 200, "ohne Gruppe keine Einschränkung");
    let r = cl.post(api("access-groups")).bearer_auth(&admin_key).json(&json!({"name": "ag-devs", "models": ["ag/erlaubt"]})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let target = format!("key:{kid}");
    let assign = async |group: &str| {
        cl.post(api("access-group-assignments")).bearer_auth(&admin_key).json(&json!({"target": target, "group": group})).send().await.unwrap().status().as_u16()
    };
    assert_eq!(assign("gibts-nicht").await, 404);
    assert_eq!(assign("ag-devs").await, 200);

    assert_eq!(chat(&app, &key, "ag/erlaubt").await.0, 200);
    let (st, body) = chat(&app, &key, "ag/gesperrt").await;
    assert_eq!(st, 403, "{body}");
    assert!(body.contains("Access Group"), "{body}");

    // Zugewiesene Gruppe lässt sich nicht löschen; fehlt sie trotzdem, bleibt der Key gesperrt statt unbeschränkt
    let r = cl.delete(api("access-groups/ag-devs")).bearer_auth(&admin_key).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 409);
    db::ex("DELETE FROM access_groups WHERE name='ag-devs'", &[]);
    assert!(!access_groups::allows_model(kid, uid, "ag/erlaubt"));
    let r = cl.delete(api(&format!("access-group-assignments/{target}"))).bearer_auth(&admin_key).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(chat(&app, &key, "ag/gesperrt").await.0, 200);
}

#[tokio::test]
async fn cel_actions_and_cost_estimate_work_in_chat() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(upstream()).await;
    mkmodel("cel/teuer", &up.base);
    mkmodel("cel/shadow", &up.base);
    let uid = mkuser("cel-user@example.org", "user");
    let (kid, key) = mkkey(uid);
    let rule = |name: &str, expr: String, action: &str, prio: i64| {
        db::ex("INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES(?,?,?,?,1,?)", &[&name, &expr, &action, &prio, &db::now()])
    };
    // 100 Ausgabe-Tokens zu 1000 $/M ≈ 0,1 $ – vorher war est_cost im Chat immer 0
    let block = rule("cel-t-block", format!("key_id == {kid} && est_cost > 0.05"), "block", 50);
    let (st, body) = chat(&app, &key, "cel/teuer").await;
    assert_eq!(st, 403, "{body}");
    // allow mit höherer Priorität beendet die Kette, log schreibt nur mit
    let log = rule("cel-t-log", format!("key_id == {kid}"), "log", 1);
    let allow = rule("cel-t-allow", format!("key_id == {kid} && model == 'cel/teuer'"), "allow", 2);
    assert_eq!(chat(&app, &key, "cel/teuer").await.0, 200);
    assert!(db::q1("SELECT 1 FROM guardrail_events WHERE kind='cel' AND action='log' AND detail='cel-t-log' AND key_id=?", &[&kid]).is_some());
    for id in [block, log, allow] {
        db::ex("DELETE FROM cel_rules WHERE id=?", &[&id]);
    }

    // Shadow-Request gibt Slot und Budget wieder frei
    db::ex("INSERT INTO shadow_rules(source_model, target_model, target_geo, sample_pct, max_daily_cost, enabled) VALUES('cel/teuer','cel/shadow','global',100,5,1)", &[]);
    assert_eq!(chat(&app, &key, "cel/teuer").await.0, 200);
    for _ in 0..100 {
        if db::q1("SELECT 1 FROM shadow_results WHERE shadow_model='cel/shadow'", &[]).is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(db::q1("SELECT 1 FROM shadow_results WHERE shadow_model='cel/shadow' AND shadow_status=200", &[]).is_some());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let open = llmrouter::core::limits::INFLIGHT.lock().get(&uid).map(|i| i.n).unwrap_or(0);
    assert_eq!(open, 0, "Shadow-Request hält einen Slot fest");
}

#[tokio::test]
async fn backup_code_is_spent_by_password_change() {
    init_env();
    let app = TestApp::spawn().await;
    let uid = mkuser("bk@example.org", "user");
    assert_eq!(app.login("bk@example.org").await.status().as_u16(), 303);
    use llmrouter::ext::security_ext::totp;
    let code = totp::new_backup_code();
    let hashes = json!([totp::hash_backup_new(&code)]).to_string();
    db::ex("INSERT INTO user_totp(user_id, secret_enc, enabled, backup_hashes, created_at) VALUES(?,?,1,?,?)", &[&uid, &security::encrypt("JBSWY3DPEHPK3PXP"), &hashes, &db::now()]);
    let left = || serde_json::from_str::<Vec<String>>(db::q1("SELECT backup_hashes FROM user_totp WHERE user_id=?", &[&uid]).unwrap().str("backup_hashes")).unwrap().len();
    let token = TestApp::csrf_of(&app.get_text("/settings/account").await).unwrap();
    let change = async |new2: &str| app.post_form("/settings/password", &[("csrf", &token), ("old", common::PW), ("new", "ganz-neues-pw-77"), ("new2", new2), ("totp_code", &code)]).await;
    change("tippfehler").await;
    assert_eq!(left(), 1, "abgelehnter Wechsel darf keinen Backup-Code kosten");
    change("ganz-neues-pw-77").await;
    let h = db::q1("SELECT pw_hash FROM users WHERE id=?", &[&uid]).unwrap().str("pw_hash").to_string();
    assert!(security::verify_password("ganz-neues-pw-77", Some(&h)));
    assert_eq!(left(), 0, "Backup-Code ist einmalig");
}

#[tokio::test]
async fn overlong_password_is_an_error_not_an_empty_hash() {
    init_env();
    assert!(security::hash_password_async("x".repeat(1025)).await.is_err());
    assert!(security::hash_password_async("x".repeat(1024)).await.is_ok());
}

#[tokio::test]
async fn receipt_key_survives_restart() {
    init_env();
    let uid = mkuser("rcpt@example.org", "user");
    let jws = receipts::issue_and_store("rcpt-1", uid, "m", "eu", "eu", true, 1, 1, 0.1).unwrap();
    receipts::clear_cache(); // Neustart: nur die Datenbank bleibt
    db::clear_settings_cache();
    assert!(receipts::verify_receipt(&jws).is_ok(), "alte Quittungen müssen prüfbar bleiben");
}

#[tokio::test]
async fn subscription_keeps_its_own_period() {
    init_env();
    let uid = mkuser("sub@example.org", "user");
    let first = subscriptions_api::assign_plan(uid, "weekly", 10.0, 7.0).unwrap();
    db::ex("UPDATE user_subscriptions SET used_usd=9 WHERE user_id=?", &[&uid]);
    subscriptions_api::reset_due(first + 8.0 * 86_400.0); // eine Periode verpasst
    let r = db::q1("SELECT used_usd, reset_at FROM user_subscriptions WHERE user_id=?", &[&uid]).unwrap();
    assert_eq!(r.f64("used_usd"), 0.0);
    assert!((r.f64("reset_at") - (first + 14.0 * 86_400.0)).abs() < 1.0);
}
