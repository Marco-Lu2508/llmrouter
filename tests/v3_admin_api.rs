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

/// Jede Admin-API lehnt gesperrte Keys und Management-Keys ab – auch wenn der Besitzer Admin ist.
#[tokio::test]
async fn blocked_and_management_keys_cannot_use_admin_apis() {
    init_env();
    let app = TestApp::spawn().await;
    let admin = mkuser("gate-admin@example.org", "admin");
    let (kid, key) = mkkey(admin);
    let cl = reqwest::Client::new();
    let calls: [(&str, &str, Value); 7] = [
        ("GET", "/api/v1/admin/enterprise/access-groups", Value::Null),
        ("POST", "/api/v1/admin/enterprise/tag-budgets", json!({"tag": "gate-x", "max_daily_cost": 1})),
        ("POST", "/api/agents", json!({"slug": "gate-x", "endpoint_url": "https://example.org/a2a"})),
        ("POST", "/api/v1/admin/export/cloud", json!({"payload": "x"})),
        ("POST", "/api/v1/admin/email-preview", json!({"subject": "x", "body": "y"})),
        ("GET", "/api/v1/admin/export/usage?days=1", Value::Null),
        ("POST", "/api/v1/admin/assistant", json!({"question": "x"})),
    ];
    let run = async || {
        let mut out = Vec::new();
        for (m, p, b) in &calls {
            let r = cl.request(m.parse().unwrap(), app.url(p)).bearer_auth(&key);
            let r = if b.is_null() { r } else { r.json(b) };
            out.push((*p, r.send().await.unwrap().status().as_u16()));
        }
        out
    };
    for (p, st) in run().await {
        assert!(![401, 403, 404, 405].contains(&st), "normaler Admin-Key: {p} → {st}");
    }
    for flag in ["admin_disabled", "org_disabled", "team_disabled", "is_mgmt"] {
        db::ex(&format!("UPDATE api_keys SET {flag}=1 WHERE id=?"), &[&kid]);
        for (p, st) in run().await {
            assert_eq!(st, 403, "{flag}: {p}");
        }
        db::ex(&format!("UPDATE api_keys SET {flag}=0 WHERE id=?"), &[&kid]);
    }
    db::ex("DELETE FROM tag_budgets WHERE tag='gate-x'", &[]);
}

#[tokio::test]
async fn email_preview_needs_csrf_token() {
    init_env();
    let app = TestApp::spawn().await;
    mkuser("mail-admin@example.org", "admin");
    assert_eq!(app.login("mail-admin@example.org").await.status().as_u16(), 303);
    let url = app.url("/api/v1/admin/email-preview");
    let body = json!({"subject": "Hallo", "body": "Text"});
    assert_eq!(app.client.post(&url).json(&body).send().await.unwrap().status().as_u16(), 403);
    let token = TestApp::csrf_of(&app.get_text("/admin/enterprise").await).expect("csrf");
    let r = app.client.post(&url).header("x-csrf-token", &token).json(&body).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    // Inline-Styles der E-Mail sind erlaubt, sonst nichts
    let csp = r.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.starts_with("default-src 'none'; style-src 'unsafe-inline';") && csp.ends_with("sandbox"), "{csp}");
}

/// Leere Liste = nichts erlaubt, und gRPC prüft dieselbe Freigabe wie JSON-RPC.
#[tokio::test]
async fn access_groups_guard_agents_on_both_transports() {
    init_env();
    let app = TestApp::spawn().await;
    let uid = mkuser("a2a-user@example.org", "user");
    let (kid, key) = mkkey(uid);
    // Port 9 nimmt nichts an: Wer durch die Prüfung kommt, scheitert erst danach
    let aid = db::ex("INSERT INTO a2a_agents(slug, name, endpoint_url, enabled, created_at) VALUES('ag-agent','A','http://127.0.0.1:9/',1,?)", &[&db::now()]);
    db::ex("INSERT INTO a2a_grants(agent_id, key_id) VALUES(?,?)", &[&aid, &kid]);
    let cl = reqwest::Client::new();
    // Loopback-Ziele sperrt erst der SSRF-Schutz: Diese Meldung heißt, die Freigabe wurde bestanden.
    let both = async || {
        let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {}});
        let j = cl.post(app.url("/a2a/ag-agent/rpc")).bearer_auth(&key).json(&rpc).send().await.unwrap().text().await.unwrap();
        let frame = llmrouter::ext::v3::grpc_a2a::encode_frame(json!({"agent": "ag-agent", "payload": {}}).to_string().as_bytes());
        let g = cl.post(app.url("/a2a.v1.AgentService/Invoke")).bearer_auth(&key).body(frame).send().await.unwrap().bytes().await.unwrap();
        (j, String::from_utf8_lossy(&g[5..]).into_owned())
    };
    let passed = |r: &(String, String)| (r.0.contains("SSRF"), r.1.contains("ssrf_blocked"));
    let r = both().await;
    assert_eq!(passed(&r), (true, true), "mit Freigabe und ohne Gruppe erlaubt: {r:?}");

    db::ex("INSERT INTO access_groups(name, models_json, mcp_json, agents_json, updated_at) VALUES('nur-modelle','[\"x/*\"]','[]','[]',?)", &[&db::now()]);
    db::set_setting(&format!("access_group_key_{kid}"), "nur-modelle");
    assert!(access_groups::allows_model(kid, uid, "x/y"));
    assert!(!access_groups::allows_mcp(kid, uid, "docs") && !access_groups::allows_agent(kid, uid, "ag-agent"));
    let r = both().await;
    assert!(r.0.contains("keine Freigabe") && r.1.contains("permission_denied"), "{r:?}");

    db::ex("UPDATE access_groups SET agents_json='[\"*\"]' WHERE name='nur-modelle'", &[]);
    assert_eq!(passed(&both().await), (true, true));
    db::set_setting(&format!("access_group_key_{kid}"), "");
}

/// Update von v2.9.38: Leere Listen hießen „alles“ und werden genau einmal zu `*`.
#[test]
fn old_access_groups_keep_their_meaning() {
    init_env();
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT); \
         CREATE TABLE access_groups(name TEXT PRIMARY KEY, models_json TEXT, mcp_json TEXT, agents_json TEXT, updated_at REAL); \
         INSERT INTO access_groups VALUES('alt','[\"a/*\"]','[]','',0);",
    )
    .unwrap();
    let row = |n: &str| {
        c.query_row("SELECT models_json||mcp_json||agents_json FROM access_groups WHERE name=?", [n], |r| r.get::<_, String>(0)).unwrap()
    };
    access_groups::migrate(&c).unwrap();
    assert_eq!(row("alt"), "[\"a/*\"][\"*\"][\"*\"]");
    c.execute("INSERT INTO access_groups VALUES('neu','[]','[]','[]',0)", []).unwrap();
    access_groups::migrate(&c).unwrap();
    assert_eq!(row("neu"), "[][][]", "neue Gruppen bleiben, wie sie sind");
}

/// Neue Installation: Zahlungs-Webhooks brauchen einen frischen, mitsignierten Zeitstempel.
#[tokio::test]
async fn payment_webhook_needs_a_fresh_signed_timestamp() {
    use hmac::{Hmac, KeyInit, Mac};
    init_env();
    let app = TestApp::spawn().await;
    db::set_setting("payment_webhook_secret_enc", &security::encrypt("whsec-ts"));
    let uid = mkuser("wh-ts@example.org", "user");
    let body = json!({"event_id": "evt-ts-1", "user_id": uid, "amount_usd": 5.0}).to_string();
    let send = async |signed: &str, header: &str| {
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(b"whsec-ts").unwrap();
        mac.update(signed.as_bytes());
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let mut r = reqwest::Client::new().post(app.url("/api/v1/webhooks/payment")).header("x-lr-signature", sig).body(body.clone());
        if !header.is_empty() {
            r = r.header("x-lr-timestamp", header);
        }
        r.send().await.unwrap().status().as_u16()
    };
    let (ts, old) = (format!("{:.0}", db::now()), format!("{:.0}", db::now() - 900.0));
    assert_eq!(send(&body, "").await, 401, "ohne Zeitstempel");
    assert_eq!(send(&body, &ts).await, 401, "Zeitstempel nicht mitsigniert");
    assert_eq!(send(&format!("{old}.{body}"), &old).await, 401, "abgelaufen");
    assert!(db::q1("SELECT 1 FROM payments WHERE user_id=?", &[&uid]).is_none());
    assert_eq!(send(&format!("{ts}.{body}"), &ts).await, 200);
}

/// Ein gesperrter Key ist überall tot: weder eigene Daten lesen noch Sub-Keys oder Sitzungen verändern.
#[tokio::test]
async fn blocked_keys_can_neither_read_nor_change_own_resources() {
    init_env();
    let app = TestApp::spawn().await;
    let (kid, key) = mkkey(mkuser("tot@example.org", "user"));
    let cl = reqwest::Client::new();
    let calls = [
        ("GET", "/v1/key"),
        ("DELETE", "/v1/keys/ephemeral/999999"),
        ("DELETE", "/v1/live/sessions/gibtsnicht"),
        ("GET", "/api/agents"),
        ("GET", "/api/v1/projects"),
        ("GET", "/api/v1/prompts"),
    ];
    let run = async |m: &str, p: &str| cl.request(m.parse().unwrap(), app.url(p)).bearer_auth(&key).send().await.unwrap().status().as_u16();
    for (m, p) in calls {
        let st = run(m, p).await;
        assert!(st == 200 || (m == "DELETE" && st == 404), "{m} {p}: {st}");
    }
    for flag in ["admin_disabled", "org_disabled", "team_disabled"] {
        db::ex(&format!("UPDATE api_keys SET {flag}=1 WHERE id=?"), &[&kid]);
        for (m, p) in calls {
            assert_eq!(run(m, p).await, 403, "{flag}: {m} {p}");
        }
        db::ex(&format!("UPDATE api_keys SET {flag}=0 WHERE id=?"), &[&kid]);
    }
    // Management-Keys verwalten Keys und sehen ihren eigenen Stand, sonst nichts
    db::ex("UPDATE api_keys SET is_mgmt=1 WHERE id=?", &[&kid]);
    assert_eq!(run("GET", "/v1/key").await, 200);
    assert_eq!(run("DELETE", "/v1/live/sessions/gibtsnicht").await, 403);
}

/// `key-rotate` nimmt wie jede Admin-API auch die Browser-Sitzung – mit CSRF-Token.
#[tokio::test]
async fn key_rotation_works_with_admin_session() {
    init_env();
    let app = TestApp::spawn().await;
    let uid = mkuser("rot-admin@example.org", "admin");
    let (kid, _) = mkkey(uid);
    assert_eq!(app.login("rot-admin@example.org").await.status().as_u16(), 303);
    let url = app.url("/api/v1/admin/key-rotate");
    let body = json!({"key_id": kid});
    assert_eq!(app.client.post(&url).json(&body).send().await.unwrap().status().as_u16(), 403);
    let token = TestApp::csrf_of(&app.get_text("/admin/enterprise").await).expect("csrf");
    let r = app.client.post(&url).header("x-csrf-token", &token).json(&body).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.json::<Value>().await.unwrap()["new_key_id"].as_i64().unwrap() > kid);
    let (_, plain) = mkkey(mkuser("rot-user@example.org", "user"));
    assert_eq!(reqwest::Client::new().post(&url).bearer_auth(&plain).json(&body).send().await.unwrap().status().as_u16(), 403);
}

#[tokio::test]
async fn enterprise_page_saves_and_checks_the_cascade() {
    init_env();
    let app = TestApp::spawn().await;
    mkuser("casc-admin@example.org", "admin");
    assert_eq!(app.login("casc-admin@example.org").await.status().as_u16(), 303);
    db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('casc/ui','U','t',1,?)", &[&db::now()]);
    let page = app.get_text("/admin/enterprise").await;
    for part in ["cel-rules", "team-keys", "tag-budgets", "a2a-grants", "cascade_models"] {
        assert!(page.contains(part), "{part} fehlt auf der Seite");
    }
    let token = TestApp::csrf_of(&page).expect("csrf");
    let save = async |v: &str| {
        app.client.post(app.url("/admin/enterprise")).header("origin", app.url("")).form(&[("csrf", token.as_str()), ("cascade_models", v), ("webhook_require_timestamp", "1")]).send().await.unwrap().status().as_u16()
    };
    let r = app.client.post(app.url("/admin/enterprise")).header("origin", app.url("")).header("accept-language", "en")
        .form(&[("csrf", token.as_str()), ("cascade_models", "gibts/nicht")]).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let html = r.text().await.unwrap();
    assert!(html.contains("flash bad") && html.contains("Cascade: model") && html.contains("does not exist"), "Fehlermeldung fehlt oder ist nicht übersetzt");
    assert_eq!(save("casc/ui, gibts/nicht").await, 400);
    assert_eq!(db::get_setting("cascade_models"), "");
    assert_eq!(save(" casc/ui ,casc/ui").await, 200);
    assert_eq!(db::get_setting("cascade_models"), "casc/ui");
    let r = app.client.post(app.url("/admin/enterprise")).header("origin", app.url("")).form(&[("csrf", token.as_str()), ("webhook_require_timestamp", "1")]).send().await.unwrap(); // sonst wäre die Prüfung für parallele Tests aus
    assert!(r.text().await.unwrap().contains("flash ok"), "Bestätigung fehlt");
    db::set_setting("cascade_models", "");
    // Standort-Zusagen für Zusatzdienste: speichern, anzeigen, zurücksetzen
    let geo = async |g: &str, z: bool| {
        let mut f = vec![("csrf", token.as_str()), ("webhook_require_timestamp", "1"), ("mcp_default_geo", g), ("a2a_default_geo", g)];
        f.extend(z.then_some(("mcp_default_zdr", "1")));
        app.client.post(app.url("/admin/enterprise")).header("origin", app.url("")).form(&f).send().await.unwrap().text().await.unwrap()
    };
    let html = geo("eu", true).await;
    assert!(html.contains(r#"<option value="eu" selected>"#) && html.contains(r#"name="mcp_default_zdr" value="1" checked"#));
    assert_eq!((db::get_setting("mcp_default_geo"), db::get_setting("mcp_default_zdr")), ("eu".into(), "1".into()));
    geo("mond", false).await;
    assert_eq!((db::get_setting("a2a_default_geo"), db::get_setting("mcp_default_zdr")), ("eu".into(), "0".into()), "Unbekanntes nicht übernehmen");
    geo("", false).await;
    // JWT-Anmeldung nur mit vollständiger Konfiguration einschalten
    let jwt = async |aud: &str| {
        let f = [("csrf", token.as_str()), ("webhook_require_timestamp", "1"), ("idp_jwt_api_on", "1"), ("idp_jwt_jwks_url", "https://idp.example.org/jwks"), ("idp_jwt_iss", "https://idp.example.org"), ("idp_jwt_aud", aud)];
        app.client.post(app.url("/admin/enterprise")).header("origin", app.url("")).form(&f).send().await.unwrap().status().as_u16()
    };
    assert_eq!((jwt("").await, db::get_setting("idp_jwt_api_on")), (400, "0".into()));
    assert_eq!((jwt("router").await, db::get_setting("idp_jwt_api_on"), db::get_setting("idp_jwt_aud")), (200, "1".into(), "router".into()));
    geo("", false).await;
}
