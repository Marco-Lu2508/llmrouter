//! Budgets unter Last und beim Streaming: jede Kosten-Buchung landet auf Sub-Key, Tag und Projekt.
mod common;

use axum::Router;
use axum::response::IntoResponse;
use axum::routing::post;
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::{Value, json};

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

/// Modell mit einer Route: 1000 $/M rein und raus, damit wenige Tokens messbar kosten.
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

/// Antwortet als SSE oder JSON (100 + 100 Tokens = 0,20 $).
fn upstream() -> Router {
    Router::new().fallback(post(|axum::Json(b): axum::Json<Value>| async move {
        let usage = json!({"prompt_tokens": 100, "completion_tokens": 100, "total_tokens": 200});
        if b["stream"] == json!(true) {
            let c1 = json!({"id": "x", "object": "chat.completion.chunk", "model": "up", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "hallo"}}]});
            let c2 = json!({"id": "x", "object": "chat.completion.chunk", "model": "up", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage});
            return ([("content-type", "text/event-stream")], format!("data: {c1}\n\ndata: {c2}\n\ndata: [DONE]\n\n")).into_response();
        }
        axum::Json(json!({"id": "x", "object": "chat.completion", "model": "up",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}], "usage": usage}))
        .into_response()
    }))
}

async fn wait_for(what: &str, f: impl Fn() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    panic!("nicht eingetreten: {what}");
}

#[tokio::test]
async fn streamed_costs_reach_every_budget() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(upstream()).await;
    mkmodel("bud/stream", &up.base);
    let uid = mkuser("bud-stream@example.org", "user");
    let (_, key) = mkkey(uid);
    db::ex("INSERT INTO tag_budgets(tag, max_daily_cost, spent_today, day_ts) VALUES('bud-stream',50,0,0)", &[]);
    let pid = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, allowed_models, created_at) VALUES(?,'bud-stream',50,'',?)", &[&uid, &db::now()]);
    let cl = reqwest::Client::new();
    let r = cl.post(app.url("/v1/keys/ephemeral")).bearer_auth(&key).json(&json!({"max_cost": 5.0})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let sub = r.json::<Value>().await.unwrap()["key"].as_str().unwrap().to_string();
    for stream in [false, true] {
        let before = |sql: &str| db::q1(sql, &[]).map(|r| r.f64("s")).unwrap_or(0.0);
        let tag = "SELECT spent_today s FROM tag_budgets WHERE tag='bud-stream'";
        let prj = format!("SELECT spent s FROM project_spend WHERE project_id={pid}");
        let eph = format!("SELECT used_cost s FROM ephemeral_keys WHERE user_id={uid}");
        let (t0, p0, e0) = (before(tag), before(&prj), before(&eph));
        let r = cl
            .post(app.url("/v1/chat/completions"))
            .bearer_auth(&sub)
            .header("x-lr-tags", "bud-stream")
            .header("x-lr-project", pid.to_string())
            .json(&json!({"model": "bud/stream", "stream": stream, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 100}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let _ = r.text().await.unwrap();
        for (name, sql, old) in [("Tag", tag, t0), ("Projekt", prj.as_str(), p0), ("Sub-Key", eph.as_str(), e0)] {
            wait_for(&format!("{name}-Buchung, stream={stream}"), || (before(sql) - old - 0.2).abs() < 1e-6).await;
        }
    }
}

/// Upstream, der jeden Body mitschreibt; `slow` hält parallele Requests gleichzeitig offen, `empty` antwortet leer.
fn recorder(slow: bool, empty: bool) -> (Router, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let l = log.clone();
    let r = Router::new().fallback(post(move |axum::Json(b): axum::Json<Value>| {
        let l = l.clone();
        async move {
            l.lock().unwrap().push(b);
            if slow {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            }
            axum::Json(json!({"id": "x", "object": "chat.completion", "model": "up",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": if empty { "" } else { "ok" }}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 100, "total_tokens": 200}}))
        }
    }));
    (r, log)
}

fn req(app: &TestApp, key: &str, model: &str, text: &str) -> reqwest::RequestBuilder {
    reqwest::Client::new()
        .post(app.url("/v1/chat/completions"))
        .bearer_auth(key)
        .json(&json!({"model": model, "messages": [{"role": "user", "content": text}], "max_tokens": 100}))
}

/// Zehn gleichzeitige Requests à ≥ 0,10 $ auf ein Budget von 0,25 $: höchstens zwei dürfen durch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_requests_cannot_overrun_budgets() {
    init_env();
    let app = TestApp::spawn().await;
    let (r, log) = recorder(true, false);
    let up = FakeUpstream::spawn(r).await;
    mkmodel("bud/par", &up.base);
    let uid = mkuser("bud-par@example.org", "user");
    let (_, key) = mkkey(uid);
    db::ex("INSERT INTO tag_budgets(tag, max_daily_cost, spent_today, day_ts) VALUES('bud-par',0.25,0,0)", &[]);
    let all = (0..10).map(|i| req(&app, &key, "bud/par", &format!("hi {i}")).header("x-lr-tags", "bud-par").send());
    let st: Vec<u16> = futures::future::join_all(all).await.into_iter().map(|r| r.unwrap().status().as_u16()).collect();
    let ok = st.iter().filter(|s| **s == 200).count();
    assert!((1..=2).contains(&ok), "{st:?}");
    assert_eq!(st.iter().filter(|s| **s == 402).count(), 10 - ok, "{st:?}");
    assert_eq!(log.lock().unwrap().len(), ok, "abgelehnte Requests erreichen den Anbieter nicht");
    wait_for("Reservierung frei", || llmrouter::ext::v3::ledger::inflight("tag:bud-par") == 0.0).await;
}

/// `X-LR-Max-Cost` richtet sich nach diesem Request, nicht nach pauschal 1000 + 1000 Tokens (= 2 $ bei diesen Preisen).
#[tokio::test]
async fn max_cost_uses_the_real_estimate() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(upstream()).await;
    mkmodel("bud/sla", &up.base);
    let (_, key) = mkkey(mkuser("bud-sla@example.org", "user"));
    let st = async |text: &str| req(&app, &key, "bud/sla", text).header("x-lr-max-cost", "1.0").send().await.unwrap().status().as_u16();
    assert_eq!(st("hi").await, 200, "kleiner Request");
    assert_eq!(st(&"wort ".repeat(20_000)).await, 402, "großer Prompt");
}

/// Kaskade und Shadow bekommen den Original-Body: genau ein bzw. kein Canary-Marker.
#[tokio::test]
async fn cascade_and_shadow_get_the_original_prompt() {
    init_env();
    let app = TestApp::spawn().await;
    let (r, _) = recorder(false, true);
    let first = FakeUpstream::spawn(r).await;
    let (r, seen) = recorder(false, false);
    let second = FakeUpstream::spawn(r).await;
    mkmodel("bud/klein", &first.base);
    mkmodel("bud/gross", &second.base);
    let uid = mkuser("bud-casc@example.org", "user");
    let (_, key) = mkkey(uid);
    db::set_setting("canary_firewall_on", "1");
    let r = req(&app, &key, "bud/klein", "hi").header("x-lr-cascade", "1").header("x-lr-cascade-model", "bud/gross").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers().get("x-lr-cascade-escalated").and_then(|v| v.to_str().ok()), Some("empty_response"));
    let marks = |v: &Value| v.to_string().matches("lr-cnr-").count();
    assert_eq!(seen.lock().unwrap().iter().map(marks).collect::<Vec<_>>(), [1]);

    seen.lock().unwrap().clear();
    db::ex("INSERT INTO shadow_rules(source_model, target_model, target_geo, sample_pct, max_daily_cost, enabled) VALUES('bud/klein','bud/gross','global',100,5,1)", &[]);
    assert_eq!(req(&app, &key, "bud/klein", "hi").send().await.unwrap().status().as_u16(), 200);
    wait_for("Shadow-Request", || !seen.lock().unwrap().is_empty()).await;
    db::set_setting("canary_firewall_on", "0");
    db::ex("DELETE FROM shadow_rules WHERE source_model='bud/klein'", &[]);
    assert_eq!(seen.lock().unwrap().iter().map(marks).collect::<Vec<_>>(), [0]);
}

/// Eine Route in `europe-west3` ist EU: Ihre Prompts gehen nie an ein globales Shadow-Modell.
#[tokio::test]
async fn shadow_respects_the_region_of_the_served_route() {
    init_env();
    let app = TestApp::spawn().await;
    let main = FakeUpstream::spawn(upstream()).await;
    let (r, seen) = recorder(false, false);
    let shadow = FakeUpstream::spawn(r).await;
    mkmodel("geo/haupt", &main.base);
    mkmodel("geo/welt", &shadow.base);
    let (_, key) = mkkey(mkuser("geo-shadow@example.org", "user"));
    // Die Regel behauptet EU, das Zielmodell hat aber nur eine globale Route
    db::ex("INSERT INTO shadow_rules(source_model, target_model, target_geo, sample_pct, max_daily_cost, enabled) VALUES('geo/haupt','geo/welt','eu',100,5,1)", &[]);
    db::ex("UPDATE providers SET region='europe-west3' WHERE name='geo/haupt'", &[]);
    for geo in ["eu", "global"] {
        db::ex("UPDATE shadow_rules SET target_geo=? WHERE source_model='geo/haupt'", &[&geo]);
        assert_eq!(req(&app, &key, "geo/haupt", "geheim").send().await.unwrap().status().as_u16(), 200);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(seen.lock().unwrap().is_empty(), "EU-Prompt an globale Route gespiegelt");
    // Gegenprobe: Ohne EU-Region läuft derselbe Vergleich
    db::ex("UPDATE providers SET region='' WHERE name='geo/haupt'", &[]);
    assert_eq!(req(&app, &key, "geo/haupt", "offen").send().await.unwrap().status().as_u16(), 200);
    wait_for("Shadow-Request", || !seen.lock().unwrap().is_empty()).await;
    db::ex("DELETE FROM shadow_rules WHERE source_model='geo/haupt'", &[]);
}

/// Wird der Parent-Key enger gefasst, gilt das sofort für schon ausgestellte Sub-Keys.
#[tokio::test]
async fn sub_keys_follow_later_parent_restrictions() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(upstream()).await;
    mkmodel("eph/a", &up.base);
    mkmodel("eph/b", &up.base);
    let (kid, key) = mkkey(mkuser("eph-live@example.org", "user"));
    let r = reqwest::Client::new().post(app.url("/v1/keys/ephemeral")).bearer_auth(&key).json(&json!({"max_cost": 5.0})).send().await.unwrap();
    let sub = r.json::<Value>().await.unwrap()["key"].as_str().unwrap().to_string();
    let st = async |m: &str| req(&app, &sub, m, "hi").send().await.unwrap().status().as_u16();
    assert_eq!(st("eph/b").await, 200);
    db::ex("UPDATE api_keys SET allowed_models='[\"eph/a\"]' WHERE id=?", &[&kid]);
    assert_eq!((st("eph/a").await, st("eph/b").await), (200, 403));
    db::ex("UPDATE api_keys SET ip_allowlist='203.0.113.7' WHERE id=?", &[&kid]);
    assert_eq!(st("eph/a").await, 403);
}

/// Eine abgelaufene Abo-Periode sperrt niemanden bis zum stündlichen Aufräumen.
#[tokio::test]
async fn expired_subscription_period_restarts_at_once() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(upstream()).await;
    mkmodel("abo/x", &up.base);
    let uid = mkuser("abo-reset@example.org", "user");
    let (_, key) = mkkey(uid);
    let now = db::now();
    db::ex("INSERT INTO user_subscriptions(user_id, plan_name, quota_usd, used_usd, reset_at, updated_at) VALUES(?,'Basis',5,5,?,?)", &[&uid, &(now + 900.0), &now]);
    assert_eq!(req(&app, &key, "abo/x", "hi").send().await.unwrap().status().as_u16(), 402);
    db::ex("UPDATE user_subscriptions SET reset_at=? WHERE user_id=?", &[&(now - 1.0), &uid]);
    assert_eq!(req(&app, &key, "abo/x", "hi").send().await.unwrap().status().as_u16(), 200);
}

/// Alle Sessions beenden entwertet auch Cookies, die nicht in `user_sessions` stehen.
#[tokio::test]
async fn revoke_all_kills_unlisted_cookies() {
    init_env();
    let app = TestApp::spawn().await;
    let uid = mkuser("slo-alt@example.org", "user");
    assert_eq!(app.login("slo-alt@example.org").await.status().as_u16(), 303);
    db::ex("DELETE FROM user_sessions WHERE user_id=?", &[&uid]);
    assert_eq!(app.get("/settings/account").await.status().as_u16(), 200);
    llmrouter::ext::security_ext::sessions::revoke_all(uid);
    assert_ne!(app.get("/settings/account").await.status().as_u16(), 200);
}

/// Bilder unterliegen denselben Budgets und CEL-Regeln wie der Chat – abgelehnt wird vor dem Anbieter.
#[tokio::test]
async fn media_requests_follow_budgets_and_rules() {
    init_env();
    let app = TestApp::spawn().await;
    let (r, seen) = recorder(false, false);
    let up = FakeUpstream::spawn(r).await;
    mkmodel("bud/bild", &up.base);
    db::ex("UPDATE models SET output_modalities='image' WHERE slug='bud/bild'", &[]);
    let pricing = json!({"kind": "image", "api": "openrouter", "items": [{"billable": "output_image", "unit": "image", "variant": null, "price": 0.05}]}).to_string();
    db::ex("UPDATE routes SET media_pricing=? WHERE model_id=(SELECT id FROM models WHERE slug='bud/bild')", &[&pricing]);
    let (kid, key) = mkkey(mkuser("bud-bild@example.org", "user"));
    db::ex("INSERT INTO tag_budgets(tag, max_daily_cost, spent_today, day_ts) VALUES('bud-bild',0.01,0,0)", &[]);
    let send = async |tag: &str| {
        let r = reqwest::Client::new().post(app.url("/v1/images/generations")).bearer_auth(&key).header("x-lr-tags", tag);
        let r = r.json(&json!({"model": "bud/bild", "prompt": "ein Pferd"})).send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let (st, body) = send("bud-bild").await;
    assert_eq!(st, 402, "{body}");
    let id = db::ex("INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES('bild-t',?,'block',1,1,?)", &[&format!("key_id == {kid} && prompt_chars == 9"), &db::now()]);
    let (st, body) = send("frei").await;
    db::ex("DELETE FROM cel_rules WHERE id=?", &[&id]);
    assert_eq!(st, 403, "{body}");
    assert!(seen.lock().unwrap().is_empty(), "abgelehnte Requests erreichen den Anbieter nicht");
    let (st, body) = send("frei").await;
    assert!(![402, 403].contains(&st), "{st} {body}");
    assert_eq!(seen.lock().unwrap().len(), 1, "erlaubter Request geht raus: {st} {body}");
}

/// Upstream mit festem Antworttext (oder Status) und Zähler.
fn says(status: u16, text: &'static str) -> (Router, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = n.clone();
    let r = Router::new().fallback(post(move |axum::Json(b): axum::Json<Value>| {
        c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            let usage = json!({"prompt_tokens": 100, "completion_tokens": 100, "total_tokens": 200});
            if status == 200 && b["stream"] == json!(true) {
                let c1 = json!({"id": "x", "object": "chat.completion.chunk", "model": "up", "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}}]});
                let c2 = json!({"id": "x", "object": "chat.completion.chunk", "model": "up", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage});
                return ([("content-type", "text/event-stream")], format!("data: {c1}\n\ndata: {c2}\n\ndata: [DONE]\n\n")).into_response();
            }
            let body = json!({"id": "x", "object": "chat.completion", "model": "up", "usage": usage,
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]});
            (axum::http::StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
        }
    }));
    (r, n)
}

/// Ein kleines Budget sperrt nicht ab dem ersten Request, nur weil der Client kein `max_tokens` nennt.
#[tokio::test]
async fn small_budget_allows_requests_without_max_tokens() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(upstream()).await;
    mkmodel("bud/klein1", &up.base); // max. Ausgabe 1000 Tokens = 1 $
    let (_, key) = mkkey(mkuser("bud-klein1@example.org", "user"));
    db::ex("INSERT INTO tag_budgets(tag, max_daily_cost, spent_today, day_ts) VALUES('bud-klein1',0.3,0,0)", &[]);
    let send = async |max: Option<i64>| {
        let mut b = json!({"model": "bud/klein1", "messages": [{"role": "user", "content": format!("hi {max:?}")}]});
        if let Some(m) = max {
            b["max_tokens"] = json!(m);
        }
        let r = reqwest::Client::new().post(app.url("/v1/chat/completions")).bearer_auth(&key).header("x-lr-tags", "bud-klein1").json(&b).send().await.unwrap();
        r.status().as_u16()
    };
    assert_eq!(send(Some(1000)).await, 402, "eigene Obergrenze passt nicht ins Budget");
    assert_eq!(send(None).await, 200);
    assert_eq!(send(None).await, 200, "0,20 von 0,30 $ verbraucht");
    assert_eq!(send(None).await, 402, "Budget erreicht");
}

/// Shadow: harter Tagesdeckel ab dem ersten Request, echte Kosten auch bei Anthropic-Zielen, kein Vergleich für BYOK-Teams.
#[tokio::test]
async fn shadow_budget_is_strict_and_counts_anthropic_usage() {
    init_env();
    let app = TestApp::spawn().await;
    let main = FakeUpstream::spawn(upstream()).await;
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let l = seen.clone();
    let an = FakeUpstream::spawn(Router::new().fallback(post(move |h: axum::http::HeaderMap, axum::Json(b): axum::Json<Value>| {
        l.lock().unwrap().push(format!("{} {}", h.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or("-"), b["messages"][0]["content"]));
        async { axum::Json(json!({"id": "m", "type": "message", "role": "assistant", "model": "up", "stop_reason": "end_turn",
            "content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 100, "output_tokens": 100}})) }
    }))).await;
    mkmodel("sh/quelle", &main.base);
    mkmodel("sh/ziel", &an.base);
    db::ex("UPDATE providers SET type='anthropic' WHERE name='sh/ziel'", &[]);
    let uid = mkuser("sh-an@example.org", "user");
    let (kid, key) = mkkey(uid);
    db::ex("INSERT INTO shadow_rules(source_model, target_model, target_geo, sample_pct, max_daily_cost, enabled) VALUES('sh/quelle','sh/ziel','global',100,0.05,1)", &[]);
    let send = async |text: &str| assert_eq!(req(&app, &key, "sh/quelle", text).send().await.unwrap().status().as_u16(), 200);

    send("zu teuer").await; // max_tokens 100 = mindestens 0,10 $ bei 0,05 $ Deckel
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(seen.lock().unwrap().is_empty(), "Deckel übergangen");

    db::ex("UPDATE shadow_rules SET max_daily_cost=5 WHERE source_model='sh/quelle'", &[]);
    send("passt").await;
    let cost = || db::q1("SELECT shadow_cost c FROM shadow_results WHERE shadow_model='sh/ziel'", &[]).map(|r| r.f64("c"));
    wait_for("Shadow-Ergebnis", || cost().is_some()).await;
    assert!((cost().unwrap() - 0.2).abs() < 1e-6, "{:?}", cost());
    assert!(seen.lock().unwrap()[0].starts_with("sk-up "), "{:?}", seen.lock().unwrap());

    db::ex("UPDATE api_keys SET team_id=987001 WHERE id=?", &[&kid]);
    db::ex("INSERT INTO teams(id, name, slug, created_at) VALUES(987001,'sh-team','sh-team',?)", &[&db::now()]);
    db::ex("INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(987001,?,'member',?)", &[&uid, &db::now()]);
    db::ex("INSERT INTO team_provider_keys(team_id, provider, key_enc, updated_at) VALUES(987001,'anthropic',?,?)", &[&security::encrypt("sk-team"), &db::now()]);
    send("team").await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(seen.lock().unwrap().len(), 1, "BYOK-Team darf nicht gespiegelt werden");
    db::ex("DELETE FROM shadow_rules WHERE source_model='sh/quelle'", &[]);
}

/// `router/cascade` arbeitet die eingerichtete Liste ab – ohne Zusatz-Header, auch als Stream.
#[tokio::test]
async fn router_cascade_walks_the_configured_steps() {
    init_env();
    let app = TestApp::spawn().await;
    let (_, key) = mkkey(mkuser("casc-liste@example.org", "user"));
    assert_eq!(req(&app, &key, "router/cascade", "leer").send().await.unwrap().status().as_u16(), 404, "nicht eingerichtet");
    let mut hits = Vec::new();
    let mut ups = Vec::new();
    for (slug, st, text) in [("ca/tot", 500, ""), ("ca/leer", 200, ""), ("ca/nein", 200, "I cannot fulfill this request."), ("ca/gut", 200, "Antwort")] {
        let (r, n) = says(st, text);
        let up = FakeUpstream::spawn(r).await;
        mkmodel(slug, &up.base);
        hits.push(n);
        ups.push(up);
    }
    db::set_setting("cascade_models", "ca/tot, ca/leer, ca/nein, ca/gut");
    let count = || hits.iter().map(|h| h.load(std::sync::atomic::Ordering::SeqCst)).collect::<Vec<_>>();

    let r = req(&app, &key, "router/cascade", "eins").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["x-lr-cascade-escalated"], "empty_response");
    let v: Value = r.json().await.unwrap();
    assert_eq!((v["model"].as_str(), v["choices"][0]["message"]["content"].as_str()), (Some("ca/gut"), Some("Antwort")));
    assert_eq!(count()[1..], [1, 1, 1]);

    let stream = async |model: &str, text: &str| {
        let r = reqwest::Client::new().post(app.url("/v1/chat/completions")).bearer_auth(&key).header("x-lr-cascade", "1");
        let r = r.json(&json!({"model": model, "stream": true, "messages": [{"role": "user", "content": text}], "max_tokens": 100})).send().await.unwrap();
        assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
        let verdict = r.headers().get("x-lr-cascade-verdict").map(|v| v.to_str().unwrap().to_string());
        (r.text().await.unwrap(), verdict)
    };
    let (t, _) = stream("router/cascade", "zwei").await;
    assert!(t.contains("Antwort") && t.contains("[DONE]") && !t.contains("cannot fulfill"), "{t}");
    // Taugt schon die erste Antwort, wird sie nachträglich als Stream ausgespielt und nichts eskaliert
    let before = count();
    let (t, v) = stream("ca/gut", "drei").await;
    assert!(t.contains("Antwort") && t.contains("[DONE]") && v.is_none(), "{t}");
    assert_eq!(count()[3], before[3] + 1);
    assert_eq!(count()[..3], before[..3]);
    // Alle weiteren Stufen fallen aus: lieber die erste Antwort als ein Fehler
    db::set_setting("cascade_models", "ca/nein, ca/tot");
    let r = req(&app, &key, "router/cascade", "vier").send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.headers()["x-lr-cascade-verdict"].to_str().unwrap()), (200, "low_confidence_or_refusal"));
    // Nur freigegebene Modelle
    db::ex("UPDATE api_keys SET allowed_models='[\"ca/gut\"]' WHERE key_hash=?", &[&security::hash_key(&key)]);
    assert_eq!(req(&app, &key, "router/cascade", "fünf").send().await.unwrap().status().as_u16(), 404);
    db::set_setting("cascade_models", "");
}

/// Hält ein anderer Prozess den Schreib-Lock, warten Schreibzugriffe – die Tokio-Worker (und damit Streams) nicht.
/// Blockierte ein Schreibzugriff wirklich, scheiterte jeder Versuch; der beste von dreien blendet Ausreißer der Maschine aus.
#[test]
fn write_lock_does_not_stall_async_workers() {
    init_env();
    let limit = std::time::Duration::from_millis(250);
    let gaps: Vec<_> = (0..3).map(|_| longest_pause_under_write_lock(|k| db::set_setting(k, "1"))).scan(false, |done, g| (!std::mem::replace(done, g < limit)).then_some(g)).collect();
    assert!(gaps.iter().any(|g| *g < limit), "Worker blockiert: {gaps:?}");
}

/// Längste Pause eines 10-ms-Tickers, während sechs Schreiber auf zwei Workern gegen einen fremden Schreib-Lock laufen.
fn longest_pause_under_write_lock(write: fn(&str)) -> std::time::Duration {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let path = common::db_dir().join("t.db");
    let (tx, rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let c = rusqlite::Connection::open(path).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(30)).unwrap();
        c.execute_batch("BEGIN IMMEDIATE").unwrap();
        tx.send(()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1200));
        c.execute_batch("COMMIT").unwrap();
    });
    rx.recv().unwrap();
    let gap = rt.block_on(async {
        // Mehr wartende Schreiber als Worker
        let t0 = std::time::Instant::now();
        let writers: Vec<_> = (0..6).map(|i| tokio::spawn(async move { write(&format!("lock_test_{i}")) })).collect();
        let tick = tokio::spawn(async move {
            let (mut last, mut max) = (t0, std::time::Duration::ZERO); // ab Beginn: auch ein Ticker, der nie drankommt, zählt
            loop {
                max = max.max(last.elapsed());
                last = std::time::Instant::now();
                if t0.elapsed() >= std::time::Duration::from_millis(1000) {
                    return max;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
        let max = tick.await.unwrap();
        for w in writers {
            w.await.unwrap();
        }
        assert!(t0.elapsed() >= std::time::Duration::from_millis(900), "Schreiber mussten nicht warten – Test prüft nichts");
        max
    });
    holder.join().unwrap();
    gap
}

/// Meldungen der Enterprise-Module kommen bei englischen Clients auf Englisch an, auch mit eingesetzten Werten.
#[test]
fn enterprise_messages_are_translated() {
    let en = |s: &str| llmrouter::ui::msgs::to_en(s).unwrap_or_default();
    assert_eq!(en("Tag-Tagesbudget für 'team-a' erreicht (1.0000/1.00 USD)"), "Daily tag budget for 'team-a' reached (1.0000/1.00 USD)");
    assert_eq!(
        en("Pro-Modell-Tagesbudget für 'a/b' reicht nicht (0.1000/0.30 USD, laufende Requests 0.0000, dieser bis 1.0000) – ein kleineres max_tokens senkt die Schätzung"),
        "Daily model budget for 'a/b' is not sufficient (0.1000/0.30 USD, running requests 0.0000, this one up to 1.0000) – a smaller max_tokens lowers the estimate"
    );
    assert_eq!(en("API-Key ist gesperrt"), "API key is blocked");
    assert_eq!(en("CEL-Regel 'x' ist fehlerhaft und blockiert den Request: Ungültige Zahl"), "CEL rule 'x' is faulty and blocks the request: Invalid number");
}
