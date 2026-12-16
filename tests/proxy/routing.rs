//! Routing-Begründung, Warteschlange/2. Durchgang, Provider-Konto-Probleme + Vorfilter, Key-Limits, Endpunkte
//! (/v1/models, /v1/key, /generation, count_tokens), Fehlerformate.
use llmrouter::core::{self, Route};
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;

use crate::formats::paid_user;

fn one(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "hi"}]})
}

fn mk_provider(name: &str, label: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,'openai',?,?,1,?)",
        &[&name, &label, &base, &llmrouter::security::encrypt("sk-t"), &now()],
    )
}

fn mk_model(slug: &str) -> i64 {
    db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
    db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'test',1,?)", &[&slug, &slug, &now()])
}

fn rt(mid: i64, pid: i64, up: &str, pin: f64, pout: f64, enabled: i64) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,?)",
        &[&mid, &pid, &up, &pin, &pout, &enabled],
    )
}

#[tokio::test]
async fn test_route_reason_logged_and_shown() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (_u, _k, key) = paid_user("why@example.org", true);
    let mid = mk_model("test/why");
    let pc = mk_provider("cheapw", "Cheap W", &format!("{}/oa/v1", sc.up.base));
    let pp = mk_provider("priceyw", "Pricey W", &format!("{}/oa/v1", sc.up.base));
    let pd = mk_provider("downw", "Down W", &format!("{}/down/v1", sc.up.base));
    let rc = rt(mid, pc, "gpt-x", 0.1, 0.2, 1);
    let rp = rt(mid, pp, "gpt-x", 1.0, 2.0, 1);
    let rd = rt(mid, pd, "gpt-x", 0.05, 0.1, 0);
    let last = || db::q1("SELECT * FROM usage WHERE model='test/why' ORDER BY id DESC LIMIT 1", &[]).unwrap();
    // 1) Standard: günstigster
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/why")).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["provider"], "Cheap W");
    let u = last();
    assert!(u.str("route_why") == "price" && u.str("route_note").contains("Günstigster") && u.str("best_provider") == "Cheap W");
    assert!((u.f64("est_route") - u.f64("est_best")).abs() < 1e-12);
    let g: Value = app
        .client
        .get(app.url(&format!("/api/v1/generation?id={}", u.str("gen_id"))))
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(g["data"]["router"]["reason"], "price");
    assert_eq!(g["data"]["router"]["cheapest_provider"], "Cheap W");
    // 2) :nitro → nach Durchsatz (Pricey bekommt Messwerte, Cheap ist langsam)
    for (rid, tps) in [(rp, 500.0), (rc, 5.0)] {
        for _ in 0..3 {
            let mut kw = db::Row::new();
            for (k, v) in [
                ("user_id", json!(1)), ("key_id", json!(1)), ("model", json!("test/why")), ("route_id", json!(rid)), ("provider", json!("x")),
                ("status", json!(200)), ("tps", json!(tps)), ("completion_tokens", json!(100)), ("stream", json!(1)), ("prompt_tokens", json!(10)), ("cost", json!(0)),
            ] {
                kw.insert(k.into(), v);
            }
            core::record_usage(kw);
        }
    }
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/why:nitro")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["provider"], "Pricey W");
    let u = last();
    assert!(u.str("route_why") == "sort" && u.str("route_note").contains(":nitro") && u.str("best_provider") == "Cheap W" && u.f64("est_route") > u.f64("est_best"), "{u:?}");
    // 3) provider.order
    let mut b = one("test/why");
    b["provider"] = json!({"order": ["priceyw"]});
    assert_eq!(post_json(&app, "/v1/chat/completions", &key, &b).await.status(), 200);
    let u = last();
    assert!(u.str("route_why") == "order" && u.str("route_note").contains("priceyw"));
    // 4) Fallback: billigster ist kaputt (503) → nächster, Versuch 2 als „fallback“ markiert
    db::ex("UPDATE routes SET enabled=1 WHERE id=?", &[&rd]);
    core::reset_caches();
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/why")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["provider"], "Cheap W");
    let gid = last().str("gen_id").to_string();
    let rows = db::q("SELECT * FROM usage WHERE gen_id=? ORDER BY id", &[&gid]);
    assert_eq!(rows.iter().map(|x| x.str("provider").to_string()).collect::<Vec<_>>(), vec!["downw", "cheapw"]);
    assert!(rows[0].str("route_why") == "price" && rows[1].str("route_why") == "fallback" && rows[1].str("route_note").contains("Down W antwortete 503"));
    db::ex("UPDATE routes SET enabled=0 WHERE id IN (?,?,?)", &[&rc, &rp, &rd]);
}

#[tokio::test]
async fn test_fewer_errors_queue_retry_account_context() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (_u, _k, key) = paid_user("robust@example.org", true);
    let mid = mk_model("test/robust");
    let pf = mk_provider("flakyp", "Flaky", &format!("{}/flaky/v1", sc.up.base));
    let pb = mk_provider("brokep", "Broke R", &format!("{}/broke/v1", sc.up.base));
    let pg = mk_provider("goodr", "Good R", &format!("{}/oa/v1", sc.up.base));
    let rf = rt(mid, pf, "gpt-x", 0.1, 0.1, 1);
    let rb = rt(mid, pb, "x", 0.01, 0.01, 0);
    let rg = rt(mid, pg, "gpt-x", 5.0, 5.0, 0);
    db::ex("UPDATE routes SET context_length=50000 WHERE id IN (?,?,?)", &[&rf, &rb, &rg]);
    let body = one("test/robust");
    // 1) einziger Provider überlastet (429) → kurz warten, 2. Durchgang klappt, Client sieht 200 (retry-after 1 s, Wartezeit ≤ 4 s)
    *FLAKY.lock() = 0;
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    assert_eq!(r.status(), 200);
    assert_eq!(*FLAKY.lock(), 2);
    llmrouter::proxy::upstream::RATE_COOL.lock().remove(&rf);
    // 2) Provider-Konto leer (402) → nächster; danach 10 min nach hinten (kein erneuter Versuch)
    db::ex("UPDATE routes SET enabled=1 WHERE id IN (?,?)", &[&rb, &rg]);
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&rf]);
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["provider"], "Good R");
    let n_b = || db::q1("SELECT COUNT(*) n FROM usage WHERE route_id=?", &[&rb]).unwrap().i64("n");
    let n0 = n_b();
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    assert_eq!(r.status(), 200);
    assert_eq!(n_b(), n0);
    // wiederholter 402 ohne Guthaben-API → Konto gestaffelt ganz raus (funds::BLOCK_STEPS, nicht nur ans Ende)
    assert_eq!(db::q1("SELECT p.funds_ok FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.id=?", &[&rb]).unwrap().i64("funds_ok"), 0);
    db::ex("UPDATE providers SET funds_ok=NULL", &[]);
    // 3) Prompt viel größer als jeder Kontext → 400 context_length_exceeded statt Provider-Fehler
    let big = json!({"model": "test/robust", "messages": [{"role": "user", "content": "wort ".repeat(200000)}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &big).await;
    assert_eq!(r.status(), 400);
    let t = r.text().await.unwrap();
    assert!(t.contains("Prompt zu lang") && t.contains("context_length_exceeded"));
    assert_eq!(db::q1("SELECT provider, route_why FROM usage WHERE model='test/robust' ORDER BY id DESC LIMIT 1", &[]).unwrap().str("route_why"), "limit");
    db::ex("UPDATE routes SET enabled=0 WHERE id IN (?,?,?)", &[&rf, &rb, &rg]);
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
}

#[tokio::test]
async fn test_provider_account_problems_and_prefilters() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (_u, _k, key) = paid_user("acct@example.org", true);
    let mid = mk_model("test/fallback");
    let broke = mk_provider("broke", "Broke Inc", &format!("{}/broke/v1", sc.up.base));
    let good = mk_provider("goodp", "Good", &format!("{}/oa/v1", sc.up.base));
    let rb = rt(mid, broke, "x", 0.1, 0.2, 1);
    let rg = rt(mid, good, "gpt-x", 1.0, 2.0, 1);
    db::ex("UPDATE routes SET context_length=100000 WHERE id=?", &[&rg]);
    let body = one("test/fallback");
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["provider"], "Good");
    assert_eq!(db::q1("SELECT status FROM usage WHERE route_id=? ORDER BY id DESC LIMIT 1", &[&rb]).unwrap().i64("status"), 402);
    // nur noch der kaputte Provider → 502 ohne Guthaben-/Billing-Text
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&rg]);
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    db::ex("UPDATE providers SET funds_ok=NULL", &[]);
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    let st = r.status().as_u16();
    let t = r.text().await.unwrap();
    assert!((st == 502 || st == 503) && t.contains("nicht verfügbar") && !t.contains("balance") && !t.contains("top-up"), "{st} {t}");
    db::ex("UPDATE routes SET enabled=1 WHERE id=?", &[&rg]);
    db::ex("UPDATE providers SET funds_ok=NULL", &[]);
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    // Kontext-Vorfilter: Prompt größer als der Kontext von „Broke“ → Broke wird gar nicht erst versucht
    db::ex("UPDATE routes SET context_length=1000 WHERE id=?", &[&rb]);
    let n = || db::q1("SELECT COUNT(*) n FROM usage WHERE route_id=?", &[&rb]).unwrap().i64("n");
    let n0 = n();
    let big = json!({"model": "test/fallback", "messages": [{"role": "user", "content": "wort ".repeat(2000)}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &big).await;
    assert_eq!(r.status(), 200);
    assert_eq!(n(), n0); // Broke gar nicht erst versucht
    // Bilder: Endpoint als „keine Bilder“ markiert → übersprungen
    db::ex("UPDATE routes SET context_length=NULL, no_images=? WHERE id=?", &[&now(), &rb]);
    let img = json!({"model": "test/fallback", "messages": [{"role": "user", "content": [
        {"type": "text", "text": "was ist das"}, {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{}", "A".repeat(600))}}]}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &img).await;
    assert_eq!(r.status(), 200);
    assert_eq!(n(), n0);
    // Endpoint ohne automatisches Caching: Cache-Treffer nur mit cache_control
    let rr = Route {
        route_id: 1, price_in: 1.0, price_out: 1.0, price_cache_read: Some(0.1), ptype: "openrouter".into(), upstream_model: "a/b@c".into(), implicit_cache: Some(0), ..Route::default()
    };
    let pf = core::stats::Profile { prompt: 10000, prefix: 9000, out: 0, cc: false, rate: 0.95, rate_src: "", raw: 0 };
    assert!((core::stats::est_cost(&rr, &pf, None, true, false) - 0.01).abs() < 1e-12);
    assert!(core::stats::est_cost(&rr, &core::stats::Profile { cc: true, ..pf.clone() }, None, true, false) < 0.01);
    db::ex("UPDATE routes SET enabled=0 WHERE id IN (?,?)", &[&rb, &rg]);
    db::ex("UPDATE providers SET funds_ok=NULL", &[]);
}

#[tokio::test]
async fn test_key_limits_expiry_models_rpm() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, kid, key) = paid_user("limits@example.org", true);
    db::ex(
        "UPDATE api_keys SET name='limitiert', limit_cost=0.000001, limit_reset='daily', rpm=2, allowed_models=?, expires_at=? WHERE id=?",
        &[&json!(["openai/gpt-x"]).to_string(), &(now() + 7.0 * 86400.0), &kid],
    );
    let chat = |m: &str| json!({"model": m, "messages": [{"role": "user", "content": "hi"}]});
    // nicht erlaubtes Modell
    let r = post_json(&app, "/v1/chat/completions", &key, &chat("anthropic/claude-sonnet-4.5")).await;
    assert_eq!(r.status(), 403);
    assert!(r.json::<Value>().await.unwrap()["error"]["message"].as_str().unwrap().contains("diesen Key"));
    // erster Request ok, danach Limit erreicht
    assert_eq!(post_json(&app, "/v1/chat/completions", &key, &chat("openai/gpt-x")).await.status(), 200);
    let r = post_json(&app, "/v1/chat/completions", &key, &chat("openai/gpt-x")).await;
    assert_eq!(r.status(), 429);
    assert!(r.json::<Value>().await.unwrap()["error"]["message"].as_str().unwrap().contains("Key-Limit"));
    let j: Value = app.client.get(app.url("/v1/key")).header("Authorization", format!("Bearer {key}")).send().await.unwrap().json().await.unwrap();
    let d = &j["data"];
    assert!(d["limit"] == 0.000001 && d["limit_remaining"] == 0.0 && d["limit_reset"] == "daily" && !d["expires_at"].is_null(), "{d}");
    // RPM (Limit hochsetzen, dann 3. Request in der Minute → 429)
    db::ex("UPDATE api_keys SET limit_cost=NULL WHERE id=?", &[&kid]);
    // Python: `core._RPM.clear()` – der Zähler ist privat; ein frischer Key (neue key_id) hat denselben Effekt
    let (key, kid) = {
        let raw = llmrouter::security::new_api_key();
        let k2 = db::ex(
            "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,rpm,allowed_models) VALUES(?,?,?,?,1,?,2,?)",
            &[&uid, &"limitiert2", &&raw[raw.len() - 4..], &llmrouter::security::hash_key(&raw), &now(), &json!(["openai/gpt-x"]).to_string()],
        );
        (raw, k2)
    };
    assert_eq!(post_json(&app, "/v1/chat/completions", &key, &chat("openai/gpt-x")).await.status(), 200);
    assert_eq!(post_json(&app, "/v1/chat/completions", &key, &chat("openai/gpt-x")).await.status(), 200);
    let r = post_json(&app, "/v1/chat/completions", &key, &chat("openai/gpt-x")).await;
    assert_eq!(r.status(), 429);
    assert!(r.json::<Value>().await.unwrap()["error"]["message"].as_str().unwrap().contains("Minute"));
    // abgelaufen
    db::ex("UPDATE api_keys SET expires_at=? WHERE id=?", &[&(now() - 1.0), &kid]);
    let r = post_json(&app, "/v1/chat/completions", &key, &chat("openai/gpt-x")).await;
    assert_eq!(r.status(), 401);
    assert!(r.json::<Value>().await.unwrap()["error"]["message"].as_str().unwrap().contains("abgelaufen"));
}

#[test]
fn test_reservation_limits_parallel() {
    let _g = serial_sync();
    let u = json!({"id": 999, "role": "user", "monthly_cost_limit": null, "monthly_token_limit": null});
    let u = u.as_object().cloned().unwrap();
    let mut tickets = Vec::new();
    for _ in 0..core::max_parallel() {
        let (ok, _, t) = core::reserve(&u, &json!({"messages": []}), None, None);
        assert!(ok);
        tickets.push(t);
    }
    let (ok, why, _) = core::reserve(&u, &json!({"messages": []}), None, None);
    assert!(!ok && why.contains("gleichzeitige"));
    for t in tickets {
        core::release(t);
    }
    assert!(!core::limits::INFLIGHT.lock().contains_key(&999));
    let mut adm = u.clone();
    adm.insert("role".into(), json!("admin"));
    let (ok, _, t) = core::reserve(&adm, &json!({}), None, None);
    assert!(ok);
    core::release(t);
}

/// Parallel-Limit (Nicht-Admin): Warteschlange – wird ein Platz frei, läuft der Request durch; sonst 429 + sichtbar.
#[tokio::test]
async fn test_parallel_limit_queue_and_reject_logged() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (uid, _k, key) = paid_user("noah@example.org", true);
    let mid = mk_model("test/par");
    let pg = mk_provider("par-good", "Par Good", &format!("{}/oa/v1", sc.up.base));
    rt(mid, pg, "gpt-x", 1.0, 1.0, 1);
    db::set_setting("max_parallel", "1");
    core::limits::INFLIGHT.lock().insert(uid, core::limits::Inflight { n: 1, cost: 0.0, tok: 0 });
    let free = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        core::limits::INFLIGHT.lock().remove(&uid);
    });
    let t0 = std::time::Instant::now();
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/par")).await;
    assert_eq!(r.status(), 200);
    assert!(t0.elapsed().as_secs_f64() >= 0.4);
    let _ = free.await;
    // Ablehnung (Reservierung scheitert, ohne die 30 s Wartezeit): prepare direkt – Zeile wird protokolliert
    core::limits::INFLIGHT.lock().insert(uid, core::limits::Inflight { n: 1, cost: 0.0, tok: 0 });
    let (key_row, user_row) = core::key::lookup_key(&key).unwrap();
    let e = match llmrouter::proxy::prepare("openai", "chat", &key_row, &user_row, one("test/par")) {
        Err(e) => e,
        Ok(_) => panic!("prepare hätte ablehnen müssen"),
    };
    assert_eq!(e.status(), 429);
    let row = db::q1("SELECT * FROM usage WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&uid]).unwrap();
    assert!(row.str("provider") == "router" && row.i64("status") == 429 && row.str("route_why") == "limit");
    core::limits::INFLIGHT.lock().remove(&uid);
    db::set_setting("max_parallel", "32");
}


static M402: parking_lot::Mutex<u32> = parking_lot::Mutex::new(0);

async fn m402() -> axum::response::Response {
    use axum::response::IntoResponse;
    let n = {
        let mut g = M402.lock();
        *g += 1;
        *g
    };
    if n == 1 {
        return (axum::http::StatusCode::PAYMENT_REQUIRED, axum::Json(json!({"error": {"code": "billing_not_configured", "message": "Billing verification failed.", "type": "billing_error"}}))).into_response();
    }
    axum::Json(json!({"id": "c1", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6}})).into_response()
}

/// Einzelner 402 mitten im Betrieb (Meta-Billing-Ausrutscher): gleiche Route wird einmal wiederholt, der Client
/// sieht 200, das Konto bleibt frei (keine Sperre, kein Ausweichen auf teurere Anbieter).
#[tokio::test]
async fn test_single_402_is_retried_not_blocked() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("m402@example.org", true);
    let up = crate::common::FakeUpstream::spawn(axum::Router::new().route("/m402/v1/chat/completions", axum::routing::post(m402))).await;
    let mid = mk_model("test/m402");
    let pm = mk_provider("m402p", "M402", &format!("{}/m402/v1", up.base));
    let r1 = rt(mid, pm, "m", 0.1, 0.1, 1);
    *M402.lock() = 0;
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/m402")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(*M402.lock(), 2, "genau eine Wiederholung");
    let st: Vec<i64> = db::q("SELECT status FROM usage WHERE route_id=? ORDER BY id", &[&r1]).iter().map(|x| x.i64("status")).collect();
    assert_eq!(st, [402, 200]);
    assert_eq!(db::q1("SELECT funds_ok FROM providers WHERE id=?", &[&pm]).and_then(|x| x.opt_i64("funds_ok")), None, "nicht gesperrt");
    assert!(!llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().contains_key(&pm));
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&r1]);
}


static FREE_HITS: parking_lot::Mutex<u32> = parking_lot::Mutex::new(0);

async fn or_free_429() -> axum::response::Response {
    use axum::response::IntoResponse;
    *FREE_HITS.lock() += 1;
    (axum::http::StatusCode::TOO_MANY_REQUESTS, axum::Json(json!({"error": {"code": 429, "message": "Rate limit exceeded: free-models-per-day. Add 10 credits to unlock 1000 free model requests per day"}}))).into_response()
}

/// Gratis-Route zuerst; OpenRouters Tageslimit pausiert nur sie (bis 00:00 UTC), der Request läuft sofort bezahlt
/// weiter; das OpenRouter-Konto wird nicht gesperrt. data_collection=deny → Gratis-Route gar nicht erst versucht.
#[tokio::test]
async fn test_free_route_first_then_paid_on_daily_limit() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (_u, _k, key) = paid_user("free429@example.org", true);
    let up = crate::common::FakeUpstream::spawn(axum::Router::new().route("/orf/api/v1/chat/completions", axum::routing::post(or_free_429))).await;
    let mid = mk_model("test/freem");
    db::ex("DELETE FROM providers WHERE name='orfree'", &[]);
    let por = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('orfree','OR Free','openrouter',?,?,1,?)",
        &[&format!("{}/orf/api/v1", up.base), &llmrouter::security::encrypt("sk-t"), &now()],
    );
    let pg = mk_provider("goodfree", "Good Paid", &format!("{}/oa/v1", sc.up.base));
    let rf = rt(mid, por, "test/freem:free@vertex", 0.5, 2.0, 1); // regulärer Preis
    let rg = rt(mid, pg, "gpt-x", 0.5, 2.0, 1);
    *FREE_HITS.lock() = 0;
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/freem")).await;
    let st = r.status();
    let txt = r.text().await.unwrap_or_default();
    assert_eq!(st, 200, "{txt} | usage: {:?}", db::q("SELECT provider, status, substr(error,1,200) e FROM usage WHERE model='test/freem'", &[]));
    let r: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(r["provider"], "Good Paid");
    assert_eq!(*FREE_HITS.lock(), 1, "Gratis-Route zuerst versucht");
    let until = llmrouter::proxy::upstream::RATE_COOL.lock().get(&rf).copied().unwrap_or(0.0);
    assert_eq!(until, ((now() / 86400.0).floor() + 1.0) * 86400.0, "Pause bis 00:00 UTC");
    assert!(!llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().contains_key(&por), "OR-Konto nicht gesperrt");
    // während der Pause: Gratis-Route nur noch Reserve → direkt bezahlt
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/freem")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(*FREE_HITS.lock(), 1);
    // data_collection=deny → Gratis-Route ausgeschlossen
    llmrouter::proxy::upstream::RATE_COOL.lock().remove(&rf);
    db::ex("UPDATE providers SET data_collection='deny' WHERE id=?", &[&pg]); // bezahlter Anbieter speichert nichts
    let mut b = one("test/freem");
    b["provider"] = json!({"data_collection": "deny"});
    let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(*FREE_HITS.lock(), 1, "bei deny nie über Gratis-Endpoint");
    db::ex("UPDATE routes SET enabled=0 WHERE id IN (?,?)", &[&rf, &rg]);
}


#[test]
fn test_free_pause_escalates_on_upstream_throttle() {
    use llmrouter::proxy::attempt::free_pause;
    let msg = "meta/muse-ember-1.1:free is temporarily rate-limited upstream. Please retry shortly";
    let now = llmrouter::core::now_ts();
    let rid = 9_000_001;
    let waits: Vec<f64> = (0..6).map(|_| free_pause(rid, 429, msg, None) - now).collect();
    for (w, want) in waits.iter().zip([60.0, 120.0, 240.0, 480.0, 900.0, 900.0]) {
        assert!((w - want).abs() < 5.0, "{waits:?}");
    }
    // Tageslimit bleibt bis zum Reset, unabhängig von der Staffel
    let d = free_pause(rid, 429, "Rate limit exceeded: free-models-per-day", None) - now;
    assert!(d > 0.0 && d <= 86400.0 + 5.0);
    // andere Route: eigene Staffel
    assert!((free_pause(rid + 1, 429, msg, None) - now - 60.0).abs() < 5.0);
}


async fn slow_chat() -> axum::Json<Value> {
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    axum::Json(json!({"id": "c", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6}}))
}

/// Client bricht ab, während der Router noch auf den Anbieter wartet (axum droppt den Handler-Future):
/// der Parallel-Platz muss trotzdem frei werden – sonst ist der Nutzer nach 32 Abbrüchen bis zum Neustart gesperrt
/// („Zu viele gleichzeitige Requests (max. 32 …)“ bei kaum Last).
#[tokio::test]
async fn test_parallel_slot_freed_when_client_aborts() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, _k, key) = paid_user("abort@example.org", true);
    let infl = |uid: i64| llmrouter::core::limits::INFLIGHT.lock().get(&uid).map(|c| c.n).unwrap_or(0);
    let up = crate::common::FakeUpstream::spawn(axum::Router::new().route("/slow/v1/chat/completions", axum::routing::post(slow_chat))).await;
    let mid = mk_model("test/slow");
    let ps = mk_provider("slowp", "Slow", &format!("{}/slow/v1", up.base));
    let r1 = rt(mid, ps, "m", 0.1, 0.1, 1);
    let quick = reqwest::Client::builder().timeout(std::time::Duration::from_millis(300)).build().unwrap();
    for stream in [false, true] {
        let mut body = one("test/slow");
        body["stream"] = json!(stream);
        let r = quick.post(app.url("/v1/chat/completions")).header("Authorization", format!("Bearer {key}")).json(&body).send().await;
        assert!(r.is_err(), "Client-Timeout erwartet");
        // Upstream antwortet erst nach 1,5 s; danach (und spätestens nach 3 s) muss der Platz frei sein
        let mut n = -1;
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            n = infl(uid);
            if n == 0 {
                break;
            }
        }
        assert_eq!(n, 0, "Parallel-Platz nach Client-Abbruch nicht freigegeben (stream={stream})");
    }
    // normaler Request danach geht durch und hinterlässt nichts
    let r = post_json(&app, "/v1/chat/completions", &key, &one("test/slow")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(infl(uid), 0);
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&r1]);
}
