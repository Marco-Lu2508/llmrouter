//! Routenwahl nach erwarteten Kosten, gemessene Cache-Quote, Token-Kalibrierung (tests/test_app.py).
use llmrouter::core::routing::{OrderOpts, order_routes, route_price};
use llmrouter::core::stats::{Profile, est_cost, measured_cache_rate, request_profile, tok_estimate, tok_factor};
use llmrouter::core::sticky::{conv_key, sticky_get, sticky_set};
use llmrouter::core::{self, Route};
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::fix::{post_json, scenario, serial, serial_sync, user_key};

fn now() -> f64 {
    core::now_ts()
}

fn pr(prompt: i64, prefix: i64, out: i64, cc: bool) -> Profile {
    Profile { prompt, prefix, out, cc, rate: core::cache_rate(), rate_src: "", raw: 0 }
}

fn rt(rid: i64, pin: f64, pout: f64, pcr: Option<f64>) -> Route {
    Route {
        route_id: rid,
        pname: format!("p{rid}"),
        price_in: pin,
        price_out: pout,
        price_cache_read: pcr,
        ptype: "openai".into(),
        upstream_model: "x".into(),
        mslug: "test/cost-model".into(),
        ..Route::default()
    }
}

fn ids(rs: Vec<Route>, sort_prefs: Option<&Value>, prof: &Profile, warm: Option<i64>) -> Vec<i64> {
    let o = OrderOpts { sort: Some("price"), prefs: sort_prefs, prof: Some(prof), warm_route: warm, ..Default::default() };
    order_routes(rs, &o).0.iter().map(|r| r.route_id).collect()
}

fn est(r: &Route, p: &Profile) -> f64 {
    est_cost(r, p, None, true, false)
}

#[test]
fn test_routing_cost_model() {
    let _g = serial_sync();
    let nocache = rt(1, 0.10, 1.00, None); // billiger Input, kein Cache-Rabatt
    let cached = rt(2, 0.60, 1.00, Some(0.03)); // teurer Input, Cache 0.03
    let short = pr(3000, 0, 300, false);
    let agent = pr(50000, 49000, 300, false);
    assert_eq!(core::cache_rate(), 0.95);
    assert!(est(&nocache, &short) < est(&cached, &short)); // eine Nachricht: nichts im Cache
    assert!(est(&cached, &agent) < est(&nocache, &agent)); // Agent-Loop: Cache entscheidet
    // Quote bezieht sich auf den ganzen Prompt: 95 % von 50.000 = 47.500 ≤ Präfix 49.000
    assert!((est(&cached, &agent) - (2500.0 * 0.60 + 47500.0 * 0.03 + 300.0 * 1.00) / 1e6).abs() < 1e-12);
    assert!((est(&nocache, &agent) - (50000.0 * 0.10 + 300.0 * 1.00) / 1e6).abs() < 1e-12); // ohne Cache-Preis = voller Input
    // Output-lastig (Reasoning): billiger Input, teurer Output verliert
    let (wafer, dinfra) = (rt(3, 0.30, 4.54, None), rt(4, 1.30, 2.60, None));
    let heavy = pr(1000, 0, 4000, false);
    assert!(route_price(&wafer) < route_price(&dinfra) && est(&dinfra, &heavy) < est(&wafer, &heavy));
    // Langkontext-Stufe greift mit der echten Prompt-Länge
    let lng = Route { price_in: 1.0, price_out: 2.0, long_threshold: Some(200000), price_in_long: Some(2.0), price_out_long: Some(4.0), ..rt(5, 1.0, 2.0, None) };
    assert!((est(&lng, &pr(300000, 0, 0, false)) - 0.6).abs() < 1e-12);
    assert!((est(&lng, &pr(100000, 0, 0, false)) - 0.1).abs() < 1e-12);
    // Claude: ohne cache_control kein Cache-Treffer; mit Markern Treffer + Write-Preis auf den Rest
    let cl = Route { ptype: "anthropic".into(), upstream_model: "claude-x".into(), price_cache_write: Some(3.75), ..rt(6, 3.0, 15.0, Some(0.30)) };
    assert!((est(&cl, &agent) - (50000.0 * 3.0 + 300.0 * 15.0) / 1e6).abs() < 1e-12);
    assert!((est(&cl, &pr(50000, 49000, 300, true)) - (2500.0 * 3.75 + 47500.0 * 0.30 + 300.0 * 15.0) / 1e6).abs() < 1e-12);
    // Profil aus dem Request: Präfix = alles bis auf die neueste Nachricht, Output ≤ max_tokens, Bilder pauschal
    let big = "x".repeat(40000);
    let body = json!({"messages": [{"role": "system", "content": big}, {"role": "user", "content": "a"}, {"role": "assistant", "content": "b"},
        {"role": "user", "content": [{"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{}", "A".repeat(400000))}}]}],
        "max_tokens": 50});
    let pf = request_profile(Some("test/cost-model"), Some(&body), "chat", None);
    assert!(10000 < pf.prefix && pf.prefix < 10100 && pf.prompt - pf.prefix < 900 && pf.out == 50 && !pf.cc, "{pf:?}");
    let mut b2 = body.clone();
    b2["messages"] = json!([body["messages"][0], body["messages"][1], {"role": "user", "content": [{"type": "text", "text": "q", "cache_control": {"type": "ephemeral"}}]}]);
    assert!(request_profile(Some("test/cost-model"), Some(&b2), "chat", None).cc);
    // Historie: Median-Output der letzten Requests (ab 20)
    let uid = db::q1("SELECT id FROM users ORDER BY id LIMIT 1", &[]).map(|u| u.i64("id")).unwrap_or(1);
    let t = now();
    let m = core::month_of(None);
    db::ex("DELETE FROM usage WHERE model='test/cost-model'", &[]);
    for i in 0..25 {
        db::ex(
            "INSERT INTO usage(ts,user_id,model,provider,status,prompt_tokens,completion_tokens,cost,month) VALUES(?,?,?,?,?,?,?,?,?)",
            &[&(t - i as f64), &uid, &"test/cost-model", &"x", &200i64, &8000i64, &2500i64, &0i64, &m],
        );
    }
    core::stats::clear_all();
    let hi = json!({"messages": [{"role": "user", "content": "hi"}]});
    assert_eq!(request_profile(Some("test/cost-model"), Some(&hi), "chat", None).out, 2500);
    let p0 = request_profile(Some("test/cost-model"), None, "chat", None);
    assert!(p0.prompt == 8000 && p0.prefix == 8000);
    // Cache-Treue: warmer Provider bleibt vorn, solange der beste höchstens 25 % billiger ist
    let (a, b) = (rt(901, 1.00, 1.00, None), rt(902, 1.20, 1.20, None));
    let p = pr(10000, 0, 0, false);
    assert_eq!(ids(vec![a.clone(), b.clone()], None, &p, None), vec![901, 902]);
    assert_eq!(ids(vec![a.clone(), b.clone()], None, &p, Some(902)), vec![902, 901]);
    let b2 = rt(902, 1.30, 1.30, None);
    assert_eq!(ids(vec![a.clone(), b2], None, &p, Some(902)), vec![901, 902]);
    let order = json!({"order": ["x"]});
    assert_eq!(ids(vec![a, b], Some(&order), &p, Some(902))[0], 901);
    let m1 = json!({"messages": [{"role": "user", "content": "a"}]});
    let m3 = json!({"messages": [{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"}, {"role": "user", "content": "c"}]});
    let ck = conv_key(Some(1), "m", Some(&m1), "chat");
    assert_eq!(ck, conv_key(Some(1), "m", Some(&m3), "chat"));
    assert_ne!(ck, conv_key(Some(2), "m", Some(&m1), "chat"));
    sticky_set(ck.as_deref(), 902);
    assert_eq!(sticky_get(ck.as_deref()), Some(902));
    db::ex("DELETE FROM usage WHERE model='test/cost-model'", &[]);
    core::stats::clear_all();
}

#[test]
fn test_measured_cache_rate_and_sticky_db() {
    let _g = serial_sync();
    let t = now();
    // Python: erster vorhandener Nutzer; hier sicherstellen, dass es einen gibt (sonst bekäme u2 dieselbe ID)
    db::ex("DELETE FROM users WHERE email IN ('crate@example.org', 'crate1@example.org')", &[]);
    let u1 = db::ex("INSERT INTO users(email,pw_hash,role,created_at) VALUES('crate1@example.org','x','user',?)", &[&t]);
    let u2 = db::ex("INSERT INTO users(email,pw_hash,role,created_at) VALUES('crate@example.org','x','user',?)", &[&t]);
    let m = core::month_of(None);
    db::ex("DELETE FROM usage WHERE model='test/crate'", &[]);
    let ins = "INSERT INTO usage(ts,user_id,model,provider,status,prompt_tokens,completion_tokens,cached_tokens,cost,month) VALUES(?,?,?,?,?,?,?,?,?,?)";
    let run = || {
        for i in 0..25 {
            // Nutzer 1: Agent-Loop, 99 % aus dem Cache
            db::ex(ins, &[&(t - i as f64), &u1, &"test/crate", &"pc", &200i64, &100000i64, &500i64, &99000i64, &0i64, &m]);
        }
        for i in 0..25 {
            // Nutzer 2: Chat, 50 %
            db::ex(ins, &[&(t - i as f64), &u2, &"test/crate", &"pc", &200i64, &10000i64, &500i64, &5000i64, &0i64, &m]);
        }
        for i in 0..30 {
            // Provider ohne Cache zählt nicht mit (sonst drückt er die Quote)
            db::ex(ins, &[&(t - i as f64), &u1, &"test/crate", &"nocache", &200i64, &100000i64, &500i64, &0i64, &0i64, &m]);
        }
        core::stats::clear_all();
        let (r1, s1) = measured_cache_rate(Some("test/crate"), Some(u1));
        let (r2, s2) = measured_cache_rate(Some("test/crate"), Some(u2));
        let (rm, sm) = measured_cache_rate(Some("test/crate"), Some(999999));
        assert!(s1 == "nutzer" && (r1 * 1000.0).round() / 1000.0 == 0.99 && s2 == "nutzer" && (r2 * 1000.0).round() / 1000.0 == 0.5, "{r1} {s1} {r2} {s2}");
        assert!(sm == "modell" && (rm - (25.0 * 99000.0 + 25.0 * 5000.0) / (25.0 * 100000.0 + 25.0 * 10000.0)).abs() < 1e-9);
        assert_eq!(measured_cache_rate(Some("test/none"), Some(u1)), (0.95, "annahme"));
        let body = json!({"messages": [{"role": "system", "content": "s".repeat(40000)}, {"role": "user", "content": "x"}]});
        let pf = request_profile(Some("test/crate"), Some(&body), "chat", Some(u2));
        assert!(pf.rate == 0.5 && pf.rate_src == "nutzer");
        let rtr = Route { price_in: 1.0, price_out: 0.0, price_cache_read: Some(0.1), upstream_model: "m".into(), route_id: 7, ..Route::default() };
        let hit = (pf.prefix as f64).min(0.5 * pf.prompt as f64) as i64;
        assert!((est(&rtr, &pf) - ((pf.prompt - hit) as f64 + hit as f64 * 0.1) / 1e6).abs() < 1e-12);
        // Cache-Treue: DB-Eintrag reicht nach „Neustart“ (Speicher leer)
        sticky_set(Some("ck-test"), 4242);
        core::conv::clear_all();
        assert_eq!(sticky_get(Some("ck-test")), Some(4242));
        db::ex("UPDATE sticky SET ts=? WHERE ck='ck-test'", &[&(t - core::conv::STICKY_TTL - 1.0)]);
        core::conv::clear_all();
        assert_eq!(sticky_get(Some("ck-test")), None);
    };
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    db::ex("DELETE FROM usage WHERE model='test/crate'", &[]);
    db::ex("DELETE FROM users WHERE id IN (?,?)", &[&u1, &u2]);
    db::ex("DELETE FROM sticky WHERE ck='ck-test'", &[]);
    core::stats::clear_all();
    if let Err(e) = res {
        std::panic::resume_unwind(e);
    }
}

#[tokio::test]
async fn test_token_estimate_calibration() {
    let _g = serial().await;
    let app = crate::common::TestApp::spawn().await;
    let _sc = scenario().await;
    let t = now();
    let (uid, _kid, key) = user_key("tokf@example.org");
    db::ex("DELETE FROM usage WHERE model='test/tokf'", &[]);
    for i in 0..25 {
        db::ex(
            "INSERT INTO usage(ts,user_id,model,provider,status,prompt_tokens,completion_tokens,cost,month,prompt_est) VALUES(?,?,?,?,?,?,?,?,?,?)",
            &[&(t - i as f64), &uid, &"test/tokf", &"x", &200i64, &1300i64, &10i64, &0i64, &core::month_of(None), &1000i64],
        );
    }
    core::stats::clear_all();
    assert!((tok_factor(Some("test/tokf")) - 1.3).abs() < 1e-9 && tok_factor(Some("test/none")) == 1.0);
    let b = json!({"messages": [{"role": "user", "content": "w".repeat(4000)}]});
    let pf = request_profile(Some("test/tokf"), Some(&b), "chat", None);
    assert!(pf.raw == tok_estimate(&b["messages"][0], 750) && pf.prompt == (pf.raw as f64 * 1.3) as i64, "{pf:?}");
    // echter Request schreibt die Schätzung mit
    let chat = json!({"model": "anthropic/claude-sonnet-4.5", "messages": [{"role": "system", "content": "sei nett"}, {"role": "user", "content": "hi"}], "stream": false});
    let r = post_json(&app, "/v1/chat/completions", &key, &chat).await;
    assert_eq!(r.status(), 200);
    let last = db::q1("SELECT prompt_est FROM usage ORDER BY id DESC LIMIT 1", &[]).expect("usage");
    assert!(last.i64("prompt_est") > 0);
    db::ex("DELETE FROM usage WHERE model='test/tokf'", &[]);
    core::stats::clear_all();
}
