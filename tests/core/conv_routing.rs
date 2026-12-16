//! Port von tests/test_conv_routing.py – Cache-bewusstes Routing: eine Gesamtrechnung je Entscheidung.
//! Die Kernrechnung (order_routes/conv_costs/Kurven) läuft hier komplett; was `proxy::route_decision` bzw. HTTP braucht,
//! ist `#[ignore]` bzw. steht als TODO(W3) im Test (proxy.rs ist noch Stub).

use llmrouter::core::conv::{cache_curves, conv_context, conv_turn, curve_at, rest_requests, REST_MAX};
use llmrouter::core::routing::{order_routes, probe_due, sick_reason, OrderMeta, OrderOpts};
use llmrouter::core::stats::{clear_cache, route_stats};
use llmrouter::db;
use llmrouter::proxy::decision::{route_decision, DecisionIn};
use serde_json::json;
use std::collections::HashMap;

use crate::fix::*;

const BASE: &str = "http://127.0.0.1:1/rl-ok/v1";

struct Env {
    mid: i64,
    mid2: i64,
    a: i64,
    b: i64,
    cl: i64,
    uid: i64,
}

/// Python-Fixture `env`: Provider cv-a/cv-b/cv-claude, Modelle cv/model (A 0.20/0.50/cr 0.02, B 0.15/0.40/cr 0.015), cv/claude.
fn env() -> Env {
    let (pa, pb, pcl) = (prov("cv-a", BASE, 0), prov("cv-b", BASE, 0), prov("cv-claude", BASE, 0));
    let mid = model("cv/model", "model", "cv");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    let a = route(mid, pa, "m", (0.20, 0.50), (Some(0.02), None));
    let b = route(mid, pb, "m", (0.15, 0.40), (Some(0.015), None));
    let mid2 = model("cv/claude", "claude", "cv");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid2]);
    let cl = route(mid2, pcl, "claude-sonnet-5-5", (3.0, 15.0), (Some(0.30), Some(3.75)));
    let uid = user("cv@example.org");
    llmrouter::core::reset_caches();
    Env { mid, mid2, a, b, cl, uid }
}

fn price_opts<'a>(prof: &'a llmrouter::core::stats::Profile, ctx: &'a llmrouter::core::conv::Ctx) -> OrderOpts<'a> {
    OrderOpts { sort: Some("price"), prof: Some(prof), ctx: Some(ctx), ..Default::default() }
}

fn first(e: &Env, ctx: &llmrouter::core::conv::Ctx) -> i64 {
    let p = prof(false);
    order_routes(routes(e.mid), &price_opts(&p, ctx)).0[0].route_id
}

fn at(curve: &[(i64, f64)], b: i64) -> Option<f64> {
    curve.iter().find(|(k, _)| *k == b).map(|(_, v)| *v)
}

#[test]
fn test_curves_seed_and_interpolation() {
    let _g = serial();
    let _e = env();
    db::ex("DELETE FROM usage WHERE conv_key IS NOT NULL", &[]);
    let cv = cache_curves();
    assert!(at(&cv.same, 60) == Some(0.99) && at(&cv.shared, 300) == Some(0.72));
    assert_eq!(curve_at(&cv.same, Some(30.0)), 0.99);
    assert_eq!(curve_at(&cv.same, Some(2000.0)), 0.0); // jenseits Messung: kalt
    assert_eq!(rest_requests(1), 2.4);
    assert!((rest_requests(4) - (4.8 + (16.4 - 4.8) / 2.0)).abs() < 1e-9);
    assert_eq!(rest_requests(500), REST_MAX);
    let body = json!({"messages": [{"role": "user"}, {"role": "assistant"}, {"role": "user"}]});
    assert_eq!(conv_turn(Some(&body), "chat"), 2);
}

#[test]
fn test_warm_conversation_stays_short_switches_long() {
    let _g = serial();
    let e = env();
    let c = ctx(Some(e.a), Some(30.0), &[(e.a, 30.0)], 3);
    let p = prof(false);
    let (o, meta) = order_routes(routes(e.mid), &price_opts(&p, &c));
    assert_eq!(o[0].route_id, e.a); // warm bleibt (B wäre 25 % billiger pro Request)
    assert_eq!(meta.sort, "price");
    assert!(meta.conv.contains_key(&e.a) && meta.conv.contains_key(&e.b) && meta.total.contains_key(&e.a));
    let dec = route_decision(&DecisionIn { variant: None, meta: Some(&meta), ctx: Some(&c), signer: None }, &routes(e.mid), &o, &HashMap::new());
    assert!(dec.why == "cache" && dec.note.starts_with("Bleibt bei CV-A") && dec.note.contains("lohnt erst nach"), "{dec:?}");
    // langer Agent-Loop: viele Folge-Requests erwartet → dauerhaft billigerer Anbieter gewinnt trotz Cache-Neuaufbau
    assert_eq!(first(&e, &ctx(Some(e.a), Some(30.0), &[(e.a, 30.0)], 40)), e.b);
}

#[test]
fn test_old_chat_cache_cold_picks_cheapest() {
    let _g = serial();
    let e = env();
    let c = ctx(Some(e.a), Some(3.0 * 3600.0), &[(e.a, 3.0 * 3600.0)], 3);
    let p = prof(false);
    let (o, meta): (_, OrderMeta) = order_routes(routes(e.mid), &price_opts(&p, &c));
    assert_eq!(o[0].route_id, e.b);
    assert_eq!(meta.conv[&e.a].frac, 0.0);
    let dec = route_decision(&DecisionIn { variant: None, meta: Some(&meta), ctx: Some(&c), signer: None }, &routes(e.mid), &o, &HashMap::new());
    assert!(dec.note.contains("Wechsel von CV-A zu CV-B") && dec.note.contains("vermutlich kalt"), "{dec:?}");
}

#[test]
fn test_shared_prefix_counts_for_new_conversation() {
    let _g = serial();
    let e = env();
    // neues Gespräch: Nutzer war vor 30 s bei A (Systemprompt dort warm), B kalt → A, obwohl B billiger ist
    assert_eq!(first(&e, &ctx(None, None, &[(e.a, 30.0)], 1)), e.a);
    // ohne Spur beim Nutzer: beide kalt → B
    assert_eq!(first(&e, &ctx(None, None, &[], 1)), e.b);
}

#[test]
fn test_explicit_cache_ttl_claude() {
    let _g = serial();
    let e = env();
    let r = routes(e.mid2).remove(0);
    let cc = prof(true);
    let mk = |gap: f64, ttl: f64| {
        let mut c = ctx(Some(e.cl), Some(gap), &[], 2);
        c.cc_ttl = ttl;
        llmrouter::core::conv::conv_costs(&r, &cc, &c, None)
    };
    let (warm, cold, hour) = (mk(200.0, 300.0), mk(400.0, 300.0), mk(400.0, 3600.0));
    assert!(warm.frac > 0.9 && cold.frac == 0.0 && hour.frac > 0.9);
    assert!(cold.now > warm.now * 5.0); // Cache-Write statt Read
    let body = json!({"messages": [{"role": "user", "content": [
        {"type": "text", "text": "x", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]}]});
    let c = conv_context(Some(e.uid), Some("cv/claude"), Some(&body), "chat", None);
    assert_eq!(c.cc_ttl, 3600.0);
}

#[test]
fn test_probe_only_fast_failures() {
    let _g = serial();
    let e = env();
    db::ex("DELETE FROM usage WHERE model='cv/model'", &[]);
    for i in 0..6 {
        add_usage(&U { uid: e.uid, model: "cv/model", route: e.b, provider: "cv-b", status: 502, ago: 3000.0 - i as f64 * 60.0, latency: 60000, ..Default::default() });
    }
    let r = find(&routes(e.mid), e.b);
    let st = route_stats(e.b);
    assert!(st.fail_lat == Some(60000.0) && sick_reason(&r, &st).is_some() && !probe_due(&r, &st));
    db::ex("UPDATE usage SET latency_ms=900 WHERE model='cv/model'", &[]);
    clear_cache();
    assert!(probe_due(&r, &route_stats(e.b)));
    db::ex("DELETE FROM usage WHERE model='cv/model'", &[]);
    clear_cache();
}

#[test]
fn test_learned_curve_replaces_seed() {
    let _g = serial();
    let e = env();
    db::ex("DELETE FROM usage WHERE conv_key IS NOT NULL", &[]);
    for k in 0..31 {
        // 31 Gespräche à 2 Requests, Folge-Request nach 30 s: nur 50 % aus Cache
        let ck = format!("cvtest{k}");
        for (j, cr) in [(0i64, 0i64), (1, 50_000)] {
            add_usage(&U {
                uid: e.uid,
                model: "cv/model",
                route: e.a,
                provider: "cv-a",
                status: 200,
                ago: 7200.0 - k as f64 * 100.0 - j as f64 * 30.0,
                prompt: 100_000,
                completion: 10,
                cached: cr,
                conv: Some((&ck, j + 1, if j == 1 { Some(30.0) } else { None })),
                ..Default::default()
            });
        }
    }
    let cv = cache_curves();
    assert!((at(&cv.same, 60).unwrap_or(-1.0) - 0.5).abs() < 1e-9 && at(&cv.same, 300) == Some(0.5)); // monoton
    assert!((at(&cv.same_p["cv-a"], 60).unwrap_or(-1.0) - 0.5).abs() < 1e-9);
    db::ex("DELETE FROM usage WHERE conv_key LIKE 'cvtest%'", &[]);
    llmrouter::core::reset_caches();
}

/// HTTP-Ende-zu-Ende: conv_key/conv_turn/conv_gap/ur_gap/route_note in `usage` nach zwei Chat-Requests.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_end_to_end_conv_columns() {
    let _g = serial();
    let e = env();
    let (app, up) = crate::http::spawn().await;
    for p in ["cv-a", "cv-b", "cv-claude"] {
        crate::http::rebase(&up, p, "rl-ok");
    }
    llmrouter::core::reset_caches();
    crate::http::reset_proxy_state();
    db::ex("DELETE FROM usage WHERE model='cv/model'", &[]);
    let key = crate::http::key_for(e.uid);
    let sysm = json!({"role": "system", "content": "Du bist ein Test. ".repeat(400)}); // Präfix ≥ 1024 Tokens
    let m1 = json!([sysm, {"role": "user", "content": "erste Frage"}]);
    let r = crate::http::chat(&app, &key, &json!({"model": "cv/model", "messages": m1})).await;
    assert_eq!(r.status(), 200, "{:?}", r.text().await);
    let mut m2 = m1.as_array().cloned().unwrap_or_default();
    m2.push(json!({"role": "assistant", "content": "ok"}));
    m2.push(json!({"role": "user", "content": "zweite"}));
    let r = crate::http::chat(&app, &key, &json!({"model": "cv/model", "messages": m2})).await;
    assert_eq!(r.status(), 200);
    let rows = db::q("SELECT conv_key, conv_turn, conv_gap, ur_gap, route_id, route_note FROM usage WHERE model='cv/model' ORDER BY id", &[]);
    use llmrouter::db::RowExt;
    assert!(rows.len() == 2 && !rows[0].str("conv_key").is_empty() && rows[0].str("conv_key") == rows[1].str("conv_key"));
    assert_eq!([rows[0].i64("conv_turn"), rows[1].i64("conv_turn")], [1, 2]);
    assert!(rows[0].opt_f64("conv_gap").is_none() && rows[1].opt_f64("conv_gap").is_some_and(|g| g < 60.0));
    assert!(rows[1].i64("route_id") == rows[0].i64("route_id") && rows[1].opt_f64("ur_gap").is_some()); // bleibt beim warmen Anbieter
    assert!(rows[1].str("route_note").contains("Gespräch"), "{}", rows[1].str("route_note"));
    let _ = (e.a, e.b, e.cl, e.mid2);
}
