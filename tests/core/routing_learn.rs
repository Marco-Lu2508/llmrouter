//! Port von tests/test_routing_learn.py – Routing lernt aus eigener Erfahrung (Erfolgsquote je Endpoint, Probe gestörter
//! günstigerer Provider). Tests ohne HTTP laufen komplett; Der Test mit media_api (reconcile_once) läuft gegen einen Fake-OpenRouter.

use llmrouter::core::routing::{order_routes, OrderMeta, OrderOpts};
use llmrouter::core::routing::sick_reason;
use llmrouter::core::stats::{clear_cache, route_stats, tok_estimate};
use llmrouter::db;
use serde_json::json;

use crate::fix::*;

struct Env {
    mid: i64,
    cheap: i64,
    ok: i64,
    uid: i64,
}

fn env() -> Env {
    let p_cheap = prov("rl-cheap", "http://127.0.0.1:1/rl-cheap/v1", 0);
    let p_ok = prov("rl-ok", "http://127.0.0.1:1/rl-ok/v1", 0);
    let mid = model("rl/model", "model", "rl");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    let cheap = route(mid, p_cheap, "m", (0.10, 0.40), (Some(0.001), None));
    let ok = route(mid, p_ok, "m", (0.12, 0.50), (Some(0.03), None));
    let uid = user("rl@example.org");
    Env { mid, cheap, ok, uid }
}

/// Python `_usage(env, route, status, ago)`: Provider-Name folgt der Route.
fn usage(e: &Env, route: i64, status: i64, ago: f64) {
    let provider = if route == e.cheap { "rl-cheap" } else { "rl-ok" };
    add_usage(&U { uid: e.uid, model: "rl/model", route, provider, status, ago, completion: 10, latency: 800, ..Default::default() });
}

/// Python `_clear(env)`.
fn clear(e: &Env) {
    db::ex("DELETE FROM usage WHERE model='rl/model'", &[]);
    db::ex("UPDATE routes SET or_status=NULL, or_uptime=NULL WHERE model_id=?", &[&e.mid]);
    llmrouter::core::reset_caches();
}

fn price_first(e: &Env, meta: bool, probe: bool) -> (i64, OrderMeta) {
    let o = OrderOpts { sort: Some("price"), probe, ..Default::default() };
    let _ = meta;
    let (rs, m) = order_routes(routes(e.mid), &o);
    (rs[0].route_id, m)
}

fn sick_of(e: &Env, rid: i64) -> Option<String> {
    let r = find(&routes(e.mid), rid);
    sick_reason(&r, &route_stats(rid))
}

#[test]
fn test_own_success_rate_beats_openrouter_status() {
    let _g = serial();
    let e = env();
    clear(&e);
    // OpenRouter meldet „gestört“, aber bei uns lief die Route eben noch → nicht nach hinten
    db::ex("UPDATE routes SET or_status=-2, or_uptime=90 WHERE id=?", &[&e.cheap]);
    usage(&e, e.cheap, 200, 120.0);
    llmrouter::core::reset_caches();
    assert!(sick_of(&e, e.cheap).is_none());
    assert_eq!(price_first(&e, false, false).0, e.cheap);
    // ohne eigene frische Erfahrung zählt der OpenRouter-Status
    clear(&e);
    db::ex("UPDATE routes SET or_status=-2 WHERE id=?", &[&e.cheap]);
    assert_eq!(sick_of(&e, e.cheap).as_deref(), Some("laut OpenRouter gestört"));
    // OpenRouter sagt ok, aber bei uns kommt kaum etwas durch (wie Tenstorrent: 1 von 21) → nach hinten
    clear(&e);
    usage(&e, e.cheap, 200, 20000.0);
    for i in 0..20 {
        usage(&e, e.cheap, 429, 15000.0 - i as f64 * 600.0);
    }
    assert_eq!(sick_of(&e, e.cheap).as_deref(), Some("liefert bei uns kaum (24 h: 1 von 21 ok)"));
    let (first, meta) = price_first(&e, true, false);
    assert_eq!(first, e.ok);
    assert!(meta.sick_why[&e.cheap].contains("liefert bei uns kaum"));
}

#[test]
fn test_probe_sick_cheaper_route_now_and_then() {
    let _g = serial();
    let e = env();
    clear(&e);
    for i in 0..6 {
        usage(&e, e.cheap, 429, 3000.0 - i as f64 * 60.0); // letzter Fehler vor ~45 min
    }
    // Anzeige (ohne probe) testet nie
    assert_eq!(price_first(&e, false, false).0, e.ok);
    let (first, meta) = price_first(&e, true, true);
    assert!(first == e.cheap && meta.probe == Some(e.cheap));
    // gleich danach kein zweiter Test (höchstens alle PROBE_EVERY s)
    let (second, meta2) = price_first(&e, true, true);
    assert_eq!(second, e.ok);
    assert!(meta2.probe.is_none());
    // frischer Fehler → kein Test, auch wenn das Probe-Fenster abgelaufen ist
    llmrouter::core::routing::clear_probe();
    usage(&e, e.cheap, 429, 30.0);
    clear_cache();
    assert_eq!(price_first(&e, false, true).0, e.ok);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_probe_end_to_end_falls_back_without_error() {
    let _g = serial();
    let e = env();
    clear(&e);
    let (app, up) = crate::http::spawn().await;
    crate::http::rebase(&up, "rl-cheap", "rl-cheap");
    crate::http::rebase(&up, "rl-ok", "rl-ok");
    crate::http::reset_proxy_state();
    let key = crate::http::key_for(e.uid);
    for i in 0..6 {
        usage(&e, e.cheap, 429, 3000.0 - i as f64 * 60.0);
    }
    *crate::http::RL.lock() = (0, 0);
    let body = crate::http::one_msg("rl/model", "hi");
    let r = crate::http::chat(&app, &key, &body).await;
    assert_eq!(r.status(), 200, "{:?}", r.text().await);
    assert_eq!(*crate::http::RL.lock(), (1, 1)); // Test beim günstigen, sofort Fallback
    let rows = db::q("SELECT status, route_why, route_note FROM usage WHERE model='rl/model' AND user_id=? ORDER BY id DESC LIMIT 2", &[&e.uid]);
    use llmrouter::db::RowExt;
    assert_eq!([rows[0].i64("status"), rows[1].i64("status")], [200, 429]);
    assert!(rows[1].str("route_why") == "probe" && rows[1].str("route_note").contains("Test"));
    assert_eq!(rows[0].str("route_why"), "fallback");
    // nächster Request: kein erneuter Test
    *crate::http::RL.lock() = (0, 0);
    llmrouter::core::stats::clear_cache();
    let r = crate::http::chat(&app, &key, &body).await;
    assert_eq!(r.status(), 200);
    assert_eq!(*crate::http::RL.lock(), (0, 1));
}

#[test]
fn test_estimate_counts_images_flat_not_base64() {
    // proxy::estimate(obj) = core.tok_estimate(obj) if obj else 0; count_images aus dem Proxy.
    let _g = serial();
    let img = format!("data:image/png;base64,{}", "A".repeat(400_000));
    let msg = json!({"role": "user", "content": [{"type": "image_url", "image_url": {"url": img}}, {"type": "text", "text": "hi"}]});
    let msgs = json!((0..10).map(|_| msg.clone()).collect::<Vec<_>>());
    let est = tok_estimate(&msgs, 750);
    assert!(est < 20_000, "{est}"); // 10 Bilder ≈ 10 × 750, nicht 1 Mio. „Tokens“
    assert_eq!(llmrouter::proxy::count_images(&json!({"messages": msgs})), 10);
    assert_eq!(llmrouter::proxy::billing::estimate(Some(&msgs)), est);
}

/// Python `_fx_routes`: fx-big (413) + fx-err (SSE-Fehler-Event) als OpenRouter-Anbieter am Modell rl/model.
fn fx_routes(e: &Env, up: &crate::common::FakeUpstream) -> (i64, i64) {
    let pb = prov("fx-big", &format!("{}/fx-big/v1", up.base), 0);
    let pe = prov("fx-err", &format!("{}/fx-err/v1", up.base), 0);
    db::ex("UPDATE providers SET type='openrouter' WHERE id IN (?,?)", &[&pe, &pb]);
    let big = route(e.mid, pb, "m", (0.01, 0.02), (None, None));
    let er = route(e.mid, pe, "m", (0.02, 0.03), (None, None));
    (big, er)
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_413_learned_and_stream_error_event_falls_back() {
    let _g = serial();
    let e = env();
    clear(&e);
    let (app, up) = crate::http::spawn().await;
    crate::http::reset_proxy_state();
    let key = crate::http::key_for(e.uid);
    let (big, er) = fx_routes(&e, &up);
    *crate::http::FX.lock() = (0, 0);
    db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&e.cheap]);
    db::ex("UPDATE providers SET base_url=? WHERE name='rl-ok'", &[&format!("{}/fx-ok/v1", up.base)]);
    let body = json!({"model": "rl/model", "stream": true, "messages": [{"role": "user", "content": "x".repeat(5000)}]});
    let r = crate::http::chat(&app, &key, &body).await;
    assert_eq!(r.status(), 200);
    let txt = r.text().await.unwrap_or_default();
    assert!(txt.contains("ok-stream") && !txt.contains("exploded"), "{}", &txt[..txt.len().min(300)]);
    assert_eq!(*crate::http::FX.lock(), (1, 1)); // 413 → Fehler-Event → nächster Anbieter, ohne Fehler beim Client
    use llmrouter::db::RowExt;
    assert!(db::q1("SELECT max_body FROM routes WHERE id=?", &[&big]).unwrap().i64("max_body") > 0);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await; // Stream-Abrechnung läuft nach dem letzten Chunk
    let rows = db::q("SELECT status, error FROM usage WHERE model='rl/model' ORDER BY id DESC LIMIT 3", &[]);
    assert_eq!(rows.iter().map(|x| x.i64("status")).collect::<Vec<_>>(), vec![200, 502, 413]);
    assert!(rows[1].str("error").contains("vor Antwortbeginn"));
    // nächster Request gleicher Größe: der zu kleine Anbieter wird vorher übersprungen
    llmrouter::core::stats::clear_cache();
    *crate::http::FX.lock() = (0, 0);
    let r = crate::http::chat(&app, &key, &body).await;
    assert_eq!(r.status(), 200);
    let _ = r.text().await;
    assert_eq!(crate::http::FX.lock().0, 0);
    // kleiner Request: geht wieder an ihn
    let small = json!({"model": "rl/model", "stream": true, "messages": [{"role": "user", "content": "kurz"}]});
    let _ = crate::http::chat(&app, &key, &small).await.text().await;
    assert_eq!(crate::http::FX.lock().0, 1);
    db::ex("UPDATE routes SET enabled=1 WHERE id=?", &[&e.cheap]);
    db::ex("UPDATE providers SET base_url=? WHERE name='rl-ok'", &[&"http://127.0.0.1:1/rl-ok/v1"]);
    db::ex("DELETE FROM routes WHERE id IN (?,?)", &[&big, &er]);
}

#[test]
fn test_learn_max_images() {
    let _g = serial();
    let e = env();
    let mut r = find(&routes(e.mid), e.ok);
    r.max_images = None;
    llmrouter::proxy::billing::learn_limits(&r, 400, "Too many images: this request has 101, at most 32 are allowed.", &json!({}));
    use llmrouter::db::RowExt;
    assert_eq!(db::q1("SELECT max_images FROM routes WHERE id=?", &[&e.ok]).unwrap().i64("max_images"), 32);
    db::ex("UPDATE routes SET max_images=NULL WHERE id=?", &[&e.ok]);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_reconcile_text_cost_both_directions() {
    use llmrouter::db::RowExt;
    let _g = serial();
    let e = env();
    clear(&e);
    // Fake-OpenRouter: /generation liefert die „echten“ Kosten je Generation-ID (Python: FX["gen"]).
    let gens: std::collections::HashMap<&str, f64> = [("gen-lr-fx-1", 0.02), ("gen-lr-fx-2", 0.03), ("gen-lr-fx-3", 0.0)].into_iter().collect();
    let router = axum::Router::new().route(
        "/fx-big/v1/generation",
        axum::routing::get(move |axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>| {
            let id = q.get("id").cloned().unwrap_or_default();
            let cost = gens.get(id.as_str()).copied().unwrap_or(0.0);
            async move { axum::Json(json!({"data": {"id": id, "total_cost": cost}})) }
        }),
    );
    let up = crate::common::FakeUpstream::spawn(router).await;
    let (big, er) = fx_routes(&e, &up);
    let now = llmrouter::core::now_ts();
    for (gid, charged) in [("lr-fx-1", 0.6), ("lr-fx-2", 0.01), ("lr-fx-3", 0.5)] {
        db::ex(
            "INSERT INTO usage(ts, month, user_id, model, route_id, provider, prompt_tokens, completion_tokens, cost, cost_input, status, gen_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            &[&(now - 100.0), &llmrouter::core::month_of(None), &e.uid, &"rl/model", &big, &"fx-big", &1000i64, &0i64, &charged, &charged, &499i64, &gid],
        );
        db::ex(
            "INSERT INTO cost_checks(gen_id, upstream_gen, route_id, charged, created_at) VALUES(?,?,?,?,?)",
            &[&gid, &format!("gen-{gid}"), &big, &charged, &(now - 100.0)],
        );
    }
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    llmrouter::media_api::reconcile_once(&client, 40).await;
    llmrouter::media_api::reconcile_once(&client, 40).await; // 0 $ erst beim 2. Abruf glauben
    let cost = |gid: &str| db::q1("SELECT cost FROM usage WHERE gen_id=?", &[&gid]).map(|r| r.f64("cost")).unwrap_or(-1.0);
    assert!((cost("lr-fx-1") - 0.02 * 1.055).abs() < 1e-6, "{}", cost("lr-fx-1")); // zu viel geschätzt → runter auf echte Kosten (+ OpenRouter-Gebühr)
    assert!((cost("lr-fx-2") - 0.03 * 1.055).abs() < 1e-6, "{}", cost("lr-fx-2")); // zu wenig → rauf (nie unter echten Kosten)
    assert_eq!(cost("lr-fx-3"), 0.0); // OpenRouter hat nichts berechnet → 0
    db::ex("DELETE FROM usage WHERE gen_id LIKE 'lr-fx-%'", &[]);
    db::ex("DELETE FROM cost_checks WHERE gen_id LIKE 'lr-fx-%'", &[]);
    db::ex("DELETE FROM routes WHERE id IN (?,?)", &[&big, &er]);
}

#[test]
fn test_signed_thinking_keeps_signer_and_drop_block() {
    let _g = serial();
    let e = env();
    let msgs = json!([{"role": "user", "content": "a"},
        {"role": "assistant", "content": "b", "reasoning_details": [{"type": "reasoning.text", "text": "denk", "signature": "sig-vertex", "format": "anthropic-claude-v1"}]},
        {"role": "user", "content": "c"}]);
    assert!(llmrouter::proxy::tools::signed_thinking(&json!({"messages": msgs}), Some(e.uid)));
    assert!(!llmrouter::proxy::tools::signed_thinking(&json!({"messages": [{"role": "user", "content": "a"}]}), Some(e.uid)));
    let pan = prov("fx-an", "https://api.anthropic.example/v1", 0);
    db::ex("UPDATE providers SET type='anthropic' WHERE id=?", &[&pan]);
    let rid = route(e.mid, pan, "claude-sonnet-5-5", (3.0, 15.0), (None, None));
    db::ex("UPDATE routes SET max_output=8000 WHERE id=?", &[&rid]);
    let r = find(&routes(e.mid), rid);
    let body = json!({"model": "rl/model", "messages": msgs, "reasoning": {"effort": "high"}});
    let (_url, p) = llmrouter::proxy::build_upstream("openai", &body, &r, "chat", None).unwrap();
    assert_eq!(p["thinking"]["type"], "adaptive");
    assert_eq!(p["thinking"]["block_binding"], json!({"prefix_mismatch_behavior": "drop_block"}));
    assert_eq!(p["__betas"], json!(["thinking-binding-controls-2026-08-01"]));
    db::ex("DELETE FROM routes WHERE id=?", &[&rid]);
}
