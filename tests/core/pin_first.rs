//! Port von tests/test_pin_first.py – Abo-Provider „immer zuerst“. Reihenfolge-Test komplett; die HTTP-/Proxy-Tests
//! (Versuchsschleife, Quota-Sperre, max_tokens-Lernen) laufen gegen die Proxy-App.

use llmrouter::core::routing::{order_routes, OrderOpts};
use llmrouter::db;
use llmrouter::reasoning;
use serde_json::json;

use crate::fix::*;

struct Env {
    mid: i64,
    rp: i64,
    ro: i64,
    plan: i64,
}

fn env() -> Env {
    let plan = prov("pf-plan", "http://127.0.0.1:1/pf-plan/v1", 1);
    let other = prov("pf-other", "http://127.0.0.1:1/pf-other/v1", 0);
    let lim = prov("pf-lim", "http://127.0.0.1:1/pf-lim/v1", 0);
    let mid = model("pf/model", "m", "pf");
    let mid2 = model("pf/lim", "m", "pf");
    db::ex("DELETE FROM routes WHERE model_id IN (?,?)", &[&mid, &mid2]);
    let rp = route(mid, plan, "m", (2.0, 6.0), (None, None)); // Abo: Listenpreis 10× teurer
    let ro = route(mid, other, "m", (0.2, 0.6), (None, None));
    route(mid2, lim, "m", (0.2, 0.6), (None, None));
    user("pf@example.org");
    llmrouter::core::reset_caches();
    Env { mid, rp, ro, plan }
}

fn ids(e: &Env, o: &OrderOpts) -> Vec<i64> {
    order_routes(routes(e.mid), o).0.iter().map(|r| r.route_id).collect()
}

#[test]
fn test_pinned_first_despite_price() {
    let _g = serial();
    let e = env();
    let price = OrderOpts { sort: Some("price"), ..Default::default() };
    assert_eq!(ids(&e, &price), vec![e.rp, e.ro]);
    let prefs = json!({"order": ["pf-other"]});
    let with_order = OrderOpts { sort: Some("price"), prefs: Some(&prefs), ..Default::default() };
    assert_eq!(ids(&e, &with_order)[0], e.rp); // Abo gewinnt auch gegen provider.order (15.12.)
    db::ex("UPDATE providers SET pin_first=0 WHERE id=?", &[&e.plan]);
    assert_eq!(ids(&e, &price)[0], e.ro); // ohne Haken: Preis
}

/// Client-Sperren (only/ignore) und Sortier-Modi überstimmen das Abo nicht mehr: Die
/// pin_first-Route bleibt im Pool und steht immer vorne, der vom Client erlaubte
/// Provider ist nur noch Fallback (15.12.: ein Client umging den Token Plan komplett).
#[test]
fn test_pinned_beats_only_ignore_and_sort() {
    let _g = serial();
    let e = env();
    let only = json!({"only": ["pf-other"]});
    let o = OrderOpts { sort: Some("price"), prefs: Some(&only), ..Default::default() };
    assert_eq!(ids(&e, &o), vec![e.rp, e.ro]);
    let ign = json!({"ignore": ["pf-plan"]});
    let o = OrderOpts { sort: Some("price"), prefs: Some(&ign), ..Default::default() };
    assert_eq!(ids(&e, &o), vec![e.rp, e.ro]);
    let all = json!({"only": ["pf-other"], "ignore": ["pf-plan"], "order": ["pf-other"]});
    let o = OrderOpts { sort: Some("throughput"), prefs: Some(&all), ..Default::default() };
    assert_eq!(ids(&e, &o)[0], e.rp);
    let o = OrderOpts { sort: Some("latency"), prefs: Some(&all), ..Default::default() };
    assert_eq!(ids(&e, &o)[0], e.rp);
}

/// Env + App + Fake-Upstream; Provider zeigen auf die Fake-Pfade.
async fn http_env() -> (Env, crate::common::TestApp, crate::common::FakeUpstream, String) {
    let e = env();
    let (app, up) = crate::http::spawn().await;
    for (p, path) in [("pf-plan", "pf-plan"), ("pf-other", "pf-other"), ("pf-lim", "pf-lim")] {
        crate::http::rebase(&up, p, path);
    }
    crate::http::reset_proxy_state();
    *crate::http::PF_MODE.lock() = "ok";
    *crate::http::PF_CALLS.lock() = (0, 0);
    crate::http::PF_LIM.lock().clear();
    llmrouter::core::reset_caches();
    let uid = user("pf@example.org");
    let key = crate::http::key_for(uid);
    (e, app, up, key)
}

async fn content(r: reqwest::Response) -> String {
    let j: serde_json::Value = r.json().await.unwrap_or_default();
    j["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string()
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_pinned_used_and_reason_logged() {
    let _g = serial();
    let (_e, app, _up, key) = http_env().await;
    let r = crate::http::chat(&app, &key, &crate::http::one_msg("pf/model", "x")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(content(r).await, "plan");
    let u = db::q1("SELECT route_why, route_note FROM usage WHERE model='pf/model' ORDER BY id DESC LIMIT 1", &[]).unwrap();
    use llmrouter::db::RowExt;
    assert!(u.str("route_why") == "pin" && u.str("route_note").contains("immer zuerst") && u.str("route_note").contains("PF-OTHER"));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_pinned_beats_client_only_and_quota_falls_back() {
    let _g = serial();
    let (_e, app, _up, key) = http_env().await;
    let mut b = crate::http::one_msg("pf/model", "x");
    b["provider"] = json!({"only": ["pf-other"], "ignore": ["pf-plan"]});
    let r = crate::http::chat(&app, &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(content(r).await, "plan"); // Abo gewinnt gegen die Client-Sperre
    assert_eq!(crate::http::PF_CALLS.lock().1, 0);
    let u = db::q1("SELECT route_why, route_note FROM usage WHERE model='pf/model' ORDER BY id DESC LIMIT 1", &[]).unwrap();
    use llmrouter::db::RowExt;
    assert!(u.str("route_why") == "pin" && u.str("route_note").contains("überstimmt"), "note={}", u.str("route_note"));
    // Abo-Kontingent leer -> Fallback auf den vom Client erlaubten Provider
    *crate::http::PF_MODE.lock() = "quota";
    let r = crate::http::chat(&app, &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(content(r).await, "other");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_quota_empty_falls_back_and_stays_out() {
    let _g = serial();
    let (e, app, _up, key) = http_env().await;
    *crate::http::PF_MODE.lock() = "quota";
    let r = crate::http::chat(&app, &key, &crate::http::one_msg("pf/model", "x")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(content(r).await, "other");
    assert_eq!(crate::http::PF_CALLS.lock().0, 1);
    let pid = routes(e.mid)[0].provider_id;
    let until = llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().get(&pid).copied().unwrap_or(0.0);
    assert!(until > llmrouter::core::now_ts() + 1500.0); // ~30 min raus
    let r = crate::http::chat(&app, &key, &crate::http::one_msg("pf/model", "x")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(crate::http::PF_CALLS.lock().0, 1); // nicht erneut gegen das leere Kontingent
    crate::http::reset_proxy_state();
    *crate::http::PF_MODE.lock() = "ok";
    let r = crate::http::chat(&app, &key, &crate::http::one_msg("pf/model", "x")).await;
    assert_eq!(content(r).await, "plan"); // wieder da → wieder zuerst
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_max_tokens_range_learned_and_retried() {
    let _g = serial();
    let (e, app, _up, key) = http_env().await;
    let mut b = crate::http::one_msg("pf/lim", "x");
    b["max_tokens"] = json!(500_000);
    let r = crate::http::chat(&app, &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(content(r).await, "lim");
    assert_eq!(crate::http::PF_LIM.lock().len(), 2);
    let rid = routes(e.mid + 1).first().map(|r| r.route_id).unwrap_or(0);
    let rid = if rid == 0 { db::q1("SELECT id FROM routes WHERE upstream_model='m' AND provider_id=(SELECT id FROM providers WHERE name='pf-lim')", &[]).map(|r| llmrouter::db::RowExt::i64(&r, "id")).unwrap_or(0) } else { rid };
    let mo = db::q1("SELECT max_output FROM routes WHERE id=?", &[&rid]).map(|r| llmrouter::db::RowExt::i64(&r, "max_output"));
    assert_eq!(mo, Some(1000));
    let r = crate::http::chat(&app, &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(crate::http::PF_LIM.lock().len(), 3); // danach direkt gekappt, kein 400 mehr
    let last = crate::http::PF_LIM.lock().last().cloned().unwrap_or_default();
    assert_eq!(last.get("max_tokens").or_else(|| last.get("max_completion_tokens")).and_then(|v| v.as_i64()), Some(1000));
}

#[test]
fn test_qwen_thinking_budget_fits_max_tokens() {
    use llmrouter::core::Route;
    use serde_json::{Map, Value};
    let route = Route {
        ptype: "openai".into(),
        base_url: "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1".into(),
        upstream_model: "qwen3.7-plus".into(),
        ..Route::default()
    };
    let mk = |v: Value| -> Map<String, Value> { v.as_object().cloned().unwrap_or_default() };
    let mut p = mk(json!({"max_completion_tokens": 16}));
    reasoning::fit_budget(&mut p, &route);
    assert!(p.get("enable_thinking") == Some(&json!(false)) && !p.contains_key("thinking_budget"));
    let mut p = mk(json!({"max_completion_tokens": 4000}));
    reasoning::fit_budget(&mut p, &route);
    assert_eq!(p["thinking_budget"], json!(3999));
    // ausdrücklich Denken an → Budget statt aus
    let mut p = mk(json!({"max_completion_tokens": 16, "enable_thinking": true}));
    reasoning::fit_budget(&mut p, &route);
    assert!(p["thinking_budget"] == json!(15) && p["enable_thinking"] == json!(true));
    let mut p = mk(json!({"max_completion_tokens": 100000}));
    reasoning::fit_budget(&mut p, &route);
    assert!(!p.contains_key("thinking_budget")); // passt schon
    // nur Qwen-Modelle
    let mut p = mk(json!({"max_completion_tokens": 16}));
    reasoning::fit_budget(&mut p, &Route { upstream_model: "deepseek-v4-pro".into(), ..route.clone() });
    assert_eq!(Value::Object(p), json!({"max_completion_tokens": 16}));
    let mut p = mk(json!({"max_completion_tokens": 16}));
    reasoning::fit_budget(&mut p, &Route { base_url: "https://api.deepinfra.com/v1/openai".into(), ..route.clone() });
    assert_eq!(Value::Object(p), json!({"max_completion_tokens": 16}));
}
