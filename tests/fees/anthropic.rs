//! Anthropic (direkt): web_search / code_execution / advisor / compaction über
//! usage.server_tool_use + usage.iterations exakt buchen; inference_geo us 1,1×.
#![allow(dead_code)]
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::env::{approx, base_an, env, fresh_user, usage_of};
use crate::fake;

// Token-Basis der Fixtures: 1000 in × $5 + 500 out × $25 = 0,005 + 0,0125 = 0,0175.

fn srv_usage(extra: Value) -> Value {
    let mut u = json!({"input_tokens": 1000, "output_tokens": 500,
        "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}});
    if let Some(o) = u.as_object_mut()
        && let Value::Object(e) = extra
    {
        o.extend(e);
    }
    u
}

// --- 1. web_search: 3 × $10/1000 ---------------------------------------------------------------

#[tokio::test]
async fn ant_web_search_billed_exact() {
    let e = env().await;
    fake::set_an_usage(srv_usage(json!({
        "server_tool_use": {"web_search_requests": 3, "web_fetch_requests": 0, "code_execution_requests": 0}})));
    let mut b = base_an();
    b["tools"] = json!([{"type": "web_search_20260318", "name": "web_search"}]);
    let r = e.post_an(&b).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    assert!(approx(u.f64("fee_cost"), 0.03, 1e-9), "fee {} != 0.03", u.f64("fee_cost"));
    assert!(approx(u.f64("cost"), 0.0175 + 0.03, 1e-9), "cost {} != 0.0475", u.f64("cost"));
    assert_eq!(u.i64("web_search_calls"), 3);
}

// --- 2. code_execution allein (5-min-Mindestdauer, ohne Freikontingent) --------------------------

#[tokio::test]
async fn ant_code_execution_billed_min_duration() {
    let e = env().await;
    fake::set_an_usage(srv_usage(json!({
        "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0, "code_execution_requests": 1}})));
    let mut b = base_an();
    b["tools"] = json!([{"type": "code_execution_20260521", "name": "code_execution"}]);
    let r = e.post_an(&b).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    // 5 min Mindestdauer × $0,05/Std = 0,05 × 5/60 = 0,004166…
    let want = 0.05 * 5.0 / 60.0;
    assert!(approx(u.f64("fee_cost"), want, 1e-9), "fee {} != {want}", u.f64("fee_cost"));
    assert_eq!(u.i64("container_sessions"), 1);
    assert!(approx(u.f64("cost"), 0.0175 + want, 1e-9), "cost {} != {}", u.f64("cost"), 0.0175 + want);
}

#[tokio::test]
async fn ant_code_execution_free_with_web_search() {
    let e = env().await;
    // Mit web_search_20260209+ im Request ist Code Execution gebührenfrei (Preis-Doc).
    fake::set_an_usage(srv_usage(json!({
        "server_tool_use": {"web_search_requests": 1, "web_fetch_requests": 0, "code_execution_requests": 1}})));
    let mut b = base_an();
    b["tools"] = json!([
        {"type": "web_search_20260209", "name": "web_search"},
        {"type": "code_execution_20260521", "name": "code_execution"}]);
    let r = e.post_an(&b).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    assert!(approx(u.f64("fee_cost"), 0.01, 1e-9), "nur Suche zahlen: fee {}", u.f64("fee_cost"));
    assert_eq!(u.i64("container_sessions"), 0);
}

// --- 3. Advisor: iterations mit Advisor-Modell-Raten ---------------------------------------------

#[tokio::test]
async fn ant_advisor_iterations_billed() {
    let e = env().await;
    // Executor: in 1760 (412 plain + 412 read + 0 write … Top-Level) — Fixture vereinfacht:
    // Top-Level zählt nur Executor; advisor_message separat mit eigenem Modell.
    fake::set_an_usage(json!({
        "input_tokens": 1760, "output_tokens": 531,
        "cache_read_input_tokens": 412, "cache_creation_input_tokens": 0,
        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
        "iterations": [
            {"type": "message", "input_tokens": 412, "cache_read_input_tokens": 0,
             "cache_creation_input_tokens": 0, "output_tokens": 89},
            {"type": "advisor_message", "model": "claude-opus-5-5", "input_tokens": 823,
             "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0, "output_tokens": 1612},
            {"type": "message", "input_tokens": 1348, "cache_read_input_tokens": 412,
             "cache_creation_input_tokens": 0, "output_tokens": 442}
        ]}));
    let mut b = base_an();
    b["tools"] = json!([{"type": "advisor_20260301", "name": "advisor", "model": "claude-opus-5-5"}]);
    let r = e.post_an_beta(&b, &e.key, Some("advisor-tool-2026-03-01")).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    // Executor-Route $5/$25, Cache-Read 0,1× → $0,5/1M:
    // in plain (412+1348)=1760 ×5 = 0,0088 · read 412×0,5 = 0,000206 · out 531×25 = 0,013275 → 0,022281
    // Advisor-Iteration mit Executor-Raten (Fixtur-Modell = Routenmodell): 823×5 + 1612×25 = 0,004115+0,0403 = 0,044415
    let exec = 1760.0 * 5.0 / 1e6 + 412.0 * 0.5 / 1e6 + 531.0 * 25.0 / 1e6;
    let adv = 823.0 * 5.0 / 1e6 + 1612.0 * 25.0 / 1e6;
    assert!(approx(u.f64("cost"), exec + adv, 1e-9), "cost {} != {} (exec {exec} + adv {adv})", u.f64("cost"), exec + adv);
    assert!(approx(u.f64("fee_cost"), adv, 1e-9), "fee {} != advisor-Anteil {adv}", u.f64("fee_cost"));
    assert_eq!(u.i64("advisor_calls"), 1);
}

// --- 4. Compaction (Schwelle): compaction-Iteration zum selben Modell-Satz ------------------------

#[tokio::test]
async fn ant_compaction_threshold_billed() {
    let e = env().await;
    fake::set_an_usage(json!({
        "input_tokens": 23000, "output_tokens": 1000,
        "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
        "iterations": [
            {"type": "compaction", "input_tokens": 180000, "output_tokens": 3500},
            {"type": "message", "input_tokens": 23000, "output_tokens": 1000}
        ]}));
    let mut b = base_an();
    b["context_management"] = json!({"edits": [
        {"type": "compact_20260112", "trigger": {"type": "input_tokens", "value": 150000}}]});
    let r = e.post_an_beta(&b, &e.key, Some("context-management-2025-06-27,compact-2026-01-12")).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    // message: 23000×5 + 1000×25 = 0,115 + 0,025 = 0,14 · compaction: 180000×5 + 3500×25 = 0,9 + 0,0875 = 0,9875
    let msg = 23000.0 * 5.0 / 1e6 + 1000.0 * 25.0 / 1e6;
    let comp = 180000.0 * 5.0 / 1e6 + 3500.0 * 25.0 / 1e6;
    assert!(approx(u.f64("cost"), msg + comp, 1e-9), "cost {} != {}", u.f64("cost"), msg + comp);
    assert!(approx(u.f64("fee_cost"), comp, 1e-9), "fee {} != compaction {comp}", u.f64("fee_cost"));
    assert_eq!(u.i64("compaction_calls"), 1);
}

#[tokio::test]
async fn ant_compaction_on_demand_billed() {
    let e = env().await;
    // On-Demand: Top-Level 0/0, nur compaction-Iteration (144/276, Doc-Beispiel).
    fake::set_an_usage(json!({
        "input_tokens": 0, "output_tokens": 0,
        "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
        "iterations": [{"type": "compaction", "input_tokens": 144, "output_tokens": 276}]}));
    fake::set_an_content(json!([{"type": "compaction", "content": "Summary: x", "signature": "sig"}]));
    let mut b = base_an();
    b["compaction"] = json!({"type": "summarize"});
    let r = e.post_an_beta(&b, &e.key, Some("compact-2026-09-04")).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    let want = 144.0 * 5.0 / 1e6 + 276.0 * 25.0 / 1e6;
    assert!(approx(u.f64("cost"), want, 1e-9), "cost {} != {want}", u.f64("cost"));
    assert!(u.f64("cost") > 0.0, "Verdichtung darf nie gratis sein");
}

// --- 5. Stream + Abbruch: message_delta-Gebühren trotzdem buchen ----------------------------------

#[tokio::test]
async fn ant_stream_fees_and_abort_books_seen() {
    let e = env().await;
    // Normaler Stream mit server_tool_use im message_delta.
    fake::set_an_usage(srv_usage(json!({
        "server_tool_use": {"web_search_requests": 2, "web_fetch_requests": 0, "code_execution_requests": 0}})));
    let mut b = base_an();
    b["stream"] = json!(true);
    b["tools"] = json!([{"type": "web_search_20260318", "name": "web_search"}]);
    let txt = e.post_an(&b).await.text().await.unwrap();
    assert!(txt.contains("message_stop"), "stream unvollständig: {txt}");
    let grow = db::q1("SELECT * FROM usage WHERE user_id=? AND fee_cost>0 ORDER BY id DESC LIMIT 1", &[&e.uid]).expect("fee-Zeile");
    assert!(approx(grow.f64("fee_cost"), 0.02, 1e-9), "stream fee {} != 0.02", grow.f64("fee_cost"));

    // Abbruch: Stream endet nach message_delta ohne message_stop (an-abort-Route).
    fake::set_an_usage(srv_usage(json!({
        "server_tool_use": {"web_search_requests": 1, "web_fetch_requests": 0, "code_execution_requests": 0}})));
    let mut b2 = json!({"model": "anthropic/claude-abort", "max_tokens": 100, "stream": true,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "web_search_20260318", "name": "web_search"}]});
    let resp = e.post_an(&b2).await;
    assert_eq!(resp.status(), 200);
    let _ = resp.text().await; // Stream zu Ende lesen (kein message_stop) — Abbruch-Buchung muss greifen.
    let found = db::q1("SELECT * FROM usage WHERE user_id=? AND api_format LIKE '%anthropic%' ORDER BY id DESC LIMIT 1", &[&e.uid]);
    let u = found.expect("Abbruch-Zeile fehlt");
    assert!(u.f64("fee_cost") >= 0.01 - 1e-9, "Abbruch-Gebühr fehlt: {}", u.f64("fee_cost"));
    let _ = &mut b2;
}

// --- 6. inference_geo us = 1,1× auf alle Token-Kategorien -------------------------------------------

#[tokio::test]
async fn ant_inference_geo_us_11x() {
    let e = env().await;
    fake::set_an_usage(srv_usage(json!({})));
    let mut b = base_an();
    b["inference_geo"] = json!("us");
    let r = e.post_an(&b).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    // 0,0175 × 1,1 = 0,01925; Gebühr 0 (keine Server-Tools).
    assert!(approx(u.f64("cost"), 0.0175 * 1.1, 1e-9), "cost {} != {}", u.f64("cost"), 0.0175 * 1.1);
    assert!(approx(u.f64("fee_cost"), 0.0, 1e-9));
    // global bleibt 1,0× und wird an den Upstream als Default weggelassen (kein Feld nötig).
    fake::clear();
    let mut g = base_an();
    g["inference_geo"] = json!("global");
    let r2 = e.post_an(&g).await;
    assert_eq!(r2.status(), 200, "{}", r2.text().await.unwrap_or_default());
    let d2: Value = r2.json().await.unwrap();
    let u2 = usage_of(d2["id"].as_str().unwrap());
    assert!(approx(u2.f64("cost"), 0.0175, 1e-9), "global cost {} != 0.0175", u2.f64("cost"));
    let sent = fake::calls().into_iter().rev().find(|c| c.path == "an-create").expect("create").body;
    assert!(sent.get("inference_geo").is_none(), "global darf entfallen: {sent}");
}

// --- 7. Nicht gezählte Tools bleiben 400 (Container-Feld ohne Code-Execution-Gebührendeckung) -------

#[tokio::test]
async fn ant_uncharged_stays_400() {
    let e = env().await;
    let mut b = base_an();
    b["container"] = json!({"skills": [{"type": "anthropic", "skill_id": "xlsx", "version": "latest"}]});
    b["tools"] = json!([{"type": "code_execution_20260521", "name": "code_execution"}]);
    let r = e.post_an(&b).await;
    assert_eq!(r.status(), 400, "container-Feld ohne Freischaltung muss 400 bleiben");
    let txt = r.text().await.unwrap_or_default();
    assert!(txt.contains("container"), "Meldung muss container nennen: {txt}");
    let _ = fresh_user(&e, "marker");
}

/// Nachprüfung Orchestrator: Iterationen ohne `type` werden konservativ mit Executor-Raten gebucht (nie 0 $).
#[test]
fn ant_untyped_iterations_billed_conservatively() {
    use llmrouter::core::fees::iteration_fees;
    let usage = json!({"input_tokens": 10, "output_tokens": 5, "iterations": [
        {"type": "message", "input_tokens": 10, "output_tokens": 5},
        {"input_tokens": 1_000_000, "output_tokens": 0}]});
    let rates = |_m: &str| (3.0, 15.0, 0.3, 3.75); // $ je 1M Tokens (wie effective_prices_r)
    let it = iteration_fees(Some(&usage), &rates, "claude-sonnet-5.5", None).expect("Iterationen");
    let total = it.advisor_cost + it.compaction_cost;
    assert!(total >= 3.0 - 1e-9, "1M Input-Tokens ohne Typ müssen ≥ 3 $ kosten: {total}");
}

/// Nur die echte Claude-API zählt als „Anthropic direkt“ (Server-Tool-Gebühren belegt). Azure Foundry und fremde
/// Anthropic-kompatible Anbieter → Other (Gebühren-Tools 400, fail-closed).
#[test]
fn ant_family_only_real_anthropic_is_direct() {
    use llmrouter::core::Route;
    use llmrouter::core::fees::{Family, family};
    let r = |pname: &str, base: &str, api: Option<&str>| Route {
        ptype: "anthropic".into(),
        pname: pname.into(),
        base_url: base.into(),
        upstream_api: api.map(String::from),
        ..Default::default()
    };
    assert!(matches!(family(&r("claude", "https://api.anthropic.com/v1", None)), Family::AnthropicDirect));
    assert!(matches!(family(&r("anthropic", "http://127.0.0.1:1/an/v1", None)), Family::AnthropicDirect));
    assert!(matches!(family(&r("reseller", "https://llm.example.org/v1", None)), Family::Other));
    assert!(matches!(
        family(&r("az-foundry", "https://x.services.ai.azure.com/anthropic/v1", Some("azure-anthropic"))),
        Family::Other
    ));
}
