//! Tests (Teil 1): Metrics-Inhalt/Format, kein Konfig-Overhead, Webhook-Zustellung und Signatur.
//! Port von test_metrics_content_and_format, test_no_config_no_overhead_and_never_raises, test_webhook_delivery_and_signature.
use std::collections::HashSet;

use crate::common::TestApp;
use crate::{ADMIN, LOCK, Rec, flush, metrics, new_token, obs_clear, obs_get, page, save, setup, uid, usage, val};
use llmrouter::core::limits::{INFLIGHT, Inflight};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::observe::{config, queue};
use serde_json::{Value, json};

const OBS_FLAGS: [&str; 3] = ["obs_webhook_on", "obs_langfuse_on", "obs_otel_on"];

fn hmac_hex(key: &[u8], body: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("hmac key");
    m.update(body);
    hex::encode(m.finalize().into_bytes())
}

async fn scrape_raw(app: &TestApp, tok: &str) -> String {
    app.client
        .get(app.url("/metrics"))
        .header("authorization", format!("Bearer {tok}"))
        .send()
        .await
        .expect("GET /metrics")
        .text()
        .await
        .unwrap_or_default()
}

#[tokio::test]
async fn test_metrics_content_and_format() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    let tok = new_token(app).await;
    let csrf = TestApp::csrf_of(&page(app).await).unwrap_or_default();
    app.post_form("/admin/observability/token", &[("csrf", csrf.as_str()), ("action", "topn"), ("top_n", "50")]).await;

    let s0 = metrics(app, &tok).await;
    let base = [("model", "obs/test-model"), ("provider", "obs-prov"), ("status", "200"), ("route_why", "price")];
    let r0 = val(&s0, "llmrouter_requests_total", &base);

    let row = usage("obs/test-model", "obs-prov", &[]);
    usage(
        "obs/test-model",
        "obs-prov",
        &[("status", json!(502)), ("latency_ms", json!(100)), ("ttft_ms", Value::Null), ("error", json!("kaputt")), ("route_why", json!("fallback"))],
    );
    usage("manual", "router", &[("cost", json!(5.0))]); // manuelle Buchung zählt nicht
    usage("obs/old-model", "obs-prov", &[("ts", json!(db::now() - 4.0 * 86400.0))]); // alt → fester Teil
    INFLIGHT.lock().insert(987654, Inflight { n: 2, cost: 0.0, tok: 0 });
    let s = metrics(app, &tok).await;
    INFLIGHT.lock().remove(&987654);

    assert_eq!(s.types["llmrouter_requests_total"], "counter");
    assert_eq!(s.types["llmrouter_request_latency_seconds"], "histogram");
    assert_eq!(s.types["llmrouter_ttft_seconds"], "histogram");
    for name in [
        "llmrouter_tokens_total", "llmrouter_cost_usd_total", "llmrouter_inflight_requests", "llmrouter_route_uptime_ratio",
        "llmrouter_route_tps", "llmrouter_users_total", "llmrouter_keys_active", "llmrouter_build_info",
    ] {
        assert!(s.types.contains_key(name), "{name}");
    }
    assert_eq!(val(&s, "llmrouter_requests_total", &base), r0 + 1.0);
    assert!(val(&s, "llmrouter_requests_total", &[("model", "obs/test-model"), ("status", "502"), ("route_why", "fallback")]) >= 1.0);
    assert!(val(&s, "llmrouter_requests_total", &[("model", "obs/old-model")]) >= 1.0);
    assert_eq!(val(&s, "llmrouter_requests_total", &[("model", "manual")]), 0.0);
    assert!(val(&s, "llmrouter_tokens_total", &[("model", "obs/test-model"), ("type", "cached")]) >= 1200.0);
    assert!(val(&s, "llmrouter_tokens_total", &[("model", "obs/test-model"), ("type", "reasoning")]) >= 100.0);
    let db_cost = db::q1("SELECT SUM(cost) s FROM usage WHERE model='obs/test-model' AND provider='obs-prov'", &[])
        .map(|r| r.f64("s"))
        .unwrap_or(0.0);
    assert!((val(&s, "llmrouter_cost_usd_total", &[("model", "obs/test-model"), ("provider", "obs-prov")]) - db_cost).abs() < 1e-6);
    assert_eq!(val(&s, "llmrouter_inflight_requests", &[("user", "987654")]), 2.0);
    assert!(val(&s, "llmrouter_users_total", &[]) >= 2.0);
    assert!(s.samples.iter().any(|(n, lb, _)| n == "llmrouter_build_info" && lb.contains_key("version")));

    // Histogramm: Buckets monoton, +Inf == count, Erfolg (1,5 s) liegt im 2-s-Bucket, nicht im 1-s-Bucket
    let bk: Vec<(String, f64)> = s
        .samples
        .iter()
        .filter(|(n, lb, _)| n == "llmrouter_request_latency_seconds_bucket" && lb.get("model").map(String::as_str) == Some("obs/test-model"))
        .map(|(_, lb, v)| (lb["le"].clone(), *v))
        .collect();
    assert!(bk.windows(2).all(|w| w[0].1 <= w[1].1));
    assert_eq!(bk.last().map(|x| x.0.as_str()), Some("+Inf"));
    let cnt = val(&s, "llmrouter_request_latency_seconds_count", &[("model", "obs/test-model")]);
    assert_eq!(bk.last().map(|x| x.1), Some(cnt));
    let le = |k: &str| bk.iter().find(|(l, _)| l == k).map(|x| x.1).unwrap_or(0.0);
    assert!(le("2.0") - le("1.0") >= 1.0);
    assert!(val(&s, "llmrouter_ttft_seconds_count", &[("model", "obs/test-model")]) >= 1.0);

    // Nachträgliche Kostenkorrektur innerhalb des Fensters fließt ein
    db::ex("UPDATE usage SET cost=cost+1 WHERE id=?", &[&row.i64("id")]);
    let s2 = metrics(app, &tok).await;
    let cost_lb = [("model", "obs/test-model"), ("provider", "obs-prov")];
    assert!((val(&s2, "llmrouter_cost_usd_total", &cost_lb) - (val(&s, "llmrouter_cost_usd_total", &cost_lb) + 1.0)).abs() < 1e-6);

    // Kardinalität: Top-1 → Rest als other, Summe bleibt gleich
    db::set_setting("metrics_top_n", "1");
    let s3 = metrics(app, &tok).await;
    let models: HashSet<String> = s3
        .samples
        .iter()
        .filter(|(n, _, _)| n == "llmrouter_requests_total")
        .map(|(_, lb, _)| lb["model"].clone())
        .collect();
    assert!(models.contains("other") && models.len() <= 2);
    let total = |p: &crate::Prom| p.samples.iter().filter(|(n, _, _)| n == "llmrouter_requests_total").map(|(_, _, v)| *v).sum::<f64>();
    assert_eq!(total(&s3), total(&s2));
    db::set_setting("metrics_top_n", "15");

    // Cache: zweiter Abruf ohne Cache-Reset liefert denselben Text
    let a = scrape_raw(app, &tok).await;
    usage("obs/test-model", "obs-prov", &[]);
    assert_eq!(scrape_raw(app, &tok).await, a);
}

#[tokio::test]
async fn test_no_config_no_overhead_and_never_raises() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    for k in OBS_FLAGS {
        db::set_setting(k, "0");
    }
    config::invalidate();
    usage("obs/test-model", "obs-prov", &[]);
    for t in queue::TARGET_NAMES {
        assert!(queue::target(t).st.lock().q.is_empty(), "{t}");
    }
    // Hook darf nie werfen und nie den Request-Pfad stören (Python: cfg kaputt → schluckt Fehler)
    llmrouter::ext::observe::on_usage(&json!({"id": 1}));
    llmrouter::ext::observe::on_usage(&json!(null));
    let _ = app;
    usage("obs/test-model", "obs-prov", &[]);
}

#[tokio::test]
async fn test_webhook_delivery_and_signature() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    let url = format!("{}/obs/hook", env.up);
    let r = save(app, "webhook", &[("on", "1"), ("url", &url), ("secret", "whsec-1234567890")]).await;
    assert_eq!(r.status().as_u16(), 303);
    assert!(r.headers()["location"].to_str().unwrap_or("").contains("msg="));
    let enc = db::get_setting("obs_webhook_secret_enc");
    assert!(!enc.is_empty() && !enc.contains("whsec"));

    obs_clear();
    let row = usage("obs/test-model", "obs-prov", &[]);
    let st = flush().await;
    let got: Vec<Rec> = obs_get("hook").into_iter().filter(|h| h.json["data"]["id"] == json!(row.i64("id"))).collect();
    assert_eq!(got.len(), 1, "genau eine Zustellung");
    let h = &got[0];
    assert_eq!(h.headers["x-llmrouter-signature"], format!("sha256={}", hmac_hex(b"whsec-1234567890", &h.raw)));
    assert_eq!(h.headers["x-llmrouter-event"], "usage");
    assert!(!h.headers["x-llmrouter-delivery"].is_empty());
    let d = &h.json;
    assert_eq!(d["type"], "usage");
    assert_eq!(d["id"], json!(row.i64("id")));
    assert!(d["sent_at"].as_str().unwrap_or("").ends_with('Z'));
    assert_eq!(d["data"]["model"], "obs/test-model");
    assert!((d["data"]["cost"].as_f64().unwrap_or(0.0) - 0.0123).abs() < 1e-9);
    assert_eq!(d["data"]["user_id"], json!(uid(ADMIN)));
    assert!(d["data"].get("user_email").is_none());
    for k in ["messages", "prompt", "content", "pw_hash"] {
        assert!(d["data"].get(k).is_none(), "{k} darf nicht exportiert werden");
    }
    assert!(st["webhook"]["sent"].as_i64().unwrap_or(0) >= 1);
    assert_eq!(st["webhook"]["queue"], json!(0));

    // E-Mail nur per Schalter
    save(app, "privacy", &[("send_email", "1")]).await;
    obs_clear();
    usage("obs/test-model", "obs-prov", &[]);
    flush().await;
    assert_eq!(obs_get("hook").last().map(|x| x.json["data"]["user_email"].clone()), Some(json!(ADMIN)));
    save(app, "privacy", &[]).await;

    // Secret entfernen → keine Signatur
    save(app, "webhook", &[("on", "1"), ("url", &url), ("clear_secret", "1")]).await;
    obs_clear();
    usage("obs/test-model", "obs-prov", &[]);
    flush().await;
    assert!(!obs_get("hook").last().map(|x| x.headers.contains_key("x-llmrouter-signature")).unwrap_or(true));
}
