//! Tests (Teil 2): Retry/Backoff/Überlauf, Langfuse (OTel + Legacy), OTLP, Admin-Seite, Grafana, Docs.
//! Port von test_webhook_retry_backoff_failure_and_overflow, test_langfuse_otel_payload, test_langfuse_legacy_payload,
//! test_otlp_payload, test_admin_page_masks_secrets_and_test_buttons, test_grafana_dashboard, test_docs_section.
use std::sync::atomic::Ordering;

use crate::common::TestApp;
use crate::{ADMIN, LOCK, USER, flush, obs_clear, obs_get, page, save, setup, uid, usage, metrics, new_token};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::observe::{config, queue};
use serde_json::{Value, json};

fn span_attrs(sp: &Value) -> std::collections::HashMap<String, Value> {
    sp["attributes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|a| {
            let key = a["key"].as_str().unwrap_or("").to_string();
            let v = &a["value"];
            let val = if let Some(s) = v.get("stringValue") {
                s.clone()
            } else if let Some(i) = v.get("intValue") {
                json!(i.as_str().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0))
            } else if let Some(d) = v.get("doubleValue") {
                d.clone()
            } else if let Some(b) = v.get("boolValue") {
                b.clone()
            } else {
                Value::Array(v["arrayValue"]["values"].as_array().cloned().unwrap_or_default().into_iter().map(|x| x["stringValue"].clone()).collect())
            };
            (key, val)
        })
        .collect()
}

#[tokio::test]
async fn test_webhook_retry_backoff_failure_and_overflow() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    queue::reset_stats();
    crate::FLAKY.lock().map(|mut f| *f = 0).ok();
    obs_clear();

    // 2× 503, dann zugestellt
    save(app, "webhook", &[("on", "1"), ("url", &format!("{}/obs/flaky", env.up))]).await;
    usage("obs/test-model", "obs-prov", &[]);
    let st = flush().await;
    assert_eq!(*crate::FLAKY.lock().unwrap(), 3);
    assert_eq!(obs_get("hook").len(), 1);
    assert_eq!(st["webhook"]["sent"], json!(1));
    assert!(st["webhook"]["retries"].as_i64().unwrap_or(0) >= 2);
    assert_eq!(st["webhook"]["failed"], json!(0));

    // 400 → nicht wiederholen, als Fehler zählen
    save(app, "webhook", &[("on", "1"), ("url", &format!("{}/obs/bad", env.up))]).await;
    obs_clear();
    usage("obs/test-model", "obs-prov", &[]);
    let st = flush().await;
    assert_eq!(obs_get("bad").len(), 1);
    assert_eq!(st["webhook"]["failed"], json!(1));
    assert!(st["webhook"]["last_error"].as_str().unwrap_or("").contains("HTTP 400"));

    // Überlauf: Queue voll → verwerfen + zählen (Worker nicht wecken)
    *queue::WAKE.lock() = false;
    let old_max = *queue::QUEUE_MAX.lock();
    *queue::QUEUE_MAX.lock() = 3;
    for i in 0..5 {
        let mut kw = serde_json::Map::new();
        kw.insert("id".into(), json!(-i));
        kw.insert("model".into(), json!("obs/x"));
        kw.insert("ts".into(), json!(db::now()));
        llmrouter::ext::observe::on_usage(&Value::Object(kw));
    }
    {
        let t = queue::target("webhook");
        let st = t.st.lock();
        assert_eq!(st.q.len(), 3);
        assert_eq!(st.dropped, 2);
    }
    *queue::QUEUE_MAX.lock() = old_max;
    *queue::WAKE.lock() = true;

    // Ziel aus → Rest wird verworfen
    save(app, "webhook", &[("url", &format!("{}/obs/hook", env.up))]).await;
    flush().await;
    assert!(queue::target("webhook").st.lock().q.is_empty());
    let g = app.get("/admin/observability/status").await.json::<Value>().await.unwrap_or(Value::Null);
    assert!(g["targets"]["webhook"]["dropped"].as_i64().unwrap_or(0) >= 2);
}

async fn langfuse_save(app: &TestApp, up: &str, mode: &str, extra: &[(&str, &str)]) -> reqwest::Response {
    let host = format!("{up}/obs/lf");
    let mut data = vec![("on", "1"), ("host", host.as_str()), ("public_key", "pk-lf-test"), ("mode", mode)];
    data.extend_from_slice(extra);
    save(app, "langfuse", &data).await
}

#[tokio::test]
async fn test_langfuse_otel_payload() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    let r = langfuse_save(app, &env.up, "otel", &[("secret_key", "***"), ("env", "test")]).await;
    assert!(r.headers()["location"].to_str().unwrap_or("").contains("msg="));
    obs_clear();
    let row = usage("obs/test-model", "obs-prov", &[("status", json!(500)), ("error", json!("Upstream kaputt")), ("ttft_ms", json!(250)), ("latency_ms", json!(2000))]);
    flush().await;
    let reqs = obs_get("lf");
    assert!(!reqs.is_empty(), "Langfuse nicht beliefert");
    let req = reqs.last().unwrap();
    assert_eq!(req.path, "/obs/lf/api/public/otel/v1/traces");
    assert_eq!(req.headers["authorization"], format!("Basic {}", base64_std("pk-lf-test:***")));
    assert_eq!(req.headers["x-langfuse-ingestion-version"], "4");
    let spans: Vec<&Value> = req.json["resourceSpans"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|rs| rs["scopeSpans"].as_array().unwrap().iter().flat_map(|ss| ss["spans"].as_array().unwrap().iter()))
        .collect();
    let sp = spans
        .iter()
        .find(|s| span_attrs(s).get("llmrouter.usage_id") == Some(&json!(row.i64("id"))))
        .expect("Span zur Zeile");
    let a = span_attrs(sp);
    assert_eq!(a["langfuse.observation.type"], "generation");
    assert_eq!(a["langfuse.observation.model.name"], "up-test-model");
    let ud: Value = serde_json::from_str(a["langfuse.observation.usage_details"].as_str().unwrap()).unwrap();
    assert_eq!(ud, json!({"input": 300, "output": 200, "cache_read_input_tokens": 600, "cache_creation_input_tokens": 100, "reasoning_tokens": 50, "total": 1200}));
    let cd: Value = serde_json::from_str(a["langfuse.observation.cost_details"].as_str().unwrap()).unwrap();
    assert!((cd["total"].as_f64().unwrap() - 0.0123).abs() < 1e-9);
    assert_eq!(a["langfuse.observation.level"], "ERROR");
    assert!(a["langfuse.observation.status_message"].as_str().unwrap().contains("Upstream kaputt"));
    assert!(a["langfuse.observation.completion_start_time"].as_str().unwrap().ends_with('Z'));
    assert_eq!(a["langfuse.observation.metadata.provider"], "obs-prov");
    assert_eq!(a["langfuse.observation.metadata.route_why"], "price");
    assert_eq!(a["langfuse.observation.metadata.app_name"], "ObsTest");
    assert_eq!(a["langfuse.observation.metadata.service_tier"], "standard");
    assert_eq!(a["langfuse.observation.metadata.gen_id"], json!(row.str("gen_id")));
    assert_eq!(a["langfuse.user.id"], json!(uid(ADMIN).to_string()));
    assert_eq!(a["langfuse.environment"], "test");
    let dur = sp["endTimeUnixNano"].as_str().unwrap().parse::<i128>().unwrap() - sp["startTimeUnixNano"].as_str().unwrap().parse::<i128>().unwrap();
    assert!((dur as f64 - 2e9).abs() / 2e9 < 1e-3);
    assert_eq!(sp["status"]["code"], json!(2));
}

#[tokio::test]
async fn test_langfuse_legacy_payload() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    langfuse_save(app, &env.up, "legacy", &[("secret_key", "geheim-lf")]).await;
    obs_clear();
    let row = usage("obs/test-model", "obs-prov", &[("status", json!(429)), ("error", json!("rate limited")), ("ttft_ms", json!(200)), ("latency_ms", json!(1000))]);
    let st0 = queue::target("langfuse").st.lock().failed;
    flush().await;
    let req = obs_get("lf_legacy").last().cloned().expect("Legacy-Batch");
    assert!(req.headers["authorization"].starts_with("Basic "));
    let batch = req.json["batch"].as_array().unwrap();
    let count = |t: &str| batch.iter().filter(|e| e["type"] == t).count();
    assert!(count("trace-create") == count("generation-create") && count("generation-create") >= 1);
    let gen_row = batch
        .iter()
        .find(|e| e["type"] == "generation-create" && e["body"]["metadata"]["gen_id"] == json!(row.str("gen_id")))
        .expect("generation");
    let tr = batch
        .iter()
        .find(|e| e["type"] == "trace-create" && e["body"]["id"] == gen_row["body"]["traceId"])
        .expect("trace");
    for e in [gen_row, tr] {
        assert!(!e["id"].as_str().unwrap_or("").is_empty() && e["timestamp"].as_str().unwrap_or("").ends_with('Z'));
    }
    let b = &gen_row["body"];
    assert_eq!(b["model"], "up-test-model");
    assert_eq!(b["level"], "ERROR");
    assert!(b["statusMessage"].as_str().unwrap_or("").contains("rate limited"));
    assert_eq!(b["usageDetails"]["input"], json!(300));
    assert_eq!(b["usageDetails"]["output"], json!(200));
    assert_eq!(b["usageDetails"]["total"], json!(1200));
    assert_eq!(b["usage"], json!({"input": 300, "output": 200, "total": 1200, "unit": "TOKENS"}));
    assert!((b["costDetails"]["total"].as_f64().unwrap() - 0.0123).abs() < 1e-9);
    assert!(b["startTime"].as_str().unwrap() < b["completionStartTime"].as_str().unwrap());
    assert!(b["completionStartTime"].as_str().unwrap() < b["endTime"].as_str().unwrap());
    for k in ["provider", "route_why", "route_note", "app_name", "service_tier", "gen_id"] {
        assert!(b["metadata"].get(k).is_some(), "metadata.{k}");
    }
    assert_eq!(tr["body"]["userId"], json!(uid(ADMIN).to_string()));
    assert_eq!(queue::target("langfuse").st.lock().failed, st0);

    // 207 mit Fehlern je Ereignis → als Fehler zählen, nicht endlos wiederholen
    usage("obs/test-model", "obs-prov", &[("upstream_model", json!("reject-me"))]);
    let st = flush().await;
    assert_eq!(st["langfuse"]["failed"], json!(st0 + 1));
    assert!(st["langfuse"]["last_error"].as_str().unwrap_or("").contains("abgelehnt"));
    langfuse_save(app, &env.up, "otel", &[]).await; // aus
}

#[tokio::test]
async fn test_otlp_payload() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    save(app, "otel", &[("on", "1"), ("endpoint", &format!("{}/obs/otel", env.up)), ("service", "lr-test"),
        ("headers", "Authorization: Bearer otel-geheim-wxyz\nX-Scope-OrgID: acme")]).await;
    obs_clear();
    let ok = usage("obs/test-model", "obs-prov", &[]);
    let bad = usage("obs/test-model", "obs-prov", &[("status", json!(503)), ("error", json!("überlastet")), ("ttft_ms", Value::Null), ("finish_reason", Value::Null)]);
    flush().await;
    let req = obs_get("otel").last().cloned().expect("OTLP-Batch");
    assert_eq!(req.path, "/obs/otel/v1/traces");
    assert_eq!(req.headers["content-type"], "application/json");
    assert_eq!(req.headers["authorization"], "Bearer otel-geheim-wxyz");
    assert_eq!(req.headers["x-scope-orgid"], "acme");
    let otel_reqs = obs_get("otel");
    let rs: Vec<&Value> = otel_reqs.iter().flat_map(|r| r.json["resourceSpans"].as_array().unwrap().iter()).collect();
    let res = &rs[0]["resource"]["attributes"];
    assert!(res.as_array().unwrap().iter().any(|a| a["key"] == "service.name" && a["value"] == json!({"stringValue": "lr-test"})));
    let mut spans = std::collections::HashMap::new();
    for r in &rs {
        for ss in r["scopeSpans"].as_array().unwrap() {
            for sp in ss["spans"].as_array().unwrap() {
                let id = span_attrs(sp).get("llmrouter.usage_id").cloned().unwrap_or(Value::Null);
                spans.insert(id.to_string(), sp.clone());
            }
        }
    }
    let sp = &spans[&json!(ok.i64("id")).to_string()];
    let tid = sp["traceId"].as_str().unwrap();
    let sid = sp["spanId"].as_str().unwrap();
    assert!(tid.len() == 32 && tid.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(sid.len() == 16 && sid.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(sp["kind"], json!(3));
    assert_eq!(sp["name"], "chat obs/test-model");
    let a = span_attrs(sp);
    assert_eq!(a["gen_ai.operation.name"], "chat");
    assert_eq!(a["gen_ai.system"], "obs-prov");
    assert_eq!(a["gen_ai.provider.name"], "obs-prov");
    assert_eq!(a["gen_ai.request.model"], "obs/test-model");
    assert_eq!(a["gen_ai.response.model"], "up-test-model");
    assert_eq!(a["gen_ai.usage.input_tokens"], json!(1000));
    assert_eq!(a["gen_ai.usage.output_tokens"], json!(200));
    assert_eq!(a["gen_ai.usage.cache_read.input_tokens"], json!(600));
    assert_eq!(a["gen_ai.usage.reasoning.output_tokens"], json!(50));
    assert_eq!(a["gen_ai.response.finish_reasons"], json!(["stop"]));
    assert_eq!(a["gen_ai.response.id"], json!(ok.str("gen_id")));
    assert!((a["llmrouter.cost_usd"].as_f64().unwrap() - 0.0123).abs() < 1e-9);
    assert_eq!(a["user.id"], json!(uid(ADMIN).to_string()));
    assert!(sp.get("status").is_none());
    assert_eq!(sp["events"][0]["name"], "gen_ai.first_chunk");
    let bsp = &spans[&json!(bad.i64("id")).to_string()];
    assert_eq!(bsp["status"]["code"], json!(2));
    assert!(bsp["status"]["message"].as_str().unwrap().contains("überlastet"));
    assert_eq!(span_attrs(bsp)["error.type"], "503");
    // Retry-sicher: gleiche Zeile → gleiche IDs
    let same = ok.clone();
    assert_eq!(llmrouter::ext::observe::event::ids(&same), llmrouter::ext::observe::event::ids(&same.clone()));
    save(app, "otel", &[("endpoint", &format!("{}/obs/otel", env.up))]).await; // aus, Header bleiben
}

fn base64_std(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

#[tokio::test]
async fn test_admin_page_masks_secrets_and_test_buttons() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    save(app, "webhook", &[("on", "1"), ("url", &format!("{}/obs/hook", env.up)), ("secret", "whsec-1234567890")]).await;
    let html = page(app).await;
    assert!(html.contains("Monitoring") && html.contains("href=\"/admin/observability\""));
    for secret in ["whsec-1234567890", "***", "otel-geheim-wxyz"] {
        assert!(!html.contains(secret), "Secret im HTML: {secret}");
    }
    assert!(html.contains("…7890"));
    assert!(!regex_inline_handler(&html), "Inline-Event-Handler (CSP)");
    assert!(html.contains("/static/ext/observe.js"));
    assert_eq!(app.get("/static/ext/observe.js").await.status().as_u16(), 200);

    // CSRF
    let r = app.post_form("/admin/observability/target/webhook", &[("csrf", "x"), ("url", "http://evil")]).await;
    assert_eq!(r.status().as_u16(), 403);
    let r = app.post_form("/admin/observability/test/webhook", &[]).await;
    assert_eq!(r.status().as_u16(), 403);

    // ungültige URL
    let r = save(app, "webhook", &[("on", "1"), ("url", "ftp://x")]).await;
    assert!(r.headers()["location"].to_str().unwrap_or("").contains("err="));

    // Test-Buttons: synthetisches Ereignis, kein Modell-Call, nichts gebucht
    obs_clear();
    let n_usage = db::q1("SELECT COUNT(*) n FROM usage", &[]).map(|r| r.i64("n")).unwrap_or(0);
    for (target, store) in [("webhook", "hook"), ("otel", "otel"), ("langfuse", "lf")] {
        if target == "webhook" {
            save(app, "webhook", &[("on", "1"), ("url", &format!("{}/obs/hook", env.up))]).await;
        }
        if target == "otel" {
            save(app, "otel", &[("on", "1"), ("endpoint", &format!("{}/obs/otel", env.up))]).await;
        }
        if target == "langfuse" {
            save(app, "langfuse", &[("on", "1"), ("host", &format!("{}/obs/lf", env.up)), ("public_key", "pk-lf-test"), ("secret_key", "***")]).await;
        }
        let html = page(app).await;
        let tok = TestApp::csrf_of(&html).unwrap_or_default();
        let r = app.post_form(&format!("/admin/observability/test/{target}"), &[("csrf", tok.as_str())]).await;
        assert_eq!(r.status().as_u16(), 303, "{target}");
        assert!(r.headers()["location"].to_str().unwrap_or("").contains("msg="), "{target}");
        assert!(!obs_get(store).is_empty(), "{target}");
    }
    assert_eq!(obs_get("hook").last().unwrap().headers["x-llmrouter-event"], "test");
    assert_eq!(obs_get("hook").last().unwrap().json["data"]["model"], "router/test");
    assert_eq!(db::q1("SELECT COUNT(*) n FROM usage", &[]).map(|r| r.i64("n")).unwrap_or(0), n_usage);
    let st = app.get("/admin/observability/status").await.json::<Value>().await.unwrap();
    let names: std::collections::BTreeSet<String> = st["targets"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(names, ["langfuse", "otel", "webhook"].iter().map(|s| s.to_string()).collect());
    assert!(st["targets"]["webhook"]["last_ok_ts"].is_number());

    // Test gegen kaputtes Ziel → Fehlermeldung
    save(app, "webhook", &[("on", "0"), ("url", &format!("{}/obs/bad", env.up))]).await;
    let html = page(app).await;
    let tok = TestApp::csrf_of(&html).unwrap_or_default();
    let r = app.post_form("/admin/observability/test/webhook", &[("csrf", tok.as_str())]).await;
    assert!(r.headers()["location"].to_str().unwrap_or("").contains("err="));
    save(app, "webhook", &[("on", "0"), ("url", &format!("{}/obs/hook", env.up))]).await;

    // Nicht-Admin: 403
    let mut app2 = TestApp::spawn().await;
    login_as(&mut app2, USER);
    assert_eq!(app2.get("/admin/observability").await.status().as_u16(), 403);
    assert_eq!(app2.get("/admin/observability/grafana.json").await.status().as_u16(), 403);
    let _ = config::cfg(false);
}

fn regex_inline_handler(html: &str) -> bool {
    let re = regex::Regex::new(r"\son[a-z]+\s*=").expect("regex");
    re.is_match(html)
}

fn login_as(app: &mut TestApp, email: &str) {
    crate::login(app, email);
}

#[tokio::test]
async fn test_grafana_dashboard() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    let r = app.get("/admin/observability/grafana.json").await;
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers()["content-disposition"].to_str().unwrap().contains("attachment"));
    let d: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(d["title"], "LLM Router"); // Standard-Anzeigename (site_name leer)
    assert!(!d["uid"].as_str().unwrap_or("").is_empty());
    let vars: std::collections::HashMap<String, Value> = d["templating"]["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["name"].as_str().unwrap().to_string(), v.clone()))
        .collect();
    assert_eq!(vars["datasource"]["type"], "datasource");
    assert_eq!(vars["datasource"]["query"], "prometheus");
    let panels = d["panels"].as_array().unwrap();
    let ids: std::collections::HashSet<i64> = panels.iter().map(|p| p["id"].as_i64().unwrap()).collect();
    assert_eq!(ids.len(), panels.len());
    assert!(ids.len() >= 10);
    let mut exprs = String::new();
    for p in panels {
        assert_eq!(p["datasource"]["uid"], "${datasource}");
        for t in p["targets"].as_array().unwrap() {
            assert_eq!(t["datasource"]["uid"], "${datasource}");
            exprs.push_str(t["expr"].as_str().unwrap());
            exprs.push(' ');
        }
        let g = &p["gridPos"];
        assert!(g["x"].as_i64().unwrap() + g["w"].as_i64().unwrap() <= 24);
    }
    for m in [
        "llmrouter_requests_total", "llmrouter_cost_usd_total", "llmrouter_tokens_total", "llmrouter_request_latency_seconds_bucket",
        "llmrouter_ttft_seconds_bucket", "llmrouter_route_uptime_ratio", "histogram_quantile",
    ] {
        assert!(exprs.contains(m), "{m}");
    }
    let titles: String = panels.iter().map(|p| p["title"].as_str().unwrap_or("").to_string()).collect::<Vec<_>>().join(" ");
    for t in ["Requests/s", "Fehlerquote", "Kosten", "Tokens", "Latenz", "Top-Modelle", "Uptime"] {
        assert!(titles.contains(t), "{t}");
    }
    // Ausdrücke referenzieren nur Metriken, die /metrics wirklich liefert
    let tok = new_token(app).await;
    let p = metrics(app, &tok).await;
    let types = &p.types;
    let re = regex::Regex::new(r"llmrouter_[a-z0-9_]+").expect("regex");
    for m in re.find_iter(&exprs) {
        let name = m.as_str();
        let base = name.trim_end_matches("_bucket").trim_end_matches("_sum").trim_end_matches("_count");
        assert!(types.contains_key(name) || types.contains_key(base), "{name}");
    }
}

#[tokio::test]
async fn test_docs_section() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let html = env.app.get_text("/docs").await;
    assert!(html.contains("id=\"monitoring\"") && html.contains("Monitoring &amp; Logging") && html.contains("href=\"#monitoring\""));
    assert!(html.contains("/metrics") && html.contains("X-LLMRouter-Signature"));
}

#[allow(dead_code)]
fn _unused(_: std::sync::atomic::AtomicBool, _: &dyn Fn() -> Option<i64>) -> Option<config::Cfg> {
    let _ = Ordering::SeqCst;
    None
}
