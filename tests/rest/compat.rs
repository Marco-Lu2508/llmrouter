//! Kompatibilität mit echten Harnessen (tests/test_compat_harness.py): Claude-Code-Betas, provider/system_fingerprint,
//! supported_parameters. Fake-Upstreams `/hx-oa`, `/hx-an` aus tests/responses/fake.rs.
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fake::{self, HX_AN};
use crate::fix::{provider, serial, user_key};

struct Env {
    app: TestApp,
    _up: FakeUpstream,
    key: String,
}

fn model(slug: &str, pid: i64, up: &str, max_output: i64) {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => {
            let (author, name) = slug.split_once('/').unwrap_or(("x", slug));
            db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)", &[&slug, &name, &author, &crate::fix::now()])
        }
    };
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,max_output,enabled) VALUES(?,?,?,?,?,?,1)",
        &[&mid, &pid, &up, &1.0f64, &2.0f64, &max_output],
    );
}

/// Python-Fixture `env`: Fake-Anbieter hx-oa / hx-an / hx-bedrock („amazonaws.com“ im Pfad = Bedrock-Regeln).
async fn env() -> (tokio::sync::MutexGuard<'static, ()>, Env) {
    let g = serial().await;
    fake::clear();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(fake::router()).await;
    let p_oa = provider("hx-oa", "openai", &format!("{}/hx-oa/v1", up.base), "sk-hx-test");
    let p_an = provider("hx-an", "anthropic", &format!("{}/hx-an/v1", up.base), "sk-hx-test");
    let p_br = provider("hx-bedrock", "anthropic", &format!("{}/hx-an/amazonaws.com/v1", up.base), "sk-hx-test");
    model("hx/oa-model", p_oa, "oa-up", 1000);
    model("hx/an-model", p_an, "claude-sonnet-4-5", 2000);
    model("hx/br-model", p_br, "claude-sonnet-4-5", 2000);
    let (_uid, _kid, key) = user_key("hx@example.org");
    (g, Env { app, _up: up, key })
}

fn cc_body() -> Value {
    json!({"model": "hx/an-model", "max_tokens": 100,
        "tools": [{"name": "Read", "description": "lesen", "input_schema": {"type": "object"}, "defer_loading": true},
                  {"type": "tool_search_tool_regex_20251119", "name": "tool_search_tool_regex"}],
        "context_management": {"edits": [{"type": "clear_tool_uses_20250919"}, {"type": "compact_20260112"}]},
        "messages": [{"role": "user", "content": "lies"},
                     {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "ToolSearch", "input": {}}]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1",
                                                   "content": [{"type": "tool_reference", "tool_name": "Read"}]}]}]})
}

impl Env {
    fn msgs(&self, extra_beta: Option<&str>, body: &Value) -> reqwest::RequestBuilder {
        let mut rb = self
            .app
            .client
            .post(self.app.url("/v1/messages"))
            .header("Authorization", format!("Bearer {}", self.key))
            .header("anthropic-version", "2023-06-01");
        if let Some(b) = extra_beta {
            rb = rb.header("anthropic-beta", b);
        }
        rb.json(body)
    }
}

#[tokio::test]
async fn test_claude_code_betas_native_vs_bedrock() {
    let (_g, e) = env().await;
    let beta = Some("advanced-tool-use-2025-11-20,effort-2025-11-24,context-management-2025-06-27,teuer-xyz-2099-01-01");
    let cc = cc_body();
    let r = e.msgs(beta, &cc).send().await.expect("POST");
    let st = r.status();
    assert_eq!(st, 200, "{}", r.text().await.unwrap_or_default());
    let up = fake::last(&HX_AN);
    let got: std::collections::BTreeSet<&str> = up.headers["anthropic-beta"].split(',').collect();
    // compact-2026-01-12 ergänzt der Router selbst, weil der Client die Compaction-Edit schickt (abgerechnet über
    // usage.iterations, core::fees) – unbekannte Betas (teuer-xyz) bleiben draußen.
    let want: std::collections::BTreeSet<&str> =
        ["advanced-tool-use-2025-11-20", "effort-2025-11-24", "context-management-2025-06-27", "compact-2026-01-12"].into();
    assert_eq!(got, want);
    let b = &up.body;
    assert!(b["tools"][0]["defer_loading"] == json!(true) && b["tools"][1]["type"].as_str().unwrap_or("").starts_with("tool_search_tool"));
    assert_eq!(b["messages"][2]["content"][0]["content"][0]["type"], "tool_reference");
    // Compaction bleibt drin (seit ent-fees abgerechnet über usage.iterations)
    assert_eq!(b["context_management"], json!({"edits": [{"type": "clear_tool_uses_20250919"}, {"type": "compact_20260112"}]}));
    // Route ohne Beta-Transport (amazonaws.com ohne bedrock-runtime): context_management-Edits (auch compact_*) sind
    // Optimierungs-Hinweise → fallen dort weg statt 400 (Claude Code bleibt nutzbar)
    let mut br = cc.clone();
    br["model"] = json!("hx/br-model");
    let r = e.msgs(beta, &br).send().await.expect("POST");
    let st = r.status();
    assert_eq!(st, 200, "{}", r.text().await.unwrap_or_default());
    let up = fake::last(&HX_AN);
    assert!(up.path.starts_with("amazonaws.com") && !up.headers.contains_key("anthropic-beta"), "{up:?}");
    let b = &up.body;
    let names: Vec<&str> = b["tools"].as_array().map(|a| a.iter().filter_map(|t| t["name"].as_str()).collect()).unwrap_or_default();
    assert!(names == ["Read"] && b["tools"][0].get("defer_loading").is_none(), "{b}");
    assert!(b.get("context_management").is_none() && !b.to_string().contains("tool_reference"), "{b}");
    assert_eq!(b["messages"][2]["content"][0]["content"][0]["text"], "Tools geladen: Read");
    assert_eq!(cc["messages"][2]["content"][0]["content"][0]["type"], "tool_reference"); // Client-Body unverändert
    // nativ ohne Beta-Header: beta-pflichtige Felder raus – nur die Compaction-Edit bleibt (Beta ergänzt der Router)
    let r = e.msgs(None, &cc).send().await.expect("POST");
    let up = fake::last(&HX_AN);
    assert!(r.status() == 200 && !up.body.to_string().contains("defer_loading"), "{up:?}");
    // Compaction-Edit ausdrücklich angefordert → der Router ergänzt die Betas (auch context-management, in der die
    // Edit steht); damit bleiben die Edits des Clients erhalten
    assert_eq!(up.body["context_management"], cc["context_management"], "{up:?}");
    let got: std::collections::BTreeSet<&str> = up.headers["anthropic-beta"].split(',').collect();
    assert_eq!(got, ["compact-2026-01-12", "context-management-2025-06-27"].into(), "{up:?}");
    // Upstream-400 möglichst wörtlich zurück
    let mut f = cc.clone();
    f["system"] = json!("FAIL400");
    let r = e.msgs(beta, &f).send().await.expect("POST");
    assert_eq!(r.status(), 400);
    let j: Value = r.json().await.unwrap_or(Value::Null);
    let m = j["error"]["message"].as_str().unwrap_or("");
    assert!(m.contains("Extra inputs are not permitted") && m.contains("ENDE"), "{j}");
}

fn events(txt: &str) -> Vec<Value> {
    txt.lines().filter_map(|l| l.strip_prefix("data: ")).filter(|d| d.trim() != "[DONE]").filter_map(|d| serde_json::from_str(d).ok()).collect()
}

#[tokio::test]
async fn test_provider_and_system_fingerprint() {
    let (_g, e) = env().await;
    let msgs = json!([{"role": "user", "content": "x"}]);
    for (slug, label) in [("hx/an-model", "HX-AN"), ("hx/oa-model", "HX-OA")] {
        let r = e.app.client.post(e.app.url("/v1/chat/completions")).header("Authorization", format!("Bearer {}", e.key))
            .json(&json!({"model": slug, "messages": msgs})).send().await.expect("POST");
        let d: Value = r.json().await.unwrap_or(Value::Null);
        assert!(d["provider"] == label && d.get("system_fingerprint").is_some(), "{slug} {d}");
        let r = e.app.client.post(e.app.url("/v1/chat/completions")).header("Authorization", format!("Bearer {}", e.key))
            .json(&json!({"model": slug, "messages": msgs, "stream": true})).send().await.expect("POST");
        let evs = events(&r.text().await.unwrap_or_default());
        assert!(!evs.is_empty() && evs.iter().filter(|x| x.get("choices").is_some()).all(|x| x["provider"] == label), "{slug} {evs:?}");
    }
}

#[tokio::test]
async fn test_models_supported_parameters_always() {
    let (_g, e) = env().await;
    let r = e.app.client.get(e.app.url("/api/v1/models")).header("Authorization", format!("Bearer {}", e.key)).send().await.expect("GET");
    let j: Value = r.json().await.unwrap_or(Value::Null);
    let d = j["data"].as_array().cloned().unwrap_or_default();
    assert!(!d.is_empty() && d.iter().all(|m| m["supported_parameters"].as_array().is_some_and(|a| !a.is_empty())));
    let by = |id: &str| -> Vec<String> {
        d.iter().find(|m| m["id"] == id).and_then(|m| m["supported_parameters"].as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    };
    let sp = by("hx/oa-model");
    for k in ["max_tokens", "temperature", "top_p", "stop", "tools", "tool_choice", "response_format", "structured_outputs", "seed"] {
        assert!(sp.iter().any(|x| x == k), "{k} fehlt in {sp:?}");
    }
    let an = by("hx/an-model");
    for k in ["top_k", "reasoning", "include_reasoning"] {
        assert!(an.iter().any(|x| x == k), "{k} fehlt in {an:?}"); // Claude 4.5: Denk-Budget bekannt
    }
}

/// Kann die günstigste Route ein angefordertes Feature nicht (hier: Web-Suche – auf der Route ohne belegte Gebühr),
/// versucht der Router die nächste Route statt sofort 400 zu melden.
#[tokio::test]
async fn test_feature_reject_tries_next_route() {
    let (_g, e) = env().await;
    // Anthropic direkt (core::fees::family: Name „anthropic…“ bzw. api.anthropic.com) – gleicher Fake wie hx-an
    let base_an = db::q1("SELECT base_url FROM providers WHERE name='hx-an'", &[]).map(|r| r.str("base_url").to_string()).expect("hx-an");
    let p_an = provider("anthropic-hx", "anthropic", &base_an, "sk-hx-test");
    let p_br = db::q1("SELECT id FROM providers WHERE name='hx-bedrock'", &[]).map(|r| r.i64("id")).expect("hx-bedrock");
    model("hx/both-model", p_br, "claude-sonnet-4-5", 2000); // günstig (1,0/2,0), kann keine Betas
    let mid = db::q1("SELECT id FROM models WHERE slug='hx/both-model'", &[]).map(|r| r.i64("id")).expect("Modell");
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,max_output,enabled) VALUES(?,?,?,?,?,?,1)",
        &[&mid, &p_an, &"claude-sonnet-4-5", &3.0f64, &15.0f64, &2000i64],
    );
    let b = json!({"model": "hx/both-model", "max_tokens": 100, "messages": [{"role": "user", "content": "suche"}],
        "tools": [{"type": "web_search_20250305", "name": "web_search"}]});
    let r = e.msgs(None, &b).send().await.expect("POST");
    let st = r.status();
    let t = r.text().await.unwrap_or_default();
    assert_eq!(st, 200, "{t}");
    let up = fake::last(&HX_AN);
    assert!(!up.path.starts_with("amazonaws.com"), "teurere Anthropic-Route bedient: {up:?}");
    assert_eq!(up.body["tools"][0]["type"], "web_search_20250305", "Web-Suche bleibt erhalten");
    // Nur die Route ohne Gebühren-Beleg → klare 400 mit Grund
    let b2 = json!({"model": "hx/br-model", "max_tokens": 100, "messages": [{"role": "user", "content": "suche"}],
        "tools": [{"type": "web_search_20250305", "name": "web_search"}]});
    let r = e.msgs(None, &b2).send().await.expect("POST");
    let st = r.status();
    let t = r.text().await.unwrap_or_default();
    assert!(st == 400 && t.contains("web_search"), "{st} {t}");
}
