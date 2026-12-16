//! End-to-End-Tests der Proxy-Pipeline (Gegenstücke zu tests/test_app.py): Formate, Streams, Cache-Abrechnung.
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;

/// Nutzer ohne Befreiung (Vorkasse): Freigabe über `payments`.
pub fn paid_user(email: &str, paid: bool) -> (i64, i64, String) {
    let (uid, kid, raw) = user_key(email);
    db::ex("UPDATE users SET exempt=0 WHERE id=?", &[&uid]);
    db::ex("DELETE FROM payments WHERE user_id=?", &[&uid]);
    if paid {
        db::ex("INSERT INTO payments(user_id,month,amount,created_at) VALUES(?,?,?,?)", &[&uid, &core::month_of(None), &1.0f64, &now()]);
    }
    (uid, kid, raw)
}

fn chat() -> Value {
    json!({"model": "anthropic/claude-sonnet-4.5", "messages": [{"role": "system", "content": "sei nett"}, {"role": "user", "content": "hi"}]})
}

fn msg() -> Value {
    json!({"model": "anthropic/claude-sonnet-4.5", "max_tokens": 100, "system": "sei nett", "messages": [{"role": "user", "content": "hi"}]})
}

fn with(mut b: Value, k: &str, v: Value) -> Value {
    b[k] = v;
    b
}

#[tokio::test]
async fn test_payment_gate_and_all_formats() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    db::set_setting("billing_mode", "prepaid");
    let (uid, _k, key) = paid_user("kumpel-fmt@example.org", false);
    // nicht freigegeben → 402 in beiden Formaten
    let r = post_json(&app, "/v1/chat/completions", &key, &chat()).await;
    assert_eq!(r.status(), 402);
    let j: Value = r.json().await.unwrap();
    assert!(j["error"]["message"].as_str().unwrap().contains("noch nicht freigegeben"));
    let r = post_an(&app, "/v1/messages", &key, &msg()).await;
    assert_eq!(r.status(), 402);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["type"], "error");
    assert_eq!(j["error"]["type"], "billing_error");
    assert_eq!(post_json(&app, "/v1/chat/completions", "sk-lr-falsch", &chat()).await.status(), 401);

    // Admin gibt frei
    db::ex("INSERT INTO payments(user_id,month,amount,created_at) VALUES(?,?,?,?)", &[&uid, &core::month_of(None), &1.0f64, &now()]);
    assert!(core::is_paid(uid, &core::month_of(None)));

    // 1) OpenAI rein → Anthropic raus (günstigste Route = anthropic $3)
    SEEN.lock().clear();
    let r = post_json(&app, "/v1/chat/completions", &key, &chat()).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["choices"][0]["message"]["content"], "ok-an");
    assert_eq!(j["model"], "anthropic/claude-sonnet-4.5");
    assert_eq!(j["usage"]["prompt_tokens"], 2050);
    assert_eq!(j["usage"]["completion_tokens"], 100);
    // 2000 normal + 50 Cache-Read (Anthropic-Standard 0.1× vom Input-Preis) + 100 Output
    let want = (2000.0 * 3.0 + 50.0 * 0.3 + 100.0 * 15.0) / 1e6;
    assert!((j["usage"]["cost"].as_f64().unwrap() - want).abs() < 1e-9, "{}", j["usage"]);
    assert_eq!(j["usage"]["prompt_tokens_details"]["cached_tokens"], 50);
    assert!((j["usage"]["cost_details"]["cache_read_cost"].as_f64().unwrap() - 50.0 * 0.3 / 1e6).abs() < 1e-12);
    let up = last_seen();
    assert_eq!(up.up, "an");
    assert_eq!(up.body["system"][0]["text"], "sei nett");
    assert_eq!(up.body["model"], "claude-sonnet-4-5-20250929");
    assert_eq!(up.headers["x-api-key"], MAIN_KEY); // Haupt-Key, nicht der Kunden-Key

    // 2) Anthropic rein → Anthropic raus
    let r = post_an(&app, "/v1/messages", &key, &msg()).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["content"][0]["text"], "ok-an");
    assert_eq!(j["model"], "anthropic/claude-sonnet-4.5");

    // 3) Anthropic rein → OpenAI raus (Provider erzwingen)
    let r = post_an(&app, "/v1/messages", &key, &with(msg(), "provider", json!({"only": ["openai"]}))).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["content"][0]["text"], "ok-oa");
    let s = last_seen();
    assert_eq!(s.up, "oa");
    assert_eq!(s.body["messages"][0], json!({"role": "system", "content": "sei nett"}));
    assert!(s.body.get("provider").is_none());

    // 4) OpenAI rein → OpenAI raus mit Fallback (kaputt → openai)
    let r = post_json(&app, "/v1/chat/completions", &key, &with(chat(), "model", json!("openai/gpt-x"))).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-llmrouter-provider"], "openai");
    let fails = db::q("SELECT * FROM usage WHERE provider='kaputt'", &[]);
    assert!(!fails.is_empty() && fails.last().unwrap().i64("status") == 503);

    // Modellname-Varianten: ohne Autor, Alias/Datum, :floor
    for name in ["claude-sonnet-4.5", "claude-sonnet-4-5-20250929", "anthropic/claude-sonnet-4.5:floor", "gpt-x"] {
        let r = post_json(&app, "/v1/chat/completions", &key, &with(chat(), "model", json!(name))).await;
        assert_eq!(r.status(), 200, "{name}");
    }

    // Tools: OpenAI → Anthropic → OpenAI
    let tools = json!([{"type": "function", "function": {"name": "wetter", "parameters": {"type": "object", "properties": {"ort": {"type": "string"}}}}}]);
    let r: Value = post_json(&app, "/v1/chat/completions", &key, &with(chat(), "tools", tools.clone())).await.json().await.unwrap();
    assert_eq!(r["choices"][0]["finish_reason"], "tool_calls");
    let tc = r["choices"][0]["message"]["tool_calls"][0].clone();
    assert_eq!(tc["function"]["name"], "wetter");
    assert_eq!(serde_json::from_str::<Value>(tc["function"]["arguments"].as_str().unwrap()).unwrap(), json!({"ort": "Mainz"}));
    assert!(last_seen().body["tools"][0]["input_schema"]["properties"]["ort"].is_object());
    // Tool-Result-Rundreise
    let mut hist = chat()["messages"].as_array().unwrap().clone();
    hist.push(json!({"role": "assistant", "content": null, "tool_calls": [tc.clone()]}));
    hist.push(json!({"role": "tool", "tool_call_id": tc["id"], "content": "sonnig"}));
    let r = post_json(&app, "/v1/chat/completions", &key, &with(with(chat(), "messages", json!(hist)), "tools", tools.clone())).await;
    assert_eq!(r.status(), 200);
    let am = last_seen().body["messages"].as_array().unwrap().clone();
    let n = am.len();
    assert_eq!(am[n - 2]["role"], "assistant");
    assert_eq!(am[n - 2]["content"].as_array().unwrap().last().unwrap()["type"], "tool_use");
    assert_eq!(am[n - 1]["content"][0]["type"], "tool_result");
    assert_eq!(am[n - 1]["content"][0]["tool_use_id"], tc["id"]);
    // Anthropic-Tools → OpenAI-Provider
    let b = with(with(msg(), "provider", json!({"only": ["openai"]})), "tools", json!([{"name": "wetter", "input_schema": {"type": "object"}}]));
    let r: Value = post_an(&app, "/v1/messages", &key, &b).await.json().await.unwrap();
    assert_eq!(r["stop_reason"], "tool_use");
    assert_eq!(r["content"][0]["input"], json!({"ort": "Köln"}));

    // Reasoning → Thinking-Budget
    post_json(&app, "/v1/chat/completions", &key, &with(chat(), "reasoning", json!({"effort": "high"}))).await;
    let th = last_seen().body;
    assert_eq!(th["thinking"]["budget_tokens"], 16000);
    assert!(th["max_tokens"].as_i64().unwrap() > 16000);

    // Embeddings
    let r = post_json(&app, "/v1/embeddings", &key, &json!({"model": "openai/text-embedding-3-small", "input": "hallo"})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["data"][0]["embedding"], json!([0.1, 0.2]));
    db::set_setting("billing_mode", "postpaid");
    drop(sc);
}
