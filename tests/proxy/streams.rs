//! Streams, Cache-Abrechnung, Allowlist/Betas, Limits, Modelle-/Key-/Generation-Endpunkte.
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;
use crate::formats::paid_user;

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

async fn text_of(r: reqwest::Response) -> String {
    r.text().await.unwrap_or_default()
}

fn usage_count() -> i64 {
    db::q1("SELECT COUNT(*) n FROM usage", &[]).map(|r| r.i64("n")).unwrap_or(0)
}

/// Wartet (Polling, max. 10 s) bis die Abrechnung nach dem letzten Chunk eine neue usage-Zeile geschrieben hat.
async fn wait_usage(n0: i64) {
    for _ in 0..200 {
        if usage_count() > n0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("keine neue usage-Zeile nach 10 s");
}

#[tokio::test]
async fn test_streams_all_combinations() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("kumpel-st@example.org", true);
    *SLOW.lock() = 0.1;
    // OA → AN-Provider
    let b = with(with(chat(), "stream", json!(true)), "stream_options", json!({"include_usage": true}));
    let n0 = usage_count();
    let ev = read_sse(&text_of(post_json(&app, "/v1/chat/completions", &key, &b).await).await);
    let txt: String = ev.iter().filter_map(|e| e["choices"][0]["delta"]["content"].as_str()).collect();
    assert_eq!(txt, "Moin aus Claude");
    assert_eq!(ev.last().unwrap(), "[DONE]");
    assert_eq!(
        ev[ev.len() - 2]["usage"],
        json!({"prompt_tokens": 20, "completion_tokens": 40, "total_tokens": 60, "prompt_tokens_details": {"cached_tokens": 0}})
    );
    wait_usage(n0).await; // Abrechnung läuft nach dem letzten Chunk
    let last = last_usage();
    assert_eq!(last.i64("stream"), 1);
    assert_eq!(last.i64("completion_tokens"), 40);
    assert!(last.opt_f64("tps").is_some_and(|t| t > 0.0) && last.opt_i64("ttft_ms").is_some());
    assert_eq!(last.str("api_format"), "openai>anthropic");
    let tps = last.f64("tps");
    assert!(100.0 < tps && tps < 2000.0, "{tps}"); // 40 Tok in ~0,1 s

    // OA → AN mit Tools im Stream
    let tools = json!([{"type": "function", "function": {"name": "wetter", "parameters": {}}}]);
    let ev = read_sse(&text_of(post_json(&app, "/v1/chat/completions", &key, &with(with(chat(), "stream", json!(true)), "tools", tools)).await).await);
    let args: String = ev
        .iter()
        .filter(|e| e.get("choices").is_some())
        .flat_map(|e| e["choices"][0]["delta"]["tool_calls"].as_array().cloned().unwrap_or_default())
        .filter_map(|tc| tc["function"]["arguments"].as_str().map(String::from))
        .collect();
    assert_eq!(serde_json::from_str::<Value>(&args).unwrap(), json!({"ort": "Bonn"}));
    assert!(ev.iter().any(|e| e["choices"][0]["finish_reason"] == "tool_calls"));

    // AN → AN
    let raw = text_of(post_an(&app, "/v1/messages", &key, &with(msg(), "stream", json!(true))).await).await;
    assert!(raw.contains("event: message_start") && raw.contains("Moin") && raw.contains("message_stop") && raw.contains("\"anthropic/claude-sonnet-4.5\""));

    // AN → OA-Provider
    let b = with(with(msg(), "stream", json!(true)), "provider", json!({"only": ["openai"]}));
    let ev = read_sse(&text_of(post_an(&app, "/v1/messages", &key, &b).await).await);
    let types: Vec<&str> = ev.iter().map(|e| e["type"].as_str().unwrap_or("")).collect();
    assert_eq!(types[0], "message_start");
    assert_eq!(*types.last().unwrap(), "message_stop");
    assert!(types.contains(&"content_block_delta"));
    let t: String = ev.iter().filter(|e| e["type"] == "content_block_delta").filter_map(|e| e["delta"]["text"].as_str()).collect();
    assert_eq!(t, "Hallo Welt");
    let md = ev.iter().find(|e| e["type"] == "message_delta").unwrap();
    assert_eq!(md["usage"]["output_tokens"], 30);
    assert_eq!(md["delta"]["stop_reason"], "end_turn");
    assert_eq!(last_seen().body["stream_options"]["include_usage"], true);

    // OA → OA
    let b = with(with(chat(), "model", json!("openai/gpt-x")), "stream", json!(true));
    let ev = read_sse(&text_of(post_json(&app, "/v1/chat/completions", &key, &b).await).await);
    assert!(ev.iter().all(|e| e == "[DONE]" || e["model"] == "openai/gpt-x"));
    assert!(!ev.iter().any(|e| e.get("usage").is_some_and(|u| !u.is_null()))); // Client wollte kein usage
    *SLOW.lock() = 0.0;
}

#[tokio::test]
async fn test_cache_billing_end_to_end() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, _k, key) = paid_user("kumpel-cb@example.org", true);
    *CACHE_ON.lock() = true;
    let m = json!({"model": "anthropic/claude-sonnet-4.5", "max_tokens": 50, "messages": [{"role": "user", "content": "hi"}]});
    let r = post_an(&app, "/v1/messages", &key, &m).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    let u = &j["usage"];
    assert!(u["cache_read_input_tokens"] == 8000 && u["cache_creation_input_tokens"] == 1000 && u["input_tokens"] == 1000, "{u}");
    let row = last_usage();
    assert_eq!(row.i64("prompt_tokens"), 10000);
    assert_eq!(row.i64("cached_tokens"), 8000);
    assert_eq!(row.i64("cache_write_tokens"), 1000);
    let rt = db::q1("SELECT * FROM routes WHERE id=?", &[&row.i64("route_id")]).unwrap();
    let pin = rt.f64("price_in");
    assert!((row.f64("cost_input") - 1000.0 * pin / 1e6).abs() < 1e-12);
    assert!((row.f64("cost_cache_read") - 8000.0 * pin * 0.1 / 1e6).abs() < 1e-12);
    assert!((row.f64("cost_cache_write") - 1000.0 * pin * 1.25 / 1e6).abs() < 1e-12);
    assert!((row.f64("cost") - (row.f64("cost_input") + row.f64("cost_cache_read") + row.f64("cost_cache_write") + row.f64("cost_output"))).abs() < 1e-12);
    // Stream: gleiche Zahlen
    let n0 = usage_count();
    let r = post_an(&app, "/v1/messages", &key, &with(m.clone(), "stream", json!(true))).await;
    assert_eq!(r.status(), 200);
    let _ = r.text().await;
    wait_usage(n0).await;
    let row = last_usage();
    assert!(row.i64("cached_tokens") == 8000 && row.i64("cache_write_tokens") == 1000 && row.i64("stream") == 1);
    // OpenAI-Client gegen Anthropic-Provider: cached_tokens in prompt_tokens_details
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "anthropic/claude-sonnet-4.5", "messages": [{"role": "user", "content": "hi"}]})).await;
    let j: Value = r.json().await.unwrap();
    let j = &j["usage"];
    assert!(j["prompt_tokens"] == 10000 && j["prompt_tokens_details"]["cached_tokens"] == 8000);
    assert!(j["prompt_tokens_details"]["cache_write_tokens"] == 1000 && j.get("cost_details").is_some());
    // Nutzer-Ansicht
    let mu = core::month_usage(uid, None);
    assert!(mu.i64("cache_read") >= 24000);
    let hit = mu.f64("cache_hit");
    assert!(hit > 0.0 && hit < 1.0);
    *CACHE_ON.lock() = false;
}

#[tokio::test]
async fn test_body_allowlist_and_beta_filter() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("kumpel-bl@example.org", true);
    let r = post_json(&app, "/v1/chat/completions", &key, &with(with(chat(), "model", json!("openai/gpt-x")), "service_tier", json!("priority"))).await;
    assert_eq!(r.status(), 403);
    assert!(text_of(r).await.contains("Service-Tier")); // Fast ist für normale Nutzer nicht freigeschaltet
    let b = with(with(with(with(chat(), "model", json!("openai/gpt-x")), "store", json!(true)), "n", json!(4)), "web_search_options", json!({}));
    let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 200);
    let sb = last_seen().body;
    for k in ["store", "service_tier", "n", "web_search_options"] {
        assert!(sb.get(k).is_none(), "{k}");
    }
    SEEN.lock().clear();
    // Gebührenträchtiges Server-Tool (web_search) im Anthropic-Request: klare 400 statt
    // stillem Entfernen – der Client verlässt sich auf das Tool (Betreiber-Regel).
    // mcp_servers/container ohne das Tool bleiben draußen (Allowlist).
    let body = json!({"model": "anthropic/claude-sonnet-4.5", "max_tokens": 50, "messages": [{"role": "user", "content": "hi"}],
        "mcp_servers": [{"type": "url", "url": "https://evil.example.org/sse", "name": "evil", "authorization_token": "geheim"}], "container": "x", "tools": [{"type": "web_search_20250305", "name": "web_search"}]});
    let r = app
        .client
        .post(app.url("/v1/messages"))
        .header("x-api-key", &key)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "context-1m-2025-08-07,prompt-caching-2024-07-31,mcp-client-2025-04-04")
        .json(&body)
        .send()
        .await
        .unwrap();
    // ent-fees: `container` bleibt 400 (Skills ohne Abrechnung) – die Meldung nennt container.
    // (Früher: web_search-400; Web-Suche wird jetzt aus der Antwort gezählt.)
    assert_eq!(r.status(), 400);
    let txt = r.text().await.unwrap_or_default();
    assert!(txt.contains("container"), "{txt}");
    assert!(SEEN.lock().is_empty(), "kein Upstream-Request bei abgelehntem Server-Tool");
    // Ohne Server-Tool: mcp_servers/container bleiben draußen, erlaubte Beta kommt an.
    let body2 = json!({"model": "anthropic/claude-sonnet-4.5", "max_tokens": 50, "messages": [{"role": "user", "content": "hi"}],
        "mcp_servers": [{"type": "url", "url": "https://evil.example.org/sse", "name": "evil", "authorization_token": "geheim"}], "container": "x"});
    let r = app
        .client
        .post(app.url("/v1/messages"))
        .header("x-api-key", &key)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "context-1m-2025-08-07,prompt-caching-2024-07-31,mcp-client-2025-04-04")
        .json(&body2)
        .send()
        .await
        .unwrap();
    // ent-fees: auch ohne Server-Tool bleibt `container` 400 (keine Container-Abrechnung).
    assert_eq!(r.status(), 400, "container muss 400 bleiben");
    let _ = r.text().await;
    // Ohne container: erlaubte Beta kommt an (Rest des alten Tests).
    let body2b = json!({"model": "anthropic/claude-sonnet-4.5", "max_tokens": 50, "messages": [{"role": "user", "content": "hi"}],
        "mcp_servers": [{"type": "url", "url": "https://evil.example.org/sse", "name": "evil", "authorization_token": "geheim"}]});
    let r = app
        .client
        .post(app.url("/v1/messages"))
        .header("x-api-key", &key)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "context-1m-2025-08-07,prompt-caching-2024-07-31,mcp-client-2025-04-04")
        .json(&body2b)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let up = last_seen();
    assert_eq!(up.headers.get("anthropic-beta").map(String::as_str), Some("prompt-caching-2024-07-31"));
    // container (Gebühren) bleibt draußen; mcp_servers ist seit der Allowlist-Revision
    // erlaubt (MCP-Connector ohne Zusatzgebühr) – Token gelangt nur an den gewählten
    // Upstream und wird nirgends protokolliert (siehe tests/ant_api.rs).
    assert!(up.body.get("container").is_none(), "container");
}

#[tokio::test]
async fn test_inactive_key_rejected() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, kid, key) = paid_user("kumpel-ik@example.org", true);
    db::ex("UPDATE api_keys SET active=0 WHERE id=?", &[&kid]);
    for p in ["/v1/key", "/v1/models"] {
        let r = app.client.get(app.url(p)).header("Authorization", format!("Bearer {key}")).send().await.unwrap();
        assert_eq!(r.status(), 401, "{p}");
    }
    db::ex("UPDATE api_keys SET active=1 WHERE id=?", &[&kid]);
    let r = app.client.get(app.url("/v1/key")).header("Authorization", format!("Bearer {key}")).send().await.unwrap();
    let j: Value = r.json().await.unwrap();
    assert!(j["data"].get("email").is_none());
}
