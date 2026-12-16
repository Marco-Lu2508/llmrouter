//! Dialekte (W1): Port der Python-Tests für kiro, bedrock und autocache aus tests/test_app.py plus
//! `vectors_match_python`: Vergleich mit den Python-Ausgaben aus tests/fixtures/dialect_vectors.json
//! (erzeugt von tests/fixtures/gen_dialect_vectors.py).
mod common;
#[path = "dialects/util.rs"]
mod util;
#[path = "dialects/vec_kiro.rs"]
mod vec_kiro;
#[path = "dialects/vec_other.rs"]
mod vec_other;

use llmrouter::autocache;
use llmrouter::bedrock;
use llmrouter::kiro::{self as K, stream::HVal};
use serde_json::{Value, json};

fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

// --- test_kiro_eventstream_and_request_builder ----------------------------------------------------------------------

#[test]
fn test_kiro_eventstream_and_request_builder() {
    let mut raw = K::encode_event("assistantResponseEvent", &json!({"content": "hi"}), "event");
    raw.extend(K::encode_event("meteringEvent", &json!({"usage": 0.3}), "event"));

    // Inkrementell in zwei Teilen einlesen
    let mut es = K::EventStream::new();
    let mut got = es.feed(&raw[..5]).expect("feed a");
    got.extend(es.feed(&raw[5..]).expect("feed b"));
    let types: Vec<String> = got
        .iter()
        .map(|(h, _)| match h.iter().find(|(k, _)| k == ":event-type").map(|(_, v)| v) {
            Some(HVal::Str(s)) => s.clone(),
            _ => String::new(),
        })
        .collect();
    assert_eq!(types, ["assistantResponseEvent", "meteringEvent"]);

    // Prüfsumme muss greifen (letztes Byte kaputt)
    let mut broken = raw.clone();
    let last = broken.len() - 1;
    broken[last] = b'x';
    assert!(K::EventStream::new().feed(&broken).is_err(), "Prüfsumme muss greifen");

    let out = K::collect(&raw, "kiro/x", Some(1000), true, 0).expect("collect");
    assert_eq!(out["choices"][0]["message"]["content"], "hi");
    assert_eq!(out["usage"]["estimated_cost"], json!(round8(0.3 * K::CREDIT_USD)));
    assert!(out["usage"].get("kiro_credits").is_none());
    let priv_out = K::collect(&raw, "kiro/x", Some(1000), false, 0).expect("collect privat");
    assert_eq!(priv_out["usage"]["kiro_credits"], json!(0.3));

    // Request: System in die erste User-Nachricht, Abwechslung, Tool-Paare, Bilder nur bei Claude, Effort je Familie
    let png_bytes = [b"\x89PNG\r\n\x1a\n".as_slice(), &[b'0'; 20]].concat();
    let png = format!("data:image/png;base64,{}", b64(&png_bytes));
    let oa = json!({"messages": [
        {"role": "system", "content": "sei kurz"},
        {"role": "user", "content": [{"type": "text", "text": "a"}, {"type": "image_url", "image_url": {"url": png}}]},
        {"role": "user", "content": "b"},
        {"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "f", "arguments": "{\"x\":1}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "42"},
        {"role": "user", "content": "weiter"}],
        "max_tokens": 999999, "temperature": 0.3});
    let b = K::build_request(&oa, "claude-opus-5.5", Some(64000), Some(&json!({"effort": "max", "off": false})), None, None);
    let st = &b["conversationState"];
    let h0 = &st["history"][0]["userInputMessage"];
    let c0 = h0["content"].as_str().unwrap_or_default();
    assert!(c0.starts_with("sei kurz"), "{c0}");
    assert!(c0.replace("\n\n", "\n").contains("a\nb"), "{c0}");
    assert_eq!(h0["images"][0]["format"], "png");
    assert_eq!(st["history"][1]["assistantResponseMessage"]["toolUses"][0]["input"], json!({"x": 1}));
    let cur = &st["currentMessage"]["userInputMessage"];
    assert_eq!(cur["userInputMessageContext"]["toolResults"][0]["toolUseId"], "c1");
    assert!(cur["content"].as_str().unwrap_or_default().contains("weiter"));
    assert_eq!(cur["userInputMessageContext"]["tools"][0]["toolSpecification"]["name"], "f");
    assert_eq!(b["inferenceConfig"], json!({"maxTokens": 64000}));
    assert_eq!(b["additionalModelRequestFields"]["output_config"], json!({"effort": "max"}));

    let b2 = K::build_request(&oa, "qwen3-coder-next", None, None, None, None);
    assert!(b2["conversationState"]["history"][0]["userInputMessage"].get("images").is_none());
    assert_eq!(b2["inferenceConfig"]["temperature"], json!(0.3));
    assert!(b2.get("additionalModelRequestFields").is_none());

    let b3 = K::build_request(&oa, "gpt-5.6-sol", None, Some(&json!({"effort": "minimal"})), None, None);
    assert_eq!(b3["additionalModelRequestFields"], json!({"reasoning": {"effort": "low"}}));
    assert_eq!(K::levels("claude-opus-5.5").expect("levels")["levels"].as_array().and_then(|a| a.last()), Some(&json!("max")));
    assert!(K::levels("qwen3-coder-next").is_none());
}

fn round8(x: f64) -> f64 {
    (x * 1e8).round() / 1e8
}

// --- test_autocache_claude ------------------------------------------------------------------------------------------

#[test]
fn test_autocache_claude() {
    let mut p = json!({"system": "Du bist Hermes.", "messages": [
        {"role": "user", "content": "a"},
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "x", "signature": "s"},
            {"type": "tool_use", "id": "t1", "name": "f", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]},
        {"role": "assistant", "content": [{"type": "text", "text": "fertig"}]},
        {"role": "user", "content": "weiter"}]});
    assert_eq!(autocache::an(&mut p), 4);
    assert_eq!(p["system"][0]["cache_control"], json!({"type": "ephemeral"}));
    assert!(p["messages"][4]["content"][0].get("cache_control").is_some());
    assert!(p["messages"][2]["content"][0].get("cache_control").is_some());
    assert!(p["messages"][1]["content"][0].get("cache_control").is_none()); // nie auf Denkblöcken
    assert!(!p["messages"][0].to_string().contains("cache_control"));
    assert!(!p["messages"][1].to_string().contains("cache_control") || p["messages"][1]["content"][1].get("cache_control").is_some());

    let mut q = json!({"system": [{"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
        "messages": [{"role": "user", "content": "x"}]});
    assert_eq!(autocache::an(&mut q), 0);
    assert_eq!(q["messages"][0]["content"], "x");

    let mut o = json!({"messages": [
        {"role": "system", "content": "S"}, {"role": "user", "content": "u1"}, {"role": "assistant", "content": "a"},
        {"role": "tool", "tool_call_id": "1", "content": "r"},
        {"role": "user", "content": [{"type": "text", "text": "u2"}]}]});
    assert_eq!(autocache::oa(&mut o), 3);
    assert!(o["messages"][0]["content"][0].get("cache_control").is_some());
    assert!(o["messages"][1]["content"][0].get("cache_control").is_some());
    assert_eq!(o["messages"][3]["content"], "r");
    assert_eq!(o["messages"][2]["content"], "a");
}

// --- test_bedrock_provider_routes_and_prices (reine Teile; Routing/Proxy ist W3) --------------------------------------

#[test]
fn test_bedrock_provider_routes_and_prices() {
    // Helfer: ein Preis-Angebot (ein SKU) mit einer Dimension
    fn offer(unit: &str, usd: &str) -> Value {
        json!({"t": {"priceDimensions": {"x": {"unit": unit, "pricePerUnit": {"USD": usd}}}}})
    }
    fn attr(model: &str, ut: &str) -> Value {
        json!({"attributes": {"model": model, "usagetype": ut}})
    }
    let products = json!({
        "a": attr("Claude Sonnet 5.5", "EUC1-MP:EUC1_input_tokens_standard-Units"),
        "b": attr("Claude Sonnet 5.5", "EUC1-MP:EUC1_input_tokens_global_standard-Units"),
        "c": attr("Claude Sonnet 5.5", "EUC1-MP:EUC1_output_tokens_standard-Units"),
        "d": attr("gpt-oss-120b", "EUC1-gpt-oss-120b-input-tokens"),
        "e": attr("gpt-oss-120b", "EUC1-gpt-oss-120b-input-tokens-flex"),
        "f": attr("gpt-oss-120b", "EUC1-gpt-oss-120b-output-tokens"),
    });
    let ondemand = json!({
        "a": offer("1M tokens", "2.2"),
        "b": offer("1M tokens", "2.0"),
        "c": offer("1M tokens", "11"),
        "d": offer("1K tokens", "0.0002"),
        "e": offer("1K tokens", "0.0001"),
        "f": offer("1K tokens", "0.00079"),
    });
    let doc = json!({"products": products, "terms": {"OnDemand": ondemand}});
    let t = bedrock::parse_price_file(&doc);
    assert_eq!(t["Claude Sonnet 5.5"].get("input"), Some(2.2));
    assert!((t["gpt-oss-120b"].get("input").unwrap_or(0.0) - 0.2).abs() < 1e-9);
    let (key, _) = bedrock::price_for(&t, "gpt-oss-120b", "openai.gpt-oss-120b-1:0").expect("price");
    assert_eq!(key, "gpt-oss-120b");
    assert_eq!(bedrock::region_of("https://bedrock-runtime.eu-central-1.amazonaws.com"), "eu-central-1");
    assert_eq!(bedrock::region_of("https://example.com"), "eu-central-1");
    assert!(bedrock::is_bedrock("https://bedrock-runtime.eu-central-1.amazonaws.com/x"));
}

// --- Ergänzung: kiro-Host-Regex und Header ---------------------------------------------------------------------------

#[test]
fn kiro_host_and_headers() {
    assert!(K::is_kiro("https://q.eu-central-1.amazonaws.com/"));
    assert!(!K::is_kiro("https://evil.example.com"));
    let h = K::headers(Some("ksk_x"), None, "application/json");
    assert!(h.iter().any(|(k, v)| *k == "authorization" && v == "Bearer ksk_x"));
    assert!(!h.iter().any(|(k, _)| *k == "x-amz-target"));
    let _ = Value::Null;
}

// --- Vergleichsvektoren gegen Python ----------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vectors_match_python() {
    common::init_env();
    let vec = util::load();
    let mut d = util::Diffs::default();
    vec_kiro::build(&vec, &mut d);
    vec_kiro::headers_misc(&vec, &mut d);
    vec_kiro::eventstream(&vec, &mut d);
    vec_kiro::answer(&vec, &mut d).await;
    vec_other::autocache_vecs(&vec, &mut d);
    vec_other::bedrock_pure(&vec, &mut d);
    vec_other::bedrock_net(&vec, &mut d).await;
    vec_other::kiro_net(&vec, &mut d).await;
    vec_other::bedrock_sync(&vec, &mut d).await;
    d.done();
}
