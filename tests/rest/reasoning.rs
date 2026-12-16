//! Reasoning-Stufen (tests/test_app.py).
use llmrouter::core::Route;
use llmrouter::proxy::upstream::build_upstream as bu;
use llmrouter::reasoning as rz;
use serde_json::{Value, json};

use crate::fix::serial_sync;

/// Python `_route(ptype, up, caps)`.
pub fn rt(ptype: &str, up: &str, caps: Option<&str>) -> Route {
    Route {
        base_url: "https://x".into(),
        upstream_model: up.into(),
        max_output: Some(8192),
        ptype: ptype.into(),
        stream_usage: Some(1),
        reasoning_caps: caps.map(String::from),
        ..Route::default()
    }
}

/// Python `_oroute(base, up, info)`.
pub fn orr(base: &str, up: &str, info: Option<Value>) -> Route {
    let mut r = rt("openai", up, None);
    r.base_url = base.into();
    r.reasoning_info = info.map(|i| i.to_string());
    r
}

pub fn build(body: Value, r: &Route) -> Value {
    bu("openai", &body, r, "chat", None).expect("build_upstream").1
}

pub fn chat(extra: Value) -> Value {
    let mut b = json!({"messages": [{"role": "user", "content": "x"}]});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        b[k] = v;
    }
    b
}

#[test]
fn test_reasoning_levels_public() {
    let _g = serial_sync();
    let mi = orr("https://api.xiaomimimo.com/v1", "mimo-v2.6-pro", Some(json!({"supported": true, "mandatory": false})));
    let lv = rz::levels(Some(&mi)).expect("levels");
    assert!(lv["levels"] == json!(["low", "medium", "high"]) && lv["can_off"] == json!(true), "{lv}");
    assert_eq!(rz::public(Some(&mi)).expect("public")["supported_efforts"], json!(["high", "medium", "low", "none"]));
    let g = orr("https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3.8-flash",
        Some(json!({"supported": true, "mandatory": true, "supported_efforts": ["high", "medium", "low"], "default_effort": "medium"})));
    let lv = rz::levels(Some(&g)).expect("levels");
    assert!(lv["levels"] == json!(["low", "medium", "high"]) && lv["can_off"] == json!(false) && lv["default"] == json!("medium"), "{lv}");
    assert_eq!(rz::public(Some(&g)), Some(json!({"mandatory": true, "supported_efforts": ["high", "medium", "low"], "default_effort": "medium"})));
    assert!(rz::levels(Some(&orr("https://api.openai.com/v1", "gpt-4.1", Some(json!({"supported": false}))))).is_none());
    let caps = json!({"enabled": false, "adaptive": true, "disabled": false, "efforts": ["low", "medium", "high", "xhigh", "max"]}).to_string();
    let lv = rz::levels(Some(&rt("anthropic", "claude-opus-5-5", Some(&caps)))).expect("levels");
    assert!(lv["levels"].as_array().and_then(|a| a.last()) == Some(&json!("max")) && lv["always"] == json!(true), "{lv}");
}

#[test]
fn test_reasoning_parse_allowed() {
    let _g = serial_sync();
    let t = "Unsupported value: 'reasoning_effort' does not support 'x' with this model. Supported values are: 'low', 'medium', 'high', and 'xhigh'.";
    let s = |v: &[&str]| Some(v.iter().map(|x| x.to_string()).collect::<Vec<_>>());
    assert_eq!(rz::sync::parse_allowed(t), s(&["low", "medium", "high", "xhigh"]));
    assert_eq!(rz::sync::parse_allowed("reasoning_effort must be one of 'none', 'low', 'medium' or 'high'."), s(&["none", "low", "medium", "high"]));
    assert_eq!(rz::sync::parse_allowed("Unrecognized request argument supplied: reasoning_effort"), s(&[]));
    assert_eq!(rz::sync::parse_allowed("Invalid 'messages': empty array"), None);
    // Live-Werte schlagen den Katalog: gpt-6-astra kann laut API kein max
    let r = orr("https://api.openai.com/v1", "gpt-6-astra", Some(json!({"supported": true, "supported_efforts": ["max", "xhigh", "high"], "api_efforts": ["low", "medium", "high", "xhigh"]})));
    let p = build(chat(json!({"reasoning_effort": "max"})), &r);
    assert_eq!(p["reasoning_effort"], "xhigh");
}

#[test]
fn test_deepinfra_caps_per_model() {
    let _g = serial_sync();
    let base = "https://api.deepinfra.com/v1/openai";
    let mut r = orr(base, "zai-org/GLM-5.2", Some(json!({"supported": true})));
    r.reasoning_caps = Some(json!({"effort": false, "reasoning": true}).to_string());
    let p = build(chat(json!({"reasoning_effort": "high"})), &r);
    assert!(p.get("reasoning_effort").is_none() && rz::levels(Some(&r)).is_none()); // Modell kann keine Stufen → nichts senden
    let mut r2 = orr(base, "openai/gpt-oss-120b", Some(json!({"supported": true})));
    r2.reasoning_caps = Some(json!({"effort": true, "reasoning": true}).to_string());
    let p = build(chat(json!({"reasoning_effort": "max"})), &r2);
    assert_eq!(p["reasoning_effort"], "high");
}

#[test]
fn test_qwen_reasoning_levels() {
    let _g = serial_sync();
    let tp = "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1";
    let hist = || json!([{"role": "user", "content": "x"}]);
    let up = |model: &str, body: Value, h: Value| -> Value {
        let mut b = json!({"messages": h});
        for (k, v) in body.as_object().cloned().unwrap_or_default() {
            b[k] = v;
        }
        build(b, &orr(tp, model, Some(json!({"supported": true}))))
    };
    let p = up("qwen3.8-max", json!({"reasoning_effort": "high"}), hist());
    assert!(p["enable_thinking"] == json!(true) && p["reasoning_effort"] == "medium", "{p}"); // nie teurer
    assert_eq!(up("qwen3.8-max", json!({"reasoning": {"effort": "max"}}), hist())["reasoning_effort"], "xhigh");
    assert_eq!(up("qwen4-max", json!({"reasoning_effort": "medium"}), hist())["reasoning_effort"], "low");
    let p = up("glm-5.3", json!({"reasoning_effort": "none"}), hist());
    assert!(p.get("enable_thinking").is_none() && p["reasoning_effort"] == "low", "{p}"); // GLM-5.3 lässt sich nicht abschalten
    let p = up("deepseek-v4-pro", json!({"reasoning_effort": "none"}), hist());
    assert!(p["enable_thinking"] == json!(false) && p.get("reasoning_effort").is_none(), "{p}");
    assert_eq!(up("deepseek-v4-pro", json!({"reasoning_effort": "low"}), hist())["reasoning_effort"], "high"); // kleinste echte Stufe
    assert_eq!(up("deepseek-v4.1-flash", json!({"reasoning_effort": "xhigh"}), hist())["reasoning_effort"], "high");
    let h = json!([{"role": "user", "content": "x"}, {"role": "assistant", "content": "a", "reasoning": "denk"}, {"role": "user", "content": "b"}]);
    let p = up("qwen3.8-max", json!({}), h);
    assert_eq!(p["messages"][1].get("reasoning_content"), Some(&json!("denk"))); // preserve_thinking: Denkspur zurück
    let lv = rz::levels(Some(&orr(tp, "glm-5.3", Some(json!({"supported": true}))))).expect("levels");
    assert!(lv["levels"] == json!(["low", "high", "max"]) && lv["can_off"] == json!(false), "{lv}");
}
