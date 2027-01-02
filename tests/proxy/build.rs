//! `build_upstream` je Anbieter-Dialekt (Reasoning, Tiers, Bedrock, Responses-Weg) und reine Proxy-Funktionen
//! (Gegenstücke zu den funktionalen Proxy-Tests in tests/test_app.py, gleiche Namen).
use llmrouter::core::Route;
use llmrouter::proxy::upstream::{build_upstream as bu, via_responses};
use llmrouter::proxy::{self, billing, tools};
use serde_json::{Value, json};

use crate::fix::serial_sync;

fn msgs() -> Value {
    json!([{"role": "user", "content": "hi"}])
}

/// Python `_route(ptype, up, caps)`.
fn rt(ptype: &str, up: &str, caps: Option<&str>) -> Route {
    Route {
        base_url: "https://x".into(),
        upstream_model: up.into(),
        max_output: Some(8192),
        ptype: ptype.into(),
        token_field: None,
        stream_usage: Some(1),
        reasoning_caps: caps.map(String::from),
        ..Route::default()
    }
}

/// Python `_oroute(base, up, info)`.
fn orr(base: &str, up: &str, info: Option<Value>) -> Route {
    let mut r = rt("openai", up, None);
    r.base_url = base.into();
    r.reasoning_info = info.map(|i| i.to_string());
    r
}

fn p_of(in_fmt: &str, body: Value, r: &Route) -> Value {
    bu(in_fmt, &body, r, "chat", None).expect("build_upstream").1
}

fn oa(extra: Value, r: &Route) -> Value {
    let mut b = json!({"messages": msgs()});
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        b[k] = v;
    }
    p_of("openai", b, r)
}

#[test]
fn test_reasoning_anthropic_modern_uses_adaptive() {
    let _g = serial_sync();
    for up in ["claude-haiku-5-5", "claude-opus-5-5", "claude-opus-4-7", "claude-fable-5-2"] {
        let r = rt("anthropic", up, None);
        let p = oa(json!({"reasoning": {"effort": "high"}}), &r);
        assert!(p["thinking"]["type"] == "adaptive" && p["output_config"] == json!({"effort": "high"}), "{up}: {p}");
        assert!(p["thinking"].get("budget_tokens").is_none());
        assert_eq!(oa(json!({"reasoning_effort": "max"}), &r)["output_config"]["effort"], "max");
        let p = oa(json!({"reasoning": {"max_tokens": 20000}}), &r);
        assert!(p["thinking"]["type"] == "adaptive" && p["output_config"]["effort"] == "high");
    }
    // ohne Reasoning-Wunsch: nichts setzen (Modell-Default)
    let p = oa(json!({}), &rt("anthropic", "claude-haiku-5-5", None));
    assert!(p.get("thinking").is_none() && p.get("output_config").is_none());
}

#[test]
fn test_reasoning_anthropic_legacy_and_caps() {
    let _g = serial_sync();
    let mut r45 = rt("anthropic", "claude-haiku-4-5-20251001", None);
    r45.max_output = Some(64000);
    let p = oa(json!({"reasoning": {"effort": "high"}}), &r45);
    assert_eq!(p["thinking"], json!({"type": "enabled", "budget_tokens": 16000}));
    assert!(p["max_tokens"].as_i64().unwrap() > 16000);
    // Caps aus /v1/models: Opus 5.5 kann nicht abschalten → "none" wird zu low effort statt 400
    let caps = json!({"enabled": false, "adaptive": true, "disabled": false, "efforts": ["low", "medium", "high", "xhigh", "max"]}).to_string();
    let p = oa(json!({"reasoning": {"enabled": false}}), &rt("anthropic", "claude-opus-5-5", Some(&caps)));
    assert!(p.get("thinking").is_none() && p["output_config"] == json!({"effort": "low"}), "{p}");
    // Sonnet 4.6: kein xhigh → nach unten auf high
    let caps46 = json!({"enabled": true, "adaptive": true, "disabled": true, "efforts": ["low", "medium", "high", "max"]}).to_string();
    let p = oa(json!({"reasoning_effort": "xhigh"}), &rt("anthropic", "claude-sonnet-4-6", Some(&caps46)));
    assert_eq!(p["output_config"]["effort"], "high");
}

#[test]
fn test_reasoning_native_anthropic_client_fixed() {
    let _g = serial_sync();
    let body = json!({"model": "x", "max_tokens": 32000, "messages": msgs(), "thinking": {"type": "enabled", "budget_tokens": 10000}});
    let p = p_of("anthropic", body.clone(), &rt("anthropic", "claude-haiku-5-5", None));
    assert!(p["thinking"] == json!({"type": "adaptive"}) && p["output_config"] == json!({"effort": "medium"}), "{p}");
    let mut body2 = body.clone();
    body2["thinking"] = json!({"type": "adaptive"});
    body2["output_config"] = json!({"effort": "high", "evil": 1});
    let p = p_of("anthropic", body2, &rt("anthropic", "claude-sonnet-4-5-20250929", None));
    assert!(p["thinking"]["type"] == "enabled" && p.get("output_config").is_none()); // alte Modelle kennen effort nicht
    let mut b3 = body;
    b3["thinking"] = json!({"type": "disabled"});
    let caps = json!({"enabled": false, "adaptive": true, "disabled": false, "efforts": ["low", "high"]}).to_string();
    let p = p_of("anthropic", b3, &rt("anthropic", "claude-opus-5-5", Some(&caps)));
    assert!(p.get("thinking").is_none());
}

#[test]
fn test_reasoning_openai_compatible() {
    let _g = serial_sync();
    let (oa_url, gg) = ("https://api.openai.com/v1", "https://generativelanguage.googleapis.com/v1beta/openai");
    let g38 = json!({"supported": true, "mandatory": true, "supported_efforts": ["high", "medium", "low"], "default_effort": "medium"});
    let p = oa(json!({"reasoning": {"effort": "max"}}), &orr(gg, "gemini-3.8-flash", Some(g38.clone())));
    assert!(p["reasoning_effort"] == "high" && p.get("reasoning").is_none()); // max → höchste erlaubte, nie mehr
    let p = oa(json!({"reasoning": {"enabled": false}}), &orr(gg, "gemini-3.8-flash", Some(g38)));
    assert_eq!(p["reasoning_effort"], "low"); // nicht abschaltbar → niedrigste
    let g5 = json!({"supported": true, "mandatory": true, "supported_efforts": ["high", "medium", "low", "minimal"]});
    let p = oa(json!({"reasoning": {"enabled": false}}), &orr(oa_url, "gpt-5", Some(g5)));
    assert_eq!(p["reasoning_effort"], "minimal");
    let g6 = json!({"supported": true, "mandatory": false, "supported_efforts": ["max", "xhigh", "high", "medium", "low", "none"]});
    assert_eq!(oa(json!({"reasoning_effort": "max"}), &orr(oa_url, "gpt-6-sol", Some(g6.clone())))["reasoning_effort"], "max");
    assert_eq!(oa(json!({"reasoning": {"enabled": false}}), &orr(oa_url, "gpt-6-sol", Some(g6.clone())))["reasoning_effort"], "none");
    // Nicht-Reasoning-Modell: nichts schicken (sonst 400)
    let p = oa(json!({"reasoning_effort": "high"}), &orr(oa_url, "gpt-4.1", Some(json!({"supported": false}))));
    assert!(p.get("reasoning_effort").is_none());
    let b = json!({"max_tokens": 100, "messages": msgs(), "thinking": {"type": "adaptive"}, "output_config": {"effort": "low"}});
    let p = p_of("anthropic", b, &orr(oa_url, "gpt-6-sol", Some(g6)));
    assert_eq!(p["reasoning_effort"], "low");
}

#[test]
fn test_reasoning_provider_dialects() {
    let _g = serial_sync();
    let m = json!([{"role": "user", "content": "hi"}, {"role": "assistant", "content": "a", "reasoning": "dachte nach"}, {"role": "user", "content": "b"}]);
    let (ds, mi, me) = ("https://api.deepseek.com/v1", "https://api.xiaomimimo.com/v1", "https://api.meta.ai/v1");
    let go = |extra: Value, r: &Route| {
        let mut b = json!({"messages": m});
        for (k, v) in extra.as_object().cloned().unwrap_or_default() {
            b[k] = v;
        }
        p_of("openai", b, r)
    };
    // DeepSeek: thinking-Schalter + reasoning_effort (low/high/max), Denkspur als reasoning_content zurück
    let dsi = json!({"supported": true, "supported_efforts": ["max", "high", "low", "none"]});
    let p = go(json!({"reasoning": {"effort": "medium"}}), &orr(ds, "deepseek-flash", Some(dsi.clone())));
    assert!(p["thinking"] == json!({"type": "enabled"}) && p["reasoning_effort"] == "low", "{p}");
    assert!(p["messages"][1]["reasoning_content"] == "dachte nach" && p["messages"][1].get("reasoning").is_none());
    let p = go(json!({"reasoning_effort": "none"}), &orr(ds, "deepseek-flash", Some(dsi)));
    assert!(p["thinking"] == json!({"type": "disabled"}) && p.get("reasoning_effort").is_none());
    // MiMo: thinking-Schalter + reasoning_effort none/low/medium/high
    let sup = json!({"supported": true});
    let p = go(json!({"reasoning": {"effort": "medium"}}), &orr(mi, "mimo-v2.6-pro", Some(sup.clone())));
    assert!(p["thinking"] == json!({"type": "enabled"}) && p["reasoning_effort"] == "medium");
    for (want, got) in [("max", "high"), ("xhigh", "high"), ("minimal", "low"), ("low", "low")] {
        let p = go(json!({"reasoning_effort": want}), &orr(mi, "mimo-v2.6-pro", Some(sup.clone())));
        assert_eq!(p["reasoning_effort"], got, "{want}");
    }
    let p = go(json!({"reasoning": {"enabled": false}}), &orr(mi, "mimo-v2.6-pro", Some(sup)));
    assert_eq!(p["thinking"], json!({"type": "disabled"}));
    // Meta Muse: „none“ gibt 400 → minimal; contributor ohne max → xhigh
    let mu = json!({"supported": true, "mandatory": true, "supported_efforts": ["xhigh", "high", "medium", "low", "minimal"]});
    let p = go(json!({"reasoning": {"enabled": false}}), &orr(me, "muse-spark-1.2", Some(mu.clone())));
    assert_eq!(p["reasoning_effort"], "minimal");
    let p = go(json!({"reasoning_effort": "max"}), &orr(me, "muse-spark-1.2", Some(mu)));
    assert_eq!(p["reasoning_effort"], "xhigh");
    // OpenAI: frühere Denkspur nicht mitschicken (unbekanntes Feld)
    let p = go(json!({}), &orr("https://api.openai.com/v1", "gpt-6-sol", None));
    assert!(p["messages"][1].get("reasoning").is_none() && p.get("reasoning_effort").is_none());
}

#[test]
fn test_reasoning_budget_capped_to_model_limit() {
    let _g = serial_sync();
    let mut r = rt("anthropic", "claude-haiku-4-5-20251001", None);
    r.max_output = Some(64000);
    let p = oa(json!({"reasoning_effort": "max"}), &r);
    assert!(p["max_tokens"].as_i64().unwrap() <= 64000 && p["thinking"]["budget_tokens"].as_i64() < p["max_tokens"].as_i64());
}

#[test]
fn test_tps_only_meaningful() {
    assert_eq!(billing::tps(8, Some(2.1)), None); // Mini-Antwort: Latenz-Rauschen
    assert_eq!(billing::tps(500, Some(0.1)), None); // zu kurz gemessen
    assert_eq!(billing::tps(500, Some(2.0)), Some(250.0));
}

#[test]
fn test_new_provider_dialects() {
    let _g = serial_sync();
    let up = |base: &str, model: &str, body: Value, info: Option<Value>| oa(body, &orr(base, model, Some(info.unwrap_or(json!({"supported": true})))));
    let p = up("https://api.z.ai/api/paas/v4", "glm-5.2", json!({"reasoning": {"enabled": false}}), None);
    assert!(p["thinking"] == json!({"type": "disabled"}) && p.get("reasoning_effort").is_none());
    let p = up("https://api.z.ai/api/paas/v4", "glm-5.3", json!({"reasoning": {"enabled": false}}), Some(json!({"supported": true, "mandatory": true})));
    assert!(p.get("thinking").is_none()); // GLM-5.3 erzwingt Denken → nichts senden statt 400
    let p = up("https://eu-central-1.maas.qwencloudapi.com/compatible-mode/v1", "qwen3.8-max", json!({"reasoning_effort": "high"}), None);
    assert!(p["enable_thinking"] == true && p["reasoning_effort"] == "medium", "{p}");
    let p = up("https://api.moonshot.ai/v1", "kimi-k3", json!({"reasoning_effort": "medium"}), None);
    assert_eq!(p["reasoning_effort"], "low"); // K3 kennt nur low/high/max
    let p = up("https://api.cohere.ai/compatibility/v1", "command-a-reasoning", json!({"reasoning_effort": "low"}), None);
    assert!(p.get("reasoning_effort").is_none() || p["reasoning_effort"] == "high" || p["reasoning_effort"] == "none");
    let p = up("https://api.x.ai/v1", "grok-4.7", json!({"reasoning_effort": "max"}), None);
    assert_eq!(p["reasoning_effort"], "xhigh");
    let p = up("https://api.ant-ling.com/v1", "ling-3.2-flash", json!({"reasoning_effort": "high"}), None);
    assert!(p.get("reasoning_effort").is_none() && p.get("thinking").is_none());
}

#[test]
fn test_deepinfra_dialect() {
    let _g = serial_sync();
    let r = orr("https://api.deepinfra.com/v1/openai", "deepseek-ai/DeepSeek-V4-Flash-0731", Some(json!({"supported": true})));
    assert_eq!(oa(json!({"reasoning_effort": "max"}), &r)["reasoning_effort"], "high");
    assert_eq!(oa(json!({"reasoning": {"enabled": false}}), &r)["reasoning_effort"], "none");
}

#[test]
fn test_qwen_tokenplan_preset_dialect() {
    let _g = serial_sync();
    // Preset „qwen-tokenplan“: Basis-URL des Token-Plans (app/admin.py PRESETS)
    let r = orr("https://token-plan.maas.qwencloudapi.com/compatible-mode/v1", "qwen4-max", Some(json!({"supported": true})));
    let p = oa(json!({"reasoning": {"enabled": false}}), &r);
    assert!(p["enable_thinking"] == false && p.get("reasoning_effort").is_none(), "{p}");
}

#[test]
fn test_image_detection_for_text_only_routes() {
    assert!(tools::has_image_input(&json!({"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:x"}}]}]})));
    assert!(tools::has_image_input(&json!({"messages": [{"role": "user", "content": [{"type": "image", "source": {}}]}]})));
    assert!(!tools::has_image_input(&json!({"messages": [{"role": "user", "content": "hi"}]})));
}

#[test]
fn test_ultrafast_goes_via_responses() {
    let _g = serial_sync();
    let r = Route {
        route_id: 999,
        pname: "openai".into(),
        base_url: "https://api.openai.com/v1".into(),
        upstream_model: "gpt-6.1-sol".into(),
        ptype: "openai".into(),
        price_in: 2.0,
        price_out: 10.0,
        ..Route::default()
    };
    assert!(llmrouter::tiers::available(&proxy::util::route_row(&r), None).contains(&"ultrafast".to_string()));
    assert!(via_responses(&r, Some("ultrafast"), None) && !via_responses(&r, Some("fast"), None));
    assert_eq!(llmrouter::core::prices::effective_prices_r(&r, 0, None, false, Some("ultrafast")).in_, 12.0);
}

#[test]
fn test_gpt6_tools_route_via_responses_and_12h_cache() {
    let _g = serial_sync();
    let base = Route { route_id: 1, pname: "openai".into(), base_url: "https://api.openai.com/v1".into(), ptype: "openai".into(), upstream_api: None, ..Route::default() };
    let with_model = |m: &str| Route { upstream_model: m.into(), ..base.clone() };
    let tools = json!({"tools": [{"type": "function", "function": {"name": "f", "parameters": {}}}], "messages": [{"role": "user", "content": "x"}]});
    assert!(via_responses(&with_model("gpt-6.1-sol"), None, Some(&tools)));
    assert!(!via_responses(&with_model("gpt-6.1-sol"), None, Some(&json!({"messages": []}))));
    // OpenAI-Changelog zu 6.2: „Tool calling requires the Responses API.“ Bei 5.6 nur, wenn eine Denkstufe gesetzt ist.
    assert!(via_responses(&with_model("gpt-6.2-sol"), None, Some(&tools)) && via_responses(&with_model("gpt-6.3-astra"), None, Some(&tools)));
    assert!(!via_responses(&with_model("gpt-5.6-terra"), None, Some(&tools)));
    let mut t_high = tools.clone();
    t_high["reasoning_effort"] = json!("high");
    assert!(via_responses(&with_model("gpt-6-sol"), None, Some(&t_high)) && via_responses(&with_model("gpt-5.6-terra"), None, Some(&t_high)));
    let mut t_none = tools.clone();
    t_none["reasoning_effort"] = json!("none");
    assert!(!via_responses(&with_model("gpt-6-sol"), None, Some(&t_none)));
    // 12h-Cache: OpenAI meldet ttl_12h_tokens → 2.5× Input (bei 6.2 Sol $5/M)
    let r = Route { price_in: 2.0, price_out: 10.0, price_cache_read: Some(0.1), price_cache_write: Some(2.5), ptype: "openai".into(), ..Route::default() };
    let (rd, w5, w1) = llmrouter::translate::cache_counts(Some(&json!({"input_tokens_details": {"cached_tokens": 4000, "cache_write_tokens": 7000,
        "cache_write_tokens_details": {"ttl_30m_tokens": 3000, "ttl_12h_tokens": 4000}}})));
    let b = llmrouter::core::cost::cost_breakdown_r(&r, 12000, 0, rd, w5, w1, None, false, None);
    assert!((b.cache_write - (3000.0 * 2.5 + 4000.0 * 5.0) / 1e6).abs() < 1e-12 && (b.input - 1000.0 * 2.0 / 1e6).abs() < 1e-12);
}

#[test]
fn test_max_effort_switches_to_responses() {
    let _g = serial_sync();
    let info = json!({"supported": true, "api_efforts": ["low", "medium", "high", "xhigh"], "default_effort": "medium"}).to_string();
    let r = Route {
        route_id: 7,
        pname: "openai".into(),
        base_url: "https://api.openai.com/v1".into(),
        ptype: "openai".into(),
        upstream_model: "gpt-6.2-sol".into(),
        upstream_api: None,
        max_output: Some(128000),
        token_field: Some("max_completion_tokens".into()),
        stream_usage: Some(1),
        reasoning_info: Some(info),
        ..Route::default()
    };
    let lv = llmrouter::reasoning::levels(Some(&r)).unwrap();
    assert_eq!(lv["levels"], json!(["low", "medium", "high", "xhigh", "max"]));
    let m = json!([]);
    assert!(via_responses(&r, None, Some(&json!({"reasoning_effort": "max", "messages": m}))));
    assert!(via_responses(&r, None, Some(&json!({"reasoning": {"effort": "max"}, "messages": m}))));
    assert!(via_responses(&r, None, Some(&json!({"output_config": {"effort": "max"}, "_lr_fmt": "anthropic", "messages": m}))));
    assert!(!via_responses(&r, None, Some(&json!({"reasoning_effort": "xhigh", "messages": m}))));
    let mut rr = r.clone();
    rr.upstream_api = Some("responses".into()); // Python: `_via="responses"`-Kopie
    let body = json!({"messages": msgs(), "reasoning_effort": "max"});
    assert_eq!(p_of("openai", body.clone(), &rr)["reasoning_effort"], "max");
    assert_eq!(p_of("openai", body, &r)["reasoning_effort"], "xhigh"); // reiner Chat-Weg: nie eine Stufe schicken, die die API ablehnt
}

#[test]
fn test_service_tiers_prices_payload_and_billing() {
    let _g = serial_sync();
    use llmrouter::tiers;
    let oa_r = Route {
        base_url: "https://api.openai.com/v1".into(),
        upstream_model: "gpt-6.1-sol".into(),
        ptype: "openai".into(),
        price_in: 2.0,
        price_out: 10.0,
        price_cache_read: Some(0.1),
        price_cache_write: Some(2.5),
        max_output: Some(8192),
        token_field: Some("max_completion_tokens".into()),
        stream_usage: Some(1),
        ..Route::default()
    };
    let row = |r: &Route| proxy::util::route_row(r);
    assert_eq!(tiers::available(&row(&oa_r), None), vec!["standard", "flex", "fast", "ultrafast"]);
    let ep = |r: &Route, t: &str| llmrouter::core::prices::effective_prices_r(r, 0, None, false, Some(t));
    let p = ep(&oa_r, "fast");
    assert!(p.in_ == 4.0 && p.out == 20.0 && (p.cache_read - 0.2).abs() < 1e-9); // offizielle Fast-Tabelle
    assert_eq!(ep(&oa_r, "flex").in_, 1.0);
    let b = json!({"messages": [{"role": "user", "content": "x"}]});
    let (_, pl) = bu("openai", &b, &oa_r, "chat", Some("fast")).unwrap();
    assert_eq!(pl["service_tier"], "fast");
    let mut b2 = b.clone();
    b2["service_tier"] = json!("fast");
    let (_, pl) = bu("openai", &b2, &oa_r, "chat", None).unwrap();
    assert!(pl.get("service_tier").is_none()); // ohne geprüftes Tier wird nie etwas durchgereicht
    let gg = Route {
        base_url: "https://generativelanguage.googleapis.com/v1beta/openai".into(),
        upstream_model: "gemini-4-neon".into(),
        price_in: 3.0,
        price_out: 15.0,
        price_cache_read: Some(0.15),
        ..oa_r.clone()
    };
    assert!((ep(&gg, "fast").in_ - 5.4).abs() < 1e-9 && ep(&gg, "flex").out == 7.5);
    let (_, pl) = bu("openai", &b, &gg, "chat", Some("fast")).unwrap();
    assert_eq!(pl["service_tier"], "priority");
    let an = Route {
        base_url: "https://api.anthropic.com/v1".into(),
        upstream_model: "claude-opus-5-5".into(),
        ptype: "anthropic".into(),
        price_in: 4.0,
        price_out: 20.0,
        max_output: Some(8192),
        ..Route::default()
    };
    assert_eq!(ep(&an, "fast").out, 40.0);
    let (_, pl) = bu("openai", &b, &an, "chat", Some("fast")).unwrap();
    assert!(pl["speed"] == "fast" && pl.get("service_tier").is_none());
    assert!(tiers::factors(&Route { upstream_model: "claude-sonnet-5-5".into(), ..an.clone() }, "fast", None).is_none());
    let di = Route {
        base_url: "https://api.deepinfra.com/v1/openai".into(),
        upstream_model: "x/y".into(),
        tier_rates: Some(r#"{"fast": 1.5, "flex": 0.8}"#.into()),
        price_in: 0.2,
        price_out: 0.6,
        ..oa_r.clone()
    };
    assert!((ep(&di, "flex").out - 0.48).abs() < 1e-9);
    assert!(tiers::factors(&Route { tier_rates: None, ..di.clone() }, "fast", None).is_none());
    // Abrechnung nach gemeldetem Tier: Downgrade auf Standard → Standardpreis
    assert!(tiers::served(Some("default"), Some("fast")) == "standard" && tiers::served(None, Some("fast")) == "fast" && tiers::served(Some("priority"), Some("fast")) == "fast");
    assert_eq!(tiers::parse(&json!({"service_tier": "priority"}), "openai").as_deref(), Some("fast"));
    assert_eq!(tiers::parse(&json!({"service_tier": "quatsch"}), "openai").as_deref(), Some("invalid"));
    assert_eq!(tiers::parse(&json!({"speed": "fast"}), "anthropic").as_deref(), Some("fast"));
    let bd = llmrouter::core::cost::cost_breakdown_r(&oa_r, 1_000_000, 1_000_000, 0, 0, 0, None, false, Some("fast"));
    assert!((bd.total - 24.0).abs() < 1e-9);
}

#[test]
fn test_bedrock_provider_routes_and_prices() {
    let _g = serial_sync();
    use llmrouter::db::{self, RowExt};
    let now = llmrouter::core::now_ts();
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('bedrock-t','Bedrock','bedrock','https://bedrock-runtime.eu-central-1.amazonaws.com',?,1,?)",
        &[&llmrouter::security::encrypt("ABSK-test"), &now],
    );
    let m1 = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('anthropic/claude-bed-x','X','anthropic',1,?)", &[&now]);
    let m2 = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('openai/gpt-oss-bed-x','Y','openai',1,?)", &[&now]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,max_output) VALUES(?,?,'eu.anthropic.claude-sonnet-5-5',2.2,11,1,32000)", &[&m1, &pid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'openai.gpt-oss-120b-1:0',0.2,0.79,1)", &[&m2, &pid]);
    let r1 = llmrouter::core::routing::routes_for(m1, None, None).remove(0);
    let r2 = llmrouter::core::routing::routes_for(m2, None, None).remove(0);
    assert!(r1.ptype == "anthropic" && r1.base_url.ends_with("amazonaws.com/anthropic/v1"));
    assert!(r2.ptype == "openai" && r2.base_url.ends_with("amazonaws.com/openai/v1"));
    assert!(!llmrouter::core::routing::routes_for(m1, Some("anthropic"), None).is_empty() && llmrouter::core::routing::routes_for(m2, Some("anthropic"), None).is_empty());
    let (url, pl) = bu("openai", &json!({"messages": msgs(), "reasoning_effort": "high"}), &r1, "chat", None).unwrap();
    assert!(url.ends_with("/anthropic/v1/messages") && pl["model"] == "eu.anthropic.claude-sonnet-5-5" && pl["thinking"]["type"] == "adaptive");
    let h = proxy::upstream::route_headers(&r1, None);
    let hv = |k: &str| h.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert!(hv("x-api-key").as_deref() == Some("ABSK-test") && hv("anthropic-version").is_some());
    let (url, pl) = bu("openai", &json!({"messages": msgs(), "reasoning_effort": "max"}), &r2, "chat", None).unwrap();
    assert!(url.ends_with("/openai/v1/chat/completions") && pl["reasoning_effort"] == "high");
    let _ = db::q1("SELECT 1", &[]).map(|r| r.i64("1"));
    // AWS-Preisliste (Standard zählt, Global/Batch/Flex nicht) wird im bedrock-Modul getestet
    assert_eq!(llmrouter::bedrock::region_of("https://bedrock-runtime.eu-central-1.amazonaws.com"), "eu-central-1");
}

#[test]
fn test_never_undercharge() {
    let _g = serial_sync();
    use llmrouter::translate as tr;
    // Gemini-Kompat: Thinking nur in total_tokens → muss als Output berechnet werden
    assert_eq!(tr::oa_usage(&json!({"prompt_tokens": 15, "completion_tokens": 18, "total_tokens": 175})), (15, 160));
    assert_eq!(tr::oa_usage(&json!({"prompt_tokens": 10, "completion_tokens": 50, "total_tokens": 60, "completion_tokens_details": {"reasoning_tokens": 30}})), (10, 50)); // OpenAI: schon enthalten
    // OpenAI meldet Cache-Writes → mindestens 1.25× Input, auch ohne eingetragenen Write-Preis
    let r = Route { price_in: 2.0, price_out: 10.0, price_cache_read: Some(0.2), price_cache_write: None, ptype: "openai".into(), ..Route::default() };
    let (rd, w5, w1) = tr::cache_counts(Some(&json!({"prompt_tokens": 12000, "prompt_tokens_details": {"cached_tokens": 4000, "cache_write_tokens": 7000}})));
    let b = llmrouter::core::cost::cost_breakdown_r(&r, 12000, 0, rd, w5, w1, None, false, None);
    assert!((b.cache_write - 7000.0 * 2.5 / 1e6).abs() < 1e-12 && (b.input - 1000.0 * 2.0 / 1e6).abs() < 1e-12);
    // Responses-API-Form mit 12h-Writes
    assert_eq!(
        tr::cache_counts(Some(&json!({"input_tokens_details": {"cached_tokens": 4000, "cache_write_tokens": 7000, "cache_write_tokens_details": {"ttl_30m_tokens": 3000, "ttl_12h_tokens": 4000}}}))),
        (4000, 3000, 4000)
    );
    let ep = llmrouter::core::prices::effective_prices_r(&r, 0, None, false, None);
    assert!(ep.cache_write_1h >= 2.0 * 2.5); // 12h-Write mind. 2.5× Input
    // Audio-Eingaben werden abgelehnt
    assert!(tools::has_audio_input(&json!({"messages": [{"role": "user", "content": [{"type": "input_audio", "input_audio": {"data": "x", "format": "wav"}}]}]})));
    assert!(tools::has_audio_input(&json!({"messages": [{"role": "user", "content": [{"type": "file", "file": {"file_data": "data:audio/mp3;base64,AAA"}}]}]})));
    assert!(!tools::has_audio_input(&json!({"messages": [{"role": "user", "content": "hallo audio"}]})));
}

#[test]
fn test_upstream_error_formats() {
    use llmrouter::translate as tr;
    assert!(tr::upstream_error_message(br#"[{"error":{"code":400,"message":"contents is not specified"}}]"#).contains("contents is not specified"));
    assert_eq!(tr::upstream_error_message(br#"{"error":{"message":"boom"}}"#), "boom");
    assert_eq!(tr::upstream_error_message(br#""nur text""#), "nur text");
    assert!(tr::upstream_error_message(b"<html>bad gateway</html>").starts_with("<html>"));
}

#[test]
fn test_cache_control_survives_openai_to_anthropic() {
    use llmrouter::translate as tr;
    let body = json!({"messages": [
        {"role": "system", "content": [{"type": "text", "text": "Langer Systemprompt", "cache_control": {"type": "ephemeral"}}]},
        {"role": "user", "content": [{"type": "text", "text": "Frage", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]}]});
    let out = tr::oa_to_an_request(&body, "claude-x", 1000, None).unwrap();
    assert_eq!(out["system"][0]["cache_control"], json!({"type": "ephemeral"}));
    assert_eq!(out["messages"][0]["content"][0]["cache_control"]["ttl"], "1h");
}

#[test]
fn test_autocache_claude() {
    use llmrouter::autocache;
    let mut p = json!({"system": "Du bist Hermes.", "messages": [
        {"role": "user", "content": "a"},
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "x", "signature": "s"}, {"type": "tool_use", "id": "t1", "name": "f", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]},
        {"role": "assistant", "content": [{"type": "text", "text": "fertig"}]}, {"role": "user", "content": "weiter"}]});
    assert_eq!(autocache::an(&mut p), 4);
    assert_eq!(p["system"][0]["cache_control"], json!({"type": "ephemeral"}));
    assert!(p["messages"][4]["content"][0]["cache_control"].is_object() && p["messages"][2]["content"][0]["cache_control"].is_object());
    assert!(p["messages"][1]["content"][0].get("cache_control").is_none()); // nie auf Denkblöcken
    assert!(!p["messages"][0].to_string().contains("cache_control") && !p["messages"][1].to_string().contains("cache_control"));
    let mut q = json!({"system": [{"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "ttl": "1h"}}], "messages": [{"role": "user", "content": "x"}]});
    assert!(autocache::an(&mut q) == 0 && q["messages"][0]["content"] == "x");
    let mut o = json!({"messages": [{"role": "system", "content": "S"}, {"role": "user", "content": "u1"}, {"role": "assistant", "content": "a"},
        {"role": "tool", "tool_call_id": "1", "content": "r"}, {"role": "user", "content": [{"type": "text", "text": "u2"}]}]});
    assert_eq!(autocache::oa(&mut o), 3);
    assert!(o["messages"][0]["content"][0]["cache_control"].is_object() && o["messages"][1]["content"][0]["cache_control"].is_object());
    assert!(o["messages"][3]["content"] == "r" && o["messages"][2]["content"] == "a");
}

#[test]
fn test_egress_relay_parsing() {
    let t = llmrouter::config::parse_relays("token-plan.maas.qwencloudapi.com=192.0.2.4:8443, kaputt, x=1.2.3.4:abc");
    assert_eq!(t.len(), 1);
    assert_eq!(t["token-plan.maas.qwencloudapi.com"], ("192.0.2.4".to_string(), 8443));
}


/// Meta nimmt Medien nur in `user`-Nachrichten: Bilder aus Tool-Ergebnissen (Hermes `vision_analyze`/Screenshots)
/// wandern hinter den Tool-Block, Text bleibt im Tool-Ergebnis; andere Anbieter bleiben unverändert.
#[test]
fn test_meta_media_only_in_user() {
    let img = json!({"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}});
    let body = json!({"model": "meta/muse-ember-1.1", "messages": [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": [{"type": "text", "text": "schau"}, img.clone()]},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "vision_analyze", "arguments": "{}"}},
            {"id": "c2", "type": "function", "function": {"name": "terminal", "arguments": "{}"}},
            {"id": "c3", "type": "function", "function": {"name": "browser_exec", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": [{"type": "text", "text": "Bild geladen"}, img.clone()]},
        {"role": "tool", "tool_call_id": "c2", "content": "ok"},
        {"role": "tool", "tool_call_id": "c3", "content": [img.clone(), img.clone()]},
        {"role": "assistant", "content": [{"type": "text", "text": "fertig"}]},
        {"role": "user", "content": "weiter"}
    ]});
    let meta = Route { pname: "meta".into(), base_url: "https://api.meta.ai/v1".into(), ptype: "openai".into(), upstream_model: "muse-ember-1.1".into(), ..Route::default() };
    let p = p_of("openai", body.clone(), &meta);
    let m = p["messages"].as_array().expect("messages");
    let roles: Vec<&str> = m.iter().map(|x| x["role"].as_str().unwrap_or("")).collect();
    assert_eq!(roles, ["system", "user", "assistant", "tool", "tool", "tool", "user", "assistant", "user"]);
    // Nutzer-Bild bleibt, Tool-Inhalte sind reiner Text mit Hinweis
    assert_eq!(m[1], body["messages"][1]);
    assert_eq!(m[3], json!({"role": "tool", "tool_call_id": "c1", "content": "Bild geladen\n[1 Anhang folgt in der nächsten Nachricht]"}));
    assert_eq!(m[4]["content"], "ok");
    assert_eq!(m[5]["content"], "[2 Anhänge folgen in der nächsten Nachricht]");
    // alle 3 Bilder in EINER user-Nachricht nach dem Tool-Block, mit Zuordnung
    assert_eq!(m[6], json!({"role": "user", "content": [{"type": "text", "text": "[Anhang aus Tool-Ergebnis c1, c3]"}, img, img.clone(), img.clone()]}));
    // reiner Text-Array im Assistant bleibt, wie er ist
    assert_eq!(m[7]["content"], json!([{"type": "text", "text": "fertig"}]));
    for (i, x) in m.iter().enumerate() {
        if x["role"] != "user" {
            let ok = x["content"].is_string() || x["content"].as_array().is_some_and(|a| a.iter().all(|q| q["type"] == "text"));
            assert!(ok, "messages[{i}] enthält noch Medien: {x}");
        }
    }
    // Bild in einer assistant-Nachricht → direkt danach als user
    let b2 = json!({"model": "x", "messages": [{"role": "user", "content": "a"}, {"role": "assistant", "content": [{"type": "text", "text": "hier"}, img.clone()]}, {"role": "user", "content": "b"}]});
    let m2 = p_of("openai", b2, &meta)["messages"].clone();
    assert_eq!(m2[1]["content"], "hier\n[1 Anhang folgt in der nächsten Nachricht]");
    assert_eq!(m2[2], json!({"role": "user", "content": [{"type": "text", "text": "[Anhang aus assistant-Nachricht]"}, img.clone()]}));
    // andere OpenAI-kompatible Anbieter: unverändert
    let other = Route { pname: "openai".into(), base_url: "https://api.openai.com/v1".into(), ptype: "openai".into(), upstream_model: "gpt-x".into(), ..Route::default() };
    assert_eq!(p_of("openai", body.clone(), &other)["messages"], body["messages"]);
}

/// Felder, die neue Claude-Modelle mit 400 ablehnen, gehen gar nicht erst raus.
#[test]
fn claude_never_gets_fields_it_rejects() {
    let f = json!({"type": "function", "function": {"name": "wetter", "parameters": {"type": "object", "properties": {}}}});
    let build = |up: &str, extra: Value| {
        let mut b = json!({"model": "x", "messages": [{"role": "user", "content": "Hallo"}], "tools": [f.clone()]});
        b.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        bu("openai", &b, &rt("anthropic", up, None), "chat", None).unwrap().1
    };
    let p = build("claude-opus-5-6", json!({"temperature": 0.7, "top_p": 0.9, "top_k": 5, "tool_choice": "required"}));
    assert!(["temperature", "top_p", "top_k"].iter().all(|k| p.get(*k).is_none()), "{p}");
    assert_eq!(p["tool_choice"], json!({"type": "auto"}));
    assert!(p["system"].to_string().contains("one of the provided tools"), "{p}");
    let named = json!({"tool_choice": {"type": "function", "function": {"name": "wetter"}}, "parallel_tool_calls": false});
    let p = build("claude-sonnet-5-5", named.clone());
    assert_eq!(p["tool_choice"], json!({"type": "auto", "disable_parallel_tool_use": true}));
    assert!(p["system"].to_string().contains("Use the wetter tool"), "{p}");
    // Wer es kann, behält den Zwang; 4.5/4.6 nehmen nur einen der beiden Sampling-Werte.
    let p = build("claude-opus-5", named.clone());
    assert_eq!(p["tool_choice"]["name"], "wetter");
    let p = build("claude-sonnet-4-5", json!({"temperature": 0.7, "top_p": 0.9}));
    assert_eq!((&p["temperature"], p.get("top_p")), (&json!(0.7), None));
    // Anthropic-Format und fremde Modelle
    let b = json!({"model": "x", "max_tokens": 9, "messages": [{"role": "user", "content": "Hallo"}], "system": "Kurz.", "temperature": 0.2,
                   "tools": [{"name": "wetter", "input_schema": {"type": "object"}}], "tool_choice": {"type": "tool", "name": "wetter"}});
    let p = bu("anthropic", &b, &rt("anthropic", "claude-fable-5-2", None), "chat", None).unwrap().1;
    assert_eq!((&p["tool_choice"], p.get("temperature")), (&json!({"type": "auto"}), None));
    assert!(p["system"].to_string().contains("Kurz.") && p["system"].to_string().contains("wetter"), "{p}");
    let p = bu("anthropic", &b, &rt("anthropic", "MiniMax-M3", None), "chat", None).unwrap().1;
    assert_eq!((&p["tool_choice"]["type"], &p["temperature"]), (&json!("tool"), &json!(0.2)));
}
