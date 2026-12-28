//! OpenCode-Konfiguration (V2 `@opencode/cli`, V1 `opencode-ai`) aus dem echten Katalog (clients.py).
use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::core::prices::effective_prices_r;
use crate::core::routing::route_price;
use crate::core::{self, Route, now_ts};
use crate::db::{self, Row, RowExt};
use crate::reasoning::tables::ORDER;
use crate::{reasoning, tiers};

const NON_CHAT: &[&str] = &["image", "video", "speech", "transcription", "rerank", "embeddings"];
const BUDGETS: &[(&str, i64)] = &[("low", 4096), ("medium", 16000), ("high", 32000)];

fn v2_pkg(w: &str) -> &'static str {
    match w {
        "responses" => "@opencode/ai/providers/openai-compatible/responses",
        "anthropic" => "@opencode/ai/providers/anthropic-compatible",
        _ => "@opencode/ai/providers/openai-compatible",
    }
}
fn v1_npm(w: &str) -> &'static str {
    match w {
        "responses" => "@ai-sdk/openai",
        "anthropic" => "@ai-sdk/anthropic",
        _ => "@ai-sdk/openai-compatible",
    }
}
fn budget(e: &str) -> i64 {
    BUDGETS.iter().find(|(k, _)| *k == e).map(|(_, v)| *v).unwrap_or(0)
}

/// $/1M auf 6 Nachkommastellen, nie abrunden unter den echten Preis (Anzeige in OpenCode, keine Abrechnung).
fn num6(v: f64) -> f64 {
    (v * 1e6 - 1e-6).ceil() / 1e6
}

/// Höchster Preis der nächsten 24 h (Peak/Off-Peak, Aktionen) – OpenCode zeigt lieber zu viel als zu wenig an.
fn max_prices(route: &Route, prompt_tokens: i64) -> [f64; 4] {
    let now = now_ts();
    let mut best = [0.0f64; 4];
    let mut first = true;
    for i in 0..48 {
        let ep = effective_prices_r(route, prompt_tokens, Some(now + (i * 1800) as f64), false, None);
        let v = [ep.in_, ep.out, ep.cache_read, ep.cache_write];
        for k in 0..4 {
            best[k] = if first { v[k] } else { best[k].max(v[k]) };
        }
        first = false;
    }
    [num6(best[0]), num6(best[1]), num6(best[2]), num6(best[3])]
}

/// Wire-Format pro Modell: anthropic | responses | chat.
pub fn wire(slug: &str, rs: &[Route]) -> &'static str {
    if slug.starts_with("anthropic/") && rs.iter().any(|r| r.ptype == "anthropic") {
        return "anthropic";
    }
    if slug.starts_with("openai/") && !slug.contains("audio") && rs.iter().any(|r| r.ptype == "openai" && r.base_url.contains("api.openai.com")) {
        return "responses";
    }
    "chat"
}

fn key_models(key: Option<&Row>) -> Option<Vec<String>> {
    let raw = key?.opt_str("allowed_models").filter(|s| !s.is_empty()).unwrap_or("null");
    match serde_json::from_str::<Value>(raw).ok()? {
        Value::Array(a) if !a.is_empty() => Some(a.iter().filter_map(|x| x.as_str().map(String::from)).collect()),
        _ => None,
    }
}

/// Neutrale Beschreibung aller Chat-Modelle, die `user` (und ggf. dieser Key) nutzen darf; ohne user: öffentlicher Katalog.
pub fn model_infos(user: Option<&Row>, key: Option<&Row>) -> Vec<Row> {
    model_infos_geo(user, key, "", None)
}

/// Wie `model_infos`, zusätzlich gefiltert nach Host-Pflicht, `X-LR-Geo` und Endpoint-Regeln.
pub fn model_infos_geo(user: Option<&Row>, key: Option<&Row>, host: &str, wish: Option<&str>) -> Vec<Row> {
    let permitted = core::models::permitted_filter(user);
    let km = key_models(key);
    let ok_tiers = core::models::allowed_tiers_for(user);
    let duties = crate::proxy::prepare::effective_with_host_duties(user, key, wish, host);
    let mut routes = crate::pages::bulk::routes_by_model(user);
    let mut out = Vec::new();
    for m in db::q("SELECT * FROM models WHERE enabled=1 ORDER BY slug", &[]) {
        let om = m.opt_str("output_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
        if NON_CHAT.contains(&om) || !permitted(m.str("slug")) || km.as_ref().is_some_and(|k| !k.iter().any(|x| x == m.str("slug"))) {
            continue;
        }
        let rs_raw = routes.remove(&m.i64("id")).unwrap_or_default();
        let (rs, _why) = crate::proxy::prepare::geo_filter_duties(rs_raw, &duties, None);
        if rs.is_empty() {
            continue;
        }
        let mut best = &rs[0];
        for r in &rs[1..] {
            if route_price(r) < route_price(best) {
                best = r;
            }
        }
        let ep = max_prices(best, 0);
        let ctx = match rs.iter().map(|r| r.context_length.unwrap_or(0)).max().unwrap_or(0) {
            0 => 128000,
            c => c,
        };
        let mo = match best.max_output.unwrap_or(0) {
            0 => ctx.min(32000),
            x => x,
        };
        let sp: BTreeSet<&str> = m.opt_str("supported_params").unwrap_or("").split(',').map(str::trim).filter(|x| !x.is_empty()).collect();
        let ins: BTreeSet<&str> = m.opt_str("input_modalities").filter(|s| !s.is_empty()).unwrap_or("text").split(',').map(str::trim).collect();
        let slug = m.str("slug");
        let w = wire(slug, &rs);
        let lv = reasoning::levels(Some(best));
        let long = match (best.long_threshold.filter(|t| *t != 0), best.price_in_long) {
            (Some(thr), Some(_)) => {
                let l = max_prices(best, thr + 1);
                Some(json!({"in": l[0], "out": l[1], "cache_read": l[2], "cache_write": l[3], "size": thr}))
            }
            _ => None,
        };
        let mut tset: BTreeSet<String> = rs
            .iter()
            .flat_map(|r| tiers::TIERS.iter().filter(|t| tiers::factors(r, t, None).is_some()).map(|t| t.to_string()))
            .filter(|t| ok_tiers.contains(t))
            .collect();
        if w == "anthropic" {
            tset.retain(|t| t == "fast");
        }
        let name = m.opt_str("name").filter(|s| !s.is_empty()).unwrap_or(slug);
        let mut o = Row::new();
        o.insert("slug".into(), json!(slug));
        o.insert("name".into(), json!(name));
        o.insert("author".into(), json!(m.opt_str("author").unwrap_or("")));
        o.insert("wire".into(), json!(w));
        o.insert("created".into(), json!(m.opt_f64("created_at").unwrap_or(0.0) as i64));
        o.insert("context".into(), json!(ctx));
        o.insert("output".into(), json!(mo.min(ctx)));
        o.insert("tools".into(), json!(if sp.is_empty() { true } else { sp.contains("tools") }));
        o.insert("temperature".into(), json!(if sp.is_empty() { true } else { sp.contains("temperature") }));
        o.insert("image".into(), json!(ins.contains("image")));
        o.insert("pdf".into(), json!(ins.contains("file")));
        o.insert("cost".into(), json!({"in": ep[0], "out": ep[1], "cache_read": ep[2], "cache_write": ep[3]}));
        o.insert("long".into(), long.unwrap_or(Value::Null));
        o.insert("reasoning".into(), lv.unwrap_or(Value::Null));
        o.insert("tiers".into(), json!(["flex", "fast", "ultrafast"].iter().filter(|t| tset.contains(**t)).collect::<Vec<_>>()));
        out.push(o);
    }
    out
}

fn truthy(v: &Value) -> bool {
    !matches!(v, Value::Null | Value::Bool(false)) && v.as_str().is_none_or(|s| !s.is_empty()) && v.as_array().is_none_or(|a| !a.is_empty())
}

/// → (Stufen aufsteigend inkl. 'none' falls abschaltbar, abschaltbar?)
fn efforts(mi: &Row) -> (Vec<String>, bool) {
    let lv = &mi["reasoning"];
    if !truthy(lv) {
        return (vec![], false);
    }
    let mode = lv.get("mode").and_then(Value::as_str).unwrap_or("");
    let mut lev: Vec<String> = if mode != "toggle" {
        lv.get("levels").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    } else {
        vec!["high".into()]
    };
    if mode == "budget" {
        lev.retain(|e| BUDGETS.iter().any(|(k, _)| k == e));
    }
    let can_off = lv.get("can_off").is_some_and(truthy);
    let mut out: Vec<String> = if can_off { vec!["none".into()] } else { vec![] };
    out.extend(ORDER.iter().filter(|e| lev.iter().any(|l| l == *e) && **e != "none").map(|e| e.to_string()));
    (out, can_off)
}

fn is_budget(mi: &Row) -> bool {
    truthy(&mi["reasoning"]) && mi["reasoning"].get("mode").and_then(Value::as_str) == Some("budget")
}

fn tier_body(w: &str, t: &str, e: Option<&str>, mi: &Row) -> Value {
    let mut b = Map::new();
    if w == "anthropic" {
        b.insert("speed".into(), json!("fast"));
    } else {
        b.insert("service_tier".into(), json!(t));
    }
    if let Some(e) = e {
        match w {
            "chat" => {
                b.insert("reasoning_effort".into(), json!(e));
            }
            "responses" => {
                b.insert("reasoning".into(), json!({"effort": e}));
            }
            _ if is_budget(mi) => {
                b.insert("thinking".into(), json!({"type": "enabled", "budget_tokens": budget(e)}));
            }
            _ => {
                b.insert("output_config".into(), json!({"effort": e}));
            }
        }
    }
    Value::Object(b)
}

fn s<'a>(mi: &'a Row, k: &str) -> &'a str {
    mi.get(k).and_then(Value::as_str).unwrap_or("")
}
fn b(mi: &Row, k: &str) -> bool {
    mi.get(k).and_then(Value::as_bool).unwrap_or(false)
}
fn tiers_of(mi: &Row) -> Vec<String> {
    mi["tiers"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}
fn site() -> String {
    crate::brand::site_name()
}

/// OpenCode V2 (`@opencode/cli`).
pub fn opencode_v2(base: &str, user: Option<&Row>, key: Option<&Row>) -> Value {
    opencode_v2_geo(base, user, key, "", None)
}

/// Wie `opencode_v2`, gefiltert nach Host-Pflicht, `X-LR-Geo` und Endpoint-Regeln.
pub fn opencode_v2_geo(base: &str, user: Option<&Row>, key: Option<&Row>, host: &str, wish: Option<&str>) -> Value {
    let mut models = Map::new();
    for mi in model_infos_geo(user, key, host, wish) {
        let w = s(&mi, "wire").to_string();
        let (eff, can_off) = efforts(&mi);
        let mut input = vec![json!("text")];
        if b(&mi, "image") {
            input.push(json!("image"));
        }
        if b(&mi, "pdf") {
            input.push(json!("pdf"));
        }
        let mut cap = Map::new();
        cap.insert("tools".into(), mi["tools"].clone());
        cap.insert("temperature".into(), mi["temperature"].clone());
        cap.insert("input".into(), Value::Array(input));
        cap.insert("output".into(), json!(["text"]));
        let mut variants: Vec<Value> = Vec::new();
        let bud = is_budget(&mi);
        let nonone: Vec<&String> = eff.iter().filter(|e| *e != "none").collect();
        if !truthy(&mi["reasoning"]) {
            cap.insert("reasoning".into(), json!({"supported": false}));
        } else if w == "anthropic" && bud {
            cap.insert("reasoning".into(), json!({"supported": true}));
            for e in &nonone {
                variants.push(json!({"id": e, "body": {"thinking": {"type": "enabled", "budget_tokens": budget(e)}}}));
            }
            if can_off {
                variants.push(json!({"id": "none", "body": {"thinking": {"type": "disabled"}}}));
            }
        } else if w == "anthropic" {
            cap.insert("reasoning".into(), json!({"supported": true, "toggle": can_off, "effort": nonone}));
        } else {
            cap.insert("reasoning".into(), json!({"supported": true, "effort": eff}));
        }
        for t in tiers_of(&mi) {
            variants.push(json!({"id": t, "body": tier_body(&w, &t, None, &mi)}));
            for e in &eff {
                if e == "none" && w == "anthropic" {
                    continue; // thinking aus + block_binding → 400 bei Anthropic
                }
                variants.push(json!({"id": format!("{t}-{e}"), "body": tier_body(&w, &t, Some(e), &mi)}));
            }
        }
        let cost = &mi["cost"];
        let c = json!({"input": cost["in"], "output": cost["out"], "cache": {"read": cost["cache_read"], "write": cost["cache_write"]}});
        let lg = &mi["long"];
        let cost_v = if truthy(lg) {
            json!([c, {"tier": {"type": "context", "size": lg["size"]}, "input": lg["in"], "output": lg["out"], "cache": {"read": lg["cache_read"], "write": lg["cache_write"]}}])
        } else {
            c
        };
        let mut e = Map::new();
        e.insert("name".into(), mi["name"].clone());
        let fam = s(&mi, "author");
        if !fam.is_empty() {
            e.insert("family".into(), json!(fam));
        }
        e.insert("capabilities".into(), Value::Object(cap));
        e.insert("limit".into(), json!({"context": mi["context"], "output": mi["output"]}));
        e.insert("cost".into(), cost_v);
        if w != "chat" {
            e.insert("package".into(), json!(v2_pkg(&w)));
            e.insert("settings".into(), json!({"baseURL": format!("{base}/api/v1")}));
        } else if s(&mi, "slug").starts_with("anthropic/") {
            e.insert("compatibility".into(), json!({"cacheFormat": "anthropic"})); // Claude über Chat-Format cacht nur mit cache_control
        }
        if !variants.is_empty() {
            e.insert("variants".into(), Value::Array(variants));
        }
        models.insert(s(&mi, "slug").to_string(), Value::Object(e));
    }
    let pid = crate::brand::slug();
    json!({"$schema": "https://opencode.ai/config.json",
           "providers": {pid: {"name": site(), "env": [crate::brand::key_env()], "package": v2_pkg("chat"),
                                       "settings": {"baseURL": format!("{base}/api/v1")}, "compatibility": {"reasoningField": "reasoning"},
                                       "models": models}}})
}

/// OpenCode V1 (`opencode-ai`).
pub fn opencode_v1(base: &str, user: Option<&Row>, key: Option<&Row>) -> Value {
    opencode_v1_geo(base, user, key, "", None)
}

/// Wie `opencode_v1`, gefiltert nach Host-Pflicht, `X-LR-Geo` und Endpoint-Regeln.
pub fn opencode_v1_geo(base: &str, user: Option<&Row>, key: Option<&Row>, host: &str, wish: Option<&str>) -> Value {
    let mut models = Map::new();
    for mi in model_infos_geo(user, key, host, wish) {
        let w = s(&mi, "wire").to_string();
        let (eff, can_off) = efforts(&mi);
        let bud = is_budget(&mi);
        let mut variants = Map::new();
        let mut input = vec![json!("text")];
        if b(&mi, "image") {
            input.push(json!("image"));
        }
        if b(&mi, "pdf") {
            input.push(json!("pdf"));
        }
        let cost = &mi["cost"];
        let mut costm = Map::new();
        costm.insert("input".into(), cost["in"].clone());
        costm.insert("output".into(), cost["out"].clone());
        costm.insert("cache_read".into(), cost["cache_read"].clone());
        costm.insert("cache_write".into(), cost["cache_write"].clone());
        let lg = &mi["long"];
        if truthy(lg) && lg["size"].as_i64() == Some(200000) {
            costm.insert("context_over_200k".into(), json!({"input": lg["in"], "output": lg["out"], "cache_read": lg["cache_read"], "cache_write": lg["cache_write"]}));
        }
        let mut e = Map::new();
        e.insert("name".into(), mi["name"].clone());
        e.insert("tool_call".into(), mi["tools"].clone());
        e.insert("temperature".into(), mi["temperature"].clone());
        e.insert("attachment".into(), json!(b(&mi, "image") || b(&mi, "pdf")));
        e.insert("reasoning".into(), json!(truthy(&mi["reasoning"])));
        e.insert("modalities".into(), json!({"input": input, "output": ["text"]}));
        e.insert("limit".into(), json!({"context": mi["context"], "output": mi["output"]}));
        e.insert("cost".into(), Value::Object(costm));
        if w != "chat" {
            e.insert("provider".into(), json!({"npm": v1_npm(&w)}));
        } else {
            e.insert("interleaved".into(), json!({"field": "reasoning"}));
        }
        if truthy(&mi["reasoning"]) && w != "anthropic" {
            e.insert("reasoning_options".into(), json!([{"type": "effort", "values": eff}]));
        }
        if w == "anthropic" {
            if bud {
                for x in eff.iter().filter(|x| *x != "none") {
                    variants.insert(x.clone(), json!({"thinking": {"type": "enabled", "budgetTokens": budget(x)}}));
                }
            }
            if can_off {
                variants.insert("none".into(), json!({"thinking": {"type": "disabled"}}));
            }
        }
        for t in tiers_of(&mi) {
            if w == "responses" && t == "ultrafast" {
                continue; // @ai-sdk/openai kennt kein ultrafast (nur V2)
            }
            let tv = match w.as_str() {
                "responses" => json!({"serviceTier": if t == "fast" { "priority" } else { t.as_str() }}),
                "anthropic" => json!({"speed": "fast"}),
                _ => json!({"service_tier": t}),
            };
            variants.insert(t.clone(), tv.clone());
            for x in &eff {
                let mut v = tv.as_object().cloned().unwrap_or_default();
                if w == "anthropic" {
                    if x == "none" {
                        continue;
                    }
                    if bud {
                        v.insert("thinking".into(), json!({"type": "enabled", "budgetTokens": budget(x)}));
                    } else {
                        v.insert("effort".into(), json!(x));
                        v.insert("thinking".into(), json!({"type": "adaptive"}));
                    }
                } else {
                    v.insert("reasoningEffort".into(), json!(x));
                }
                variants.insert(format!("{t}-{x}"), Value::Object(v));
            }
        }
        if !variants.is_empty() {
            e.insert("variants".into(), Value::Object(variants));
        }
        models.insert(s(&mi, "slug").to_string(), Value::Object(e));
    }
    let pid = crate::brand::slug();
    json!({"$schema": "https://opencode.ai/config.json",
           "provider": {pid: {"name": site(), "npm": v1_npm("chat"),
                                      "options": {"baseURL": format!("{base}/api/v1"), "apiKey": format!("{{env:{}}}", crate::brand::key_env())},
                                      "models": models}}})
}
