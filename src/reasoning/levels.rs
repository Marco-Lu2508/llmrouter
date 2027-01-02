//! Port von `levels` und `public` aus app/reasoning.py. Rückgabe = Python-Dict als `serde_json::Value`
//! (gleiche Schlüssel, damit Aufrufer und /v1/models-JSON 1:1 gleich bleiben).
use serde_json::{Map, Value, json};

use super::info::{model_info, style};
use super::spec::truthy;
use super::tables::{OPENAI_DEFAULTS, OPENAI_RESPONSES_LEVELS, ORDER, QWEN_LEVELS, lookup};
use crate::core::route::Route;

/// Python `json.loads(x or "null") or {}`; Fehler oder Nicht-Objekt → leeres Objekt.
fn info_dict(raw: Option<&str>) -> Value {
    match raw.and_then(|s| serde_json::from_str::<Value>(s).ok()) {
        Some(v) if v.is_object() => v,
        _ => json!({}),
    }
}

/// String-Wert eines Schlüssels oder None.
fn str_of(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

/// Standard-Stufe für OpenAI-Chat: Responses-Defaults überschreiben die statische Liste.
fn openai_default(up: &str) -> Option<&'static str> {
    if let Some((_, Some(d))) = lookup(OPENAI_RESPONSES_LEVELS, up) {
        return Some(d);
    }
    lookup(OPENAI_DEFAULTS, up)
}

fn effort_levels(lv: &[&str]) -> Value {
    Value::Array(lv.iter().map(|s| Value::String((*s).to_string())).collect())
}

/// Anthropic-Zweig (`ptype == "anthropic"`): Fähigkeiten aus `reasoning_caps`/Version.
fn anthropic_levels(route: &Route) -> Option<Value> {
    let c = crate::translate::an_caps(&crate::azure::real_model(route), route.reasoning_caps.as_deref());
    let d = info_dict(route.reasoning_info.as_deref());
    let dflt = d.get("default_effort").cloned().unwrap_or(Value::Null);
    if truthy(c.get("adaptive")) {
        let caps = crate::translate::caps_list(&c);
        let lv: Vec<&str> = ORDER.iter().copied().filter(|e| caps.iter().any(|c| c == e)).collect();
        let can_off = truthy(c.get("disabled"));
        return Some(json!({"mode": "effort", "levels": effort_levels(&lv), "can_off": can_off,
                           "default": dflt, "always": !can_off}));
    }
    if truthy(c.get("enabled")) {
        return Some(json!({"mode": "budget", "levels": ["low", "medium", "high", "xhigh", "max"],
                           "can_off": true, "default": null, "always": false}));
    }
    None
}

/// Was ein Modell beim Reasoning wirklich kann → {mode, levels, can_off, default, always[, default_off]} oder None.
pub fn levels(route: Option<&Route>) -> Option<Value> {
    let route = route?;
    if route.ptype == "kiro" {
        return crate::kiro::levels(&route.upstream_model);
    }
    if route.ptype == "anthropic" {
        return anthropic_levels(route);
    }
    let st = style(route);
    let info = model_info(route, st);
    if !info.supported {
        return None;
    }
    let d = info_dict(route.reasoning_info.as_deref());
    let up_lc = crate::azure::real_model(route);
    let up = up_lc.as_str();
    if st == "qwen"
        && let Some((lv, can_off, dflt)) = lookup(QWEN_LEVELS, &up_lc)
    {
        return Some(json!({"mode": "effort", "levels": effort_levels(lv), "can_off": can_off,
                           "default": dflt, "always": !can_off}));
    }
    if matches!(st, "zai" | "qwen" | "tencent") {
        return Some(json!({"mode": "toggle", "levels": [], "can_off": !info.mandatory, "default": "an",
                           "always": info.mandatory}));
    }
    if st == "ling" || st == "plain" || (st == "bedrock" && !up.contains("gpt-oss")) {
        return None;
    }
    let all = info.efforts.clone().unwrap_or_default();
    let mut eff: Vec<String> = all.iter().filter(|e| e.as_str() != "none").cloned().collect();
    if st == "openrouter" && eff.is_empty() {
        return None; // denkt evtl., aber ohne Stufen-Info → nichts anbieten
    }
    if st == "deepinfra" && eff.is_empty() {
        if all.iter().any(|e| e == "none") && !info.mandatory {
            return Some(json!({"mode": "toggle", "levels": [], "can_off": true, "default": "an", "always": false}));
        }
        return None; // denkt evtl., aber nicht steuerbar
    }
    let mut can_off = all.iter().any(|e| e == "none") && !info.mandatory;
    if st == "deepseek" || st == "mimo" {
        can_off = true; // eigener thinking-Schalter
    }
    if st == "google" && !up.starts_with("gemini-2.5-flash") {
        can_off = false; // Google-Doku: Abschalten nur bei 2.5 Flash/Flash-Lite
    }
    if st == "openai"
        && let Some((rl, _)) = lookup(OPENAI_RESPONSES_LEVELS, &up_lc)
    {
        // z. B. max: nur Responses → Router stellt um
        eff = ORDER
            .iter()
            .copied()
            .filter(|e| *e != "none" && (eff.iter().any(|x| x == e) || rl.contains(e)))
            .map(str::to_string)
            .collect();
    }
    let mut dflt = str_of(&d, "default_effort");
    if st == "openai" {
        if let Some(o) = openai_default(&up_lc) {
            dflt = Some(o.to_string());
        }
        if dflt.as_deref() == Some("none") {
            dflt = if can_off { Some("none".into()) } else { None };
        }
    }
    let off_default = dflt.as_deref() == Some("none");
    let default_val = match dflt {
        Some(s) if !off_default => Value::String(s),
        _ => Value::Null,
    };
    let mut out = Map::new();
    out.insert("mode".into(), json!("effort"));
    out.insert("levels".into(), json!(eff));
    out.insert("can_off".into(), json!(can_off));
    out.insert("default".into(), default_val);
    out.insert("always".into(), json!(!can_off));
    if off_default {
        out.insert("default_off".into(), json!(true));
    }
    Some(Value::Object(out))
}

/// `/v1/models`-Feld `reasoning` im OpenRouter-Format – aus dem, was der Router wirklich weiterreicht.
pub fn public(route: Option<&Route>) -> Option<Value> {
    let lv = levels(route)?;
    let mode = lv.get("mode").and_then(Value::as_str).unwrap_or("").to_string();
    let can_off = truthy(lv.get("can_off"));
    let mut eff: Vec<String> = lv
        .get("levels")
        .and_then(Value::as_array)
        .map(|a| a.iter().rev().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    if can_off {
        eff.push("none".into());
    }
    if mode == "toggle" {
        eff = std::iter::once("high".to_string()).chain(can_off.then(|| "none".to_string())).collect();
    }
    let mut out = Map::new();
    out.insert("mandatory".into(), Value::Bool(truthy(lv.get("always"))));
    out.insert("supported_efforts".into(), Value::Array(eff.into_iter().map(Value::String).collect()));
    let dflt = lv.get("default").cloned().unwrap_or(Value::Null);
    if truthy(Some(&dflt)) && mode != "toggle" {
        out.insert("default_effort".into(), dflt);
    }
    Some(Value::Object(out))
}

/// `/v1/models`-Feld aus dem gespeicherten `reasoning_info`-JSON (ohne Route-Kontext).
pub fn public_info(raw: Option<&str>) -> Option<Value> {
    let d: Value = serde_json::from_str(raw?).ok()?;
    if !d.is_object() || d.get("supported") == Some(&Value::Bool(false)) {
        return None;
    }
    let mut out = Map::new();
    for k in ["mandatory", "default_enabled", "supported_efforts", "default_effort"] {
        if let Some(v) = d.get(k) {
            out.insert(k.into(), v.clone());
        }
    }
    Some(Value::Object(out))
}
