//! Port von `style`, `model_info`, `openai_api_levels`, `needs_responses` aus app/reasoning.py.
//! `_via`-Flag (Python: Route-Kopie mit `_via: "responses"`) entfällt: der Aufrufer setzt `upstream_api = "responses"`
//! auf einer Kopie der Route. Das ist äquivalent, weil `openai_api_levels` nur `upstream_api` prüft.
use serde_json::Value;
use url::Url;

use super::spec::{spec, truthy};
use super::tables::{HOST_STYLES, ORDER, PROVIDER_EFFORTS, SAFE_EFFORTS, OPENAI_RESPONSES_LEVELS, lookup};
use crate::core::route::Route;

/// Ergebnis von `model_info`. `efforts = None` = keine Stufen-Steuerung bekannt.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelInfo {
    pub supported: bool,
    pub efforts: Option<Vec<String>>,
    pub mandatory: bool,
}

fn parse_json(raw: Option<&str>) -> Option<Value> {
    serde_json::from_str(raw?).ok()
}

/// Python `_g(route, "upstream_model") or ""`, kleingeschrieben.
fn up_lower(route: &Route) -> String {
    crate::azure::real_model(route)
}

/// Dialekt-Name der Route (Python `style`). Unbekannte Hosts → "generic".
pub fn style(route: &Route) -> &'static str {
    if route.ptype == "openrouter" {
        return "openrouter";
    }
    // Azure: Der Resource-Name im Host ist frei wählbar und darf nichts entscheiden.
    if crate::azure::is_azure_route(route) {
        return if crate::azure::is_openai_model(route) { "openai" } else { "generic" };
    }
    let host = Url::parse(&route.base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_lowercase))
        .unwrap_or_default();
    for (key, name) in HOST_STYLES {
        if host.contains(key) {
            return name;
        }
    }
    // Reine Text-Upstreams ohne Reasoning (z. B. eigene Shims): `LR_PLAIN_UPSTREAMS` = kommagetrennte Teile der base_url
    if plain_upstreams().iter().any(|p| route.base_url.contains(p.as_str())) {
        return "plain";
    }
    "generic"
}

/// `LR_PLAIN_UPSTREAMS` (z. B. `10.0.0.5:8765,shim.local`) – einmal gelesen.
fn plain_upstreams() -> &'static [String] {
    static P: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        std::env::var("LR_PLAIN_UPSTREAMS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() >= 3)
            .collect()
    })
}

/// Stufen, die die Upstream-API für diese Route wirklich nimmt (Responses-Modelle aus der Doku).
pub fn openai_api_levels(route: &Route) -> Option<Vec<String>> {
    if route.upstream_api.as_deref() != Some("responses") {
        return None;
    }
    let (levels, _) = lookup(OPENAI_RESPONSES_LEVELS, &up_lower(route))?;
    Some(levels.iter().map(|s| s.to_string()).collect())
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// Stufen aus einer Liste, in ORDER-Reihenfolge und nur bekannte Stufen.
fn ordered_from(list: &[&str]) -> Vec<String> {
    ORDER.iter().filter(|e| list.contains(e)).map(|s| s.to_string()).collect()
}

/// Python `model_info`: {supported, efforts, mandatory} für Dialekt `st`.
pub fn model_info(route: &Route, st: &str) -> ModelInfo {
    // DeepInfra: reasoning_effort = Stufen steuerbar, reasoning = denkt
    if st == "deepinfra"
        && let Some(rc) = parse_json(route.reasoning_caps.as_deref()).filter(|v| v.is_object())
        && let Some(effort) = rc.get("effort")
    {
        if !truthy(Some(effort)) {
            let reasoning = truthy(rc.get("reasoning"));
            if reasoning && truthy(rc.get("off")) {
                // Katalog-Tag can-disable-reasoning: nur an/aus
                return ModelInfo { supported: true, efforts: Some(strings(&["none"])), mandatory: false };
            }
            return ModelInfo { supported: reasoning, efforts: None, mandatory: reasoning };
        }
        let eff = lookup(PROVIDER_EFFORTS, "deepinfra").flatten().map(strings);
        return ModelInfo { supported: true, efforts: eff, mandatory: false };
    }
    if st == "openai"
        && let Some(ol) = openai_api_levels(route)
    {
        let eff: Vec<String> = ORDER.iter().filter(|e| ol.iter().any(|x| x == *e)).map(|s| s.to_string()).collect();
        let mandatory = !ol.iter().any(|x| x == "none");
        return ModelInfo { supported: true, efforts: Some(eff), mandatory };
    }
    // Endpoint ohne reasoning-Parameter → nichts steuern
    if st == "openrouter"
        && let Some(Value::Array(prm)) = parse_json(route.params.as_deref())
    {
        let known = ["reasoning", "reasoning_effort", "include_reasoning"];
        let hit = prm.iter().any(|p| p.as_str().is_some_and(|s| known.contains(&s)));
        if !prm.is_empty() && !hit {
            return ModelInfo { supported: false, efforts: None, mandatory: false };
        }
    }
    if let Some(d) = parse_json(route.reasoning_info.as_deref()).filter(|v| v.is_object()) {
        if d.get("supported") == Some(&Value::Bool(false)) {
            return ModelInfo { supported: false, efforts: None, mandatory: false };
        }
        // live von der API – maßgeblich
        if let Some(Value::Array(api)) = d.get("api_efforts").filter(|v| v.as_array().is_some_and(|a| !a.is_empty())) {
            let api: Vec<&str> = api.iter().filter_map(Value::as_str).collect();
            let eff = ordered_from(&api);
            let mandatory = !eff.iter().any(|e| e == "none");
            return ModelInfo { supported: true, efforts: Some(eff), mandatory };
        }
        let listed: Vec<&str> = match d.get("supported_efforts") {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let mut eff = Some(ordered_from(&listed)).filter(|f| !f.is_empty());
        let mandatory = truthy(d.get("mandatory"));
        if eff.is_none() {
            // Katalog nennt keine Stufen → nur die überall gültigen
            eff = lookup(SAFE_EFFORTS, st)
                .map(strings)
                .or_else(|| lookup(PROVIDER_EFFORTS, st).flatten().map(strings));
        }
        return ModelInfo { supported: true, efforts: eff, mandatory };
    }
    ModelInfo {
        supported: true,
        efforts: lookup(PROVIDER_EFFORTS, st).flatten().map(strings),
        mandatory: st == "meta",
    }
}

/// Python `needs_responses`: gewünschte Stufe gibt es bei OpenAI nur über die Responses-API (z. B. `max`).
pub fn needs_responses(route: &Route, body: &Value, in_fmt: &str) -> bool {
    let Some((rl_levels, _)) = lookup(OPENAI_RESPONSES_LEVELS, &up_lower(route)) else {
        return false;
    };
    let Some(e) = spec(body, in_fmt).effort else {
        return false;
    };
    // Chat-Sicht: nur die Felder, die Python übergibt (keine params/reasoning_caps/ptype)
    let chat_route = Route {
        upstream_model: up_lower(route),
        reasoning_info: route.reasoning_info.clone(),
        base_url: route.base_url.clone(),
        upstream_api: route.upstream_api.clone(),
        ..Route::default()
    };
    let chat = model_info(&chat_route, "openai").efforts.unwrap_or_default();
    !chat.contains(&e) && rl_levels.contains(&e.as_str())
}
