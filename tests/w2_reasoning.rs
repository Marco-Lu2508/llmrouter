//! Reasoning (W2): Vergleich mit den Python-Ausgaben aus tests/fixtures/w2_reasoning_vectors.json
//! (erzeugt von tests/fixtures/gen_w2_reasoning_vectors.py) plus Tests gleichen Namens aus tests/test_pin_first.py.
use llmrouter::core::route::Route;
use llmrouter::reasoning::{self, Spec};
use serde_json::{Map, Value, json};

fn load() -> Value {
    serde_json::from_str(include_str!("fixtures/w2_reasoning_vectors.json")).expect("w2_reasoning_vectors.json")
}

/// Route aus einem Vektor-Eintrag (Felder wie `make_route` im Generator).
fn route_of(d: &Value, name: &str) -> Route {
    let r = &d["routes"][name];
    let s = |k: &str| r.get(k).and_then(Value::as_str).map(str::to_string);
    Route {
        base_url: s("base_url").unwrap_or_default(),
        upstream_model: s("upstream_model").unwrap_or_default(),
        ptype: s("ptype").unwrap_or_default(),
        reasoning_info: s("reasoning_info"),
        params: s("params"),
        reasoning_caps: s("reasoning_caps"),
        upstream_api: s("upstream_api"),
        ..Route::default()
    }
}

/// `Spec` → JSON in Python-Form {effort, off, exclude}.
fn spec_json(s: &Spec) -> Value {
    json!({"effort": s.effort, "off": s.off, "exclude": s.exclude})
}

/// Sammelt Abweichungen statt beim ersten Fehler abzubrechen (wie `util::Diffs` in dialects).
#[derive(Default)]
struct Diffs(Vec<String>);

impl Diffs {
    fn eq(&mut self, what: &str, got: &Value, want: &Value) {
        if got != want {
            self.0.push(format!("{what}\n  rust:   {got}\n  python: {want}"));
        }
    }
    fn done(self) {
        assert!(self.0.is_empty(), "{} Abweichung(en):\n{}", self.0.len(), self.0.join("\n"));
    }
}

fn map_of(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

#[test]
fn vectors_match_python() {
    let d = load();
    let mut diffs = Diffs::default();

    for c in d["levels"].as_array().into_iter().flatten() {
        let name = c["route"].as_str().unwrap_or_default();
        let got = reasoning::levels(Some(&route_of(&d, name))).unwrap_or(Value::Null);
        diffs.eq(&format!("levels[{name}]"), &got, &c["out"]);
    }
    for c in d["public"].as_array().into_iter().flatten() {
        let name = c["route"].as_str().unwrap_or_default();
        let got = reasoning::public(Some(&route_of(&d, name))).unwrap_or(Value::Null);
        diffs.eq(&format!("public[{name}]"), &got, &c["out"]);
    }

    // apply_oa: Eingangs-Payload = Basisfelder + Body; `c["payload"]` ist das Python-Ergebnis nach apply_oa.
    for c in d["apply"].as_array().into_iter().flatten() {
        let name = c["route"].as_str().unwrap_or_default();
        let route = route_of(&d, name);
        let body = &c["body"];
        let mut p = map_of(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}));
        for (k, v) in map_of(body) {
            p.insert(k, v);
        }
        let s = reasoning::apply_oa(&mut p, body, "openai", &route);
        let label = format!("apply[{name} {body}]");
        diffs.eq(&format!("{label}.payload"), &Value::Object(p), &c["payload"]);
        diffs.eq(&format!("{label}.spec"), &spec_json(&s), &c["spec"]);
    }
    for c in d["needs_responses"].as_array().into_iter().flatten() {
        let name = c["route"].as_str().unwrap_or_default();
        let got = reasoning::needs_responses(&route_of(&d, name), &c["body"], "openai");
        diffs.eq(&format!("needs_responses[{name} {}]", c["body"]), &json!(got), &c["out"]);
    }
    for c in d["spec"].as_array().into_iter().flatten() {
        let got = reasoning::spec(&c["body"], c["in_fmt"].as_str().unwrap_or("openai"));
        diffs.eq(&format!("spec[{}]", c["body"]), &spec_json(&got), &c["out"]);
    }
    for c in d["parse_allowed"].as_array().into_iter().flatten() {
        let text = c["text"].as_str().unwrap_or_default();
        let got = reasoning::parse_allowed(text).map(|v| json!(v)).unwrap_or(Value::Null);
        diffs.eq(&format!("parse_allowed[{text}]"), &got, &c["out"]);
    }
    for c in d["fit_budget"].as_array().into_iter().flatten() {
        let model = c["model"].as_str().unwrap_or_default();
        let route = Route {
            ptype: "openai".into(),
            base_url: "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1".into(),
            upstream_model: model.into(),
            ..Route::default()
        };
        let mut p = map_of(&c["in"]);
        reasoning::fit_budget(&mut p, &route);
        diffs.eq(&format!("fit_budget[{model} {}]", c["in"]), &Value::Object(p), &c["out"]);
    }
    diffs.done();
}

fn qwen_route(model: &str) -> Route {
    Route {
        ptype: "openai".into(),
        base_url: "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1".into(),
        upstream_model: model.into(),
        ..Route::default()
    }
}

/// Port von tests/test_pin_first.py::test_qwen_thinking_budget_fits_max_tokens (gleiche Asserts).
#[test]
fn test_qwen_thinking_budget_fits_max_tokens() {
    let route = qwen_route("qwen3.7-plus");
    let mut p = map_of(&json!({"max_completion_tokens": 16}));
    reasoning::fit_budget(&mut p, &route);
    assert!(p.get("enable_thinking") == Some(&Value::Bool(false)) && !p.contains_key("thinking_budget"));
    let mut p = map_of(&json!({"max_completion_tokens": 4000}));
    reasoning::fit_budget(&mut p, &route);
    assert_eq!(p["thinking_budget"], json!(3999));
    let mut p = map_of(&json!({"max_completion_tokens": 16, "enable_thinking": true}));
    reasoning::fit_budget(&mut p, &route);
    assert!(p["thinking_budget"] == json!(15) && p["enable_thinking"] == json!(true));
    let mut p = map_of(&json!({"max_completion_tokens": 100000}));
    reasoning::fit_budget(&mut p, &route);
    assert!(!p.contains_key("thinking_budget"));
    let mut p = map_of(&json!({"max_completion_tokens": 16}));
    reasoning::fit_budget(&mut p, &qwen_route("deepseek-v4-pro"));
    assert_eq!(Value::Object(p), json!({"max_completion_tokens": 16}));
    let mut p = map_of(&json!({"max_completion_tokens": 16}));
    let deepinfra = Route { base_url: "https://api.deepinfra.com/v1/openai".into(), ..qwen_route("qwen3.7-plus") };
    reasoning::fit_budget(&mut p, &deepinfra);
    assert_eq!(Value::Object(p), json!({"max_completion_tokens": 16}));
}
