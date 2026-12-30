//! Tests für transforms (middle-out), autorouter und rcache: Vergleich gegen die Python-Vektoren
//! (tests/fixtures/w2_xform_vectors.json, erzeugt von tests/fixtures/gen_w2_xform_vectors.py).
//! Alle Funktionen sind rein bzw. nutzen nur die Fixture-DB (leer) → kein Netz, keine Kosten.

mod common;

use axum::http::HeaderMap;
use llmrouter::autorouter;
use llmrouter::rcache;
use llmrouter::transforms;
use serde_json::Value;

const VECTORS: &str = include_str!("fixtures/w2_xform_vectors.json");

fn doc() -> Value {
    serde_json::from_str(VECTORS).expect("vectors json")
}

fn cases(d: &Value, key: &str) -> Vec<Value> {
    d[key].as_array().cloned().unwrap_or_default()
}

fn headers(pairs: &Value) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs.as_object().into_iter().flatten() {
        h.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).expect("header name"),
            axum::http::HeaderValue::from_str(v.as_str().unwrap_or("")).expect("header value"),
        );
    }
    h
}

#[test]
fn transforms_match_python() {
    common::init_env();
    let d = doc();
    let mut n = 0;
    for c in cases(&d, "transforms") {
        let name = c["name"].as_str().unwrap();
        let body = c["body"].clone();
        let (out, info) = transforms::apply(&body, c["endpoint"].as_str().unwrap(), c["slug"].as_str().unwrap(), c["target"].as_i64().unwrap());
        assert_eq!(out, c["out_body"], "body mismatch: {name}");
        assert_eq!(info.removed, c["info"]["removed"].as_i64().unwrap(), "removed: {name}");
        assert_eq!(info.truncated, c["info"]["truncated"].as_i64().unwrap(), "truncated: {name}");
        assert_eq!(info.before, c["info"]["before"].as_i64().unwrap(), "before: {name}");
        assert_eq!(info.after, c["info"]["after"].as_i64().unwrap(), "after: {name}");
        assert!(c["src_unchanged"].as_bool().unwrap(), "fixture must be unchanged: {name}");
        n += 1;
    }
    assert!(n >= 8);
}

#[test]
fn enabled_match_python() {
    let d = doc();
    for c in cases(&d, "enabled") {
        let mx = c["max_ctx"].as_i64();
        assert_eq!(transforms::enabled(&c["body"], mx), c["enabled"].as_bool().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn difficulty_match_python() {
    common::init_env();
    let d = doc();
    for c in cases(&d, "difficulty") {
        let (tier, why) = autorouter::difficulty(&c["body"], c["endpoint"].as_str().unwrap(), c["prompt_tokens"].as_i64().unwrap());
        assert_eq!(tier, c["tier"].as_str().unwrap(), "tier: {}", c["name"]);
        let want: Vec<String> = c["why"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        assert_eq!(why, want, "why: {}", c["name"]);
    }
}

#[test]
fn wants_match_python() {
    let d = doc();
    for c in cases(&d, "wants") {
        let body = serde_json::json!({"model": c["model"]});
        assert_eq!(autorouter::wants(&body), c["wants"].as_bool().unwrap(), "model={}", c["model"]);
    }
}

#[test]
fn glob_match_fnmatch_cases() {
    assert!(autorouter::glob_match("auto/*", "auto/cheap"));
    assert!(!autorouter::glob_match("auto/*", "other/cheap"));
    assert!(autorouter::glob_match("gpt-?", "gpt-5"));
    assert!(autorouter::glob_match("[ab]x", "bx"));
    assert!(!autorouter::glob_match("[!ab]x", "bx"));
    assert!(autorouter::glob_match("[!ab]x", "cx"));
    for (p, s, want) in [
        ("*", "", true), ("", "", true), ("", "a", false), ("a", "", false), ("a*b*c", "aXbYbZc", true), ("a*b*c", "aXbYbZ", false), ("**/x", "a/b/x", true),
        ("*-mini", "openai/gpt-mini-mini", true), ("?", "ä", true), ("??", "ä", false), ("*ö?", "xxößy", false), ("*ö?", "xxöß", true),
        ("gpt-[4-5]", "gpt-5", true), ("gpt-[4-5]", "gpt-6", false), ("[^ab]x", "cx", true), ("[^ab]x", "ax", false), ("[a-]", "-", true), ("[]a]", "]", true),
        // Früher lief der Inhalt durch die Regex-Engine: Schnittmengen, umgekehrte Bereiche und Klassen hatten Sonderbedeutung
        ("[a&&b]", "&", true), ("[z-a]", "m", false), ("[[:alpha:]]", "x", false), ("[\\d]", "5", false), ("[\\d]", "d", true),
        ("a[b", "a[b", true), ("a.c", "abc", false), ("A*", "abc", false), ("x\ny*", "x\nyz", true),
    ] {
        assert_eq!(autorouter::glob_match(p, s), want, "{p:?} {s:?}");
    }
    // Viele Sterne bleiben schnell
    assert!(!autorouter::glob_match(&"a*".repeat(40), &format!("{}b", "a".repeat(39))));
}

#[test]
fn rcache_keys_match_python() {
    common::init_env();
    let d = doc();
    let r = &d["rcache"];
    let body = serde_json::json!({"model": "m/a", "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "Frage A"}],
        "temperature": 0.2, "stream": true, "cache": true, "metadata": {"x": 1}});
    let (k, scope, txt) = rcache::keys(7, "chat", &body);
    assert_eq!(k, r["keys"]["k"].as_str().unwrap());
    assert_eq!(scope, r["keys"]["scope"].as_str().unwrap());
    assert_eq!(txt, r["keys"]["txt"].as_str().unwrap());
    let body2 = serde_json::json!({"model": "m/a", "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "Frage B"}],
        "temperature": 0.2, "stream": true, "cache": true, "metadata": {"x": 1}});
    let (k2, scope2, _) = rcache::keys(7, "chat", &body2);
    assert_eq!(k2, r["keys"]["k_changed_question"].as_str().unwrap());
    assert_eq!(scope2, r["keys"]["scope_changed_question"].as_str().unwrap());
    assert_eq!(scope == scope2, r["keys"]["scope_equal_question_change"].as_bool().unwrap());
    let (k3, _, _) = rcache::keys(8, "chat", &body);
    assert_eq!(k3, r["keys"]["k_other_user"].as_str().unwrap());
}

#[test]
fn rcache_cos_match_python() {
    let d = doc();
    let want = d["rcache"]["cos"].as_array().unwrap();
    let got = [
        rcache::cos(&[1.0, 0.0], &[1.0, 0.0]),
        rcache::cos(&[1.0, 0.0], &[0.0, 1.0]),
        rcache::cos(&[], &[1.0]),
        rcache::cos(&[0.0, 0.0], &[1.0, 1.0]),
    ];
    for (g, w) in got.iter().zip(want) {
        assert_eq!(*g, w.as_f64().unwrap());
    }
}

#[test]
fn rcache_wanted_match_python() {
    let d = doc();
    for c in cases(&d, "wanted") {
        let h = headers(&c["headers"]);
        let mode = c["mode"].as_str().unwrap();
        let got = rcache::wanted_with(mode, &h, &c["body"], c["endpoint"].as_str().unwrap());
        match &c["opts"] {
            Value::Null => assert!(got.is_none(), "expected None: {}", mode),
            o => {
                let g = got.expect("expected opts");
                assert_eq!(g.ttl, o["ttl"].as_i64().unwrap());
                assert_eq!(g.semantic, o["semantic"].as_bool().unwrap());
                assert_eq!(g.threshold, o["threshold"].as_f64().unwrap());
                assert_eq!(g.read, o["read"].as_bool().unwrap());
                assert_eq!(g.write, o["write"].as_bool().unwrap());
            }
        }
    }
}
