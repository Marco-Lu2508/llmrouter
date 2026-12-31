//! Einheiten für die deklarative Konfiguration: Geheimnis-Regeln und Schlüsselbildung.

use super::*;
use serde_json::json;

#[test]
fn plaintext_secret_rejected() {
    let bad = r#"{"version":1,"providers":[{"name":"p","base_url":"https://up.example.org","api_key":"klartext"}]}"#;
    assert!(parse_text(bad.as_bytes(), "x.yaml").is_err());
    let good = r#"{"version":1,"providers":[{"name":"p","base_url":"https://up.example.org","api_key":"${TEST_TOKEN}"}]}"#;
    unsafe { std::env::set_var("TEST_TOKEN", "test-token") };
    assert!(parse_text(good.as_bytes(), "x.yaml").is_ok());
}

#[test]
fn keys_stable() {
    let g = json!({"engine": "bedrock_guardrail", "url": "https://bedrock-runtime.eu-central-1.amazonaws.com", "config": {"guardrail_id": "abc"}});
    assert_eq!(guardrail_key(&g), "bedrock_guardrail|https://bedrock-runtime.eu-central-1.amazonaws.com|abc");
    let a = json!({"channel": "slack", "url": "https://hooks.example.org/x", "name": "ops"});
    assert_eq!(alert_key(&a), "slack|ops");
    let a2 = json!({"channel": "slack", "url": "https://hooks.example.org/x"});
    assert_eq!(alert_key(&a2), "slack|https://hooks.example.org/x");
}

#[test]
fn yaml_and_json_parse() {
    let y = "version: 1\nproviders:\n  - name: p\n    base_url: https://up.example.org\n";
    let v = parse_text(y.as_bytes(), "x.yaml").expect("yaml");
    assert_eq!(desired_map(&v).len(), 1);
    assert!(is_yaml_path("a.yml") && !is_yaml_path("a.json"));
}

/// Fehlermeldungen landen im Log: Sie nennen die Stelle, aber nie den Inhalt der Datei.
#[test]
fn yaml_errors_never_quote_the_file() {
    for bad in ["version: 1\nproviders:\n  - {name: a, api_key: geheimwert-abc\n", "version: 1\nversion: geheimwert-abc\n", "api_key: geheimwert-abc\n  x: [\n"] {
        let e = parse_text(bad.as_bytes(), "x.yaml").expect_err(bad);
        assert!(e.contains("x.yaml") && !e.contains("geheimwert"), "{e}");
    }
}

/// Typen kommen an wie in YAML 1.2: Zahlen, Wahrheitswerte, Anker; `on` und `no` bleiben Text.
#[test]
fn yaml_types_match_yaml_1_2() {
    let opt = serde_saphyr::options! { with_snippet: false, strict_booleans: true };
    let v: Value = serde_saphyr::from_str_with_options("a: 1\nb: 0.5\nc: true\nd: no\ne: '1'\nf: ~\ng: &x [1, 2]\nh: *x\n", opt).expect("yaml");
    assert_eq!(v, json!({"a": 1, "b": 0.5, "c": true, "d": "no", "e": "1", "f": null, "g": [1, 2], "h": [1, 2]}));
}

#[test]
fn redaction_survives_umlauts() {
    assert_eq!(redact_value("abcäöüßxyz"), "abcä…");
    assert_eq!(redact_value("😀😀😀😀😀😀😀😀😀"), "😀😀😀😀…");
    assert_eq!(redact_value("äöüäöü"), "…");
}
