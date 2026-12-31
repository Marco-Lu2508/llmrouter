//! Guardrail-Adapter: Ergebnis-Auswertung je Engine (reine Funktionen, ohne Netz).

use super::*;
use serde_json::json;

fn cfg(engine: &str, config: serde_json::Value, threshold: Option<f64>) -> Cfg {
    Cfg {
        engine: engine.into(),
        url: "https://example.invalid".into(),
        secret: String::new(),
        action: Action::Block,
        direction: Direction::Input,
        threshold,
        timeout_ms: 5000,
        extra: json!({}),
        config,
    }
}

#[test]
fn presidio_score_threshold() {
    let v = json!([{"entity_type": "PERSON", "score": 0.9}, {"entity_type": "EMAIL_ADDRESS", "score": 0.4}]);
    let c = cfg("presidio", json!({}), Some(0.6));
    assert_eq!(verdict("presidio", &c, &v).hits, vec!["PERSON".to_string()]);
    let c2 = cfg("presidio", json!({}), None);
    assert_eq!(verdict("presidio", &c2, &v).hits.len(), 2);
    assert!(verdict("presidio", &c2, &json!([])).hits.is_empty());
}

#[test]
fn azure_severity_and_blocklist() {
    let c = cfg("azure_content_safety", json!({}), None);
    let v = json!({"categoriesAnalysis": [{"category": "Hate", "severity": 2}, {"category": "Sexual", "severity": 0}]});
    assert!(verdict("azure_content_safety", &c, &v).hits.is_empty());
    let v2 = json!({"categoriesAnalysis": [{"category": "Hate", "severity": 4}]});
    assert_eq!(verdict("azure_content_safety", &c, &v2).hits, vec!["Hate".to_string()]);
    let v3 = json!({"blocklistsMatch": [{"blocklistName": "strict"}], "categoriesAnalysis": []});
    assert_eq!(verdict("azure_content_safety", &c, &v3).hits, vec!["strict".to_string()]);
    // Acht Stufen: 6 = hoch, 4 = mittel (kein Treffer ohne explizite Schwelle)
    let c8 = cfg("azure_content_safety", json!({}), None);
    let v8 = json!({"outputType": "EightSeverityLevels", "categoriesAnalysis": [{"category": "Violence", "severity": 6}]});
    assert_eq!(verdict("azure_content_safety", &c8, &v8).hits, vec!["Violence".to_string()]);
    let v8b = json!({"outputType": "EightSeverityLevels", "categoriesAnalysis": [{"category": "Violence", "severity": 4}]});
    assert!(verdict("azure_content_safety", &c8, &v8b).hits.is_empty());
}

#[test]
fn azure_shields() {
    let c = cfg("azure_prompt_shields", json!({}), None);
    let v = json!({"userPromptAnalysis": {"attackDetected": true}, "documentsAnalysis": [{"attackDetected": false}]});
    assert_eq!(verdict("azure_prompt_shields", &c, &v).hits, vec!["userPromptAttack".to_string()]);
    let v2 = json!({"userPromptAnalysis": {"attackDetected": false}, "documentsAnalysis": [{"attackDetected": true}]});
    assert_eq!(verdict("azure_prompt_shields", &c, &v2).hits, vec!["documentAttack".to_string()]);
}

#[test]
fn bedrock_intervened_and_full() {
    let c = cfg("bedrock_guardrail", json!({}), None);
    let v = json!({"action": "GUARDRAIL_INTERVENED"});
    assert_eq!(verdict("bedrock_guardrail", &c, &v).hits, vec!["guardrail_intervened".to_string()]);
    let v2 = json!({"action": "NONE", "assessments": [{"contentPolicy": {"filters": [{"type": "HATE", "detected": true}]}, "sensitiveInformationPolicy": {"piiEntities": [{"type": "EMAIL", "detected": true}]}}]});
    let h = verdict("bedrock_guardrail", &c, &v2).hits;
    assert!(h.contains(&"HATE".to_string()) && h.contains(&"EMAIL".to_string()), "{h:?}");
}

#[test]
fn model_armor_states() {
    let c = cfg("model_armor", json!({}), None);
    let v = json!({"sanitizationResult": {"filterMatchState": "MATCH_FOUND", "filterResults": {"csam": {"csamFilterFilterResult": {"matchState": "NO_MATCH_FOUND"}}}}});
    assert!(verdict("model_armor", &c, &v).flagged());
    let v2 = json!({"sanitizationResult": {"filterMatchState": "NO_MATCH_FOUND", "filterResults": {}}});
    assert!(!verdict("model_armor", &c, &v2).flagged());
}

#[test]
fn payloads_per_engine() {
    let mut c = cfg("azure_content_safety", json!({"blocklist_names": ["strict"]}), None);
    c.config = json!({"blocklist_names": ["strict"]});
    let b = payloads(&c, "", &"ä".repeat(25_000));
    assert_eq!(b.len(), 3);
    assert_eq!(b[0]["blocklistNames"], json!(["strict"]));
    let c2 = cfg("model_armor", json!({}), None);
    assert_eq!(payloads(&c2, "", "hi")[0], json!({"userPromptData": {"text": "hi"}}));
    let mut c3 = cfg("model_armor", json!({}), None);
    c3.direction = Direction::Output;
    assert_eq!(payloads(&c3, "", "hi")[0], json!({"modelResponseData": {"text": "hi"}}));
    let c4 = cfg("presidio", json!({}), Some(0.5));
    let pb = payloads(&c4, "de, EN", "hi");
    assert_eq!(pb.len(), 2);
    assert_eq!(pb[0]["score_threshold"], json!(0.5));
}
