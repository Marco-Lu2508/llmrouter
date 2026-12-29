//! Kaskaden-Qualitäts-Routing: erst das günstige oder lokale Modell, bei schlechter Antwort das nächste.
//!
//! Aktiv mit Modell `router/cascade` oder Header `X-LR-Cascade: 1`. Die Stufen stehen unter Admin → Enterprise
//! (`cascade_models`); `X-LR-Cascade-Model` gibt ein einzelnes Ziel vor.
//!
//! Bewertet die Antwort der günstigeren/lokalen Stufe mit schnellem, deterministischem
//! Konfidenz-/Schema-/Verweigerungs-Check und eskaliert nur bei Bedarf auf die nächste Stufe.

use serde_json::Value;

use crate::core::models;
use crate::db::{self, Row, RowExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Escalate(&'static str),
}

/// Prüft eine Antwort für die Kaskaden-Eskalation (JSON-Validität, Tool-Calls, Verweigerung, Leere).
pub fn evaluate(text: &str, expect_json: bool, has_tool_calls: bool) -> Verdict {
    let t = text.trim();
    if t.is_empty() && !has_tool_calls {
        return Verdict::Escalate("empty_response");
    }
    // Ein Tool-Aufruf ohne Text ist auch im JSON-Modus eine vollständige Antwort.
    if expect_json && !(t.is_empty() && has_tool_calls) && serde_json::from_str::<Value>(t).is_err() {
        return Verdict::Escalate("invalid_json");
    }
    let low = t.to_lowercase();
    for refusal in [
        "ich kann dabei nicht helfen",
        "ich bin mir nicht sicher",
        "als ki-sprachmodell kann ich",
        "i cannot fulfill",
        "i'm unable to",
        "i don't have enough information",
    ] {
        if low.contains(refusal) {
            return Verdict::Escalate("low_confidence_or_refusal");
        }
    }
    Verdict::Accept
}

/// Modellname, der die eingerichtete Liste von vorn beginnt.
pub const MODEL: &str = "router/cascade";

/// Modellliste aus dem Admin-Formular: günstig/lokal zuerst, das stärkste zuletzt. Liefert die kanonischen Slugs.
pub fn parse_list(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for m in raw.split([',', '\n']).map(str::trim).filter(|m| !m.is_empty()) {
        let Some((row, _)) = models::resolve_model(m) else { return Err(format!("Kaskade: Modell '{m}' gibt es nicht")) };
        let slug = row.str("slug").to_string();
        if !out.contains(&slug) {
            out.push(slug);
        }
    }
    Ok(out)
}

/// Eingerichtete Stufen, die dieser Nutzer mit diesem Key benutzen darf. Datenresidenz prüft `prepare` je Stufe.
pub fn steps(user: &Row, key: &Row) -> Vec<String> {
    parse_list(&db::get_setting("cascade_models"))
        .unwrap_or_default()
        .into_iter()
        .filter(|m| models::model_rule(Some(user), m).is_ok() && crate::core::key_state(key, Some(m), false).1 != 403)
        .collect()
}

/// Wohin eskaliert wird, wenn die Antwort von `current` nichts taugt: das Modell aus `X-LR-Cascade-Model`, sonst die
/// Stufen nach `current` (steht es nicht in der Liste: alle).
pub fn next_steps(wanted: &str, current: &str, user: &Row, key: &Row) -> Vec<String> {
    // Aliasse und Suffixe auflösen, sonst eskaliert `gpt-4o-mini` von `openai/gpt-4o-mini` auf dasselbe Modell. Die Pflicht
    // aus einem Suffix (`:eu`) bleibt am Namen.
    let canon = |m: &str| models::resolve_model(m).map_or_else(|| m.to_string(), |(row, _)| row.str("slug").to_string());
    if !wanted.is_empty() {
        return if canon(wanted) == current { Vec::new() } else { vec![wanted.to_string()] };
    }
    let all = steps(user, key);
    let from = all.iter().position(|m| m == current).map_or(0, |i| i + 1);
    all.into_iter().skip(from).collect()
}

/// Verlangt der Request eine JSON-Antwort (`json_object` oder `json_schema`)?
pub fn wants_json(req: &Value) -> bool {
    matches!(req.pointer("/response_format/type").and_then(Value::as_str), Some("json_object" | "json_schema"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_mode_is_checked_but_tool_calls_pass() {
        assert!(wants_json(&json!({"response_format": {"type": "json_object"}})));
        assert!(wants_json(&json!({"response_format": {"type": "json_schema"}})));
        assert!(!wants_json(&json!({"response_format": {"type": "text"}})) && !wants_json(&json!({})));
        assert_eq!(evaluate("kein JSON", true, false), Verdict::Escalate("invalid_json"));
        assert_eq!(evaluate("{\"a\":1}", true, false), Verdict::Accept);
        assert_eq!(evaluate("", true, true), Verdict::Accept);
        assert_eq!(evaluate("", true, false), Verdict::Escalate("empty_response"));
    }
}
