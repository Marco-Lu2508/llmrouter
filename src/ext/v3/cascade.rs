//! Kaskaden-Qualitäts-Routing (`router/cascade`): Local-First → EU → Cloud.
//!
//! Bewertet die Antwort der günstigeren/lokalen Stufe mit schnellem, deterministischem
//! Konfidenz-/Schema-/Verweigerungs-Check und eskaliert nur bei Bedarf auf die nächste Stufe.

use serde_json::Value;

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
    if expect_json && serde_json::from_str::<Value>(t).is_err() {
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

/// Wählt die Reihenfolge der Kaskaden-Stufen (`local` → `eu` → `global`), nur innerhalb
/// der bereits erlaubten Geo-Duties des Requests.
pub fn tier_order(required_geo: &str) -> Vec<&'static str> {
    match required_geo {
        "local" => vec!["local"],
        "eu" | "eu+local" => vec!["local", "eu"],
        _ => vec!["local", "eu", "global"],
    }
}
