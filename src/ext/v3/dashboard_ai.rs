//! Schnellauswertung für Admins (`/api/v1/admin/assistant`): Stichwörter einer Frage wählen eine fertige Statistik.
//!
//! Kein Sprachmodell und kein freies SQL – nur die festen Read-Only-Abfragen unten. Die Antwort sagt mit
//! `engine: "keywords"` und `matched`, ob ein Stichwort erkannt wurde; sonst kommen die Kosten je Modell.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::db::{self, RowExt};

use super::admin_auth::AdminJson;

struct Topic {
    name: &'static str,
    /// Ganze Wörter; mit `*` am Ende zählt der Wortanfang.
    words: &'static [&'static str],
    /// Liefert `label` und `val`; `?1` = Beginn des Zeitraums.
    sql: &'static str,
}

/// Reihenfolge = Vorrang, wenn mehrere Stichwörter vorkommen.
const TOPICS: &[Topic] = &[
    Topic {
        name: "errors_by_provider",
        words: &["fehler*", "error*", "ausfall*", "ausfälle*"],
        sql: "SELECT COALESCE(provider, 'unknown') AS label, COUNT(*) AS val FROM usage WHERE ts >= ?1 AND status >= 400 GROUP BY provider ORDER BY val DESC LIMIT 10",
    },
    Topic {
        name: "guardrail_events",
        words: &["guardrail*", "pii", "block*", "geblockt*", "blockiert*"],
        sql: "SELECT kind AS label, COUNT(*) AS val FROM guardrail_events WHERE ts >= ?1 GROUP BY kind ORDER BY val DESC LIMIT 10",
    },
    Topic {
        name: "shadow_latency_ms",
        words: &["shadow*"],
        sql: "SELECT shadow_model AS label, COALESCE(AVG(shadow_ms), 0) AS val FROM shadow_results WHERE ts >= ?1 GROUP BY shadow_model ORDER BY val ASC LIMIT 10",
    },
    Topic {
        name: "subscription_usage",
        words: &["abo", "abos", "abonnement*", "plan", "pläne", "plans", "subscription*"],
        sql: "SELECT plan_name AS label, COALESCE(SUM(used_usd), 0) AS val FROM user_subscriptions WHERE ?1 IS NOT NULL GROUP BY plan_name ORDER BY val DESC LIMIT 10",
    },
    Topic {
        name: "active_alert_rules",
        words: &["alert*", "alarm*"],
        sql: "SELECT channel AS label, COUNT(*) AS val FROM alert_rules WHERE enabled=1 AND ?1 IS NOT NULL GROUP BY channel ORDER BY val DESC LIMIT 10",
    },
    Topic {
        name: "avg_latency_ms_by_provider",
        words: &["latency", "latenz*", "ttft", "schnell*", "langsam*", "fastest", "faster", "slow*"],
        sql: "SELECT COALESCE(provider, 'unknown') AS label, COALESCE(AVG(latency_ms), 0) AS val FROM usage WHERE ts >= ?1 AND latency_ms IS NOT NULL GROUP BY provider ORDER BY val ASC LIMIT 10",
    },
    Topic {
        name: "daily_spend",
        words: &["täglich*", "daily", "tagesverlauf", "tageweise"],
        sql: "SELECT strftime('%Y-%m-%d', ts, 'unixepoch') AS label, COALESCE(SUM(cost), 0) AS val FROM usage WHERE ts >= ?1 GROUP BY label ORDER BY label ASC LIMIT 91",
    },
    Topic {
        name: "spend_by_provider",
        words: &["provider*", "anbieter*"],
        sql: "SELECT COALESCE(provider, 'unknown') AS label, COALESCE(SUM(cost), 0) AS val FROM usage WHERE ts >= ?1 GROUP BY provider ORDER BY val DESC LIMIT 10",
    },
];

const DEFAULT: Topic = Topic {
    name: "cost_by_model",
    words: &[],
    sql: "SELECT COALESCE(model, 'unknown') AS label, COALESCE(SUM(cost), 0) AS val FROM usage WHERE ts >= ?1 GROUP BY model ORDER BY val DESC LIMIT 10",
};

/// Passende Statistik zu einer Frage. Verglichen werden ganze Wörter: „geplant“ meint kein Abo, „Montag“ keinen Tagesverlauf.
fn topic_of(question: &str) -> Option<&'static Topic> {
    let q = question.to_lowercase();
    let words: Vec<&str> = q.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let has = |pat: &str| match pat.strip_suffix('*') {
        Some(pre) => words.iter().any(|w| w.starts_with(pre)),
        None => words.contains(&pat),
    };
    // „pro Tag“ will einen Verlauf, „in den letzten 7 Tagen“ nennt nur einen Zeitraum.
    let per_day = words.windows(2).any(|w| {
        matches!(w[0], "pro" | "je" | "nach" | "jeden" | "per" | "by" | "each" | "every") && matches!(w[1], "tag" | "tage" | "tagen" | "day" | "days")
    });
    TOPICS.iter().find(|t| t.words.iter().any(|p| has(p)) || (per_day && t.name == "daily_spend"))
}

/// POST /api/v1/admin/assistant – `{"question": "...", "days": 7}`
pub async fn assistant_handler(AdminJson(_, v): AdminJson) -> Response {
    let days = v.get("days").and_then(Value::as_f64).filter(|x| x.is_finite()).unwrap_or(7.0).clamp(1.0, 90.0);
    let found = topic_of(v.get("question").and_then(Value::as_str).unwrap_or(""));
    let t = found.unwrap_or(&DEFAULT);
    let rows = db::q(t.sql, &[&(db::now() - days * 86400.0)]);
    let series: Vec<Value> = rows.iter().map(|r| json!({"label": r.str("label"), "value": r.get("val")})).collect();
    let body = json!({"topic": t.name, "engine": "keywords", "matched": found.is_some(), "days": days, "read_only": true, "series": series});
    (StatusCode::OK, Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_whole_words_only() {
        let t = |q: &str| topic_of(q).map(|t| t.name);
        for q in ["Was war am Montag los?", "Ist das so geplant?", "Kosten im Subnet", "Welches Modell war am Freitag teuer?", "Betrag"] {
            assert_eq!(t(q), None, "{q}");
        }
        assert_eq!(t("Welche Fehler hatten meine Provider?"), Some("errors_by_provider"));
        assert_eq!(t("Was kosten meine Provider nach Tagen?"), Some("daily_spend"));
        assert_eq!(t("Kosten pro Tag"), Some("daily_spend"));
        assert_eq!(t("Provider-Kosten der letzten 7 Tage"), Some("spend_by_provider"));
        assert_eq!(t("Welcher Plan läuft?"), Some("subscription_usage"));
        assert_eq!(t("Fehlerquote"), Some("errors_by_provider"));
    }
}
