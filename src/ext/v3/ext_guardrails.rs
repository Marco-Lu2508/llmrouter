//! Externe Guardrail-Engines (Presidio, Lakera, Azure AI Content Safety, eigener Webhook) – SSRF-sicher und mit
//! begrenzter Antwortgröße.
//!
//! Der Text geht an Dritte, noch bevor eine Route feststeht. Deshalb sagt jede Regel zu, wo sie ihn verarbeitet (`geo`)
//! und ob sie ihn speichert (`zdr`). Passt das nicht zu den Pflichten des Requests, wird nichts gesendet. Was dann (und bei
//! jedem anderen Fehler) gilt, entscheidet `on_error`: `block` (Vorgabe) sperrt, `allow` lässt ungeprüft durch.

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::proxy::hooks::GuardError;
use crate::proxy::util::read_limited;
use crate::{net, security};

/// Mehr Text wird nicht geprüft, sondern abgelehnt.
const MAX_TEXT: usize = 32_000;
/// Azure nimmt höchstens 10.000 Zeichen je Aufruf an.
const AZURE_CHARS: usize = 10_000;

/// Alle aktiven Regeln der Reihe nach prüfen. Err = Request sperren.
pub async fn check_all(user: &Row, key: &Row, body: &Value) -> Result<(), GuardError> {
    let rules = db::q(
        "SELECT id, engine, url, secret_enc, on_error, geo, zdr, language FROM external_guardrails WHERE enabled=1 AND (user_id IS NULL OR user_id=?) ORDER BY id",
        &[&user.i64("id")],
    );
    if rules.is_empty() {
        return Ok(());
    }
    let block = |status: i64, message: String| Err(GuardError { status, message, kind: Some("guardrail".into()) });
    let text = super::pii_vault::mask_if_on(&crate::ext::gw_guard::walk::texts(body).join("\n"));
    if text.is_empty() {
        return Ok(());
    }
    if text.len() > MAX_TEXT {
        return block(400, "Eingabe überschreitet externes Guardrail-Limit (32 KB)".into());
    }
    let (duties, zdr) = crate::proxy::prepare::body_duties(Some(user), Some(key), body);
    for r in &rules {
        let engine = r.str("engine");
        let fits = crate::core::geo::service_satisfies(&duties, r.str("geo")) && (!zdr || r.bool("zdr"));
        let failed = if !fits {
            Some((403, format!("Externes Guardrail ({engine}) erfüllt die Datenresidenz- oder ZDR-Pflicht dieses Requests nicht")))
        } else {
            match check(r, &text).await {
                Ok(false) => None,
                Ok(true) => return block(400, format!("Externes Guardrail blockiert (external_guardrail:{engine})")),
                Err(why) => Some((400, format!("Externes Guardrail blockiert (external_guardrail_error:{why})"))),
            }
        };
        if let Some((status, message)) = failed {
            tracing::warn!("Externes Guardrail {} ({engine}): {message}", r.i64("id"));
            // Auch wenn `allow` durchlässt: Eine ausgelassene Prüfung muss im Protokoll stehen.
            let blocks = r.str("on_error") != "allow";
            let why = if fits { "check_failed" } else { "residency_mismatch" };
            crate::ext::gw_guard::store::log_event(Some(user.i64("id")), Some(key.i64("id")), "external", if blocks { "block" } else { "skipped" }, &format!("{engine}: {why}"));
            if blocks {
                return block(status, message);
            }
        }
    }
    Ok(())
}

/// Anfragen einer Engine: Presidio braucht je Sprache einen Aufruf, Azure je Textstück.
fn payloads(engine: &str, languages: &str, text: &str) -> Vec<Value> {
    match engine {
        "lakera" => vec![json!({"messages": [{"role": "user", "content": text}]})],
        "presidio" => parse_languages(languages).unwrap_or_default().iter().map(|l| json!({"text": text, "language": l})).collect(),
        "azure_content_safety" => {
            let chars: Vec<char> = text.chars().collect();
            chars.chunks(AZURE_CHARS).map(|c| json!({"text": c.iter().collect::<String>()})).collect()
        }
        _ => vec![json!({"text": text})],
    }
}

/// Kommaliste zweistelliger Sprachcodes, z. B. `de, en`. None = ungültig oder leer.
pub fn parse_languages(raw: &str) -> Option<Vec<String>> {
    let l: Vec<String> = raw.split(',').map(|x| x.trim().to_ascii_lowercase()).filter(|x| !x.is_empty()).collect();
    let ok = (1..=5).contains(&l.len()) && l.iter().all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_lowercase()));
    ok.then_some(l)
}

/// Ok(true) = beanstandet, Err = Prüfung nicht möglich.
async fn check(r: &Row, text: &str) -> Result<bool, &'static str> {
    let engine = r.str("engine");
    let url = url::Url::parse(r.str("url")).map_err(|_| "invalid_url")?;
    net::public::check_url(&url).map_err(|_| "ssrf_blocked")?;
    let secret = security::decrypt(r.opt_str("secret_enc"));
    let bodies = payloads(engine, r.str("language"), text);
    if bodies.is_empty() {
        return Err("invalid_language");
    }
    for body in bodies {
        let mut rb = net::public::client().post(url.as_str()).timeout(std::time::Duration::from_secs(5));
        if !secret.is_empty() {
            rb = match engine {
                "azure_content_safety" => rb.header("Ocp-Apim-Subscription-Key", &secret),
                _ => rb.bearer_auth(&secret),
            };
        }
        let resp = rb.json(&body).send().await.map_err(|_| "unreachable")?;
        if !resp.status().is_success() {
            return Err("http_error");
        }
        let raw = read_limited(resp, 512 * 1024).await.map_err(|_| "response_too_large")?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| "invalid_json")?;
        if flagged(engine, &v) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Beanstandung in den Antwortformaten der Engines. Presidio liefert die Liste der gefundenen Entitäten.
fn flagged(engine: &str, v: &Value) -> bool {
    let yes = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
    yes("flagged")
        || yes("blocked")
        || v.get("action").and_then(Value::as_str).is_some_and(|a| a.eq_ignore_ascii_case("block"))
        || v.get("categoriesAnalysis")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|c| c.get("severity").and_then(Value::as_i64).unwrap_or(0) >= 4))
        || (engine == "presidio" && v.as_array().is_some_and(|a| !a.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_match_the_engines() {
        assert_eq!(payloads("lakera", "", "hi"), vec![json!({"messages": [{"role": "user", "content": "hi"}]})]);
        assert_eq!(payloads("presidio", "de, EN", "hi"), vec![json!({"text": "hi", "language": "de"}), json!({"text": "hi", "language": "en"})]);
        assert_eq!(payloads("azure_content_safety", "", &"ä".repeat(25_000)).len(), 3);
        assert!(parse_languages("deutsch").is_none() && parse_languages(" ").is_none());
    }

    #[test]
    fn verdicts() {
        assert!(flagged("lakera", &json!({"flagged": true})) && !flagged("lakera", &json!({"flagged": false})));
        assert!(flagged("presidio", &json!([{"entity_type": "PERSON"}])) && !flagged("presidio", &json!([])));
        assert!(flagged("azure_content_safety", &json!({"categoriesAnalysis": [{"category": "Hate", "severity": 4}]})));
    }
}
