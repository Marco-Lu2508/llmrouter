//! Externe Guardrail-Engine-Adapter (Presidio, Lakera, Azure AI Content Safety,
//! Google Model Armor, Custom-HTTP-Judge) — alle SSRF-sicher & `read_limited`.
//!
//! Default ist **Fail-Closed** (`on_error = "block"`). Nur explizit konfiguriertes
//! `on_error = "allow"` darf bei Timeout/Fehler durchlassen.

use serde_json::{Value, json};

use crate::proxy::util::read_limited;
use crate::{db, net, security};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtVerdict {
    Allow,
    Block(String),
}

/// Ruft eine konfigurierte externe Guardrail-Engine auf.
pub async fn check_external(engine: &str, url_str: &str, secret_enc: &str, on_error: &str, text: &str) -> ExtVerdict {
    let fail_closed = on_error != "allow";
    let fail = |msg: &str| {
        if fail_closed {
            ExtVerdict::Block(format!("external_guardrail_error:{msg}"))
        } else {
            ExtVerdict::Allow
        }
    };
    let Ok(u) = url::Url::parse(url_str) else {
        return fail("invalid_url");
    };
    if net::public::check_url(&u).is_err() {
        return fail("ssrf_blocked");
    }
    let Ok(client) = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(5)).build() else {
        return fail("client_error");
    };
    let secret = security::decrypt(Some(secret_enc));
    let body = match engine {
        "lakera" => json!({"input": text}),
        "presidio" => json!({"text": text, "language": "de"}),
        "azure_content_safety" => json!({"text": text}),
        _ => json!({"text": text}),
    };
    let mut rb = client.post(url_str).header("content-type", "application/json");
    if !secret.is_empty() {
        rb = match engine {
            "azure_content_safety" => rb.header("Ocp-Apim-Subscription-Key", &secret),
            _ => rb.bearer_auth(&secret),
        };
    }
    let Ok(resp) = rb.json(&body).send().await else {
        return fail("unreachable");
    };
    if !resp.status().is_success() {
        return fail("http_error");
    }
    let Ok(raw) = read_limited(resp, 512 * 1024).await else {
        return fail("response_too_large");
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return fail("invalid_json");
    };
    // Gemeinsame Block-Kriterien der unterstützten Engines:
    let flagged = v.get("flagged").and_then(Value::as_bool).unwrap_or(false)
        || v.get("blocked").and_then(Value::as_bool).unwrap_or(false)
        || v.get("action").and_then(Value::as_str).is_some_and(|a| a.eq_ignore_ascii_case("block"))
        || v.get("categoriesAnalysis")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|c| c.get("severity").and_then(Value::as_i64).unwrap_or(0) >= 4))
        || v.as_array().is_some_and(|a| !a.is_empty() && engine == "presidio");
    if flagged {
        ExtVerdict::Block(format!("external_guardrail:{engine}"))
    } else {
        ExtVerdict::Allow
    }
}

/// Lädt aktive externe Guardrail-Regeln aus `external_guardrails` und prüft sie der Reihe nach.
pub async fn check_all_for_user(user_id: i64, text: &str) -> ExtVerdict {
    use crate::db::RowExt;
    let rows = db::q(
        "SELECT engine, url, secret_enc, on_error FROM external_guardrails WHERE enabled=1 AND (user_id IS NULL OR user_id=?)",
        &[&user_id],
    );
    for r in rows {
        let res = check_external(r.str("engine"), r.str("url"), r.str("secret_enc"), r.str("on_error"), text).await;
        if matches!(res, ExtVerdict::Block(_)) {
            return res;
        }
    }
    ExtVerdict::Allow
}
