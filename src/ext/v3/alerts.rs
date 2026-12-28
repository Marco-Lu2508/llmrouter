//! Multi-Channel-Alerting-Engine (HMAC-Webhook, Slack, Teams, Discord, PagerDuty).
//!
//! Alle ausgehenden Zustellungen laufen über `net::public::check_url` (SSRF-Schutz),
//! ohne automatische Redirects und mit `read_limited`.

use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::db::{self, RowExt};
use crate::{net, security};

type HmacSha256 = Hmac<Sha256>;

/// Berechnet `X-LR-Signature: sha256=<hex>`.
pub fn sign_payload(secret: &str, body: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Formatiert ein Alert-Event für den jeweiligen Zielkanal.
pub fn format_channel(channel: &str, event: &str, severity: &str, message: &str) -> Value {
    match channel {
        "slack" => json!({"text": format!("[{severity}] {event}: {message}")}),
        "discord" => json!({"content": format!("**[{severity}] {event}** — {message}")}),
        "teams" => json!({"text": format!("[{severity}] {event}: {message}")}),
        "pagerduty" => json!({
            "event_action": "trigger",
            "payload": {"summary": format!("{event}: {message}"), "severity": severity, "source": "llmrouter"}
        }),
        _ => json!({"event": event, "severity": severity, "message": message, "ts": db::now()}),
    }
}

/// Sendet ein Event asynchron an alle passenden, aktiven Alert-Regeln.
pub fn emit(event: String, severity: String, message: String) {
    let rules = db::q("SELECT id, channel, url, secret_enc FROM alert_rules WHERE enabled=1 AND (event_filter='' OR event_filter=?)", &[&event]);
    if rules.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let Ok(client) = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(10)).build() else {
            return;
        };
        for r in rules {
            let url_s = r.str("url");
            let Ok(u) = url::Url::parse(url_s) else { continue };
            if net::public::check_url(&u).is_err() {
                continue;
            }
            let payload = format_channel(r.str("channel"), &event, &severity, &message);
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            let mut rb = client.post(url_s).header("content-type", "application/json");
            let sec = security::decrypt(r.opt_str("secret_enc"));
            if !sec.is_empty() {
                rb = rb.header("x-lr-signature", sign_payload(&sec, &body));
            }
            if let Ok(resp) = rb.body(body).send().await {
                let _ = crate::proxy::util::read_limited(resp, 64 * 1024).await;
            }
        }
    });
}
