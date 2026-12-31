//! Multi-Channel-Alerting-Engine (HMAC-Webhook, Slack, Teams, Discord, PagerDuty).
//!
//! Alle ausgehenden Zustellungen laufen über eine begrenzte Hintergrund-Queue (256 Events),
//! Concurrency-Cap (4), Retry mit exponentiellem Backoff (0.5 s / 2 s / 5 s) und
//! `net::public::check_url` (SSRF-Schutz, ohne Redirects, mit `read_limited`).

use std::collections::VecDeque;
use std::sync::{LazyLock, OnceLock};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::{Semaphore, mpsc};

use crate::db::{self, RowExt};
use crate::{net, security};

type HmacSha256 = Hmac<Sha256>;

const QUEUE_CAP: usize = 256;
const MAX_CONCURRENT: usize = 4;
const MAX_DELIVERY_LOG: usize = 100;
const RETRY_DELAYS_MS: [u64; 3] = [0, 500, 2000];

struct AlertJob {
    rule_id: i64,
    channel: String,
    url: String,
    secret_enc: Option<String>,
    event: String,
    severity: String,
    message: String,
}

static QUEUE_TX: OnceLock<mpsc::Sender<AlertJob>> = OnceLock::new();
static DELIVERY_LOG: LazyLock<Mutex<VecDeque<Value>>> = LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_DELIVERY_LOG)));

fn record_delivery(rule_id: i64, event: &str, channel: &str, status: u16, ok: bool, attempts: usize, error: &str) {
    let mut log = DELIVERY_LOG.lock();
    if log.len() >= MAX_DELIVERY_LOG {
        log.pop_front();
    }
    log.push_back(json!({
        "ts": db::now(),
        "rule_id": rule_id,
        "event": event,
        "channel": channel,
        "status": status,
        "ok": ok,
        "attempts": attempts,
        "error": error,
    }));
}

/// Liefert die letzten Alert-Zustellergebnisse (neueste zuerst).
pub fn recent_deliveries() -> Vec<Value> {
    DELIVERY_LOG.lock().iter().rev().cloned().collect()
}

fn ensure_worker() -> Option<&'static mpsc::Sender<AlertJob>> {
    if let Some(tx) = QUEUE_TX.get() {
        return Some(tx);
    }
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let (tx, mut rx) = mpsc::channel::<AlertJob>(QUEUE_CAP);
    if QUEUE_TX.set(tx).is_err() {
        return QUEUE_TX.get();
    }
    handle.spawn(async move {
        let sem = std::sync::Arc::new(Semaphore::new(MAX_CONCURRENT));
        while let Some(job) = rx.recv().await {
            let Ok(permit) = sem.clone().acquire_owned().await else { break };
            tokio::spawn(async move {
                let _p = permit;
                deliver_with_retry(job).await;
            });
        }
    });
    QUEUE_TX.get()
}

async fn deliver_with_retry(job: AlertJob) {
    let Ok(u) = url::Url::parse(&job.url) else {
        record_delivery(job.rule_id, &job.event, &job.channel, 0, false, 0, "invalid url");
        return;
    };
    if net::public::check_url(&u).is_err() {
        record_delivery(job.rule_id, &job.event, &job.channel, 0, false, 0, "url blocked by ssrf guard");
        return;
    }
    let client = crate::net::public::client();
    let mut payload = format_channel(&job.channel, &job.event, &job.severity, &job.message);
    let sec = security::decrypt(job.secret_enc.as_deref());
    let is_pagerduty = job.channel == "pagerduty";
    if is_pagerduty {
        payload["routing_key"] = json!(sec); // Events API v2: der Routing-Key steht im Body, nicht in einem Header
    }
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    let mut last_status = 0u16;
    let mut last_err = String::new();
    let mut attempts = 0;
    for (idx, delay_ms) in RETRY_DELAYS_MS.iter().enumerate() {
        attempts = idx + 1;
        if *delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(*delay_ms)).await;
        }
        let ts = crate::db::now() as i64;
        let mut rb = client
            .post(&job.url)
            .timeout(Duration::from_secs(10))
            .header("content-type", "application/json")
            .header("x-llmrouter-timestamp", ts)
            .header("x-llmrouter-event-id", delivery_id(&job));
        if !sec.is_empty() && !is_pagerduty {
            // Bestehende Signatur unverändert; zweite Signatur über "<timestamp>.<body>" (Replay-Schutz).
            rb = rb.header("x-lr-signature", sign_payload(&sec, &body));
            rb = rb.header("x-llmrouter-signature-timestamp", sign_timestamped_payload(&sec, &ts.to_string(), &body));
        }
        match rb.body(body.clone()).send().await {
            Ok(resp) => {
                last_status = resp.status().as_u16();
                let _ = crate::proxy::util::read_limited(resp, 64 * 1024).await;
                if (200..300).contains(&last_status) {
                    record_delivery(job.rule_id, &job.event, &job.channel, last_status, true, idx + 1, "");
                    return;
                }
                last_err = format!("http {last_status}");
                if last_status < 500 && last_status != 429 {
                    break; // 4xx (außer 429) nicht blind wiederholen
                }
            }
            Err(_) => {
                last_status = 0;
                last_err = "network error".into();
            }
        }
    }
    record_delivery(job.rule_id, &job.event, &job.channel, last_status, false, attempts, &last_err);
}

/// Stabile Zustell-ID eines Alerts (Dedupe beim Empfänger): Hash aus Regel, Event, Zeitfenster und Inhalt.
fn delivery_id(job: &AlertJob) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(format!("{}|{}|{}|{}|{}", job.rule_id, job.event, job.channel, job.severity, job.message).as_bytes());
    h.update((crate::db::now() as i64 / 60).to_le_bytes());
    hex::encode(&h.finalize()[..16])
}

/// `sha256=<hex>` über `<timestamp>.<body>` (zweite Alert-Signatur mit Replay-Schutz).
pub fn sign_timestamped_payload(secret: &str, timestamp: &str, body: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else { return String::new() };
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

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
            // PagerDuty nimmt nur critical/error/warning/info an, alles andere wird mit 400 verworfen.
            "payload": {
                "summary": format!("{event}: {message}"),
                "severity": match severity { "critical" => "critical", "high" | "error" => "error", "info" | "low" => "info", _ => "warning" },
                "source": "llmrouter"
            }
        }),
        _ => json!({"event": event, "severity": severity, "message": message, "ts": db::now()}),
    }
}

/// Reiht ein Event non-blocking in die begrenzte Alert-Queue ein (und sendet optional eine E-Mail über `mail_alert_to`).
pub fn emit(event: String, severity: String, message: String) {
    let mail_to = db::get_setting("mail_alert_to");
    if !mail_to.trim().is_empty()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        let ev_m = event.clone();
        let sev_m = severity.clone();
        let msg_m = message.clone();
        handle.spawn(async move {
            let subj = format!("[{sev_m}] {ev_m}");
            let _ = super::email_brand::send_email(mail_to.trim(), &subj, &msg_m).await;
        });
    }
    let rules = db::q("SELECT id, channel, url, secret_enc FROM alert_rules WHERE enabled=1 AND (event_filter='' OR event_filter=?)", &[&event]);
    if rules.is_empty() {
        return;
    }
    let Some(tx) = ensure_worker() else {
        return;
    };
    for r in rules {
        let job = AlertJob {
            rule_id: r.i64("id"),
            channel: r.str("channel").to_string(),
            url: r.str("url").to_string(),
            secret_enc: r.opt_str("secret_enc").map(str::to_string),
            event: event.clone(),
            severity: severity.clone(),
            message: message.clone(),
        };
        if tx.try_send(job).is_err() {
            record_delivery(r.i64("id"), &event, r.str("channel"), 0, false, 0, "queue full");
        }
    }
}
