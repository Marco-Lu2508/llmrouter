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
    link_url: String,
}

/// Schweregrad-Rang (leer = 0 = alle). Unbekannt zählt wie `warning`.
pub fn severity_rank(sev: &str) -> i64 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "info" | "low" => 1,
        "warning" | "warn" => 2,
        "high" | "error" => 3,
        "critical" | "fatal" => 4,
        "" => 0,
        _ => 2,
    }
}

/// Drossel-/Wiederholungs-Zustand je (Regel, Event) (RAM; Neustart setzt ihn zurück – bewusst,
/// weil ein Alarm nach einem Neustart eher einmal zu viel als nie kommen soll).
/// Wert: (letzter Versand, Rang des letzten Versands, unterdrückte Meldungen seither).
#[allow(clippy::type_complexity)]
static THROTTLE: LazyLock<parking_lot::Mutex<std::collections::HashMap<(i64, String), (f64, i64, u64)>>> =
    LazyLock::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));

/// Darf diese (Regel, Event) jetzt senden? Gibt `Some(unterdrückte)` zurück, wenn gesendet werden darf
/// (inkl. der seither unterdrückten Meldungen, die der Aufrufer mitsenden muss), sonst `None`.
/// Wichtig: Erst filtert der Aufrufer die Schwere, dann wird hier gedrosselt – und eine höhere
/// Stufe bricht die Drossel sofort durch (ein „info“ darf nie einen „critical“ verdrängen).
pub fn throttle_take(rule_id: i64, event: &str, rank: i64, throttle_s: i64, repeat_s: i64, now: f64) -> Option<u64> {
    if throttle_s <= 0 && repeat_s <= 0 {
        return Some(0);
    }
    let key = (rule_id, event.to_string());
    let mut map = THROTTLE.lock();
    match map.get(&key).copied() {
        None => {
            map.insert(key, (now, rank, 0));
            Some(0)
        }
        Some((last, last_rank, suppressed)) => {
            let gap = if repeat_s > 0 { repeat_s } else { throttle_s };
            let due = now - last >= gap as f64;
            let higher = rank > last_rank;
            if due || higher {
                map.insert(key, (now, rank, 0));
                Some(suppressed)
            } else {
                if let Some(e) = map.get_mut(&key) {
                    e.2 += 1;
                }
                None
            }
        }
    }
}

/// Wie `throttle_take`, ohne Zähler (Bestandskompatibilität für Aufrufer/Tests).
pub fn throttle_allows(rule_id: i64, throttle_s: i64, repeat_s: i64, now: f64) -> bool {
    throttle_take(rule_id, "", 0, throttle_s, repeat_s, now).is_some()
}

/// Testzustand für Drossel-Tests zurücksetzen.
pub fn reset_throttle() {
    THROTTLE.lock().clear();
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
    let mut payload = format_channel_linked(&job.channel, &job.event, &job.severity, &job.message, &job.link_url);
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
    format_channel_linked(channel, event, severity, message, "")
}

/// Wie `format_channel`, mit optionalem Aktions-Link (Slack-Button bzw. Teams-Adaptive-Card).
/// Slack: Kopf max. 150, Abschnitt max. 3000 Zeichen; `&`, `<`, `>` werden maskiert,
/// damit Text wie `<!channel>` keine Benachrichtigung auslöst. Sprache = Instanzsprache.
pub fn format_channel_linked(channel: &str, event: &str, severity: &str, message: &str, link_url: &str) -> Value {
    let en = crate::ui::i18n::default_lang() == "en";
    let text = format!("[{severity}] {event}: {message}");
    let esc = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let trunc = |t: &str, n: usize| -> String {
        let mut c: Vec<char> = t.chars().collect();
        if c.len() > n {
            c.truncate(n.saturating_sub(1));
            c.push('…');
        }
        c.into_iter().collect()
    };
    match channel {
        "slack" => {
            let sev_name = match severity_rank(severity) {
                4 => if en { "Critical" } else { "Kritisch" },
                3 => if en { "High" } else { "Hoch" },
                1 => "Info",
                _ => if en { "Warning" } else { "Warnung" },
            };
            let headline = trunc(&format!("{sev_name}: {event}"), 150);
            let body = esc(&trunc(message, 3000));
            let ctx = if en {
                format!("Severity: *{}* · Source: LLM Router", esc(severity))
            } else {
                format!("Schweregrad: *{}* · Quelle: LLM Router", esc(severity))
            };
            let mut blocks = json!([
                {"type": "header", "text": {"type": "plain_text", "text": headline, "emoji": true}},
                {"type": "section", "text": {"type": "mrkdwn", "text": body}},
                {"type": "context", "elements": [{"type": "mrkdwn", "text": trunc(&ctx, 3000)}]}
            ]);
            if !link_url.trim().is_empty()
                && let Some(arr) = blocks.as_array_mut()
            {
                arr.push(json!({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": if en { "Open details" } else { "Details öffnen" }, "emoji": true}, "url": link_url}]}));
            }
            json!({"text": esc(&text), "blocks": blocks})
        }
        "discord" => json!({"content": format!("**[{severity}] {event}** — {message}")}),
        "teams" => {
            // Aktueller Weg (Stand Recherche): Power-Automate-Workflow („Send webhook alerts to a
            // channel“) mit Adaptive Card. Doku-Wrapper: `{"type":"message","attachments":[…]}`.
            // Die Farbe steht als `color` am Kopf-TextBlock IN der Karte (kein erfundenes Top-Feld).
            let (color, sev_label) = match severity_rank(severity) {
                4 => ("Attention", if en { "Critical" } else { "Kritisch" }),
                3 => ("Warning", if en { "High" } else { "Hoch" }),
                1 => ("Neutral", "Info"),
                _ => ("Accent", if en { "Warning" } else { "Warnung" }),
            };
            let mut body = json!([
                {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "color": color, "text": event, "wrap": true},
                {"type": "TextBlock", "text": message, "wrap": true},
                {"type": "FactSet", "facts": [
                    {"title": if en { "Severity" } else { "Schweregrad" }, "value": format!("{sev_label} ({severity})")},
                    {"title": if en { "Source" } else { "Quelle" }, "value": "LLM Router"}
                ]}
            ]);
            if !link_url.trim().is_empty()
                && let Some(arr) = body.as_array_mut()
            {
                arr.push(json!({"type": "ActionSet", "actions": [{"type": "Action.OpenUrl", "title": if en { "Open details" } else { "Details öffnen" }, "url": link_url}]}));
            }
            json!({
                "type": "message",
                "text": text,
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": null,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": body,
                        "msteams": {"width": "Full"}
                    }
                }]
            })
        }
        "pagerduty" => json!({
            "event_action": "trigger",
            // PagerDuty nimmt nur critical/error/warning/info an, alles andere wird mit 400 verworfen.
            "payload": {
                "summary": format!("{event}: {message}"),
                "severity": match severity { "critical" => "critical", "high" | "error" => "error", "info" | "low" => "info", _ => "warning" },
                "source": "llmrouter",
                "custom_details": {"event": event}
            }
        }),
        _ => json!({"event": event, "severity": severity, "message": message, "ts": db::now()}),
    }
}

/// Schickt eine Testnachricht an genau eine Regel (Testknopf der Oberfläche, ohne Drossel).
pub fn deliver_test(rule_id: i64, channel: &str, url: &str, secret_enc: Option<&str>, link_url: &str) {
    let Some(tx) = ensure_worker() else { return };
    let job = AlertJob {
        rule_id,
        channel: channel.to_string(),
        url: url.to_string(),
        secret_enc: secret_enc.map(str::to_string),
        event: "test".into(),
        severity: "info".into(),
        message: "Testnachricht vom LLM Router – die Zustellung funktioniert.".into(),
        link_url: link_url.to_string(),
    };
    if tx.try_send(job).is_err() {
        record_delivery(rule_id, "test", channel, 0, false, 0, "queue full");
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
    let rules = db::q(
        "SELECT id, channel, url, COALESCE(url_enc,'') AS url_enc, secret_enc, min_severity, link_url, throttle_seconds, repeat_seconds FROM alert_rules WHERE enabled=1 AND (event_filter='' OR event_filter=?)",
        &[&event],
    );
    if rules.is_empty() {
        return;
    }
    let Some(tx) = ensure_worker() else {
        return;
    };
    let now_s = crate::db::now();
    for r in rules {
        let rule_id = r.i64("id");
        // Erst filtern, dann drosseln: was die Mindeststufe nicht erreicht, läuft weder
        // in die Drossel noch ins Protokoll – es darf einen späteren Alarm nicht verdrängen.
        let min_rank = severity_rank(r.str("min_severity"));
        let rank = severity_rank(&severity);
        if rank < min_rank {
            continue;
        }
        let suppressed = match throttle_take(rule_id, &event, rank, r.i64("throttle_seconds"), r.i64("repeat_seconds"), now_s) {
            Some(n) => n,
            // Unterdrückt: nur zählen (im RAM), keine DB-/Log-Zeile je Stück. Der Zähler
            // wird mit der nächsten erlaubten Meldung mitgesendet (s. u.).
            None => continue,
        };
        let message = if suppressed > 0 {
            format!("{message} (+{suppressed} unterdrückten Meldungen)") 
        } else {
            message.clone()
        };
        let job = AlertJob {
            rule_id,
            channel: r.str("channel").to_string(),
            url: super::declarative::alert_url_of(r.str("url"), r.str("url_enc")),
            secret_enc: r.opt_str("secret_enc").map(str::to_string),
            event: event.clone(),
            severity: severity.clone(),
            message: message.clone(),
            link_url: r.str("link_url").to_string(),
        };
        if tx.try_send(job).is_err() {
            record_delivery(r.i64("id"), &event, r.str("channel"), 0, false, 0, "queue full");
        }
    }
}
