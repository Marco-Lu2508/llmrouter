//! Versand an die Ziele: HTTP-Post mit Retry-Klassifikation, Webhook (HMAC), Langfuse (OTel + Legacy), OTLP.
//! Port von `_post`, `_retryable`, `send_webhook`, `send_langfuse`, `send_otel`, `webhook_body`, `sign` aus observe.py.
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use super::config::Cfg;
use super::event::{self, iso};
use super::legacy;
use super::payload;
use crate::db::Row;

pub const SEND_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESP_BYTES: usize = 64 * 1024;

/// Ergebnis eines Versuchs: ok, Wiederholen?, Fehlertext.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub ok: bool,
    pub retry: bool,
    pub err: Option<String>,
}

impl Outcome {
    pub fn success() -> Self {
        Outcome { ok: true, retry: false, err: None }
    }
    pub fn fail(retry: bool, err: String) -> Self {
        Outcome { ok: false, retry, err: Some(err) }
    }
}

/// Wiederholbar: 408, 409, 425, 429 und alle 5xx (Python `_retryable`).
pub fn retryable(code: u16) -> bool {
    matches!(code, 408 | 409 | 425 | 429) || code >= 500
}

fn ua() -> String {
    format!("{}/{}", crate::brand::PRODUCT, crate::config::VERSION)
}

/// POST mit Timeout, SSRF-Guard (ohne Redirects, `LR_FETCH_ALLOW_HOSTS` respektiert) und 64-KB-Body-Limit.
/// Liefert zusätzlich den gekürzten Antworttext (für Langfuse-207-Auswertung).
pub async fn post(url: &str, body: Vec<u8>, headers: &[(String, String)]) -> (Outcome, String) {
    // IP-Literale laufen am DNS-Guard des Clients vorbei, deshalb zusätzlich die URL selbst prüfen.
    if let Err(why) = url::Url::parse(url).map_err(|e| e.to_string()).and_then(|u| crate::net::public::check_url(&u)) {
        return (Outcome::fail(false, format!("Ziel blockiert: {why}")), String::new());
    }
    let mut req = crate::net::public::client().post(url).timeout(SEND_TIMEOUT).body(body);
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    match req.send().await {
        Err(ex) => (Outcome::fail(true, format!("{}: {}", kind_name(&ex), trunc(&ex.to_string(), 160))), String::new()),
        Ok(mut r) => {
            let code = r.status().as_u16();
            let mut buf: Vec<u8> = Vec::new();
            while let Ok(Some(chunk)) = r.chunk().await {
                let take = (MAX_RESP_BYTES.saturating_sub(buf.len())).min(chunk.len());
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= MAX_RESP_BYTES {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            if (200..300).contains(&code) {
                (Outcome::success(), text)
            } else {
                let snippet: String = text.chars().take(200).collect::<String>().replace('\n', " ");
                (Outcome::fail(retryable(code), format!("HTTP {code}: {snippet}")), text)
            }
        }
    }
}

fn kind_name(ex: &reqwest::Error) -> &'static str {
    if ex.is_timeout() {
        "Timeout"
    } else if ex.is_connect() {
        "ConnectError"
    } else {
        "RequestError"
    }
}

fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `sha256=<hex>` über den exakten Body (Webhook-Signatur, unverändert für Bestands-Empfänger).
pub fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Zeitstempel-Signatur: `sha256=<hex>` über `<timestamp>.<body>` (Replay-Schutz; Empfänger verwerfen alte Zeitstempel).
/// Header: `x-llmrouter-timestamp` + `x-llmrouter-signature-timestamp`; `x-llmrouter-signature` bleibt bestehen.
pub fn sign_timestamped(secret: &str, timestamp: &str, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Stabile Event-ID für Dedupe beim Empfänger: vorhandene Zeilen-ID, sonst Hash aus Inhalt + Zeitstempel.
pub fn stable_event_id(ev: &Row) -> String {
    if let Some(id) = ev.get("id") {
        if let Some(n) = id.as_i64()
            && n != 0
        {
            return n.to_string();
        }
        if let Some(s) = id.as_str().filter(|s| !s.is_empty()) {
            return s.to_string();
        }
    }
    use sha2::Digest as _;
    let mut h = Sha256::new();
    h.update(serde_json::to_string(ev).unwrap_or_default().as_bytes());
    hex::encode(&h.finalize()[..16])
}

/// Webhook-Body: `{"type", "id", "sent_at", "data"}` ohne Leerzeichen (Python `separators=(",", ":")`).
pub fn webhook_body(ev: &Row, c: &Cfg, kind: &str) -> Vec<u8> {
    let mut data = ev.clone();
    if ev.get("user_id").is_some_and(|v| !v.is_null()) && c.email {
        let uid = event::int(ev.get("user_id"));
        data.insert("user_email".into(), Value::from(super::user::label(uid)));
    }
    json!({
        "type": kind,
        "id": ev.get("id").cloned().unwrap_or(Value::Null),
        "sent_at": iso(Some(crate::db::now())).unwrap_or_default(),
        "data": data,
    })
    .to_string()
    .into_bytes()
}

/// Ergebnis eines Batch-Versands: wie viele Events bis zum Fehler zugestellt wurden.
#[derive(Debug, Clone)]
pub struct BatchOutcome {
    pub delivered: usize,
    pub outcome: Outcome,
}

/// Webhook: je Ereignis ein Request mit Signatur, Zeitstempel und Delivery-ID. Erster Fehler bricht ab;
/// `send_webhook_outcome` meldet, wie viele schon durch sind (nur der Rest wird erneut gesendet).
pub async fn send_webhook_outcome(evs: &[Row], c: &Cfg, kind: &str) -> BatchOutcome {
    let w = &c.webhook;
    let mut last = Outcome::success();
    for (i, ev) in evs.iter().enumerate() {
        let body = webhook_body(ev, c, kind);
        let ts = crate::db::now() as i64;
        let ts_s = ts.to_string();
        let mut h = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("user-agent".to_string(), ua()),
            ("x-llmrouter-event".to_string(), kind.to_string()),
            ("x-llmrouter-delivery".to_string(), uuid::Uuid::new_v4().to_string()),
            ("x-llmrouter-event-id".to_string(), stable_event_id(ev)),
            ("x-llmrouter-timestamp".to_string(), ts_s.clone()),
        ];
        if !w.secret.is_empty() {
            h.push(("x-llmrouter-signature".to_string(), sign(&w.secret, &body)));
            h.push(("x-llmrouter-signature-timestamp".to_string(), sign_timestamped(&w.secret, &ts_s, &body)));
        }
        let (o, _) = post(&w.url, body, &h).await;
        if !o.ok {
            return BatchOutcome { delivered: i, outcome: o };
        }
        last = o;
    }
    BatchOutcome { delivered: evs.len(), outcome: last }
}

pub async fn send_webhook(evs: &[Row], c: &Cfg, kind: &str) -> Outcome {
    send_webhook_outcome(evs, c, kind).await.outcome
}

/// Langfuse: Legacy-Ingestion (207 mit Fehlern je Ereignis → Fehler, nicht wiederholen) oder OTel-Endpoint.
pub async fn send_langfuse(evs: &[Row], c: &Cfg) -> Outcome {
    let lf = &c.langfuse;
    let auth = format!("Basic {}", base64_std(&format!("{}:{}", lf.public_key, lf.secret_key)));
    let mut h = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("authorization".to_string(), auth),
        ("user-agent".to_string(), ua()),
    ];
    if lf.legacy {
        let body = legacy::batch(evs, c).to_string().into_bytes();
        let (o, text) = post(&format!("{}/api/public/ingestion", lf.host), body, &h).await;
        if o.ok {
            // 207 Multi-Status: Fehler je Ereignis im Body → als Fehler zählen, nicht wiederholen
            if let Ok(v) = serde_json::from_str::<Value>(&text)
                && let Some(errs) = v.get("errors").and_then(Value::as_array)
                && !errs.is_empty()
            {
                let first = &errs[0];
                let msg = first.get("message").and_then(Value::as_str).map(String::from).unwrap_or_else(|| first.to_string());
                let msg: String = msg.chars().take(160).collect();
                return Outcome::fail(false, format!("Langfuse: {} Ereignis(se) abgelehnt – {msg}", errs.len()));
            }
        }
        return o;
    }
    h.push(("x-langfuse-ingestion-version".to_string(), "4".to_string()));
    let body = otlp_body(evs, c, true).to_string().into_bytes();
    let (o, _) = post(&format!("{}/api/public/otel/v1/traces", lf.host), body, &h).await;
    o
}

/// OpenTelemetry-OTLP/HTTP-JSON an `<endpoint>/v1/traces` (eigene Header aus den Einstellungen).
pub async fn send_otel(evs: &[Row], c: &Cfg) -> Outcome {
    let o = &c.otel;
    let mut h = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("user-agent".to_string(), ua()),
    ];
    h.extend(o.headers.iter().cloned());
    let body = otlp_body(evs, c, false).to_string().into_bytes();
    let (out, _) = post(&otel_url(&o.endpoint), body, &h).await;
    out
}

fn otel_url(ep: &str) -> String {
    let ep = ep.trim_end_matches('/');
    if ep.ends_with("/v1/traces") { ep.to_string() } else { format!("{ep}/v1/traces") }
}

fn otlp_body(evs: &[Row], c: &Cfg, langfuse: bool) -> Value {
    let service = if langfuse { crate::brand::PRODUCT.to_string() } else { c.otel.service.clone() };
    let spans: Vec<Value> = evs.iter().map(|e| payload::span(e, c, langfuse)).collect();
    json!({"resourceSpans": [{
        "resource": {"attributes": payload::attrs(&[
            ("service.name".into(), Some(Value::from(service))),
            ("service.version".into(), Some(Value::from(crate::config::VERSION))),
            ("telemetry.sdk.language".into(), Some(Value::from("rust"))),
            ("telemetry.sdk.name".into(), Some(Value::from(crate::brand::PRODUCT))),
        ])},
        "scopeSpans": [{"scope": {"name": "llmrouter.observe", "version": crate::config::VERSION}, "spans": spans}],
    }]})
}

/// Standard-Base64 (für Basic-Auth) ohne zusätzliche Abhängigkeit über die vorhandene `base64`-Crate.
fn base64_std(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}
