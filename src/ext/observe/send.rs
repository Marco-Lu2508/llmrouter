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

#[derive(Debug, Default)]
struct ObserveResolver;

impl reqwest::dns::Resolve for ObserveResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map(|it| it.collect())
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            if addrs.is_empty() {
                return Err("keine Adresse".into());
            }
            if !crate::net::public::allow_private() && !crate::net::public::host_allowed(&host) {
                for a in &addrs {
                    let ip = a.ip();
                    let ok_loopback = cfg!(debug_assertions) && ip.is_loopback();
                    if !ok_loopback && crate::net::public::ip_blocked(ip) {
                        return Err(format!("verbotene Ziel-IP {ip} für {host}").into());
                    }
                }
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn observe_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(SEND_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .dns_resolver(ObserveResolver)
                .build()
                .expect("Observability HTTP-Client bauen")
        })
        .clone()
}

/// POST mit Timeout, SSRF-Guard (ohne Redirects, `LR_FETCH_ALLOW_HOSTS` respektiert) und 64-KB-Body-Limit.
/// Liefert zusätzlich den gekürzten Antworttext (für Langfuse-207-Auswertung).
pub async fn post(_client: &reqwest::Client, url: &str, body: Vec<u8>, headers: &[(String, String)]) -> (Outcome, String) {
    let mut req = observe_client().post(url).timeout(SEND_TIMEOUT).body(body);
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

/// `sha256=<hex>` über den exakten Body (Webhook-Signatur).
pub fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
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

/// Webhook: je Ereignis ein Request mit Signatur und Delivery-ID. Erster Fehler bricht ab.
pub async fn send_webhook(client: &reqwest::Client, evs: &[Row], c: &Cfg, kind: &str) -> Outcome {
    let w = &c.webhook;
    let mut last = Outcome::success();
    for ev in evs {
        let body = webhook_body(ev, c, kind);
        let mut h = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("user-agent".to_string(), ua()),
            ("x-llmrouter-event".to_string(), kind.to_string()),
            ("x-llmrouter-delivery".to_string(), uuid::Uuid::new_v4().to_string()),
        ];
        if !w.secret.is_empty() {
            h.push(("x-llmrouter-signature".to_string(), sign(&w.secret, &body)));
        }
        let (o, _) = post(client, &w.url, body, &h).await;
        if !o.ok {
            return o;
        }
        last = o;
    }
    last
}

/// Langfuse: Legacy-Ingestion (207 mit Fehlern je Ereignis → Fehler, nicht wiederholen) oder OTel-Endpoint.
pub async fn send_langfuse(client: &reqwest::Client, evs: &[Row], c: &Cfg) -> Outcome {
    let lf = &c.langfuse;
    let auth = format!("Basic {}", base64_std(&format!("{}:{}", lf.public_key, lf.secret_key)));
    let mut h = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("authorization".to_string(), auth),
        ("user-agent".to_string(), ua()),
    ];
    if lf.legacy {
        let body = legacy::batch(evs, c).to_string().into_bytes();
        let (o, text) = post(client, &format!("{}/api/public/ingestion", lf.host), body, &h).await;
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
    let (o, _) = post(client, &format!("{}/api/public/otel/v1/traces", lf.host), body, &h).await;
    o
}

/// OpenTelemetry-OTLP/HTTP-JSON an `<endpoint>/v1/traces` (eigene Header aus den Einstellungen).
pub async fn send_otel(client: &reqwest::Client, evs: &[Row], c: &Cfg) -> Outcome {
    let o = &c.otel;
    let mut h = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("user-agent".to_string(), ua()),
    ];
    h.extend(o.headers.iter().cloned());
    let body = otlp_body(evs, c, false).to_string().into_bytes();
    let (out, _) = post(client, &otel_url(&o.endpoint), body, &h).await;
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
