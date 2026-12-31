//! Export-Warteschlangen, Worker und Status (Port von `Target`, `on_usage`, `_drain`, `_send_batch`, `_worker`, `flush`).
//! `on_usage` reiht nur ein (O(1), nie blockierend, nie werfend); der Versand läuft in Hintergrund-Tasks.
use std::collections::VecDeque;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::config::{self, Cfg};
use super::event;
use super::send::{self, Outcome};
use crate::db::Row;

pub const BATCH_WEBHOOK: usize = 1;
pub const BATCH_LANGFUSE: usize = 50;
pub const BATCH_OTEL: usize = 100;
pub const MAX_ATTEMPTS: u32 = 6;
pub const BACKOFF_MAX: f64 = 60.0;
pub const FLUSH_BACKOFF_MAX: f64 = 0.2;
pub const QUEUE_MAX_DEFAULT: usize = 10_000;

pub const TARGET_NAMES: [&str; 3] = ["webhook", "langfuse", "otel"];

/// Anzeige-Namen der Ziele (Python `TARGET_LABEL`).
pub fn label(name: &str) -> &'static str {
    match name {
        "webhook" => "Webhook",
        "langfuse" => "Langfuse",
        _ => "OpenTelemetry",
    }
}

/// Zustand eines Ziels: Warteschlange plus Zähler (werden vom Prometheus-Endpoint gelesen).
#[derive(Default)]
pub struct TargetState {
    pub q: VecDeque<Row>,
    pub sent: i64,
    pub failed: i64,
    pub dropped: i64,
    pub retries: i64,
    pub inflight: usize,
    pub last_ok_ts: Option<f64>,
    pub last_error: Option<String>,
    pub last_error_ts: Option<f64>,
}

pub struct Target {
    pub name: &'static str,
    pub st: Mutex<TargetState>,
    pub notify: Notify,
}

pub static TARGETS: LazyLock<[Target; 3]> = LazyLock::new(|| {
    TARGET_NAMES.map(|name| Target { name, st: Mutex::new(TargetState::default()), notify: Notify::new() })
});

/// Test-/Laufzeit-Parameter (Tests verkürzen den Backoff und die Queue).
pub static BACKOFF_BASE_MS: Mutex<f64> = Mutex::new(1000.0);
pub static QUEUE_MAX: Mutex<usize> = Mutex::new(QUEUE_MAX_DEFAULT);
/// Worker geweckt? (false während Tests die Queue deterministisch füllen.)
pub static WAKE: Mutex<bool> = Mutex::new(true);

pub fn target(name: &str) -> &'static Target {
    TARGETS.iter().find(|t| t.name == name).unwrap_or(&TARGETS[0])
}

/// Hook nach record_usage: Ereignis je aktivem Ziel einreihen. Wirft und blockiert nie.
pub fn on_usage(kw: &Row) {
    if kw.get("model").and_then(Value::as_str) == Some("manual") {
        return; // manuelle Buchungen sind keine Requests
    }
    let c = config::cfg(false);
    let ev = event::event(kw);
    let max = *QUEUE_MAX.lock();
    for name in TARGET_NAMES {
        if !is_on(&c, name) {
            continue;
        }
        let t = target(name);
        let mut st = t.st.lock();
        if st.q.len() >= max {
            st.dropped += 1;
        } else {
            st.q.push_back(ev.clone());
        }
        drop(st);
        if *WAKE.lock() {
            t.notify.notify_one();
        }
    }
}

pub fn is_on(c: &Cfg, name: &str) -> bool {
    match name {
        "webhook" => c.webhook.on,
        "langfuse" => c.langfuse.on,
        _ => c.otel.on,
    }
}

/// Retry-Backoff in Sekunden: min(60, base·2^(attempt−1)) · (0.8…1.2 Jitter) – Flush-Modus gedeckelt.
fn backoff(attempt: u32, flushing: bool) -> Duration {
    let base = *BACKOFF_BASE_MS.lock() / 1000.0;
    let d = (BACKOFF_MAX.min(base * 2f64.powi(attempt as i32 - 1))) * (0.8 + 0.4 * rand::random::<f64>());
    let d = if flushing { d.min(FLUSH_BACKOFF_MAX) } else { d };
    Duration::from_secs_f64(d.max(0.0))
}

/// Wie `send_once`, meldet zusätzlich, wie viele Events schon zugestellt wurden (Webhook-Batches).
async fn send_once_partial(name: &str, batch: &[Row], c: &Cfg) -> (usize, Outcome) {
    match name {
        "webhook" => {
            let b = send::send_webhook_outcome(batch, c, "usage").await;
            (b.delivered, b.outcome)
        }
        "langfuse" => {
            let o = send::send_langfuse(batch, c).await;
            (if o.ok { batch.len() } else { 0 }, o)
        }
        _ => {
            let o = send::send_otel(batch, c).await;
            (if o.ok { batch.len() } else { 0 }, o)
        }
    }
}

/// Einen Stapel mit Wiederholungen zustellen (Ziel inzwischen aus → verwerfen).
/// Schon zugestellte Events (Webhook-Teilerfolg) werden beim Wiederholen nicht erneut gesendet.
async fn send_batch(name: &'static str, mut batch: Vec<Row>, flushing: bool) {
    let t = target(name);
    let mut attempt = 0u32;
    loop {
        let c = config::cfg(false);
        if !is_on(&c, name) {
            t.st.lock().dropped += batch.len() as i64;
            return;
        }
        let (delivered, o) = send_once_partial(name, &batch, &c).await;
        if delivered > 0 {
            // Nur den nicht zugestellten Rest behalten – bereits durchgelaufene Events nicht doppeln.
            batch.drain(..delivered.min(batch.len()));
            let mut st = t.st.lock();
            st.sent += delivered as i64;
            st.last_ok_ts = Some(crate::db::now());
            drop(st);
            if batch.is_empty() {
                return;
            }
        }
        if o.ok {
            let mut st = t.st.lock();
            st.sent += batch.len() as i64;
            st.last_ok_ts = Some(crate::db::now());
            return;
        }
        attempt += 1;
        {
            let mut st = t.st.lock();
            st.last_error = o.err.clone();
            st.last_error_ts = Some(crate::db::now());
        }
        if !o.retry || attempt >= MAX_ATTEMPTS {
            t.st.lock().failed += batch.len() as i64;
            tracing::warn!("observe: {name} – {} Ereignis(se) verworfen: {:?}", batch.len(), o.err);
            return;
        }
        t.st.lock().retries += 1;
        tokio::time::sleep(backoff(attempt, flushing)).await;
    }
}

fn batch_size(name: &str) -> usize {
    match name {
        "webhook" => BATCH_WEBHOOK,
        "langfuse" => BATCH_LANGFUSE,
        _ => BATCH_OTEL,
    }
}

/// Warteschlange leerarbeiten: Stapel entnehmen, Inflight-Zähler führen.
pub async fn drain(name: &'static str, flushing: bool) {
    let t = target(name);
    loop {
        let batch: Vec<Row> = {
            let mut st = t.st.lock();
            if st.q.is_empty() {
                break;
            }
            let n = batch_size(name).min(st.q.len());
            let b: Vec<Row> = st.q.drain(..n).collect();
            st.inflight += b.len();
            b
        };
        let n = batch.len();
        send_batch(name, batch, flushing).await;
        t.st.lock().inflight -= n;
    }
}

/// Dauerschleife je Ziel: auf Ereignis oder 5 s warten, dann leerarbeiten.
pub async fn worker(name: &'static str) {
    let t = target(name);
    loop {
        let _ = tokio::time::timeout(Duration::from_secs(5), t.notify.notified()).await;
        if !t.st.lock().q.is_empty() {
            drain(name, false).await;
        }
    }
}

/// Worker starten (einmal je Prozess).
pub fn start() {
    for name in TARGET_NAMES {
        tokio::spawn(worker(name));
    }
}

/// Alle Warteschlangen abarbeiten und warten, bis laufende Sendungen fertig sind (für Tests/Shutdown).
pub async fn flush(timeout_secs: f64) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs_f64(timeout_secs);
    while std::time::Instant::now() < deadline {
        for name in TARGET_NAMES {
            drain(name, true).await;
        }
        let busy = TARGETS.iter().any(|t| {
            let st = t.st.lock();
            !st.q.is_empty() || st.inflight > 0
        });
        if !busy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    status()
}

/// Status je Ziel (JSON für /admin/observability/status).
pub fn status() -> Value {
    let c = config::cfg(false);
    let mut m = serde_json::Map::new();
    for name in TARGET_NAMES {
        let t = target(name);
        let st = t.st.lock();
        m.insert(
            name.into(),
            json!({
                "on": is_on(&c, name),
                "sent": st.sent,
                "failed": st.failed,
                "dropped": st.dropped,
                "retries": st.retries,
                "queue": st.q.len() + st.inflight,
                "last_ok_ts": st.last_ok_ts,
                "last_error": st.last_error,
                "last_error_ts": st.last_error_ts,
            }),
        );
    }
    Value::Object(m)
}

/// Zähler und Warteschlangen zurücksetzen (Tests).
pub fn reset_stats() {
    for t in TARGETS.iter() {
        let mut st = t.st.lock();
        st.q.clear();
        st.sent = 0;
        st.failed = 0;
        st.dropped = 0;
        st.retries = 0;
        st.last_ok_ts = None;
        st.last_error = None;
        st.last_error_ts = None;
    }
}

pub type SharedTargets = Arc<[&'static Target; 3]>;
