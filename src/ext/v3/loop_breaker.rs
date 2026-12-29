//! Agent-Runaway & Infinite-Loop-Circuit-Breaker.
//!
//! Bremst autonome Coding-Agents in Echtzeit aus, bevor eine Endlosschleife Budget verbrennt:
//! 1. Identische Request-/Tool-Call-Fingerprints im Ringpuffer (`max_identical_calls` in `loop_window_s`).
//! 2. Spend-Velocity-Deckel (`max_cost_per_min` je API-Key).
//! 3. Identische Fehler in Folge (`max_consecutive_errors`).

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::db;

#[derive(Debug, Clone)]
pub struct Policy {
    pub enabled: bool,
    pub max_identical_calls: usize,
    pub loop_window_s: f64,
    pub max_cost_per_min: f64,
    pub max_consecutive_errors: usize,
}

impl Policy {
    pub fn from_settings() -> Self {
        let on = db::get_setting("loop_breaker_on") == "1";
        let max_id = db::get_setting("loop_breaker_max_identical").parse::<usize>().unwrap_or(5).clamp(2, 100);
        let win_s = db::get_setting("loop_breaker_window_s").parse::<f64>().ok().filter(|x| x.is_finite()).unwrap_or(120.0).clamp(10.0, 3600.0);
        let vel = db::get_setting("loop_breaker_max_cost_per_min").parse::<f64>().unwrap_or(0.0).max(0.0);
        let max_err = db::get_setting("loop_breaker_max_errors").parse::<usize>().unwrap_or(6).clamp(2, 100);
        Self { enabled: on, max_identical_calls: max_id, loop_window_s: win_s, max_cost_per_min: vel, max_consecutive_errors: max_err }
    }
}

#[derive(Default)]
struct KeyState {
    fingerprints: VecDeque<(f64, String)>,
    spend_window: VecDeque<(f64, f64)>,
    recent_errors: VecDeque<(f64, u16)>,
}

static STATE: LazyLock<Mutex<HashMap<i64, KeyState>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const MAX_KEYS_TRACKED: usize = 50_000;

/// Berechnet einen stabilen SHA-256-Fingerprint über Modell + Nachrichten/Tool-Calls.
pub fn request_fingerprint(body: &Value) -> String {
    let mut h = Sha256::new();
    let model = body.get("model").and_then(Value::as_str).unwrap_or("");
    h.update(model.as_bytes());
    h.update(b"|");
    if let Some(msgs) = body.get("messages").or_else(|| body.get("input")) {
        let s = serde_json::to_string(msgs).unwrap_or_default();
        h.update(s.as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

/// Prüft vor einem Upstream-Call auf Endlosschleife oder Spend-Velocity-Überschreitung.
pub fn check_before(key_id: i64, fingerprint: &str, est_cost: f64, pol: &Policy, now: f64) -> Result<(), &'static str> {
    if !pol.enabled || key_id <= 0 {
        return Ok(());
    }
    let mut map = STATE.lock();
    if map.len() > MAX_KEYS_TRACKED {
        // Nur älteste Einträge verdrängen statt alle aktiven Loop-Breaker-Sperren auf einmal zu löschen!
        let mut ages: Vec<(f64, i64)> = map
            .iter()
            .map(|(k, v)| (v.fingerprints.back().map(|(t, _)| *t).unwrap_or(0.0), *k))
            .collect();
        ages.sort_by(|a, b| a.0.total_cmp(&b.0));
        let drop_n = map.len().saturating_sub(MAX_KEYS_TRACKED / 2);
        for (_, k) in ages.into_iter().take(drop_n) {
            map.remove(&k);
        }
    }
    let st = map.entry(key_id).or_default();

    // 1. Identische Requests im Fenster zählen.
    while st.fingerprints.front().is_some_and(|(ts, _)| now - *ts > pol.loop_window_s) {
        st.fingerprints.pop_front();
    }
    let same = st.fingerprints.iter().filter(|(_, fp)| fp == fingerprint).count();
    if same >= pol.max_identical_calls {
        return Err("agent_loop_detected");
    }
    st.fingerprints.push_back((now, fingerprint.to_string()));
    super::pg_cluster::note_loop(1, || format!("loop:{key_id}:{fingerprint}"));
    if st.fingerprints.len() > 256 {
        st.fingerprints.pop_front();
    }

    // 2. Spend-Velocity pro Minute prüfen.
    if pol.max_cost_per_min > 0.0 {
        while st.spend_window.front().is_some_and(|(ts, _)| now - *ts > 60.0) {
            st.spend_window.pop_front();
        }
        let spent: f64 = st.spend_window.iter().map(|(_, c)| *c).sum();
        if spent + est_cost.max(0.0) > pol.max_cost_per_min {
            return Err("spend_velocity_exceeded");
        }
    }

    // 3. Wiederholte Fehler im 60s-Fenster prüfen.
    while st.recent_errors.front().is_some_and(|(ts, _)| now - *ts > 60.0) {
        st.recent_errors.pop_front();
    }
    if st.recent_errors.len() >= pol.max_consecutive_errors {
        return Err("agent_error_loop_detected");
    }
    Ok(())
}

/// Verbucht Kosten im 60s-Velocity-Fenster.
pub fn record_spend(key_id: i64, cost: f64, now: f64) {
    if key_id <= 0 || !cost.is_finite() || cost <= 0.0 {
        return;
    }
    super::pg_cluster::note_loop((cost * 1e6).min(f64::from(u32::MAX)) as u32, || format!("spend:{key_id}"));
    spend_remote(key_id, cost, now);
}

/// Gleiche Requests, die ein anderer Knoten gesehen hat (ohne erneute Weitergabe).
pub fn seen_remote(key_id: i64, fingerprint: &str, n: u32, ts: f64) {
    let mut map = STATE.lock();
    let q = &mut map.entry(key_id).or_default().fingerprints;
    q.extend(std::iter::repeat_n((ts, fingerprint.to_string()), n.min(100) as usize));
    while q.len() > 256 {
        q.pop_front();
    }
}

/// Kosten im Velocity-Fenster zählen (eigene nach `record_spend`, fremde direkt vom Cluster-Bus).
pub fn spend_remote(key_id: i64, cost: f64, now: f64) {
    let mut map = STATE.lock();
    let st = map.entry(key_id).or_default();
    st.spend_window.push_back((now, cost));
    while st.spend_window.front().is_some_and(|(ts, _)| now - *ts > 60.0) {
        st.spend_window.pop_front();
    }
}

/// Meldet einen Upstream-Fehler oder Erfolg (Erfolg setzt Fehlerzähler zurück).
pub fn record_outcome(key_id: i64, status: u16, now: f64) {
    if key_id <= 0 {
        return;
    }
    let mut map = STATE.lock();
    let st = map.entry(key_id).or_default();
    if status < 400 {
        st.recent_errors.clear();
    } else if status >= 400 {
        st.recent_errors.push_back((now, status));
        if st.recent_errors.len() > 128 {
            st.recent_errors.pop_front();
        }
    }
}

/// Setzt den Zustand eines Keys zurück (Admin / Tests).
pub fn reset_key(key_id: i64) {
    STATE.lock().remove(&key_id);
}
