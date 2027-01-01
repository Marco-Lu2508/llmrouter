//! Externe Sitzungen (Schnittstelle für Colab, kommt danach): Ein Modul meldet Start/Stopp einer Sitzung,
//! die hier mit Compute Units und Umrechnungskurs abgerechnet wird – ohne eigenen Treiber.
//!
//! Öffentliche Schnittstelle (für das spätere Colab-Modul):
//! - `register_external` – Sitzung anlegen (Status `running`, Startzeit jetzt).
//! - `external_activity` – Aktivität melden (Leerlauf-Erkennung greift wie bei eigenen Sitzungen).
//! - `external_stop` – Stopp melden (letzte Buchung, Status `stopped`).
//! - `reconcile_external` – vom meldenden Modul periodisch aufrufen: bucht fällige Schritte und stoppt
//!   bei Leerlauf/Höchstdauer/Budget wie der Reaper (der Reaper bucht externe Sitzungen ohnehin mit).
//!
//! Der Kurs `unit_rate` (USD je Unit) ist Pflicht bei der Anlage; ohne Kurs wird nichts gebucht (kein kostenlos).

use serde_json::json;

use crate::core;
use crate::db::{self, Row, RowExt};

use super::billing;
use super::store;

/// Angaben einer externen Sitzung (Colab-Schnittstelle).
#[derive(Debug, Clone)]
pub struct ExternalSpec {
    pub user_id: i64,
    pub key_id: Option<i64>,
    pub provider_label: String,
    pub gpu_label: String,
    pub external_ref: String,
    pub units_per_hour: f64,
    pub unit_rate: f64,
    pub max_seconds: i64,
}

/// Externe Sitzung anlegen. Gibt die Sitzungs-ID zurück.
#[allow(clippy::too_many_arguments)]
pub fn register_external(spec: &ExternalSpec) -> Result<String, String> {
    let ExternalSpec {
        user_id,
        key_id,
        provider_label,
        gpu_label,
        external_ref,
        units_per_hour,
        unit_rate,
        max_seconds,
    } = spec;
    let (user_id, key_id) = (*user_id, *key_id);
    let (units_per_hour, unit_rate, max_seconds) = (*units_per_hour, *unit_rate, *max_seconds);
    // Nur-Verfolgung (eigenes Konto): Kurs 0 mit Units ist erlaubt (Units nur
    // anzeigen, 0 $ buchen; window_amount_units gibt bei Kurs 0 ohnehin 0).
    // Ungültige (negative/nicht-endliche) Werte bleiben verboten.
    if !unit_rate.is_finite() || unit_rate < 0.0 {
        return Err("Umrechnungskurs ungültig – externe Sitzung wird nicht angelegt".to_string());
    }
    if units_per_hour < 0.0 || !units_per_hour.is_finite() {
        return Err("Compute Units ungültig".to_string());
    }
    let sid = format!("cmp_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
    let mark = format!("lr_{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    let now = core::now_ts();
    let expires = if max_seconds > 0 { Some(now + max_seconds as f64) } else { None };
    let provider = if provider_label.trim().is_empty() { "external" } else { provider_label.trim() };
    let gpu = if gpu_label.trim().is_empty() { "external" } else { gpu_label.trim() };
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, template_id, provider, gpu, status, price_per_hour, \
         units, unit_rate, external, external_ref, last_activity, last_check, created_at, started_at, expires_at) \
         VALUES(?,?,?,?,NULL,?,?, 'running', NULL, ?, ?, 1, ?, ?, ?, ?, ?, ?)",
        &[
            &sid, &mark, &user_id, &key_id, &provider, &gpu, &units_per_hour, &unit_rate, &external_ref, &now, &now, &now, &now, &expires,
        ],
    );
    // Kein Fenster 0: Gebucht wird im Rhythmus ab Bestaetigung (Reaper), nicht auf Verdacht.
    Ok(sid)
}

/// Aktivität einer externen Sitzung melden.
pub fn external_activity(session_id: &str) {
    db::ex("UPDATE compute_sessions SET last_activity=? WHERE id=? AND external=1", &[&core::now_ts(), &session_id]);
}

/// Stopp einer externen Sitzung melden (letzte Buchung + Endzustand).
pub fn external_stop(session_id: &str, reason: &str) -> bool {
    let Some(s) = store::session_by_id(session_id) else { return false };
    if s.i64("external") == 0 {
        return false;
    }
    let now = core::now_ts();
    billing::final_bill(&s, now);
    db::ex(
        "UPDATE compute_sessions SET status='stopped', ended_at=COALESCE(ended_at, ?), stop_reason=? WHERE id=? AND status IN ('starting','running','stopping')",
        &[&now, &reason, &session_id],
    );
    true
}

/// Fällige Schritte externer Sitzungen buchen und abgelaufene stoppen (vom meldenden Modul oder Reaper aufzurufen).
pub fn reconcile_external(now: f64) -> usize {
    let mut n = 0usize;
    for s in db::q("SELECT * FROM compute_sessions WHERE external=1 AND status IN ('running','stopping') AND deleted_at IS NULL", &[]) {
        billing::bill_due(&s, now);
        // Colab-Sitzungen (mcpx_colab_sessions) beendet allein colab::tick mit
        // echtem delete_runtime; hier nur buchen (Runtime läuft sonst unbezahlt).
        let is_colab = db::q1("SELECT 1 FROM mcpx_colab_sessions WHERE session_id=?", &[&s.str("id")]).is_some();
        if is_colab {
            continue;
        }
        if s.str("status") == "stopping" {
            external_stop(s.str("id"), s.opt_str("stop_reason").filter(|r| !r.is_empty()).unwrap_or("user"));
            n += 1;
            continue;
        }
        if let Some(exp) = s.opt_f64("expires_at")
            && exp > 0.0
            && now >= exp
        {
            external_stop(s.str("id"), "max_duration");
            n += 1;
        }
    }
    n
}

/// Sitzungs-JSON einer externen Sitzung (Units + gebuchter Betrag).
pub fn external_json(s: &Row) -> serde_json::Value {
    let mut v = store::session_json(s);
    if let serde_json::Value::Object(o) = &mut v {
        o.insert("units_per_hour".into(), json!(s.f64("units")));
        o.insert("unit_rate_usd".into(), json!(s.f64("unit_rate")));
        o.insert("external_ref".into(), json!(s.opt_str("external_ref")));
    }
    v
}
