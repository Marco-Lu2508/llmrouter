//! Speicher der Guardrail-Konfiguration (Tabelle `guardrails`) mit 15-s-Cache und Ereignis-Log – Port aus gw_guard.py.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::Value;

use super::config::{Cfg, normalize};
use crate::db::{self, Row, RowExt};
use crate::pyjson::dumps_opts;

pub const CACHE_TTL_S: f64 = 15.0;

/// scope → (Konfiguration, vom Admin gesetzt?)
pub type Rows = HashMap<String, (Cfg, bool)>;

struct Cache {
    at: Option<Instant>,
    rows: Option<Arc<Rows>>,
}

static CACHE: Mutex<Cache> = Mutex::new(Cache { at: None, rows: None });

/// Cache verwerfen (nach jedem Schreibzugriff).
pub fn invalidate() {
    if let Ok(mut c) = CACHE.lock() {
        c.rows = None;
        c.at = None;
    }
}

/// Alle Ebenen mit aktiver Konfiguration. Fehler (Tabelle fehlt) → leere Map, wie Python.
pub fn rows() -> Arc<Rows> {
    let mut c = match CACHE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let fresh = c.at.is_some_and(|t| t.elapsed().as_secs_f64() <= CACHE_TTL_S);
    if let (Some(r), true) = (c.rows.clone(), fresh) {
        return r;
    }
    let mut map: Rows = HashMap::new();
    if let Ok(list) = db::try_q("SELECT scope, config, by_admin FROM guardrails", &[]) {
        for r in list {
            let cfg = match serde_json::from_str::<Value>(r.opt_str("config").filter(|s| !s.is_empty()).unwrap_or("{}")) {
                Ok(v) => normalize(&v),
                Err(_) => Cfg::default(),
            };
            if !cfg.is_empty() {
                map.insert(r.str("scope").to_string(), (cfg, r.bool("by_admin")));
            }
        }
    }
    let arc = Arc::new(map);
    c.rows = Some(arc.clone());
    c.at = Some(Instant::now());
    arc
}

/// Roh-Eintrag einer Ebene (`_raw`): Konfiguration, Admin-Flag, Änderungszeit.
pub fn raw(scope: &str) -> Option<(Cfg, bool, f64)> {
    let r: Row = db::q1("SELECT * FROM guardrails WHERE scope=?", &[&scope])?;
    let cfg = match serde_json::from_str::<Value>(r.opt_str("config").filter(|s| !s.is_empty()).unwrap_or("{}")) {
        Ok(v) => normalize(&v),
        Err(_) => Cfg::default(),
    };
    Some((cfg, r.bool("by_admin"), r.f64("updated_at")))
}

/// Ebene speichern: leere Konfiguration außer `global` löscht den Eintrag (wie Python `save`).
pub fn save(scope: &str, raw_cfg: &Value, by_admin: bool, actor: Option<i64>) {
    let cfg = normalize(raw_cfg);
    if cfg.is_empty() && scope != "global" {
        db::ex("DELETE FROM guardrails WHERE scope=?", &[&scope]);
    } else {
        let json = dumps_opts(&cfg.to_json(), false, false);
        db::ex(
            "INSERT INTO guardrails(scope, config, updated_at, by_admin, updated_by) VALUES(?,?,?,?,?) \
             ON CONFLICT(scope) DO UPDATE SET config=excluded.config, updated_at=excluded.updated_at, \
             by_admin=excluded.by_admin, updated_by=excluded.updated_by",
            &[&scope, &json, &db::now(), &(by_admin as i64), &actor],
        );
    }
    invalidate();
}

pub fn delete(scope: &str) {
    db::ex("DELETE FROM guardrails WHERE scope=?", &[&scope]);
    invalidate();
}

/// Ereignis protokollieren – nur Zähler/Kategorien, nie Inhalte. Fehler werden verschluckt.
pub fn log_event(user_id: Option<i64>, key_id: Option<i64>, kind: &str, action: &str, detail: &str) {
    let detail: String = detail.chars().take(200).collect();
    db::ex(
        "INSERT INTO guardrail_events(ts, user_id, key_id, kind, action, detail) VALUES(?,?,?,?,?,?)",
        &[&db::now(), &user_id, &key_id, &kind, &action, &detail],
    );
}
