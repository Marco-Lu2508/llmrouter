//! GPU-Rechenzeit auf Abruf: Anbieter, laufende Sitzungen, Abrechnung nach Zeit und automatischer Stopp.
//!
//! Teildateien: `driver` (Vertrag), `http` (gemeinsame Aufrufe), `store` (Schema/Vorlagen), `billing`
//! (Schritt-Abrechnung), `providers` (die fünf Treiber), `sessions` (Start/Stopp/Abgleich), `reaper`
//! (Hintergrund-Job), `api` (REST + Proxy), `pages` (Admin- und Nutzerseiten), `external` (Colab-Schnittstelle).
pub mod api;
pub mod billing;
pub mod driver;
pub mod external;
pub mod http;
pub mod pages;
pub mod providers;
pub mod reaper;
pub mod sessions;
pub mod start;
pub mod store;

use axum::Router;

use crate::state::AppState;

pub use store::SCHEMA;

/// Additive Migrationen fuer bestehende DBs (neue Spalten in compute_sessions/compute_templates).
pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("compute_templates", "environment_enc", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "svc_key_enc", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_provider", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_gpu", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_image", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_command", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_env_enc", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_ports", "TEXT NOT NULL DEFAULT '[]'"),
    ("compute_sessions", "snap_disk_gb", "REAL NOT NULL DEFAULT 0"),
    ("compute_sessions", "snap_health_path", "TEXT NOT NULL DEFAULT '/health'"),
    ("compute_sessions", "snap_max_seconds", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "snap_idle_seconds", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "snap_model", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_extra", "TEXT NOT NULL DEFAULT '{}'"),
    ("compute_sessions", "snap_region", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "created_inst_id", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "ruleset_id", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "orphan_seen", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "alarm_sent", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "tick_lock", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "tick_lock_at", "REAL"),
    ("compute_sessions", "external_ref", "TEXT"),
    ("compute_sessions", "units", "REAL NOT NULL DEFAULT 0"),
    ("compute_sessions", "unit_rate", "REAL NOT NULL DEFAULT 0"),
    ("compute_templates", "max_total_seconds", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_templates", "startup_seconds", "INTEGER NOT NULL DEFAULT 900"),
    ("compute_templates", "svc_key_env", "TEXT NOT NULL DEFAULT 'LR_SESSION_KEY'"),
    ("compute_sessions", "endpoint_slug", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "project_id", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "tags", "TEXT NOT NULL DEFAULT '[]'"),
    ("compute_sessions", "stop_missing_count", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "delete_done", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "ready_at", "REAL"),
    ("compute_sessions", "snap_startup_seconds", "INTEGER NOT NULL DEFAULT 900"),
    ("compute_sessions", "snap_geo", "TEXT NOT NULL DEFAULT ''"),
    ("compute_sessions", "snap_zdr", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "snap_svc_key_env", "TEXT NOT NULL DEFAULT 'LR_SESSION_KEY'"),
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("GPU-Compute", "/admin/compute", "chip")];
pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[("GPU-Compute", "/settings/compute", "chip")];

pub fn router() -> Router<AppState> {
    api::router().merge(pages::router())
}

/// Hintergrund-Aufgaben (nicht mit `LR_NO_BACKGROUND`): Reaper + Abgleich starten.
pub async fn startup(state: AppState) {
    reaper::start(state);
}

/// Aktivitaet aus Verbrauchs-Zeilen (Katalog-Route `compute-<sitzungs-id>`): Leerlauf-Zaehler zuruecksetzen.
pub fn on_usage_activity(kw: &serde_json::Value) {
    let provider = kw.get("provider").and_then(serde_json::Value::as_str).unwrap_or("");
    if let Some(sid) = provider.strip_prefix("compute-") {
        reaper::touch_activity(sid);
    }
}
