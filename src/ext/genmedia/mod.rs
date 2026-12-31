//! Medien-Erzeugung über beliebige Anbieter (Bild, Video, Audio, 3D): Fähigkeiten je Modell, asynchrone Jobs, Treiber.
//! Ergänzt `media_api`/`media_video`, deren Endpunkte und Abrechnung unverändert bleiben.
//!
//! Öffentliche Schnittstelle für weitere Module (genaue Signaturen im Bericht):
//! `caps`, `driver`, `drivers`, `store`, `routes`, `worker`, `admin`.
pub mod admin;
pub mod api;
pub mod caps;
pub mod driver;
pub mod drivers;
pub mod routes;
pub mod store;
pub mod worker;
pub mod workflows;

use axum::Router;

use crate::db::RowExt;
use crate::state::AppState;

pub use driver::{DriverError, GenDriver, GenRequest, JobStatus, RemoteModel, StatusUpdate, SubmitOutcome};

/// Jobs + Speicher + Webhook-Ereignisse. Nutzerdaten mit ON DELETE CASCADE an `users`.
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS genmedia_jobs(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id INTEGER,
  model TEXT NOT NULL,
  route_id INTEGER NOT NULL,
  provider_id INTEGER NOT NULL,
  driver TEXT NOT NULL,
  upstream_model TEXT NOT NULL DEFAULT '',
  upstream_id TEXT,
  status TEXT NOT NULL DEFAULT 'queued',
  mode TEXT NOT NULL DEFAULT '',
  prompt TEXT,
  params TEXT NOT NULL DEFAULT '{}',
  request TEXT NOT NULL DEFAULT '{}',
  outputs TEXT NOT NULL DEFAULT '[]',
  est_cost REAL, cost REAL, upstream_cost REAL, units REAL,
  error TEXT, progress REAL,
  booking_state TEXT NOT NULL DEFAULT 'open',
  refunded INTEGER NOT NULL DEFAULT 0,
  idem_key TEXT, idem_hash TEXT,
  webhook_url TEXT,
  next_poll_at REAL, checked_at REAL, submitted_at REAL, ended_at REAL,
  created_at REAL, updated_at REAL,
  expires_hint REAL,
  media_kind TEXT NOT NULL DEFAULT '',
  n INTEGER NOT NULL DEFAULT 1,
  secs REAL,
  est_base REAL,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  cancel_msg TEXT,
  submit_attempts INTEGER NOT NULL DEFAULT 0,
  next_submit_at REAL,
  submit_started_at REAL,
  copy_state TEXT NOT NULL DEFAULT 'none',
  copy_next_at REAL,
  copy_error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_genmedia_idem ON genmedia_jobs(user_id, idem_key) WHERE idem_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_genmedia_user ON genmedia_jobs(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_genmedia_open ON genmedia_jobs(booking_state, status, created_at);
CREATE INDEX IF NOT EXISTS idx_genmedia_upstream ON genmedia_jobs(driver, upstream_id);
CREATE TABLE IF NOT EXISTS genmedia_outputs(
  job_id TEXT NOT NULL REFERENCES genmedia_jobs(id) ON DELETE CASCADE,
  idx INTEGER NOT NULL,
  file_path TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  file_name TEXT,
  bytes INTEGER NOT NULL DEFAULT 0,
  created_at REAL,
  PRIMARY KEY(job_id, idx)
);
CREATE TABLE IF NOT EXISTS genmedia_webhook_events(
  event_id TEXT PRIMARY KEY,
  driver TEXT NOT NULL,
  job_id TEXT,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS genmedia_workflows(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  graph TEXT NOT NULL DEFAULT '{}',
  mappings TEXT NOT NULL DEFAULT '[]',
  kind TEXT NOT NULL DEFAULT 'image',
  title TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  updated_at REAL,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS genmedia_workflow_versions(
  id INTEGER PRIMARY KEY,
  workflow_id INTEGER NOT NULL REFERENCES genmedia_workflows(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  graph TEXT NOT NULL DEFAULT '{}',
  mappings TEXT NOT NULL DEFAULT '[]',
  created_at REAL,
  UNIQUE(workflow_id, version)
);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    // Herkunft der Anfrage: Gebucht wird später im Hintergrund, dort ist der Request-Kontext weg.
    ("genmedia_jobs", "lr_endpoint", "TEXT"),
    ("genmedia_jobs", "lr_tags", "TEXT NOT NULL DEFAULT '[]'"),
    ("genmedia_jobs", "lr_project", "INTEGER NOT NULL DEFAULT 0"),
    ("providers", "webhook_secret_enc", "TEXT"),
];

/// Webhook-Secrets aus `extra_headers` in die eigene, verschlüsselte Spalte holen. Dort standen sie im Klartext, waren unter
/// *Admin → Provider* lesbar und wären als Header zum Anbieter gegangen.
pub fn migrate(c: &rusqlite::Connection) -> rusqlite::Result<()> {
    let rows = crate::db::q_on(c, "SELECT id, extra_headers, webhook_secret_enc FROM providers WHERE extra_headers LIKE '%webhook_secret%'", &[])?;
    for r in rows {
        let Ok(mut extra) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(r.str("extra_headers")) else { continue };
        let enc = driver::take_webhook_secret(&mut extra);
        c.execute(
            "UPDATE providers SET extra_headers=?, webhook_secret_enc=COALESCE(NULLIF(webhook_secret_enc,''), ?) WHERE id=?",
            rusqlite::params![crate::pyjson::dumps(&serde_json::Value::Object(extra)), enc, r.i64("id")],
        )?;
    }
    Ok(())
}

/// Admin-Link (erscheint nur, wenn das Modul aktiv ist – wie die übrigen ext-Module).
pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("Medien-Erzeugung", "/admin/genmedia", "image")];

pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[];

pub fn router() -> Router<AppState> {
    Router::new().merge(routes::router()).merge(admin::router()).merge(workflows::admin_router())
}

/// Hintergrund-Aufgaben (nicht mit `LR_NO_BACKGROUND`): Pollen + Speicher-Aufräumen.
pub async fn startup(state: AppState) {
    worker::start(state);
}
