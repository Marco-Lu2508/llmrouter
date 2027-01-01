//! Chat und Studio: serverseitige Tool-Schleife, Bibliothek, Besetzung, Storyboards und Abgleich.
use axum::Router;

use crate::state::AppState;

pub mod admin;
pub mod artifacts;
pub mod assets;
pub mod attachments;
pub mod auth;
pub mod cast;
pub mod compilebody;
pub mod contract;
pub mod cost;
pub mod library;
pub mod looks;
pub mod routes;
pub mod runs;
pub mod storyboard;
pub mod syncdata;

/// Schema des Studio-Moduls. Alle Nutzdaten mit ON DELETE CASCADE an `users`,
/// damit das Löschen eines Kontos auch Läufe, Unterhaltungen und Bibliothek entfernt.
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS studio_runs(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id INTEGER,
  model TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running',
  messages_enc TEXT NOT NULL DEFAULT '',
  tools_enabled TEXT NOT NULL DEFAULT '[]',
  max_steps INTEGER NOT NULL DEFAULT 8,
  max_cost_usd REAL,
  spent_usd REAL NOT NULL DEFAULT 0,
  conversation_id TEXT,
  pending TEXT,
  error TEXT,
  node_id TEXT NOT NULL DEFAULT '',
  lr_host TEXT NOT NULL DEFAULT '',
  lr_geo TEXT NOT NULL DEFAULT '',
  lr_tags TEXT NOT NULL DEFAULT '[]',
  lr_project INTEGER NOT NULL DEFAULT 0,
  created_at REAL, updated_at REAL, ended_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_runs_user ON studio_runs(user_id, created_at);
CREATE TABLE IF NOT EXISTS studio_run_events(
  run_id TEXT NOT NULL REFERENCES studio_runs(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  kind TEXT NOT NULL,
  payload_enc TEXT NOT NULL DEFAULT '', payload TEXT NOT NULL DEFAULT '{}',
  created_at REAL,
  PRIMARY KEY(run_id, seq)
);
CREATE TABLE IF NOT EXISTS studio_artifacts(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT 'html',
  title TEXT NOT NULL DEFAULT '',
  content_enc TEXT NOT NULL DEFAULT '',
  bytes INTEGER NOT NULL DEFAULT 0,
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_artifacts_user ON studio_artifacts(user_id, created_at);
CREATE TABLE IF NOT EXISTS studio_conversations(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL DEFAULT '',
  rev INTEGER NOT NULL DEFAULT 1,
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_conv_user ON studio_conversations(user_id, updated_at);
CREATE TABLE IF NOT EXISTS studio_messages(
  id TEXT NOT NULL,
  conversation_id TEXT NOT NULL REFERENCES studio_conversations(id) ON DELETE CASCADE,
  ord INTEGER NOT NULL DEFAULT 0,
  content_enc TEXT NOT NULL DEFAULT '',
  created_at REAL,
  PRIMARY KEY(conversation_id, id)
);
CREATE INDEX IF NOT EXISTS idx_studio_msg_conv ON studio_messages(conversation_id, ord);
CREATE TABLE IF NOT EXISTS studio_attachments(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT 'file',
  media_kind TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  content_enc TEXT NOT NULL DEFAULT '',
  text_out TEXT,
  mime TEXT NOT NULL DEFAULT '',
  bytes INTEGER NOT NULL DEFAULT 0,
  created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_att_user ON studio_attachments(user_id, created_at);
CREATE TABLE IF NOT EXISTS studio_assets(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  source TEXT NOT NULL DEFAULT 'upload',
  job_id TEXT,
  output_idx INTEGER,
  kind TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt TEXT,
  params TEXT NOT NULL DEFAULT '{}',
  collection TEXT NOT NULL DEFAULT '',
  favorite INTEGER NOT NULL DEFAULT 0,
  file_path TEXT,
  content_type TEXT NOT NULL DEFAULT '',
  file_name TEXT,
  bytes INTEGER NOT NULL DEFAULT 0,
  created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_assets_user ON studio_assets(user_id, created_at);
CREATE TABLE IF NOT EXISTS studio_cast(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT 'character',
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  refs TEXT NOT NULL DEFAULT '[]',
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_cast_user ON studio_cast(user_id, name);
CREATE TABLE IF NOT EXISTS studio_storyboards(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  chain INTEGER NOT NULL DEFAULT 0,
  parallel INTEGER NOT NULL DEFAULT 0,
  est_total REAL,
  error TEXT,
  lr_host TEXT NOT NULL DEFAULT '',
  lr_geo TEXT NOT NULL DEFAULT '',
  lr_tags TEXT NOT NULL DEFAULT '[]',
  lr_project INTEGER NOT NULL DEFAULT 0,
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_sb_user ON studio_storyboards(user_id, created_at);
CREATE TABLE IF NOT EXISTS studio_shots(
  id TEXT PRIMARY KEY,
  storyboard_id TEXT NOT NULL REFERENCES studio_storyboards(id) ON DELETE CASCADE,
  ord INTEGER NOT NULL DEFAULT 0,
  prompt TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT '',
  params TEXT NOT NULL DEFAULT '{}',
  start_ref TEXT,
  end_ref TEXT,
  cast_ids TEXT NOT NULL DEFAULT '[]',
  job_id TEXT,
  asset_id TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_shots_sb ON studio_shots(storyboard_id, ord);
CREATE TABLE IF NOT EXISTS studio_looks(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  visibility TEXT NOT NULL DEFAULT 'private',
  team_id INTEGER,
  camera TEXT NOT NULL DEFAULT '',
  lens TEXT NOT NULL DEFAULT '',
  light TEXT NOT NULL DEFAULT '',
  movement TEXT NOT NULL DEFAULT '',
  color TEXT NOT NULL DEFAULT '',
  negative TEXT NOT NULL DEFAULT '',
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_studio_looks_user ON studio_looks(user_id, name);
CREATE TABLE IF NOT EXISTS studio_snapshots(
  shot_id TEXT PRIMARY KEY REFERENCES studio_shots(id) ON DELETE CASCADE,
  content_enc TEXT NOT NULL DEFAULT '',
  created_at REAL
);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("users", "studio_sync_on", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_runs", "messages_enc", "TEXT NOT NULL DEFAULT ''"),
    ("studio_runs", "node_id", "TEXT NOT NULL DEFAULT ''"),
    ("studio_runs", "lr_host", "TEXT NOT NULL DEFAULT ''"),
    ("studio_runs", "lr_geo", "TEXT NOT NULL DEFAULT ''"),
    ("studio_runs", "lr_tags", "TEXT NOT NULL DEFAULT '[]'"),
    ("studio_runs", "lr_project", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_run_events", "payload_enc", "TEXT NOT NULL DEFAULT ''"),
    ("studio_conversations", "data_enc", "TEXT NOT NULL DEFAULT ''"),
    ("studio_conversations", "bytes", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_shots", "attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_assets", "deleted", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_attachments", "mime", "TEXT NOT NULL DEFAULT ''"),
    ("studio_storyboards", "lr_host", "TEXT NOT NULL DEFAULT ''"),
    ("studio_storyboards", "lr_geo", "TEXT NOT NULL DEFAULT ''"),
    ("studio_storyboards", "lr_tags", "TEXT NOT NULL DEFAULT '[]'"),
    ("studio_storyboards", "lr_project", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_storyboards", "lr_endpoint", "TEXT NOT NULL DEFAULT ''"),
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("Studio", "/admin/studio", "message")];
pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[];

pub fn router() -> Router<AppState> {
    Router::new().merge(routes::router()).merge(admin::router())
}

/// Hintergrund-Aufgaben (nicht mit `LR_NO_BACKGROUND`):
/// unterbrochene Läufe als solche markieren (nie stumm doppelt ausführen),
/// dann die Warteschleife für Storyboards starten.
pub async fn startup(state: AppState) {
    runs::mark_interrupted_on_start();
    storyboard::start(state);
    // Löschen nach Aufbewahrung nur, wenn der Abgleich an ist (sonst bleibt alles lokal im Browser).
    syncdata::prune_on_start();
    runs::prune_old_runs();
}
