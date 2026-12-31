//! Skills: mehrteilige Anweisungen mit Referenzen, Modellrollen und erlaubten
//! Tools, dazu der Prompt-Compiler je Modellfamilie und die Pipeline
//! Entwurf → Prüfung → Endfassung.
//!
//! Öffentliche Schnittstelle (genaue Signaturen im Bericht):
//! `registry::{resolve, ResolvedSkill, ResolveCtx}`, `compile::{compile,
//! ShotSpec, Family, Compiled}`, `pipeline::{create, confirm, cancel,
//! parse_check}`, `pack::{build_pack, parse_pack}`.
pub mod compile;
pub mod pack;
pub mod pipeline;
pub mod registry;
pub mod routes;

use std::time::Duration;

use axum::Router;

use crate::state::AppState;

/// Skill-Registry + Fassungen; Nutzerdaten mit ON DELETE CASCADE an `users`.
/// Pipelines hängen an `users` (Löschen des Kontos entfernt auch Läufe).
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS skills(
  id INTEGER PRIMARY KEY,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  visibility TEXT NOT NULL DEFAULT 'private',
  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  team_id INTEGER,
  created_at REAL, updated_at REAL,
  UNIQUE(owner_id, slug)
);
CREATE INDEX IF NOT EXISTS idx_skills_owner ON skills(owner_id);
CREATE INDEX IF NOT EXISTS idx_skills_visibility ON skills(visibility, team_id);
CREATE TABLE IF NOT EXISTS skill_versions(
  id INTEGER PRIMARY KEY,
  skill_id INTEGER NOT NULL REFERENCES skills(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  instructions TEXT NOT NULL,
  model_roles TEXT NOT NULL DEFAULT '{}',
  tools TEXT NOT NULL DEFAULT '[]',
  variables TEXT NOT NULL DEFAULT '[]',
  refs TEXT NOT NULL DEFAULT '[]',
  is_active INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER, created_at REAL,
  UNIQUE(skill_id, version)
);
CREATE TABLE IF NOT EXISTS skill_pipelines(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id INTEGER,
  status TEXT NOT NULL DEFAULT 'running',
  phase TEXT NOT NULL DEFAULT 'drafting',
  planner_model TEXT NOT NULL DEFAULT '',
  draft_model TEXT NOT NULL, check_model TEXT NOT NULL, final_model TEXT NOT NULL,
  checklist TEXT NOT NULL DEFAULT '[]',
  shot TEXT NOT NULL DEFAULT '{}',
  media TEXT NOT NULL DEFAULT '{}',
  draft_media TEXT NOT NULL DEFAULT '{}',
  prompt TEXT NOT NULL DEFAULT '',
  draft_prompt TEXT,
  draft_job_id TEXT, draft_job_attempt INTEGER,
  last_check TEXT,
  final_job_id TEXT, final_check TEXT,
  use_draft_as TEXT,
  check_final INTEGER NOT NULL DEFAULT 0,
  max_cost REAL, spent_cost REAL NOT NULL DEFAULT 0, est_cost REAL,
  attempt INTEGER NOT NULL DEFAULT 1, max_attempts INTEGER NOT NULL DEFAULT 3,
  require_confirmation INTEGER NOT NULL DEFAULT 0,
  lease_owner TEXT, lease_until REAL,
  next_at REAL, retries INTEGER NOT NULL DEFAULT 0,
  lr_host TEXT NOT NULL DEFAULT '', lr_geo TEXT, lr_tags TEXT NOT NULL DEFAULT '[]', lr_project INTEGER NOT NULL DEFAULT 0, lr_endpoint INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  created_at REAL, updated_at REAL
);
CREATE INDEX IF NOT EXISTS idx_skill_pipelines_user ON skill_pipelines(user_id, created_at);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("skill_pipelines", "planner_model", "TEXT NOT NULL DEFAULT ''"),
    ("skill_pipelines", "draft_media", "TEXT NOT NULL DEFAULT '{}'"),
    ("skill_pipelines", "draft_job_id", "TEXT"),
    ("skill_pipelines", "draft_job_attempt", "INTEGER"),
    ("skill_pipelines", "final_check", "TEXT"),
    ("skill_pipelines", "use_draft_as", "TEXT"),
    ("skill_pipelines", "check_final", "INTEGER NOT NULL DEFAULT 0"),
    ("skill_pipelines", "est_cost", "REAL"),
    ("skill_pipelines", "lease_owner", "TEXT"),
    ("skill_pipelines", "lease_until", "REAL"),
    ("skill_pipelines", "next_at", "REAL"),
    ("skill_pipelines", "retries", "INTEGER NOT NULL DEFAULT 0"),
    ("skill_pipelines", "lr_host", "TEXT NOT NULL DEFAULT ''"),
    ("skill_pipelines", "lr_geo", "TEXT"),
    ("skill_pipelines", "lr_tags", "TEXT NOT NULL DEFAULT '[]'"),
    ("skill_pipelines", "lr_project", "INTEGER NOT NULL DEFAULT 0"),
    ("skill_pipelines", "lr_endpoint", "INTEGER NOT NULL DEFAULT 0"),
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[];
pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[("Skills", "/skills", "blocks")];

pub fn router() -> Router<AppState> {
    routes::router()
}

/// Hintergrund-Aufgaben (nicht mit `LR_NO_BACKGROUND`): Pipelines weiterführen.
/// Zustand steht in der DB; `step` leitet den nächsten Schritt daraus ab und
/// sperrt per bedingtem UPDATE, sodass Neustarts/Mehrknoten sicher sind.
pub async fn startup(state: AppState) {
    if std::env::var("LR_NO_BACKGROUND").is_ok_and(|v| v == "1") {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            pipeline::run_once(state.clone()).await;
        }
    });
}
