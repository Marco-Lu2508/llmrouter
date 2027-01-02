//! Port von app/ext/teams.py: Teams/Organisationen (Mitglieder, Rollen, Team-Keys, Team-Budget, Auswertung)
//! + SSO-Login per OpenID Connect.
//!
//! Abrechnung bleibt pro Nutzer: Kosten eines Team-Keys landen auf der Monatsrechnung des Nutzers, dem der Key gehört.
//! Das Team ist nur eine zusätzliche Budget- und Auswertungs-Ebene (usage.team_id).
//!
//! Für den Proxy: `check(key, user) -> (ok, status, msg)` vor dem Weiterreichen eines Requests aufrufen.

pub mod check;
pub mod settings;
pub mod settings_detail;
pub mod settings_budget;
pub mod settings_keys;
pub mod admin;

use axum::Router;

pub use check::check;

use crate::state::AppState;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS teams(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT UNIQUE NOT NULL,
  monthly_cost_limit REAL,
  monthly_token_limit INTEGER,
  created_by INTEGER,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS team_members(
  team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member',              -- owner | admin | member
  added_at REAL,
  PRIMARY KEY(team_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_team_members_user ON team_members(user_id);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("api_keys", "team_id", "INTEGER"),
    // vom Team-Owner/-Admin gesperrt (Nutzer kann nicht reaktivieren)
    ("api_keys", "team_disabled", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "team_id", "INTEGER"),
];

pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[("Teams", "/settings/teams", "users")];
pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("Teams", "/admin/teams", "users")];
pub const DOCS: &[(&str, &str, &str, &str)] = &[("ext/teams/docs.html", "teams", "Teams", "users")];

/// Rollen-Anzeige (Python ROLES, Reihenfolge wichtig für Templates).
pub const ROLES: &[(&str, &str)] = &[("owner", "Owner"), ("admin", "Admin"), ("member", "Mitglied")];

/// Abgerechnet werden nur Zeilen mit Status < 400 oder Completion-Tokens (wie core.month_usage).
pub const OK_ROWS: &str = "(status<400 OR completion_tokens>0 OR cost>0)";
/// Zeilen eines Teams: direkt getaggt oder über einen Team-Key.
pub const TEAM_ROWS: &str = "(team_id=? OR key_id IN (SELECT id FROM api_keys WHERE team_id=?))";
pub const MAX_TEAMS_PER_USER: i64 = 20;
pub const MAX_MEMBERS: i64 = 500;

/// Routen aller Teams-Seiten (Nutzer, Admin) – in Python: `include_router` vor proxy.router.
pub fn router() -> Router<AppState> {
    Router::new().merge(settings::router()).merge(admin::router())
}

/// Hook nach jedem record_usage (Python `teams.on_usage`).
pub fn on_usage(kw: &serde_json::Value) {
    check::on_usage(kw);
}
