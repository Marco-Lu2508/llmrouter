//! Organisation: Abteilungen (hierarchisch), Abteilungsrollen, Gruppen-Zuordnungen aus Identitätsanbietern,
//! Geltungsbereiche (wer sieht welche Kosten), Abteilungsbudgets, Provisioning von IdP-Identitäten.
//!
//! Grundregeln:
//! - /admin bleibt reiner Admin-Bereich; Kosten-Ansichten mit Geltungsbereich liegen unter /org und filtern JEDE
//!   Abfrage über `scope::scope(user)`.
//! - `usage.department_id` wird beim Schreiben gestempelt (`core::record_usage`) – Historie bleibt richtig.
//! - IdPs dürfen hochstufen, aber nur herabstufen/entfernen, was sie selbst gesetzt haben (`*_src`/`source`).
pub mod admin;
pub mod budget;
pub mod groups;
pub mod model;
pub mod ou;
pub mod provision;
pub mod scope;
pub mod views;

use axum::Router;
use serde_json::Value;

use crate::db::{self, Row, RowExt};
use crate::state::AppState;

pub use provision::{ExtIdentity, Purpose, provision};
pub use scope::{Scope, scope};

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS departments(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT UNIQUE NOT NULL,
  parent_id INTEGER REFERENCES departments(id) ON DELETE SET NULL,
  cost_center TEXT,                                  -- Kostenstelle (Export)
  monthly_cost_limit REAL,                           -- $ pro Monat für die Abteilung inkl. Unterabteilungen
  monthly_token_limit INTEGER,
  budget_warn_pct INTEGER NOT NULL DEFAULT 80,
  ext_key TEXT,                                      -- automatisch angelegt aus IdP-Attribut (klein geschrieben)
  allowed_models TEXT,                               -- JSON-Liste von Mustern (nur diese; leer = alle)
  blocked_models TEXT,                               -- JSON-Liste von Mustern (alle außer diese)
  allowed_tiers TEXT,                                -- JSON-Liste (Standard immer; fehlt = keine Einschränkung)
  required_geo TEXT,                                 -- Datenresidenz-Pflicht (leer = keine; wird auf Unterabteilungen vererbt)
  keys_self_service TEXT,                            -- "1"/"0" (leer = erben)
  max_keys_per_user INTEGER,                         -- leer = von Einstellung/Eltern erben
  created_at REAL
);
CREATE INDEX IF NOT EXISTS lr_dept_parent ON departments(parent_id);
CREATE UNIQUE INDEX IF NOT EXISTS lr_dept_extkey ON departments(ext_key);
CREATE TABLE IF NOT EXISTS dept_roles(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE,
  role TEXT NOT NULL,                                -- manager | viewer
  source TEXT NOT NULL DEFAULT 'manual',             -- manual | idp:<id>
  created_at REAL,
  PRIMARY KEY(user_id, department_id, role)
);
CREATE INDEX IF NOT EXISTS lr_dept_roles_dept ON dept_roles(department_id);
CREATE TABLE IF NOT EXISTS group_maps(
  id INTEGER PRIMARY KEY,
  idp_id INTEGER,                                    -- NULL = gilt für alle Identitätsanbieter
  ext_group TEXT NOT NULL,                           -- Gruppenname / DN / Objekt-ID; '*' am Ende = Präfix
  department_id INTEGER REFERENCES departments(id) ON DELETE CASCADE,
  role TEXT,                                         -- NULL = Mitglied der Abteilung | admin | finance | dept_manager | dept_viewer
  team_id INTEGER,
  team_role TEXT,
  priority INTEGER NOT NULL DEFAULT 0,               -- mehrere Abteilungen passen → höchste gewinnt
  note TEXT,
  created_at REAL
);
CREATE INDEX IF NOT EXISTS lr_group_maps_idp ON group_maps(idp_id);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("users", "department_id", "INTEGER"),
    ("users", "dept_src", "TEXT"),        // manual | idp:<id> | NULL
    ("users", "role_src", "TEXT"),        // NULL/local | idp:<id>
    ("users", "auth_source", "TEXT"),     // NULL/local | idp:<id> (angelegt von)
    ("users", "sso_login_at", "REAL"),    // letzter interaktiver Login über einen IdP
    ("users", "deact_src", "TEXT"),       // wer hat gesperrt: NULL = Admin | idp:<id>
    ("usage", "department_id", "INTEGER"),
    ("api_keys", "org_disabled", "INTEGER NOT NULL DEFAULT 0"),
    ("team_members", "source", "TEXT"),
    ("departments", "allowed_models", "TEXT"),
    ("departments", "blocked_models", "TEXT"),
    ("departments", "allowed_tiers", "TEXT"),
    ("users", "blocked_models", "TEXT"),
    ("departments", "required_geo", "TEXT"),
    ("departments", "keys_self_service", "TEXT"),
    ("departments", "max_keys_per_user", "INTEGER"),
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("Organisation", "/admin/org", "building")];
pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[];
pub const DOCS: &[(&str, &str, &str, &str)] = &[];

/// Globale Rollen in `users.role` (Reihenfolge = Rang).
pub const GLOBAL_ROLES: &[(&str, &str)] = &[("user", "Nutzer"), ("finance", "Finanzen (alle Kosten lesen)"), ("admin", "Admin")];
/// Abteilungsrollen in `dept_roles.role`.
pub const DEPT_ROLES: &[(&str, &str)] = &[("manager", "Abteilungs-Admin"), ("viewer", "Kosten ansehen")];
/// Rollen in `group_maps.role`.
pub const MAP_ROLES: &[(&str, &str)] = &[
    ("", "Mitglied der Abteilung"),
    ("dept_manager", "Abteilungs-Admin"),
    ("dept_viewer", "Kosten der Abteilung ansehen"),
    ("finance", "Finanzen (alle Kosten)"),
    ("admin", "Admin"),
];

/// Rang einer globalen Rolle (user < finance < admin).
pub fn role_rank(r: &str) -> i32 {
    match r {
        "admin" => 2,
        "finance" => 1,
        _ => 0,
    }
}

pub fn router() -> Router<AppState> {
    Router::new().merge(views::router()).merge(admin::router())
}

/// Hook nach jedem record_usage.
pub fn on_usage(kw: &Value) {
    budget::on_usage(kw);
}

/// Organisationsmodus an oder aus?
/// - Explizit gesetzt: `"1"` → an, `"0"` → aus.
/// - Noch nicht gesetzt (`""`): Standard ist AUS (schlanker Privatbetrieb), außer die DB hat bereits
///   Abteilungen oder Identitätsanbieter (Abwärtskompatibilität für bestehende Enterprise-Instanzen/Tests).
pub fn org_mode_enabled() -> bool {
    match db::get_setting("org_mode").trim() {
        "1" => true,
        "0" => false,
        _ => db::q1("SELECT 1 x FROM departments LIMIT 1", &[]).is_some()
            || db::q1("SELECT 1 x FROM idps LIMIT 1", &[]).is_some(),
    }
}

/// Wie wurde der Organisationsmodus aktiviert? Für ehrliche Admin-Anzeigen (kein falsches
/// „streng abgeschottet“, wenn nur Abteilungen existieren, aber `org_mode` nie explizit an war).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrgModeSource {
    /// `org_mode=1` explizit gesetzt (Admin-Entscheidung).
    ExplicitOn,
    /// `org_mode=0` explizit gesetzt (bewusst aus, auch bei vorhandenen Abteilungen/IdPs).
    ExplicitOff,
    /// Nicht gesetzt, aber Abteilungen/IdPs vorhanden → faktisch an (Altbestand).
    AutoFromData,
    /// Nicht gesetzt und keine Abteilungen/IdPs → aus.
    UnsetOff,
}

/// Herkunft des Organisationsmodus (siehe `OrgModeSource`).
pub fn org_mode_source() -> OrgModeSource {
    match db::get_setting("org_mode").trim() {
        "1" => OrgModeSource::ExplicitOn,
        "0" => OrgModeSource::ExplicitOff,
        _ => {
            if db::q1("SELECT 1 x FROM departments LIMIT 1", &[]).is_some()
                || db::q1("SELECT 1 x FROM idps LIMIT 1", &[])
                    .is_some()
            {
                OrgModeSource::AutoFromData
            } else {
                OrgModeSource::UnsetOff
            }
        }
    }
}

/// Ist `strict_cost_privacy` WIRKLICH aktiv, wenn `org_mode` nur automatisch (AutoFromData)
/// eingeschaltet ist? Nein – die strikte Kosten-Isolation greift nur bei explizitem `"1"`.
/// Admin-Anzeigen müssen diesen Unterschied benennen statt „strikt“ zu suggerieren, wenn nur
/// der Auto-Modus läuft. → (aktiv, Quelle) für ehrliche Beschriftung.
pub fn strict_privacy_status() -> (bool, OrgModeSource) {
    (strict_cost_privacy(), org_mode_source())
}

/// Strikte Kosten-Isolation im Organisationsmodus (Betriebsrat/DSGVO):
/// - Aktiv, sobald `org_mode == "1"` explizit eingeschaltet ist.
/// - Jeder Nutzer sieht nur seine eigenen Kosten (/settings/credits, /settings/activity).
/// - Abteilungsleiter sehen nur Gesamtkosten ihrer Abteilung (keine Einzelpersonen).
/// - Admins & Finanzen sehen nur Kosten je Abteilung und Gesamtkosten (keine Einzelpersonen).
pub fn strict_cost_privacy() -> bool {
    db::get_setting("org_mode").trim() == "1"
}

/// Darf der Nutzer /org sehen? (Nur im Organisationsmodus; Admin, Finanzen oder Abteilungsrolle.)
pub fn has_scope(user: &Row) -> bool {
    if !org_mode_enabled() {
        return false;
    }
    if matches!(user.str("role"), "admin" | "finance") {
        return true;
    }
    db::q1("SELECT 1 x FROM dept_roles WHERE user_id=? LIMIT 1", &[&user.i64("id")]).is_some()
}

/// Proxy-Hook vor jedem Modell-Request (nach teams::check): von der Abteilungsleitung gesperrter Key, veraltete
/// SSO-Anmeldung (`key_max_age_days`), Abteilungsbudget. → (ok, Status, Meldung).
pub fn key_check(key: &Row, user: &Row) -> (bool, u16, String) {
    if key.bool("org_disabled") {
        return (false, 403, "API-Key wurde von der Abteilungsleitung gesperrt".into());
    }
    if let Some(msg) = provision::stale_login(user) {
        return (false, 401, msg);
    }
    if user.str("role") != "admin"
        && let Some(d) = user.opt_i64("department_id")
        && let Some(msg) = budget::exceeded(d)
    {
        return (false, 402, msg);
    }
    (true, 200, String::new())
}
