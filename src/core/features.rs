//! Einzeln schaltbare Funktionen – ersetzt den früheren Organisationsmodus (`org_mode`), der Abteilungen, SSO,
//! Teams, Kostenstellen-Abrechnung, Einlösecodes und den Kosten-Datenschutz nur gemeinsam an- und ausschaltete.
//!
//! - Module (`mod_teams` – Standard an, `mod_departments`, `mod_sso`): aus = Menüs und Seiten verschwinden, gelöscht
//!   wird nichts.
//!   Ein Modul mit Daten (Teams, Abteilungen, Identitätsanbieter) bleibt an – sonst gälten Budgets, Regeln oder
//!   SSO-Anmeldungen still nicht mehr. Die Einstellungsseite zeigt den Schalter dann gesperrt mit „in Verwendung“.
//! - Abrechnung: `billing_mode` ist frei wählbar (postpaid, prepaid, internal), nichts erzwingt `internal`.
//! - Einlösecodes: `codes_enabled`; bei Kostenstellen-Abrechnung (`internal`) gibt es keine Codes.
//! - Kosten-Datenschutz: `privacy_hide_user_costs` (Admins und Finanzen sehen nur Abteilungen und Summen),
//!   dazu `org_user_detail` und `org_min_group` für Abteilungsleitungen.

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;

use crate::db::{self, RowExt};

/// Optionales Modul.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Module {
    /// Teams mit gemeinsamen Keys und Budgets (`/settings/teams`, `/admin/teams`).
    Teams,
    /// Abteilungen, Kostenstellen, Budgets und Kostensicht (`/org`, `/admin/org`).
    Departments,
    /// Anmeldung über Identitätsanbieter: OIDC, LDAP, SCIM (`/admin/idp`).
    Sso,
}

impl Module {
    pub const ALL: [Module; 3] = [Module::Teams, Module::Departments, Module::Sso];

    /// Einstellungs-Schlüssel (`"1"` = an).
    pub fn key(self) -> &'static str {
        match self {
            Module::Teams => "mod_teams",
            Module::Departments => "mod_departments",
            Module::Sso => "mod_sso",
        }
    }

    /// Kurzname für Formulare und Templates.
    pub fn id(self) -> &'static str {
        match self {
            Module::Teams => "teams",
            Module::Departments => "departments",
            Module::Sso => "sso",
        }
    }

    /// Admin-Seite des Moduls.
    pub fn admin_url(self) -> &'static str {
        match self {
            Module::Teams => "/admin/teams",
            Module::Departments => "/admin/org",
            Module::Sso => "/admin/idp",
        }
    }

    fn table(self) -> &'static str {
        match self {
            Module::Teams => "teams",
            Module::Departments => "departments",
            Module::Sso => "idps",
        }
    }

    /// Wie viele Einträge das Modul schon hat (Teams, Abteilungen, Identitätsanbieter).
    pub fn in_use(self) -> i64 {
        db::q1(&format!("SELECT COUNT(*) n FROM {}", self.table()), &[]).map(|r| r.i64("n")).unwrap_or(0)
    }

    /// Modul zu einer Admin-URL (für Menü-Links der Erweiterungen).
    pub fn of_admin_url(url: &str) -> Option<Module> {
        Module::ALL.into_iter().find(|m| m.admin_url() == url)
    }
}

/// Modul, zu dem ein Seitenpfad gehört (nur Verwaltungs- und Ansichtsseiten; Anmelde-, SCIM- und API-Wege der
/// Module bleiben unberührt – sie greifen nur, wenn Daten da sind, und dann ist das Modul ohnehin an).
pub fn module_of_path(path: &str) -> Option<Module> {
    let under = |p: &str| path == p || path.strip_prefix(p).is_some_and(|r| r.starts_with('/'));
    if under("/admin/teams") || under("/settings/teams") {
        Some(Module::Teams)
    } else if under("/admin/idp") {
        Some(Module::Sso)
    } else if under("/admin/org") || under("/org") {
        Some(Module::Departments)
    } else {
        None
    }
}

/// Middleware: Seiten ausgeschalteter Module gibt es nicht. Admins landen per GET auf den Einstellungen beim
/// passenden Schalter, alles andere bekommt 404 (Fehlerseite über `web::normalize_errors`).
pub async fn module_gate(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if let Some(m) = module_of_path(path)
        && !module_on(m)
    {
        if path.starts_with("/admin/") && req.method() == Method::GET {
            let (parts, body) = req.into_parts();
            let info = crate::ui::ReqInfo::from_parts(&parts);
            let is_admin = crate::ui::session::current(&info).is_some_and(|(u, _)| u.str("role") == "admin");
            if is_admin {
                let msg = match m {
                    Module::Teams => "Das Modul Teams ist ausgeschaltet – hier kannst du es einschalten.",
                    Module::Departments => "Das Modul Abteilungen & Kostenstellen ist ausgeschaltet – hier kannst du es einschalten.",
                    Module::Sso => "Das Modul Anmeldung & SSO ist ausgeschaltet – hier kannst du es einschalten.",
                };
                let loc = format!("/admin/settings?msg={}#modules", crate::ui::session::quote(msg));
                return crate::ui::session::redirect(&loc, StatusCode::SEE_OTHER);
            }
            let _ = body;
        }
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(req).await
}

/// Ist das Modul an? Eingeschaltet oder in Verwendung (Daten vorhanden).
pub fn module_on(m: Module) -> bool {
    db::get_setting(m.key()).trim() == "1" || m.in_use() > 0
}

/// Abrechnungsmodus wie eingestellt: `postpaid` (Standard), `prepaid` oder `internal` (Kostenstellen).
pub fn billing_mode() -> &'static str {
    match db::get_setting("billing_mode").trim() {
        "prepaid" => "prepaid",
        "internal" => "internal",
        _ => "postpaid",
    }
}

/// Private Abrechnung (Rechnungen, Beiträge, MwSt, Monatsfreigaben) – alles außer Kostenstellen.
pub fn personal_billing() -> bool {
    billing_mode() != "internal"
}

/// Einlösecodes (Guthaben, Monatsfreigaben) nutzbar? Eingeschaltet und keine Kostenstellen-Abrechnung.
pub fn codes_enabled() -> bool {
    db::get_setting("codes_enabled").trim() != "0" && personal_billing()
}

/// Kosten-Datenschutz: Admins und Finanzen sehen keine Einzelkosten von Personen, nur Abteilungen und Summen;
/// Protokolle und Exporte nennen die Abteilung statt der Person.
pub fn hide_user_costs() -> bool {
    db::get_setting("privacy_hide_user_costs").trim() == "1"
}

fn get(c: &Connection, k: &str) -> String {
    c.query_row("SELECT v FROM settings WHERE k=?", [k], |r| r.get::<_, Option<String>>(0)).ok().flatten().unwrap_or_default()
}

fn put(c: &Connection, k: &str, v: &str) -> rusqlite::Result<()> {
    c.execute("INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", [k, v])?;
    Ok(())
}

fn count(c: &Connection, table: &str) -> i64 {
    c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap_or(0)
}

/// Einmalige Übernahme des alten `org_mode` in die Einzel-Einstellungen (Merker `features_v1`). Verhalten bleibt
/// gleich: explizit an → alle Module, Kostenstellen, keine Codes, Kosten-Datenschutz; nicht gesetzt, aber
/// Abteilungen/IdPs vorhanden (damals automatisch an) → Module, Kostenstellen, keine Codes; sonst nichts.
pub fn migrate(c: &Connection) -> rusqlite::Result<()> {
    if get(c, "features_v1") == "1" {
        return Ok(());
    }
    let om = get(c, "org_mode");
    let om = om.trim();
    let data = count(c, "departments") > 0 || count(c, "idps") > 0;
    if om == "1" || (om.is_empty() && data) {
        for m in Module::ALL {
            put(c, m.key(), "1")?;
        }
        put(c, "billing_mode", "internal")?;
        put(c, "codes_enabled", "0")?;
        if om == "1" {
            put(c, "privacy_hide_user_costs", "1")?;
        }
    }
    put(c, "features_v1", "1")?;
    Ok(())
}
