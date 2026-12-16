//! Geltungsbereich: welche Abteilungen ein Nutzer sehen bzw. verwalten darf.
//!
//! - `admin`: alles sehen und verwalten.
//! - `finance`: alle Abteilungen sehen, Budgets/Kostenstellen setzen, keine Mitglieder verwalten.
//! - `dept_roles.manager`: eigene Abteilung(en) inkl. Unterabteilungen sehen + Mitglieder (Limits, Keys) verwalten.
//! - `dept_roles.viewer`: eigene Abteilung(en) inkl. Unterabteilungen nur sehen.
//!
//! Jede /org-Abfrage filtert über `Scope::sql_view()`; IDs kommen nur aus der DB (Ziffern), nie aus dem Request.
use std::collections::BTreeSet;

use super::model;
use crate::db::{self, Row, RowExt};

#[derive(Clone, Debug, Default)]
pub struct Scope {
    pub uid: i64,
    pub admin: bool,
    pub finance: bool,
    /// sieht alle Abteilungen (admin oder finance)
    pub all: bool,
    /// sichtbare Abteilungen (bei `all` leer – dann gelten alle)
    pub view: BTreeSet<i64>,
    /// verwaltbare Abteilungen (bei `admin` leer – dann gelten alle)
    pub manage: BTreeSet<i64>,
}

impl Scope {
    /// Überhaupt Zugang zu /org?
    pub fn any(&self) -> bool {
        self.all || !self.view.is_empty()
    }

    pub fn can_view(&self, dept: i64) -> bool {
        self.all || self.view.contains(&dept)
    }

    pub fn can_manage(&self, dept: i64) -> bool {
        self.admin || self.manage.contains(&dept)
    }

    /// Budgets und Kostenstellen setzen: Admin und Finanzen.
    pub fn can_set_budget(&self) -> bool {
        self.admin || self.finance
    }

    /// Darf die Kosten/Daten dieses Nutzers sehen? (eigene Abteilung im Bereich, oder Admin/Finanzen)
    pub fn can_view_user(&self, target: &Row) -> bool {
        self.all || target.opt_i64("department_id").is_some_and(|d| self.view.contains(&d))
    }

    /// Darf Limits/Keys dieses Nutzers ändern? Nie Admins/Finanzen, nie sich selbst (außer als Admin).
    pub fn can_manage_user(&self, target: &Row) -> bool {
        if self.admin {
            return true;
        }
        if target.i64("id") == self.uid || matches!(target.str("role"), "admin" | "finance") {
            return false;
        }
        target.opt_i64("department_id").is_some_and(|d| self.manage.contains(&d))
    }

    /// Sichtbare Abteilungs-IDs (bei `all` alle vorhandenen).
    pub fn dept_ids(&self) -> Vec<i64> {
        if self.all {
            return db::q("SELECT id FROM departments ORDER BY id", &[]).iter().map(|r| r.i64("id")).collect();
        }
        self.view.iter().copied().collect()
    }

    /// SQL-Bedingung für eine Abteilungs-Spalte: `col IN (…)`, bei `all` immer wahr, ohne Bereich immer falsch.
    /// `col` ist ein fester Spaltenname aus dem Code (nie aus dem Request).
    pub fn sql_view(&self, col: &str) -> String {
        if self.all {
            return "1=1".into();
        }
        format!("{col} IN {}", sql_in(&self.view.iter().copied().collect::<Vec<_>>()))
    }
}

/// `(1,2,3)` aus IDs; leer → `(NULL)` (passt auf nichts).
pub fn sql_in(ids: &[i64]) -> String {
    if ids.is_empty() {
        return "(NULL)".into();
    }
    let parts: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
    format!("({})", parts.join(","))
}

/// Bereich eines Nutzers (immer frisch aus der DB – Rollen ändern sich sofort).
pub fn scope(user: &Row) -> Scope {
    let mut s = Scope { uid: user.i64("id"), ..Default::default() };
    if !user.bool("active") {
        return s;
    }
    match user.str("role") {
        "admin" => {
            s.admin = true;
            s.all = true;
        }
        "finance" => {
            s.finance = true;
            s.all = true;
        }
        _ => {}
    }
    for r in db::q("SELECT department_id, role FROM dept_roles WHERE user_id=?", &[&s.uid]) {
        let d = r.i64("department_id");
        let tree = model::subtree(d);
        if r.str("role") == "manager" {
            s.manage.extend(tree.iter().copied());
        }
        if !s.all {
            s.view.extend(tree);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_list() {
        assert_eq!(sql_in(&[]), "(NULL)");
        assert_eq!(sql_in(&[3, 1]), "(3,1)");
        let s = Scope { view: [2, 5].into_iter().collect(), ..Default::default() };
        assert_eq!(s.sql_view("u.department_id"), "u.department_id IN (2,5)");
        assert!(s.can_view(5) && !s.can_view(3) && !s.can_manage(5));
        let a = Scope { all: true, admin: true, ..Default::default() };
        assert_eq!(a.sql_view("x"), "1=1");
        assert!(a.can_manage(99));
    }
}
