//! Gruppen eines Identitätsanbieters anwenden: Abteilung, globale Rolle, Abteilungsrollen, Teams.
//! Herabstufen/Entfernen nur, was dieser IdP selbst gesetzt hat; der letzte aktive Admin bleibt Admin.
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use serde_json::json;

use super::provision::group_matches;
use super::{model, role_rank};
use crate::bounded::Bounded;
use crate::db::{self, Row, RowExt};
use crate::ext::idp::{self, Idp};

/// Gruppen-Zuordnungen, die auf diese Gruppen passen (höchste Priorität zuerst).
pub fn matching_maps(idp_id: i64, groups: &[String]) -> Vec<Row> {
    db::q("SELECT * FROM group_maps WHERE idp_id IS NULL OR idp_id=? ORDER BY priority DESC, id", &[&idp_id])
        .into_iter()
        .filter(|m| groups.iter().any(|g| group_matches(m.str("ext_group"), g)))
        .collect()
}

fn role_of(m: &Row) -> &str {
    m.opt_str("role").unwrap_or("")
}

/// Nur lesend: Was würde `apply_groups` aus diesen Gruppen machen (Abteilung, Rolle, Teams)? Für Tests und
/// Vorab-Prüfungen, ohne zu schreiben. `apply_groups` selbst bleibt die einzige Schreibstelle.
pub struct GroupPreview {
    pub department_id: Option<i64>,
    pub role: String,
    pub dept_roles: std::collections::BTreeSet<(i64, String)>,
    pub teams: std::collections::HashMap<i64, String>,
}

pub fn preview_groups(idp: &Idp, groups: &[String]) -> GroupPreview {
    let matched = matching_maps(idp.id, groups);
    let mut dept: Option<i64> = matched.iter().filter(|m| role_of(m).is_empty()).find_map(|m| m.opt_i64("department_id"));
    let own = |m: &&Row| m.opt_i64("idp_id") == Some(idp.id);
    let role = if matched.iter().filter(own).any(|m| role_of(m) == "admin") {
        "admin".to_string()
    } else if matched.iter().filter(own).any(|m| role_of(m) == "finance") {
        "finance".to_string()
    } else {
        "user".to_string()
    };
    let mut dept_roles: std::collections::BTreeSet<(i64, String)> = std::collections::BTreeSet::new();
    for m in &matched {
        let Some(d) = m.opt_i64("department_id") else { continue };
        match role_of(m) {
            "dept_manager" if own(&m) => { dept_roles.insert((d, "manager".into())); }
            "dept_viewer" => { dept_roles.insert((d, "viewer".into())); }
            _ => {}
        }
    }
    let rank = |r: &str| match r { "owner" => 2, "admin" => 1, _ => 0 };
    let mut teams: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
    for m in &matched {
        let Some(t) = m.opt_i64("team_id") else { continue };
        let r = match m.opt_str("team_role").unwrap_or("") {
            "owner" if own(&m) => "owner",
            "admin" if own(&m) => "admin",
            _ => "member",
        };
        let e = teams.entry(t).or_insert_with(|| r.to_string());
        if rank(r) > rank(e) {
            *e = r.to_string();
        }
    }
    GroupPreview { department_id: dept.take(), role, dept_roles, teams }
}

/// Gruppen → Abteilung (Mitgliedschaft), globale Rolle, Abteilungsrollen, Teams.
/// `groups` enthält neben den gelieferten Gruppen auch die OU-Vorfahren (normalisierte DNs);
/// `user_dn` ist der DN des Nutzerobjekts (für die OU-Abteilungshierarchie).
pub fn apply_groups(uid: i64, idp: &Idp, groups: &[String], dept_attr: Option<&str>, user_dn: Option<&str>) {
    let Some(user) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return;
    };
    let src = idp.source();
    let matched = matching_maps(idp.id, groups);

    // 1) Abteilung: explizite Zuordnung (auch OU) mit höchster Priorität, sonst OU-Automatik, sonst Attribut.
    //    Die OU-Kette baut die Hierarchie; explizite Zuordnungen (inkl. OU) bleiben Vorrang.
    let mut want_dept: Option<i64> = matched.iter().filter(|m| role_of(m).is_empty()).find_map(|m| m.opt_i64("department_id"));
    if want_dept.is_none()
        && idp.cfg_bool("dept_from_ou")
        && let Some(dn) = user_dn.filter(|d| !d.trim().is_empty())
    {
        let root = idp.cfg_str("ou_root");
        let chain = super::ou::chain_below_root(dn, (!root.is_empty()).then_some(root.as_str()));
        if !chain.is_empty() {
            want_dept = model::dept_for_ou_chain(&chain, idp.dept_autocreate);
        }
    }
    if want_dept.is_none() && idp.dept_attr
        && let Some(a) = dept_attr.map(str::trim).filter(|a| !a.is_empty())
    {
        want_dept = model::find_or_create(a, idp.dept_autocreate);
    }
    let dsrc = user.opt_str("dept_src").unwrap_or("");
    let cur_dept = user.opt_i64("department_id");
    if dsrc != "manual" {
        match want_dept {
            Some(d) if cur_dept != Some(d) => model::set_user_dept(uid, Some(d), &src),
            None if dsrc == src && cur_dept.is_some() => model::set_user_dept(uid, None, &src),
            _ => {}
        }
    }

    // 2) Globale Rolle: hochstufen immer, herabstufen nur IdP-verwaltete Rollen. Die höchste Rolle aller passenden
    //    Zuordnungen gilt – aber NUR aus Zuordnungen genau dieses IdP (IdP-übergreifende Zuordnungen vergeben keine
    //    globalen Rechte, sonst könnte ein zweiter, schwächerer IdP Admins erzeugen).
    let own = |m: &&Row| m.opt_i64("idp_id") == Some(idp.id);
    let want_role = if matched.iter().filter(own).any(|m| role_of(m) == "admin") {
        "admin"
    } else if matched.iter().filter(own).any(|m| role_of(m) == "finance") {
        "finance"
    } else {
        "user"
    };
    let cur_role = user.str("role").to_string();
    let idp_managed = user.opt_str("role_src") == Some(src.as_str());
    if want_role != cur_role && (role_rank(want_role) > role_rank(&cur_role) || idp_managed) {
        let last_admin = cur_role == "admin"
            && db::q1("SELECT COUNT(*) n FROM users WHERE role='admin' AND active=1 AND id!=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0) == 0;
        if last_admin {
            db::audit("idp_keep_last_admin", json!({"idp": idp.id, "want": want_role}), Some(uid));
        } else {
            db::ex("UPDATE users SET role=?, role_src=? WHERE id=?", &[&want_role, &src, &uid]);
            db::audit("idp_role", json!({"idp": idp.id, "from": cur_role, "to": want_role}), Some(uid));
        }
    }

    // 3) Abteilungsrollen (nur Zeilen mit source=dieser IdP werden entfernt; dept_manager nur aus Zuordnungen dieses IdP)
    let want: BTreeSet<(i64, String)> = matched
        .iter()
        .filter_map(|m| {
            let d = m.opt_i64("department_id")?;
            match role_of(m) {
                "dept_manager" if own(&m) => Some((d, "manager".to_string())),
                "dept_viewer" => Some((d, "viewer".to_string())),
                _ => None,
            }
        })
        .collect();
    for r in db::q("SELECT department_id, role FROM dept_roles WHERE user_id=? AND source=?", &[&uid, &src]) {
        let k = (r.i64("department_id"), r.str("role").to_string());
        if !want.contains(&k) {
            db::ex("DELETE FROM dept_roles WHERE user_id=? AND department_id=? AND role=? AND source=?", &[&uid, &k.0, &k.1, &src]);
        }
    }
    let now = db::now();
    for (d, role) in &want {
        if model::get(*d).is_some() {
            db::ex(
                "INSERT OR IGNORE INTO dept_roles(user_id, department_id, role, source, created_at) VALUES(?,?,?,?,?)",
                &[&uid, d, role, &src, &now],
            );
        }
    }

    // 4) Teams: je Team die höchste Rolle aller passenden Zuordnungen (owner > admin > member);
    //    owner/admin nur aus Zuordnungen dieses IdP, IdP-übergreifende Zuordnungen geben höchstens „member“.
    let rank = |r: &str| match r {
        "owner" => 2,
        "admin" => 1,
        _ => 0,
    };
    let mut want_t: HashMap<i64, String> = HashMap::new();
    for m in &matched {
        let Some(t) = m.opt_i64("team_id") else { continue };
        let r = match m.opt_str("team_role").unwrap_or("") {
            "owner" if own(&m) => "owner",
            "admin" if own(&m) => "admin",
            _ => "member",
        };
        let e = want_t.entry(t).or_insert_with(|| r.to_string());
        if rank(r) > rank(e) {
            *e = r.to_string();
        }
    }
    let mut teams_changed = false;
    for r in db::q("SELECT team_id, role FROM team_members WHERE user_id=? AND source=?", &[&uid, &src]) {
        let t = r.i64("team_id");
        if let Some(want_role) = want_t.get(&t) {
            let cur_role = r.str("role");
            if cur_role != want_role {
                let last_owner = cur_role == "owner"
                    && want_role != "owner"
                    && db::q1("SELECT COUNT(*) n FROM team_members WHERE team_id=? AND role='owner'", &[&t])
                        .map(|c| c.i64("n"))
                        .unwrap_or(0) <= 1;
                if !last_owner {
                    db::ex(
                        "UPDATE team_members SET role=? WHERE team_id=? AND user_id=? AND source=?",
                        &[want_role, &t, &uid, &src],
                    );
                    teams_changed = true;
                }
            }
        } else {
            db::ex("DELETE FROM team_members WHERE team_id=? AND user_id=? AND source=?", &[&t, &uid, &src]);
            teams_changed = true;
        }
    }
    for (t, role) in &want_t {
        if db::q1("SELECT 1 x FROM teams WHERE id=?", &[t]).is_some() {
            let n = db::ex_count(
                "INSERT OR IGNORE INTO team_members(team_id, user_id, role, added_at, source) VALUES(?,?,?,?,?)",
                &[t, &uid, role, &now, &src],
            );
            teams_changed |= n > 0;
        }
    }
    if teams_changed {
        crate::ext::teams::check::invalidate(None);
    }
}

static FRESH: LazyLock<Bounded<i64, Option<(String, i64)>>> = LazyLock::new(|| Bounded::new(1024));

/// (Label, key_max_age_days) eines IdP – 30-s-Cache (läuft bei jedem API-Request).
fn freshness_rule(idp_id: i64) -> Option<(String, i64)> {
    let now = db::now();
    if let Some(v) = FRESH.fresh(&idp_id, 30.0, now) {
        return v;
    }
    let v = idp::by_id(idp_id).filter(|i| i.enabled && i.key_max_age_days > 0).map(|i| (i.label, i.key_max_age_days));
    FRESH.put(idp_id, v.clone(), now);
    v
}

pub fn invalidate_freshness() {
    FRESH.clear();
}

/// Meldung, wenn die API-Keys eines vom IdP angelegten Nutzers pausieren, weil sein letzter Login zu alt ist.
pub fn stale_login(user: &Row) -> Option<String> {
    let id: i64 = user.str("auth_source").strip_prefix("idp:")?.parse().ok()?;
    let (label, days) = freshness_rule(id)?;
    let last = user.opt_f64("sso_login_at").unwrap_or(0.0);
    (db::now() - last > days as f64 * 86400.0).then(|| {
        format!("Letzte Anmeldung über {label} ist älter als {days} Tage – einmal im Browser anmelden, dann gehen die API-Keys wieder")
    })
}
