//! /admin/org – Struktur pflegen (nur Admin): Abteilungen (Baum), Mitglieder, Abteilungsrollen,
//! Gruppen-Zuordnungen und die Einstellung `org_user_detail`. Aktionen in `actions`/`maps`.

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::core;
use crate::db::{self, Row, RowExt};
use crate::ext::idp;
use crate::ext::org::{DEPT_ROLES, MAP_ROLES, budget, model};
use crate::pages::ctx_of;
use crate::ui::{ReqInfo, need_user, render};

mod actions;
mod maps;

pub use actions::{dept_create, dept_delete, dept_update, member_add, member_remove, role_add, role_delete, settings_save};
pub use maps::{map_create, map_delete};

pub fn router() -> Router<crate::state::AppState> {
    Router::new()
        .route("/admin/org", get(page))
        .route("/admin/org/settings", post(settings_save))
        .route("/admin/org/depts", post(dept_create))
        .route("/admin/org/depts/{id}", post(dept_update))
        .route("/admin/org/depts/{id}/delete", post(dept_delete))
        .route("/admin/org/depts/{id}/members", post(member_add))
        .route("/admin/org/depts/{id}/members/remove", post(member_remove))
        .route("/admin/org/roles", post(role_add))
        .route("/admin/org/roles/delete", post(role_delete))
        .route("/admin/org/maps", post(map_create))
        .route("/admin/org/maps/{id}/delete", post(map_delete))
}

/// Letzter Wert eines Formularfelds.
pub fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

pub fn fstr(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").to_string()
}

/// Kosten-Limit: leer → None, sonst 0..=1e7 (Komma erlaubt).
pub fn opt_cost(s: &str) -> Result<Option<f64>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.replace(',', ".").parse::<f64>() {
        Ok(v) if v.is_finite() && (0.0..=1.0e7).contains(&v) => Ok(Some(v)),
        _ => Err("Kosten-Limit ungültig".into()),
    }
}

pub fn opt_tokens(s: &str) -> Result<Option<i64>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.parse::<i64>() {
        Ok(v) if (0..=1_000_000_000_000).contains(&v) => Ok(Some(v)),
        _ => Err("Token-Limit ungültig".into()),
    }
}

pub fn warn_pct(s: &str, current: i64) -> Result<i64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(if current > 0 { current } else { 80 });
    }
    match t.parse::<i64>() {
        Ok(v) if (1..=100).contains(&v) => Ok(v),
        _ => Err("Warnschwelle muss zwischen 1 und 100 liegen".into()),
    }
}

fn collect_tree(all: &[Row], parent: Option<i64>, depth: usize, out: &mut Vec<Value>, seen: &mut BTreeSet<i64>) {
    if depth > 20 {
        return;
    }
    for d in all.iter().filter(|d| d.opt_i64("parent_id") == parent) {
        let id = d.i64("id");
        if !seen.insert(id) {
            continue;
        }
        let month = core::month_of(None);
        let u = budget::usage_of(&model::subtree(id), &month);
        let members: Vec<Value> = db::q("SELECT id, email, name FROM users WHERE department_id=? ORDER BY email", &[&id])
            .into_iter()
            .map(Value::Object)
            .collect();
        out.push(json!({"d": d, "depth": depth, "members": members, "cost": u.cost, "tokens": u.tokens, "requests": u.requests}));
        collect_tree(all, Some(id), depth + 1, out, seen);
    }
}

fn recent_groups() -> Vec<Value> {
    let mut counts: BTreeMap<String, (i64, i64)> = BTreeMap::new(); // Gruppe → (Anzahl, idp_id)
    for r in db::q("SELECT idp_id, groups FROM user_identities WHERE groups IS NOT NULL AND groups!='' LIMIT 5000", &[]) {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(r.str("groups")) {
            for g in items.iter().filter_map(Value::as_str).filter(|g| !g.trim().is_empty()) {
                let e = counts.entry(g.trim().to_string()).or_insert((0, r.i64("idp_id")));
                e.0 += 1;
            }
        }
    }
    let mut v: Vec<Value> = counts
        .into_iter()
        .map(|(name, (n, idp_id))| json!({"name": name, "count": n, "idp_id": idp_id}))
        .collect();
    v.sort_by(|a, b| {
        b.get("count")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .cmp(&a.get("count").and_then(Value::as_i64).unwrap_or(0))
            .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
    });
    v.truncate(50);
    v
}

/// GET /admin/org (nur Admin).
pub async fn page(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let all = model::list();
    let all_ids: BTreeSet<i64> = all.iter().map(|d| d.i64("id")).collect();
    let mut tree = Vec::new();
    let mut seen = BTreeSet::new();
    // Wurzeln: ohne Eltern oder mit nicht (mehr) vorhandener Eltern-Abteilung
    collect_tree(&all, None, 0, &mut tree, &mut seen);
    let orphans: Vec<Row> = all
        .iter()
        .filter(|d| d.opt_i64("parent_id").is_some_and(|p| !all_ids.contains(&p)) && !seen.contains(&d.i64("id")))
        .cloned()
        .collect();
    for o in orphans {
        collect_tree(&[o], None, 0, &mut tree, &mut seen);
    }

    let ctx = ctx_of(vec![
        ("tree", Value::Array(tree)),
        ("depts", Value::Array(all.into_iter().map(Value::Object).collect())),
        ("users", Value::Array(
            db::q("SELECT id, email, name, department_id FROM users ORDER BY email", &[]).into_iter().map(Value::Object).collect(),
        )),
        ("dept_roles", Value::Array(
            db::q(
                "SELECT r.user_id, r.department_id, r.role, r.source, u.email, u.name uname, d.name dname \
                 FROM dept_roles r JOIN users u ON u.id=r.user_id JOIN departments d ON d.id=r.department_id \
                 ORDER BY d.name COLLATE NOCASE, u.email, r.role",
                &[],
            )
            .into_iter()
            .map(Value::Object)
            .collect(),
        )),
        ("maps", Value::Array(
            db::q(
                "SELECT m.*, i.label idp_label, i.kind idp_kind, i.preset idp_preset, d.name dname, t.name tname \
                 FROM group_maps m LEFT JOIN idps i ON i.id=m.idp_id LEFT JOIN departments d ON d.id=m.department_id \
                 LEFT JOIN teams t ON t.id=m.team_id ORDER BY m.priority DESC, m.id",
                &[],
            )
            .into_iter()
            .map(Value::Object)
            .collect(),
        )),
        ("idps", Value::Array(idp::list(false).iter().map(|i| i.public_json()).collect())),
        ("teams", Value::Array(db::q("SELECT id, name FROM teams ORDER BY name COLLATE NOCASE", &[]).into_iter().map(Value::Object).collect())),
        ("map_roles", Value::Array(MAP_ROLES.iter().map(|(v, l)| json!({"value": v, "label": crate::ui::msgs::msg(l)})).collect())),
        ("dept_role_opts", Value::Array(DEPT_ROLES.iter().map(|(v, l)| json!({"value": v, "label": crate::ui::msgs::msg(l)})).collect())),
        ("recent_groups", Value::Array(recent_groups())),
        ("all_models", Value::Array(db::q("SELECT slug FROM models WHERE enabled=1 ORDER BY slug", &[]).into_iter().map(Value::Object).collect())),
        ("org_user_detail", json!(db::get_setting("org_user_detail") != "0")),
        ("org_min_group", json!(db::get_setting("org_min_group").trim().parse::<i64>().unwrap_or(3))),
    ]);
    render(&req, "ext/org/admin.html", Some(&u), Some(&s), 200, ctx)
}
