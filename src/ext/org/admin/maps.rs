//! Gruppen-Zuordnungen (`group_maps`) für /admin/org: anlegen und löschen.

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use serde_json::json;

use super::{fget, fstr};
use crate::db::{self, RowExt};
use crate::ext::idp;
use crate::ext::org::{MAP_ROLES, model};
use crate::ui::{ReqInfo, go, need_user};

fn err(msg: &str) -> Response {
    go("/admin/org", None, Some(msg))
}

fn opt_id(f: &[(String, String)], k: &str) -> Result<Option<i64>, String> {
    let t = fstr(f, k);
    let t = t.trim();
    if t.is_empty() {
        return Ok(None);
    }
    t.parse::<i64>().map(Some).map_err(|_| format!("{k} ungültig"))
}

/// POST /admin/org/maps – IdP (oder alle), Gruppe, Ziel-Abteilung, Rolle, optional Team, Priorität, Notiz.
pub async fn map_create(req: ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let group: String = fstr(&f, "ext_group").trim().to_string();
    if group.is_empty() || group.chars().count() > 500 || group.chars().any(|c| c.is_control()) {
        return err("Gruppe: 1–500 Zeichen, keine Steuerzeichen");
    }
    let idp_id = match opt_id(&f, "idp_id") {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    if let Some(i) = idp_id
        && idp::by_id(i).is_none()
    {
        return err("Identitätsanbieter nicht gefunden");
    }
    let dept_id = match opt_id(&f, "department_id") {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    if let Some(d) = dept_id
        && model::get(d).is_none()
    {
        return err("Ziel-Abteilung nicht gefunden");
    }
    let role_raw = fstr(&f, "role");
    if !MAP_ROLES.iter().any(|(v, _)| *v == role_raw) {
        return err("Rolle ungültig");
    }
    if matches!(role_raw.as_str(), "dept_manager" | "dept_viewer") && dept_id.is_none() {
        return err("Für diese Rolle ist eine Ziel-Abteilung nötig");
    }
    // Globale Rechte nur pro IdP: „alle IdPs“ + Admin/Finanzen würde jedem (auch einem schwächeren) IdP Adminrechte geben.
    if matches!(role_raw.as_str(), "admin" | "finance") && idp_id.is_none() {
        return err("Admin- und Finanzen-Rollen nur für einen bestimmten Identitätsanbieter zuordnen");
    }
    let role: Option<String> = if role_raw.is_empty() { None } else { Some(role_raw) };
    let team_id = match opt_id(&f, "team_id") {
        Ok(v) => v,
        Err(e) => return err(&e),
    };
    if let Some(t) = team_id
        && db::q1("SELECT id FROM teams WHERE id=?", &[&t]).is_none()
    {
        return err("Team nicht gefunden");
    }
    let team_role_raw = fstr(&f, "team_role");
    let team_role: Option<String> = match team_role_raw.as_str() {
        "" => None,
        "member" | "admin" | "owner" => Some(team_role_raw),
        _ => return err("Team-Rolle ungültig"),
    };
    let team_role = if team_id.is_none() { None } else { team_role };
    if matches!(team_role.as_deref(), Some("owner" | "admin")) && idp_id.is_none() {
        return err("Team-Owner/-Admin nur für einen bestimmten Identitätsanbieter zuordnen");
    }
    let prio_raw = fstr(&f, "priority");
    let prio: i64 = if prio_raw.trim().is_empty() {
        0
    } else {
        match prio_raw.trim().parse::<i64>() {
            Ok(v) if (-1000..=1000).contains(&v) => v,
            _ => return err("Priorität muss zwischen -1000 und 1000 liegen"),
        }
    };
    let note_raw: String = fstr(&f, "note").chars().filter(|c| !c.is_control()).take(200).collect();
    let note = note_raw.trim();
    let note_v: Option<String> = if note.is_empty() { None } else { Some(note.to_string()) };
    let id = db::ex(
        "INSERT INTO group_maps(idp_id, ext_group, department_id, role, team_id, team_role, priority, note, created_at) \
         VALUES(?,?,?,?,?,?,?,?,?)",
        &[&idp_id, &group, &dept_id, &role, &team_id, &team_role, &prio, &note_v, &db::now()],
    );
    db::audit("org_map_create", json!({"map": id, "group": group}), Some(u.i64("id")));
    go("/admin/org", Some("Gruppen-Zuordnung gespeichert"), None)
}

/// POST /admin/org/maps/{id}/delete
pub async fn map_delete(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if db::q1("SELECT id FROM group_maps WHERE id=?", &[&id]).is_none() {
        return err("Zuordnung nicht gefunden");
    }
    db::ex("DELETE FROM group_maps WHERE id=?", &[&id]);
    db::audit("org_map_delete", json!({"map": id}), Some(u.i64("id")));
    go("/admin/org", Some("Gruppen-Zuordnung gelöscht"), None)
}
