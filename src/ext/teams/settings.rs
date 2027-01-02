//! Nutzer-Seiten /settings/teams (Python: teams.py, Abschnitt „Nutzer-Seiten“). Mitglieder- und Key-Routen
//! liegen in `settings_members.rs` bzw. `settings_keys.rs`.
use axum::body::Bytes;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Map, Value};

use super::check::{team_usage};
use super::{MAX_TEAMS_PER_USER, ROLES};
use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, go, render, ReqInfo};

/// Formularfeld (letzter Wert, wie Starlette `form.get`).
pub fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

/// `str(form.get(k) or "")`.
pub fn fstr(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").to_string()
}

/// Python `_num`: Komma → Punkt, leer → None, sonst 0 < x < 1e12 (sonst ValueError).
#[allow(clippy::result_unit_err)]
pub fn num(v: &str, int: bool) -> Result<Option<Value>, ()> {
    let s = v.trim().replace(',', ".");
    if s.is_empty() {
        return Ok(None);
    }
    let f: f64 = s.parse().map_err(|_| ())?;
    if !(f > 0.0 && f < 1e12) {
        return Err(());
    }
    Ok(Some(if int { json!(f as i64) } else { json!(f) }))
}

/// Zugriff auf ein Team: (Team-Zeile, eigene Rolle, darf verwalten). Site-Admins sehen und verwalten alle.
pub fn access(u: &Row, tid: i64) -> Option<(Row, Option<String>, bool)> {
    let t = db::q1("SELECT * FROM teams WHERE id=?", &[&tid])?;
    let role = super::check::member_role(tid, u.i64("id"));
    if role.is_none() && u.str("role") != "admin" {
        return None;
    }
    let manage = matches!(role.as_deref(), Some("owner") | Some("admin")) || u.str("role") == "admin";
    Some((t, role, manage))
}

/// Eigene Rolle darf Owner-Rechte ausüben (Owner oder Site-Admin).
pub fn is_owner(u: &Row, role: &Option<String>) -> bool {
    role.as_deref() == Some("owner") || u.str("role") == "admin"
}

fn roles_map() -> Map<String, Value> {
    ROLES.iter().map(|(k, v)| (k.to_string(), json!(v))).collect()
}

/// GET /settings/teams
async fn page(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows = Vec::new();
    for t in db::q(
        "SELECT t.*, m.role my_role, (SELECT COUNT(*) FROM team_members x WHERE x.team_id=t.id) n \
         FROM teams t JOIN team_members m ON m.team_id=t.id AND m.user_id=? ORDER BY t.name COLLATE NOCASE",
        &[&u.i64("id")],
    ) {
        let usage = team_usage(t.i64("id"), None);
        rows.push(json!({"t": Value::Object(t), "usage": {"cost": usage.cost, "tokens": usage.tokens, "requests": usage.requests}}));
    }
    let mut ctx = Row::new();
    ctx.insert("rows".into(), Value::Array(rows));
    ctx.insert("roles".into(), Value::Object(roles_map()));
    render(&req, "ext/teams/list.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /settings/teams – Team anlegen (Ersteller wird Owner).
async fn create(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let name: String = fstr(&f, "name").trim().chars().take(60).collect();
    if name.is_empty() {
        return go("/settings/teams", None, Some("Bitte einen Team-Namen angeben"));
    }
    let uid = u.i64("id");
    if db::q1("SELECT COUNT(*) n FROM teams WHERE created_by=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0) >= MAX_TEAMS_PER_USER {
        return go("/settings/teams", None, Some(&format!("Maximal {MAX_TEAMS_PER_USER} Teams pro Nutzer")));
    }
    let now = db::now();
    let base = slugify(&name);
    let res = db::tx(|t| {
        let mut slug = base.clone();
        let mut i = 2;
        while t.query_row("SELECT 1 FROM teams WHERE slug=?", [&slug], |_| Ok(())).is_ok() {
            slug = format!("{base}-{i}");
            i += 1;
        }
        let tid = db::ids::next(t, db::ids::Kind::Team)?;
        t.execute("INSERT INTO teams(id, name, slug, created_by, created_at) VALUES(?,?,?,?,?)", rusqlite::params![tid, name, slug, uid, now])?;
        t.execute(
            "INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?,?,'owner',?)",
            rusqlite::params![tid, uid, now],
        )?;
        Ok(tid)
    });
    match res {
        Ok(tid) => {
            db::audit("team_create", json!({"id": tid, "name": name}).to_string(), Some(uid));
            go(&format!("/settings/teams/{tid}"), Some("Team erstellt"), None)
        }
        Err(_) => go("/settings/teams", None, Some("Team konnte nicht angelegt werden")),
    }
}

/// Python `_slugify`: ä/ö/ü/ß auflösen, `[^a-z0-9]+` → `-`, max. 40 Zeichen.
pub fn slugify(name: &str) -> String {
    let mut s = name.to_lowercase();
    for (a, b) in [("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("ß", "ss")] {
        s = s.replace(a, b);
    }
    let mut out = String::new();
    let mut dash = false;
    for ch in s.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            dash = false;
        } else if !dash {
            out.push('-');
            dash = true;
        }
    }
    let out: String = out.trim_matches('-').chars().take(40).collect();
    let out = out.trim_matches('-').to_string();
    if out.is_empty() { "team".into() } else { out }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/teams", get(page).post(create))
        .merge(super::settings_detail::router())
}
