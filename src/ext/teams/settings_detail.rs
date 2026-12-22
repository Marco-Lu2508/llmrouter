//! /settings/teams/{tid}: Detailseite, Mitglieder, Budget, Löschen, Team-Keys (Python: teams.py, Nutzer-Seiten).
use axum::body::Bytes;
use axum::extract::{Path, Query};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Map, Value};

use super::check::{self, invalidate, team_usage};
use super::settings::{access, fget, fstr, is_owner};
use super::{MAX_MEMBERS, ROLES};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::security;
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, go, render, ReqInfo};

#[derive(serde::Deserialize, Default)]
struct MonthQ {
    #[serde(default)]
    m: String,
}

fn ctx_json(pairs: Vec<(&str, Value)>) -> Row {
    let mut m = Row::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    m
}

fn roles_map() -> Value {
    Value::Object(ROLES.iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
}

fn usage_json(u: &check::TeamUsage) -> Value {
    json!({"cost": u.cost, "tokens": u.tokens, "requests": u.requests})
}

/// Team-Seite rendern (Python: `_team_render`). `new_key` nur direkt nach dem Anlegen.
#[allow(clippy::too_many_arguments)]
fn team_render(req: &ReqInfo, u: &Row, s: &security::Session, t: &Row, role: &Option<String>, manage: bool,
               new_key: Option<&str>, month: &str) -> Response {
    let tid = t.i64("id");
    let cur = core::month_of(None);
    let prev = core::prev_month(&cur);
    let sel = if month == "prev" || month == prev { prev.clone() } else { cur.clone() };
    let members = db::q(
        "SELECT m.user_id, m.role, m.added_at, us.email, us.name FROM team_members m JOIN users us ON us.id=m.user_id \
         WHERE m.team_id=? ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, us.email",
        &[&tid],
    );
    let by_member = db::q(
        "SELECT x.user_id, us.email, us.name, COUNT(*) n, COALESCE(SUM(x.cost),0) c, \
         COALESCE(SUM(x.prompt_tokens+x.completion_tokens),0) t FROM usage x LEFT JOIN users us ON us.id=x.user_id \
         WHERE (x.team_id=? OR x.key_id IN (SELECT id FROM api_keys WHERE team_id=?)) AND x.month=? \
         AND (x.status<400 OR x.completion_tokens>0) GROUP BY x.user_id ORDER BY c DESC, t DESC",
        &[&tid, &tid, &sel],
    );
    let by_model = db::q(
        &format!("SELECT model, COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t \
         FROM usage WHERE {} AND month=? AND {} GROUP BY model ORDER BY c DESC, t DESC LIMIT 100", super::TEAM_ROWS, super::OK_ROWS),
        &[&tid, &tid, &sel],
    );
    let keys = db::q(
        "SELECT k.*, us.email owner_email, us.name owner_name FROM api_keys k JOIN users us ON us.id=k.user_id \
         WHERE k.team_id=? ORDER BY k.id DESC",
        &[&tid],
    );
    let kus_rows = db::q(
        &format!("SELECT key_id, COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t \
         FROM usage WHERE key_id IN (SELECT id FROM api_keys WHERE team_id=?) AND month=? AND {} GROUP BY key_id",
            super::OK_ROWS),
        &[&tid, &cur],
    );
    let mut kus = Map::new();
    for r in kus_rows {
        kus.insert(r.i64("key_id").to_string(), Value::Object(r));
    }
    let uc = team_usage(tid, Some(&cur));
    let up = team_usage(tid, Some(&prev));
    let usage_sel = if sel == cur { usage_json(&uc) } else { usage_json(&up) };
    let mut ctx = ctx_json(vec![
        ("t", Value::Object(t.clone())),
        ("role", json!(role)),
        ("manage", json!(manage)),
        ("owner", json!(is_owner(u, role))),
        ("members", json!(members.into_iter().map(Value::Object).collect::<Vec<_>>())),
        ("by_member", json!(by_member.into_iter().map(Value::Object).collect::<Vec<_>>())),
        ("by_model", json!(by_model.into_iter().map(Value::Object).collect::<Vec<_>>())),
        ("keys", json!(keys.into_iter().map(Value::Object).collect::<Vec<_>>())),
        ("kus", Value::Object(kus)),
        ("cur", json!(cur)),
        ("prev", json!(prev)),
        ("sel", json!(sel)),
        ("usage_cur", usage_json(&uc)),
        ("usage_prev", usage_json(&up)),
        ("usage_sel", usage_sel),
        ("roles", roles_map()),
        ("new_key", json!(new_key)),
        ("resets", Value::Object(core::KEY_RESETS.iter().map(|(k, v)| (k.to_string(), json!(crate::ui::msgs::msg(v)))).collect())),
    ]);
    let _ = &mut ctx;
    let resp = render(req, "ext/teams/team.html", Some(u), Some(s), 200, ctx);
    if new_key.is_some() {
        let mut resp = resp;
        resp.headers_mut().insert("cache-control", "no-store".parse().unwrap_or_else(|_| "no-store".parse().unwrap()));
        return resp;
    }
    resp
}

/// Team-Seite nach der Key-Anlage mit dem einmal sichtbaren Roh-Key (Python: `_team_render(..., new_key=raw)`).
pub fn team_render_with_key(req: &ReqInfo, u: &Row, t: &Row, role: &Option<String>, manage: bool, raw: &str) -> Response {
    let s = match ui::current(req) {
        Some((_, s)) => s,
        None => return go("/login", None, None),
    };
    team_render(req, u, &s, t, role, manage, Some(raw), "")
}

/// Gemeinsamer Einstieg: Login, Team-Zugriff, sonst Fehlermeldung. → (u, s, t, role, manage) oder Antwort.
fn gate(req: &ReqInfo, tid: i64) -> Result<(Row, security::Session, Row, Option<String>, bool), Response> {
    let (u, s) = ui::need_user(req, false, None)?;
    match access(&u, tid) {
        Some((t, role, manage)) => Ok((u, s, t, role, manage)),
        None => Err(go("/settings/teams", None, Some("Team nicht gefunden"))),
    }
}

async fn detail(req: ReqInfo, Path(tid): Path<i64>, Query(q): Query<MonthQ>) -> Response {
    let (u, s, t, role, manage) = match gate(&req, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    team_render(&req, &u, &s, &t, &role, manage, None, &q.m)
}

/// Gemeinsamer POST-Einstieg mit CSRF-Prüfung. → (form, u, s, t, role, manage, back) oder Antwort.
#[allow(clippy::type_complexity)]
fn post_gate(req: &ReqInfo, body: &Bytes, tid: i64)
    -> Result<(Vec<(String, String)>, Row, security::Session, Row, Option<String>, bool, String), Response> {
    let f = parse_urlencoded(body);
    let (u, s) = ui::need_user(req, false, fget(&f, "csrf"))?;
    let back = format!("/settings/teams/{tid}");
    match access(&u, tid) {
        Some((t, role, manage)) => Ok((f, u, s, t, role, manage, back)),
        None => Err(go("/settings/teams", None, Some("Team nicht gefunden"))),
    }
}

async fn member_add(req: ReqInfo, Path(tid): Path<i64>, body: Bytes) -> Response {
    let (f, u, _s, _t, role, manage, back) = match post_gate(&req, &body, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !manage {
        return go(&back, None, Some("Nur Owner und Admins des Teams können Mitglieder verwalten"));
    }
    let email = fstr(&f, "email").trim().to_lowercase();
    let mut nr = fget(&f, "role").unwrap_or("member").to_string();
    if !ROLES.iter().any(|(k, _)| *k == nr) {
        nr = "member".into();
    }
    if nr == "owner" && !is_owner(&u, &role) {
        return go(&back, None, Some("Nur Owner können weitere Owner ernennen"));
    }
    if !ui::email_ok(&email) {
        return go(&back, None, Some("Ungültige E-Mail-Adresse"));
    }
    let Some(target) = db::q1("SELECT id, email FROM users WHERE email=?", &[&email]) else {
        return go(&back, None, Some("Kein Account mit dieser E-Mail – die Person muss sich zuerst registrieren"));
    };
    let target_id = target.i64("id");
    if check::member_role(tid, target_id).is_some() {
        return go(&back, None, Some("Ist schon Mitglied"));
    }
    let count = db::q1("SELECT COUNT(*) n FROM team_members WHERE team_id=?", &[&tid]).map(|r| r.i64("n")).unwrap_or(0);
    if count >= MAX_MEMBERS {
        return go(&back, None, Some(&format!("Maximal {MAX_MEMBERS} Mitglieder")));
    }
    db::ex(
        "INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?,?,?,?)",
        &[&tid, &target_id, &nr, &db::now()],
    );
    invalidate(Some(tid));
    db::audit("team_member_add", json!({"team": tid, "user": target_id, "role": nr}).to_string(), Some(u.i64("id")));
    go(&back, Some(&format!("{} hinzugefügt", target.str("email"))), None)
}

async fn member_role_set(req: ReqInfo, Path((tid, uid)): Path<(i64, i64)>, body: Bytes) -> Response {
    let (f, u, _s, _t, role, manage, back) = match post_gate(&req, &body, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !manage {
        return go(&back, None, Some("Nur Owner und Admins des Teams können Rollen ändern"));
    }
    let nr = fstr(&f, "role");
    if !ROLES.iter().any(|(k, _)| *k == nr) {
        return go(&back, None, Some("Unbekannte Rolle"));
    }
    let Some(old) = check::member_role(tid, uid) else {
        return go(&back, None, Some("Kein Mitglied"));
    };
    if old == nr {
        return go(&back, Some("Rolle unverändert"), None);
    }
    if (old == "owner" || nr == "owner") && !is_owner(&u, &role) {
        return go(&back, None, Some("Nur Owner können Owner ernennen oder zurückstufen"));
    }
    let res = db::tx(|t| {
        let owners: i64 = t.query_row("SELECT COUNT(*) FROM team_members WHERE team_id=? AND role='owner'", [tid], |r| r.get(0))?;
        if old == "owner" && owners <= 1 {
            return Ok(false);
        }
        t.execute("UPDATE team_members SET role=? WHERE team_id=? AND user_id=?", rusqlite::params![nr, tid, uid])?;
        Ok(true)
    });
    if !matches!(res, Ok(true)) {
        return go(&back, None, Some("Der letzte Owner kann nicht zurückgestuft werden – zuerst einen weiteren Owner ernennen"));
    }
    invalidate(Some(tid));
    db::audit("team_member_role", json!({"team": tid, "user": uid, "role": nr}).to_string(), Some(u.i64("id")));
    go(&back, Some("Rolle geändert"), None)
}

async fn member_remove(req: ReqInfo, Path((tid, uid)): Path<(i64, i64)>, body: Bytes) -> Response {
    let (_f, u, _s, t, role, manage, back) = match post_gate(&req, &body, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let self_leave = uid == u.i64("id");
    if !manage && !self_leave {
        return go(&back, None, Some("Nur Owner und Admins des Teams können Mitglieder entfernen"));
    }
    let Some(old) = check::member_role(tid, uid) else {
        return go(&back, None, Some("Kein Mitglied"));
    };
    if old == "owner" && !self_leave && !is_owner(&u, &role) {
        return go(&back, None, Some("Nur Owner können einen Owner entfernen"));
    }
    let res = db::tx(|c| {
        let owners: i64 = c.query_row("SELECT COUNT(*) FROM team_members WHERE team_id=? AND role='owner'", [tid], |r| r.get(0))?;
        if old == "owner" && owners <= 1 {
            return Ok(false);
        }
        c.execute("DELETE FROM team_members WHERE team_id=? AND user_id=?", rusqlite::params![tid, uid])?;
        // Team-Keys des Ex-Mitglieds sperren (sie gehören weiter ihm, laufen aber nicht mehr aufs Team-Budget)
        c.execute("UPDATE api_keys SET active=0, team_disabled=1 WHERE team_id=? AND user_id=?", rusqlite::params![tid, uid])?;
        Ok(true)
    });
    if !matches!(res, Ok(true)) {
        return go(&back, None, Some("Der letzte Owner kann nicht entfernt werden – zuerst einen weiteren Owner ernennen oder das Team löschen"));
    }
    invalidate(Some(tid));
    db::audit("team_member_remove", json!({"team": tid, "user": uid}).to_string(), Some(u.i64("id")));
    if self_leave && u.str("role") != "admin" {
        return go("/settings/teams", Some(&format!("Team „{}“ verlassen", t.str("name"))), None);
    }
    go(&back, Some("Mitglied entfernt"), None)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/teams/{tid}", get(detail))
        .route("/settings/teams/{tid}/members", post(member_add))
        .route("/settings/teams/{tid}/members/{uid}/role", post(member_role_set))
        .route("/settings/teams/{tid}/members/{uid}/remove", post(member_remove))
        .merge(super::settings_budget::router())
}
