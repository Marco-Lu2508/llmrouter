//! Admin-Seiten: /admin/teams (Liste, Löschen) (Python: teams.py, Abschnitt „Admin“).
use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};

use super::check::team_usage;
use super::settings_budget::delete_team;
use crate::db::{self, Row, RowExt};
use crate::security::{self};
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, go, render, ReqInfo};

/// Admin-Login (Python `need_user(request, admin=True)`): Nicht-Admins bekommen 403 „Nur für Admins.“.
fn admin_gate(req: &ReqInfo, body: Option<&Bytes>) -> Result<(Row, security::Session), Response> {
    let f = body.map(|b| parse_urlencoded(b.as_ref())).unwrap_or_default();
    let (u, s) = ui::need_user(req, true, Some(&f.iter().rev().find(|(k, _)| k == "csrf").map(|(_, v)| v.clone()).unwrap_or_default()))?;
    Ok((u, s))
}

/// GET /admin/teams
async fn teams_page(req: ReqInfo) -> Response {
    let (u, s) = match admin_gate(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows = Vec::new();
    for t in db::q(
        "SELECT t.*, (SELECT COUNT(*) FROM team_members m WHERE m.team_id=t.id) n, \
         (SELECT COUNT(*) FROM api_keys k WHERE k.team_id=t.id AND k.active=1) nkeys, \
         (SELECT GROUP_CONCAT(us.email, ', ') FROM team_members m JOIN users us ON us.id=m.user_id \
            WHERE m.team_id=t.id AND m.role='owner') owners FROM teams t ORDER BY t.name COLLATE NOCASE",
        &[],
    ) {
        let usage = team_usage(t.i64("id"), None);
        rows.push(json!({
            "t": Value::Object(t.clone()),
            "usage": {"cost": usage.cost, "tokens": usage.tokens, "requests": usage.requests},
        }));
    }
    let mut ctx = Row::new();
    ctx.insert("rows".into(), Value::Array(rows));
    render(&req, "ext/teams/admin_teams.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /admin/teams/{tid}/delete
async fn team_delete(req: ReqInfo, Path(tid): Path<i64>, body: Bytes) -> Response {
    let (u, _s) = match admin_gate(&req, Some(&body)) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(t) = db::q1("SELECT * FROM teams WHERE id=?", &[&tid]) else {
        return go("/admin/teams", None, Some("Team nicht gefunden"));
    };
    delete_team(tid);
    db::audit("team_delete", json!({"team": tid, "name": t.str("name"), "by": "admin"}).to_string(), Some(u.i64("id")));
    go("/admin/teams", Some(&format!("Team „{}“ gelöscht", t.str("name"))), None)
}

pub fn router() -> Router<AppState> {
    Router::new().route("/admin/teams", get(teams_page)).route("/admin/teams/{tid}/delete", post(team_delete))
}
