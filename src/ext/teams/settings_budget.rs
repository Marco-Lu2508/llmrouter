//! /settings/teams/{tid}: Budget, Löschen, Team-Keys (Python: teams.py, Nutzer-Seiten).
use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use serde_json::json;

use super::check::{self, invalidate};
use super::settings::{access, fget, fstr, is_owner, num};
use crate::db::{self, RowExt};
use crate::state::AppState;
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, go, ReqInfo};

/// Gemeinsamer POST-Einstieg (Login + CSRF + Team-Zugriff). → (form, u, t, role, manage, back).
#[allow(clippy::type_complexity)]
fn post_gate(req: &ReqInfo, body: &Bytes, tid: i64)
    -> Result<(Vec<(String, String)>, crate::db::Row, crate::db::Row, Option<String>, bool, String), axum::response::Response> {
    let f = parse_urlencoded(body);
    let (u, _s) = ui::need_user(req, false, fget(&f, "csrf"))?;
    let back = format!("/settings/teams/{tid}");
    match access(&u, tid) {
        Some((t, role, manage)) => Ok((f, u, t, role, manage, back)),
        None => Err(go("/settings/teams", None, Some("Team nicht gefunden"))),
    }
}

/// Team löschen: Keys deaktivieren, Mitglieder und Team entfernen (Python `_delete_team`).
pub fn delete_team(tid: i64) {
    let _ = db::tx(|c| {
        c.execute("UPDATE api_keys SET active=0, team_disabled=1 WHERE team_id=?", [tid])?;
        c.execute("DELETE FROM team_members WHERE team_id=?", [tid])?;
        c.execute("UPDATE group_maps SET team_id=NULL WHERE team_id=?", [tid])?;
        c.execute("DELETE FROM teams WHERE id=?", [tid])?;
        Ok(())
    });
    invalidate(Some(tid));
}

async fn settings_save(req: ReqInfo, Path(tid): Path<i64>, body: Bytes) -> Response {
    let (f, u, t, _role, manage, back) = match post_gate(&req, &body, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !manage {
        return go(&back, None, Some("Nur Owner und Admins des Teams können das Budget ändern"));
    }
    if let Some(m) = crate::ext::v3::declarative::locked("team", t.str("slug")) {
        return go(&back, None, Some(&m));
    }
    let name: String = {
        let n: String = fstr(&f, "name").trim().chars().take(60).collect();
        if n.is_empty() { t.str("name").to_string() } else { n }
    };
    let lc = num(&fstr(&f, "monthly_cost_limit"), false);
    let lt = num(&fstr(&f, "monthly_token_limit"), true);
    let (Ok(lc), Ok(lt)) = (lc, lt) else {
        return go(&back, None, Some("Budget: bitte Zahlen > 0 (leer = kein Limit)"));
    };
    let lc_v = lc.and_then(|v| v.as_f64());
    let lt_v = lt.and_then(|v| v.as_i64());
    db::ex(
        "UPDATE teams SET name=?, monthly_cost_limit=?, monthly_token_limit=? WHERE id=?",
        &[&name, &lc_v, &lt_v, &tid],
    );
    invalidate(Some(tid));
    db::audit("team_settings", json!({"team": tid, "cost": lc_v, "tokens": lt_v}).to_string(), Some(u.i64("id")));
    go(&back, Some("Team gespeichert"), None)
}

async fn delete(req: ReqInfo, Path(tid): Path<i64>, body: Bytes) -> Response {
    let (_f, u, t, role, _manage, _back) = match post_gate(&req, &body, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(m) = crate::ext::v3::declarative::locked("team", t.str("slug")) {
        return go("/settings/teams", None, Some(&m));
    }
    if !is_owner(&u, &role) {
        return go(&format!("/settings/teams/{tid}"), None, Some("Nur Owner können das Team löschen"));
    }
    delete_team(tid);
    db::audit("team_delete", json!({"team": tid, "name": t.str("name")}).to_string(), Some(u.i64("id")));
    go("/settings/teams", Some(&format!("Team „{}“ gelöscht – seine Keys sind deaktiviert", t.str("name"))), None)
}

async fn key_create(req: ReqInfo, Path(tid): Path<i64>, body: Bytes) -> Response {
    let (f, u, t, role, manage, back) = match post_gate(&req, &body, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if role.is_none() {
        return go(&back, None, Some("Team-Keys können nur Mitglieder erstellen"));
    }
    super::settings_keys::create_team_key(req, tid, f, u, t, role, manage)
}

async fn key_toggle(req: ReqInfo, Path((tid, kid)): Path<(i64, i64)>, body: Bytes) -> Response {
    let (_f, u, _t, role, manage, back) = match post_gate(&req, &body, tid) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let _ = role;
    let Some(k) = db::q1("SELECT * FROM api_keys WHERE id=? AND team_id=?", &[&kid, &tid]) else {
        return go(&back, None, Some("Key nicht gefunden"));
    };
    let msg;
    if manage {
        if k.bool("active") && !k.bool("team_disabled") {
            db::ex("UPDATE api_keys SET active=0, team_disabled=1 WHERE id=?", &[&kid]);
            msg = "Key deaktiviert";
        } else {
            if k.bool("admin_disabled") {
                return go(&back, None, Some("Dieser Key wurde von einem Admin gesperrt"));
            }
            if k.bool("org_disabled") {
                return go(&back, None, Some("Dieser Key wurde von deiner Organisation gesperrt"));
            }
            if k.i64("user_id") == u.i64("id") && !crate::core::geo::key_create_allowed(&u).0 {
                return go(&back, None, Some("Key-Selbstbedienung ist gesperrt – Reaktivierung nur durch einen Admin"));
            }
            if check::member_role(tid, k.i64("user_id")).is_none() {
                return go(&back, None, Some("Der Besitzer ist kein Mitglied mehr – Key bleibt gesperrt"));
            }
            db::ex("UPDATE api_keys SET active=1, team_disabled=0 WHERE id=?", &[&kid]);
            msg = "Key aktiviert";
        }
    } else if k.i64("user_id") == u.i64("id") {
        if k.bool("admin_disabled") {
            return go(&back, None, Some("Dieser Key wurde von einem Admin gesperrt"));
        }
        if k.bool("team_disabled") {
            return go(&back, None, Some("Dieser Key wurde von einem Team-Admin gesperrt"));
        }
        if k.bool("org_disabled") {
            return go(&back, None, Some("Dieser Key wurde von deiner Organisation gesperrt"));
        }
        if !k.bool("active") {
            let (allowed, _, _) = crate::core::geo::key_create_allowed(&u);
            if !allowed {
                return go(&back, None, Some("Key-Selbstbedienung ist gesperrt – Reaktivierung nur durch einen Admin"));
            }
        }
        db::ex("UPDATE api_keys SET active=1-active WHERE id=?", &[&kid]);
        msg = "Key umgeschaltet";
    } else {
        return go(&back, None, Some("Nur eigene Keys – fremde Keys verwalten Owner und Admins"));
    }
    db::audit("team_key_toggle", json!({"team": tid, "key": kid}).to_string(), Some(u.i64("id")));
    go(&back, Some(msg), None)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/teams/{tid}/settings", post(settings_save))
        .route("/settings/teams/{tid}/delete", post(delete))
        .route("/settings/teams/{tid}/keys", post(key_create))
        .route("/settings/teams/{tid}/keys/{kid}/toggle", post(key_toggle))
}
