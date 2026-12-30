//! Team-Key-Anlage (POST /settings/teams/{tid}/keys). Formular, Limits und Anlage wie bei eigenen Keys (`pages::keys`).
use axum::response::Response;
use serde_json::json;

use super::check::forget_key_team;
use crate::db::{self, Row, RowExt};
use crate::pages::{Form, keys};
use crate::ui::{ReqInfo, go};

/// Roh-Key nur in dieser Antwort.
pub fn create_team_key(req: ReqInfo, tid: i64, f: Vec<(String, String)>, u: Row, t: Row, role: Option<String>, manage: bool) -> Response {
    let f = Form(f);
    // Key-Erstellungs-Regel (ent-pol): Regel des Erstellers (u), inkl. max_keys.
    let new = crate::core::geo::check_key_create(&u)
        .and_then(|()| keys::key_opts(&f))
        .and_then(|o| keys::insert_key(&u, f.s("name"), &format!("{}-Key", t.str("name")), &o, false, Some(tid)));
    let new = match new {
        Ok(k) => k,
        Err(e) => return go(&format!("/settings/teams/{tid}"), None, Some(&e)),
    };
    forget_key_team(new.id);
    db::audit("team_key_create", json!({"team": tid, "key": new.id, "name": new.name}).to_string(), Some(u.i64("id")));
    super::settings_detail::team_render_with_key(&req, &u, &t, &role, manage, &new.raw)
}
