//! SCIM-Token-Verwaltung im Admin: `POST /admin/idp/{id}/scim-token` (neu erzeugen, Klartext genau einmal
//! anzeigen) und `POST /admin/idp/{id}/scim-token/delete` (entfernen). Nur Admins, CSRF wie alle Admin-POSTs.
//! Die Knöpfe stehen im IdP-Bearbeiten-Formular (Partial `_scim.html`, `formaction`/`formmethod`).
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::json;

use crate::db::{self, Row, RowExt};
use crate::ext::idp::{self, scim};
use crate::ui::req::parse_urlencoded;
use crate::ui::{self, ReqInfo};

fn admin_gate(req: &ReqInfo, body: &Bytes) -> Result<(Row, crate::security::Session), Response> {
    let f = parse_urlencoded(body.as_ref());
    let csrf = f.iter().rev().find(|(k, _)| k == "csrf").map(|(_, v)| v.clone()).unwrap_or_default();
    ui::need_user(req, true, Some(&csrf))
}

fn not_found() -> Response {
    ui::session::html_response("Anbieter nicht gefunden.", StatusCode::NOT_FOUND)
}

/// POST /admin/idp/{id}/scim-token – neues Token erzeugen; die Seite zeigt Klartext genau einmal.
pub async fn token_new(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let (user, sess) = match admin_gate(&req, &body) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(idp) = idp::by_id(id) else {
        return not_found();
    };
    let token = scim::rotate_token(id, Some(user.i64("id")));
    if token.is_empty() {
        return not_found();
    }
    let tenant = format!("{}/scim/v2/{}", ui::public_base(&req).trim_end_matches('/'), idp.slug);
    let mut ctx = Row::new();
    ctx.insert("token".into(), json!(token));
    ctx.insert("tenant_url".into(), json!(tenant));
    ctx.insert("label".into(), json!(idp.label));
    ctx.insert("slug".into(), json!(idp.slug));
    ctx.insert("idp_id".into(), json!(id));
    db::audit("scim_token_show", json!({"idp": id}), Some(user.i64("id")));
    ui::render(&req, "ext/idp/scim_token.html", Some(&user), Some(&sess), 200, ctx)
}

/// POST /admin/idp/{id}/scim-token/delete – Token entfernen (SCIM-Clients erhalten ab sofort 401).
pub async fn token_delete(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let (user, _sess) = match admin_gate(&req, &body) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if idp::by_id(id).is_none() {
        return not_found();
    }
    db::ex("UPDATE idps SET scim_token_hash=NULL, updated_at=? WHERE id=?", &[&db::now(), &id]);
    db::audit("scim_token_delete", json!({"idp": id}), Some(user.i64("id")));
    ui::go(&format!("/admin/idp/{id}"), Some("SCIM-Token entfernt"), None)
}
