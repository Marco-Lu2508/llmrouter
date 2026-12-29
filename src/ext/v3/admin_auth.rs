//! Zugang zu den Admin-APIs – an genau einer Stelle, als Axum-Extractor.
//!
//! `Admin` prüft Rolle, Sperren und CSRF; `AdminJson` liest zusätzlich einen begrenzten JSON-Body. Ein Handler, der einen
//! davon in der Signatur hat, kann keine der Prüfungen vergessen.
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::db::{Row, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::{Rq, raw_key};
use crate::ui::{self, ReqInfo};

/// Größter JSON-Body einer Admin-API.
const MAX_JSON: usize = 64 * 1024;

/// Angemeldeter Administrator (Nutzer-Zeile).
pub struct Admin(pub Row);

/// Administrator plus JSON-Objekt aus dem Body.
pub struct AdminJson(pub Row, pub Value);

pub fn deny(status: StatusCode, msg: &str) -> Response {
    (status, axum::Json(json!({"error": {"message": msg}}))).into_response()
}

/// Darf dieser (schon authentifizierte) Key Admin-Daten sehen? Nur ungesperrte, normale API-Keys eines Admins –
/// Ephemeral-Keys und Management-Keys erben die Rolle ihres Besitzers nicht.
pub fn is_admin_key(key: &Row, user: &Row) -> bool {
    user.str("role") == "admin"
        && !super::ephemeral::is_ephemeral_key_row(key)
        && crate::core::gate::gate(key, user, Use::Manage, None, false).is_ok()
}

/// Rolle, Sperren und CSRF prüfen – für Handler, die noch einen zweiten Zugang erlauben (`key-rotate`).
pub fn check(parts: &Parts) -> Result<Row, Response> {
    let info = ReqInfo::from_parts(parts);
    let rq = Rq::from_parts(parts);
    // Ein explizit mitgeschickter API-Key gewinnt: den kann eine fremde Seite nicht automatisch anhängen.
    if raw_key(&rq).is_empty()
        && let Some((u, sess)) = ui::current(&info)
    {
        if u.str("role") != "admin" {
            return Err(deny(StatusCode::FORBIDDEN, "Admin erforderlich"));
        }
        // Das Session-Cookie schickt der Browser von selbst mit. `/api/v1/*` läuft an `ui_guard` vorbei,
        // also muss jede ändernde Methode hier das CSRF-Token der Session vorweisen.
        let read_only = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        let token = info.header("x-csrf-token").unwrap_or("");
        if !read_only && !crate::security::compare_digest(token.as_bytes(), sess.csrf.as_bytes()) {
            return Err(deny(StatusCode::FORBIDDEN, "CSRF-Token fehlt oder ist ungültig – Seite neu laden"));
        }
        return Ok(u);
    }
    match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok((k, u)) if u.str("role") == "admin" && !super::ephemeral::is_ephemeral_key_row(&k) => Ok(u),
        Ok(_) => Err(deny(StatusCode::FORBIDDEN, "Admin erforderlich (keine Ephemeral Keys)")),
        Err(e) => Err(e.into_response()),
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Admin {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Response> {
        check(parts).map(Admin)
    }
}

impl<S: Send + Sync> FromRequest<S> for AdminJson {
    type Rejection = Response;

    async fn from_request(req: Request, _: &S) -> Result<Self, Response> {
        let (parts, body) = req.into_parts();
        let admin = check(&parts)?; // vor dem Body: Unbefugte sollen nichts hochladen
        let raw = axum::body::to_bytes(body, MAX_JSON).await.map_err(|_| deny(StatusCode::PAYLOAD_TOO_LARGE, "Body zu groß"))?;
        match serde_json::from_slice::<Value>(&raw) {
            Ok(v) if v.is_object() => Ok(AdminJson(admin, v)),
            _ => Err(deny(StatusCode::BAD_REQUEST, "Ungültiges JSON (Objekt erwartet)")),
        }
    }
}
