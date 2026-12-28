//! Port von app/pages.py: Öffentliche + Nutzer-Seiten (Start, Modelle, Modellseite, Rankings, Chat, Einstellungen …)
//! plus Frontend-JSON-APIs.
//!
//! Teildateien: `cache` (TTL-Cache), `bulk` (Sammel-Abfragen statt N+1), `catalog` (catalog_rows), `auth`
//! (Signup/Login/Logout), `home`, `models` (Liste, Vergleich, Rankings), `model` (Modellseite), `live`
//! (Frontend-JSON, Favoriten, Live), `keys`, `settings`, `chat` (Chat/Playground/Medien), `docs`.
pub mod auth;
pub mod bulk;
pub mod cache;
pub mod catalog;
pub mod chat;
pub mod docs;
pub mod home;
pub mod keys;
pub mod live;
pub mod model;
pub mod models;
pub mod rank;
pub mod settings;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::{self, COOKIE, ReqInfo};

pub use auth::{login, signup};
pub use cache::invalidate;

/// Formularfelder (Mehrfachwerte bleiben erhalten) – Ersatz für Starlette `request.form()`.
#[derive(Debug, Default, Clone)]
pub struct Form(pub Vec<(String, String)>);

impl Form {
    pub fn parse(body: &[u8]) -> Form {
        Form(ui::req::parse_urlencoded(body))
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    /// `str(form.get(k) or "")`
    pub fn s(&self, k: &str) -> &str {
        self.get(k).unwrap_or("")
    }

    pub fn getlist(&self, k: &str) -> Vec<&str> {
        self.0.iter().filter(|(n, _)| n == k).map(|(_, v)| v.as_str()).collect()
    }
}

/// `has_admin()`
pub fn has_admin() -> bool {
    db::q1("SELECT 1 FROM users WHERE role='admin' LIMIT 1", &[]).is_some()
}

/// `_num(v, float, None)`: Komma als Dezimaltrenner, leer/ungültig → None.
pub fn num_f(v: Option<&str>) -> Option<f64> {
    let s = v?.replace(',', ".");
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    s.replace('_', "").parse::<f64>().ok()
}

/// `_num(v, int, None)` (Python `int("1.5")` schlägt fehl → None).
pub fn num_i(v: Option<&str>) -> Option<i64> {
    let s = v?.replace(',', ".");
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    s.replace('_', "").parse::<i64>().ok()
}

/// Session-Cookie setzen (wie `_set_session`).
pub fn set_session(mut resp: Response, user: &Row) -> Response {
    let tok = crate::security::make_session(user.i64("id"), user.str("pw_hash"), user.i64("session_epoch"));
    let secure = if ui::secure_cookies() { "; Secure" } else { "" };
    let cname = crate::config::cookie_name(COOKIE);
    let c = format!("{cname}={tok}; HttpOnly; Max-Age={}; Path=/; SameSite=lax{secure}", 14 * 24 * 3600);
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    // feat-security (Sessions): Diese Session in der Geräteverwaltung registrieren. IP/User-Agent
    // stehen nur im Request-Kontext (`security_ext::CLIENT_IP` bzw. gespeicherter UA-Local) zur
    // Verfügung; ohne Kontext (z. B. interner Aufruf) wird „?“/leer eingetragen — die JTI bleibt
    // gültig, Widerruf funktioniert trotzdem.
    if let Some(s) = crate::security::read_session(Some(&tok)) {
        let ip = crate::ext::security_ext::current_ip().unwrap_or_else(|| "?".into());
        let ua = crate::ext::security_ext::current_ua();
        crate::ext::security_ext::sessions::register(user.i64("id"), &crate::ext::security_ext::sessions::jti_of(&s), &ip, &ua);
    }
    resp
}

/// `delete_cookie(COOKIE)` wie Starlette – mit denselben Attributen wie beim Setzen (R1-3).
pub fn delete_session(mut resp: Response) -> Response {
    let secure = if ui::secure_cookies() { "; Secure" } else { "" };
    let cname = crate::config::cookie_name(COOKIE);
    let c = format!("{cname}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; Path=/; SameSite=lax{secure}");
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    if cname != COOKIE {
        let c_leg = format!("{COOKIE}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; Path=/; SameSite=lax{secure}");
        if let Ok(v) = HeaderValue::from_str(&c_leg) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

/// `JSONResponse` (kompaktes JSON wie Starlette).
pub fn json_resp(status: u16, v: &Value) -> Response {
    crate::proxy::util::json_response(status, v, &[])
}

pub fn json_resp_h(status: u16, v: &Value, headers: &[(String, String)]) -> Response {
    crate::proxy::util::json_response(status, v, headers)
}

/// 422 wie FastAPI bei fehlenden Formularfeldern.
pub fn unprocessable(field: &str) -> Response {
    let v = json!({"detail": [{"type": "missing", "loc": ["body", field], "msg": "Field required", "input": null}]});
    json_resp(422, &v)
}

/// Fehlerseite wie `render(request, "error.html", status=…, title=…, text=…)`.
pub fn error_page(req: &ReqInfo, u: Option<&Row>, s: Option<&crate::security::Session>, status: u16, title: &str, text: &str) -> Response {
    let mut ctx = Row::new();
    ctx.insert("status".into(), json!(status));
    ctx.insert("title".into(), json!(title));
    ctx.insert("text".into(), json!(text));
    ui::render(req, "error.html", u, s, status, ctx)
}

pub fn redirect_code(url: &str, code: u16) -> Response {
    ui::redirect(url, StatusCode::from_u16(code).unwrap_or(StatusCode::MOVED_PERMANENTLY))
}

// POST /login und POST /signup registriert `ext::teams` (Gate) und delegiert an `login`/`signup`.

/// Redirect auf /signup (`go("/signup")`).
pub fn go_signup() -> Response {
    ui::go("/signup", None, None)
}

/// Route zurück als Zeile (nur die Felder, die die Seiten aus Medien-Routen lesen).
pub fn route_row(r: &crate::core::Route) -> Row {
    match serde_json::to_value(r) {
        Ok(Value::Object(m)) => m,
        _ => Row::new(),
    }
}

pub fn no_store(mut r: Response) -> Response {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Kontext aus (Name, Wert)-Paaren.
pub fn ctx_of(items: Vec<(&str, Value)>) -> Row {
    items.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

pub fn router() -> Router<AppState> {
    let mut r: Router<AppState> = Router::new();
    r = r.route("/signup", get(auth::signup_form));
    r = r.route("/login", get(auth::login_form));
    r = r.route("/logout", post(auth::logout));
    r = r.route("/", get(home::home));
    r = r.route("/models", get(models::models_page));
    r = r.route("/rankings", get(rank::rankings));
    r = r.route("/models/{*slug}", get(rank::model_legacy));
    r = r.route("/models/", get(rank::model_legacy_empty)); // `{slug:path}` matcht auch leer → Redirect auf /models
    r = r.route("/compare", get(rank::compare));
    r = r.route("/docs", get(docs::docs));
    r = r.route("/docs/admin", get(docs::docs_admin));
    r = r.route("/docs/clients", get(docs::docs_clients));
    r = r.route("/api/frontend/models", get(live::fe_models));
    r = r.route("/api/favorite", post(live::favorite));
    r = r.route("/api/live/model/{*slug}", get(live::live_model));
    r = r.route("/api/live/model/", get(live::live_model_empty));
    r = r.route("/api/live/me", get(live::live_me));
    r = r.route("/api/live", get(live::live_all));
    r = r.route("/keys", get(keys::keys_legacy).post(keys::key_create));
    r = r.route("/activity", get(settings::activity_legacy));
    r = r.route("/settings", get(settings::settings_root).post(settings::settings_save));
    r = r.route("/settings/credits", get(settings::credits_page));
    r = r.route("/settings/keys", get(keys::keys_page).post(keys::key_create));
    r = r.route("/settings/keys/{kid}/edit", post(keys::key_edit));
    r = r.route("/keys/{kid}/toggle", post(keys::key_toggle));
    r = r.route("/settings/keys/{kid}/toggle", post(keys::key_toggle));
    r = r.route("/keys/{kid}/delete", post(keys::key_delete));
    r = r.route("/settings/keys/{kid}/delete", post(keys::key_delete));
    r = r.route("/settings/activity", get(settings::activity));
    r = r.route("/settings/batches", get(settings::batches_page));
    r = r.route("/settings/batches/{bid}/cancel", post(settings::batch_cancel_ui));
    r = r.route("/settings/account", get(settings::account_page_with_security).post(settings::settings_save));
    r = r.route("/settings/identities/{idp_id}/unlink", post(settings::identity_unlink));
    r = r.route("/settings/password", post(settings::settings_password));
    r = r.route("/chat", get(chat::chat_page));
    r = r.route("/api/chat", post(chat::chat_api));
    r = r.route("/api/chat/generation", get(chat::chat_generation));
    r = r.route("/playground", get(chat::media_playground));
    r = r.route("/api/media/{what}", post(chat::media_playground_api));
    r = r.route("/api/media/videos/{vid}", get(chat::media_playground_video));
    r = r.route("/api/media/videos/{vid}/content", get(chat::media_playground_video_content));
    // Modellseite zuletzt (wie in Python): /<autor>/<modell…>
    r = r.route("/{author}/", get(model::model_page_empty)); // `{name:path}` matcht auch leer
    r.route("/{author}/{*name}", get(model::model_page))
}
