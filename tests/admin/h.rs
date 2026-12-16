//! Hilfen der Admin-Tests: echter Login (erster Signup = Admin, wie die Python-Fixtures), Formular-Posts, Fake-Anbieter.
use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::{FakeUpstream, PW, TestApp};
use crate::fix;

pub const ADMIN: &str = "chef@example.org";
pub const USER: &str = "kumpel@example.org";

pub fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

pub fn loc(r: &reqwest::Response) -> String {
    r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

pub fn csrf(html: &str) -> String {
    TestApp::csrf_of(html).unwrap_or_default()
}

pub async fn text(c: &reqwest::Client, app: &TestApp, path: &str) -> String {
    c.get(app.url(path)).send().await.expect("GET").text().await.unwrap_or_default()
}

pub async fn status(c: &reqwest::Client, app: &TestApp, path: &str) -> u16 {
    c.get(app.url(path)).send().await.expect("GET").status().as_u16()
}

/// POST (Form) ohne Redirect-Folgen.
pub async fn post(c: &reqwest::Client, app: &TestApp, path: &str, form: &[(&str, &str)]) -> reqwest::Response {
    c.post(app.url(path)).form(form).send().await.expect("POST")
}

/// Signup (echte Seite): Cookies landen im Cookie-Store des Clients.
pub async fn signup(app: &TestApp, email: &str) -> (reqwest::Client, reqwest::Response) {
    let c = app.new_client(false);
    let r = post(&c, app, "/signup", &[("email", email), ("password", PW), ("password2", PW)]).await;
    (c, r)
}

/// Echter Login (POST /login) mit dem Standardpasswort → eingeloggter Client.
pub async fn login(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = post(&c, app, "/login", &[("email", email), ("password", PW)]).await;
    assert_eq!(st(&r), 303, "Login {email}: {}", loc(&r));
    c
}

/// Sorgt dafür, dass Admin (erster Signup) und ein normaler Nutzer (zweiter Signup) existieren. Beides über /signup.
pub async fn ensure_users(app: &TestApp) {
    if db::q1("SELECT 1 FROM users WHERE email=?", &[&ADMIN]).is_none() {
        assert!(db::q1("SELECT 1 FROM users", &[]).is_none(), "Admin muss der erste Nutzer sein");
        let (c, r) = signup(app, ADMIN).await;
        assert!(st(&r) == 303 && loc(&r).starts_with("/admin"), "{} {}", st(&r), loc(&r));
        assert_eq!(status(&c, app, "/admin").await, 200);
    }
    if db::q1("SELECT 1 FROM users WHERE email=?", &[&USER]).is_none() {
        let (_c, r) = signup(app, USER).await;
        assert!(loc(&r).starts_with("/settings/keys"), "{}", loc(&r));
    }
    // Nutzer wie in Python: Standardzustand (freigegeben nur auf Wunsch der Tests selbst)
    db::set_setting("registration_open", "1");
    llmrouter::pages::invalidate();
}

/// Eingeloggter Admin-Client + CSRF-Token der Providerseite.
pub async fn admin(app: &TestApp) -> (reqwest::Client, String) {
    ensure_users(app).await;
    let c = login(app, ADMIN).await;
    let t = csrf(&text(&c, app, "/admin/providers").await);
    (c, t)
}

pub fn uid(email: &str) -> i64 {
    db::q1("SELECT id FROM users WHERE email=?", &[&email]).map(|u| u.i64("id")).unwrap_or(0)
}

/// Katalog, Anbieter, Modelle, Routen, usage leeren (frischer Python-Lauf).
pub fn reset_db() {
    for t in ["usage", "routes", "models", "providers", "audit"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    llmrouter::catalog::cache_set(Default::default());
    llmrouter::core::reset_caches();
}

fn jr(v: Value) -> Response {
    ([("content-type", "application/json")], v.to_string()).into_response()
}

/// Fake-Anbieter für den Import: /oa/v1/models, /an/v1/models (nur mit Key `***`), Katalog /api/v1/models.
pub fn models_router() -> Router {
    Router::new()
        .route("/oa/v1/models", get(|| async { jr(json!({"data": [{"id": "gpt-x"}, {"id": "text-embedding-3-small"}, {"id": "claude-sonnet-4-5"}]})) }))
        .route(
            "/an/v1/models",
            get(|req: Request| async move {
                if req.headers().get("x-api-key").and_then(|v| v.to_str().ok()) != Some("***") {
                    return (StatusCode::UNAUTHORIZED, "bad key").into_response();
                }
                jr(json!({"data": [{"id": "claude-sonnet-4-5-20250929", "display_name": "Claude Sonnet 4.5", "type": "model"}]}))
            }),
        )
        .route("/api/v1/models", get(|| async { jr(catalog_json()) }))
}

pub fn catalog_json() -> Value {
    json!({"data": [
        {"id": "anthropic/claude-sonnet-4.5", "canonical_slug": "anthropic/claude-4.5-sonnet-20250929", "name": "Anthropic: Claude Sonnet 4.5",
         "description": "Bestes Coding-Modell.", "context_length": 1000000, "pricing": {"prompt": "0.000003", "completion": "0.000015"},
         "top_provider": {"max_completion_tokens": 64000}, "architecture": {"input_modalities": ["text", "image"]}},
        {"id": "openai/gpt-x", "name": "OpenAI: GPT-X", "description": "Testmodell", "context_length": 400000,
         "pricing": {"prompt": "0.00000125", "completion": "0.00001"}, "top_provider": {"max_completion_tokens": 128000}},
    ]})
}

/// Fake-Server mit Chat-Fakes aus `fix` + Modell-Listen; setzt die Katalog-URL.
pub async fn upstream() -> FakeUpstream {
    let up = FakeUpstream::spawn(fix::fake_router().merge(models_router())).await;
    *llmrouter::catalog::CATALOG_URL.write() = format!("{}/api/v1/models", up.base);
    llmrouter::catalog::cache_set(Default::default());
    up
}
