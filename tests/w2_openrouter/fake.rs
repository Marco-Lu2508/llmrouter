//! Fake-OpenRouter für die W2-Tests: /models, /providers, /videos/models, /audio/speech/models, Endpoint-Listen,
//! Anbieter-Seiten, /key, /credits. Antworten sind veränderbar (Tests tauschen z. B. Endpoint-Listen aus).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use parking_lot::Mutex;
use serde_json::{json, Value};

/// Antwort-Daten des Fake-Servers. Schlüssel von `endpoints`: Pfad ohne `/or`-Präfix (`/api/v1/models/<id>/endpoints`).
#[derive(Default, Clone)]
pub struct Fake {
    pub text_models: Vec<Value>,
    pub all_models: Vec<Value>,
    pub providers: Vec<Value>,
    pub videos: Vec<Value>,
    pub speech: Vec<Value>,
    pub endpoints: BTreeMap<String, Value>,
    /// Anbieter-Slug → `<title>` der Anbieter-Seite (fehlt → 404).
    pub pages: BTreeMap<String, String>,
    /// Pfade (ohne Präfix) die gesehen wurden – für Aufruf-Prüfungen.
    pub seen: Vec<String>,
}

pub type Shared = Arc<Mutex<Fake>>;

fn json_resp(v: Value) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

async fn handle(State(fk): State<Shared>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let auth = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let path = path.strip_prefix("/or").unwrap_or(&path).to_string();
    let mut g = fk.lock();
    g.seen.push(if query.is_empty() { path.clone() } else { format!("{path}?{query}") });
    match path.as_str() {
        "/api/v1/models" => {
            let m = if query == "output_modalities=all" { &g.all_models } else { &g.text_models };
            return json_resp(json!({"data": m}));
        }
        "/api/v1/providers" => return json_resp(json!({"data": g.providers})),
        "/api/v1/videos/models" => return json_resp(json!({"data": g.videos})),
        "/api/v1/audio/speech/models" => return json_resp(json!({"data": g.speech})),
        "/api/v1/key" => {
            if auth != "Bearer sk-or-test" {
                return (StatusCode::UNAUTHORIZED, json_resp(json!({"error": {"message": "No auth"}}))).into_response();
            }
            return json_resp(json!({"data": {"label": "t", "limit": 10, "limit_remaining": 9.5, "usage": 0.5, "is_free_tier": false}}));
        }
        "/api/v1/credits" => return json_resp(json!({"data": {"total_credits": 10, "total_usage": 0.5}})),
        _ => {}
    }
    if let Some(slug) = path.strip_prefix("/provider/") {
        return match g.pages.get(slug) {
            Some(t) => ([(header::CONTENT_TYPE, "text/html")], format!("<html><head><title>{t}</title></head></html>")).into_response(),
            None => (StatusCode::NOT_FOUND, "<html><head><title>OpenRouter</title></head></html>").into_response(),
        };
    }
    match g.endpoints.get(&path) {
        Some(eps) if path.contains("/images/models/") => json_resp(json!({"endpoints": eps})),
        Some(eps) => json_resp(json!({"data": {"endpoints": eps}})),
        None => (StatusCode::NOT_FOUND, json_resp(json!({}))).into_response(),
    }
}

/// Router für `FakeUpstream::spawn`.
pub fn router(fk: Shared) -> Router {
    Router::new().fallback(handle).with_state(fk)
}

/// Env auf den Fake-Server (Basis `http://127.0.0.1:<port>`) setzen: wie Python `monkeypatch BASE/SITE/MIN_MODELS`.
pub fn set_env(base: &str, min_models: u64) {
    // SAFETY: nur in Tests, alle Tests setzen dieselben Werte (Server-Adresse je Testlauf identisch pro Prozess nicht
    // garantiert → deshalb unten ein Tests-weiter Mutex, der Tests serialisiert).
    unsafe {
        std::env::set_var("LR_OR_BASE", format!("{base}/or/api/v1"));
        std::env::set_var("LR_OR_SITE", format!("{base}/or"));
        std::env::set_var("LR_OR_MIN_MODELS", min_models.to_string());
    }
    *llmrouter::catalog::CATALOG_URL.write() = format!("{base}/or/api/v1/models");
}

/// Tests teilen sich eine DB und die Env → nacheinander laufen lassen.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// DB für einen Test leeren (Modelle/Routen/Anbieter/Audit), wie ein frischer Python-Testlauf.
pub fn reset_db() {
    use llmrouter::db;
    for t in ["usage", "routes", "models", "providers", "audit"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    llmrouter::catalog::cache_set(Default::default());
    llmrouter::core::reset_caches();
}
