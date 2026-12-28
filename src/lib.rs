//! LLM-Router – selbst gehosteter, OpenRouter-kompatibler LLM-Gateway (eine Binary, SQLite).
//!
//! Modul-Layout = Python-Module (`app/<modul>.py` → `src/<modul>.rs`, ext → `src/ext/`).
pub mod assets;
pub mod config;
pub mod db;
pub mod lifespan;
pub mod logos;
pub mod pyjson;
pub mod security;
pub mod selfcheck;
pub mod state;
pub mod ui;
pub mod web;

pub mod aa;
pub mod admin;
pub mod an_files;
pub mod admin_upstream;
pub mod apipaths;
pub mod autocache;
pub mod autorouter;
pub mod azure;
pub mod batch;
pub mod brand;
pub mod bedrock;
pub mod billing_sync;
pub mod catalog;
pub mod clients;
pub mod completions;
pub mod core;
pub mod direct_sync;
pub mod ext;
pub mod funds;
pub mod harnesses;
pub mod harnesses_auto;
pub mod harnesses_chat;
pub mod harnesses_cli;
pub mod harnesses_ide;
pub mod harnesses_sdk;
pub mod kiro;
pub mod media;
pub mod media_api;
pub mod media_direct;
pub mod media_video;
pub mod net;
pub mod oai_store;
pub mod oai_conv;
pub mod openrouter;
pub mod or_icons;
pub mod pages;
pub mod presets;
pub mod provider_keys;
pub mod provider_sync;
pub mod proxy;
pub mod rcache;
pub mod reasoning;
pub mod responses;
pub mod stats;
pub mod thoughts;
pub mod tiers;
pub mod transforms;
pub mod translate;
pub mod vertex;

use axum::Router;
use axum::http::{HeaderName, HeaderValue};
use axum::middleware;
use axum::routing::get;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;

use state::AppState;

/// Router in GENAU der Reihenfolge von app/main.py (include_router) samt Mounts und Middleware.
pub fn app(state: AppState) -> Router {
    let orx = or_icons::dir();
    let _ = std::fs::create_dir_all(&orx);
    let mut r: Router<AppState> = Router::new();
    // Nachgeladene OpenRouter-Icons (fremdgesteuerte SVGs): Sandbox-CSP, damit sie nie Skripte im
    // eigenen Origin ausführen (R3-3) – die globale CSP greift nur für text/html.
    let orx_svc = Router::new()
        .fallback_service(ServeDir::new(orx))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ));
    r = r.nest_service("/static/logos/orx", orx_svc);
    r = r.merge(web::static_files::router());
    r = r.merge(batch::router());
    r = r.merge(crate::oai_store::router()); // Vector Stores + Containers (Ownership, nur OpenAI direkt)
    r = r.merge(oai_conv::router()); // vor proxy.router: /v1/conversations
    r = r.merge(media_api::router()); // vor proxy.router: /v1/images, /v1/audio/…, /v1/rerank, /v1/videos
    r = r.merge(media_video::router());
    r = r.merge(clients::router()); // vor proxy.router: /api/v1/clients/…
    r = r.merge(presets::router());
    for er in ext::routers() {
        r = r.merge(er); // Erweiterungen (app/ext/*) vor proxy.router
    }
    r = r.merge(proxy::router());
    r = r.merge(responses::router());
    r = r.merge(completions::router()); // Legacy-/FIM-Completions über die Chat-Pipeline
    r = r.merge(admin::router());
    r = r.merge(apipaths::router()); // unbekannte /v1-, /api/v1-, /anthropic/v1-Pfade → JSON-404 (vor pages!)
    r = apipaths::finish(r); // falsche Methode bei API-Pfaden → JSON-405 (nur bereits registrierte Routen)
    r = r.merge(pages::router());
    r = r.route("/health", get(web::health));
    r = r.route("/ca.crt", get(web::ca_cert));
    r = r.route("/lang/{code}", get(ui::i18n::set_lang));
    r = r.fallback(web::not_found);
    // innen → außen; PathFix zuletzt = äußerste Schicht
    let inner = r
        // Seiten ausgeschalteter Module (Teams, Abteilungen, SSO) → 404 bzw. Admin zu den Einstellungen
        .layer(middleware::from_fn(core::features::module_gate))
        .layer(middleware::from_fn(web::normalize_errors))
        .layer(middleware::from_fn(web::login_wall))
        .layer(middleware::from_fn(web::security_headers))
        .layer(middleware::from_fn(web::mark_no_compress))
        // Sprache des Requests für alle Texte aus Rust; innerhalb der Kompression, damit JSON-Meldungen lesbar sind
        .layer(middleware::from_fn(ui::i18n::lang_layer))
        .layer(web::compression())
        .layer(middleware::from_fn(web::pagecache::layer))
        // Muss außerhalb von pagecache liegen, damit gate(..., Use::Read) im Cache die echte Client-IP sieht.
        .layer(middleware::from_fn(ext::v3::route_controls::route_control_layer))
        .layer(middleware::from_fn(ext::security_ext::client_ip_layer))
        .with_state(state);
    web::pathfix::wrap(inner)
}
