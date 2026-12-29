//! Port von app/batch.py – Batch-API (OpenAI /v1/batches + Files, Anthropic /v1/messages/batches), Worker, Abrechnung.
//! Teildateien: `common` (Limits, Auth je Item, Routenwahl, Body lesen), `files` (Files-API).

pub mod common;
pub mod create;
pub mod objs;
pub mod routes;
pub mod worker;
pub mod submit;
pub mod book;
pub mod booktx;
pub mod recover_submit;

pub mod local;
pub mod finalize;
pub mod poll;
pub mod submit_or;
pub mod poll_or;
pub mod files;
pub mod responses;

use axum::Router;
use axum::routing::{get, post};

use crate::state::AppState;

pub use worker::run_once;
pub use worker::run_once_with;


/// Routen der Batch-Schnittstelle (Files; Batches folgen).
pub fn router() -> Router<AppState> {
    let mut r = Router::new();
    for p in ["/v1/batches", "/api/v1/batches"] {
        r = r.route(p, post(routes::oa_create).get(routes::oa_list));
    }
    for p in ["/v1/batches/{bid}", "/api/v1/batches/{bid}"] {
        r = r.route(p, get(routes::oa_get));
    }
    for p in ["/v1/batches/{bid}/cancel", "/api/v1/batches/{bid}/cancel"] {
        r = r.route(p, post(routes::oa_cancel));
    }
    for p in ["/v1/messages/batches", "/api/v1/messages/batches", "/anthropic/v1/messages/batches"] {
        r = r.route(p, post(routes::an_create).get(routes::an_list));
    }
    for p in ["/v1/messages/batches/{bid}", "/api/v1/messages/batches/{bid}", "/anthropic/v1/messages/batches/{bid}"] {
        r = r.route(p, get(routes::an_get));
    }
    for p in ["/v1/messages/batches/{bid}/results", "/api/v1/messages/batches/{bid}/results", "/anthropic/v1/messages/batches/{bid}/results"] {
        r = r.route(p, get(routes::an_results));
    }
    for p in ["/v1/messages/batches/{bid}/cancel", "/api/v1/messages/batches/{bid}/cancel", "/anthropic/v1/messages/batches/{bid}/cancel"] {
        r = r.route(p, post(routes::an_cancel));
    }
    for p in ["/v1/files", "/api/v1/files"] {
        // Uploads bis 100 MB (MAX_FILE prüft files::upload selbst) – ohne Freigabe bricht axum bei 2 MB ab.
        // Anthropic-Zweig (ent-conv): Header entscheidet (anthropic-version/-beta oder x-api-key)
        // – siehe crate::an_files::is_anthropic_files; sonst OpenAI-Zweig unverändert.
        r = r.route(p, post(|s: axum::extract::State<crate::state::AppState>, req: axum::extract::Request| async move {
            if crate::an_files::is_anthropic_files(req.headers()) {
                crate::an_files::an_upload(s, req).await
            } else {
                files::upload(req).await
            }
        }).layer(axum::extract::DefaultBodyLimit::disable()));
    }
    for p in ["/v1/files/{fid}", "/api/v1/files/{fid}"] {
        r = r.route(p, get(|s: axum::extract::State<crate::state::AppState>, axum::extract::Path(fid): axum::extract::Path<String>, req: axum::extract::Request| async move {
            if crate::an_files::is_anthropic_files(req.headers()) {
                crate::an_files::an_get(s, axum::extract::Path(fid), req).await
            } else {
                files::get_meta(axum::extract::Path(fid), req).await
            }
        }).delete(|s: axum::extract::State<crate::state::AppState>, axum::extract::Path(fid): axum::extract::Path<String>, req: axum::extract::Request| async move {
            if crate::an_files::is_anthropic_files(req.headers()) {
                crate::an_files::an_delete(s, axum::extract::Path(fid), req).await
            } else {
                files::delete(axum::extract::Path(fid), req).await
            }
        }));
    }
    for p in ["/v1/files/{fid}/content", "/api/v1/files/{fid}/content"] {
        r = r.route(p, get(files::get_content));
    }
    // Anthropic-Liste (ent-conv, nur im Anthropic-Zweig – OpenAI hat keine List-Route):
    // eigener Handler mit Header-Weiche, damit OpenAI-GET /v1/files unverändert 405/404 bleibt.
    r = r.route("/v1/files", get(|s: axum::extract::State<crate::state::AppState>, req: axum::extract::Request| async move {
        if crate::an_files::is_anthropic_files(req.headers()) {
            crate::an_files::an_list(s, req).await
        } else {
            crate::apipaths::unknown_api(req).await
        }
    }));
    r = r.route("/api/v1/files", get(|s: axum::extract::State<crate::state::AppState>, req: axum::extract::Request| async move {
        if crate::an_files::is_anthropic_files(req.headers()) {
            crate::an_files::an_list(s, req).await
        } else {
            crate::apipaths::unknown_api(req).await
        }
    }));
    r
}

/// batch.start(): Hintergrund-Worker starten (pollt & erholt offene/verwaiste Batches nach Neustart).
pub fn start(state: AppState) {
    worker::start(state);
}

/// batch.stop(): Hintergrund-Worker sauber beenden.
pub async fn stop() {
    worker::stop().await;
}
