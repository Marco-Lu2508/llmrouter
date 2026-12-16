//! OpenAI Vector Stores + Containers durchreichen (Ownership, Speicher-Abrechnung).
//!
//! Betreiber-Entscheidung: Der Router baut nichts nach – nur durchreichen, was
//! OpenAI selbst kann. Nur für Nutzer mit Zugang zu einer nativen OpenAI-Route
//! (Key-Gate wie /v1/files, `core::gate::Use::Files`). Fremde IDs → 404 und
//! werden nie an OpenAI gesendet. Azure ohne Doku-Beleg → 400.
//!
//! Teildateien: `common` (Routenwahl, Ownership, Upstream-Helfer),
//! `stores` (Vector Stores CRUD inkl. files/file_batches/search),
//! `containers` (Containers CRUD + files), `billing` (GB-Tage-Job),
//! `gates` (file_search-/container_reference-Gate für Responses, in native.rs genutzt).
pub mod billing;
pub mod common;
pub mod containers;
pub mod filebridge;
pub mod gates;
pub mod stores;

pub fn router() -> axum::Router<crate::state::AppState> {
    let mut r = axum::Router::new();
    for p in ["/v1/vector_stores", "/api/v1/vector_stores"] {
        r = r.route(p, axum::routing::post(stores::create).get(stores::list));
    }
    for p in ["/v1/vector_stores/{id}", "/api/v1/vector_stores/{id}"] {
        r = r.route(p, axum::routing::get(stores::get_one).post(stores::modify).delete(stores::delete_store));
    }
    for p in ["/v1/vector_stores/{id}/search", "/api/v1/vector_stores/{id}/search"] {
        r = r.route(p, axum::routing::post(stores::search));
    }
    for p in ["/v1/vector_stores/{id}/files", "/api/v1/vector_stores/{id}/files"] {
        r = r.route(p, axum::routing::post(stores::file_create).get(stores::files_list));
    }
    for p in ["/v1/vector_stores/{id}/files/{fid}", "/api/v1/vector_stores/{id}/files/{fid}"] {
        r = r.route(p, axum::routing::get(stores::file_get).post(stores::file_update).delete(stores::file_delete));
    }
    for p in ["/v1/vector_stores/{id}/file_batches", "/api/v1/vector_stores/{id}/file_batches"] {
        r = r.route(p, axum::routing::post(stores::batch_create).get(stores::batches_list));
    }
    for p in ["/v1/vector_stores/{id}/file_batches/{bid}", "/api/v1/vector_stores/{id}/file_batches/{bid}"] {
        r = r.route(p, axum::routing::get(stores::batch_get));
    }
    for p in ["/v1/vector_stores/{id}/file_batches/{bid}/cancel", "/api/v1/vector_stores/{id}/file_batches/{bid}/cancel"] {
        r = r.route(p, axum::routing::post(stores::batch_cancel));
    }
    for p in ["/v1/containers", "/api/v1/containers"] {
        r = r.route(p, axum::routing::post(containers::create).get(containers::list));
    }
    for p in ["/v1/containers/{id}", "/api/v1/containers/{id}"] {
        r = r.route(p, axum::routing::get(containers::get_one).delete(containers::delete_container));
    }
    for p in ["/v1/containers/{id}/files", "/api/v1/containers/{id}/files"] {
        r = r.route(p, axum::routing::post(containers::file_create).get(containers::files_list));
    }
    for p in ["/v1/containers/{id}/files/{fid}", "/api/v1/containers/{id}/files/{fid}"] {
        r = r.route(p, axum::routing::get(containers::file_get).delete(containers::file_delete));
    }
    r
}
