//! Port von app/admin.py – Admin-Bereich unter `/admin`: Übersicht, Nutzer & Freigaben, Provider, Modelle & Routen,
//! Logs, Einstellungen.
//!
//! Teildateien: `helpers` (Formwerte, Admin-Guard, Rendern), `overview`, `users`, `payments`, `providers`
//! (Provider, OpenRouter-Seite, Import, Reprice), `models` (Modelle & Routen), `logs`, `settings` (Einstellungen, AA).

mod endpoints;
mod helpers;
mod import;
mod logs;
mod models;
mod overview;
mod payments;
pub use payments::page_with_new_codes;
mod providers;
mod providers_ops;
pub use providers::time_pricing_preset;
mod settings;
mod tuples;
mod users;

use axum::Router;
use axum::routing::{get, post};
use serde_json::Value;

use crate::db::{self, Row, RowExt};
use crate::state::AppState;

/// Router aller Admin-Routen (Python: `router = APIRouter(prefix="/admin")`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin", get(overview::page))
        .route("/admin/users", get(users::list))
        .route("/admin/users/{uid}", get(users::detail).post(users::update))
        .route("/admin/users/{uid}/adjust", post(users::adjust))
        .route("/admin/users/{uid}/delete", post(users::delete))
        .route("/admin/keys/{kid}/toggle", post(users::key_toggle))
        .route("/admin/payments", get(payments::page))
        .route("/admin/payments/toggle", post(payments::toggle))
        .route("/admin/providers", get(providers::list).post(providers::save))
        .route("/admin/providers/vertex", post(providers::vertex_setup))
        .route("/admin/providers/{pid}/openrouter", get(providers_ops::or_page).post(providers_ops::or_save))
        .route("/admin/providers/{pid}/openrouter/sync", post(providers_ops::or_sync))
        .route("/admin/providers/{pid}/toggle", post(providers_ops::toggle))
        .route("/admin/providers/{pid}/delete", post(providers_ops::delete))
        .route("/admin/providers/{pid}/import", get(import::import_form).post(import::import))
        .route("/admin/providers/{pid}/reprice", post(providers_ops::reprice))
        .route("/admin/providers/{pid}/test", post(providers_ops::provider_test))
        .route("/admin/providers/{pid}/keys", post(providers_ops::pool_key_add))
        .route("/admin/providers/{pid}/keys/{kid}/toggle", post(providers_ops::pool_key_toggle))
        .route("/admin/providers/{pid}/keys/{kid}/delete", post(providers_ops::pool_key_delete))
        .route("/admin/models", get(models::list).post(models::create))
        .route("/admin/models/bulk", post(models::bulk))
        .route("/admin/models/{mid}", get(models::detail).post(models::update))
        .route("/admin/models/{mid}/merge", post(models::merge))
        .route("/admin/models/{mid}/delete", post(models::delete))
        .route("/admin/models/{mid}/routes", post(models::route_add))
        .route("/admin/models/{mid}/aa", post(settings::model_aa))
        .route("/admin/routes/{rid}", post(models::route_update))
        .route("/admin/routes/{rid}/delete", post(models::route_delete))
        .route("/admin/logs", get(logs::page))
        .route("/admin/settings", get(settings::page).post(settings::save))
        .route("/admin/settings/aa", post(settings::aa_save))
        .route("/admin/endpoints", get(endpoints::list).post(endpoints::create))
        .route("/admin/endpoints/new", get(endpoints::new_form))
        .route("/admin/endpoints/{id}", get(endpoints::edit_form).post(endpoints::update))
        .route("/admin/endpoints/{id}/delete", post(endpoints::delete))
        .route("/admin/endpoints/{id}/move", post(endpoints::move_))
}

/// Holt /models (kostenlos) und schreibt die Thinking-Fähigkeiten an alle Routen dieses Providers.
/// Python: `admin.sync_reasoning_caps(p) → Anzahl aktualisierter Modelle`. Fehler beim Abruf → 0.
pub async fn sync_reasoning_caps(state: &AppState, p: &Row) -> Result<i64, String> {
    let (items, err) = crate::admin_upstream::fetch_upstream_models(state, p).await;
    if err.is_some() {
        return Ok(0);
    }
    let mut n = 0;
    for it in &items {
        if let Some(caps) = it.get("caps").and_then(Value::as_str).filter(|c| !c.is_empty()) {
            let id = it.get("id").and_then(Value::as_str).unwrap_or("");
            n += db::ex_count(
                "UPDATE routes SET reasoning_caps=? WHERE provider_id=? AND upstream_model=?",
                &[&caps, &p.i64("id"), &id],
            );
        }
    }
    Ok(n as i64)
}
