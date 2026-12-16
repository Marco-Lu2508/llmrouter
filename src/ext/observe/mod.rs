//! Port von app/ext/observe.py – Observability: Traces, Exporte (Webhook, Langfuse, OTLP), /metrics, Admin-Seite.
//!
//! WICHTIG für den Port: `SCHEMA`, `MIGRATIONS`, `ADMIN_LINKS`, `SETTINGS_LINKS`, `DOCS` bleiben als `pub const` erhalten –
//! `ext/mod.rs` und `db::init_db` lesen sie.
pub mod admin;
pub mod admin_target;
pub mod agg;
pub mod config;
pub mod event;
pub mod grafana;
pub mod legacy;
pub mod payload;
pub mod prom;
pub mod queue;
pub mod routes;
pub mod send;
pub mod user;

pub const SCHEMA: &str = r#"
CREATE INDEX IF NOT EXISTS idx_obs_usage_ts_route ON usage(ts, route_id);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[
    ("Monitoring", "/admin/observability", "activity"),
];

pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[
];

pub const DOCS: &[(&str, &str, &str, &str)] = &[
    ("ext/observe/docs.html", "monitoring", "Monitoring & Logging", "activity"),
];

pub fn router() -> axum::Router<crate::state::AppState> {
    routes::router()
}

/// observe.startup(client): Export-Worker starten (Hintergrund, blockiert den Start nicht).
pub async fn startup(state: crate::state::AppState) {
    queue::start(state.client.clone());
}

/// observe.on_usage(kw): Hook nach jedem record_usage – nur einreihen, nie werfen/blockieren.
pub fn on_usage(kw: &serde_json::Value) {
    if let Some(map) = kw.as_object() {
        queue::on_usage(map);
    }
}
