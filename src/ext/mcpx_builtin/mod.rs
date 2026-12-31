//! Eingebaute MCP-Server `/mcp/router` (Alias `router`) und `/mcp/admin`
//! (Alias `admin`) plus Beobachtung externer Colab-Runtimes. Kein zweiter
//! Abrechnungs- oder Rechtepfad: Jeder Aufruf läuft durch die vorhandenen
//! inneren Funktionen (`genmedia::api`, `media_api::images_body` etc.), die
//! selbst reservieren, admitten, Guardrails prüfen und buchen. `cost` in
//! einem Ergebnis ist der dort gebuchte Betrag; die mcpx-Aggregation bucht
//! für lokale Server nichts und verhindert eine zweite Buchung.

pub mod admin;
pub mod colab;
pub mod helpers;
pub mod pages;
pub mod router;

use axum::Router;
use crate::db::{Row, RowExt};
use crate::state::AppState;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS mcpx_colab_rates(
  id INTEGER PRIMARY KEY,
  accelerator TEXT NOT NULL DEFAULT '',
  form TEXT NOT NULL DEFAULT '',
  units_per_hour REAL NOT NULL DEFAULT 0,
  updated_at REAL
);
CREATE TABLE IF NOT EXISTS mcpx_colab_sessions(
  session_id TEXT PRIMARY KEY REFERENCES compute_sessions(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id INTEGER,
  server_id INTEGER NOT NULL,
  runtime TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'track',
  hard_stop INTEGER NOT NULL DEFAULT 0,
  stop_attempts INTEGER NOT NULL DEFAULT 0,
  stop_next_at REAL,
  alarm_sent INTEGER NOT NULL DEFAULT 0,
  created_at REAL,
  updated_at REAL,
  UNIQUE(server_id, runtime)
);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("api_keys", "mcp_admin", "INTEGER NOT NULL DEFAULT 0"),
    ("compute_sessions", "stop_deadline_at", "REAL"),
];

pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[];

pub fn register() {
    crate::ext::mcpx::catalog::register_local(std::sync::Arc::new(router::RouterServer));
    crate::ext::mcpx::catalog::register_local(std::sync::Arc::new(admin::AdminServer));
}

pub fn router() -> Router<AppState> {
    // Die Endpunkte /mcp/router und /mcp/admin laufen über dieselbe
    // Endpunkt-Logik wie /mcp (mcpx::endpoint) mit Rollen-Filter im Context;
    // Registrierung erfolgt in startup/apply_schema-Pfad über register().
    Router::new()
}

pub async fn startup(state: AppState) {
    register();
    colab::startup(state);
}

/// Einstellungen: Kurs USD je CU (Einstellung `mcp_colab_usd_per_unit`, leer = kein Kurs).
pub fn usd_per_unit() -> Option<f64> {
    crate::db::get_setting("mcp_colab_usd_per_unit").trim().parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0)
}

/// CU je Stunde für eine Beschleuniger/Form-Kombination (Admin-Tabelle).
/// Leer = kein Preis hinterlegt (für gemeinsame Konten: Ablehnung vor dem Aufruf).
pub fn units_for(accelerator: &str, form: &str) -> Option<f64> {
    let row = crate::db::q1(
        "SELECT units_per_hour FROM mcpx_colab_rates WHERE accelerator=? AND form=? ORDER BY id DESC LIMIT 1",
        &[&accelerator, &form],
    )?;
    row.opt_f64("units_per_hour").filter(|v| v.is_finite() && *v > 0.0)
}

/// Kurs setzen (Admin-Seite).
pub fn set_rate(accelerator: &str, form: &str, units: f64) {
    crate::db::ex(
        "INSERT INTO mcpx_colab_rates(accelerator, form, units_per_hour, updated_at) VALUES(?,?,?,?)",
        &[&accelerator, &form, &units, &crate::db::now()],
    );
}

/// Alle hinterlegten Raten (Admin-Anzeige).
pub fn rates() -> Vec<Row> {
    crate::db::q("SELECT * FROM mcpx_colab_rates ORDER BY accelerator, form, id DESC", &[])
}

/// Gibt es einen manuell angelegten MCP-Server mit dem Namen `router`/`admin`?
/// (Solche Zeilen behalten Vorrang; der eingebaute Server trägt dann nichts bei.)
pub fn manual_server(alias: &str) -> bool {
    crate::db::q1("SELECT 1 FROM mcp_servers WHERE name=?", &[&alias]).is_some()
}

/// Verbotene Server-Namen für neu anzulegende MCP-Server (eingebaut reserviert).
pub fn reserved_name(name: &str) -> bool {
    matches!(name.trim().to_ascii_lowercase().as_str(), "router" | "admin")
}

/// Admin-MCP eines Keys erlaubt? (Spalte `mcp_admin`, nur für Admin-Nutzer).
pub fn key_mcp_admin(key: &Row) -> bool {
    key.i64("mcp_admin") != 0
}

/// Globaler Admin-MCP-Schalter (`mcp_admin_on`, Standard aus).
pub fn admin_global_on() -> bool {
    crate::db::get_setting("mcp_admin_on").trim() == "1"
}

/// Darf dieser Kontext `/mcp/admin` sehen/benutzen?
pub fn admin_allowed(ctx: &crate::ext::mcpx::catalog::Ctx) -> bool {
    ctx.user.str("role") == "admin"
        && !crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key)
        && !crate::ext::api_extra::is_mgmt(&ctx.key)
        && key_mcp_admin(&ctx.key)
        && admin_global_on()
}
