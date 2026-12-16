//! Port von app/ext/api_extra.py – API-Extras im OpenRouter-Stil:
//!
//! * GET  /api/v1/models/{author}/{slug}/endpoints   – Provider-Endpunkte eines Chat-Modells (Preise = Effektivpreise)
//! * /api/v1/keys …                                  – Key-Verwaltung per Management-Key (Provisioning-API)
//! * GET  /api/v1/credits                            – Verbrauch gesamt vs. bezahlter Verbrauch (postpaid)
//! * GET  /settings/activity.csv, /admin/logs.csv    – CSV-Export (UTF-8 mit BOM, Komma, gestreamt, max. 200k Zeilen)
//! * GET/POST /auth + POST /api/v1/auth/keys         – OAuth mit PKCE: App bekommt einen eigenen Key des Nutzers
//!
//! `inference_block` liefert den Fehlertext, wenn ein Management-Key für Modell-Requests benutzt wird (sonst None).
pub mod csv;
pub mod endpoints;
pub mod keys;
pub mod keys_write;
pub mod oauth;

use axum::Router;

use crate::state::AppState;

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS oauth_codes(      -- OAuth-PKCE: Code → frisch erzeugter Key (Roh-Key nur verschlüsselt bis zum Tausch)
  code TEXT PRIMARY KEY,                     -- HMAC des Codes (der Code selbst steht nirgends)
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id INTEGER REFERENCES api_keys(id) ON DELETE SET NULL,
  key_enc TEXT,                              -- security.encrypt(roh-key), nach dem Tausch NULL
  challenge TEXT,
  method TEXT,                               -- S256 | plain | NULL (ohne PKCE)
  callback TEXT NOT NULL,
  created_at REAL NOT NULL,
  used_at REAL
);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_created ON oauth_codes(created_at);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("api_keys", "is_mgmt", "INTEGER NOT NULL DEFAULT 0"), // 1 = Management-Key: nur Key-Verwaltung per API
    ("api_keys", "tpm", "INTEGER"),                        // Tokens pro Minute (Durchsetzung in core.key_state)
    ("api_keys", "updated_at", "REAL"),                    // letzte Änderung (Keys-API: updated_at)
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[];
pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[];
pub const DOCS: &[(&str, &str, &str, &str)] = &[("ext/api_extra/_docs.html", "keys-api", "Keys-API & OAuth", "key")];

/// Konstanten wie in api_extra.py.
pub const CODE_TTL: f64 = 600.0; // OAuth-Code: 10 Minuten gültig, einmalig
pub const CSV_MAX: i64 = 200_000;
pub const MAX_KEYS: i64 = 25; // wie in der UI (pages.key_create)
pub const PAGE: i64 = 100; // Keys-API: Einträge pro Seite (wie OpenRouter)

/// Fehlertext, wenn ein Management-Key für Modell-Requests benutzt wird.
pub const MGMT_BLOCK: &str = "Management-Keys sind nur für die Key-Verwaltung (/api/v1/keys) gedacht – für Modell-Requests \
     einen normalen API-Key nehmen.";

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(endpoints::router())
        .merge(keys::router())
        .merge(oauth::router())
        .merge(csv::router())
}

/// is_mgmt(key)
pub fn is_mgmt(key: &crate::db::Row) -> bool {
    use crate::db::RowExt;
    key.bool("is_mgmt")
}

/// Fehlertext, wenn `key` ein Management-Key ist (→ keine Modell-Requests), sonst None.
pub fn inference_block(key: Option<&crate::db::Row>) -> Option<&'static str> {
    key.filter(|k| is_mgmt(k)).map(|_| MGMT_BLOCK)
}
