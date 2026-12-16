//! Port von app/ext/gateway_extra.py: Gateway-Extras (Guardrails, MCP-Gateway, Pass-through, Realtime).
//! `SCHEMA`, `MIGRATIONS`, `ADMIN_LINKS`, `SETTINGS_LINKS`, `DOCS` sind `pub const` (ext/mod.rs und db::init_db lesen sie).
//! Die Teilmodule gw_guard_ui/gw_mcp/gw_pass/gw_realtime sind noch Stubs; `router()` merged deren (leere) Router.

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS guardrails(
  scope TEXT PRIMARY KEY,            -- 'global' | 'user:<id>' | 'key:<id>'
  config TEXT NOT NULL DEFAULT '{}', -- JSON: pii {kind: off|mask|block}, moderation, blocked_terms, max_input_chars
  updated_at REAL,
  by_admin INTEGER NOT NULL DEFAULT 1,   -- 1 = vom Admin (überschreibt), 0 = vom Nutzer (kann nur verschärfen)
  updated_by INTEGER
);
CREATE TABLE IF NOT EXISTS guardrail_events(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, user_id INTEGER, key_id INTEGER,
  kind TEXT NOT NULL,                -- pii | moderation | terms | length
  action TEXT NOT NULL,              -- mask | block | error
  detail TEXT                        -- nur Zähler/Kategorien, nie Inhalte
);
CREATE INDEX IF NOT EXISTS idx_gr_events_ts ON guardrail_events(ts);
CREATE INDEX IF NOT EXISTS idx_gr_events_user ON guardrail_events(user_id, ts);
CREATE TABLE IF NOT EXISTS mcp_servers(
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,         -- Slug in /mcp/<name>
  label TEXT,
  url TEXT NOT NULL,
  auth_header_enc TEXT,              -- verschlüsselt, z. B. 'Authorization: Bearer …'
  enabled INTEGER NOT NULL DEFAULT 1,
  allow_all INTEGER NOT NULL DEFAULT 0,
  allowed_user_ids TEXT NOT NULL DEFAULT '[]',
  created_at REAL
);
CREATE TABLE IF NOT EXISTS mcp_log(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, user_id INTEGER, server TEXT, method TEXT, status INTEGER, ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_mcp_log_ts ON mcp_log(ts);
CREATE TABLE IF NOT EXISTS realtime_models(
  id INTEGER PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,         -- z. B. openai/gpt-realtime
  provider_id INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  upstream_model TEXT NOT NULL,
  prices TEXT NOT NULL DEFAULT '{}', -- $/1M: text_in, text_cached_in, text_out, audio_in, audio_cached_in, audio_out, image_in
  fee_pct REAL NOT NULL DEFAULT 5.5, -- Aufschlag in % auf die Listenpreise
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at REAL
);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[
    ("Guardrails", "/admin/guardrails", "shield"),
    ("MCP-Server", "/admin/mcp", "server"),
    ("Realtime", "/admin/realtime", "audio"),
];

pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[
    ("Guardrails", "/settings/guardrails", "shield"),
    ("MCP-Server", "/settings/mcp", "server"),
];

pub const DOCS: &[(&str, &str, &str, &str)] = &[
    ("ext/gateway_extra/docs.html", "gateway", "Guardrails, MCP & Realtime", "shield"),
];

/// Wie `router.include_router(gw_guard_ui|gw_mcp|gw_pass|gw_realtime)` in Python.
pub fn router() -> axum::Router<crate::state::AppState> {
    axum::Router::new()
        .merge(super::gw_guard_ui::router())
        .merge(super::gw_mcp::router())
        .merge(super::gw_pass::router())
        .merge(super::gw_realtime::router())
}

/// `check_input = gw_guard.check_input` (Python-Alias).
pub use super::gw_guard::check_input;
