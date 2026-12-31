//! MCP-Plattform: Anmeldung per OAuth, eigene Nutzer-Tokens, Bündelung aller Server unter `/mcp`,
//! Tool-Suche, Regeln und Abrechnung je Tool. Der Durchreicher für einzelne Server bleibt in `gw_mcp`.
pub mod aggregate;
pub mod approval;
pub mod billing;
pub mod catalog;
pub mod connections;
pub mod credentials;
pub mod discovery;
pub mod endpoint;
pub mod oauth;
pub mod presets;
pub mod rules;
pub mod search;
pub mod upstream;

use axum::Router;

use crate::db::RowExt;
use crate::state::AppState;

pub const SCHEMA: &str = r#"

CREATE TABLE IF NOT EXISTS mcp_approvals(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  srv_id INTEGER NOT NULL,
  tool TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  args_enc TEXT NOT NULL DEFAULT '',
  est_usd REAL NOT NULL DEFAULT 0,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  decided_at REAL,
  used_at REAL
);
CREATE INDEX IF NOT EXISTS idx_mcp_approvals_user ON mcp_approvals(user_id, status, expires_at);
CREATE TABLE IF NOT EXISTS mcp_tool_rules(
  id INTEGER PRIMARY KEY,
  srv_id INTEGER NOT NULL,
  pattern TEXT NOT NULL,
  approval_level INTEGER NOT NULL DEFAULT 1,
  created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_mcp_tool_rules_srv ON mcp_tool_rules(srv_id, id DESC);
CREATE TABLE IF NOT EXISTS mcp_prices(
  id INTEGER PRIMARY KEY,
  srv_id INTEGER NOT NULL,
  pattern TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'free',
  usd REAL NOT NULL DEFAULT 0,
  cost_path TEXT NOT NULL DEFAULT '',
  created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_mcp_prices_srv ON mcp_prices(srv_id, id DESC);

CREATE TABLE IF NOT EXISTS mcpx_server_auth(
  server_id INTEGER PRIMARY KEY REFERENCES mcp_servers(id) ON DELETE CASCADE,
  mode TEXT NOT NULL DEFAULT 'header',
  preset TEXT,
  oauth_scopes TEXT NOT NULL DEFAULT '',
  oauth_client_id TEXT,
  oauth_client_secret_enc TEXT,
  byot_headers TEXT NOT NULL DEFAULT '',
  issuer TEXT,
  resource TEXT,
  updated_at REAL
);
CREATE TABLE IF NOT EXISTS mcpx_connections(
  server_id INTEGER NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL DEFAULT 0,
  issuer TEXT NOT NULL DEFAULT '',
  resource TEXT NOT NULL DEFAULT '',
  scopes TEXT NOT NULL DEFAULT '',
  client_id TEXT NOT NULL DEFAULT '',
  client_secret_enc TEXT,
  client_kind TEXT NOT NULL DEFAULT 'cimd',
  access_token_enc TEXT,
  refresh_token_enc TEXT,
  access_expires_at REAL,
  status TEXT NOT NULL DEFAULT 'connected',
  refresh_fails INTEGER NOT NULL DEFAULT 0,
  refresh_locked_at REAL,
  created_at REAL,
  updated_at REAL,
  PRIMARY KEY(server_id, user_id)
);
CREATE TABLE IF NOT EXISTS mcpx_server_meta(
  server_id INTEGER PRIMARY KEY REFERENCES mcp_servers(id) ON DELETE CASCADE,
  issuer TEXT,
  resource TEXT,
  meta_json TEXT
);
CREATE TABLE IF NOT EXISTS mcpx_oauth_flows(
  flow_id TEXT PRIMARY KEY,
  slug TEXT NOT NULL,
  state TEXT NOT NULL,
  verifier TEXT NOT NULL,
  issuer TEXT NOT NULL,
  resource TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret_enc TEXT,
  client_kind TEXT NOT NULL DEFAULT 'cimd',
  client_auth_method TEXT NOT NULL DEFAULT '',
  client_secret_expires_at REAL,
  scopes TEXT NOT NULL DEFAULT '',
  iss_supported INTEGER NOT NULL DEFAULT 0,
  cuid INTEGER NOT NULL DEFAULT 0,
  uid INTEGER NOT NULL DEFAULT 0,
  expires_at REAL NOT NULL
);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("mcp_servers", "mcp_geo", "TEXT NOT NULL DEFAULT ''"),
    ("mcp_servers", "mcp_zdr", "INTEGER"),
    ("mcp_servers", "tool_allow", "TEXT NOT NULL DEFAULT ''"),
    ("mcp_servers", "tool_deny", "TEXT NOT NULL DEFAULT ''"),
    ("mcp_servers", "approval_suggest", "TEXT NOT NULL DEFAULT 'admin'"),
    ("mcp_approvals", "args_enc", "TEXT NOT NULL DEFAULT ''"),
    ("mcp_approvals", "est_usd", "REAL NOT NULL DEFAULT 0"),
    ("api_keys", "mcp_meta_tools", "TEXT"),
    ("endpoints", "mcp_only", "TEXT NOT NULL DEFAULT '[]'"),
    ("endpoints", "mcp_ignore", "TEXT NOT NULL DEFAULT '[]'"),
    ("mcpx_connections", "refresh_wait_until", "REAL"),
    ("mcpx_connections", "client_auth_method", "TEXT NOT NULL DEFAULT ''"),
    ("mcpx_connections", "client_secret_expires_at", "REAL"),
    ("mcpx_connections", "redirect_uri", "TEXT NOT NULL DEFAULT ''"),
    ("mcpx_oauth_flows", "client_auth_method", "TEXT NOT NULL DEFAULT ''"),
    ("mcpx_oauth_flows", "client_secret_expires_at", "REAL"),
];

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("MCP-Freigaben", "/settings/mcp/approvals", "check")];
pub const SETTINGS_LINKS: &[(&str, &str, &str)] = &[("Verbindungen", "/settings/connections", "server")];

pub fn router() -> Router<AppState> {
    connections::router().merge(endpoint::router())
}

/// Hintergrund-Aufgaben (nicht mit `LR_NO_BACKGROUND`).
pub async fn startup(_state: AppState) {
    approval::purge_expired();
    crate::db::ex("DELETE FROM mcpx_connections WHERE server_id NOT IN (SELECT id FROM mcp_servers)", &[]);
    crate::db::ex("DELETE FROM mcpx_oauth_flows WHERE expires_at<?", &[&crate::db::now()]);
}

/// Admin-Werte eines Servers schreiben (Modus, Vorlage, Scopes, Client-Daten, BYOT-Liste) – für das Gateway-Formular.
/// Leeres Geheimnis behält den alten Wert; die Client-ID wird nur ersetzt, wenn ein Wert kommt.
/// Gibt `Err` mit Grund zurück (z. B. mehrdeutige BYOT-Liste), statt still nichts zu schreiben.
pub fn save_server_auth(
    server_id: i64,
    mode: &str,
    preset: Option<&str>,
    scopes: &str,
    client_id: &str,
    client_secret: Option<&str>,
    byot_headers: &str,
) -> Result<(), String> {
    save_server_auth_ex(server_id, mode, preset, scopes, client_id, client_secret, byot_headers, false)
}

/// Wie `save_server_auth`, aber mit explizitem Löschen der Client-Daten (`clear_client`).
/// Beim Moduswechsel weg von OAuth (oder bei gelöschten Client-Daten) werden die Verbindungen
/// des Servers vorher widerrufen (die Funktion ist synchron; Aufrufer, die das im Request-Pfad
/// brauchen, nutzen `disconnect_server` async vor dem Save – siehe Gateway-Formular).
#[allow(clippy::too_many_arguments)]
pub fn save_server_auth_ex(
    server_id: i64,
    mode: &str,
    preset: Option<&str>,
    scopes: &str,
    client_id: &str,
    client_secret: Option<&str>,
    byot_headers: &str,
    clear_client: bool,
) -> Result<(), String> {
    let preset_v: Option<String> = preset.filter(|s| !s.is_empty()).map(str::to_string);
    // Mehrdeutige BYOT-Listen ablehnen (`a`+`b-c` gegen `a-b`+`c` über Server hinweg): mit Grund abbrechen.
    let names = crate::ext::mcpx::credentials::split_list(byot_headers);
    let alias = crate::db::q1("SELECT name FROM mcp_servers WHERE id=?", &[&server_id]).map(|r| r.str("name").to_string()).unwrap_or_default();
    if credentials::byot_ambiguous(&alias, &names) {
        return Err("BYOT-Headerliste ist mehrdeutig (derselbe Drahtname wie bei einem anderen Server) – bitte Namen anpassen".into());
    }
    let exists = crate::db::q1("SELECT server_id FROM mcpx_server_auth WHERE server_id=?", &[&server_id]).is_some();
    if exists {
        crate::db::ex(
            "UPDATE mcpx_server_auth SET mode=?, preset=?, oauth_scopes=?, byot_headers=?, updated_at=? WHERE server_id=?",
            &[&mode, &preset_v, &scopes, &byot_headers, &crate::db::now(), &server_id],
        );
        if clear_client {
            crate::db::ex(
                "UPDATE mcpx_server_auth SET oauth_client_id=NULL, oauth_client_secret_enc=NULL, issuer=NULL WHERE server_id=?",
                &[&server_id],
            );
        } else {
            if !client_id.trim().is_empty() {
                crate::db::ex("UPDATE mcpx_server_auth SET oauth_client_id=? WHERE server_id=?", &[&client_id, &server_id]);
            }
            if let Some(sec) = client_secret.filter(|s| !s.is_empty()) {
                crate::db::ex(
                    "UPDATE mcpx_server_auth SET oauth_client_secret_enc=? WHERE server_id=?",
                    &[&crate::security::encrypt(sec), &server_id],
                );
            }
        }
    } else if !clear_client {
        let secret_enc: Option<String> = client_secret.filter(|s| !s.is_empty()).map(crate::security::encrypt);
        crate::db::ex(
            "INSERT INTO mcpx_server_auth(server_id, mode, preset, oauth_scopes, oauth_client_id, oauth_client_secret_enc, byot_headers, updated_at) VALUES(?,?,?,?,?,?,?,?)",
            &[&server_id, &mode, &preset_v, &scopes, &client_id, &secret_enc, &byot_headers, &crate::db::now()],
        );
    }
    Ok(())
}
