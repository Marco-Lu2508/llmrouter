//! Enterprise v3-Erweiterungen (`src/ext/v3/`).
//!
//! 100 % abwärtskompatibel: klassische `sk-lr-...`-API-Keys und Fernet-verschlüsselte
//! Provider-Keys bleiben immer der Standard. Alle neuen Auth-, Policy-, FinOps-,
//! Guardrail- und Protokoll-Module sind additiv und opt-in.

pub mod a2a;
pub mod access_groups;
pub mod admin_ui;
pub mod ai_hub;
pub mod alerts;
pub mod audit_chain;
pub mod byok_teams;
pub mod canary;
pub mod cascade;
pub mod cel;
pub mod channel_health;
pub mod channel_tools;
pub mod cli_skill;
pub mod cloud_export;
pub mod cluster;
pub mod dashboard_ai;
pub mod decisions;
pub mod edge_daemon;
pub mod edge_profile;
pub mod email_brand;
pub mod ephemeral;
pub mod ext_auth_guards;
pub mod ext_guardrails;
pub mod finops;
pub mod gemini_in;
pub mod grpc_a2a;
pub mod i18n_ext;
pub mod idp_jwt;
pub mod key_rotation;
pub mod live_sessions;
pub mod loop_breaker;
pub mod mcp_next;
pub mod oauth_mint;
pub mod output_guard;
pub mod passkeys;
pub mod payment_providers;
pub mod pg_cluster;
pub mod pii_vault;
pub mod prompts;
pub mod receipts;
pub mod retention;
pub mod route_controls;
pub mod saml;
pub mod search;
pub mod secrets;
pub mod shadow;
pub mod simulate;
pub mod sla;
pub mod subscriptions;
pub mod subscriptions_api;
pub mod wasm_sandbox;

use axum::Router;
use axum::routing::{delete, get, post};

use crate::state::AppState;

pub const ADMIN_LINKS: &[(&str, &str, &str)] = &[("Enterprise", "/admin/enterprise", "shield")];

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS audit_chain(
  audit_id INTEGER PRIMARY KEY,
  prev_hash TEXT NOT NULL,
  row_hash TEXT NOT NULL,
  ts_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_receipts(
  req_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  kid TEXT NOT NULL,
  jws TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_receipts_user ON usage_receipts(user_id, created_at);
CREATE TABLE IF NOT EXISTS ephemeral_keys(
  id INTEGER PRIMARY KEY,
  parent_key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_hash TEXT UNIQUE NOT NULL,
  prefix TEXT NOT NULL,
  max_requests INTEGER NOT NULL,
  used_requests INTEGER NOT NULL DEFAULT 0,
  max_cost REAL NOT NULL,
  used_cost REAL NOT NULL DEFAULT 0,
  allowed_models TEXT NOT NULL DEFAULT '',
  required_geo TEXT NOT NULL DEFAULT '',
  allowed_mcp_tools TEXT NOT NULL DEFAULT '[]',
  ip_allowlist TEXT NOT NULL DEFAULT '',
  expires_at REAL NOT NULL,
  revoked_at REAL,
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eph_parent ON ephemeral_keys(parent_key_id, expires_at);
CREATE TABLE IF NOT EXISTS cel_rules(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  expr TEXT NOT NULL,
  action TEXT NOT NULL,
  action_value TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 100,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS prompts(
  id INTEGER PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  is_public INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS prompt_versions(
  id INTEGER PRIMARY KEY,
  prompt_id INTEGER NOT NULL REFERENCES prompts(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  template TEXT NOT NULL,
  is_prod INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER,
  created_at REAL NOT NULL,
  UNIQUE(prompt_id, version)
);
CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY,
  team_id INTEGER,
  owner_user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  budget_monthly REAL,
  allowed_models TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tag_budgets(
  tag TEXT PRIMARY KEY,
  max_daily_cost REAL NOT NULL DEFAULT 0,
  spent_today REAL NOT NULL DEFAULT 0,
  day_ts REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS model_budgets(
  key_id INTEGER NOT NULL,
  model_slug TEXT NOT NULL,
  max_daily_cost REAL NOT NULL DEFAULT 0,
  PRIMARY KEY(key_id, model_slug)
);
CREATE TABLE IF NOT EXISTS temp_budget_boosts(
  id INTEGER PRIMARY KEY,
  scope TEXT NOT NULL,
  extra_cost REAL NOT NULL,
  expires_at REAL NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tbb_scope ON temp_budget_boosts(scope, expires_at);
CREATE TABLE IF NOT EXISTS user_groups(
  name TEXT PRIMARY KEY,
  ratio REAL NOT NULL DEFAULT 1.0,
  description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS a2a_agents(
  id INTEGER PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  endpoint_url TEXT NOT NULL,
  auth_header_enc TEXT NOT NULL DEFAULT '',
  card_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS a2a_grants(
  agent_id INTEGER NOT NULL REFERENCES a2a_agents(id) ON DELETE CASCADE,
  key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  PRIMARY KEY(agent_id, key_id)
);
CREATE TABLE IF NOT EXISTS a2a_logs(
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  agent_id INTEGER,
  user_id INTEGER,
  key_id INTEGER,
  status INTEGER,
  ms INTEGER
);
CREATE TABLE IF NOT EXISTS alert_rules(
  id INTEGER PRIMARY KEY,
  channel TEXT NOT NULL,
  url TEXT NOT NULL,
  secret_enc TEXT NOT NULL DEFAULT '',
  event_filter TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS key_rotations(
  id INTEGER PRIMARY KEY,
  old_key_id INTEGER NOT NULL,
  new_key_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  grace_until REAL NOT NULL,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_tool_logs(
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  user_id INTEGER,
  key_id INTEGER,
  server TEXT NOT NULL,
  tool TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  status INTEGER,
  ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_mcp_tool_logs_ts ON mcp_tool_logs(ts);
CREATE TABLE IF NOT EXISTS payment_events(
  event_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  amount_usd REAL NOT NULL,
  provider TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS shadow_rules(
  id INTEGER PRIMARY KEY,
  source_model TEXT NOT NULL,
  target_model TEXT NOT NULL,
  target_geo TEXT NOT NULL DEFAULT '',
  sample_pct REAL NOT NULL DEFAULT 0,
  max_daily_cost REAL NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS shadow_results(
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  primary_model TEXT NOT NULL,
  shadow_model TEXT NOT NULL,
  primary_ms INTEGER,
  shadow_ms INTEGER,
  primary_cost REAL,
  shadow_cost REAL,
  shadow_status INTEGER
);
CREATE TABLE IF NOT EXISTS external_guardrails(
  id INTEGER PRIMARY KEY,
  user_id INTEGER,
  engine TEXT NOT NULL,
  url TEXT NOT NULL,
  secret_enc TEXT NOT NULL DEFAULT '',
  on_error TEXT NOT NULL DEFAULT 'block',
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS team_provider_keys(
  team_id INTEGER NOT NULL,
  provider TEXT NOT NULL,
  key_enc TEXT NOT NULL,
  updated_at REAL NOT NULL,
  PRIMARY KEY(team_id, provider)
);
CREATE TABLE IF NOT EXISTS access_groups(
  name TEXT PRIMARY KEY,
  models_json TEXT NOT NULL DEFAULT '[]',
  mcp_json TEXT NOT NULL DEFAULT '[]',
  agents_json TEXT NOT NULL DEFAULT '[]',
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS live_sessions(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  key_id INTEGER,
  model TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'active',
  window_seconds INTEGER NOT NULL DEFAULT 30,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS user_subscriptions(
  user_id INTEGER PRIMARY KEY,
  plan_name TEXT NOT NULL,
  quota_usd REAL NOT NULL DEFAULT 0,
  used_usd REAL NOT NULL DEFAULT 0,
  reset_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS user_passkeys(
  credential_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rp_id TEXT NOT NULL,
  alg INTEGER NOT NULL,
  public_key_b64 TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL
);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/jwks.json", get(receipts::jwks_handler))
        .route("/admin/enterprise", get(admin_ui::page).post(admin_ui::save))
        .route("/v1/keys/ephemeral", post(ephemeral::create_handler))
        .route("/v1/keys/ephemeral/{id}", delete(ephemeral::revoke_handler))
        .route("/v1/simulate", post(simulate::simulate_handler))
        .route("/v1/decisions", post(decisions::decisions_handler))
        .route("/v1/search", post(search::search_handler))
        .route("/v1/live/sessions", post(live_sessions::create_session))
        .route("/v1/live/sessions/{id}", get(live_sessions::get_session))
        .route("/v1beta/models/{*model_action}", post(gemini_in::handle_gemini))
        .route("/api/v1/prompts", get(prompts::list_handler).post(prompts::upsert_handler))
        .route("/api/v1/prompts/{slug}/rollback", post(prompts::rollback_handler))
        .route("/api/v1/projects", get(finops::list_projects).post(finops::create_project))
        .route("/api/v1/reports/spend", get(finops::spend_report))
        .route("/api/v1/hub", get(ai_hub::hub_handler))
        .route("/api/agents", get(a2a::list_agents).post(a2a::register_agent))
        .route("/a2a/{slug}/rpc", post(a2a::rpc_proxy))
        .route("/a2a.v1.AgentService/{method}", post(grpc_a2a::handle_grpc))
        .route("/api/v1/sandbox/wasm", post(wasm_sandbox::run_wasm_handler))
        .route("/api/v1/admin/export/usage", get(retention::export_usage_jsonl))
        .route("/api/v1/admin/assistant", post(dashboard_ai::assistant_handler))
        .route("/api/v1/edge/profile", get(edge_profile::profile_handler))
        .route("/api/v1/cli/manifest", get(cli_skill::manifest_handler))
        .route("/api/v1/webhooks/payment", post(subscriptions::payment_webhook))
        .route("/api/v1/webhooks/stripe", post(payment_providers::stripe_webhook))
        .route("/api/v1/webhooks/paypal", post(payment_providers::paypal_webhook))
        .route("/api/v1/webhooks/sepa", post(payment_providers::sepa_webhook))
        .route("/internal/cluster/sync", post(cluster::sync_handler))
        .route("/auth/passkey/challenge", post(passkeys::challenge_handler))
        .route("/auth/passkey/verify", post(passkeys::verify_handler))
        .route("/auth/saml/acs", post(ext_auth_guards::saml_unavailable))
}

/// Zentrale Usage-Verdrahtung für v3 (Spend-Velocity-Loop-Breaker & Ephemeral-Sub-Key-Kosten).
pub fn on_usage(kw: &serde_json::Value) {
    let cost = kw.get("cost").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
    if !cost.is_finite() || cost <= 0.0 {
        return;
    }
    if let Some(kid) = kw.get("key_id").and_then(serde_json::Value::as_i64) {
        loop_breaker::record_spend(kid, cost, crate::db::now());
    }
    if let Some(kh) = kw.get("key_hash").and_then(serde_json::Value::as_str) {
        ephemeral::record_cost(kh, cost);
    }
}
