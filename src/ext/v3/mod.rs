//! Enterprise v3-Erweiterungen (`src/ext/v3/`).
//!
//! 100 % abwärtskompatibel: klassische `sk-lr-...`-API-Keys und Fernet-verschlüsselte
//! Provider-Keys bleiben immer der Standard. Alle neuen Auth-, Policy-, FinOps-,
//! Guardrail- und Protokoll-Module sind additiv und opt-in.

pub mod a2a;
pub mod access_groups;
pub mod admin_auth;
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
pub mod declarative;
pub mod decisions;
pub mod guardrail_adapters;
pub mod edge_daemon;
pub mod edge_profile;
pub mod email_brand;
pub mod ephemeral;
pub mod ext_auth_guards;
pub mod ext_guardrails;
pub mod ext_output;
pub mod finops;
pub mod gemini_in;
pub mod grpc_a2a;
pub mod idp_jwt;
pub mod key_rotation;
pub mod ledger;
pub mod live_sessions;
pub mod loop_breaker;
pub mod mcp_next;
pub mod oauth_mint;
pub mod once;
pub mod output_guard;
pub mod passkeys;
pub mod payment_providers;
pub mod pg_cluster;
pub mod pii_vault;
pub mod prompts;
pub mod receipts;
pub mod residency;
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
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  is_public INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL,
  UNIQUE(user_id, slug)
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
  created_at REAL,
  min_severity TEXT NOT NULL DEFAULT '',
  link_url TEXT NOT NULL DEFAULT '',
  throttle_seconds INTEGER NOT NULL DEFAULT 0,
  repeat_seconds INTEGER NOT NULL DEFAULT 0,
  managed INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  url_enc TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS declarative_managed(
  kind TEXT NOT NULL,
  natkey TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY(kind, natkey)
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
  enabled INTEGER NOT NULL DEFAULT 1,
  geo TEXT NOT NULL DEFAULT 'global',
  zdr INTEGER NOT NULL DEFAULT 0,
  language TEXT NOT NULL DEFAULT 'de',
  config TEXT NOT NULL DEFAULT '{}',
  direction TEXT NOT NULL DEFAULT 'input',
  managed INTEGER NOT NULL DEFAULT 0,
  timeout_ms INTEGER NOT NULL DEFAULT 5000,
  threshold REAL,
  extra TEXT NOT NULL DEFAULT '{}',
  config_enc TEXT NOT NULL DEFAULT '',
  extra_enc TEXT NOT NULL DEFAULT '{}'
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
  updated_at REAL NOT NULL,
  sub_key_hash TEXT NOT NULL DEFAULT ''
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
CREATE TABLE IF NOT EXISTS project_spend(
  project_id INTEGER NOT NULL,
  month TEXT NOT NULL,
  spent REAL NOT NULL DEFAULT 0,
  PRIMARY KEY(project_id, month)
);
CREATE TABLE IF NOT EXISTS key_carry(
  key_id INTEGER PRIMARY KEY REFERENCES api_keys(id) ON DELETE CASCADE,
  period_start REAL NOT NULL,
  carry_cost REAL NOT NULL DEFAULT 0,
  carry_tokens INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS usage_archive_monthly(
  user_id INTEGER NOT NULL,
  key_id INTEGER NOT NULL,
  month TEXT NOT NULL,
  cost REAL NOT NULL DEFAULT 0,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  requests INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(user_id, key_id, month)
);
CREATE TABLE IF NOT EXISTS saml_seen_assertions(
  assertion_id TEXT PRIMARY KEY,
  expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS saml_pending_requests(
  request_id TEXT PRIMARY KEY,
  expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS model_budget_carry(
  key_id INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  model_slug TEXT NOT NULL,
  day_start REAL NOT NULL,
  carry_cost REAL NOT NULL DEFAULT 0,
  PRIMARY KEY(key_id, model_slug)
);
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("user_subscriptions", "period_days", "REAL NOT NULL DEFAULT 30"),
    ("external_guardrails", "geo", "TEXT NOT NULL DEFAULT 'global'"),
    ("external_guardrails", "zdr", "INTEGER NOT NULL DEFAULT 0"),
    ("external_guardrails", "language", "TEXT NOT NULL DEFAULT 'de'"), // bis v2.9.40 fest eingebaut
    ("external_guardrails", "config", "TEXT NOT NULL DEFAULT '{}'"),
    ("external_guardrails", "direction", "TEXT NOT NULL DEFAULT 'input'"),
    ("external_guardrails", "managed", "INTEGER NOT NULL DEFAULT 0"),
    ("external_guardrails", "timeout_ms", "INTEGER NOT NULL DEFAULT 5000"),
    ("external_guardrails", "threshold", "REAL"),
    ("external_guardrails", "extra", "TEXT NOT NULL DEFAULT '{}'"),
    ("alert_rules", "min_severity", "TEXT NOT NULL DEFAULT ''"),
    ("alert_rules", "link_url", "TEXT NOT NULL DEFAULT ''"),
    ("alert_rules", "throttle_seconds", "INTEGER NOT NULL DEFAULT 0"),
    ("alert_rules", "repeat_seconds", "INTEGER NOT NULL DEFAULT 0"),
    ("alert_rules", "managed", "INTEGER NOT NULL DEFAULT 0"),
    ("alert_rules", "name", "TEXT NOT NULL DEFAULT ''"),
    ("alert_rules", "url_enc", "TEXT NOT NULL DEFAULT ''"),
    ("external_guardrails", "config_enc", "TEXT NOT NULL DEFAULT ''"),
    ("external_guardrails", "extra_enc", "TEXT NOT NULL DEFAULT '{}'"),
    ("live_sessions", "sub_key_hash", "TEXT NOT NULL DEFAULT ''"),     // Sub-Key, der die Sitzung angelegt hat
];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/jwks.json", get(receipts::jwks_handler))
        .route("/admin/enterprise", get(admin_ui::page).post(admin_ui::save))
        .route("/admin/routing", get(route_controls::page).post(route_controls::save))
        .route("/v1/keys/ephemeral", post(ephemeral::create_handler))
        .route("/v1/keys/ephemeral/{id}", delete(ephemeral::revoke_handler))
        .route("/v1/simulate", post(simulate::simulate_handler))
        .route("/v1/decisions", post(decisions::decisions_handler))
        .route("/v1/search", post(search::search_handler))
        .route("/v1/live/sessions", post(live_sessions::create_session))
        .route("/v1/live/sessions/{id}", get(live_sessions::get_session).delete(live_sessions::close_session))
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
        .route("/api/v1/admin/export/cloud", post(cloud_export_handler))
        .route("/api/v1/admin/key-rotate", post(key_rotate_handler))
        .route("/api/v1/admin/email-preview", post(email_preview_handler))
        .route("/api/v1/admin/alerts/deliveries", get(admin_ui::alert_deliveries))
        .route("/api/v1/admin/shadow/results", get(admin_ui::shadow_results))
        .route("/api/v1/admin/enterprise/access-groups", get(admin_ui::list_access_groups).post(admin_ui::upsert_access_group))
        .route("/api/v1/admin/enterprise/access-groups/{*name}", delete(admin_ui::delete_access_group))
        .route("/api/v1/admin/enterprise/access-group-assignments", post(admin_ui::assign_access_group))
        .route("/api/v1/admin/enterprise/access-group-assignments/{target}", delete(admin_ui::unassign_access_group))
        .route("/api/v1/admin/enterprise/subscriptions", get(admin_ui::list_subscriptions).post(admin_ui::assign_subscription))
        .route("/api/v1/admin/enterprise/subscriptions/{user_id}", delete(admin_ui::delete_subscription))
        .route("/api/v1/admin/enterprise/team-keys", post(admin_ui::put_team_key_api))
        .route("/api/v1/admin/enterprise/team-keys/{team_id}/{*provider}", delete(admin_ui::delete_team_key_api))
        .route("/api/v1/admin/enterprise/alert-rules", post(admin_ui::create_alert_rule))
        .route("/api/v1/admin/enterprise/alert-rules/{id}/test", post(admin_ui::test_alert_rule))
        .route("/api/v1/admin/enterprise/alert-rules/{id}", delete(admin_ui::delete_alert_rule))
        .route("/api/v1/admin/enterprise/shadow-rules", post(admin_ui::create_shadow_rule))
        .route("/api/v1/admin/enterprise/shadow-rules/{id}", delete(admin_ui::delete_shadow_rule))
        .route("/api/v1/admin/enterprise/cel-rules", post(admin_ui::create_cel_rule))
        .route("/api/v1/admin/enterprise/cel-rules/{id}", delete(admin_ui::delete_cel_rule))
        .route("/api/v1/admin/enterprise/tag-budgets", post(admin_ui::upsert_tag_budget))
        .route("/api/v1/admin/enterprise/tag-budgets/{tag}", delete(admin_ui::delete_tag_budget))
        .route("/api/v1/admin/enterprise/model-budgets", post(admin_ui::upsert_model_budget))
        .route("/api/v1/admin/enterprise/model-budgets/{key_id}/{*model_slug}", delete(admin_ui::delete_model_budget))
        .route("/api/v1/admin/enterprise/boosts", post(admin_ui::create_boost))
        .route("/api/v1/admin/enterprise/boosts/{id}", delete(admin_ui::delete_boost))
        .route("/api/v1/admin/enterprise/user-groups", post(admin_ui::upsert_user_group))
        .route("/api/v1/admin/enterprise/user-groups/{*name}", delete(admin_ui::delete_user_group))
        .route("/api/v1/admin/enterprise/external-guardrails", post(admin_ui::create_ext_guardrail))
        .route("/api/v1/admin/enterprise/external-guardrails/{id}", delete(admin_ui::delete_ext_guardrail))
        .route("/api/v1/admin/enterprise/external-guardrails/{id}/test", post(admin_ui::test_ext_guardrail))
        .route("/api/v1/admin/enterprise/a2a-agents", post(admin_ui::create_a2a_agent))
        .route("/api/v1/admin/enterprise/a2a-agents/{id}", delete(admin_ui::delete_a2a_agent))
        .route("/api/v1/admin/enterprise/a2a-grants", post(admin_ui::create_a2a_grant))
        .route("/api/v1/admin/enterprise/a2a-grants/{agent_id}/{key_id}", delete(admin_ui::delete_a2a_grant))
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
        .route("/settings/account/passkeys", get(passkeys::list_handler))
        .route("/settings/account/passkeys/challenge", post(passkeys::register_challenge_handler))
        .route("/settings/account/passkeys/register", post(passkeys::register_handler))
        .route("/settings/account/passkeys/{cred_id}", delete(passkeys::delete_handler))
        .route("/auth/saml/login", get(saml::login_handler))
        .route("/auth/saml/acs", post(saml::acs_handler))
        .route("/auth/saml/metadata", get(saml::metadata_handler))
        .route("/auth/saml/slo", post(saml::slo_handler))
}

/// Request-übergreifender v3-Abrechnungskontext (wandert per `endpoints::scope`/`bind` auch in
/// `spawn_blocking`, `Guard::drop`, WebSockets & alle Nicht-Chat-Endpunkte!).
#[derive(Clone, Default)]
pub struct ReqCtx {
    pub ephemeral_key_hash: Option<String>,
    pub tags: Vec<String>,
    pub project_id: i64,
    budget: BudgetHolds,
}

/// Budget-Reservierungen des laufenden Requests. Sie gehören genau einem Kontext: Eine Kopie von `ReqCtx`
/// (WebSocket-Übergabe, Schnappschuss) übernimmt sie bewusst nicht, sonst blieben sie doppelt oder zu lange stehen.
#[derive(Default)]
pub struct BudgetHolds(Vec<ledger::Hold>);

impl BudgetHolds {
    pub fn of(h: ledger::Hold) -> Self {
        BudgetHolds(vec![h])
    }
}

impl Clone for BudgetHolds {
    fn clone(&self) -> Self {
        BudgetHolds::default()
    }
}

pub type Ctx = std::sync::Arc<parking_lot::Mutex<ReqCtx>>;

tokio::task_local! {
    static V3_CTX: Ctx;
}

/// Führt einen Future mit eigenem v3-Request-Kontext aus (in `endpoints::scope`).
pub async fn scope_ctx<F: std::future::Future>(f: F) -> F::Output {
    scope_with(Ctx::default(), f).await
}

/// Wie `scope_ctx`, mit vorgegebenem Kontext (der Antwort-Body braucht denselben noch nach dem Handler).
pub async fn scope_with<F: std::future::Future>(ctx: Ctx, f: F) -> F::Output {
    V3_CTX.scope(ctx, f).await
}

/// Synchroner v3-Request-Kontext (in `endpoints::sync_scope`).
pub fn sync_scope_ctx<R>(f: impl FnOnce() -> R) -> R {
    V3_CTX.sync_scope(Ctx::default(), f)
}

/// Zentrale v3-Policy-Kette für Nicht-Chat-Endpunkte (`/v1/responses`, WS, `/v1/batches`):
/// prüft `required_params`, `loop_breaker`, `project_spend`, `tag_budgets`, `model_budgets` und `cel_rules`.
pub fn enforce_request_policies(
    user: &crate::db::Row,
    key: &crate::db::Row,
    headers: &axum::http::HeaderMap,
    body: &serde_json::Value,
    model_slug: &str,
    est_cost: f64,
) -> Result<(), (u16, String)> {
    enforce_request_policies_opts(user, key, headers, body, model_slug, est_cost, true, None)
}

/// Projekt-Zugriff, Budgets und CEL-Regeln für die Medien-API (Bild, Audio, Rerank, Video). `required_params` und der
/// Loop-Breaker bleiben außen vor: Multipart-Uploads kennen kein `metadata`, und gleiche Prompts sind bei Bildern normal.
pub fn enforce_media_policies(
    user: &crate::db::Row,
    key: &crate::db::Row,
    headers: &axum::http::HeaderMap,
    body: &serde_json::Value,
    model_slug: &str,
    est_cost: f64,
) -> Result<(), (u16, String)> {
    use crate::db::RowExt;
    let uid = user.i64("id");
    let is_admin = !ephemeral::is_ephemeral_key_row(key) && user.str("role") == "admin";
    let project_ref = headers.get("x-lr-project").and_then(|v| v.to_str().ok()).unwrap_or("");
    let project = finops::check_project_access(uid, is_admin, project_ref, model_slug)?.unwrap_or(0);
    let tags = finops::extract_tags(headers, body);
    set_tags_and_project(&tags, project);
    hold_budgets(finops::reserve_budgets(uid, key.i64("id"), model_slug, &tags, project, finops::Est { cost: est_cost, capped: true }, crate::db::now())?);
    // Nur Text zählt als Prompt, nicht die Base64-Daten von Bildern und Audio.
    let chars = ["prompt", "input", "query"].iter().filter_map(|k| body.get(k)?.as_str()).map(|s| s.chars().count()).sum();
    check_cel_rules(user, key, headers, model_slug, &tags, est_cost, chars)
}

/// Erweiterte Variante (z. B. für Batches: `loop_breaker` nur 1× pro Batch zählen und echte Item-`prompt_chars` übergeben).
#[allow(clippy::too_many_arguments)]
pub fn enforce_request_policies_opts(
    user: &crate::db::Row,
    key: &crate::db::Row,
    headers: &axum::http::HeaderMap,
    body: &serde_json::Value,
    model_slug: &str,
    est_cost: f64,
    count_loop: bool,
    prompt_chars_override: Option<usize>,
) -> Result<(), (u16, String)> {
    use crate::db::RowExt;
    let now = crate::db::now();
    if let Err(msg) = finops::check_required_params(headers, body) {
        return Err((400, msg));
    }
    if count_loop {
        let lb_pol = loop_breaker::Policy::from_settings();
        if lb_pol.enabled {
            let fp = loop_breaker::request_fingerprint(body);
            if let Err(code) = loop_breaker::check_before(key.i64("id"), &fp, est_cost, &lb_pol, now) {
                return Err((429, code.to_string()));
            }
        }
    }
    let proj_ref = headers.get("x-lr-project").and_then(|v| v.to_str().ok()).unwrap_or("");
    let proj_id = finops::check_project_access(
        user.i64("id"),
        !ephemeral::is_ephemeral_key_row(key) && user.str("role") == "admin",
        proj_ref,
        model_slug,
    )?
    .unwrap_or(0);
    let req_tags = finops::extract_tags(headers, body);
    set_tags_and_project(&req_tags, proj_id);
    if count_loop {
        release_budgets(); // neuer Request bzw. neuer Turn; weitere Modelle eines Batches kommen dazu
    }
    // Batches (`prompt_chars_override`) schätzen viele Requests auf einmal – die Summe muss immer hineinpassen.
    let est = finops::Est { cost: est_cost, capped: prompt_chars_override.is_some() || crate::core::limits::caps_output(body) };
    hold_budgets(finops::reserve_budgets(user.i64("id"), key.i64("id"), model_slug, &req_tags, proj_id, est, now)?);
    let pchars = prompt_chars_override.unwrap_or_else(|| body.to_string().len());
    check_cel_rules(user, key, headers, model_slug, &req_tags, est_cost, pchars)
}

/// Wertet alle aktiven CEL-Regeln in Prioritätsreihenfolge aus (gemeinsam für Chat, Responses und Batches):
/// - `block`/`deny`: Treffer → 403. Eine fehlerhafte Regel blockiert ebenfalls (fail-closed), nie mit 500.
/// - `allow`: Treffer beendet die Prüfung, nachfolgende Regeln gelten für diesen Request nicht.
/// - `log`: Treffer landet in `guardrail_events` (ohne Inhalte), der Request läuft weiter.
pub fn check_cel_rules(
    user: &crate::db::Row,
    key: &crate::db::Row,
    headers: &axum::http::HeaderMap,
    model_slug: &str,
    tags: &[String],
    est_cost: f64,
    prompt_chars: usize,
) -> Result<(), (u16, String)> {
    use crate::db::RowExt;
    let rules = crate::db::q("SELECT name, expr, action FROM cel_rules WHERE enabled=1 ORDER BY priority ASC, id ASC", &[]);
    if rules.is_empty() {
        return Ok(());
    }
    let host = crate::proxy::prepare::request_host_of(headers);
    let wish = crate::proxy::prepare::geo_wish_of(headers);
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish.as_deref(), &host);
    let geo = duties.policy();
    let ctx = cel::RequestVars {
        model: model_slug,
        user_id: user.i64("id"),
        key_id: key.i64("id"),
        est_cost,
        role: user.str("role"),
        geo: &geo,
        tag: tags.first().map(String::as_str).unwrap_or(""),
        prompt_chars,
    }
    .ctx();
    for r in rules {
        let (name, act) = (r.str("name"), r.str("action"));
        let blocking = matches!(act, "block" | "deny");
        match cel::eval_bool(r.str("expr"), &ctx) {
            Ok(false) => {}
            Ok(true) if blocking => return Err((403, format!("Request durch CEL-Regel '{name}' blockiert"))),
            Ok(true) if act == "allow" => return Ok(()),
            Ok(true) => crate::ext::gw_guard::store::log_event(Some(user.i64("id")), Some(key.i64("id")), "cel", "log", name),
            Err(e) => {
                tracing::warn!("CEL-Regel '{name}' ist fehlerhaft: {e}");
                if blocking {
                    return Err((403, format!("CEL-Regel '{name}' ist fehlerhaft und blockiert den Request: {e}")));
                }
            }
        }
    }
    Ok(())
}

/// Liefert das aktuelle `Arc<Mutex<ReqCtx>>` zum Binden an `spawn_blocking`.
pub fn current_ctx_arc() -> Option<Ctx> {
    V3_CTX.try_with(Clone::clone).ok()
}

/// Kontext für Buchungen außerhalb eines Requests (Batch-Worker).
pub fn ctx_of(tags: Vec<String>, project_id: i64) -> Ctx {
    Ctx::new(parking_lot::Mutex::new(ReqCtx { tags, project_id, ..Default::default() }))
}

/// Führt eine Closure im gebundenen v3-Request-Kontext aus.
pub fn run_with_ctx<R>(ctx: Option<Ctx>, f: impl FnOnce() -> R) -> R {
    match ctx {
        Some(c) => V3_CTX.sync_scope(c, f),
        None => f(),
    }
}

/// Setzt den Ephemeral-Key-Hash für den laufenden Request (aus `core::gate::gate()`).
pub fn set_ephemeral_key(key_hash: &str) {
    if !key_hash.is_empty()
        && let Some(c) = current_ctx_arc()
    {
        c.lock().ephemeral_key_hash = Some(key_hash.to_string());
    }
}

/// Hängt eine Budget-Reservierung an den laufenden Request. Sie endet mit der Buchung (`on_usage`), spätestens mit dem
/// Request selbst – bei Streams also erst mit dem letzten Byte oder dem Abbruch.
pub fn hold_budgets(h: ledger::Hold) {
    if let Some(c) = current_ctx_arc() {
        c.lock().budget.0.push(h);
    }
}

/// Reservierungen des laufenden Requests vorzeitig freigeben (neuer Versuch, Kaskade).
pub fn release_budgets() {
    drop(take_budgets());
}

/// Reservierungen aus dem Kontext herausnehmen – sie gelten, solange der Rückgabewert lebt.
pub fn take_budgets() -> BudgetHolds {
    current_ctx_arc().map(|c| std::mem::take(&mut c.lock().budget)).unwrap_or_default()
}

/// Setzt Tags & autorisierte `project_id` für den laufenden Request (aus `proxy/handle.rs`).
pub fn set_tags_and_project(tags: &[String], project_id: i64) {
    if let Some(c) = current_ctx_arc() {
        let mut g = c.lock();
        g.tags = tags.to_vec();
        g.project_id = project_id;
    }
}

/// Anbieter der Web-Suche. Am Key, in Access Groups und Regeln heißt die Suche `search/{anbieter}`.
pub const SEARCH_PROVIDERS: [&str; 5] = ["tavily", "brave", "exa", "perplexity", "firecrawl"];

/// Dienste, die am Key wie ein Modell freigegeben werden.
pub fn is_service(name: &str) -> bool {
    name == "sandbox/wasm" || name.strip_prefix("search/").is_some_and(|p| SEARCH_PROVIDERS.contains(&p))
}

/// Davon gerade eingeschaltet, für die Auswahl am Key.
pub fn active_services() -> Vec<String> {
    let search = Some(format!("search/{}", crate::db::get_setting("search_provider"))).filter(|s| is_service(s));
    let wasm = (crate::db::get_setting("wasm_sandbox_on") == "1").then(|| "sandbox/wasm".to_string());
    search.into_iter().chain(wasm).collect()
}

/// Zentrale Usage-Verdrahtung für v3 (Spend-Velocity-Loop-Breaker, Channel-Health,
/// Ephemeral-Sub-Key-Kosten, Tag-Budgets & Projekt-Budgets) — greift synchron für
/// **alle** Endpunkte (Chat, Streams inkl. Disconnect, Responses, Images, Audio, Videos, Containers, Realtime).
pub fn on_usage(kw: &serde_json::Value) {
    let now = crate::db::now();
    if let Some(rid) = kw.get("route_id").and_then(serde_json::Value::as_i64) && rid > 0 {
        let st = kw.get("status").and_then(serde_json::Value::as_i64).unwrap_or(200);
        let ttft = kw.get("ttft_ms").and_then(serde_json::Value::as_f64);
        if channel_health::record(rid, st < 500, 3, 60.0, now) {
            pg_cluster::broadcast_event("route_down", &rid.to_string()); // andere Knoten müssen nicht selbst dreimal scheitern
        }
        channel_tools::record_route_stat(rid, st < 500, ttft);
        // Adaptive Verteilung lernen (aus = nur Zähler, kein Gewicht); TTFT/Durchsatz aus usage.
        let tps = kw.get("tps").and_then(serde_json::Value::as_f64);
        // TTFT fehlt bei Nicht-Streams: Gesamtlatenz ist dort die Antwortzeit.
        let ttft_eff = ttft.or_else(|| kw.get("latency_ms").and_then(serde_json::Value::as_f64));
        crate::core::adaptive::record_route(rid, st < 500, st as u16, ttft_eff, tps);
    }
    let cost = kw.get("cost").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
    if !cost.is_finite() || cost <= 0.0 {
        // Kostenloser Erfolg: fertig. Ein gescheiterter Versuch bucht ebenfalls 0 $, danach läuft der Request aber auf der
        // nächsten Route weiter – seine Reservierung muss stehen bleiben.
        if kw.get("status").and_then(serde_json::Value::as_i64).unwrap_or(200) < 400 {
            release_budgets();
        }
        return;
    }
    if let Some(uid) = kw.get("user_id").and_then(serde_json::Value::as_i64) && uid > 0 {
        crate::db::ex(
            "UPDATE user_subscriptions SET used_usd = used_usd + ?, updated_at = ? WHERE user_id = ?",
            &[&cost, &now, &uid],
        );
    }
    if let Some(kid) = kw.get("key_id").and_then(serde_json::Value::as_i64) {
        loop_breaker::record_spend(kid, cost, now);
    }
    let ctx_snap = current_ctx_arc().map(|c| c.lock().clone()).unwrap_or_default();
    if let Some(kh) = kw.get("key_hash").and_then(serde_json::Value::as_str).or(ctx_snap.ephemeral_key_hash.as_deref())
        && !kh.is_empty()
    {
        ephemeral::record_cost(kh, cost);
    }
    let tags_vec: Vec<String> = kw
        .get("tags")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().filter_map(serde_json::Value::as_str).map(str::to_string).collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or(ctx_snap.tags);
    if !tags_vec.is_empty() {
        finops::record_tag_spend(&tags_vec, cost, now);
    }
    let pid = kw.get("project_id").and_then(serde_json::Value::as_i64).unwrap_or(ctx_snap.project_id);
    if pid > 0 {
        finops::record_project_spend(pid, cost);
    }
    // Erst jetzt freigeben: Die Kosten stehen bereits in allen Budget-Tabellen (siehe `ledger`).
    release_budgets();
}

/// Background-Start für v3: täglicher `retention::prune_old`-Scheduler + optionaler `pg_cluster`-Heartbeat.
pub async fn startup(_state: crate::state::AppState) {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            iv.tick().await;
            let now = crate::db::now();
            let _ = retention::prune_old(now);
            let _ = subscriptions_api::reset_due(now);
            let _ = live_sessions::prune_stale_sessions(now);
        }
    });
    if let Ok(pg_url) = std::env::var("LR_PG_URL")
        && !pg_url.trim().is_empty()
    {
        let node_id = std::env::var("HOSTNAME").ok().filter(|h| !h.trim().is_empty()).unwrap_or_else(|| format!("node-{}", crate::security::token_hex(6)));
        pg_cluster::start(pg_url, node_id);
    }
}

/// POST /api/v1/admin/export/cloud — exportiert Usage-JSONL nach S3/R2/MinIO, Azure Blob oder GCS.
async fn cloud_export_handler(admin_auth::AdminJson(_, v): admin_auth::AdminJson) -> axum::response::Response {
    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::{Value, json};
    let payload = v.get("payload").and_then(Value::as_str).unwrap_or("").as_bytes();
    let target = v.get("target").and_then(Value::as_str).unwrap_or("");
    let res = match target {
        "s3" => {
            cloud_export::upload_s3(
                v.get("url").and_then(Value::as_str).unwrap_or(""),
                v.get("region").and_then(Value::as_str).unwrap_or("eu-central-1"),
                v.get("access_key").and_then(Value::as_str).unwrap_or(""),
                v.get("secret_key").and_then(Value::as_str).unwrap_or(""),
                payload,
            ).await
        }
        "azure" => cloud_export::upload_azure_blob(v.get("sas_url").and_then(Value::as_str).unwrap_or(""), payload).await,
        "gcs" => {
            cloud_export::upload_gcs(
                v.get("bucket").and_then(Value::as_str).unwrap_or(""),
                v.get("object").and_then(Value::as_str).unwrap_or("usage.jsonl"),
                v.get("bearer_token").and_then(Value::as_str).unwrap_or(""),
                payload,
            ).await
        }
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "target muss s3, azure oder gcs sein"}}))).into_response(),
    };
    match res {
        Ok(code) => (StatusCode::OK, Json(json!({"ok": true, "status": code}))).into_response(),
        Err(m) => (StatusCode::BAD_GATEWAY, Json(json!({"ok": false, "error": {"message": m}}))).into_response(),
    }
}

/// POST /api/v1/admin/key-rotate — rotiert einen API-Key atomar via `mgmt_auth` + `check_key_create` (niemals Ephemeral Keys!).
async fn key_rotate_handler(req: axum::extract::Request) -> axum::response::Response {
    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::{Value, json};
    use crate::db::RowExt;
    let (parts, body) = req.into_parts();
    // Management-Keys sind genau dafür da; sonst gilt derselbe Zugang wie für alle Admin-APIs (Session + CSRF oder Key).
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let user = match crate::ext::api_extra::keys::mgmt_auth(&rq) {
        Ok((k, _)) if ephemeral::is_ephemeral_key_row(&k) => return admin_auth::deny(StatusCode::FORBIDDEN, "Ephemeral Keys dürfen keine Keys rotieren"),
        Ok((_, u)) => u,
        Err(not_mgmt) => match admin_auth::check(&parts) {
            Ok(u) => u,
            // Bei Keys sagt die Management-Meldung, was fehlt; ohne Key gilt die der Admin-API.
            Err(r) => return if crate::proxy::util::raw_key(&rq).is_empty() { r } else { not_mgmt },
        },
    };
    if user.str("role") != "admin"
        && let Err(msg) = crate::core::geo::check_key_create(&user)
    {
        return admin_auth::deny(StatusCode::FORBIDDEN, &msg);
    }
    let Ok(raw) = axum::body::to_bytes(body, 16 * 1024).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response();
    };
    let key_id = v.get("key_id").and_then(Value::as_i64).unwrap_or(0);
    let grace = v.get("grace_seconds").and_then(Value::as_f64).unwrap_or(3600.0);
    match key_rotation::rotate_key(key_id, user.i64("id"), grace) {
        Ok(r) => (StatusCode::OK, [("cache-control", "no-store")], Json(json!({"new_key_id": r.new_key_id, "new_key": r.new_key_raw, "grace_until": r.grace_until}))).into_response(),
        Err(m) => (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": m}}))).into_response(),
    }
}

/// POST /api/v1/admin/email-preview — rendert gebrandete, HTML-escaped E-Mail-Vorschau.
async fn email_preview_handler(admin_auth::AdminJson(_, v): admin_auth::AdminJson) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::Value;
    let subj = email_brand::sanitize_header(v.get("subject").and_then(Value::as_str).unwrap_or("Test"));
    let body_t = v.get("body").and_then(Value::as_str).unwrap_or("");
    let color = v.get("color").and_then(Value::as_str).unwrap_or("#2563eb");
    let html = email_brand::render_html(&subj, body_t, color);
    // E-Mails brauchen Inline-Styles. Nur dieses Dokument darf sie, dafür abgeschottet: keine Skripte, Formulare oder Ladevorgänge.
    let csp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox";
    let headers = [("content-type", "text/html; charset=utf-8"), ("content-security-policy", csp), ("x-frame-options", "SAMEORIGIN")];
    (StatusCode::OK, headers, html).into_response()
}
