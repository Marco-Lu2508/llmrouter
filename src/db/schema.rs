//! Schema + Migrationen – wörtlich aus app/db.py (generiert, nicht von Hand ändern).

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS providers(
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  label TEXT,
  type TEXT NOT NULL DEFAULT 'openai',             -- openai | anthropic
  base_url TEXT NOT NULL,
  api_key_enc TEXT,
  key_hint TEXT,
  extra_headers TEXT NOT NULL DEFAULT '{}',
  token_field TEXT NOT NULL DEFAULT 'max_tokens',   -- max_tokens | max_completion_tokens
  stream_usage INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS models(
  id INTEGER PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,                        -- z. B. anthropic/claude-sonnet-4.5
  name TEXT,
  author TEXT,
  description TEXT,
  aliases TEXT,                                     -- kommagetrennt, z. B. claude-sonnet-4-5-20250929
  input_modalities TEXT NOT NULL DEFAULT 'text',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at REAL
);
CREATE TABLE IF NOT EXISTS routes(
  id INTEGER PRIMARY KEY,
  model_id INTEGER NOT NULL REFERENCES models(id) ON DELETE CASCADE,
  provider_id INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  upstream_model TEXT NOT NULL,
  price_in REAL NOT NULL DEFAULT 0,                 -- pro 1 Mio. Tokens
  price_out REAL NOT NULL DEFAULT 0,
  context_length INTEGER,
  max_output INTEGER,
  priority INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  UNIQUE(model_id, provider_id, upstream_model)
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  email TEXT UNIQUE NOT NULL COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  name TEXT,
  role TEXT NOT NULL DEFAULT 'user',                -- admin | user
  active INTEGER NOT NULL DEFAULT 1,
  exempt INTEGER NOT NULL DEFAULT 0,
  monthly_fee REAL NOT NULL DEFAULT 0,
  monthly_token_limit INTEGER,
  monthly_cost_limit REAL,
  allowed_models TEXT,
  note TEXT,
  created_at REAL,
  last_login_at REAL
);
CREATE TABLE IF NOT EXISTS api_keys(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT,
  prefix TEXT,
  key_hash TEXT UNIQUE NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at REAL,
  last_used_at REAL
);
CREATE TABLE IF NOT EXISTS payments(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  month TEXT NOT NULL,
  amount REAL,
  note TEXT,
  created_at REAL,
  UNIQUE(user_id, month)
);
CREATE TABLE IF NOT EXISTS usage(
  id INTEGER PRIMARY KEY,
  gen_id TEXT,
  ts REAL NOT NULL,
  month TEXT NOT NULL,
  user_id INTEGER,
  key_id INTEGER,
  model TEXT,
  route_id INTEGER,
  provider TEXT,
  upstream_model TEXT,
  api_format TEXT,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  cost REAL NOT NULL DEFAULT 0,
  status INTEGER,
  latency_ms INTEGER,
  ttft_ms INTEGER,
  gen_ms INTEGER,
  tps REAL,
  stream INTEGER NOT NULL DEFAULT 0,
  finish_reason TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS idx_usage_user_month ON usage(user_id, month);
CREATE INDEX IF NOT EXISTS idx_usage_ts ON usage(ts);
CREATE INDEX IF NOT EXISTS idx_usage_route_ts ON usage(route_id, ts);
CREATE INDEX IF NOT EXISTS idx_usage_model_ts ON usage(model, ts);
CREATE INDEX IF NOT EXISTS idx_usage_gen ON usage(gen_id);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, user_id INTEGER, action TEXT, detail TEXT);
"#;

pub const EXTRA_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS provider_days(provider_id INTEGER, day TEXT, real REAL, ours REAL, diff REAL, booked REAL, note TEXT,
    done_at REAL, PRIMARY KEY(provider_id, day));
CREATE TABLE IF NOT EXISTS provider_meter(provider_id INTEGER, ts REAL, total REAL);
CREATE INDEX IF NOT EXISTS idx_pmeter ON provider_meter(provider_id, ts);
CREATE TABLE IF NOT EXISTS presets(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, slug TEXT NOT NULL, name TEXT,
  config TEXT NOT NULL DEFAULT '{}', uses INTEGER DEFAULT 0, last_used_at REAL, created_at REAL, updated_at REAL,
  UNIQUE(user_id, slug));
CREATE TABLE IF NOT EXISTS response_cache(
  k TEXT PRIMARY KEY, scope TEXT NOT NULL, user_id INTEGER, model TEXT, endpoint TEXT, in_fmt TEXT, response TEXT NOT NULL,
  emb TEXT, prompt_tokens INTEGER, completion_tokens INTEGER, cost REAL, hits INTEGER DEFAULT 0, created_at REAL, expires_at REAL);
CREATE INDEX IF NOT EXISTS idx_rcache_scope ON response_cache(scope, expires_at);
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, purpose TEXT, filename TEXT,
  bytes INTEGER, content BLOB, created_at REAL);
CREATE TABLE IF NOT EXISTS batches(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key_id INTEGER, api TEXT NOT NULL,
  endpoint TEXT, status TEXT NOT NULL, input_file_id TEXT, output_file_id TEXT, error_file_id TEXT, metadata TEXT, error TEXT,
  total INTEGER NOT NULL DEFAULT 0, created_at REAL, in_progress_at REAL, ended_at REAL, cancel_at REAL, expires_at REAL,
  cost REAL NOT NULL DEFAULT 0, lr_host TEXT NOT NULL DEFAULT '', lr_geo TEXT, submit_token TEXT);
CREATE INDEX IF NOT EXISTS idx_batches_user ON batches(user_id, created_at);
CREATE TABLE IF NOT EXISTS batch_jobs(
  id INTEGER PRIMARY KEY, batch_id TEXT NOT NULL REFERENCES batches(id) ON DELETE CASCADE, route_id INTEGER, provider_id INTEGER,
  kind TEXT NOT NULL, upstream_id TEXT, status TEXT NOT NULL, error TEXT, created_at REAL, checked_at REAL, submit_token TEXT);
CREATE TABLE IF NOT EXISTS batch_items(
  id INTEGER PRIMARY KEY, batch_id TEXT NOT NULL REFERENCES batches(id) ON DELETE CASCADE, job_id INTEGER, custom_id TEXT NOT NULL,
  model TEXT, route_id INTEGER, request TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', result TEXT, cost REAL NOT NULL DEFAULT 0,
  updated_at REAL, usage_id INTEGER, claimed_at REAL);
CREATE INDEX IF NOT EXISTS idx_bitems_batch ON batch_items(batch_id, status);
CREATE INDEX IF NOT EXISTS idx_usage_key_ts ON usage(key_id, ts);
CREATE TABLE IF NOT EXISTS endpoints(       -- eigene API-Adressen mit festen Regeln (core::endpoints)
  id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '', geo TEXT NOT NULL DEFAULT '', models_allow TEXT NOT NULL DEFAULT '[]',
  models_block TEXT NOT NULL DEFAULT '[]', providers_only TEXT NOT NULL DEFAULT '[]', providers_ignore TEXT NOT NULL DEFAULT '[]',
  sort TEXT NOT NULL DEFAULT '', zdr INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1, public INTEGER NOT NULL DEFAULT 1,
  position INTEGER NOT NULL DEFAULT 0, created_at REAL, updated_at REAL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_endpoints_host ON endpoints(host) WHERE host != '';
CREATE TABLE IF NOT EXISTS sticky(          -- Cache-Treue: Gespräch → Route mit warmem Prompt-Cache (überlebt Neustarts)
  ck TEXT PRIMARY KEY,
  route_id INTEGER NOT NULL,
  ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS favorites(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  model_id INTEGER NOT NULL REFERENCES models(id) ON DELETE CASCADE, PRIMARY KEY(user_id, model_id));
CREATE INDEX IF NOT EXISTS idx_usage_app ON usage(app_name, ts);
CREATE TABLE IF NOT EXISTS videos(          -- Video-Jobs (asynchron): gehören genau einem Nutzer
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key_id INTEGER,
  model TEXT NOT NULL, route_id INTEGER, upstream_id TEXT, status TEXT NOT NULL, progress REAL, request TEXT,
  outputs INTEGER NOT NULL DEFAULT 0, est_cost REAL, cost REAL, error TEXT, created_at REAL, checked_at REAL,
  ended_at REAL, booked INTEGER NOT NULL DEFAULT 0, result_url TEXT);
CREATE INDEX IF NOT EXISTS idx_videos_user ON videos(user_id, created_at);
CREATE TABLE IF NOT EXISTS cost_checks(     -- Nachprüfung der echten Kosten (OpenRouter /generation) → nie zu wenig berechnet
  gen_id TEXT PRIMARY KEY, upstream_gen TEXT NOT NULL, route_id INTEGER, charged REAL NOT NULL, created_at REAL NOT NULL,
  tries INTEGER NOT NULL DEFAULT 0, done INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS bg_jobs(
  response_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key_id INTEGER,
  route_id INTEGER, model_id INTEGER, slug TEXT, upstream_model TEXT, provider TEXT,
  window_factor REAL NOT NULL DEFAULT 1, audio_secs REAL NOT NULL DEFAULT 0,
  res_uid INTEGER NOT NULL DEFAULT 0, res_cost REAL NOT NULL DEFAULT 0, res_toks INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL, booked INTEGER NOT NULL DEFAULT 0,
  created_at REAL, checked_at REAL, ended_at REAL);
CREATE INDEX IF NOT EXISTS idx_bg_jobs_open ON bg_jobs(booked, created_at);
CREATE TABLE IF NOT EXISTS fee_containers(
  container_id TEXT PRIMARY KEY, mem_gb REAL NOT NULL DEFAULT 1,
  last_seen REAL NOT NULL, first_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS oai_vector_stores(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key_id INTEGER,
  provider_id INTEGER, route_id INTEGER, created_at REAL, last_billed_at REAL, billed_bytes INTEGER NOT NULL DEFAULT 0,
  deleted_at REAL, cleanup_pending INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_oai_vs_user ON oai_vector_stores(user_id, created_at);
CREATE TABLE IF NOT EXISTS oai_containers(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key_id INTEGER,
  provider_id INTEGER, route_id INTEGER, mem_gb REAL NOT NULL DEFAULT 1, created_at REAL, deleted_at REAL);
CREATE INDEX IF NOT EXISTS idx_oai_cn_user ON oai_containers(user_id, created_at);
CREATE TABLE IF NOT EXISTS conv_owners(          -- OpenAI-Conversations (ent-conv): Conversation-ID → Eigentümer
  conversation_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key_id INTEGER,
  provider_id INTEGER, created_at REAL, updated_at REAL);
CREATE INDEX IF NOT EXISTS idx_conv_owners_user ON conv_owners(user_id, created_at);
CREATE TABLE IF NOT EXISTS an_files(              -- Anthropic-Files-API (ent-conv): Datei-ID → Eigentümer
  file_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key_id INTEGER,
  provider_id INTEGER, filename TEXT, mime_type TEXT, size_bytes INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'active', created_at REAL);
CREATE INDEX IF NOT EXISTS idx_an_files_user ON an_files(user_id, created_at);
CREATE TABLE IF NOT EXISTS oai_file_map(        -- fix-files Datei-Brücke: Router-Datei → Upstream-Konto/-ID je Zweck
  router_id TEXT NOT NULL,
  provider_id INTEGER NOT NULL, purpose TEXT NOT NULL, upstream_id TEXT NOT NULL,
  route_id INTEGER, created_at REAL, pending_delete INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(router_id, provider_id, purpose));
CREATE INDEX IF NOT EXISTS idx_oai_file_map_up ON oai_file_map(upstream_id);
CREATE INDEX IF NOT EXISTS idx_oai_file_map_pending ON oai_file_map(pending_delete);
CREATE INDEX IF NOT EXISTS idx_oai_file_map_provider ON oai_file_map(provider_id);
CREATE TABLE IF NOT EXISTS provider_keys(          -- Multi-Key-Pooling (feat-routing): zusätzliche Keys je Provider
  id INTEGER PRIMARY KEY, provider_id INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT '', api_key_enc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  weight INTEGER NOT NULL DEFAULT 1, cooldown_until REAL NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0,
  last_error TEXT, last_used_at REAL, created_at REAL);
CREATE INDEX IF NOT EXISTS idx_provider_keys_provider ON provider_keys(provider_id, enabled);
CREATE TABLE IF NOT EXISTS user_totp(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, secret_enc TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0, backup_hashes TEXT NOT NULL DEFAULT '[]',
  last_step INTEGER NOT NULL DEFAULT 0, created_at REAL);
CREATE TABLE IF NOT EXISTS user_sessions(
  jti TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip TEXT, user_agent TEXT, created_at REAL, last_seen_at REAL, revoked_at REAL);
CREATE TABLE IF NOT EXISTS redemption_codes(
  id INTEGER PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
  amount_usd REAL NOT NULL DEFAULT 0, month_grant TEXT, max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0, expires_at REAL, active INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER, created_at REAL);
CREATE TABLE IF NOT EXISTS redemption_uses(
  id INTEGER PRIMARY KEY, code_id INTEGER NOT NULL REFERENCES redemption_codes(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, used_at REAL, UNIQUE(code_id, user_id));
"#;

pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("users", "session_epoch", "INTEGER NOT NULL DEFAULT 0"),
    ("routes", "price_cache_read", "REAL"),
    ("routes", "price_cache_write", "REAL"),
    ("models", "released_at", "TEXT"),
    ("models", "aa_intel", "REAL"),
    ("models", "aa_coding", "REAL"),
    ("models", "aa_agentic", "REAL"),
    ("models", "aa_slug", "TEXT"),
    ("models", "aa_name", "TEXT"),
    ("models", "aa_updated", "REAL"),
    ("models", "aa_slug_override", "TEXT"),
    ("models", "aa_cost_task", "REAL"),
    ("routes", "reasoning_caps", "TEXT"),
    ("models", "reasoning_info", "TEXT"),
    ("routes", "discount", "REAL"),
    ("routes", "time_pricing_route", "TEXT"),
    ("routes", "price_key", "TEXT"),
    ("routes", "tier_rates", "TEXT"),
    ("routes", "or_status", "INTEGER"),
    ("routes", "or_uptime", "REAL"),
    ("routes", "implicit_cache", "INTEGER"),
    ("routes", "max_prompt", "INTEGER"),
    ("routes", "no_images", "REAL"),
    ("usage", "prompt_est", "INTEGER"),
    ("routes", "or_discount", "REAL"),
    ("routes", "or_batch", "TEXT"),
    ("routes", "media_pricing", "TEXT"),
    ("usage", "media_kind", "TEXT"),
    ("usage", "media_units", "REAL"),
    ("usage", "media_detail", "TEXT"),
    ("routes", "upstream_api", "TEXT"),
    ("users", "allowed_tiers", "TEXT"),
    ("usage", "service_tier", "TEXT"),
    ("api_keys", "is_mgmt", "INTEGER NOT NULL DEFAULT 0"),
    ("api_keys", "tpm", "INTEGER"),
    ("api_keys", "updated_at", "REAL"),
    ("providers", "data_collection", "TEXT"),
    ("providers", "zdr", "INTEGER"),
    ("usage", "route_why", "TEXT"),
    ("usage", "route_note", "TEXT"),
    ("usage", "est_route", "REAL"),
    ("usage", "est_best", "REAL"),
    ("usage", "best_provider", "TEXT"),
    ("usage", "conv_key", "TEXT"),
    ("usage", "conv_turn", "INTEGER"),
    ("usage", "conv_gap", "REAL"),
    ("usage", "ur_gap", "REAL"),
    ("usage", "cost_src", "TEXT"),
    ("providers", "billing_key_enc", "TEXT"),
    ("providers", "funds_ok", "INTEGER"),
    ("providers", "funds_info", "TEXT"),
    ("providers", "funds_checked", "REAL"),
    ("routes", "max_body", "INTEGER"),
    ("routes", "max_images", "INTEGER"),
    ("routes", "discount_checked", "REAL"),
    ("usage", "upstream_cost", "REAL"),
    ("models", "knowledge_cutoff", "TEXT"),
    ("models", "output_modalities", "TEXT NOT NULL DEFAULT 'text'"),
    ("models", "supported_params", "TEXT"),
    ("usage", "cached_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "cache_write_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "price_factor", "REAL NOT NULL DEFAULT 1"),
    ("providers", "time_pricing", "TEXT"),
    ("providers", "owner_user_id", "INTEGER"),
    ("providers", "kiro_profile_arn", "TEXT"),
    ("providers", "tie_prefer", "INTEGER NOT NULL DEFAULT 0"),
    ("providers", "pin_first", "INTEGER NOT NULL DEFAULT 0"),
    ("providers", "via_id", "INTEGER"),
    ("providers", "or_slug", "TEXT"),
    ("providers", "fee_pct", "REAL"),
    ("providers", "or_exclude", "TEXT"),
    ("providers", "or_scope", "TEXT"),
    ("providers", "or_synced", "REAL"),
    ("providers", "or_stats", "TEXT"),
    ("providers", "or_opts", "TEXT"),
    ("routes", "quant", "TEXT"),
    ("routes", "params", "TEXT"),
    ("routes", "sync_off", "REAL"),
    ("routes", "deprecated_at", "REAL"),
    ("routes", "audio_ok", "INTEGER"),
    ("routes", "replaced_by", "TEXT"),
    ("providers", "batch_api", "TEXT NOT NULL DEFAULT 'local'"),
    ("providers", "batch_factor", "REAL NOT NULL DEFAULT 1"),
    ("routes", "long_threshold", "INTEGER"),
    ("routes", "price_change_at", "REAL"),
    ("routes", "price_in_next", "REAL"),
    ("routes", "price_out_next", "REAL"),
    ("routes", "price_cache_read_next", "REAL"),
    ("routes", "price_cache_write_next", "REAL"),
    ("routes", "price_in_long", "REAL"),
    ("routes", "price_out_long", "REAL"),
    ("routes", "price_cache_read_long", "REAL"),
    ("routes", "price_cache_write_long", "REAL"),
    ("usage", "batch_id", "TEXT"),
    ("usage", "long_context", "INTEGER NOT NULL DEFAULT 0"),
    ("api_keys", "expires_at", "REAL"),
    ("api_keys", "limit_cost", "REAL"),
    ("api_keys", "limit_tokens", "INTEGER"),
    ("api_keys", "limit_reset", "TEXT NOT NULL DEFAULT 'never'"),
    ("api_keys", "allowed_models", "TEXT"),
    ("api_keys", "rpm", "INTEGER"),
    ("usage", "cost_input", "REAL NOT NULL DEFAULT 0"),
    ("usage", "cost_cache_read", "REAL NOT NULL DEFAULT 0"),
    ("usage", "cost_cache_write", "REAL NOT NULL DEFAULT 0"),
    ("usage", "cost_output", "REAL NOT NULL DEFAULT 0"),
    ("usage", "reasoning_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "app_name", "TEXT"),
    ("usage", "app_url", "TEXT"),
    ("usage", "tool_calls", "INTEGER NOT NULL DEFAULT 0"),
];

pub const EXTRA_MIGRATIONS: &[(&str, &str, &str)] = &[
    ("an_files", "expires_at", "REAL"),
    ("videos", "result_url", "TEXT"),
    // fix-rt (K5/N2): Preis-Snapshot je Background-Job + Buchungsversuche/Ticket-Claim.
    // In EXTRA_MIGRATIONS, weil bg_jobs erst in EXTRA_SCHEMA entsteht.
    ("bg_jobs", "snap_price_in", "REAL"),
    ("bg_jobs", "snap_price_out", "REAL"),
    ("bg_jobs", "snap_price_cache_read", "REAL"),
    ("bg_jobs", "snap_price_cache_write", "REAL"),
    ("bg_jobs", "snap_fee_pct", "REAL NOT NULL DEFAULT 0"),
    ("bg_jobs", "snap_or_fee", "REAL"),
    ("bg_jobs", "book_tries", "INTEGER NOT NULL DEFAULT 0"),
    ("bg_jobs", "ticket_released_at", "REAL"),
    // M11: Ticket-Team/-Abteilung des Background-Jobs (Freigabe nach Neustart exakt wie zur Anlage).
    ("bg_jobs", "res_team", "INTEGER"),
    ("bg_jobs", "res_dept", "TEXT"),
    // Batch-Idempotenz/Datenresidenz (fix-ba): Host+Pflicht je Batch festhalten, Einreich-Token je Job/Batch,
    // Buchung je Item genau einmal (usage_id) + Claim-Zeitstempel für hängende Claims.
    ("batches", "lr_host", "TEXT NOT NULL DEFAULT ''"),
    ("batches", "lr_geo", "TEXT"),
    ("batches", "submit_token", "TEXT"),
    ("batch_jobs", "route_id", "INTEGER"),
    ("batch_jobs", "submit_token", "TEXT"),
    ("batch_items", "usage_id", "INTEGER"),
    ("batch_items", "claimed_at", "REAL"),
    // Adaptive Verteilung je Modell (core::adaptive): NULL = globaler routing_mode.
    ("models", "adaptive_mode", "TEXT"),
    // Gewichtetes Load Balancing (feat-routing): routes.weight – Verteilung unter gleichwertigen Routen.
    ("routes", "weight", "INTEGER NOT NULL DEFAULT 1"),
    // Striktor No-Failover je Batch (Annahmezeit festgehalten, Worker respektiert sie).
    ("batches", "lr_no_fallback", "INTEGER NOT NULL DEFAULT 0"),
    // Tags (JSON-Liste) und Projekt des Requests, damit der Worker auf deren Budgets bucht.
    ("batches", "lr_tags", "TEXT NOT NULL DEFAULT ''"),
    ("batches", "lr_project", "INTEGER NOT NULL DEFAULT 0"),
];

/// Nach dem Python-Stand dazugekommen (eigene Liste, damit der Schema-Abgleich sie herausrechnen kann).
/// Datenresidenz (core::geo): Region/Geo des Anbieters, Abweichung je Route, Pflicht je Key/Nutzer.
/// Gebühren (ent-fees): eigene Nutzungs-Spalten für Hosted-/Server-Tool-Gebühren
/// (+ Container-Registry-Tabelle oben). Eigene Liste wie GEO_MIGRATIONS.
pub const FEES_MIGRATIONS: &[(&str, &str, &str)] = &[
    ("usage", "fee_cost", "REAL NOT NULL DEFAULT 0"),
    ("usage", "cost_fees", "REAL NOT NULL DEFAULT 0"),
    ("usage", "web_search_calls", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "container_sessions", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "image_calls", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "advisor_calls", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "compaction_calls", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "image_out_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("usage", "file_search_calls", "INTEGER NOT NULL DEFAULT 0"),
];

pub const GEO_MIGRATIONS: &[(&str, &str, &str)] = &[
    ("providers", "region", "TEXT"),
    ("providers", "geo", "TEXT"),
    ("routes", "geo", "TEXT"),
    // Eigener Preis des Admins: kein Abgleich überschreibt ihn (Trigger route_price_lock)
    ("routes", "price_lock", "INTEGER NOT NULL DEFAULT 0"),
    // Vertex: laufende Preise der Billing-API (JSON) und eigener Rabatt auf den Listenpreis in %
    ("providers", "price_feed", "TEXT"),
    ("providers", "price_discount", "REAL"),
    ("api_keys", "required_geo", "TEXT"),
    ("users", "required_geo", "TEXT"),
    // feat-security: IP-Allowlist je API-Key (eigene Liste wie GEO_MIGRATIONS, damit der
    // Schema-Abgleich die Spalte aus dem Python-Stand herausrechnet).
    ("api_keys", "ip_allowlist", "TEXT"),
    // Geo-Stufe „local“ + striktes No-Failover (X-LR-No-Fallback): Anbieter dürfen zusätzlich
    // weitere Geos erfüllen (geo_also, z. B. lokal+EU), striktes kein Fallback je Anbieter/Key/Nutzer.
    ("providers", "geo_also", "TEXT"),
    // Gesprächs-Kennung für den Prompt-Cache: NULL = automatisch, off, body, header:<name>
    ("providers", "cache_key", "TEXT"),
    // Erlaubte Endpoints eines Keys in seiner Reihenfolge (JSON-Liste von IDs); NULL = alle Anbieter
    ("api_keys", "endpoints", "TEXT"),
    // Ersatzmodelle bei Ausfall (Slugs, kommagetrennt); NULL = keines
    ("models", "fallback_models", "TEXT"),
    ("providers", "no_fallback", "INTEGER NOT NULL DEFAULT 0"),
    ("api_keys", "no_fallback", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "no_fallback", "INTEGER NOT NULL DEFAULT 0"),
    // Eigene Endpoints: über welchen Endpoint (Slug) ein Request kam – NULL = Standard-Adresse.
    ("usage", "endpoint", "TEXT"),
    ("usage", "sub_key_id", "INTEGER"), // ephemeral_keys.id: key_id ist dort der Eltern-Key
    // Vom Admin gesperrte Keys: Nutzer und Team-Admins dürfen sie nicht selbst reaktivieren.
    ("api_keys", "admin_disabled", "INTEGER NOT NULL DEFAULT 0"),
];

/// Anbieter (ent-conv): OpenAI-Conversations/Batches + Anthropic-Files.
pub const CONV_MIGRATIONS: &[(&str, &str, &str)] = &[];

pub const DEFAULT_SETTINGS: &[(&str, &str)] = &[
    ("site_name", "LLM Router"),
    ("registration_open", "1"),
    ("grace_days", "7"),
    ("billing_mode", "postpaid"),
    ("fee_currency", "€"),
    ("price_currency", "$"),
    ("default_sort", "price"),
    ("adaptive_price_tolerance", "0"),
    ("adaptive_explore_pct", "5"),
    ("adaptive_half_life_s", "300"),
    ("adaptive_min_samples", "20"),
    ("rcache_max_ttl_s", "2592000"),
    ("rcache_min_threshold", "0.8"),
    ("route_cache_rate", "95"),
    ("public_url", ""),
    ("strict_origin", "0"),
    ("max_parallel", "32"),
    ("vat_pct", "19"),
    ("default_required_geo", ""),
    ("default_lang", "de"),
    // Einzeln schaltbare Funktionen (früher alle zusammen im Organisationsmodus), siehe core::features
    ("mod_teams", "1"), // Teams war für Nutzer schon immer sichtbar
    ("mod_departments", "0"),
    ("mod_sso", "0"),
    ("codes_enabled", "1"),
    ("privacy_hide_user_costs", "0"),
];
