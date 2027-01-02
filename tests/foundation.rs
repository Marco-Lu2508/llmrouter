//! Fundament (W0): Security-Vektoren aus dem Python-Original, Templates, Middleware, Schema, Static.
mod common;

use std::collections::BTreeSet;

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::{security, ui};
use serde_json::Value;

fn vectors() -> Value {
    init_env();
    serde_json::from_str(include_str!("fixtures/security_vectors.json")).expect("vectors")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}

// --- security.py ------------------------------------------------------------------------------------------------------
#[test]
fn python_fernet_token_decrypts_in_rust() {
    let v = vectors();
    assert_eq!(security::decrypt(Some(s(&v, "enc_token"))), s(&v, "enc_plain"));
}

#[test]
fn rust_fernet_roundtrip_and_python_format() {
    init_env();
    let t = security::encrypt("sk-ü-geheim");
    assert!(t.starts_with("gAAAAA"));
    assert_eq!(security::decrypt(Some(&t)), "sk-ü-geheim");
    assert_eq!(security::decrypt(Some("kaputt")), "");
    assert_eq!(security::decrypt(Some("")), "");
    assert_eq!(security::decrypt(None), "");
}

#[test]
fn key_hash_identical_to_python() {
    let v = vectors();
    assert_eq!(security::hash_key(s(&v, "key")), s(&v, "key_hash"));
    assert_eq!(security::hint(s(&v, "key")), s(&v, "hint"));
    assert_eq!(security::hint("kurz"), "…");
}

#[test]
fn new_api_key_format() {
    init_env();
    let k = security::new_api_key();
    assert!(k.starts_with("sk-lr-v1-") && k.len() == 9 + 64, "{k}");
    assert!(k[9..].chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn python_password_hash_verifies_in_rust() {
    let v = vectors();
    assert!(security::verify_password(s(&v, "pw_plain"), Some(s(&v, "pw_hash"))));
    assert!(!security::verify_password("falsch", Some(s(&v, "pw_hash"))));
    assert!(!security::verify_password("x", None));
    assert!(!security::verify_password("x", Some("kein-hash")));
    assert!(!security::verify_password("x", Some(s(&v, "pw_hash_arg"))));
}

#[test]
fn rust_password_hash_format_and_roundtrip() {
    init_env();
    let h = security::hash_password("pw äö");
    let p: Vec<&str> = h.split('$').collect();
    assert_eq!((p[0], p[1], p[2].len(), p[3].len()), ("argon2id", "65536,3,1", 32, 64));
    assert!(security::verify_password("pw äö", Some(&h)));
    assert!(!security::verify_password("pw", Some(&h)));
    assert!(security::DUMMY_HASH.starts_with("argon2id$"));
}

#[test]
fn python_session_cookie_accepted() {
    let v = vectors();
    let ses = security::read_session(Some(s(&v, "session_ok"))).expect("Session gültig");
    assert_eq!((ses.uid, ses.csrf.as_str(), ses.pwv.as_str()), (42, "csrfTOKEN123", s(&v, "pwv_session")));
    assert_eq!(security::pw_version("scrypt$aa$bb", 3), s(&v, "pwv_session"));
    assert!(security::read_session(Some(s(&v, "session_expired"))).is_none());
    assert!(security::read_session(Some(s(&v, "session_bad"))).is_none());
    assert!(security::read_session(None).is_none());
    assert!(security::read_session(Some("ohne-punkt")).is_none());
}

#[test]
fn rust_session_roundtrip() {
    init_env();
    let tok = security::make_session(7, "scrypt$a$b", 2);
    let ses = security::read_session(Some(&tok)).expect("ok");
    assert_eq!(ses.uid, 7);
    assert_eq!(ses.pwv, security::pw_version("scrypt$a$b", 2));
    assert_ne!(security::pw_version("scrypt$a$b", 3), ses.pwv); // Epoche entwertet die Session
}

// --- Templates ----------------------------------------------------------------------------------------------------------
#[test]
fn all_templates_compile() {
    init_env();
    let bad = ui::compile_all();
    assert!(bad.is_empty(), "Templates mit Fehlern: {bad:#?}");
    assert!(llmrouter::assets::Templates::iter().count() >= 40);
}

#[test]
fn template_semantics_like_jinja() {
    init_env();
    let r = |src: &str| -> String { ui::env().render_str(src, minijinja::context! { x => 3, f => 0.5, n => (), d => minijinja::context!{a => 1} }).expect(src) };
    assert_eq!(r("{{ '%g'|format(f) }}|{{ '%02d:%02d'|format(5, 7) }}|{{ '$%.2f'|format(3.14159) }}"), "0.5|05:07|$3.14");
    assert_eq!(r("{{ n }}|{{ true }}|{{ f }}|{{ 2.0 }}"), "None|True|0.5|2.0");
    assert_eq!(r("{{ [1, 2, 3].index(2) }}|{{ 'a/b'.split('/')|join(',') }}|{{ 'abc'.startswith('a') }}"), "1|a,b|True");
    assert_eq!(r("{% for k, v in d.items() %}{{ k }}={{ v }}{% endfor %}"), "a=1");
    assert_eq!(r("{{ {'a': 1, 'b': [1, 2]}|tojson }}"), "{\"a\": 1, \"b\": [1, 2]}");
    // Script-Ausbruch unmöglich, Ergebnis bleibt gültiges JSON
    let j = r("{{ {'x': '</script><b>&'}|tojson }}");
    assert!(!j.contains('<') && !j.contains('>') && !j.contains('&'), "{j}");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&j).expect("gültiges JSON")["x"], "</script><b>&");
    assert_eq!(r("{{ 'a b/ä'|urlencode }}"), "a%20b/%C3%A4");
    assert_eq!(r("{{ qstr({'q': 'a b', 'x': ''}, sort='price', v=0) }}"), "?q=a+b&sort=price");
    assert_eq!(r("{{ '<b>\\'\"'|e }}"), "&lt;b&gt;&#39;&#34;");
    assert_eq!(r("{{ 1234567|int }}|{{ 0.00123|usd }}|{{ 1500|short }}|{{ 0.04|mprice }}"), "1,234,567|$0.00123|1.5K|$0.04");
}

// --- Datenbank -------------------------------------------------------------------------------------------------------------
#[test]
fn init_db_schema_identical_to_python() {
    init_env();
    let fx: Value = serde_json::from_str(include_str!("fixtures/schema_py.json")).expect("fixture");
    let want: BTreeSet<(String, String, String)> = fx["master"]
        .as_array()
        .expect("master")
        .iter()
        .map(|r| (r[0].as_str().unwrap_or("").to_string(), r[1].as_str().unwrap_or("").to_string(), r[2].as_str().unwrap_or("").to_string()))
        .collect();
    // Enterprise-Module (ext::idp, ext::org) sind nach dem Python-Stand dazugekommen: eigene Tabellen/Indizes
    // zulassen und die von ihnen angehängten Spalten aus dem SQL der Kern-Tabellen herausrechnen.
    const ENTERPRISE: &[&str] = &[
        "endpoints", "idps", "user_identities", "departments", "dept_roles", "group_maps", "session_revoked",
        "bg_jobs", "fee_containers", "oai_vector_stores", "oai_containers", "conv_owners", "an_files",
        "oai_file_map", "provider_keys", "user_totp", "user_sessions", "redemption_codes", "redemption_uses",
        "audit_chain", "usage_receipts", "ephemeral_keys", "cel_rules", "prompts", "prompt_versions",
        "projects", "tag_budgets", "model_budgets", "temp_budget_boosts", "user_groups", "a2a_agents",
        "a2a_grants", "a2a_logs", "alert_rules", "key_rotations", "mcp_tool_logs", "payment_events",
        "shadow_rules", "shadow_results", "external_guardrails", "team_provider_keys", "access_groups",
        "live_sessions", "user_subscriptions", "user_passkeys", "project_spend",
        "key_carry", "usage_archive_monthly", "saml_seen_assertions", "saml_pending_requests",
        "model_budget_carry", "once_tokens", "mcp_sessions", "pending_idp_sync",
        // genmedia (Medien-Erzeugung): eigene Tabellen wie die übrigen ext-Module.
        "genmedia_jobs", "genmedia_outputs", "genmedia_webhook_events",
        "mcp_approvals", "mcp_tool_rules", "mcp_prices", "mcpx_server_auth", "mcpx_connections", "mcpx_server_meta", "mcpx_oauth_flows",
        // compute-Modul (GPU auf Abruf): eigene Tabellen/Indizes, additiv wie die Enterprise-Module oben.
        "compute_templates", "compute_sessions", "compute_orphans", "compute_install",
        "model_budget_carry", "once_tokens", "mcp_sessions", "pending_idp_sync", "declarative_managed",
        "genmedia_jobs", "genmedia_outputs", "genmedia_webhook_events", "genmedia_workflows", "genmedia_workflow_versions",
        // studio-Modul (Chat/Studio): eigene Tabellen + users.studio_sync_on (additiv unten).
        "studio_runs", "studio_run_events", "studio_assets", "studio_attachments", "studio_conversations", "studio_messages", "studio_cast", "studio_shots", "studio_snapshots", "studio_storyboards", "studio_looks", "studio_artifacts",
        // mcpx_builtin (eingebaute MCP-Server + Colab-Beobachtung).
        "mcpx_colab_rates", "mcpx_colab_sessions",
        // skills (Registry/Pipelines): eigene Tabellen wie die übrigen ext-Module.
        "skills", "skill_versions", "skill_pipelines",
    ];
    // je Tabelle: gleich benannte Spalten anderer Tabellen (z. B. departments.allowed_models) dürfen nicht
    // aus dem SQL der Kern-Tabellen herausgerechnet werden
    let mut added: Vec<(String, String)> = llmrouter::ext::idp::MIGRATIONS
        .iter()
        .chain(llmrouter::ext::org::MIGRATIONS.iter())
        .chain(llmrouter::db::schema::GEO_MIGRATIONS.iter())
        .chain(llmrouter::db::schema::FEES_MIGRATIONS.iter())
        .map(|(t, c, d)| (t.to_string(), format!(", {c} {d}")))
        .collect();
    // feat-routing: routes.weight kommt per EXTRA_MIGRATIONS (die älteren EXTRA-Einträge stehen schon im Python-SQL).
    added.push(("routes".into(), ", weight INTEGER NOT NULL DEFAULT 1".into()));
    // studio-Modul: users.studio_sync_on per MIGRATIONS additiv (Python-Stand ohne diese Spalte).
    added.push(("users".into(), ", studio_sync_on INTEGER NOT NULL DEFAULT 0".into()));
    // a8-money: geplanter Schreibpreis (price_cache_write_next) – additiv, Python-Stand ohne diese Spalte.
    added.push(("routes".into(), ", price_cache_write_next REAL".into()));
    added.push(("mcp_servers".into(), ", mcp_geo TEXT NOT NULL DEFAULT ''".into()));
    added.push(("mcp_servers".into(), ", mcp_zdr INTEGER".into()));
    added.push(("mcp_servers".into(), ", tool_allow TEXT NOT NULL DEFAULT ''".into()));
    added.push(("mcp_servers".into(), ", tool_deny TEXT NOT NULL DEFAULT ''".into()));
    added.push(("mcp_servers".into(), ", approval_suggest TEXT NOT NULL DEFAULT 'admin'".into()));
    added.push(("mcp_approvals".into(), ", args_enc TEXT NOT NULL DEFAULT ''".into()));
    added.push(("mcp_approvals".into(), ", est_usd REAL NOT NULL DEFAULT 0".into()));
    added.push(("mcp_sessions".into(), ", key_id INTEGER NOT NULL DEFAULT 0".into()));
    added.push(("api_keys".into(), ", mcp_meta_tools TEXT".into()));
    added.push(("api_keys".into(), ", mcp_admin INTEGER NOT NULL DEFAULT 0".into()));
    added.push(("endpoints".into(), ", mcp_only TEXT NOT NULL DEFAULT '[]'".into()));
    added.push(("endpoints".into(), ", mcp_ignore TEXT NOT NULL DEFAULT '[]'".into()));
    added.push(("mcpx_connections".into(), ", refresh_wait_until REAL".into()));
    added.push(("batches".into(), ", lr_no_fallback INTEGER NOT NULL DEFAULT 0".into()));
    added.push(("providers".into(), ", cache_key TEXT".into()));
    // genmedia: Webhook-Secret eines Medien-Anbieters, verschlüsselt.
    added.push(("providers".into(), ", webhook_secret_enc TEXT".into()));
    added.push(("batches".into(), ", lr_tags TEXT NOT NULL DEFAULT ''".into()));
    added.push(("batches".into(), ", lr_project INTEGER NOT NULL DEFAULT 0".into()));
    // Adaptive Verteilung (core::adaptive): models.adaptive_mode per EXTRA_MIGRATIONS.
    added.push(("models".into(), ", adaptive_mode TEXT".into()));
    let got: BTreeSet<(String, String, String)> = db::q("SELECT type, name, COALESCE(sql, '') sql, tbl_name FROM sqlite_master", &[])
        .iter()
        .filter(|r| !r.str("name").starts_with("h_t") && !r.str("name").starts_with("mig_t")) // Probe-Tabellen anderer Tests
        .filter(|r| r.str("name") != "route_price_lock") // eigene Preise vor dem Abgleich schützen
        .filter(|r| !ENTERPRISE.contains(&r.str("tbl_name")) && !r.str("tbl_name").starts_with("scim_"))
        .map(|r| {
            let mut sql = r.str("sql").to_string();
            for (t, a) in &added {
                if r.str("type") == "table" && r.str("tbl_name") == t {
                    sql = sql.replace(a.as_str(), "");
                }
            }
            (r.str("type").to_string(), r.str("name").to_string(), sql)
        })
        .collect();
    let missing: Vec<_> = want.difference(&got).collect();
    // Einzige erlaubte Abweichung: die additiven Geschwindigkeits-Indizes `lr_…` (db::init::LR_INDEXES)
    let extra: Vec<_> = got.difference(&want).filter(|r| !r.1.starts_with("lr_")).collect();
    assert!(missing.is_empty() && extra.is_empty(), "fehlend: {missing:#?}\nzusätzlich: {extra:#?}");
    let mut lr: Vec<&str> = got.iter().filter(|r| r.1.starts_with("lr_") && r.1 != "lr_usage_dept_month").map(|r| r.1.as_str()).collect();
    lr.sort();
    assert_eq!(lr, ["lr_cost_checks_pending", "lr_models_slug_nocase", "lr_usage_endpoint_ts", "lr_usage_month_cov", "lr_usage_ts_cov", "lr_usage_user_id", "lr_usage_user_model", "lr_usage_user_month_cost", "lr_usage_user_ts_cov"]);
    for t in ENTERPRISE {
        assert!(db::q1("SELECT 1 x FROM sqlite_master WHERE type='table' AND name=?", &[t]).is_some(), "Tabelle {t} fehlt");
    }
    assert!(got.iter().filter(|r| r.1.starts_with("lr_")).all(|r| r.0 == "index"));
    // Default-Einstellungen
    for kv in fx["settings"].as_array().expect("settings") {
        let (k, v) = (kv[0].as_str().unwrap_or(""), kv[1].as_str().unwrap_or(""));
        if k != "vat_from" {
            assert_eq!(db::get_setting(k), v, "{k}");
        }
    }
    assert_eq!(db::get_setting("vat_from").len(), 7);
    assert_eq!(db::get_setting("gibts_nicht"), "");
}

#[test]
fn init_db_idempotent_and_adds_missing_columns() {
    init_env();
    db::init_db().expect("zweiter Lauf");
    // Spalte entfernen → init_db ergänzt sie wieder (additive Migration), Daten bleiben
    db::ex("INSERT INTO settings(k, v) VALUES('mig_probe', '1') ON CONFLICT(k) DO NOTHING", &[]);
    db::with_conn(|c| c.execute_batch("CREATE TABLE mig_t(id INTEGER PRIMARY KEY)")).ok();
    db::init_db().expect("dritter Lauf");
    assert_eq!(db::get_setting("mig_probe"), "1");
}

#[test]
fn db_helpers_rowid_rowcount_settings_audit() {
    init_env();
    db::ex("CREATE TABLE IF NOT EXISTS h_t(id INTEGER PRIMARY KEY, a TEXT, b REAL, c INTEGER)", &[]);
    let id = db::ex("INSERT INTO h_t(a, b, c) VALUES(?, ?, ?)", &[&"x", &1.5, &3]);
    assert!(id > 0);
    let r = db::q1("SELECT * FROM h_t WHERE id=?", &[&id]).expect("row");
    assert_eq!(r.keys().collect::<Vec<_>>(), ["id", "a", "b", "c"]); // Spaltenreihenfolge
    assert_eq!((r.str("a"), r.f64("b"), r.i64("c"), r.bool("c")), ("x", 1.5, 3, true));
    assert_eq!((r.opt_i64("nix"), r.str("nix"), r.i64("a")), (None, "", 0));
    assert_eq!(db::ex_count("UPDATE h_t SET c=? WHERE id=?", &[&0, &id]), 1);
    assert_eq!(db::ex("UPDATE h_t SET c=5", &[]), 0); // lastrowid nur nach INSERT
    assert!(db::try_ex("INSERT INTO h_t(id) VALUES(?)", &[&id]).is_err()); // UNIQUE → Fehler sichtbar
    // eigener Probe-Schlüssel: site_name wird von init_db_schema_identical_to_python parallel gelesen
    db::set_setting("probe_setting", "Test");
    assert_eq!(db::get_setting("probe_setting"), "Test");
    db::set_setting("probe_setting", "LLM Router");
    db::audit("probe", serde_json::json!({"k": "ä"}), Some(1));
    let a = db::q1("SELECT * FROM audit WHERE action='probe'", &[]).expect("audit");
    assert_eq!((a.str("detail"), a.i64("user_id")), ("{\"k\": \"ä\"}", 1));
    let n: i64 = db::tx(|t| {
        t.execute("INSERT INTO h_t(a) VALUES('t1')", [])?;
        t.query_row("SELECT COUNT(*) FROM h_t", [], |r| r.get(0))
    })
    .expect("tx");
    assert!(n >= 2);
}

// --- Web: /health, Middleware, Fehler, Static ----------------------------------------------------------------------
#[tokio::test]
async fn health() {
    let app = TestApp::spawn().await;
    let r = app.get("/health").await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.expect("json"), serde_json::json!({"status": "ok"}));
}

#[tokio::test]
async fn test_security_headers_and_csp() {
    let app = TestApp::spawn().await;
    let r = app.get("/models").await; // Stub-Router → 404-Fehlerseite (HTML) trägt dieselben Header
    let h = r.headers().clone();
    let csp = h["content-security-policy"].to_str().expect("csp");
    assert!(csp.contains("script-src 'self'") && !csp.split("script-src").nth(1).unwrap_or("").split(';').next().unwrap_or("").contains("unsafe-inline"));
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("manifest-src 'self'"));
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["referrer-policy"], "same-origin");
    assert_eq!(h["cross-origin-opener-policy"], "same-origin");
    assert_eq!(h["cache-control"], "no-store");
    assert!(h["permissions-policy"].to_str().expect("pp").starts_with("camera=()"));
    assert!(h.get("strict-transport-security").is_none()); // LR_SECURE_COOKIES=0 im Test
    // JSON-Antwort: keine CSP
    let j = app.get("/health").await;
    assert!(j.headers().get("content-security-policy").is_none() && j.headers()["x-frame-options"] == "DENY");
}

#[tokio::test]
async fn test_cross_origin_post_rejected() {
    let app = TestApp::spawn().await;
    let c = &app.client;
    let r = c.post(app.url("/admin/providers")).header("Origin", "https://evil.tld").form(&[("name", "x")]).send().await.expect("post");
    assert_eq!(r.status(), 403);
    assert!(r.text().await.unwrap_or_default().contains("Fremde Herkunft"));
    let r = c.post(app.url("/login")).header("Sec-Fetch-Site", "cross-site").form(&[("email", "a@b.de")]).send().await.expect("post");
    assert_eq!(r.status(), 403);
    // eigene Herkunft passiert die Middleware (Stub-Router → 405/404, nicht 403)
    let host = app.base_url.trim_start_matches("http://").to_string();
    let r = c.post(app.url("/login")).header("Origin", format!("http://{host}")).form(&[("email", "a@b.de")]).send().await.expect("post");
    assert_ne!(r.status(), 403);
    // API-Präfixe sind ausgenommen (Bearer-Auth, kein Browser)
    let r = c.post(app.url("/v1/chat/completions")).header("Origin", "https://evil.tld").body("{}").send().await.expect("post");
    assert_ne!(r.status(), 403);
}

#[tokio::test]
async fn body_limit_413() {
    let app = TestApp::spawn().await;
    let big = vec![b'a'; 1_000_001];
    let r = app.client.post(app.url("/settings/keys")).body(big).send().await.expect("post");
    assert_eq!(r.status(), 413);
    assert_eq!(r.json::<Value>().await.expect("json"), serde_json::json!({"error": "Request zu groß"}));
    // /api/media/ erlaubt bis 60 MB: 1 MB+ ist hier kein 413
    let r = app.client.post(app.url("/api/media/x")).body(vec![b'a'; 1_000_001]).send().await.expect("post");
    assert_ne!(r.status(), 413);
}

#[tokio::test]
async fn error_page_404_html_vs_json() {
    let app = TestApp::spawn().await;
    // Einzelsegment ohne Slash: Starlette `redirect_slashes` → 307 auf "/gibt-es-nicht/" (trifft dort `/{author}/{name:path}`)
    let r = app.get("/gibt-es-nicht").await;
    assert_eq!(r.status(), 307);
    assert!(r.headers()["location"].to_str().expect("loc").ends_with("/gibt-es-nicht/"));
    // Router-404 mit Standardtext (HTTPException-Handler): unbekannte Datei unter /static
    let r = app.get("/static/gibt-es-nicht.css").await;
    assert_eq!(r.status(), 404);
    assert!(r.headers()["content-type"].to_str().expect("ct").starts_with("text/html"));
    let t = r.text().await.expect("text");
    assert!(t.contains("Seite nicht gefunden.") && t.contains("Fehler 404"), "{t}");
    // /api/nix trifft wie in Python die Modellseite (Autor „api“ reserviert) → HTML-404 aus `render`
    let r = app.get("/api/nix").await;
    assert_eq!(r.status(), 404);
    assert!(r.text().await.expect("text").contains("Seite nicht gefunden"));
    for p in ["/v1/gibt-es-nicht", "/anthropic/v1/x"] {
        let r = app.get(p).await;
        assert_eq!(r.status(), 404, "{p}");
        let j: Value = r.json().await.expect("json");
        if p.starts_with("/anthropic/") {
            // apipaths.unknown_api: Anthropic-Format (type=error, error.type=not_found_error) statt {message, code}
            assert_eq!(j["type"], "error", "{p}");
            assert_eq!(j["error"]["type"], "not_found_error", "{p}");
        } else {
            assert_eq!(j["error"]["code"], 404, "{p}");
        }
        assert!(j["error"]["message"].is_string());
    }
}

#[tokio::test]
async fn static_file_cache_etag_and_compression() {
    let app = TestApp::spawn().await;
    let r = app.get("/static/app.css").await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "public, max-age=604800");
    assert!(r.headers()["content-type"].to_str().expect("ct").starts_with("text/css"));
    let etag = r.headers()["etag"].to_str().expect("etag").to_string();
    let body = r.bytes().await.expect("body");
    assert_eq!(body.as_ref(), include_bytes!("../app/static/app.css"));
    let r = app.client.get(app.url("/static/app.css")).header("If-None-Match", &etag).send().await.expect("get");
    assert_eq!(r.status(), 304);
    assert_eq!(app.get("/static/gibts-nicht.css").await.status(), 404);
    // gzip nur auf Wunsch, ohne Auto-Dekodierung geprüft
    let raw = reqwest::Client::builder().no_gzip().no_brotli().no_proxy().build().expect("client");
    let r = raw.get(app.url("/static/app.css")).header("Accept-Encoding", "gzip").send().await.expect("get");
    assert_eq!(r.headers()["content-encoding"], "gzip");
    // Logos (OpenRouter-Index) werden ausgeliefert
    for f in llmrouter::logos::or_index_paths().iter().step_by(10) {
        assert_eq!(app.get(&format!("/static/logos/{f}")).await.status(), 200, "{f}");
    }
}

#[tokio::test]
async fn or_icons_dir_served_from_disk() {
    let app = TestApp::spawn().await;
    let dir = llmrouter::or_icons::dir();
    std::fs::create_dir_all(&dir).expect("dir");
    // Ausgeliefert wird nur {20 Hex}.{endung} (H2) – SHA-Name wie beim Speichern.
    let probe = "a87cba1d08bc5397e7f4.svg";
    std::fs::write(dir.join(probe), b"<svg xmlns='http://www.w3.org/2000/svg'/>").expect("write");
    let r = app.get(&format!("/static/logos/orx/{probe}")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "public, max-age=604800");
    assert_eq!(app.get("/static/logos/orx/nix.svg").await.status(), 404);
    assert_eq!(app.get("/static/logos/orx/index.json").await.status(), 404);
}

#[tokio::test]
async fn pathfix_cases_and_header() {
    async fn ok() -> impl IntoResponse {
        "hx-ok"
    }
    let router = llmrouter::web::pathfix::wrap(Router::new()
        .route("/v1/chat/completions", post(ok))
        .route("/api/v1/chat/completions", post(ok))
        .route("/v1/messages", post(ok))
        .route("/anthropic/v1/messages", post(ok))
        .route("/models/x", get(ok)));
    let srv = FakeUpstream::spawn(router).await;
    let c = reqwest::Client::builder().no_proxy().build().expect("client");
    for path in ["/api/v1//chat/completions", "/api/v1/v1/chat/completions", "/v1/chat/completions/", "/chat/completions"] {
        let r = c.post(format!("{}{path}", srv.base)).body("{}").send().await.expect("post");
        assert_eq!(r.status(), 200, "{path}");
        let p = r.headers()["x-llmrouter-path"].to_str().expect("hdr").to_string();
        assert!(p == "/api/v1/chat/completions" || p == "/v1/chat/completions", "{path} → {p}");
        assert_eq!(r.text().await.expect("text"), "hx-ok");
    }
    for path in ["/v1/v1/messages", "/anthropic/v1/v1/messages"] {
        let r = c.post(format!("{}{path}", srv.base)).body("{}").send().await.expect("post");
        assert_eq!(r.status(), 200, "{path}");
    }
    // UI-Pfade bleiben unberührt, kein Header
    let r = c.get(format!("{}/models/x", srv.base)).send().await.expect("get");
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("x-llmrouter-path").is_none());
    let r = c.get(format!("{}/models//x", srv.base)).send().await.expect("get");
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn compression_never_for_event_stream() {
    use axum::body::Body;
    async fn sse() -> impl IntoResponse {
        ([("content-type", "text/event-stream")], Body::from("data: x\n\n".repeat(200)))
    }
    async fn js() -> impl IntoResponse {
        ([("content-type", "application/json")], "{\"a\":\"".to_string() + &"x".repeat(2000) + "\"}")
    }
    let srv = FakeUpstream::spawn(Router::new().route("/sse", get(sse)).route("/js", get(js)).layer(llmrouter::web::compression())).await;
    let c = reqwest::Client::builder().no_gzip().no_brotli().no_proxy().build().expect("client");
    let r = c.get(format!("{}/sse", srv.base)).header("Accept-Encoding", "gzip, br").send().await.expect("get");
    assert!(r.headers().get("content-encoding").is_none());
    let r = c.get(format!("{}/js", srv.base)).header("Accept-Encoding", "gzip").send().await.expect("get");
    assert_eq!(r.headers()["content-encoding"], "gzip");
}

#[test]
fn logos_and_alogo() {
    init_env();
    use llmrouter::logos;
    // Die von OpenRouter übernommenen Icons (static/logos/or/) sind optional (nicht in jeder Distribution
    // enthalten) – ohne sie greifen die MIT-lizenzierten LobeHub-Icons bzw. der Buchstaben-Avatar.
    let bundled_or = llmrouter::assets::Static::get("logos/or/index.json").is_some();
    if bundled_or {
        assert!(logos::logo_file(Some("anthropic"), true).expect("f").starts_with("or/"));
        assert!(!logos::is_mono(logos::logo_file(Some("anthropic"), true).as_deref()));
        assert_ne!(logos::logo_file(Some("google-vertex"), true), logos::logo_file(Some("google"), true));
        let h = ui::alogo_html(Some("anthropic"), 20, false);
        assert!(h.contains("/static/logos/or/") && h.contains("al-20"), "{h}");
    } else {
        let f = logos::logo_file(Some("anthropic"), true).expect("LobeHub-Icon");
        assert!(!f.starts_with("or/") && f.ends_with(".svg"), "{f}");
        let h = ui::alogo_html(Some("anthropic"), 20, false);
        assert!(h.contains("/static/logos/") && !h.contains("/static/logos/or/"), "{h}");
    }
    assert_eq!(logos::logo_file(Some("openai-or"), true), logos::logo_file(Some("openai"), true));
    assert_eq!(logos::logo_file(Some("qwen-tokenplan"), true), logos::logo_file(Some("qwen"), true));
    assert!(logos::is_mono(logos::logo_file(Some("openai"), true).as_deref()));
    assert_eq!(logos::logo_file(Some("claude code"), true).as_deref(), Some("claudecode-color.svg"));
    assert_eq!(logos::logo_file(Some("unbekannt-xyz"), true), None);
    let a = ui::alogo_html(Some("zzz-neu"), 20, true);
    assert!(a.contains("alogo round") && a.contains(" lh-") && a.contains(">Z<"), "{a}");
    // jede Datei des Index liegt im eingebetteten Static
    for f in logos::or_index_paths() {
        assert!(llmrouter::assets::Static::get(&format!("logos/{f}")).is_some(), "{f}");
    }
}

#[test]
fn ui_safe_next_and_email() {
    init_env();
    for bad in ["//evil.tld", "/\\evil.tld", "/\\/evil", "https://evil.tld", "\r\n/x", "/x\n", ""] {
        assert_eq!(ui::safe_next(Some(bad)), "/", "{bad:?}");
    }
    assert_eq!(ui::safe_next(Some("/settings/keys?x=1")), "/settings/keys?x=1");
    assert_eq!(ui::safe_next(None), "/");
    assert!(!ui::email_ok("<svg/onload=alert(1)>@x.de") && ui::email_ok("a.b+c@x-y.de"));
    assert_eq!(ui::clean_desc("Das ist ein langer erster Satz mit genug Zeichen drin. Und dann ein abgeschnittener Satz der..."),
               "Das ist ein langer erster Satz mit genug Zeichen drin.");
}

#[test]
fn ui_go_redirect_and_throttle() {
    init_env();
    let r = ui::go("/login", None, Some("Fehler äö"));
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/login?err=Fehler%20%C3%A4%C3%B6");
    let r = ui::go("/x?a=1", Some("ok"), Some("ignoriert"));
    assert_eq!(r.headers()["location"], "/x?a=1&msg=ok");
    for _ in 0..3 {
        ui::hit("t-bucket");
    }
    assert!(!ui::throttled("t-bucket", 4, 900.0) && ui::throttled("t-bucket", 3, 900.0));
}

#[test]
fn safe_next_decodes_percent_tricks() {
    init_env();
    for bad in ["/%2Fevil.example", "/%5cevil.example", "/%09/evil", "/%2fevil.example", "/%5Cevil.example", "/%0a/evil"] {
        assert_eq!(ui::safe_next(Some(bad)), "/", "{bad:?}");
    }
    assert_eq!(ui::safe_next(Some("/settings/keys?x=%2Fy")), "/settings/keys?x=%2Fy");
    assert_eq!(ui::safe_next(Some("/pfad?a=b:c")), "/pfad?a=b:c");
}

#[tokio::test]
async fn test_csrf_required_for_state_changing_with_session_cookie() {
    let app = TestApp::spawn().await;
    // Session-Cookie ohne Origin/Fetch-Metadata und ohne Token -> 403 (R1-1);
    // JSON-CT (kein Formularfeld möglich) wird von der Middleware direkt blockiert
    let r = app.client.post(app.url("/login")).header("Cookie", "lr_s=irrelevant")
        .header("content-type", "application/json").body("{}").send().await.expect("post");
    assert_eq!(r.status(), 403, "POST mit Session-Cookie ohne Origin/Token");
    // Formular-POST mit Session-Cookie aber ohne Token-Feld: Middleware lässt durch
    // (Handler verlangt das Token), hier nur sicherstellen, dass es kein 403 der Middleware ist
    let r = app.client.post(app.url("/login")).header("Cookie", "lr_s=irrelevant")
        .form(&[("email", "a@b.de")]).send().await.expect("post");
    assert_ne!(r.status(), 403, "Formular-POST wird vom Handler geprüft, nicht von der Middleware");
    // Mit Bearer-Key (ohne Session-Cookie) bleibt der API-Pfad unberührt
    let r = app.client.post(app.url("/v1/chat/completions")).header("Authorization", "Bearer x").body("{}").send().await.expect("post");
    assert_ne!(r.status(), 403);
    // Ohne Session-Cookie kein Middleware-Block auf UI-Pfad (Login ohne Session muss gehen;
    // hier nur: kein 403 von der CSRF-Schicht)
    let r = app.client.post(app.url("/login")).form(&[("email", "a@b.de")]).send().await.expect("post");
    assert_ne!(r.status(), 403, "ohne Session-Cookie kein CSRF-Block");
}

static LOGIN_WALL_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// R5-11: Pagecache – Fake-Cookies/Authorization machen Einträge nicht cachebar und fluten den Cache nicht.
#[tokio::test]
async fn test_pagecache_fake_identities_not_cached() {
    let _guard = LOGIN_WALL_LOCK.lock().await;
    let app = TestApp::spawn().await;
    llmrouter::db::set_setting("login_required", "0");
    llmrouter::web::pagecache::clear();
    // 30 GETs mit verschiedenen Fake-Cookies auf einen gecachten Pfad
    for i in 0..30 {
        let r = app.client.get(app.url("/v1/models"))
            .header("Cookie", format!("lr_s=fake-{i}"))
            .send().await.expect("get");
        assert_eq!(r.status(), 200, "öffentliche Modellliste");
    }
    let c = llmrouter::web::pagecache::stats_for_test();
    assert!(c.0 <= 2, "Fake-Einträge im Cache: {:?}", c);
    // Erfundene Header-Werte erzeugen keine eigenen Einträge: übrig bleiben http/https und mit/ohne anthropic-version
    llmrouter::web::pagecache::clear();
    for i in 0..30 {
        for (n, v) in [("x-forwarded-proto", format!("p{i}")), ("x-lr-geo", format!("g{i}")), ("x-forwarded-host", format!("h{i}.example"))] {
            assert_eq!(app.client.get(app.url("/v1/models")).header(n, v).send().await.expect("get").status(), 200);
        }
    }
    let n = llmrouter::web::pagecache::stats_for_test().0;
    assert!((1..=2).contains(&n), "{n} Einträge durch erfundene Header");
    // Anonyme (bekannte) Identität bleibt cachebar und korrekt
    let r = app.client.get(app.url("/v1/models")).send().await.expect("get");
    assert_eq!(r.status(), 200);
    let r2 = app.client.get(app.url("/v1/models")).send().await.expect("get");
    assert_eq!(r2.status(), 200);
}

#[tokio::test]
async fn test_security_audit_v281_regressions() {
    use llmrouter::ext::idp::oidc::disc;
    // OIDC url_ok_with(false) blockt Loopback, HTTP, private IPs und Link-Local
    for bad in [
        "http://localhost/.well-known/openid-configuration",
        "http://127.0.0.1:8080/token",
        "http://[::1]:8080/jwks",
        "https://127.0.0.1/token",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/jwks",
    ] {
        assert!(!disc::url_ok_with(bad, false), "muss blockiert werden: {bad}");
    }
    assert!(disc::url_ok_with("https://login.example.org/common", false));
    assert!(disc::url_ok_with("http://127.0.0.1:18080/issuer", true));

    let app = TestApp::spawn().await;
    // Page-Cache speichert /settings/* und /admin* nicht mehr
    let pw = llmrouter::security::hash_password(common::PW);
    let now = llmrouter::db::now();
    llmrouter::db::ex(
        "INSERT OR IGNORE INTO users(email, name, pw_hash, role, active, created_at) VALUES(?,?,?,?,1,?)",
        &[&"pc-rev@test.org", &"PC Rev", &pw, &"user", &now],
    );
    let c = reqwest::Client::builder().cookie_store(true).no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("client");
    let _ = c.post(app.url("/login")).form(&[("email", "pc-rev@test.org"), ("password", common::PW)]).send().await.expect("login");
    llmrouter::web::pagecache::clear();
    let r = c.get(app.url("/settings/account")).send().await.expect("settings");
    assert_eq!(r.status(), 200);
    assert_eq!(llmrouter::web::pagecache::stats_for_test().0, 0, "/settings/account darf nicht im Page-Cache landen");

    // POST /api/favorite liefert bei eingelogger Session + fehlendem/falschem CSRF 403 statt 401
    let rf = c.post(app.url("/api/favorite"))
        .header("content-type", "application/json")
        .header("x-csrf-token", "falsch")
        .body(r#"{"slug":"openai/gpt-x"}"#)
        .send().await.expect("fav");
    assert_eq!(rf.status(), 403, "ungültiges CSRF bei /api/favorite muss 403 liefern, nicht 401");
}

#[tokio::test]
async fn test_pagecache_large_response_passthrough() {
    use axum::{Router, routing::get, middleware};
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    let hits = Arc::new(AtomicUsize::new(0));
    let big = "x".repeat(6 * 1024 * 1024);
    let big_clone = big.clone();
    let hits_clone = hits.clone();
    let r = Router::new()
        .route("/v1/models", get(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let b = big_clone.clone();
            async move { ([(axum::http::header::CONTENT_TYPE, "application/json")], b) }
        }))
        .layer(middleware::from_fn(llmrouter::web::pagecache::layer));
    let up = common::FakeUpstream::spawn(r).await;
    let client = reqwest::Client::new();
    for _ in 0..2 {
        let resp = client.get(format!("{}/v1/models", up.base)).send().await.expect("get big");
        assert_eq!(resp.status(), 200, ">5 MB Antwort darf kein 500 werden");
        let body = resp.text().await.expect("body");
        assert_eq!(body.len(), big.len());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2, ">5 MB Antwort darf nicht gecacht werden");
}

#[tokio::test]
async fn test_security_audit_v282_regressions() {
    use llmrouter::ext::gw_guard::walk;
    use llmrouter::ext::observe::admin_target::valid_url;
    use llmrouter::oai_store::common::valid_upstream_id;
    use llmrouter::rcache;
    use serde_json::json;

    // Path-Traversal-Filter für sekundäre Upstream-IDs
    assert!(valid_upstream_id("file_abc-123.tmp"));
    for bad in ["", "..", "../secret", "a/b", "a\\b", "id?x=1", "id#frag", "id%2f1"] {
        assert!(!valid_upstream_id(bad), "muss abgelehnt werden: {bad}");
    }

    // Observe valid_url blockt Zugangsdaten und ungültige URLs
    assert!(valid_url("https://hooks.example.org/ingest"));
    assert!(!valid_url("https://user:pw@hooks.example.org/ingest"));
    assert!(!valid_url("ftp://hooks.example.org/ingest"));
    assert!(!valid_url("https://hooks.example.org/bad\npath"));

    // Guardrail-Walker erfasst prompt-Arrays, tool_calls[].function.arguments und tool_use.input
    let b = json!({
        "prompt": ["hello", "secret@example.org"],
        "messages": [
            {"role": "assistant", "tool_calls": [{"type": "function", "function": {"name": "f", "arguments": "{\"mail\":\"bob@example.org\"}"}}]},
            {"role": "assistant", "content": [{"type": "tool_use", "name": "t", "input": {"val": "alice@example.org"}}]},
        ]
    });
    let ts = walk::texts(&b);
    assert!(ts.iter().any(|s| s.contains("secret@example.org")), "prompt array fehlt: {ts:?}");
    assert!(ts.iter().any(|s| s.contains("bob@example.org")), "tool_calls arguments fehlt: {ts:?}");
    assert!(ts.iter().any(|s| s.contains("alice@example.org")), "tool_use input fehlt: {ts:?}");

    // Response-Cache: Policy-Fingerprint trennt Keys, provider/models/transforms trennen Keys, Multimodal deaktiviert semantischen Scope
    let b1 = json!({"model": "openai/gpt-x", "provider": {"order": ["a"]}, "messages": [{"role": "user", "content": "hi"}]});
    let b2 = json!({"model": "openai/gpt-x", "provider": {"order": ["b"]}, "messages": [{"role": "user", "content": "hi"}]});
    assert_ne!(rcache::keys_with_policy(1, "openai", &b1, "k=1").0, rcache::keys_with_policy(1, "openai", &b1, "k=2").0);
    assert_ne!(rcache::keys_with_policy(1, "openai", &b1, "k=1").0, rcache::keys_with_policy(1, "openai", &b2, "k=1").0);
    let mm = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": [{"type": "text", "text": "Was steht da?"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,AA=="}}]}]});
    let (_, scope, txt) = rcache::keys_with_policy(1, "openai", &mm, "k=1");
    assert!(scope.is_empty() && txt.is_empty(), "Multimodal darf keinen semantischen Scope erzeugen");

    // module_gate liefert für Nicht-Admins bei abgeschaltetem Modul 404 statt 303-Redirect (isoliert von login_wall).
    let _app = TestApp::spawn().await;
    llmrouter::db::set_setting("mod_teams", "0");
    let mg_router = axum::Router::new()
        .route("/admin/teams", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(llmrouter::core::features::module_gate));
    let up = common::FakeUpstream::spawn(mg_router).await;
    let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("client");
    let r = client.get(format!("{}/admin/teams", up.base)).send().await.expect("get admin teams");
    assert_eq!(r.status(), 404, "Gast darf keinen 303-Leak bekommen: {}", r.status());
}

#[test]
fn test_security_audit_v283_regressions() {
    use llmrouter::core::endpoints::{Input, validate};
    use llmrouter::core::limits::{media_inflight_cost, try_media_reserve};

    // UTF-8-Multi-Byte-Zeichen in Endpoint-Modellmustern dürfen keinen Panic auslösen
    let inp = Input {
        name: "Test".into(),
        slug: "test-utf8".into(),
        models_allow: "mod€".into(),
        ..Default::default()
    };
    let _ = validate(&inp, None);

    // Atomare try_media_reserve hält den Lock zwischen Prüfung und Inkrement
    let uid = 987_654_321i64;
    let g1 = try_media_reserve(uid, 5.0, |m, _c| m + 5.0 <= 8.0);
    assert!(g1.is_some());
    assert_eq!(media_inflight_cost(uid), 5.0);
    let g2 = try_media_reserve(uid, 5.0, |m, _c| m + 5.0 <= 8.0);
    assert!(g2.is_none(), "zweite parallele Reservierung muss am atomaren Limit scheitern");
    assert_eq!(media_inflight_cost(uid), 5.0);
    drop(g1);
    assert_eq!(media_inflight_cost(uid), 0.0);
}

#[test]
fn test_security_audit_v290_regressions() {
    use llmrouter::ext::gw_guard::pii::normalize_for_scan;
    use llmrouter::ext::security_ext::ip::{MAX_ALLOWLIST_ENTRIES, parse_allowlist};
    use llmrouter::security::{has_password_hash, hash_password, hkdf_derive, needs_password_rehash, verify_password};
    use llmrouter::ui::session::rate_key_ip;

    // HKDF Domain-Separation liefert unterschiedliche Subkeys je Label
    assert_ne!(hkdf_derive(b"lr-2fa-pending-v2"), hkdf_derive(b"lr-other-purpose"));

    // Argon2id ist neuer Standard, Verify klappt
    let h = hash_password("ein-sehr-sicheres-passwort-123!");
    assert!(h.starts_with("argon2id$"), "{h}");
    assert!(has_password_hash(&h));
    assert!(!needs_password_rehash(&h));
    assert!(verify_password("ein-sehr-sicheres-passwort-123!", Some(&h)));
    assert!(!verify_password("falsch", Some(&h)));

    // IPv6-Rate-Limit normalisiert auf /64
    assert_eq!(rate_key_ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64");
    assert_eq!(rate_key_ip("2001:db8:1:2::1"), "2001:db8:1:2::/64");
    assert_eq!(rate_key_ip("203.0.113.5"), "203.0.113.5");

    // Unicode-Normalisierung entfernt Zero-Width-Space, Soft-Hyphen & Fullwidth
    assert_eq!(normalize_for_scan("ｓ\u{200B}ｋ\u{00AD}-test\u{FEFF}"), "sk-test");

    // IP-Allowlist begrenzt Eintragsanzahl auf MAX_ALLOWLIST_ENTRIES
    let too_many = (1..=MAX_ALLOWLIST_ENTRIES + 1).map(|i| format!("10.0.0.{i}")).collect::<Vec<_>>().join(",");
    assert!(parse_allowlist(&too_many).is_err());
}
