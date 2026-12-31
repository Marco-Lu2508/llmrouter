//! Admin-UI für alle Enterprise-v3-Funktionen (`/admin/enterprise`).
//!
//! Strenge CSP (`script-src 'self'`, kein Inline-JS), CSRF- & Admin-Schutz über `ui::need_user`.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::db::{self, Row, RowExt};
use crate::security::Session;
use crate::ui::{self, ReqInfo};

use super::admin_auth::{Admin, AdminJson};
use super::audit_chain;

/// Geheimnisse, die nur geschrieben, aber nie angezeigt werden (Formularfeld → Setting, Fernet-verschlüsselt).
const SECRET_FIELDS: [(&str, &str); 9] = [
    ("search_api_key", "search_api_key_enc"),
    ("vault_token", "vault_token_enc"),
    ("mail_api_key", "mail_api_key_enc"),
    ("paypal_client_secret", "paypal_client_secret_enc"),
    ("stripe_webhook_secret", "stripe_webhook_secret_enc"),
    ("sepa_webhook_secret", "sepa_webhook_secret_enc"),
    ("payment_webhook_secret", "payment_webhook_secret_enc"),
    ("cluster_sync_secret", "cluster_sync_secret_enc"),
    ("saml_idp_cert", "saml_idp_pubkey_der_b64"),
];

fn ctx_for() -> Map<String, Value> {
    let conn = db::conn().ok();
    let chain = conn.as_deref().map(audit_chain::verify_conn);
    let cnt = |tbl: &str| -> i64 {
        let sql = format!("SELECT COUNT(*) n FROM {tbl}");
        db::q1(&sql, &[]).map(|r| r.i64("n")).unwrap_or(0)
    };
    let mut ctx = Map::new();
    ctx.insert("title".into(), json!("Enterprise"));
    ctx.insert("active".into(), json!("enterprise"));
    ctx.insert("chain_ok".into(), json!(chain.as_ref().is_some_and(|c| c.ok)));
    ctx.insert("chain_checked".into(), json!(chain.as_ref().map(|c| c.checked).unwrap_or(0)));
    ctx.insert("chain_error".into(), json!(chain.and_then(|c| c.first_error).unwrap_or_default()));
    ctx.insert(
        "counts".into(),
        json!({
            "receipts": cnt("usage_receipts"),
            "ephemeral": cnt("ephemeral_keys"),
            "cel": cnt("cel_rules"),
            "prompts": cnt("prompts"),
            "projects": cnt("projects"),
            "agents": cnt("a2a_agents"),
            "alerts": cnt("alert_rules"),
            "tag_budgets": cnt("tag_budgets"),
            "model_budgets": cnt("model_budgets"),
            "shadow_rules": cnt("shadow_rules"),
            "access_groups": cnt("access_groups"),
            "team_keys": cnt("team_provider_keys"),
            "subscriptions": cnt("user_subscriptions"),
            "boosts": cnt("temp_budget_boosts"),
            "user_groups": cnt("user_groups"),
            "ext_guardrails": cnt("external_guardrails"),
            "a2a_agents": cnt("a2a_agents"),
            "a2a_grants": cnt("a2a_grants"),
            "mcp_logs": cnt("mcp_tool_logs"),
        }),
    );
    let alerts_rows = {
        let mut rows = db::q("SELECT id, channel, url, COALESCE(url_enc,'') AS url_enc, event_filter, enabled, min_severity, link_url, throttle_seconds, repeat_seconds, managed, name FROM alert_rules ORDER BY id DESC LIMIT 50", &[]);
        for r in rows.iter_mut() {
            let eff = super::declarative::alert_url_of(r.str("url"), r.str("url_enc"));
            r.insert("url".into(), serde_json::json!(super::declarative::redact_value(&eff)));
        }
        rows
    };
    ctx.insert(
        "rows".into(),
        json!({
            "cel": db::q("SELECT id, name, expr, action, priority, enabled FROM cel_rules ORDER BY priority ASC, id ASC LIMIT 50", &[]),
            "shadow": db::q("SELECT id, source_model, target_model, target_geo, sample_pct, max_daily_cost, enabled FROM shadow_rules ORDER BY id DESC LIMIT 50", &[]),
            "alerts": alerts_rows,
            "access_groups": db::q("SELECT name, models_json, mcp_json, agents_json FROM access_groups ORDER BY name ASC LIMIT 50", &[]),
            "group_assignments": super::access_groups::assignments().into_iter().take(50).map(|(t, g)| json!({"target": t, "group": g})).collect::<Vec<_>>(),
            "subscriptions": db::q("SELECT user_id, plan_name, quota_usd, used_usd, reset_at FROM user_subscriptions ORDER BY user_id ASC LIMIT 50", &[]),
            "team_keys": db::q("SELECT team_id, provider, updated_at FROM team_provider_keys ORDER BY team_id ASC, provider ASC LIMIT 50", &[]),
            "tag_budgets": db::q("SELECT tag, max_daily_cost, spent_today FROM tag_budgets ORDER BY tag ASC LIMIT 50", &[]),
            "model_budgets": db::q("SELECT key_id, model_slug, max_daily_cost FROM model_budgets ORDER BY key_id ASC, model_slug ASC LIMIT 50", &[]),
            "boosts": db::q("SELECT id, scope, extra_cost, expires_at, note FROM temp_budget_boosts ORDER BY id DESC LIMIT 50", &[]),
            "user_groups": db::q("SELECT name, ratio, description FROM user_groups ORDER BY name ASC LIMIT 50", &[]),
            "ext_guardrails": db::q("SELECT id, engine, url, on_error, enabled, geo, zdr, language, direction, managed, threshold, timeout_ms FROM external_guardrails ORDER BY id DESC LIMIT 50", &[]),
            "a2a_agents": db::q("SELECT id, slug, name, endpoint_url, enabled FROM a2a_agents ORDER BY slug ASC LIMIT 50", &[]),
            "a2a_grants": db::q("SELECT agent_id, key_id FROM a2a_grants ORDER BY agent_id ASC, key_id ASC LIMIT 50", &[]),
            "shadow_results": db::q("SELECT id, ts, primary_model, shadow_model, primary_ms, shadow_ms, primary_cost, shadow_cost, shadow_status FROM shadow_results ORDER BY ts DESC LIMIT 20", &[]),
            "deliveries": super::alerts::recent_deliveries().into_iter().take(20).collect::<Vec<_>>(),
        }),
    );
    insert_names(&mut ctx);
    // M2: abgelaufenes IdP-Zertifikat auf der Admin-Seite sichtbar machen (Login bleibt erlaubt, aber der
    // Admin soll es sehen und ersetzen). Nur lesend, keine Sperre.
    let saml_cert_expired = {
        let raw = db::get_setting("saml_idp_pubkey_der_b64");
        let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, clean.as_bytes())
            .map(|der| super::saml::cert_expired(&der, db::now() as i64))
            .unwrap_or(false)
    };
    ctx.insert("saml_cert_expired".into(), json!(saml_cert_expired));
    ctx.insert(
        "secrets_set".into(),
        Value::Object(SECRET_FIELDS.iter().map(|(f, k)| (f.to_string(), json!(!db::get_setting(k).trim().is_empty()))).collect()),
    );
    ctx.insert(
        "cfg".into(),
        json!({
            "loop_breaker_on": db::get_setting("loop_breaker_on") == "1",
            "output_guardrails_on": db::get_setting("output_guardrails_on") == "1",
            "canary_firewall_on": db::get_setting("canary_firewall_on") == "1",
            "pii_vault_on": db::get_setting("pii_vault_on") == "1",
            "pii_vault_kinds": super::pii_vault::kinds(),
            "pii_vault_terms": db::get_setting("pii_vault_terms"),
            "wasm_sandbox_on": db::get_setting("wasm_sandbox_on") == "1",
            "wasm_max_fuel": db::get_setting("wasm_max_fuel"),
            "admin_private_only": db::get_setting("admin_private_only") == "1",
            "idp_jwt_api_on": db::get_setting("idp_jwt_api_on") == "1",
            "idp_jwt_jwks_url": db::get_setting("idp_jwt_jwks_url"),
            "idp_jwt_iss": db::get_setting("idp_jwt_iss"),
            "idp_jwt_aud": db::get_setting("idp_jwt_aud"),
            "webhook_require_timestamp": db::get_setting("webhook_require_timestamp") != "0",
            "log_retention_days": db::get_setting("log_retention_days"),
            "required_params": db::get_setting("required_params"),
            "search_provider": db::get_setting("search_provider"),
            "search_geo": db::get_setting("search_geo"),
            "mcp_default_geo": db::get_setting("mcp_default_geo"),
            "a2a_default_geo": db::get_setting("a2a_default_geo"),
            "search_zdr": db::get_setting("search_zdr") == "1",
            "mcp_default_zdr": db::get_setting("mcp_default_zdr") == "1",
            "a2a_default_zdr": db::get_setting("a2a_default_zdr") == "1",
            "saml_sp_entity_id": db::get_setting("saml_sp_entity_id"),
            "saml_acs_url": db::get_setting("saml_acs_url"),
            "saml_idp_sso_url": db::get_setting("saml_idp_sso_url"),
            "saml_idp_entity_id": db::get_setting("saml_idp_entity_id"),
            "oauth_allowed_hosts": db::get_setting("oauth_allowed_hosts"),
            "webauthn_rp_id": db::get_setting("webauthn_rp_id"),
            "webauthn_origin": db::get_setting("webauthn_origin"),
            "vault_addr": db::get_setting("vault_addr"),
            "lan_allowlist": db::get_setting("lan_allowlist"),
            "routing_mode": db::get_setting("routing_mode"),
            "cascade_models": db::get_setting("cascade_models"),
            "mail_api_url": db::get_setting("mail_api_url"),
            "mail_from": db::get_setting("mail_from"),
            "mail_alert_to": db::get_setting("mail_alert_to"),
            "paypal_client_id": db::get_setting("paypal_client_id"),
            "paypal_webhook_id": db::get_setting("paypal_webhook_id"),
            "search_base_url": db::get_setting("search_base_url"),
            "sepa_eur_to_usd_rate": db::get_setting("sepa_eur_to_usd_rate"),
        }),
    );
    ctx
}

/// GET /admin/enterprise
pub async fn page(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (u, s) = match ui::need_user(&info, true, None) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if u.str("role") != "admin" {
        return (StatusCode::FORBIDDEN, "Admin erforderlich").into_response();
    }
    ui::render(&info, "ext/v3/admin.html", Some(&u), Some(&s), 200, ctx_for())
}

fn validate_setting_url(key: &str, raw: &str) -> Result<(), String> {
    validate_url_with(key, raw, &db::get_setting("lan_allowlist"))
}

/// `lan`: die LAN-Allowlist, die nach dem Speichern gilt.
fn validate_url_with(key: &str, raw: &str, lan: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }
    let u = url::Url::parse(raw).map_err(|_| format!("{key}: ungültige URL"))?;
    let host = u.host_str().unwrap_or("");
    if host.is_empty() {
        return Err(format!("{key}: Host fehlt"));
    }
    // Dieselbe Regel wie `net::public` beim Abruf: http:// nur für freigegebene Hosts, auch Loopback braucht den Eintrag.
    // Debug-Builds (Tests) sprechen mit lokalen Fake-Servern.
    let http_ok = crate::net::public::host_allowed_with(host, lan) || (cfg!(debug_assertions) && crate::net::public::is_loopback_host(host));
    if u.scheme() != "https" && !(u.scheme() == "http" && http_ok) {
        return Err(format!("{key}: nur https:// erlaubt (http:// nur für Hosts aus der LAN-Allowlist)"));
    }
    if u.username() != "" || u.password().is_some() {
        return Err(format!("{key}: eingebettete Zugangsdaten nicht erlaubt"));
    }
    if key == "webauthn_origin" && ((u.path() != "/" && !u.path().is_empty()) || u.query().is_some() || u.fragment().is_some()) {
        return Err(format!("{key}: muss ein reiner Origin ohne Pfad/Query/Fragment sein"));
    }
    Ok(())
}

/// Formular abgelehnt: Seite mit Fehlermeldung.
fn refuse(info: &ReqInfo, u: &Row, s: &Session, why: &str) -> Response {
    let mut ctx = ctx_for();
    ctx.insert("errmsg".into(), json!(why));
    ui::render(info, "ext/v3/admin.html", Some(u), Some(s), 400, ctx)
}

/// Auswahllisten der Formulare (`pick`) und Klartext-Namen für die Tabellen (`names["user:3"]`).
fn insert_names(ctx: &mut Map<String, Value>) {
    let mut names = Map::new();
    let mut list = |kind: &str, sql: &str| -> Vec<Value> {
        db::q(sql, &[])
            .iter()
            .map(|r| {
                let (id, name) = (r.i64("id"), r.str("name"));
                names.insert(format!("{kind}:{id}"), json!(name));
                json!({"id": id, "name": name})
            })
            .collect()
    };
    let teams = list("team", "SELECT id, name FROM teams ORDER BY name COLLATE NOCASE");
    let users = list("user", "SELECT id, email || CASE WHEN active=1 THEN '' ELSE ' (–)' END AS name FROM users ORDER BY email COLLATE NOCASE");
    let agents = list("agent", "SELECT id, name || ' (' || slug || ')' AS name FROM a2a_agents ORDER BY name COLLATE NOCASE");
    let keys = list(
        "key",
        "SELECT k.id AS id, COALESCE(NULLIF(k.name, ''), k.prefix) || ' · ' || COALESCE(u.email, '–') || ' (#' || k.id || ')' AS name \
         FROM api_keys k LEFT JOIN users u ON u.id = k.user_id WHERE k.active = 1 ORDER BY u.email COLLATE NOCASE, k.name COLLATE NOCASE",
    );
    let col = |sql: &str| db::q(sql, &[]).iter().map(|r| r.str("v").to_string()).collect::<Vec<_>>();
    let (models, providers) = (col("SELECT slug AS v FROM models ORDER BY slug"), col("SELECT name AS v FROM providers ORDER BY name"));
    ctx.insert("pick".into(), json!({"teams": teams, "users": users, "agents": agents, "keys": keys, "models": models, "providers": providers}));
    ctx.insert("names".into(), Value::Object(names));
}

/// POST /admin/enterprise
pub async fn save(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "Formular zu groß").into_response(),
    };
    let pairs: std::collections::HashMap<String, String> = url::form_urlencoded::parse(&bytes)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let (u, s) = match ui::need_user(&info, true, pairs.get("csrf").map(String::as_str)) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if u.str("role") != "admin" {
        return (StatusCode::FORBIDDEN, "Admin erforderlich").into_response();
    }
    // Deklarativ verwaltete Einstellungen/Geheimnisse sind gesperrt (409 = Konflikt mit der Datei).
    {
        let mut gesperrt: Vec<String> = Vec::new();
        for (field, key) in SECRET_FIELDS {
            if pairs.contains_key(field) && super::declarative::is_managed("setting", key) {
                gesperrt.push(key.to_string());
            }
        }
        for k in ["wasm_max_fuel", "cascade_models", "sepa_eur_to_usd_rate", "loop_breaker_on", "output_guardrails_on", "canary_firewall_on", "pii_vault_on", "pii_vault_terms", "pii_vault_kinds", "log_retention_days", "lan_allowlist", "oauth_allowed_hosts", "saml_idp_cert", "saml_idp_pubkey_der_b64"] {
            if pairs.contains_key(k) && super::declarative::is_managed("setting", k) {
                gesperrt.push(k.to_string());
            }
        }
        if !gesperrt.is_empty() {
            return refuse(&info, &u, &s, &super::declarative::managed_msg("setting", &gesperrt.join(", ")));
        }
    }
    // URL-Felder vor dem Speichern strikt validieren (Fail-Closed).
    let url_keys = ["saml_acs_url", "saml_idp_sso_url", "webauthn_origin", "vault_addr", "mail_api_url", "search_base_url", "idp_jwt_jwks_url"];
    let lan = pairs.get("lan_allowlist").cloned().unwrap_or_else(|| db::get_setting("lan_allowlist"));
    for k in url_keys {
        if let Some(v) = pairs.get(k) {
            let trimmed = v.trim();
            if let Err(err_msg) = validate_url_with(k, trimmed, &lan) {
                return refuse(&info, &u, &s, &err_msg);
            }
        }
    }
    // Alles prüfen, bevor irgendetwas gespeichert wird.
    let jwt_field = |k: &str| pairs.get(k).map_or_else(|| db::get_setting(k), |v| v.trim().to_string());
    if pairs.contains_key("idp_jwt_api_on") && ["idp_jwt_jwks_url", "idp_jwt_iss", "idp_jwt_aud"].iter().any(|k| jwt_field(k).is_empty()) {
        return refuse(&info, &u, &s, "IdP-JWT-Anmeldung braucht JWKS-URL, Issuer und Audience");
    }
    let saml_cert = match pairs.get("saml_idp_cert").map(|x| x.trim()).filter(|x| !x.is_empty() && *x != "-") {
        Some(raw) => match super::saml::normalize_idp_key(raw) {
            Ok(b64) => Some(b64),
            Err(m) => return refuse(&info, &u, &s, m),
        },
        None => None,
    };
    // Ohne Entity-ID des IdP prüft die Anmeldung den Aussteller nicht. Bestehende Installationen laufen mit Warnung weiter,
    // neu gespeichert wird nur noch mit.
    let saml_field = |k: &str| pairs.get(k).map_or_else(|| db::get_setting(k), |v| v.trim().to_string());
    let cert_stays = pairs.get("saml_idp_cert").is_none_or(|v| v.trim() != "-") && !db::get_setting("saml_idp_pubkey_der_b64").trim().is_empty();
    let saml_configured = !saml_field("saml_idp_sso_url").is_empty() || saml_cert.is_some() || cert_stays;
    if saml_configured && saml_field("saml_idp_entity_id").trim().is_empty() {
        return refuse(&info, &u, &s, "SAML IdP Entity ID fehlt – bitte eintragen (wird beim Login als Issuer geprüft)");
    }
    let eur = pairs.get("sepa_eur_to_usd_rate").map(|x| x.trim().replace(',', ".")).unwrap_or_default();
    if !eur.is_empty() && !eur.parse::<f64>().is_ok_and(|r| r.is_finite() && r > 0.0 && r < 10.0) {
        return refuse(&info, &u, &s, "sepa_eur_to_usd_rate: ungültiger Kurs");
    }
    let cascade = match super::cascade::parse_list(pairs.get("cascade_models").map(String::as_str).unwrap_or("")) {
        Ok(l) => l.join(", "),
        Err(m) => return refuse(&info, &u, &s, &m),
    };
    let fuel = pairs.get("wasm_max_fuel").map(|x| x.trim()).unwrap_or("");
    if !fuel.is_empty() && !fuel.parse::<u64>().is_ok_and(|f| (1_000..=super::wasm_sandbox::FUEL_CEILING).contains(&f)) {
        return refuse(&info, &u, &s, "WASM-Rechenlimit: ganze Zahl von 1.000 bis 100.000.000");
    }
    let ret = pairs.get("log_retention_days").map(|x| x.trim()).unwrap_or("");
    if !ret.is_empty() && !ret.parse::<u32>().is_ok_and(|d| d >= super::retention::MIN_DAYS) {
        return refuse(&info, &u, &s, "Log-Aufbewahrung: mindestens 35 Tage oder leer (nie löschen)");
    }
    if let Err(why) = super::pii_vault::validate_terms(pairs.get("pii_vault_terms").map(|t| t.trim()).unwrap_or("")) {
        return refuse(&info, &u, &s, &why);
    }
    // Ungültige Einträge ablehnen statt weglassen: Eine dadurch leere Liste hieße „alle Domains erlaubt“.
    let oauth_hosts: Option<Vec<String>> = pairs.get("oauth_allowed_hosts").map(|v| v.split([',', '\n', ';']).map(|h| h.trim().to_lowercase()).filter(|h| !h.is_empty()).collect());
    if let Some(h) = oauth_hosts.iter().flatten().find(|h| h.contains(['/', ':', '@']) || h.contains(char::is_whitespace) || h.len() > 253) {
        return refuse(&info, &u, &s, &format!("OAuth-Domains: „{h}“ ist kein Hostname (nur z. B. app.example.com oder *.example.com)"));
    }
    db::set_setting("wasm_max_fuel", fuel);
    if pairs.contains_key("cascade_models") {
        db::set_setting("cascade_models", &cascade);
    }
    if pairs.contains_key("sepa_eur_to_usd_rate") {
        db::set_setting("sepa_eur_to_usd_rate", &eur);
    }
    // Leer = unverändert, „-“ = löschen.
    let mut changed: Vec<&str> = Vec::new();
    for (field, key) in SECRET_FIELDS {
        let val = pairs.get(field).map(|x| x.trim()).unwrap_or("");
        match (val, &saml_cert) {
            ("", _) => continue,
            ("-", _) => db::set_setting(key, ""),
            (_, Some(b64)) if field == "saml_idp_cert" => db::set_setting(key, b64),
            (v, _) => db::set_setting(key, &crate::security::encrypt(v)),
        }
        changed.push(field);
    }
    if !changed.is_empty() {
        db::audit("enterprise_secrets_save", json!({"fields": changed}), Some(u.i64("id")));
    }
    let flag = |k: &str| if matches!(pairs.get(k).map(String::as_str), Some("1" | "on")) { "1" } else { "0" };
    db::set_setting("loop_breaker_on", flag("loop_breaker_on"));
    db::set_setting("output_guardrails_on", flag("output_guardrails_on"));
    db::set_setting("canary_firewall_on", flag("canary_firewall_on"));
    db::set_setting("pii_vault_on", flag("pii_vault_on"));
    if pairs.contains_key("pii_vault_kinds_set") {
        let on: Vec<&str> = crate::ext::gw_guard::pii::KINDS.iter().copied().filter(|k| flag(&format!("pii_vault_kind_{k}")) == "1").collect();
        // Nichts angekreuzt heißt nichts, leer hieße Standard
        db::set_setting("pii_vault_kinds", if on.is_empty() { "none".to_string() } else { on.join(",") }.as_str());
    }
    if let Some(t) = pairs.get("pii_vault_terms") {
        db::set_setting("pii_vault_terms", t.trim());
    }
    db::set_setting("wasm_sandbox_on", flag("wasm_sandbox_on"));
    db::set_setting("admin_private_only", flag("admin_private_only"));
    db::set_setting("idp_jwt_api_on", flag("idp_jwt_api_on"));
    db::set_setting("webhook_require_timestamp", flag("webhook_require_timestamp"));
    db::set_setting("log_retention_days", ret);
    db::set_setting("required_params", pairs.get("required_params").map(|x| x.trim()).unwrap_or(""));
    let sp = pairs.get("search_provider").map(|x| x.trim()).unwrap_or("");
    if sp.is_empty() || super::SEARCH_PROVIDERS.contains(&sp) {
        db::set_setting("search_provider", sp);
    }
    for k in ["search_geo", "mcp_default_geo", "a2a_default_geo"] {
        let g = pairs.get(k).map(|x| x.trim()).unwrap_or("");
        if g.is_empty() || crate::core::geo::norm(g) == Some(g) {
            db::set_setting(k, g);
        }
    }
    for k in ["search_zdr", "mcp_default_zdr", "a2a_default_zdr"] {
        db::set_setting(k, flag(k));
    }
    for k in ["idp_jwt_iss", "idp_jwt_aud", "saml_sp_entity_id", "saml_idp_entity_id", "webauthn_rp_id", "mail_from", "mail_alert_to", "paypal_client_id", "paypal_webhook_id"] {
        if let Some(v) = pairs.get(k) {
            db::set_setting(k, v.trim());
        }
    }
    if let Some(rm) = pairs.get("routing_mode").map(|x| x.trim())
        && matches!(rm, "" | "default" | "off" | "adaptive" | "keys" | "both")
    {
        db::set_setting("routing_mode", rm);
    }
    if let Some(oa) = oauth_hosts {
        db::set_setting("oauth_allowed_hosts", &oa.join(","));
        db::audit("oauth_allowed_hosts_update", json!({"hosts": oa}), Some(u.i64("id")));
    }
    if let Some(la) = pairs.get("lan_allowlist") {
        let cleaned: Vec<String> = la
            .split([',', '\n', ';'])
            .map(|h| h.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_lowercase())
            .filter(|h| !h.is_empty() && !h.contains('*') && !h.contains('/') && h.len() <= 253)
            .collect();
        let joined = cleaned.join(",");
        db::set_setting("lan_allowlist", &joined);
        db::audit("lan_allowlist_update", json!({"hosts": cleaned}), Some(u.i64("id")));
    }
    for k in url_keys {
        if let Some(v) = pairs.get(k) {
            let trimmed = v.trim();
            let store = if k == "webauthn_origin" { trimmed.trim_end_matches('/') } else { trimmed };
            db::set_setting(k, store);
        }
    }
    db::audit("enterprise_settings_save", "v3 switches updated", Some(u.i64("id")));
    crate::web::pagecache::clear();
    let mut ctx = ctx_for();
    ctx.insert("msg".into(), json!("Gespeichert."));
    ui::render(&info, "ext/v3/admin.html", Some(&u), Some(&s), 200, ctx)
}

fn bad(msg: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, axum::Json(json!({"error": msg.into()}))).into_response()
}

fn not_found(msg: &str) -> Response {
    (StatusCode::NOT_FOUND, axum::Json(json!({"error": msg}))).into_response()
}

/// Ergebnis eines Schreibzugriffs: DB-Fehler (Duplikat, fehlende Referenz) nie als Erfolg melden.
pub(super) fn written<T>(r: rusqlite::Result<T>, conflict: &str) -> Result<T, Response> {
    r.map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
            (StatusCode::CONFLICT, axum::Json(json!({"error": conflict}))).into_response()
        }
        e => {
            tracing::error!("Enterprise-API: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "database error"}))).into_response()
        }
    })
}

/// GET /api/v1/admin/alerts/deliveries
pub async fn alert_deliveries(Admin(_): Admin) -> Response {
    (StatusCode::OK, axum::Json(json!({"data": super::alerts::recent_deliveries()}))).into_response()
}

/// GET /api/v1/admin/shadow/results
pub async fn shadow_results(Admin(_): Admin) -> Response {
    let rows = db::q("SELECT * FROM shadow_results ORDER BY ts DESC LIMIT 100", &[]);
    (StatusCode::OK, axum::Json(json!({"data": rows}))).into_response()
}

/// GET /api/v1/admin/enterprise/access-groups
pub async fn list_access_groups(Admin(_): Admin) -> Response {
    let rows = db::q("SELECT name, models_json, mcp_json, agents_json, updated_at FROM access_groups ORDER BY name ASC", &[]);
    (StatusCode::OK, axum::Json(json!({"data": rows}))).into_response()
}

/// POST /api/v1/admin/enterprise/access-groups
pub async fn upsert_access_group(AdminJson(admin, v): AdminJson) -> Response {
    let name = v.get("name").and_then(Value::as_str).unwrap_or("").trim();
    if name.is_empty() || name.len() > 80 {
        return bad("name required (1..80)");
    }
    let str_vec = |k: &str| -> Vec<String> {
        v.get(k)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default()
    };
    super::access_groups::upsert(name, &str_vec("models"), &str_vec("mcp_servers"), &str_vec("agents"));
    db::audit("access_group_upsert", json!({"name": name}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "name": name}))).into_response()
}

/// POST /api/v1/admin/enterprise/access-group-assignments — `{"target": "key:7" | "user:3", "group": "devs"}`
pub async fn assign_access_group(AdminJson(admin, v): AdminJson) -> Response {
    let target_s = v.get("target").and_then(Value::as_str).unwrap_or("").trim();
    let group = v.get("group").and_then(Value::as_str).unwrap_or("").trim();
    let Some(target) = super::access_groups::Target::parse(target_s) else {
        return bad("target must be 'user:<id>' or 'key:<id>'");
    };
    if !target.exists() {
        return not_found("target not found");
    }
    if super::access_groups::get(group).is_none() {
        return not_found("access group not found");
    }
    super::access_groups::assign(target, group);
    db::audit("access_group_assign", json!({"target": target_s, "group": group}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "target": target_s, "group": group}))).into_response()
}

/// DELETE /api/v1/admin/enterprise/access-group-assignments/{target}
pub async fn unassign_access_group(axum::extract::Path(target_s): axum::extract::Path<String>, Admin(admin): Admin) -> Response {
    let Some(target) = super::access_groups::Target::parse(&target_s) else {
        return bad("target must be 'user:<id>' or 'key:<id>'");
    };
    if !super::access_groups::unassign(target) {
        return not_found("not found");
    }
    db::audit("access_group_unassign", json!({"target": target_s}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": target_s}))).into_response()
}

/// DELETE /api/v1/admin/enterprise/subscriptions/{user_id}
pub async fn delete_subscription(axum::extract::Path(uid): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    if db::ex_count("DELETE FROM user_subscriptions WHERE user_id=?", &[&uid]) == 0 {
        return not_found("not found");
    }
    db::audit("subscription_delete", json!({"user_id": uid}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": uid}))).into_response()
}

/// GET /api/v1/admin/enterprise/subscriptions
pub async fn list_subscriptions(Admin(_): Admin) -> Response {
    let rows = db::q("SELECT user_id, plan_name, quota_usd, used_usd, reset_at, period_days, updated_at FROM user_subscriptions ORDER BY user_id ASC", &[]);
    (StatusCode::OK, axum::Json(json!({"data": rows}))).into_response()
}

/// POST /api/v1/admin/enterprise/subscriptions
pub async fn assign_subscription(AdminJson(admin, v): AdminJson) -> Response {
    let uid = v.get("user_id").and_then(Value::as_i64).unwrap_or(0);
    let plan = v.get("plan_name").and_then(Value::as_str).unwrap_or("").trim();
    let quota = v.get("monthly_quota_usd").and_then(Value::as_f64).unwrap_or(-1.0);
    let days = v.get("period_days").and_then(Value::as_f64).unwrap_or(30.0);
    if uid <= 0 || plan.is_empty() {
        return bad("user_id and plan_name required");
    }
    if db::q1("SELECT 1 FROM users WHERE id=?", &[&uid]).is_none() {
        return not_found("user_id not found");
    }
    match super::subscriptions_api::assign_plan(uid, plan, quota, days) {
        Ok(reset_at) => {
            db::audit("subscription_assign", json!({"user_id": uid, "plan": plan, "quota_usd": quota}), Some(admin.i64("id")));
            (StatusCode::OK, axum::Json(json!({"ok": true, "user_id": uid, "plan_name": plan, "reset_at": reset_at}))).into_response()
        }
        Err(m) => bad(m),
    }
}

/// POST /api/v1/admin/enterprise/team-keys — setzt einen Team-BYOK-Key verschlüsselt (keine Klartext-Rückgabe!).
pub async fn put_team_key_api(AdminJson(admin, v): AdminJson) -> Response {
    let team_id = v.get("team_id").and_then(Value::as_i64).unwrap_or(0);
    let provider = v.get("provider").and_then(Value::as_str).unwrap_or("");
    let raw_key = v.get("api_key").and_then(Value::as_str).unwrap_or("");
    if team_id <= 0 {
        return bad("team_id required");
    }
    match super::byok_teams::put_team_key(team_id, provider, raw_key, admin.i64("id"), true) {
        Ok(()) => {
            db::audit("team_byok_set", json!({"team_id": team_id, "provider": provider.trim()}), Some(admin.i64("id")));
            (StatusCode::OK, axum::Json(json!({"ok": true, "team_id": team_id, "provider": provider.trim()}))).into_response()
        }
        Err(m) => bad(m),
    }
}

/// POST /api/v1/admin/enterprise/alert-rules — legt eine Alert-Regel mit SSRF-geprüfter URL an.
pub async fn create_alert_rule(AdminJson(admin, v): AdminJson) -> Response {
    let channel = v.get("channel").and_then(Value::as_str).unwrap_or("webhook").trim();
    let url_s = v.get("url").and_then(Value::as_str).unwrap_or("").trim();
    let event_filter = v.get("event_filter").and_then(Value::as_str).unwrap_or("").trim();
    let secret = v.get("secret").and_then(Value::as_str).unwrap_or("").trim();
    let name = v.get("name").and_then(Value::as_str).unwrap_or("").trim();
    let min_severity = v.get("min_severity").and_then(Value::as_str).unwrap_or("").trim();
    let link_url = v.get("link_url").and_then(Value::as_str).unwrap_or("").trim();
    let throttle = v.get("throttle_seconds").and_then(Value::as_i64).unwrap_or(0).clamp(0, 86_400);
    let repeat = v.get("repeat_seconds").and_then(Value::as_i64).unwrap_or(0).clamp(0, 86_400);
    if url_s.is_empty() {
        return bad("url required");
    }
    if !matches!(channel, "webhook" | "slack" | "discord" | "teams" | "pagerduty") {
        return bad("channel must be webhook, slack, discord, teams or pagerduty");
    }
    if channel == "pagerduty" && secret.is_empty() {
        return bad("pagerduty needs the integration routing key in 'secret'");
    }
    if !min_severity.is_empty() && !matches!(min_severity, "info" | "low" | "warning" | "high" | "error" | "critical") {
        return bad("min_severity must be info, low, warning, high, error or critical");
    }
    if !link_url.is_empty()
        && let Err(m) = validate_setting_url("alert_link_url", link_url)
    {
        return bad(m);
    }
    if let Err(m) = validate_setting_url("alert_url", url_s) {
        return bad(m);
    }
    let enabled = i64::from(!matches!(v.get("enabled"), Some(Value::Bool(false))));
    let sec_enc = if secret.is_empty() { String::new() } else { crate::security::encrypt(secret) };
    // Webhook-URL ist selbst ein Geheimnis: nur verschlüsselt speichern (url bleibt leer,
    // Env-Aufruf nutzt alert_url_of). Anzeige in der Oberfläche kürzt auf Host.
    let url_enc = crate::security::encrypt(url_s);
    let id = match written(db::try_ex(
        "INSERT INTO alert_rules(channel, url, url_enc, secret_enc, event_filter, enabled, created_at, min_severity, link_url, throttle_seconds, repeat_seconds, managed, name) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?)",
        &[&channel, &url_s, &url_enc, &sec_enc, &event_filter, &enabled, &db::now(), &min_severity, &link_url, &throttle, &repeat, &name],
    ), "alert rule conflict") {
        Ok(i) => i,
        Err(r) => return r,
    };
    db::audit("alert_rule_create", json!({"id": id, "channel": channel, "name": name, "min_severity": min_severity}), Some(admin.i64("id")));
    (StatusCode::CREATED, axum::Json(json!({"ok": true, "id": id}))).into_response()
}

/// POST /api/v1/admin/enterprise/alert-rules/{id}/test — Testnachricht an genau diese Regel.
pub async fn test_alert_rule(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    let Some(r) = db::q1("SELECT id, channel, url, COALESCE(url_enc,'') AS url_enc, secret_enc, link_url FROM alert_rules WHERE id=?", &[&id]) else {
        return not_found("not found");
    };
    let channel = r.str("channel").to_string();
    let link = r.str("link_url").to_string();
    super::alerts::deliver_test(id, &channel, &super::declarative::alert_url_of(r.str("url"), r.str("url_enc")), r.opt_str("secret_enc"), &link);
    db::audit("alert_rule_test", json!({"id": id, "channel": channel}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "id": id, "queued": true}))).into_response()
}

/// POST /api/v1/admin/enterprise/shadow-rules — legt eine Shadow-Traffic-Regel an.
pub async fn create_shadow_rule(AdminJson(admin, v): AdminJson) -> Response {
    let src = v.get("source_model").and_then(Value::as_str).unwrap_or("").trim();
    let dst = v.get("target_model").and_then(Value::as_str).unwrap_or("").trim();
    let geo = v.get("target_geo").and_then(Value::as_str).unwrap_or("global").trim();
    let pct = v.get("sample_pct").and_then(Value::as_f64).unwrap_or(0.0).clamp(0.0, 100.0);
    // Shadow-Requests bezahlt der Betreiber, kein Nutzer. 0 hieße „unbegrenzt“ – deshalb ist ein Deckel Pflicht.
    let cap = v.get("max_daily_cost").and_then(Value::as_f64).unwrap_or(1.0);
    if !cap.is_finite() || cap <= 0.0 {
        return bad("max_daily_cost must be greater than 0");
    }
    if src.is_empty() || dst.is_empty() || !matches!(geo, "global" | "eu" | "local") {
        return bad("invalid shadow rule fields");
    }
    let id = match written(db::try_ex(
        "INSERT INTO shadow_rules(source_model, target_model, target_geo, sample_pct, max_daily_cost, enabled) VALUES(?,?,?,?,?,1)",
        &[&src, &dst, &geo, &pct, &cap],
    ), "shadow rule conflict") {
        Ok(i) => i,
        Err(r) => return r,
    };
    db::audit("shadow_rule_create", json!({"id": id, "source": src, "target": dst}), Some(admin.i64("id")));
    (StatusCode::CREATED, axum::Json(json!({"ok": true, "id": id}))).into_response()
}

/// POST /api/v1/admin/enterprise/cel-rules — legt eine CEL-Policy-Regel an.
pub async fn create_cel_rule(AdminJson(admin, v): AdminJson) -> Response {
    let name = v.get("name").and_then(Value::as_str).unwrap_or("").trim();
    let expr = v.get("expr").and_then(Value::as_str).unwrap_or("").trim();
    let action = v.get("action").and_then(Value::as_str).unwrap_or("block").trim();
    let priority = v.get("priority").and_then(Value::as_i64).unwrap_or(100);
    if name.is_empty() || expr.is_empty() || !matches!(action, "block" | "deny" | "log" | "allow") {
        return bad("invalid cel rule fields");
    }
    if let Err(e) = super::cel::validate_rule(expr) {
        return bad(format!("invalid cel expression: {e}"));
    }
    let id = match written(db::try_ex(
        "INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES(?,?,?,?,1,?)",
        &[&name, &expr, &action, &priority, &db::now()],
    ), "cel rule name already exists") {
        Ok(i) => i,
        Err(r) => return r,
    };
    db::audit("cel_rule_create", json!({"id": id, "name": name, "action": action}), Some(admin.i64("id")));
    (StatusCode::CREATED, axum::Json(json!({"ok": true, "id": id}))).into_response()
}

/// DELETE /api/v1/admin/enterprise/cel-rules/{id}
pub async fn delete_cel_rule(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    let n = db::ex_count("DELETE FROM cel_rules WHERE id=?", &[&id]);
    if n == 0 {
        return not_found("not found");
    }
    db::audit("cel_rule_delete", json!({"id": id}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": id}))).into_response()
}

/// DELETE /api/v1/admin/enterprise/alert-rules/{id}
pub async fn delete_alert_rule(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    if db::q1("SELECT managed FROM alert_rules WHERE id=?", &[&id]).is_some_and(|r| r.i64("managed") != 0) {
        return bad("Diese Regel wird von der deklarativen Konfiguration verwaltet und kann hier nicht gelöscht werden");
    }
    let n = db::ex_count("DELETE FROM alert_rules WHERE id=?", &[&id]);
    if n == 0 {
        return not_found("not found");
    }
    db::audit("alert_rule_delete", json!({"id": id}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": id}))).into_response()
}

/// DELETE /api/v1/admin/enterprise/shadow-rules/{id}
pub async fn delete_shadow_rule(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    let n = db::ex_count("DELETE FROM shadow_rules WHERE id=?", &[&id]);
    if n == 0 {
        return not_found("not found");
    }
    db::audit("shadow_rule_delete", json!({"id": id}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": id}))).into_response()
}

/// DELETE /api/v1/admin/enterprise/access-groups/{name}
pub async fn delete_access_group(axum::extract::Path(name): axum::extract::Path<String>, Admin(admin): Admin) -> Response {
    let used: Vec<String> = super::access_groups::assignments().into_iter().filter(|(_, g)| *g == name).map(|(t, _)| t).collect();
    if !used.is_empty() {
        return (StatusCode::CONFLICT, axum::Json(json!({"error": format!("access group is still assigned to {}", used.join(", "))}))).into_response();
    }
    let n = db::ex_count("DELETE FROM access_groups WHERE name=?", &[&name]);
    if n == 0 {
        return not_found("not found");
    }
    db::audit("access_group_delete", json!({"name": name}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": name}))).into_response()
}

/// DELETE /api/v1/admin/enterprise/team-keys/{team_id}/{provider}
pub async fn delete_team_key_api(axum::extract::Path((team_id, provider)): axum::extract::Path<(i64, String)>, Admin(admin): Admin) -> Response {
    let n = db::ex_count("DELETE FROM team_provider_keys WHERE team_id=? AND provider=?", &[&team_id, &provider]);
    if n == 0 {
        return not_found("not found");
    }
    db::audit("team_byok_delete", json!({"team_id": team_id, "provider": provider}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "team_id": team_id, "provider": provider}))).into_response()
}

pub async fn upsert_tag_budget(AdminJson(admin, v): AdminJson) -> Response {
    // Request-Tags kommen kleingeschrieben an – ein Budget auf „Prod“ würde sonst nie greifen.
    let raw_tag = v.get("tag").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    if !raw_tag.is_empty() && !super::finops::valid_tag(&raw_tag) {
        return bad("invalid tag (max. 48 characters: a-z, 0-9, '-', '_', ':', '.')");
    }
    let tag = raw_tag.as_str();
    let max_c = v.get("max_daily_cost").and_then(Value::as_f64).unwrap_or(-1.0);
    if tag.is_empty() || !max_c.is_finite() || max_c < 0.0 {
        return bad("tag and non-negative max_daily_cost required");
    }
    if let Err(r) = written(db::try_ex("INSERT INTO tag_budgets(tag, max_daily_cost, spent_today, day_ts) VALUES(?,?,0,?) ON CONFLICT(tag) DO UPDATE SET max_daily_cost=excluded.max_daily_cost", &[&tag, &max_c, &db::now()]), "tag budget conflict") {
        return r;
    }
    db::audit("tag_budget_upsert", json!({"tag": tag, "max_daily_cost": max_c}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "tag": tag}))).into_response()
}

pub async fn delete_tag_budget(axum::extract::Path(tag): axum::extract::Path<String>, Admin(admin): Admin) -> Response {
    if db::ex_count("DELETE FROM tag_budgets WHERE tag=?", &[&tag]) == 0 {
        return not_found("not found");
    }
    db::audit("tag_budget_delete", json!({"tag": tag}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": tag}))).into_response()
}

pub async fn upsert_model_budget(AdminJson(admin, v): AdminJson) -> Response {
    let key_id = v.get("key_id").and_then(Value::as_i64).unwrap_or(0);
    let slug = v.get("model_slug").and_then(Value::as_str).unwrap_or("").trim();
    let max_c = v.get("max_daily_cost").and_then(Value::as_f64).unwrap_or(-1.0);
    if key_id <= 0 || slug.is_empty() || !max_c.is_finite() || max_c < 0.0 {
        return bad("key_id, model_slug and non-negative max_daily_cost required");
    }
    if db::q1("SELECT 1 FROM api_keys WHERE id=?", &[&key_id]).is_none() {
        return not_found("key_id not found");
    }
    if let Err(r) = written(db::try_ex("INSERT INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(?,?,?) ON CONFLICT(key_id, model_slug) DO UPDATE SET max_daily_cost=excluded.max_daily_cost", &[&key_id, &slug, &max_c]), "key_id not found") {
        return r;
    }
    db::audit("model_budget_upsert", json!({"key_id": key_id, "model_slug": slug, "max_daily_cost": max_c}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response()
}

pub async fn delete_model_budget(axum::extract::Path((key_id, model_slug)): axum::extract::Path<(i64, String)>, Admin(admin): Admin) -> Response {
    if db::ex_count("DELETE FROM model_budgets WHERE key_id=? AND model_slug=?", &[&key_id, &model_slug]) == 0 {
        return not_found("not found");
    }
    db::audit("model_budget_delete", json!({"key_id": key_id, "model_slug": model_slug}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response()
}

pub async fn create_boost(AdminJson(admin, v): AdminJson) -> Response {
    let scope = v.get("scope").and_then(Value::as_str).unwrap_or("").trim();
    let extra = v.get("extra_cost").and_then(Value::as_f64).unwrap_or(0.0);
    let hours = v.get("hours").and_then(Value::as_f64).unwrap_or(24.0).clamp(1.0, 720.0);
    let note = v.get("note").and_then(Value::as_str).unwrap_or("").trim();
    if scope.is_empty() || !extra.is_finite() || extra <= 0.0 {
        return bad("scope and positive extra_cost required");
    }
    if super::access_groups::Target::parse(scope).is_none() {
        return bad("scope must be 'user:<id>' or 'key:<id>'");
    }
    let now = db::now();
    let id = match written(db::try_ex("INSERT INTO temp_budget_boosts(scope, extra_cost, expires_at, note, created_at) VALUES(?,?,?,?,?)", &[&scope, &extra, &(now + hours * 3600.0), &note, &now]), "boost conflict") {
        Ok(i) => i,
        Err(r) => return r,
    };
    db::audit("budget_boost_create", json!({"id": id, "scope": scope, "extra_cost": extra, "hours": hours}), Some(admin.i64("id")));
    (StatusCode::CREATED, axum::Json(json!({"ok": true, "id": id}))).into_response()
}

pub async fn delete_boost(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    if db::ex_count("DELETE FROM temp_budget_boosts WHERE id=?", &[&id]) == 0 {
        return not_found("not found");
    }
    db::audit("budget_boost_delete", json!({"id": id}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": id}))).into_response()
}

pub async fn upsert_user_group(AdminJson(admin, v): AdminJson) -> Response {
    let name = v.get("name").and_then(Value::as_str).unwrap_or("").trim();
    let ratio = v.get("ratio").and_then(Value::as_f64).unwrap_or(1.0);
    let desc = v.get("description").and_then(Value::as_str).unwrap_or("").trim();
    if name.is_empty() || !ratio.is_finite() || ratio <= 0.0 || ratio > 10.0 {
        return bad("name and ratio (0..10] required");
    }
    if let Err(r) = written(db::try_ex("INSERT INTO user_groups(name, ratio, description) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET ratio=excluded.ratio, description=excluded.description", &[&name, &ratio, &desc]), "user group conflict") {
        return r;
    }
    db::audit("user_group_upsert", json!({"name": name, "ratio": ratio}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "name": name}))).into_response()
}

pub async fn delete_user_group(axum::extract::Path(name): axum::extract::Path<String>, Admin(admin): Admin) -> Response {
    if db::ex_count("DELETE FROM user_groups WHERE name=?", &[&name]) == 0 {
        return not_found("not found");
    }
    db::audit("user_group_delete", json!({"name": name}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": name}))).into_response()
}

pub async fn create_ext_guardrail(AdminJson(admin, v): AdminJson) -> Response {
    let engine = v.get("engine").and_then(Value::as_str).unwrap_or("webhook").trim();
    let url_s = v.get("url").and_then(Value::as_str).unwrap_or("").trim();
    let on_err = v.get("on_error").and_then(Value::as_str).unwrap_or("block").trim();
    let secret = v.get("secret").and_then(Value::as_str).unwrap_or("").trim();
    if !super::ext_guardrails::engine_ok(engine) {
        return bad(format!("engine must be one of {}", super::ext_guardrails::ENGINES.join(", ")));
    }
    if url_s.is_empty() || !matches!(on_err, "block" | "allow") {
        return bad("url and valid on_error required");
    }
    let direction = v.get("direction").and_then(Value::as_str).unwrap_or("input").trim();
    if !matches!(direction, "input" | "output") {
        return bad("direction must be input or output");
    }
    let action = v.get("action").and_then(Value::as_str).unwrap_or("block").trim();
    if !matches!(action, "block" | "mask" | "report") {
        return bad("action must be block, mask or report");
    }
    if action == "mask" && !matches!(engine, "presidio" | "bedrock_guardrail") {
        return bad("action 'mask' is only possible for presidio/bedrock_guardrail (they return replacement text)");
    }
    let geo = v.get("geo").and_then(Value::as_str).filter(|g| !g.trim().is_empty()).unwrap_or("global");
    let Some(geo) = crate::core::geo::norm(geo) else {
        return bad(format!("unknown geo (allowed: {})", crate::core::geo::GEOS.join(", ")));
    };
    let zdr = i64::from(matches!(v.get("zdr"), Some(Value::Bool(true))) || matches!(v.get("zdr").and_then(Value::as_str), Some("1" | "on")));
    let language = v.get("language").and_then(Value::as_str).filter(|l| !l.trim().is_empty()).unwrap_or("en");
    let Some(languages) = super::ext_guardrails::parse_languages(language) else {
        return bad("language must be a comma-separated list of two-letter codes, e.g. de,en");
    };
    let languages = languages.join(",");
    // URL je Engine gegen SSRF prüfen; Bedrock/Model Armor dürfen eine Basis ohne vollen Pfad sein
    // (die Kennungen stehen in `config`), deshalb für sie nur die Basis prüfen, wenn sie nicht leer ist.
    let check_url = match engine {
        "bedrock_guardrail" | "model_armor" if !url_s.contains("/guardrail/") && !url_s.contains(":sanitize") => {
            url_s.to_string()
        }
        _ => url_s.to_string(),
    };
    if let Err(m) = validate_setting_url("guardrail_url", &check_url) {
        return bad(m);
    }
    let timeout_ms = v.get("timeout_ms").and_then(Value::as_i64).unwrap_or(5000).clamp(100, 30_000);
    let threshold = v.get("threshold").and_then(Value::as_f64).filter(|t| t.is_finite());
    let mut config = v.get("config").cloned().unwrap_or(json!({}));
    if !config.is_object() {
        return bad("config must be an object");
    }
    if let Some(o) = config.as_object_mut() {
        o.insert("action".into(), json!(action));
        if let Some(t) = threshold {
            o.entry("threshold").or_insert(json!(t));
        }
    }
    let extra = v.get("extra").cloned().unwrap_or(json!({}));
    if !extra.is_object() {
        return bad("extra must be an object");
    }
    let enabled = i64::from(!matches!(v.get("enabled"), Some(Value::Bool(false))));
    let sec_enc = if secret.is_empty() { String::new() } else { crate::security::encrypt(secret) };
    // Bedrock-/SA-Zugangsdaten aus config verschlüsselt herauslösen (nie Klartext in config).
    let (config_clean, config_enc) = {
        let mut o = config.as_object().cloned().unwrap_or_default();
        let mut encs = serde_json::Map::new();
        for plain in ["access_key", "secret_key", "session_token", "service_account"] {
            if let Some(val) = o.remove(plain).and_then(|x| x.as_str().map(str::to_string)).filter(|x| !x.is_empty()) {
                encs.insert(format!("{plain}_enc"), json!(crate::security::encrypt(&val)));
            }
        }
        (Value::Object(o), Value::Object(encs))
    };
    let id = match written(db::try_ex("INSERT INTO external_guardrails(user_id, engine, url, secret_enc, on_error, enabled, geo, zdr, language, config, config_enc, direction, timeout_ms, threshold, extra) VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", &[&engine, &url_s, &sec_enc, &on_err, &enabled, &geo, &zdr, &languages, &config_clean.to_string(), &config_enc.to_string(), &direction, &timeout_ms, &threshold, &extra.to_string()]), "guardrail conflict") {
        Ok(i) => i,
        Err(r) => return r,
    };
    db::audit("ext_guardrail_create", json!({"id": id, "engine": engine, "geo": geo, "zdr": zdr == 1, "direction": direction, "action": action}), Some(admin.i64("id")));
    (StatusCode::CREATED, axum::Json(json!({"ok": true, "id": id}))).into_response()
}

/// POST /api/v1/admin/enterprise/external-guardrails/{id}/test — Verbindungstest ohne Nutzdaten.
pub async fn test_ext_guardrail(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    let Some(r) = db::q1("SELECT * FROM external_guardrails WHERE id=?", &[&id]) else {
        return not_found("not found");
    };
    let cfg = super::guardrail_adapters::cfg_of(&r);
    match super::guardrail_adapters::ping(&cfg, r.str("language")).await {
        Ok(()) => {
            db::audit("ext_guardrail_test", json!({"id": id, "ok": true}), Some(admin.i64("id")));
            (StatusCode::OK, axum::Json(json!({"ok": true, "id": id}))).into_response()
        }
        Err(why) => (StatusCode::BAD_GATEWAY, axum::Json(json!({"ok": false, "id": id, "error": why}))).into_response(),
    }
}

pub async fn delete_ext_guardrail(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    if db::q1("SELECT managed FROM external_guardrails WHERE id=?", &[&id]).is_some_and(|r| r.i64("managed") != 0) {
        return bad("Dieser Eintrag wird von der deklarativen Konfiguration verwaltet und kann hier nicht gelöscht werden");
    }
    if db::ex_count("DELETE FROM external_guardrails WHERE id=?", &[&id]) == 0 {
        return not_found("not found");
    }
    db::audit("ext_guardrail_delete", json!({"id": id}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": id}))).into_response()
}

pub async fn create_a2a_agent(AdminJson(admin, v): AdminJson) -> Response {
    let slug = v.get("slug").and_then(Value::as_str).unwrap_or("").trim();
    let name = v.get("name").and_then(Value::as_str).unwrap_or("").trim();
    let ep = v.get("endpoint_url").and_then(Value::as_str).unwrap_or("").trim();
    if slug.is_empty() || name.is_empty() || ep.is_empty() {
        return bad("slug, name and endpoint_url required");
    }
    if !super::a2a::valid_slug(slug) {
        return bad("invalid slug (1..64 characters: a-z, A-Z, 0-9, '-', '_')");
    }
    if let Err(m) = validate_setting_url("a2a_endpoint_url", ep) {
        return bad(m);
    }
    let id = match written(db::try_ex("INSERT INTO a2a_agents(slug, name, endpoint_url, enabled, created_at) VALUES(?,?,?,1,?)", &[&slug, &name, &ep, &db::now()]), "agent slug already exists") {
        Ok(i) => i,
        Err(r) => return r,
    };
    db::audit("a2a_agent_create", json!({"id": id, "slug": slug}), Some(admin.i64("id")));
    (StatusCode::CREATED, axum::Json(json!({"ok": true, "id": id}))).into_response()
}

pub async fn delete_a2a_agent(axum::extract::Path(id): axum::extract::Path<i64>, Admin(admin): Admin) -> Response {
    if db::ex_count("DELETE FROM a2a_agents WHERE id=?", &[&id]) == 0 {
        return not_found("not found");
    }
    db::audit("a2a_agent_delete", json!({"id": id}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true, "deleted": id}))).into_response()
}

pub async fn create_a2a_grant(AdminJson(admin, v): AdminJson) -> Response {
    let aid = v.get("agent_id").and_then(Value::as_i64).unwrap_or(0);
    let kid = v.get("key_id").and_then(Value::as_i64).unwrap_or(0);
    if aid <= 0 || kid <= 0 {
        return bad("agent_id and key_id required");
    }
    if db::q1("SELECT 1 FROM a2a_agents WHERE id=?", &[&aid]).is_none() || db::q1("SELECT 1 FROM api_keys WHERE id=?", &[&kid]).is_none() {
        return not_found("agent_id or key_id not found");
    }
    if let Err(r) = written(db::try_ex("INSERT OR IGNORE INTO a2a_grants(agent_id, key_id) VALUES(?,?)", &[&aid, &kid]), "agent_id or key_id not found") {
        return r;
    }
    db::audit("a2a_grant_create", json!({"agent_id": aid, "key_id": kid}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response()
}

pub async fn delete_a2a_grant(axum::extract::Path((aid, kid)): axum::extract::Path<(i64, i64)>, Admin(admin): Admin) -> Response {
    if db::ex_count("DELETE FROM a2a_grants WHERE agent_id=? AND key_id=?", &[&aid, &kid]) == 0 {
        return not_found("not found");
    }
    db::audit("a2a_grant_delete", json!({"agent_id": aid, "key_id": kid}), Some(admin.i64("id")));
    (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response()
}
