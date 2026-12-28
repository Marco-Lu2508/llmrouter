//! Admin-UI für alle Enterprise-v3-Funktionen (`/admin/enterprise`).
//!
//! Strenge CSP (`script-src 'self'`, kein Inline-JS), CSRF- & Admin-Schutz über `ui::need_user`.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::db::{self, RowExt};
use crate::ui::{self, ReqInfo};

use super::audit_chain;

fn ctx_for(msg: Option<&str>) -> Map<String, Value> {
    let conn = db::conn().ok();
    let chain = conn.as_deref().map(audit_chain::verify_conn);
    let cnt = |tbl: &str| -> i64 {
        let sql = format!("SELECT COUNT(*) n FROM {tbl}");
        db::q1(&sql, &[]).map(|r| r.i64("n")).unwrap_or(0)
    };
    let mut ctx = Map::new();
    ctx.insert("title".into(), json!("Enterprise"));
    ctx.insert("active".into(), json!("enterprise"));
    ctx.insert("msg".into(), json!(msg.unwrap_or("")));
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
            "mcp_logs": cnt("mcp_tool_logs"),
        }),
    );
    ctx.insert(
        "cfg".into(),
        json!({
            "loop_breaker_on": db::get_setting("loop_breaker_on") == "1",
            "output_guardrails_on": db::get_setting("output_guardrails_on") == "1",
            "canary_firewall_on": db::get_setting("canary_firewall_on") == "1",
            "pii_vault_on": db::get_setting("pii_vault_on") == "1",
            "admin_private_only": db::get_setting("admin_private_only") == "1",
            "idp_jwt_api_on": db::get_setting("idp_jwt_api_on") == "1",
            "log_retention_days": db::get_setting("log_retention_days"),
            "required_params": db::get_setting("required_params"),
            "search_provider": db::get_setting("search_provider"),
            "search_geo": db::get_setting("search_geo"),
            "saml_sp_entity_id": db::get_setting("saml_sp_entity_id"),
            "saml_acs_url": db::get_setting("saml_acs_url"),
            "saml_idp_sso_url": db::get_setting("saml_idp_sso_url"),
            "saml_idp_entity_id": db::get_setting("saml_idp_entity_id"),
            "webauthn_rp_id": db::get_setting("webauthn_rp_id"),
            "webauthn_origin": db::get_setting("webauthn_origin"),
            "vault_addr": db::get_setting("vault_addr"),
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
    ui::render(&info, "ext/v3/admin.html", Some(&u), Some(&s), 200, ctx_for(None))
}

fn validate_setting_url(key: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }
    let u = url::Url::parse(raw).map_err(|_| format!("{key}: ungültige URL"))?;
    let host = u.host_str().unwrap_or("");
    if host.is_empty() {
        return Err(format!("{key}: Host fehlt"));
    }
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    let scheme_ok = u.scheme() == "https" || (cfg!(debug_assertions) && u.scheme() == "http" && is_loopback);
    if !scheme_ok {
        return Err(format!("{key}: nur https:// erlaubt"));
    }
    if u.username() != "" || u.password().is_some() {
        return Err(format!("{key}: eingebettete Zugangsdaten nicht erlaubt"));
    }
    if key == "webauthn_origin" && ((u.path() != "/" && !u.path().is_empty()) || u.query().is_some() || u.fragment().is_some()) {
        return Err(format!("{key}: muss ein reiner Origin ohne Pfad/Query/Fragment sein"));
    }
    Ok(())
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
    // URL-Felder vor dem Speichern strikt validieren (Fail-Closed).
    let url_keys = ["saml_acs_url", "saml_idp_sso_url", "webauthn_origin", "vault_addr"];
    for k in url_keys {
        if let Some(v) = pairs.get(k) {
            let trimmed = v.trim();
            if let Err(err_msg) = validate_setting_url(k, trimmed) {
                return ui::render(&info, "ext/v3/admin.html", Some(&u), Some(&s), 400, ctx_for(Some(&err_msg)));
            }
        }
    }
    let flag = |k: &str| if matches!(pairs.get(k).map(String::as_str), Some("1" | "on")) { "1" } else { "0" };
    db::set_setting("loop_breaker_on", flag("loop_breaker_on"));
    db::set_setting("output_guardrails_on", flag("output_guardrails_on"));
    db::set_setting("canary_firewall_on", flag("canary_firewall_on"));
    db::set_setting("pii_vault_on", flag("pii_vault_on"));
    db::set_setting("admin_private_only", flag("admin_private_only"));
    db::set_setting("idp_jwt_api_on", flag("idp_jwt_api_on"));
    let ret = pairs.get("log_retention_days").map(|x| x.trim()).unwrap_or("");
    if ret.is_empty() || ret.parse::<u32>().is_ok() {
        db::set_setting("log_retention_days", ret);
    }
    db::set_setting("required_params", pairs.get("required_params").map(|x| x.trim()).unwrap_or(""));
    let sp = pairs.get("search_provider").map(|x| x.trim()).unwrap_or("");
    if matches!(sp, "" | "tavily" | "brave" | "exa" | "perplexity" | "firecrawl") {
        db::set_setting("search_provider", sp);
    }
    let sg = pairs.get("search_geo").map(|x| x.trim()).unwrap_or("");
    if matches!(sg, "" | "global" | "eu" | "local") {
        db::set_setting("search_geo", sg);
    }
    for k in ["saml_sp_entity_id", "saml_idp_entity_id", "webauthn_rp_id"] {
        if let Some(v) = pairs.get(k) {
            db::set_setting(k, v.trim());
        }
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
    ui::render(&info, "ext/v3/admin.html", Some(&u), Some(&s), 200, ctx_for(Some("Gespeichert.")))
}
