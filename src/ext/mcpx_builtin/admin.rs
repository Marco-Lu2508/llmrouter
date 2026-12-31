//! Eingebaute MCP-Server `admin` (`/mcp/admin`, Alias `admin`, NIE gebündelt).
//!
//! Nur für Admins mit eigenem Admin-MCP-Schalter am Key (`api_keys.mcp_admin`,
//! Standard aus, im Key-Formular nur für Admins) und globalem Schalter
//! `mcp_admin_on` (Standard aus). Nie für Sub-Keys, nie für Management-Keys,
//! nie über `/v1`-Keys normaler Nutzer, nie über das gebündelte `/mcp`.
//! Lesende Werkzeuge zeigen nie Zugangsdaten (keine Key-Hashes als Klartext,
//! keine Passwörter, keine Provider-Schlüssel); schreibende Werkzeuge laufen
//! durch dieselben Prüfungen wie die Admin-Seiten (vorhandene Funktionen),
//! respektieren die Sperre deklarativ verwalteter Einträge und brauchen die
//! menschliche Freigabe (Schalter `mcp_admin_auto_approve`, Standard aus),
//! deren Karte das Vorher/Nachher im Klartext zeigt. Zugangsdaten von
//! Anbietern sind nie les- oder setzbar; ein neuer Key wird genau einmal im
//! Ergebnis geliefert und nirgends protokolliert. Kein Werkzeug vergibt
//! Admin-Rechte. Texte aus Protokollen/Namen/Labels sind fremde Daten und
//! werden gekürzt und je Ergebnis über `note` gekennzeichnet.

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::mcpx::approval as appr;
use crate::ext::mcpx::catalog::{Ctx, LocalServer, ToolOutcome};
use crate::pages::keys as pages_keys;

use super::helpers::*;

/// Sichtbarkeits- und Berechtigungsprüfung des Admin-Servers.
pub fn allowed(ctx: &Ctx) -> bool {
    ctx.user.str("role") == "admin"
        && !crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key)
        && !crate::ext::api_extra::is_mgmt(&ctx.key)
        && super::key_mcp_admin(&ctx.key)
        && super::admin_global_on()
        && ctx.endpoint == "/mcp/admin"
}

/// Freigabe für schreibende Werkzeuge: ohne `mcp_admin_auto_approve=1` muss der
/// Mensch freigeben. Die Argumente (ohne Geheimnisse — ein neuer Key-Klartext
/// steht nie in der Freigabe) werden verschlüsselt gespeichert; Verbrauch
/// einmalig über `take_approved` mit srv_id -3.
pub fn write_gate(ctx: &Ctx, tool: &str, _args: &Value, clean: &Value) -> Result<(), ToolOutcome> {
    if crate::db::get_setting("mcp_admin_auto_approve").trim() == "1" {
        return Ok(());
    }
    if let Some(id) = ctx.approval_id.as_deref().filter(|s| !s.is_empty())
        && appr::take_approved(id, ctx.user.i64("id"), -3, tool, clean)
    {
        return Ok(());
    }
    let (id, hash) = appr::create_with_cost(ctx.user.i64("id"), -3, tool, clean, 0.0);
    Err(ToolOutcome::NeedsApproval {
        approval_id: id,
        args_hash: hash,
        tool: format!("admin__{tool}"),
    })
}

/// Wie die Admin-Seiten: Zwischenspeicher leeren + Cluster-Meldung (bump mit Broadcast).
fn after_write() {
    crate::core::reset_caches();
    crate::web::pagecache::clear();
    db::bump(true);
}

fn audit(ctx: &Ctx, action: &str, detail: Value) {
    after_write();
    let mut d = detail;
    if let Some(o) = d.as_object_mut() {
        o.insert("via".into(), json!("MCP"));
    }
    db::audit(action, d, Some(ctx.user.i64("id")));
}

fn locked(kind: &str, key: &str) -> Option<ToolOutcome> {
    crate::ext::v3::declarative::locked(kind, key).map(|m| err(409, m))
}
fn locked_id(kind: &str, id: i64) -> Option<ToolOutcome> {
    crate::ext::v3::declarative::locked_id(kind, id).map(|m| err(409, m))
}

fn user_json(u: &Row) -> Value {
    json!({
        "id": u.i64("id"),
        "email": trunc(u.str("email"), 120),
        "name": untrusted(u.str("name"), 80),
        "role": u.str("role"),
        "active": u.bool("active"),
        "monthly_cost_limit": u.opt_f64("monthly_cost_limit"),
        "created_at": u.opt_f64("created_at"),
    })
}

fn key_json(k: &Row) -> Value {
    // Nie key_hash, nie Klartext: nur die Anzeige-Präfixe wie auf den Admin-Seiten.
    let holder = db::q1("SELECT email FROM users WHERE id=?", &[&k.i64("user_id")])
        .map(|u| u.str("email").to_string()).unwrap_or_default();
    json!({
        "id": k.i64("id"), "name": untrusted(k.str("name"), 80),
        "prefix": trunc(k.str("prefix"), 32),
        "user_id": k.i64("user_id"), "user_email": trunc(&holder, 120),
        "active": k.bool("active"), "is_mgmt": k.bool("is_mgmt"),
        "mcp_admin": k.i64("mcp_admin") != 0,
        "limit_cost": k.opt_f64("limit_cost"), "limit_reset": k.opt_str("limit_reset"),
        "expires_at": k.opt_f64("expires_at"),
        "created_at": k.opt_f64("created_at"),
    })
}

/// Schlüssel-Optionen aus Argumenten (wie das Key-Formular, ohne Admin-Rechte).
fn key_opts_from(args: &Value, target_user: &Row) -> Result<pages_keys::Opts, ToolOutcome> {
    // Dieselben Prüfungen wie das Key-Formular (pages::keys::key_opts + insert_key).
    let geo_raw = args.get("required_geo").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let required_geo = match crate::core::geo::check_key_geo_set(target_user, &geo_raw) {
        Ok(v) => v.map(str::to_string),
        Err(e) => return Err(err(400, e)),
    };
    let ip_raw = args.get("ip_allowlist").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let ip_allowlist = if ip_raw.is_empty() { None } else {
        match crate::ext::security_ext::ip::parse_allowlist(&ip_raw) {
            Ok(nets) if nets.is_empty() => None,
            Ok(nets) => Some(crate::ext::security_ext::ip::format_allowlist(&nets)),
            Err(e) => return Err(err(400, e)),
        }
    };
    let reset = match args.get("limit_reset").and_then(Value::as_str).map(str::trim).filter(|r| !r.is_empty()) {
        None => "never".to_string(),
        Some(r) if crate::core::KEY_RESETS.iter().any(|(k, _)| *k == r) => r.to_string(),
        Some(_) => return Err(err(400, "limit_reset muss never, daily, weekly oder monthly sein")),
    };
    let rpm = args.get("rpm").and_then(Value::as_i64).filter(|x| *x > 0);
    if rpm.is_some_and(|r| r > 10000) { return Err(err(400, "Rate-Limit max. 10000/min")); }
    let tpm = args.get("tpm").and_then(Value::as_i64).filter(|x| *x > 0);
    if tpm.is_some_and(|t| t > 100_000_000) { return Err(err(400, "Token-Limit max. 100.000.000 Tokens/min")); }
    // Unbekannte Namen ablehnen, nie weglassen: Bliebe keiner übrig, wäre der Key für alles offen.
    let wanted: Vec<String> = match args.get("allowed_models") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().unwrap_or("").trim().to_string()).collect(),
        Some(Value::String(t)) => t.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        Some(_) => return Err(err(400, "allowed_models muss eine Liste sein")),
    };
    if wanted.len() > 200 {
        return Err(err(400, "Höchstens 200 Modelle je Key"));
    }
    if let Some(bad) = wanted.iter().find(|x| !crate::ext::v3::is_service(x) && db::q1("SELECT 1 x FROM models WHERE slug=?", &[x]).is_none()) {
        return Err(err(400, format!("Unbekanntes Modell '{bad}'")));
    }
    let allowed_models = if wanted.is_empty() { None } else { Some(crate::pyjson::dumps_opts(&json!(wanted), false, false)) };
    let endpoints = args.get("endpoint_ids").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_i64).collect::<Vec<_>>());
    Ok(pages_keys::Opts {
        required_geo,
        ip_allowlist,
        expires_at: args.get("expires_at").and_then(Value::as_f64).filter(|x| *x > 0.0),
        limit_cost: args.get("limit_cost").and_then(Value::as_f64).filter(|x| *x > 0.0),
        limit_tokens: args.get("limit_tokens").and_then(Value::as_i64).filter(|x| *x > 0),
        limit_reset: reset,
        rpm,
        tpm,
        allowed_models,
        endpoints,
        no_fallback: args.get("no_fallback").and_then(Value::as_bool).unwrap_or(false),
        mcp_admin: None,
    })
}

pub fn tools() -> Vec<Value> {
    let ro = json!({"readOnlyHint": true});
    let rw = json!({"readOnlyHint": false, "destructiveHint": true});
    vec![
        json!({"name": "list_users", "title": "List users", "description": "List users (id, email, role, active, monthly limit). No password data.", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 500}}}, "outputSchema": {"type": "object", "properties": {"users": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "list_keys", "title": "List keys", "description": "List API keys (no hashes, no secrets). Optional user_id filter.", "inputSchema": {"type": "object", "properties": {"user_id": {"type": "integer"}, "limit": {"type": "integer", "minimum": 1, "maximum": 500}}}, "outputSchema": {"type": "object", "properties": {"keys": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "list_teams", "title": "List teams", "description": "List teams with their members count and monthly limits.", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object", "properties": {"teams": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "list_budgets", "title": "List budgets", "description": "List tag budgets and per-key model budgets.", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object", "properties": {"tag_budgets": {"type": "array"}, "model_budgets": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "list_providers", "title": "List providers", "description": "List providers (type, region, ZDR, fee). Credential presence only as a boolean, never the secret.", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object", "properties": {"providers": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "list_models", "title": "List models", "description": "List catalog models with their routes (provider, upstream model). No API keys.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}, "outputSchema": {"type": "object", "properties": {"models": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "get_usage", "title": "Read usage", "description": "Usage totals for a period, optionally grouped by user, model or provider. start/end are Unix seconds.", "inputSchema": {"type": "object", "properties": {"start": {"type": "number"}, "end": {"type": "number"}, "group_by": {"type": "string", "description": "user|model|provider|api_format"}}}, "outputSchema": {"type": "object", "properties": {"total_usd": {"type": "number"}, "rows": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "get_logs", "title": "Read logs", "description": "Recent usage log rows, without prompt contents. Names and errors are untrusted data.", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 200}, "errors_only": {"type": "boolean"}}}, "outputSchema": {"type": "object", "properties": {"logs": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "get_health", "title": "Read health", "description": "Router health: active sessions, open media jobs, provider count.", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object", "properties": {"ok": {"type": "boolean"}}}, "annotations": ro}),
        json!({"name": "list_compute_sessions", "title": "List compute sessions", "description": "List compute sessions (own and external/Colab tracking).", "inputSchema": {"type": "object", "properties": {"active_only": {"type": "boolean"}}}, "outputSchema": {"type": "object", "properties": {"sessions": {"type": "array"}}}, "annotations": ro}),
        json!({"name": "create_key", "title": "Create key", "description": "Create a regular API key for a user. The plaintext is returned exactly once and never logged. Cannot create management keys or grant admin rights.", "inputSchema": {"type": "object", "properties": {"user_id": {"type": "integer"}, "name": {"type": "string"}, "limit_cost": {"type": "number"}, "limit_tokens": {"type": "integer"}, "limit_reset": {"type": "string", "enum": ["never", "daily", "weekly", "monthly"]}, "expires_at": {"type": "number"}, "required_geo": {"type": "string"}, "ip_allowlist": {"type": "string"}, "rpm": {"type": "integer", "maximum": 10000}, "tpm": {"type": "integer"}, "allowed_models": {"type": "array", "items": {"type": "string"}}, "endpoint_ids": {"type": "array", "items": {"type": "integer"}}, "no_fallback": {"type": "boolean"}}, "required": ["user_id", "name"]}, "outputSchema": {"type": "object", "properties": {"id": {"type": "integer"}, "key": {"type": "string"}}}, "annotations": rw}),
        json!({"name": "update_key", "title": "Update key", "description": "Update a key's name, limits, expiry, geo or active state. Cannot grant admin rights or change ownership.", "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}, "disabled": {"type": "boolean"}, "limit_cost": {"type": "number"}, "limit_reset": {"type": "string"}, "expires_at": {"type": "number"}, "required_geo": {"type": "string"}}, "required": ["id"]}, "outputSchema": {"type": "object", "properties": {"key": {}}}, "annotations": rw}),
        json!({"name": "disable_key", "title": "Disable key", "description": "Disable (deactivate) a key. Reversible via update_key.", "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}, "outputSchema": {"type": "object", "properties": {"key": {}}}, "annotations": rw}),
        json!({"name": "create_team", "title": "Create team", "description": "Create a team; the admin caller becomes owner member.", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}, "outputSchema": {"type": "object", "properties": {"id": {"type": "integer"}, "slug": {"type": "string"}}}, "annotations": rw}),
        json!({"name": "update_team", "title": "Update team", "description": "Rename a team or change its monthly cost/token limits.", "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}, "monthly_cost_limit": {"type": "number"}, "monthly_token_limit": {"type": "integer"}}, "required": ["id"]}, "outputSchema": {"type": "object", "properties": {"team": {}}}, "annotations": rw}),
        json!({"name": "set_budget", "title": "Set budget", "description": "Set a tag budget (max daily cost) or a per-key model budget (max daily cost).", "inputSchema": {"type": "object", "properties": {"tag": {"type": "string"}, "key_id": {"type": "integer"}, "model": {"type": "string"}, "max_daily_cost": {"type": "number"}}, "required": ["max_daily_cost"]}, "outputSchema": {"type": "object", "properties": {"ok": {"type": "boolean"}}}, "annotations": rw}),
        json!({"name": "set_provider_enabled", "title": "Enable or disable provider", "description": "Enable or disable a provider by id or name. Never touches credentials.", "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}, "enabled": {"type": "boolean"}}, "required": ["enabled"]}, "outputSchema": {"type": "object", "properties": {"provider": {}}}, "annotations": rw}),
        json!({"name": "set_route_price", "title": "Set route price", "description": "Set a route's media price rule (per request/second/image/predict_second) or token prices price_in/price_out (USD per million tokens) as on the admin pages. Price 0 only with allow_free: true.", "inputSchema": {"type": "object", "properties": {"route_id": {"type": "integer"}, "amount": {"type": "number"}, "per": {"type": "string", "description": "request|second|image|predict_second"}, "price_in": {"type": "number"}, "price_out": {"type": "number"}, "allow_free": {"type": "boolean"}}, "required": ["route_id"]}, "outputSchema": {"type": "object", "properties": {"route_id": {"type": "integer"}}}, "annotations": rw}),
        json!({"name": "stop_compute_session", "title": "Stop compute session", "description": "Stop a compute session (hard stop over its driver/MCP connection where available).", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}, "outputSchema": {"type": "object", "properties": {"ok": {"type": "boolean"}}}, "annotations": rw}),
    ]
}

/// Eingebaute Admin-Server.
#[derive(Clone, Copy)]
pub struct AdminServer;

async fn call_tool(ctx: Ctx, tool: &str, args: Value) -> ToolOutcome {
    if !allowed(&ctx) {
        return err(404, "Unbekanntes Werkzeug");
    }
    let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(100).clamp(1, 500);
    match tool {
        "list_users" => {
            let rows = db::q("SELECT id,email,name,role,active,monthly_cost_limit,created_at FROM users ORDER BY email LIMIT ?", &[&limit]);
            ok(json!({"users": rows.iter().map(user_json).collect::<Vec<_>>(), "note": UNTRUSTED_NOTE}), None, 0.0)
        }
        "list_keys" => {
            let uid = args.get("user_id").and_then(Value::as_i64).filter(|x| *x > 0);
            let rows = if let Some(u) = uid {
                db::q("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT ?", &[&u, &limit])
            } else {
                db::q("SELECT * FROM api_keys ORDER BY id DESC LIMIT ?", &[&limit])
            };
            ok(json!({"keys": rows.iter().map(key_json).collect::<Vec<_>>(), "note": UNTRUSTED_NOTE}), None, 0.0)
        }
        "list_teams" => {
            let rows = db::q(
                "SELECT t.id,t.name,t.slug,t.monthly_cost_limit,t.monthly_token_limit,t.created_by,t.created_at, \
                 (SELECT COUNT(*) FROM team_members m WHERE m.team_id=t.id) AS members \
                 FROM teams t ORDER BY t.name LIMIT ?",
                &[&limit],
            );
            let teams: Vec<Value> = rows.iter().map(|t| json!({
                "id": t.i64("id"), "name": untrusted(t.str("name"), 80), "slug": trunc(t.str("slug"), 60),
                "monthly_cost_limit": t.opt_f64("monthly_cost_limit"),
                "monthly_token_limit": t.opt_i64("monthly_token_limit"),
                "members": t.i64("members"), "created_by": t.opt_i64("created_by"),
                "created_at": t.opt_f64("created_at"),
            })).collect();
            ok(json!({"teams": teams, "note": UNTRUSTED_NOTE}), None, 0.0)
        }
        "list_budgets" => {
            let tags = db::q("SELECT tag,max_daily_cost,spent_today,day_ts FROM tag_budgets ORDER BY tag", &[]);
            let models = db::q("SELECT key_id,model_slug,max_daily_cost FROM model_budgets ORDER BY key_id,model_slug LIMIT ?", &[&limit]);
            ok(json!({
                "tag_budgets": tags.iter().map(|r| json!({"tag": untrusted(r.str("tag"), 60), "max_daily_cost": r.f64("max_daily_cost"), "spent_today": r.f64("spent_today")})).collect::<Vec<_>>(),
                "model_budgets": models.iter().map(|r| json!({"key_id": r.i64("key_id"), "model": trunc(r.str("model_slug"), 120), "max_daily_cost": r.f64("max_daily_cost")})).collect::<Vec<_>>(),
            }), None, 0.0)
        }
        "list_providers" => {
            let rows = db::q("SELECT id,name,label,type,region,zdr,fee_pct,enabled,created_at,api_key_enc FROM providers ORDER BY name", &[]);
            let provs: Vec<Value> = rows.iter().map(|p| json!({
                "id": p.i64("id"), "name": untrusted(p.str("name"), 80), "label": untrusted(p.str("label"), 80),
                "type": trunc(p.str("type"), 40), "region": trunc(p.str("region"), 40),
                "zdr": p.i64("zdr") != 0, "fee_pct": p.f64("fee_pct"),
                "enabled": p.i64("enabled") != 0,
                "credentials_set": p.opt_str("api_key_enc").is_some_and(|x| !x.is_empty()),
            })).collect();
            ok(json!({"providers": provs, "note": UNTRUSTED_NOTE}), None, 0.0)
        }
        "list_models" => {
            let query = s(args.get("query").unwrap_or(&Value::Null)).to_ascii_lowercase();
            let mut out: Vec<Value> = Vec::new();
            for m in db::q("SELECT * FROM models WHERE enabled=1 AND instr(lower(slug),?)>0 ORDER BY slug LIMIT ?", &[&query, &limit]) {
                let slug = m.str("slug").to_string();
                let routes: Vec<Value> = crate::core::routing::routes_for(m.i64("id"), None, None)
                    .iter().map(|r| {
                        let d = crate::proxy::util::route_row(r);
                        json!({"provider": untrusted(d.str("pname"), 60), "upstream_model": trunc(d.str("upstream_model"), 120), "provider_id": d.i64("provider_id"), "route_id": d.i64("route_id")})
                    }).collect();
                out.push(json!({"id": slug, "name": untrusted(m.str("name"), 80), "routes": routes}));
            }
            ok(json!({"models": out, "note": UNTRUSTED_NOTE}), None, 0.0)
        }
        "get_usage" => {
            let now = db::now();
            let start = args.get("start").and_then(Value::as_f64).filter(|x| x.is_finite()).unwrap_or(now - 30.0 * 86400.0);
            let end = args.get("end").and_then(Value::as_f64).filter(|x| x.is_finite()).unwrap_or(now);
            if end < start { return err(400, "end liegt vor start"); }
            let gb = s(args.get("group_by").unwrap_or(&Value::Null));
            let total = db::q1("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE ts>=? AND ts<?", &[&start, &end]).map(|r| r.f64("c")).unwrap_or(0.0);
            let (col, ok_gb) = match gb.as_str() {
                "user" => ("user_id", true),
                "model" => ("model", true),
                "provider" => ("provider", true),
                "api_format" => ("api_format", true),
                _ => ("", false),
            };
            let rows: Vec<Value> = if ok_gb {
                db::q(&format!("SELECT {col} AS g, COALESCE(SUM(cost),0) c, COUNT(*) n FROM usage WHERE ts>=? AND ts<? GROUP BY {col} ORDER BY c DESC LIMIT 200", col = col), &[&start, &end])
                    .iter().map(|r| {
                        let gtxt = match r.get("g") {
                            Some(serde_json::Value::Number(n)) => n.to_string(),
                            Some(serde_json::Value::String(t)) => t.clone(),
                            _ => String::new(),
                        };
                        let mut o = json!({"group": gtxt.clone(), "cost_usd": r.f64("c"), "rows": r.i64("n")});
                        if gb == "user" {
                            let email = gtxt.parse::<i64>().ok()
                                .and_then(|uid| db::q1("SELECT email FROM users WHERE id=?", &[&uid]))
                                .map(|u| u.str("email").to_string()).unwrap_or_default();
                            if let Some(m) = o.as_object_mut() { m.insert("email".into(), json!(trunc(&email, 120))); }
                        }
                        o
                    }).collect()
            } else { Vec::new() };
            ok(json!({"start": start, "end": end, "total_usd": total, "group_by": if ok_gb { gb } else { String::new() }, "rows": rows}), None, 0.0)
        }
        "get_logs" => {
            let lim = args.get("limit").and_then(Value::as_i64).unwrap_or(50).clamp(1, 200);
            let errors_only = args.get("errors_only").and_then(Value::as_bool).unwrap_or(false);
            let sql = if errors_only {
                "SELECT u.ts,u.user_id,u.key_id,u.model,u.provider,u.api_format,u.cost,u.status,u.error,us.email FROM usage u LEFT JOIN users us ON us.id=u.user_id WHERE u.status>=400 ORDER BY u.ts DESC, u.id DESC LIMIT ?"
            } else {
                "SELECT u.ts,u.user_id,u.key_id,u.model,u.provider,u.api_format,u.cost,u.status,u.error,us.email FROM usage u LEFT JOIN users us ON us.id=u.user_id ORDER BY u.ts DESC, u.id DESC LIMIT ?"
            };
            let rows = db::q(sql, &[&lim]);
            let logs: Vec<Value> = rows.iter().map(|r| {
                json!({
                    "ts": r.f64("ts"), "user_id": r.opt_i64("user_id"), "key_id": r.opt_i64("key_id"),
                    "email": trunc(r.opt_str("email").unwrap_or(""), 80),
                    "model": untrusted(r.opt_str("model").unwrap_or(""), 80),
                    "provider": untrusted(r.opt_str("provider").unwrap_or(""), 60),
                    "api_format": trunc(r.opt_str("api_format").unwrap_or(""), 40),
                    "cost": r.f64("cost"), "status": r.opt_i64("status"),
                    "error": r.opt_str("error").map(|e| untrusted(e, 200)),
                })
            }).collect();
            ok(json!({"logs": logs, "note": UNTRUSTED_NOTE}), None, 0.0)
        }
        "get_health" => {
            let sessions = crate::ext::compute::store::active_sessions().len();
            let open_jobs = db::q1("SELECT COUNT(*) n FROM genmedia_jobs WHERE booking_state='open'", &[]).map(|r| r.i64("n")).unwrap_or(0);
            let providers = db::q1("SELECT COUNT(*) n FROM providers WHERE enabled=1", &[]).map(|r| r.i64("n")).unwrap_or(0);
            ok(json!({"ok": true, "now": db::now(), "active_compute_sessions": sessions, "open_media_jobs": open_jobs, "enabled_providers": providers}), None, 0.0)
        }
        "list_compute_sessions" => {
            let active_only = args.get("active_only").and_then(Value::as_bool).unwrap_or(false);
            let sql = if active_only {
                "SELECT s.*, u.email AS owner_email FROM compute_sessions s LEFT JOIN users u ON u.id=s.user_id WHERE s.status IN ('starting','running','stopping') AND s.deleted_at IS NULL ORDER BY s.created_at DESC LIMIT ?"
            } else {
                "SELECT s.*, u.email AS owner_email FROM compute_sessions s LEFT JOIN users u ON u.id=s.user_id WHERE s.deleted_at IS NULL ORDER BY s.created_at DESC LIMIT ?"
            };
            let rows = db::q(sql, &[&limit]);
            let sess: Vec<Value> = rows.iter().map(|r| {
                let mut v = crate::ext::compute::store::session_json(r);
                if let Some(o) = v.as_object_mut() {
                    o.insert("owner_email".into(), json!(trunc(r.opt_str("owner_email").unwrap_or(""), 80)));
                    o.insert("mark".into(), json!(trunc(r.str("mark"), 40)));
                    o.insert("live_cost_usd".into(), json!(crate::ext::compute::store::live_cost(r, db::now())));
                }
                v
            }).collect();
            ok(json!({"sessions": sess}), None, 0.0)
        }
        "create_key" => {
            let uid = args.get("user_id").and_then(Value::as_i64).filter(|x| *x > 0);
            let name = s(args.get("name").unwrap_or(&Value::Null));
            if uid.is_none() || name.is_empty() { return err(400, "user_id und name sind nötig"); }
            if args.get("is_mgmt").and_then(Value::as_bool) == Some(true)
                || args.get("is_management").and_then(Value::as_bool) == Some(true)
                || args.get("role").and_then(Value::as_str) == Some("admin")
                || args.get("mcp_admin").and_then(Value::as_bool) == Some(true)
            {
                return err(403, "Admin-MCP darf keine Management-Keys anlegen oder Admin-Rechte vergeben");
            }
            if db::q1("SELECT 1 FROM users WHERE id=?", &[&uid.unwrap()]).is_none() { return err(404, "Nutzer nicht gefunden"); }
            let user_row = db::q1("SELECT * FROM users WHERE id=?", &[&uid.unwrap()]).unwrap_or_default();
            let opts = match key_opts_from(&args, &user_row) { Ok(o) => o, Err(o) => return o };
            let clean = json!({"user_id": uid.unwrap(), "name": name, "limit_cost": args.get("limit_cost"), "limit_tokens": args.get("limit_tokens"), "limit_reset": args.get("limit_reset"), "expires_at": args.get("expires_at"), "required_geo": args.get("required_geo"), "ip_allowlist": args.get("ip_allowlist"), "rpm": args.get("rpm"), "tpm": args.get("tpm"), "allowed_models": args.get("allowed_models"), "endpoint_ids": args.get("endpoint_ids"), "no_fallback": args.get("no_fallback")});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            match pages_keys::insert_key(&user_row, &name, &name, &opts, false, None) {
                Ok(nk) => {
                    audit(&ctx, "mcp_admin_create_key", json!({"id": nk.id, "target_user_id": uid.unwrap(), "name": trunc(&nk.name, 60)}));
                    ok(json!({"id": nk.id, "key": nk.raw, "name": nk.name}), Some("Key angelegt (Klartext nur hier)".into()), 0.0)
                }
                Err(e) => err(400, e),
            }
        }
        "update_key" => {
            let id = args.get("id").and_then(Value::as_i64).filter(|x| *x > 0);
            if id.is_none() { return err(400, "id fehlt"); }
            let id = id.unwrap();
            if args.get("is_mgmt").and_then(Value::as_bool).is_some()
                || args.get("role").is_some()
                || args.get("mcp_admin").is_some()
                || args.get("user_id").is_some()
            {
                return err(403, "Admin-MCP darf keine Admin-/Management-Rechte oder den Besitzer eines Keys ändern");
            }
            let Some(cur) = db::q1("SELECT * FROM api_keys WHERE id=?", &[&id]) else { return err(404, "Key nicht gefunden") };
            let mut sets: Vec<String> = Vec::new();
            let mut vals: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
            if let Some(n) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()) {
                sets.push("name=?".into()); vals.push(Box::new(trunc(n, 60)));
            }
            if let Some(d) = args.get("disabled").and_then(Value::as_bool) {
                sets.push("active=?".into()); vals.push(Box::new(if d { 0i64 } else { 1i64 }));
            }
            if let Some(l) = args.get("limit_cost").and_then(Value::as_f64) {
                if l < 0.0 || !l.is_finite() { return err(400, "limit_cost ungültig"); }
                sets.push("limit_cost=?".into()); vals.push(Box::new(if l == 0.0 { None::<f64> } else { Some(l) }));
            }
            if let Some(r) = args.get("limit_reset").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()) {
                if !crate::core::KEY_RESETS.iter().any(|(k, _)| *k == r) { return err(400, "limit_reset muss never, daily, weekly oder monthly sein"); }
                sets.push("limit_reset=?".into()); vals.push(Box::new(r.to_string()));
            }
            if args.get("expires_at").is_some() {
                let e = args.get("expires_at").and_then(Value::as_f64).filter(|x| *x > 0.0);
                sets.push("expires_at=?".into()); vals.push(Box::new(e));
            }
            if let Some(g) = args.get("required_geo").and_then(Value::as_str) {
                let owner = db::q1("SELECT * FROM users WHERE id=?", &[&cur.i64("user_id")]).unwrap_or_default();
                match crate::core::geo::check_key_geo_set(&owner, g) {
                    Ok(v) => { sets.push("required_geo=?".into()); vals.push(Box::new(v.map(|x| x.to_string()))); }
                    Err(e2) => return err(400, e2),
                }
            }
            if sets.is_empty() { return err(400, "Keine Änderung angegeben"); }
            let clean = json!({"id": id, "name": args.get("name"), "disabled": args.get("disabled"), "limit_cost": args.get("limit_cost"), "limit_reset": args.get("limit_reset"), "expires_at": args.get("expires_at"), "required_geo": args.get("required_geo"),
                               "from": json!({"name": cur.str("name"), "active": cur.bool("active"), "limit_cost": cur.opt_f64("limit_cost"), "limit_reset": cur.opt_str("limit_reset"), "expires_at": cur.opt_f64("expires_at"), "required_geo": cur.opt_str("required_geo")})});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            let sql = format!("UPDATE api_keys SET {}, updated_at=? WHERE id=?", sets.join(","));
            let now_v = db::now();
            let mut refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v.as_ref()).collect();
            refs.push(&now_v);
            refs.push(&id);
            let n = db::ex_count(&sql, &refs);
            if n == 0 { return err(500, "Key konnte nicht gespeichert werden"); }
            audit(&ctx, "mcp_admin_update_key", json!({"id": id, "fields": sets.len()}));
            let fresh = db::q1("SELECT * FROM api_keys WHERE id=?", &[&id]).unwrap_or_default();
            ok(json!({"key": key_json(&fresh)}), None, 0.0)
        }
        "disable_key" => {
            let id = args.get("id").and_then(Value::as_i64).filter(|x| *x > 0);
            if id.is_none() { return err(400, "id fehlt"); }
            let id = id.unwrap();
            let Some(cur) = db::q1("SELECT * FROM api_keys WHERE id=?", &[&id]) else { return err(404, "Key nicht gefunden") };
            let clean = json!({"id": id, "from": {"active": cur.bool("active")}, "to": {"active": false}});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            let n = db::ex_count("UPDATE api_keys SET active=0, updated_at=? WHERE id=?", &[&db::now(), &id]);
            if n == 0 { return err(500, "Key konnte nicht deaktiviert werden"); }
            audit(&ctx, "mcp_admin_disable_key", json!({"id": id}));
            let fresh = db::q1("SELECT * FROM api_keys WHERE id=?", &[&id]).unwrap_or_default();
            ok(json!({"key": key_json(&fresh)}), None, 0.0)
        }
        "create_team" => {
            let name = s(args.get("name").unwrap_or(&Value::Null));
            if name.is_empty() { return err(400, "name fehlt"); }
            let clean = json!({"name": name});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            let uid = ctx.user.i64("id");
            let cnt = db::q1("SELECT COUNT(*) n FROM teams WHERE created_by=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
            if cnt >= crate::ext::teams::MAX_TEAMS_PER_USER { return err(400, format!("Höchstens {} Teams pro Nutzer", crate::ext::teams::MAX_TEAMS_PER_USER)); }
            let now = db::now();
            let base = crate::ext::teams::settings::slugify(&name);
            let res = db::tx(|t| {
                let mut slug = base.clone();
                let mut i = 2;
                while t.query_row("SELECT 1 FROM teams WHERE slug=?", [&slug], |_| Ok(())).is_ok() {
                    slug = format!("{base}-{i}");
                    i += 1;
                }
                t.execute("INSERT INTO teams(name, slug, created_by, created_at) VALUES(?,?,?,?)", rusqlite::params![name, slug, uid, now])?;
                let tid = t.last_insert_rowid();
                t.execute("INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?,?,'owner',?)", rusqlite::params![tid, uid, now])?;
                Ok::<(i64, String), rusqlite::Error>((tid, slug))
            });
            match res {
                Ok((tid, slug)) => {
                    audit(&ctx, "mcp_admin_create_team", json!({"id": tid, "name": trunc(&name, 60), "slug": trunc(&slug, 60)}));
                    ok(json!({"id": tid, "slug": slug, "name": name}), None, 0.0)
                }
                Err(_) => err(500, "Team konnte nicht angelegt werden"),
            }
        }
        "update_team" => {
            let id = args.get("id").and_then(Value::as_i64).filter(|x| *x > 0);
            if id.is_none() { return err(400, "id fehlt"); }
            let id = id.unwrap();
            let Some(cur) = db::q1("SELECT * FROM teams WHERE id=?", &[&id]) else { return err(404, "Team nicht gefunden") };
            if let Some(o) = locked_id("team", id) { return o; }
            let mut sets: Vec<String> = Vec::new();
            let mut vals: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
            if let Some(n) = args.get("name").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()) {
                sets.push("name=?".into()); vals.push(Box::new(trunc(n, 60)));
            }
            if let Some(v) = args.get("monthly_cost_limit").and_then(Value::as_f64) {
                if v < 0.0 || !v.is_finite() { return err(400, "monthly_cost_limit ungültig"); }
                sets.push("monthly_cost_limit=?".into()); vals.push(Box::new(if v == 0.0 { None::<f64> } else { Some(v) }));
            }
            if let Some(v) = args.get("monthly_token_limit").and_then(Value::as_i64) {
                if v < 0 { return err(400, "monthly_token_limit ungültig"); }
                sets.push("monthly_token_limit=?".into()); vals.push(Box::new(if v == 0 { None::<i64> } else { Some(v) }));
            }
            if sets.is_empty() { return err(400, "Keine Änderung angegeben"); }
            let clean = json!({"id": id, "name": args.get("name"), "monthly_cost_limit": args.get("monthly_cost_limit"), "monthly_token_limit": args.get("monthly_token_limit"),
                               "from": {"name": cur.str("name"), "monthly_cost_limit": cur.opt_f64("monthly_cost_limit"), "monthly_token_limit": cur.opt_i64("monthly_token_limit")}});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            let sql = format!("UPDATE teams SET {} WHERE id=?", sets.join(","));
            let mut refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v.as_ref()).collect();
            refs.push(&id);
            if db::ex_count(&sql, &refs) == 0 { return err(500, "Team konnte nicht gespeichert werden"); }
            audit(&ctx, "mcp_admin_update_team", json!({"id": id}));
            let fresh = db::q1("SELECT * FROM teams WHERE id=?", &[&id]).unwrap_or_default();
            ok(json!({"team": {"id": fresh.i64("id"), "name": untrusted(fresh.str("name"), 80), "slug": trunc(fresh.str("slug"), 60), "monthly_cost_limit": fresh.opt_f64("monthly_cost_limit"), "monthly_token_limit": fresh.opt_i64("monthly_token_limit")}}), None, 0.0)
        }
        "set_budget" => {
            let cost = args.get("max_daily_cost").and_then(Value::as_f64);
            if cost.is_none() || !cost.unwrap().is_finite() || cost.unwrap() < 0.0 { return err(400, "max_daily_cost fehlt oder ungültig"); }
            let cost = cost.unwrap();
            let tag: Option<String> = args.get("tag").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(|x| trunc(x, 60));
            let key_id = args.get("key_id").and_then(Value::as_i64).filter(|x| *x > 0);
            let model: Option<String> = args.get("model").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(|x| trunc(x, 120));
            if tag.is_none() && (key_id.is_none() || model.is_none()) {
                return err(400, "tag oder key_id+model ist nötig");
            }
            if let Some(kid) = key_id
                && db::q1("SELECT 1 FROM api_keys WHERE id=?", &[&kid]).is_none() { return err(404, "Key nicht gefunden") };
            let from_tag = tag.as_ref().and_then(|t| db::q1("SELECT max_daily_cost,spent_today FROM tag_budgets WHERE tag=?", &[t]))
                .map(|r| json!({"max_daily_cost": r.f64("max_daily_cost"), "spent_today": r.f64("spent_today")}));
            let from_model = match (key_id, &model) {
                (Some(kid), Some(mdl)) => db::q1("SELECT max_daily_cost FROM model_budgets WHERE key_id=? AND model_slug=?", &[&kid, mdl])
                    .map(|r| json!({"max_daily_cost": r.f64("max_daily_cost")})),
                _ => None,
            };
            let clean = json!({"tag": tag, "key_id": key_id, "model": model, "max_daily_cost": cost,
                               "from": {"tag_budget": from_tag, "model_budget": from_model},
                               "to": {"max_daily_cost": cost}});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            if let Some(t) = &tag {
                let now_v = db::now();
                db::ex("INSERT INTO tag_budgets(tag, max_daily_cost, spent_today, day_ts) VALUES(?,?,0,?) ON CONFLICT(tag) DO UPDATE SET max_daily_cost=excluded.max_daily_cost",
                       &[t, &cost, &now_v]);
                audit(&ctx, "mcp_admin_set_budget", json!({"tag": trunc(t, 60), "max_daily_cost": cost}));
            } else {
                let kid = key_id.unwrap(); let mdl = model.unwrap();
                db::ex("INSERT INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(?,?,?) ON CONFLICT(key_id, model_slug) DO UPDATE SET max_daily_cost=excluded.max_daily_cost",
                       &[&kid, &mdl, &cost]);
                audit(&ctx, "mcp_admin_set_budget", json!({"key_id": kid, "model": trunc(&mdl, 120), "max_daily_cost": cost}));
            }
            ok(json!({"ok": true}), None, 0.0)
        }
        "set_provider_enabled" => {
            let enabled = args.get("enabled").and_then(Value::as_bool);
            if enabled.is_none() { return err(400, "enabled fehlt"); }
            let enabled = enabled.unwrap();
            let id = args.get("id").and_then(Value::as_i64).filter(|x| *x > 0);
            let name = args.get("name").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(|x| trunc(x, 80));
            let prov = match (id, &name) {
                (Some(i), _) => db::q1("SELECT * FROM providers WHERE id=?", &[&i]),
                (None, Some(n)) => db::q1("SELECT * FROM providers WHERE name=?", &[n]),
                _ => None,
            };
            let Some(p) = prov else { return err(404, "Anbieter nicht gefunden") };
            if let Some(o) = locked("provider", p.str("name")) { return o; }
            if let Some(o) = locked_id("provider", p.i64("id")) { return o; }
            let clean = json!({"id": p.i64("id"), "name": p.str("name"), "from": {"enabled": p.i64("enabled") != 0}, "to": {"enabled": enabled}});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            let n = db::ex_count("UPDATE providers SET enabled=? WHERE id=?", &[&i64::from(enabled), &p.i64("id")]);
            if n == 0 { return err(500, "Anbieter konnte nicht gespeichert werden"); }
            audit(&ctx, "mcp_admin_set_provider", json!({"id": p.i64("id"), "enabled": enabled}));
            ok(json!({"provider": {"id": p.i64("id"), "name": untrusted(p.str("name"), 80), "enabled": enabled}}), None, 0.0)
        }
        "set_route_price" => {
            let route_id = args.get("route_id").and_then(Value::as_i64).filter(|x| *x > 0);
            if route_id.is_none() { return err(400, "route_id fehlt"); }
            let route_id = route_id.unwrap();
            let allow_free = args.get("allow_free").and_then(Value::as_bool).unwrap_or(false);
            let has_media = args.get("amount").is_some();
            let has_tokens = args.get("price_in").is_some() || args.get("price_out").is_some();
            if !has_media && !has_tokens { return err(400, "amount/per oder price_in/price_out sind nötig"); }
            let amount = args.get("amount").and_then(Value::as_f64);
            let per = args.get("per").and_then(Value::as_str).unwrap_or("").trim().to_string();
            if has_media && (amount.is_none() || !matches!(per.as_str(), "request" | "second" | "image" | "predict_second")) {
                return err(400, "amount und per (request|second|image|predict_second) sind nötig");
            }
            if let Some(a) = amount
                && (!a.is_finite() || a < 0.0) { return err(400, "amount ungültig"); }
            let price_in = args.get("price_in").and_then(Value::as_f64);
            let price_out = args.get("price_out").and_then(Value::as_f64);
            for v in [price_in, price_out].into_iter().flatten() {
                if !v.is_finite() || v < 0.0 { return err(400, "price_in/price_out ungültig"); }
            }
            let Some(route_row0) = db::q1("SELECT * FROM routes WHERE id=?", &[&route_id]) else { return err(404, "Route nicht gefunden") };
            let Some(r) = crate::ext::genmedia::worker::route_row(route_id) else { return err(404, "Route nicht gefunden") };
            let model_slug = r.opt_str("slug").unwrap_or("").to_string();
            let pname = r.opt_str("pname").unwrap_or("").to_string();
            let upstream_model = r.opt_str("upstream_model").unwrap_or("").to_string();
            let dkey = format!("{}|{}|{}", model_slug, pname, upstream_model);
            if let Some(o) = locked("route", &dkey) { return o; }
            if let Some(o) = locked_id("route", route_id) { return o; }
            // Token-Preise wie Admin-Seite (route_update): aktivierte Route darf nicht
            // auf 0/0; 0 nur mit allow_free (oder OR-Free, hier vereinfacht allow_free).
            let pin_eff = price_in.unwrap_or_else(|| route_row0.f64("price_in"));
            let pout_eff = price_out.unwrap_or_else(|| route_row0.f64("price_out"));
            let enabled_route = route_row0.i64("enabled") != 0;
            if has_tokens && enabled_route && !allow_free && (pin_eff <= 0.0 || pout_eff <= 0.0) {
                return err(400, "Token-Preise fehlen oder sind 0 – price_in/price_out > 0 oder allow_free: true nötig");
            }
            if has_media && amount.unwrap_or(0.0) == 0.0 && !allow_free {
                return err(400, "amount 0 nur mit allow_free: true");
            }
            let mp: Value = serde_json::from_str(r.opt_str("media_pricing").unwrap_or("{}")).unwrap_or(json!({}));
            let cur_price = mp.get("gen_price").cloned().unwrap_or(Value::Null);
            let clean = json!({"route_id": route_id, "model": model_slug, "provider": pname,
                               "from": {"gen_price": cur_price, "price_in": route_row0.f64("price_in"), "price_out": route_row0.f64("price_out")},
                               "to": {"gen_price": if has_media { json!({"amount": amount.unwrap(), "per": per}) } else { Value::Null },
                                      "price_in": price_in, "price_out": price_out}});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            if has_media {
                let cur = db::q1("SELECT media_pricing FROM routes WHERE id=?", &[&route_id]).map(|x| x.opt_str("media_pricing").unwrap_or("{}").to_string()).unwrap_or_else(|| "{}".into());
                let mut m: Value = serde_json::from_str(&cur).unwrap_or(json!({}));
                if let Some(o) = m.as_object_mut() {
                    o.insert("gen_price".into(), json!({"amount": amount.unwrap(), "per": per}));
                }
                let mp_s = crate::media_direct::dumps_sorted(&m);
                db::ex("UPDATE routes SET media_pricing=? WHERE id=?", &[&mp_s, &route_id]);
            }
            if has_tokens {
                db::ex("UPDATE routes SET price_in=?, price_out=? WHERE id=?", &[&pin_eff, &pout_eff, &route_id]);
            }
            audit(&ctx, "mcp_admin_set_route_price", json!({"route_id": route_id, "amount": amount, "per": per, "price_in": price_in, "price_out": price_out}));
            ok(json!({"route_id": route_id}), None, 0.0)
        }
        "stop_compute_session" => {
            let sid = s(args.get("id").unwrap_or(&Value::Null));
            if sid.is_empty() { return err(400, "Feld 'id' fehlt"); }
            let Some(sess) = crate::ext::compute::store::session_by_id(&sid) else { return err(404, "Sitzung nicht gefunden") };
            let clean = json!({"id": sid, "from_status": sess.str("status"), "to_status": "stopped"});
            if let Err(o) = write_gate(&ctx, tool, &args, &clean) { return o; }
            let done = super::colab::stop_session_now(&ctx.st, &sess, "admin_mcp").await;
            audit(&ctx, "mcp_admin_stop_session", json!({"id": trunc(&sid, 40), "done": done}));
            ok(json!({"ok": done, "id": sid}), None, 0.0)
        }
        _ => err(404, format!("Unbekanntes Werkzeug {tool}")),
    }
}

impl LocalServer for AdminServer {
    fn alias(&self) -> &str { "admin" }

    fn tools(&self) -> Vec<Value> { tools() }

    fn visible(&self, ctx: &Ctx) -> bool {
        if super::manual_server("admin") { return false; }
        allowed(ctx)
    }

    fn call(&self, ctx: Ctx, tool: &str, args: Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolOutcome> + Send>> {
        let tool = tool.to_string();
        Box::pin(async move { call_tool(ctx, &tool, args).await })
    }
}
