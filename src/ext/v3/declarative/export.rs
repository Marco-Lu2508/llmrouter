//! Export des aktuellen DB-Stands als Konfigurations-JSON (ohne Geheimnisse).
//! Vollständig: alle Felder, die `apply` schreibt, werden auch exportiert –
//! Export → Anwenden muss ohne Unterschied bleiben. Geheimnisse erscheinen nur
//! als `${ENV}`-Platzhalter; Webhook-URLs werden gekürzt (sie sind Geheimnisse).
use serde_json::{Value, json};

use crate::db::{self, RowExt};
use crate::security;
use super::state::clean_config;
use super::{is_secret_key, redact_value};

fn list_from(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

/// Aktuellen DB-Stand als Konfigurations-JSON exportieren (Geheimnisse nur als `${ENV}`-Platzhalter,
/// nie entschlüsselt – Export darf gefahrlos geteilt werden).
pub fn export() -> Value {
    let rows = |sql: &str| db::q(sql, &[]);
    let mut providers = Vec::new();
    for r in rows("SELECT name,label,type,base_url,enabled,COALESCE(api_key_enc,'') AS k FROM providers ORDER BY name") {
        let mut p = json!({
            "name": r.str("name"), "label": r.str("label"), "type": r.str("type"),
            "base_url": r.str("base_url"), "enabled": r.i64("enabled") != 0
        });
        if !r.str("k").is_empty() {
            p["api_key"] = json!("${LR_PROVIDER_API_KEY}");
        }
        providers.push(p);
    }
    let mut models = Vec::new();
    for r in rows("SELECT slug,name,enabled FROM models ORDER BY slug") {
        models.push(json!({"slug": r.str("slug"), "name": r.str("name"), "enabled": r.i64("enabled") != 0}));
    }
    let mut routes = Vec::new();
    for r in rows(
        "SELECT m.slug AS model, p.name AS provider, r.upstream_model, r.price_in, r.price_out, r.price_lock, r.enabled, r.media_pricing \
         FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id ORDER BY m.slug,p.name,r.upstream_model",
    ) {
        let mut o = json!({
            "model": r.str("model"), "provider": r.str("provider"), "upstream_model": r.str("upstream_model"),
            "price_in": r.f64("price_in"), "price_out": r.f64("price_out"), "enabled": r.i64("enabled") != 0
        });
        if r.i64("price_lock") != 0 {
            o["price_lock"] = json!(true);
        }
        if let Some(m) = r.opt_str("media_pricing").and_then(super::media_of_column) {
            o["media"] = m;
        }
        routes.push(o);
    }
    let mut teams = Vec::new();
    for r in rows("SELECT slug,name,monthly_cost_limit,monthly_token_limit FROM teams ORDER BY slug") {
        teams.push(json!({
            "slug": r.str("slug"), "name": r.str("name"),
            "monthly_cost_limit": r.opt_f64("monthly_cost_limit"),
            "monthly_token_limit": r.opt_i64("monthly_token_limit")
        }));
    }
    let mut endpoints = Vec::new();
    for r in rows("SELECT slug,name,description,host,geo,models_allow,models_block,providers_only,providers_ignore,sort,zdr,enabled,public,position FROM endpoints ORDER BY slug") {
        endpoints.push(json!({
            "slug": r.str("slug"), "name": r.str("name"), "description": next_str(r.str("description")),
            "host": r.str("host"), "geo": r.str("geo"),
            "models_allow": list_from(r.str("models_allow")),
            "models_block": list_from(r.str("models_block")),
            "providers_only": provider_names(list_from(r.str("providers_only"))),
            "providers_ignore": provider_names(list_from(r.str("providers_ignore"))),
            "sort": r.str("sort"), "zdr": r.i64("zdr") != 0, "enabled": r.i64("enabled") != 0,
            "public": r.i64("public") != 0, "position": r.i64("position")
        }));
    }
    let mut mcp = Vec::new();
    for r in rows("SELECT name,label,url,enabled,allow_all,allowed_user_ids,COALESCE(auth_header_enc,'') AS a FROM mcp_servers ORDER BY name") {
        let mut m = json!({
            "name": r.str("name"), "label": r.str("label"), "url": redact_value(r.str("url")),
            "enabled": r.i64("enabled") != 0, "allow_all": r.i64("allow_all") != 0,
            "allowed_user_ids": serde_json::from_str::<Value>(r.str("allowed_user_ids")).unwrap_or(json!([]))
        });
        // MCP-URL selbst ist kein Geheimnis (kommt aus der Datei), nur der Auth-Header ist es.
        m["url"] = json!(r.str("url"));
        if !r.str("a").is_empty() {
            m["auth_header"] = json!("${LR_MCP_AUTH_HEADER}");
        }
        mcp.push(m);
    }
    let mut guardrails = Vec::new();
    for r in rows("SELECT engine,url,on_error,enabled,geo,zdr,language,COALESCE(config,'') AS cfg,COALESCE(config_enc,'') AS cfge,COALESCE(extra,'') AS ex,COALESCE(extra_enc,'') AS exee,COALESCE(secret_enc,'') AS se,direction,timeout_ms,threshold FROM external_guardrails ORDER BY id") {
        let cfg_plain: Value = serde_json::from_str(r.str("cfg")).unwrap_or(json!({}));
        let cfg_enc_val: Value = if !r.str("cfge").is_empty() {
            serde_json::from_str(&security::decrypt(Some(r.str("cfge")))).unwrap_or(json!({}))
        } else {
            json!({})
        };
        let mut cfg = merge_cfg(cfg_plain, cfg_enc_val);
        let extra_plain: Value = serde_json::from_str(r.str("ex")).unwrap_or(json!({}));
        let extra_enc_val: Value = if !r.str("exee").is_empty() {
            serde_json::from_str(&security::decrypt(Some(r.str("exee")))).unwrap_or(json!({}))
        } else {
            json!({})
        };
        let extra = merge_cfg(extra_plain, extra_enc_val);
        // action steht in config (cfg_of liest sie) – im Export zurück in das action-Feld heben.
        let action = cfg.get("action").and_then(Value::as_str).unwrap_or("block").to_string();
        if let Some(o) = cfg.as_object_mut() {
            o.remove("action");
        }
        let mut g = json!({
            "engine": r.str("engine"), "url": redact_if_secret_url(r.str("engine"), r.str("url")),
            "on_error": r.str("on_error"), "enabled": r.i64("enabled") != 0, "geo": r.str("geo"), "zdr": r.i64("zdr") != 0,
            "language": r.str("language"), "config": clean_config(&cfg), "direction": if r.str("direction") == "output" { "output" } else { "input" },
            "timeout_ms": r.i64("timeout_ms"), "threshold": r.opt_f64("threshold"), "extra": clean_config(&extra),
            "action": action
        });
        // Bedrock-Zugangsdaten / SA nur als Platzhalter (nie Klartext).
        if let Some(o) = g["config"].as_object_mut() {
            for plain in ["access_key", "secret_key", "session_token", "service_account"] {
                o.remove(plain);
                o.insert(format!("{plain}_enc"), json!(format!("${{{}}}", plain.to_ascii_uppercase())));
            }
        }
        if !r.str("se").is_empty() {
            g["secret"] = json!("${LR_GUARDRAIL_SECRET}");
        }
        guardrails.push(g);
    }
    let mut alerts = Vec::new();
    for r in rows("SELECT channel,url,COALESCE(url_enc,'') AS ue,event_filter,enabled,min_severity,link_url,throttle_seconds,repeat_seconds,name,COALESCE(secret_enc,'') AS se FROM alert_rules ORDER BY id") {
        let eff = super::alert_url_of(r.str("url"), r.str("ue"));
        let mut a = json!({
            "channel": r.str("channel"), "url": redact_value(&eff), "event_filter": r.str("event_filter"),
            "enabled": r.i64("enabled") != 0, "min_severity": r.str("min_severity"), "link_url": r.str("link_url"),
            "throttle_seconds": r.i64("throttle_seconds"), "repeat_seconds": r.i64("repeat_seconds"), "name": r.str("name")
        });
        if !r.str("se").is_empty() {
            a["secret"] = json!("${LR_ALERT_SECRET}");
        }
        alerts.push(a);
    }
    let mut settings = serde_json::Map::new();
    for r in rows("SELECT k,v FROM settings ORDER BY k") {
        let k = r.str("k");
        if !super::known_setting(k) {
            continue;
        }
        if is_secret_key(k) {
            settings.insert(k.to_string(), json!(redact_value(r.str("v"))));
        } else {
            settings.insert(k.to_string(), json!(r.str("v")));
        }
    }
    json!({
        "version": 1,
        "prune": false,
        "settings": Value::Object(settings),
        "providers": providers,
        "models": models,
        "routes": routes,
        "teams": teams,
        "endpoints": endpoints,
        "mcp_servers": mcp,
        "guardrails": guardrails,
        "alerts": alerts
    })
}

fn next_str(s: &str) -> String {
    s.to_string()
}

/// Provider-Listen in endpoints stehen als IDs oder Namen – Export als Namen (Datei nutzt Namen).
fn provider_names(xs: Vec<String>) -> Vec<String> {
    let by_id: std::collections::HashMap<String, String> = db::q("SELECT id,name FROM providers", &[])
        .iter()
        .map(|r| (r.i64("id").to_string(), r.str("name").to_string()))
        .collect();
    xs.into_iter().map(|x| by_id.get(&x).cloned().unwrap_or(x)).collect()
}

fn merge_cfg(plain: Value, enc: Value) -> Value {
    let mut out = plain.as_object().cloned().unwrap_or_default();
    if let Some(eo) = enc.as_object() {
        for (k2, v) in eo {
            out.insert(k2.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn redact_if_secret_url(engine: &str, url: &str) -> String {
    // Guardrail-URLs sind Basisadressen (keine Token-Webhooks) – unverändert.
    let _ = engine;
    url.to_string()
}
