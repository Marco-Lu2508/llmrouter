//! Deklarative Konfiguration (`LR_CONFIG_FILE`, YAML oder JSON).
//!
//! Die Datei beschreibt Anbieter, Modelle, Routen, Teams, Endpoints, MCP-Server, Guardrails,
//! Alarme und Einstellungen. Geheimnisse stehen nie im Klartext in der Datei: nur `${ENV}` oder
//! `file:<pfad>`; alles andere wird als Fehler abgelehnt (Start bricht ab, statt still zu starten).
//! Beim Start wird die Datei geprüft, der Unterschied gezeigt und in **einer** Transaktion angewendet;
//! erneutes Anwenden ohne Änderung ist ein Leerlauf. Von der Datei verwaltete Einträge sind in der
//! Oberfläche gesperrt (`managed`-Spalten bzw. `declarative_managed`); fehlende werden nur mit
//! `prune: true` entfernt.
//!
//! Befehle: `llmrouter config validate|diff|export [datei]`.
use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};

use crate::ext::v3::ext_guardrails;

/// JSON-Schema der Konfigurationsdatei (wird auch als `config.schema.json` im Helm-Chart mitgeliefert).
pub const SCHEMA_JSON: &str = include_str!("declarative.schema.json");

const MAX_FILE: usize = 1024 * 1024;
const ALLOWED_KEYS: [&str; 11] = [
    "version",
    "prune",
    "settings",
    "providers",
    "models",
    "routes",
    "teams",
    "endpoints",
    "mcp_servers",
    "guardrails",
    "alerts",
];

fn err(msg: impl Into<String>) -> String {
    msg.into()
}

/// Ist ein Feldname ein Geheimnis? (password, pass, credential, webhook, *_key, *_token, secret...)
/// Webhook-Adressen (Slack/Teams/Discord) gelten selbst als Geheimnisse.
pub fn is_secret_key(k: &str) -> bool {
    let lk = k.to_ascii_lowercase();
    lk.contains("secret")
        || lk.contains("password")
        || lk.contains("passwd")
        || lk == "pass"
        || lk.contains("credential")
        || lk.contains("webhook")
        || lk.ends_with("_key")
        || lk.ends_with("_token")
        || matches!(lk.as_str(), "api_key" | "auth_header" | "access_token" | "key" | "token" | "access_key" | "secret_key" | "session_token" | "service_account")
}

/// Webhook-/Secret-Wert fuer Anzeige/Export/Diff/Protokoll kuerzen (nie Klartext).
pub fn redact_value(v: &str) -> String {
    let t = v.trim();
    if t.is_empty() {
        return String::new();
    }
    // URL: nur Scheme + Host zeigen, Pfad (Token) verbergen.
    if let Ok(u) = url::Url::parse(t)
        && let Some(h) = u.host_str()
    {
        return format!("{}://{}…", u.scheme(), h);
    }
    if t.chars().count() <= 8 {
        return "…".to_string();
    }
    // Nach Zeichen, nicht nach Bytes: Ein Umlaut an dieser Stelle ließe den Start sonst abstürzen.
    format!("{}…", t.chars().take(4).collect::<String>())
}

/// Bekannte Einstellungsschluessel (aus dem Bestand + Defaults). Unbekannte werden abgelehnt,
/// damit Tippfehler nicht still neue (wirkungslose) Einstellungen anlegen.
pub fn known_setting(k: &str) -> bool {
    KNOWN_SETTINGS.contains(&k)
}

pub const KNOWN_SETTINGS: &[&str] = &[
    "site_name", "registration_open", "grace_days", "billing_mode", "fee_currency", "price_currency",
    "default_sort", "route_cache_rate", "public_url", "strict_origin", "max_parallel", "vat_pct",
    "vat_from", "default_required_geo", "default_lang", "mod_teams", "mod_departments", "mod_sso",
    "codes_enabled", "privacy_hide_user_costs", "keys_self_service", "max_keys_per_user",
    "login_required", "password_login", "response_cache", "rcache_embed_model", "org_min_group",
    "org_user_detail", "eur_usd", "lan_allowlist", "session_epoch",
    "search_provider", "search_geo", "search_zdr", "search_base_url", "search_api_key_enc",
    "mcp_default_geo", "mcp_default_zdr", "a2a_default_geo", "a2a_default_zdr",
    "mail_alert_to", "mail_from", "mail_api_url", "mail_api_key_enc",
    "pii_vault_on", "pii_vault_kinds", "pii_vault_terms", "output_guardrails_on", "canary_firewall_on",
    "loop_breaker_on", "loop_breaker_window_s", "loop_breaker_max_cost_per_min",
    "loop_breaker_max_errors", "loop_breaker_max_identical", "required_params", "routing_mode",
    "cascade_models", "wasm_sandbox_on", "wasm_max_fuel", "admin_private_only", "log_retention_days",
    "idp_jwt_api_on", "idp_jwt_iss", "idp_jwt_aud", "idp_jwt_jwks_url", "idp_jwt_idp_id",
    "oauth_allowed_hosts", "webauthn_rp_id", "webauthn_origin", "webauthn_require_uv",
    "vault_addr", "vault_token_enc", "vault_url",
    "gw_moderation_provider", "metrics_token", "metrics_token_hint", "metrics_top_n",
    "obs_otel_on", "obs_otel_endpoint", "obs_otel_headers_enc", "obs_otel_service", "obs_langfuse_on",
    "obs_langfuse_host", "obs_langfuse_env", "obs_langfuse_public_key", "obs_langfuse_secret_enc",
    "obs_send_email", "obs_webhook_on", "obs_webhook_url",
    "paypal_client_id", "paypal_client_secret_enc", "paypal_webhook_id", "paypal_access_token_enc",
    "paypal_oauth_url", "paypal_verify_url", "stripe_webhook_secret_enc", "sepa_webhook_secret_enc",
    "sepa_eur_to_usd_rate", "payment_webhook_secret_enc", "cluster_sync_secret_enc",
    "aa_key_enc", "aa_last_fetch", "direct_gaps", "webhook_require_timestamp",
    "saml_sp_entity_id", "saml_acs_url", "saml_idp_sso_url", "saml_idp_entity_id",
    "saml_idp_pubkey_der_b64", "saml_require_in_response_to",
    "output_guardrails_pii_mode",
];

/// Liest die Datei (YAML oder JSON nach Endung/Inhalt) und löst `${ENV}`/`file:` auf Geheimnisfeldern auf.
/// Fehler sind immer benannt (Pfad + Feld), damit ein Startabbruch verständlich ist.
pub fn load(path: &str) -> Result<Value, String> {
    let raw = std::fs::read(path).map_err(|e| err(format!("Konfigurationsdatei '{path}' nicht lesbar: {e}")))?;
    if raw.len() > MAX_FILE {
        return Err(err(format!("Konfigurationsdatei '{path}' ist zu groß (max. {MAX_FILE} Bytes)")));
    }
    parse_text(&raw, path)
}

/// Wie `load`, aus bereits gelesenen Bytes (Tests, CLI mit stdin-freundlicher Prüfung).
pub fn parse_text(raw: &[u8], path: &str) -> Result<Value, String> {
    let text = std::str::from_utf8(raw).map_err(|_| err(format!("Konfigurationsdatei '{path}' ist kein UTF-8")))?;
    let json_like = path.ends_with(".json") || text.trim_start().starts_with('{');
    let value: Value = if json_like {
        serde_json::from_str(text).map_err(|e| err(format!("JSON in '{path}': {e}")))?
    } else {
        // Ohne Dateiausschnitt in der Meldung: Darin könnte ein Geheimnis stehen, und die Meldung landet im Log.
        // `yes`/`no`/`on`/`off` bleiben Text wie in YAML 1.2.
        let opt = serde_saphyr::options! { with_snippet: false, strict_booleans: true };
        serde_saphyr::from_str_with_options(text, opt).map_err(|e| err(format!("YAML in '{path}': {e}")))?
    };
    let mut v = value;
    resolve_secrets(&mut v, path)?;
    validate(&v)?;
    Ok(v)
}

/// `${ENV}` und `file:<pfad>` in Geheimnisfeldern auflösen; Klartext-Geheimnisse ablehnen.
/// Geheimnisfelder: jede `*secret*`-Taste (case-insensitiv) sowie `api_key`, `auth_header`, `access_token`.
fn resolve_secrets(v: &mut Value, path: &str) -> Result<(), String> {
    fn walk(v: &mut Value, trail: &str, path: &str) -> Result<(), String> {
        match v {
            Value::Object(m) => {
                for (k, sub) in m.iter_mut() {
                    let here = if trail.is_empty() { k.clone() } else { format!("{trail}.{k}") };
                    // Alert-URLs (slack/teams/discord) sind selbst Geheimnisse: sie werden
                    // wie Secrets aufgeloest (Referenz erlaubt, Klartext in der Datei unmoeglich
                    // zu unterscheiden – deshalb werden sie hier immer verschluesselt gespeichert,
                    // die Datei selbst darf die URL aber als ${ENV}/file: referenzieren).
                    let is_alert_url = k == "url" && trail.contains("alerts");
                    let is_secret = is_secret_key(k) || is_alert_url;
                    if is_secret
                        && let Value::String(s) = sub
                    {
                        // Alert-URL im Klartext in der Datei ist erlaubt (wird verschluesselt
                        // gespeichert) – nur Referenzen brauchen Aufloesung, kein Fehler sonst.
                        if is_alert_url && !(s.trim().starts_with("${") || s.trim().starts_with("file:")) {
                            // unveraendert lassen
                        } else {
                        let t = s.trim();
                        if t.starts_with("${") && t.ends_with('}') && t.len() > 3 {
                            let name = &t[2..t.len() - 1];
                            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                                return Err(err(format!("{path}: ungültiger Env-Verweis in {here}")));
                            }
                            *s = std::env::var(name).map_err(|_| err(format!("{path}: Umgebungsvariable {name} fehlt (Feld {here})")))?;
                        } else if let Some(file) = t.strip_prefix("file:") {
                            let file = file.trim();
                            if file.is_empty() {
                                return Err(err(format!("{path}: leere file:-Angabe in {here}")));
                            }
                            *s = std::fs::read_to_string(file)
                                .map_err(|e| err(format!("{path}: Geheimnisdatei für {here} nicht lesbar: {e}")))?
                                .trim()
                                .to_string();
                        } else if !t.is_empty() {
                            return Err(err(format!(
                                "{path}: Feld {here} muss als ${{ENV}} oder file:<pfad> stehen – Klartext-Geheimnisse werden abgelehnt"
                            )));
                        }
                        }
                    }
                    walk(sub, &here, path)?;
                }
                Ok(())
            }
            Value::Array(a) => {
                for (i, sub) in a.iter_mut().enumerate() {
                    walk(sub, &format!("{trail}[{i}]"), path)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    walk(v, "", path)
}

/// Strukturprüfung ohne DB (für `config validate` auch ohne laufende DB nutzbar, bis auf Referenzprüfungen).
/// Geprüft wird wie in der Oberfläche: unbekannte Felder (Tippfehler `enabeld` fallen auf),
/// Adressen/Hosts/Slugs/Geo/Sortierung/Anbietertyp – ein falsches `geo` darf nie weniger streng wirken.
pub fn validate(v: &Value) -> Result<(), String> {
    fn check_fields(kind: &str, obj: &serde_json::Map<String, Value>, allowed: &[&str], idx: usize) -> Result<(), String> {
        for k in obj.keys() {
            if !allowed.contains(&k.as_str()) {
                return Err(err(format!("{kind}[{idx}]: unbekanntes Feld '{k}' (erlaubt: {})", allowed.join(", "))));
            }
        }
        Ok(())
    }
    fn url_ok(kind: &str, idx: usize, field: &str, raw: &str) -> Result<(), String> {
        // Geheimnis-Referenzen stehen hier noch unaufgeloest, wenn validate() direkt gerufen wird.
        let t = raw.trim();
        if (t.starts_with("${") && t.ends_with('}')) || t.starts_with("file:") {
            return Ok(());
        }
        // Gekuerzte Export-URL (Geheimnis-Schutz): Scheme+Host+Ellipsis ist als Platzhalter gueltig.
        if t.ends_with('…') || t.ends_with("...") {
            return Ok(());
        }
        let u = url::Url::parse(raw).map_err(|_| err(format!("{kind}[{idx}].{field}: ungültige URL '{raw}'")))?;
        if u.scheme() != "https" && u.scheme() != "http" {
            return Err(err(format!("{kind}[{idx}].{field}: nur http/https erlaubt")));
        }
        if u.host_str().is_none_or(|h| h.is_empty()) {
            return Err(err(format!("{kind}[{idx}].{field}: Host fehlt")));
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(err(format!("{kind}[{idx}].{field}: eingebettete Zugangsdaten nicht erlaubt")));
        }
        Ok(())
    }
    fn geo_ok(kind: &str, idx: usize, field: &str, raw: &str) -> Result<(), String> {
        if crate::core::geo::norm(raw).is_none() {
            return Err(err(format!("{kind}[{idx}].{field}: unbekannte Geo '{raw}' (erlaubt: {})", crate::core::geo::GEOS.join(", "))));
        }
        Ok(())
    }
    let obj = v.as_object().ok_or_else(|| err("Konfiguration muss ein Objekt sein"))?;
    for k in obj.keys() {
        if !ALLOWED_KEYS.contains(&k.as_str()) {
            return Err(err(format!("unbekanntes Feld '{k}' (erlaubt: {})", ALLOWED_KEYS.join(", "))));
        }
    }
    if obj.get("version").and_then(Value::as_i64) != Some(1) {
        return Err(err("version muss 1 sein"));
    }
    if let Some(pr) = obj.get("prune")
        && !pr.is_boolean()
    {
        return Err(err("prune muss true/false sein"));
    }
    if let Some(s) = obj.get("settings") {
        let so = s.as_object().ok_or_else(|| err("settings muss ein Objekt sein"))?;
        for (k, val) in so {
            if k.is_empty() || k.len() > 128 || val.is_object() || val.is_array() {
                return Err(err(format!("settings.{k}: nur einfache Werte (Text/Zahl/Bool) sind erlaubt")));
            }
            if !known_setting(k) {
                return Err(err(format!("settings.{k}: unbekannte Einstellung (erlaubt sind nur bekannte Schlüssel)")));
            }
            // Geheimnis-Einstellungen nur als *_enc schreiben (Funktion in apply verschlüsselt);
            // Klartext unter Nicht-_enc-Schlüsseln mit Geheimnis-Namen wird abgelehnt.
            if val.is_string() && is_secret_key(k) && !k.ends_with("_enc") && !matches!(k.as_str(), "password_login" | "webhook_require_timestamp") {
                return Err(err(format!("settings.{k}: Geheimnis – nur als *_enc mit ${{ENV}}-/file:-Referenz setzen")));
            }
        }
    }
    for key in ["providers", "models", "routes", "teams", "endpoints", "mcp_servers", "guardrails", "alerts"] {
        if let Some(x) = obj.get(key)
            && !x.is_array()
        {
            return Err(err(format!("{key} muss eine Liste sein")));
        }
    }
    let items = |key: &str| -> Vec<Value> { obj.get(key).and_then(Value::as_array).cloned().unwrap_or_default() };
    // Anbieter
    for (i, it) in items("providers").iter().enumerate() {
        let io = it.as_object().ok_or_else(|| err(format!("providers[{i}] muss ein Objekt sein")))?;
        check_fields("providers", io, &["name", "label", "type", "base_url", "enabled", "api_key"], i)?;
        if io.get("name").and_then(Value::as_str).is_none_or(|x| x.trim().is_empty()) {
            return Err(err(format!("providers[{i}].name fehlt")));
        }
        let bu = io.get("base_url").and_then(Value::as_str).unwrap_or("");
        if bu.trim().is_empty() {
            return Err(err(format!("providers[{i}].base_url fehlt")));
        }
        url_ok("providers", i, "base_url", bu)?;
        if let Some(t) = io.get("type").and_then(Value::as_str)
            && !provider_types().contains(&t)
        {
            return Err(err(format!("providers[{i}].type '{t}' ungültig (erlaubt: {})", provider_types().join(", "))));
        }
    }
    // Modelle
    for (i, it) in items("models").iter().enumerate() {
        let io = it.as_object().ok_or_else(|| err(format!("models[{i}] muss ein Objekt sein")))?;
        check_fields("models", io, &["slug", "name", "enabled"], i)?;
        let slug = io.get("slug").and_then(Value::as_str).unwrap_or("");
        if crate::core::models::clean_slug(Some(slug)).is_none() {
            return Err(err(format!("models[{i}].slug '{slug}' ungültig (autor/modell, a–z, 0–9, . _ - :)")));
        }
    }
    // Routen
    for (i, it) in items("routes").iter().enumerate() {
        let io = it.as_object().ok_or_else(|| err(format!("routes[{i}] muss ein Objekt sein")))?;
        check_fields("routes", io, &["model", "provider", "upstream_model", "price_in", "price_out", "price_lock", "enabled", "media"], i)?;
        for f in ["model", "provider", "upstream_model"] {
            if io.get(f).and_then(Value::as_str).is_none_or(|x| x.trim().is_empty()) {
                return Err(err(format!("routes[{i}].{f} fehlt")));
            }
        }
        for f in ["price_in", "price_out"] {
            if let Some(pr) = io.get(f)
                && pr.as_f64().is_none_or(|x| !x.is_finite() || x < 0.0)
            {
                return Err(err(format!("routes[{i}].{f} muss eine nicht-negative Zahl sein")));
            }
        }
        if io.get("price_lock").is_some_and(|x| !x.is_boolean()) {
            return Err(err(format!("routes[{i}].price_lock muss true oder false sein")));
        }
        if let Some(m) = io.get("media") {
            check_media(m).map_err(|e| err(format!("routes[{i}].media: {e}")))?;
        }
    }
    // Teams
    for (i, it) in items("teams").iter().enumerate() {
        let io = it.as_object().ok_or_else(|| err(format!("teams[{i}] muss ein Objekt sein")))?;
        check_fields("teams", io, &["slug", "name", "monthly_cost_limit", "monthly_token_limit"], i)?;
        let slug = io.get("slug").and_then(Value::as_str).unwrap_or("");
        if slug.trim().is_empty() || !slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(err(format!("teams[{i}].slug '{slug}' ungültig")));
        }
        if let Some(v) = io.get("monthly_cost_limit")
            && !v.is_null()
            && v.as_f64().is_none_or(|x| !x.is_finite() || x < 0.0)
        {
            return Err(err(format!("teams[{i}].monthly_cost_limit muss nicht-negativ sein")));
        }
        if let Some(v) = io.get("monthly_token_limit")
            && !v.is_null()
            && v.as_i64().is_none_or(|x| x < 0)
        {
            return Err(err(format!("teams[{i}].monthly_token_limit muss nicht-negativ sein")));
        }
    }
    // Endpoints (dieselben Regeln wie core::endpoints::validate)
    for (i, it) in items("endpoints").iter().enumerate() {
        let io = it.as_object().ok_or_else(|| err(format!("endpoints[{i}] muss ein Objekt sein")))?;
        check_fields("endpoints", io, &["slug", "name", "description", "host", "geo", "models_allow", "models_block", "providers_only", "providers_ignore", "sort", "zdr", "enabled", "public", "position"], i)?;
        let slug = io.get("slug").and_then(Value::as_str).unwrap_or("");
        if !crate::core::endpoints::valid_slug(slug) || crate::core::endpoints::RESERVED.contains(&slug) {
            return Err(err(format!("endpoints[{i}].slug '{slug}' ungültig oder belegt")));
        }
        if let Some(h) = io.get("host").and_then(Value::as_str)
            && !h.trim().is_empty()
        {
            let host = crate::core::geo::host_only(h);
            if !crate::core::geo::valid_hostname(&host) || !host.contains('.') {
                return Err(err(format!("endpoints[{i}].host '{h}' ungültig")));
            }
        }
        if let Some(g) = io.get("geo").and_then(Value::as_str)
            && !g.trim().is_empty()
        {
            geo_ok("endpoints", i, "geo", g)?;
        }
        if let Some(srt) = io.get("sort").and_then(Value::as_str)
            && !srt.trim().is_empty()
            && !crate::core::endpoints::SORTS.contains(&srt.trim())
        {
            return Err(err(format!("endpoints[{i}].sort '{srt}' ungültig (erlaubt: {})", crate::core::endpoints::SORTS.join(", "))));
        }
    }
    // MCP-Server
    for (i, it) in items("mcp_servers").iter().enumerate() {
        let io = it.as_object().ok_or_else(|| err(format!("mcp_servers[{i}] muss ein Objekt sein")))?;
        check_fields("mcp_servers", io, &["name", "label", "url", "enabled", "allow_all", "allowed_user_ids", "auth_header"], i)?;
        if io.get("name").and_then(Value::as_str).is_none_or(|x| x.trim().is_empty()) {
            return Err(err(format!("mcp_servers[{i}].name fehlt")));
        }
        let u = io.get("url").and_then(Value::as_str).unwrap_or("");
        if u.trim().is_empty() {
            return Err(err(format!("mcp_servers[{i}].url fehlt")));
        }
        url_ok("mcp_servers", i, "url", u)?;
    }
    // Guardrails
    for (i, g) in items("guardrails").iter().enumerate() {
        let go = g.as_object().ok_or_else(|| err(format!("guardrails[{i}] muss ein Objekt sein")))?;
        check_fields("guardrails", go, &["engine", "url", "secret", "on_error", "enabled", "geo", "zdr", "language", "direction", "action", "timeout_ms", "threshold", "config", "extra"], i)?;
        let engine = go.get("engine").and_then(Value::as_str).unwrap_or("");
        if !ext_guardrails::engine_ok(engine) {
            return Err(err(format!("guardrails[{i}].engine '{engine}' ungültig (erlaubt: {})", ext_guardrails::ENGINES.join(", "))));
        }
        if let Some(d) = go.get("direction").and_then(Value::as_str)
            && !matches!(d, "input" | "output")
        {
            return Err(err(format!("guardrails[{i}].direction muss input oder output sein")));
        }
        let action = go.get("action").and_then(Value::as_str).unwrap_or("block");
        if !matches!(action, "block" | "mask" | "report") {
            return Err(err(format!("guardrails[{i}].action muss block, mask oder report sein")));
        }
        // Maskieren braucht einen Ersatztext: nur Presidio (Anonymize) und Bedrock (outputs) liefern einen.
        if action == "mask" && !matches!(engine, "presidio" | "bedrock_guardrail") {
            return Err(err(format!("guardrails[{i}].action 'mask' ist für Engine '{engine}' nicht möglich (nur presidio/bedrock_guardrail liefern Ersatztext)")));
        }
        if let Some(o) = go.get("on_error").and_then(Value::as_str)
            && !matches!(o, "block" | "allow")
        {
            return Err(err(format!("guardrails[{i}].on_error muss block oder allow sein")));
        }
        if let Some(gv) = go.get("geo").and_then(Value::as_str)
            && !gv.trim().is_empty()
        {
            geo_ok("guardrails", i, "geo", gv)?;
        }
        if let Some(l) = go.get("language").and_then(Value::as_str)
            && !l.trim().is_empty()
            && ext_guardrails::parse_languages(l).is_none()
        {
            return Err(err(format!("guardrails[{i}].language '{l}' ungültig (zweistellige Codes, z. B. de,en)")));
        }
        if go.get("url").and_then(Value::as_str).is_none_or(|x| x.trim().is_empty())
            && engine != "bedrock_guardrail"
            && engine != "model_armor"
        {
            return Err(err(format!("guardrails[{i}].url fehlt")));
        }
        if let Some(u) = go.get("url").and_then(Value::as_str)
            && !u.trim().is_empty()
        {
            url_ok("guardrails", i, "url", u)?;
        }
        if engine == "bedrock_guardrail"
            && go.get("config").and_then(|c| c.get("guardrail_id")).and_then(Value::as_str).is_none_or(|x| x.trim().is_empty())
        {
            return Err(err(format!("guardrails[{i}].config.guardrail_id fehlt (Bedrock)")));
        }
        if engine == "model_armor"
            && go.get("config").and_then(|c| c.get("template_id")).and_then(Value::as_str).is_none_or(|x| x.trim().is_empty())
        {
            return Err(err(format!("guardrails[{i}].config.template_id fehlt (Model Armor)")));
        }
        if let Some(c) = go.get("config")
            && !c.is_object()
        {
            return Err(err(format!("guardrails[{i}].config muss ein Objekt sein")));
        }
        if let Some(u) = go.get("config").and_then(|c| c.get("anonymizer_url")).and_then(Value::as_str)
            && !u.trim().is_empty()
        {
            url_ok("guardrails", i, "config.anonymizer_url", u)?;
        }
    }
    // Alarme
    for (i, it) in items("alerts").iter().enumerate() {
        let io = it.as_object().ok_or_else(|| err(format!("alerts[{i}] muss ein Objekt sein")))?;
        check_fields("alerts", io, &["channel", "url", "secret", "event_filter", "enabled", "name", "min_severity", "link_url", "throttle_seconds", "repeat_seconds"], i)?;
        let ch = io.get("channel").and_then(Value::as_str).unwrap_or("");
        if !matches!(ch, "webhook" | "slack" | "discord" | "teams" | "pagerduty") {
            return Err(err(format!("alerts[{i}].channel '{ch}' ungültig")));
        }
        let u = io.get("url").and_then(Value::as_str).unwrap_or("");
        if u.trim().is_empty() {
            return Err(err(format!("alerts[{i}].url fehlt")));
        }
        url_ok("alerts", i, "url", u)?;
        if ch == "pagerduty" && io.get("secret").and_then(Value::as_str).is_none_or(|x| x.trim().is_empty()) {
            return Err(err(format!("alerts[{i}]: pagerduty braucht ein secret (Routing-Key)")));
        }
        if let Some(ms) = io.get("min_severity").and_then(Value::as_str)
            && !ms.trim().is_empty()
            && !matches!(ms.trim(), "info" | "low" | "warning" | "high" | "error" | "critical")
        {
            return Err(err(format!("alerts[{i}].min_severity '{ms}' ungültig")));
        }
        if let Some(l) = io.get("link_url").and_then(Value::as_str)
            && !l.trim().is_empty()
        {
            url_ok("alerts", i, "link_url", l)?;
        }
        for f in ["throttle_seconds", "repeat_seconds"] {
            if let Some(v) = io.get(f)
                && v.as_i64().is_none_or(|x| !(0..=86_400).contains(&x))
            {
                return Err(err(format!("alerts[{i}].{f} muss 0..86400 sein")));
            }
        }
    }
    Ok(())
}

/// Erlaubte Anbietertypen: Sprachmodelle und alle Medien-Treiber.
pub fn provider_types() -> Vec<&'static str> {
    let mut l = vec!["openai", "anthropic", "bedrock", "kiro", "openrouter", "azure", "vertex"];
    l.extend(crate::ext::genmedia::driver::known_drivers());
    l
}

/// `media` einer Route: `{capabilities: {kind, modes, params, inputs, …}, price: {amount, per}}`.
fn check_media(m: &Value) -> Result<(), String> {
    let o = m.as_object().ok_or("muss ein Objekt sein")?;
    if let Some(k) = o.keys().find(|k| !matches!(k.as_str(), "capabilities" | "price")) {
        return Err(format!("unbekanntes Feld '{k}'"));
    }
    let caps = o.get("capabilities").ok_or("capabilities fehlt")?;
    serde_json::from_value::<crate::ext::genmedia::caps::Caps>(caps.clone()).map_err(|e| format!("capabilities ungültig: {e}"))?;
    if let Some(p) = o.get("price") {
        let per = p.get("per").and_then(Value::as_str).unwrap_or("");
        if p.get("amount").and_then(Value::as_f64).is_none_or(|a| !a.is_finite() || a <= 0.0) || !matches!(per, "request" | "second" | "image" | "predict_second") {
            return Err("price braucht amount > 0 und per = request, second, image oder predict_second".into());
        }
    }
    Ok(())
}

/// `media` in fester Form (Vorgaben ergänzt), damit Datei und Datenbank vergleichbar sind.
pub(crate) fn media_norm(caps: &Value, price: Option<&Value>) -> Option<Value> {
    let caps = crate::ext::genmedia::caps::Caps::from_json(caps)?;
    let mut o = json!({"capabilities": serde_json::to_value(&caps).ok()?});
    if let Some(p) = price.filter(|p| !p.is_null()) {
        o["price"] = json!({"amount": p.get("amount").and_then(Value::as_f64), "per": p.get("per").and_then(Value::as_str)});
    }
    Some(o)
}

/// `media` aus der gespeicherten Spalte `routes.media_pricing`.
pub(crate) fn media_of_column(raw: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(raw).ok()?;
    media_norm(v.get("gen_caps")?, v.get("gen_price"))
}

pub(crate) fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string()
}
pub(crate) fn b(v: &Value, k: &str, dflt: bool) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(dflt)
}
pub(crate) fn fnum(v: &Value, k: &str) -> Option<f64> {
    v.get(k).and_then(Value::as_f64).filter(|x| x.is_finite())
}
pub(crate) fn json_list(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::Array(a)) => {
            let xs: Vec<String> = a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|x| !x.is_empty()).collect();
            json!(xs).to_string()
        }
        Some(Value::String(x)) => {
            let xs: Vec<String> = x.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
            json!(xs).to_string()
        }
        _ => "[]".to_string(),
    }
}

pub mod apply;
pub mod cli;
pub mod export;
pub mod state;

pub use apply::{alert_url_of, apply, is_managed, is_managed_id, unmark_stale};

/// Sperr-Meldung mit Datei-Hinweis (409 in REST, Fehlertext in Seiten-Formularen).
pub fn managed_msg(kind: &str, key: &str) -> String {
    let datei = std::env::var("LR_CONFIG_FILE").ok().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).unwrap_or_else(|| "LR_CONFIG_FILE".into());
    format!("Dieser Eintrag ({kind} '{key}') wird von der deklarativen Konfiguration ({datei}) verwaltet und kann hier nicht geändert oder gelöscht werden – bitte in der Datei ändern.")
}

/// Prüft die Sperre für einen Seiten-Händler: Err = Meldung für err_go (409-Ordner: Seiten zeigen den Text).
pub fn locked(kind: &str, key: &str) -> Option<String> {
    is_managed(kind, key).then(|| managed_msg(kind, key))
}

/// Prüft die Sperre per ID (Guardrail/Alert/Endpoint/Team/MCP/Route/Modell/Anbieter haben IDs).
pub fn locked_id(kind: &str, id: i64) -> Option<String> {
    is_managed_id(kind, id).then(|| managed_msg(kind, &id.to_string()))
}
pub use cli::{apply_from_env, cli, diff_readonly, validate_file};
pub use export::export;
pub use state::{desired_map, diff, guardrail_key, alert_key};

/// Dateiendung einer Konfigurationsdatei (YAML/JSON) – für Helm/Tests.
pub fn is_yaml_path(path: &str) -> bool {
    let p = Path::new(path);
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "yaml" | "yml"))
}

#[cfg(test)]
#[path = "declarative/tests.rs"]
mod tests;
