//! Admin: Ziel-Konfiguration speichern (Webhook/Langfuse/OTel/Datenschutz) und Test-Ereignisse senden.
//! Port von `admin_target`, `admin_test`, `_secret_field`, `_valid_url` aus observe.py.
use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value, json};

use super::admin::fget;
use super::config::{self, parse_headers};
use super::queue;
use super::send;
use crate::db::{self, RowExt};
use crate::security;
use crate::ui::{self, ReqInfo};
use crate::ui::req::parse_urlencoded;

/// http:// oder https:// mit gültigem Host, ohne Zugangsdaten oder Steuerzeichen.
pub fn valid_url(u: &str) -> bool {
    if u.chars().any(|c| (c as u32) < 33) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(u) else { return false };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return false;
    }
    parsed.host_str().is_some_and(|h| !h.is_empty())
}

/// Geheimes Feld: `clear_flag` → leeren; sonst nicht-leeres Feld verschlüsselt speichern; leer = behalten.
fn secret_field(f: &[(String, String)], field: &str, key: &str, clear_flag: &str) {
    if fget(f, clear_flag).is_some_and(|v| !v.is_empty()) {
        db::set_setting(key, "");
        return;
    }
    let v = fget(f, field).unwrap_or("").trim();
    if !v.is_empty() {
        db::set_setting(key, &security::encrypt(v));
    }
}

fn target_label(name: &str) -> &'static str {
    queue::label(name)
}

/// POST /admin/observability/target/{name}
pub async fn admin_target(req: ReqInfo, Path(name): Path<String>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let on = if fget(&f, "on").is_some_and(|v| !v.is_empty()) { "1" } else { "0" };
    let fv = |k: &str| fget(&f, k).unwrap_or("").to_string();
    if name == "privacy" {
        db::set_setting("obs_send_email", if fget(&f, "send_email").is_some_and(|v| !v.is_empty()) { "1" } else { "0" });
    } else if name == "webhook" {
        let url = fv("url").trim().to_string();
        if !url.is_empty() && !valid_url(&url) {
            return ui::go("/admin/observability#webhook", None, Some("Webhook-URL muss mit http:// oder https:// beginnen."));
        }
        if on == "1" && url.is_empty() {
            return ui::go("/admin/observability#webhook", None, Some("Zum Einschalten eine Webhook-URL eintragen."));
        }
        db::set_setting("obs_webhook_url", &url);
        secret_field(&f, "secret", "obs_webhook_secret_enc", "clear_secret");
        db::set_setting("obs_webhook_on", on);
    } else if name == "langfuse" {
        let host = fv("host").trim().trim_end_matches('/').to_string();
        if !host.is_empty() && !valid_url(&host) {
            return ui::go("/admin/observability#langfuse", None, Some("Langfuse-Host muss mit http:// oder https:// beginnen."));
        }
        let pk = fv("public_key").trim().to_string();
        db::set_setting("obs_langfuse_host", &host);
        db::set_setting("obs_langfuse_public_key", &pk);
        db::set_setting("obs_langfuse_mode", if fget(&f, "mode") == Some("legacy") { "legacy" } else { "otel" });
        let env: String = fv("env").trim().chars().take(40).collect();
        db::set_setting("obs_langfuse_env", &env);
        secret_field(&f, "secret_key", "obs_langfuse_secret_enc", "clear_secret");
        let has_sk = !security::decrypt(Some(&db::get_setting("obs_langfuse_secret_enc"))).is_empty();
        if on == "1" && !(!host.is_empty() && !pk.is_empty() && has_sk) {
            db::set_setting("obs_langfuse_on", "0");
            config::invalidate();
            return ui::go("/admin/observability#langfuse", None, Some("Zum Einschalten Host, Public Key und Secret Key eintragen."));
        }
        db::set_setting("obs_langfuse_on", on);
    } else if name == "otel" {
        let ep = fv("endpoint").trim().trim_end_matches('/').to_string();
        if !ep.is_empty() && !valid_url(&ep) {
            return ui::go("/admin/observability#otel", None, Some("OTLP-Endpoint muss mit http:// oder https:// beginnen."));
        }
        if on == "1" && ep.is_empty() {
            return ui::go("/admin/observability#otel", None, Some("Zum Einschalten einen OTLP-Endpoint eintragen."));
        }
        db::set_setting("obs_otel_endpoint", &ep);
        let service: String = fv("service").trim().chars().take(60).collect();
        db::set_setting("obs_otel_service", &service);
        if fget(&f, "clear_headers").is_some_and(|v| !v.is_empty()) {
            db::set_setting("obs_otel_headers_enc", "");
        } else if !fv("headers").trim().is_empty() {
            let hd = parse_headers(&fv("headers"));
            if hd.is_empty() {
                return ui::go("/admin/observability#otel", None, Some("Header nicht lesbar – je Zeile „Name: Wert“."));
            }
            let map: serde_json::Map<String, Value> = hd.into_iter().map(|(k, v)| (k, Value::from(v))).collect();
            db::set_setting("obs_otel_headers_enc", &security::encrypt(&Value::Object(map).to_string()));
        }
        db::set_setting("obs_otel_on", on);
    } else {
        return ui::go("/admin/observability", None, Some("Unbekanntes Ziel."));
    }
    db::audit("observe_config", json!({"target": name, "on": on}), Some(u.i64("id")));
    config::invalidate();
    super::user::clear_cache();
    let anchor = if name == "privacy" { String::new() } else { format!("#{name}") };
    let mut msg = format!("{}: gespeichert.", if name == "privacy" { "Datenschutz" } else { target_label(&name) });
    let target_url: String = match name.as_str() {
        "webhook" => fv("url"),
        "langfuse" => fv("host"),
        "otel" => fv("endpoint"),
        _ => String::new(),
    };
    if on == "1"
        && !target_url.is_empty()
        && let Ok(pu) = url::Url::parse(&target_url)
        && let Some(h) = pu.host_str()
        && let Ok(ip) = h.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>()
        && crate::net::public::ip_blocked(ip)
        && std::env::var("LR_FETCH_ALLOW_HOSTS").unwrap_or_default().trim().is_empty()
    {
        msg.push_str(" Hinweis: Private Ziel-IP wird zur Laufzeit nur gesendet, wenn LR_FETCH_ALLOW_HOSTS diesen Host freigibt.");
    }
    ui::go(&format!("/admin/observability{anchor}"), Some(&msg), None)
}

/// POST /admin/observability/test/{name}: synthetisches Ereignis sofort senden (kein Modell-Call, nichts gebucht).
pub async fn admin_test(req: ReqInfo, Path(name): Path<String>, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !queue::TARGET_NAMES.contains(&name.as_str()) {
        return ui::go("/admin/observability", None, Some("Unbekanntes Ziel."));
    }
    let (ok, text) = send_test(&name, Some(u.i64("id"))).await;
    let anchor = format!("/admin/observability#{name}");
    if ok { ui::go(&anchor, Some(&text), None) } else { ui::go(&anchor, None, Some(&text)) }
}

/// Test-Ereignis zustellen. Ziel wird forciert gelesen (Secrets entschlüsselt, auch wenn aus).
pub async fn send_test(name: &str, user_id: Option<i64>) -> (bool, String) {
    let c = config::cfg(true);
    let ev = {
        let mut m = crate::db::Row::new();
        m.insert("id".into(), Value::from(0));
        m.insert("gen_id".into(), Value::from(format!("gen-test-{}", security::token_hex(6))));
        m.insert("ts".into(), Value::from(crate::db::now()));
        if let Some(uid) = user_id {
            m.insert("user_id".into(), Value::from(uid));
        }
        for (k, v) in [
            ("model", "router/test"), ("provider", crate::brand::SELF_PROVIDER), ("upstream_model", "test"),
            ("api_format", "openai>openai"), ("route_why", "price"), ("route_note", "Test-Ereignis aus Admin → Monitoring"),
            ("service_tier", "standard"), ("app_name", "Router-Test"), ("finish_reason", "stop"),
        ] {
            m.insert(k.into(), Value::from(v));
        }
        for (k, v) in [("prompt_tokens", 12), ("completion_tokens", 8), ("cached_tokens", 0), ("status", 200), ("latency_ms", 420), ("ttft_ms", 120), ("stream", 1)] {
            m.insert(k.into(), Value::from(v));
        }
        m.insert("cost".into(), Value::from(0.0));
        m.insert("tps".into(), Value::from(26.7));
        m
    };
    let label = queue::label(name);
    let Some(client) = queue::get_client() else {
        return (false, format!("{label}: HTTP-Client nicht initialisiert"));
    };
    let client = &client;
    let outcome = match name {
        "webhook" => {
            if c.webhook.url.is_empty() {
                return (false, "Keine Webhook-URL hinterlegt.".into());
            }
            let mut c2 = c.clone();
            c2.webhook.on = true;
            send::send_webhook(client, std::slice::from_ref(&ev), &c2, "test").await
        }
        "langfuse" => {
            if c.langfuse.host.is_empty() || c.langfuse.public_key.is_empty() || c.langfuse.secret_key.is_empty() {
                return (false, "Langfuse-Host, Public Key und Secret Key nötig.".into());
            }
            let mut c2 = c.clone();
            c2.langfuse.on = true;
            send::send_langfuse(client, std::slice::from_ref(&ev), &c2).await
        }
        _ => {
            if c.otel.endpoint.is_empty() {
                return (false, "Kein OTLP-Endpoint hinterlegt.".into());
            }
            let mut c2 = c.clone();
            c2.otel.on = true;
            send::send_otel(client, std::slice::from_ref(&ev), &c2).await
        }
    };
    if outcome.ok {
        queue::target(name).st.lock().last_ok_ts = Some(crate::db::now());
        (true, format!("{label}: Test-Ereignis zugestellt."))
    } else {
        let err = outcome.err.unwrap_or_default();
        {
            let mut st = queue::target(name).st.lock();
            st.last_error = Some(err.clone());
            st.last_error_ts = Some(crate::db::now());
        }
        (false, format!("{label}: {err}"))
    }
}
