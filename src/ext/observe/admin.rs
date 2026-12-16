//! Admin-Seite /admin/observability: Seite, Token-Verwaltung, Grafana-Download. Port von `admin_page`, `admin_token`,
//! `admin_grafana`, `_page_ctx`, `_scrape_config` aus observe.py.
use axum::body::Bytes;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use super::config;
use super::grafana;
use super::prom;
use super::queue::{self, TARGET_NAMES};
use crate::db::{self, Row, RowExt};
use crate::security;
use crate::ui::{self, ReqInfo};
use crate::ui::req::parse_urlencoded;

/// Erstes Wert-Feld eines Formulars (letzter Wert gewinnt, wie Starlette `FormData.get`).
pub fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

/// Scrape-Konfiguration für Prometheus (Token eingesetzt, sonst Pfad zur Token-Datei).
pub fn scrape_config(base: &str, token: Option<&str>) -> String {
    let (scheme, netloc, path) = split_url(base);
    let metrics_path = format!("{}/metrics", path.trim_end_matches('/'));
    let mut lines = vec![
        "scrape_configs:".to_string(),
        "  - job_name: llmrouter".into(),
        "    scrape_interval: 30s".into(),
        format!("    scheme: {scheme}"),
        format!("    metrics_path: {metrics_path}"),
        "    authorization:".into(),
        "      type: Bearer".into(),
    ];
    match token {
        Some(t) => lines.push(format!("      credentials: {t}")),
        None => lines.push("      credentials_file: /etc/prometheus/llmrouter.token   # Datei mit dem Token".into()),
    }
    lines.push("    static_configs:".into());
    lines.push(format!("      - targets: [\"{netloc}\"]"));
    lines.join("\n") + "\n"
}

/// Zerlegt eine Basis-URL in (Schema, Host, Pfad); Schema-Standard https.
fn split_url(base: &str) -> (String, String, String) {
    let (scheme, rest) = match base.split_once("://") {
        Some((s, r)) => (s.to_string(), r),
        None => ("https".to_string(), base),
    };
    let (netloc, path) = match rest.find('/') {
        Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
        None => (rest.to_string(), String::new()),
    };
    (if scheme.is_empty() { "https".into() } else { scheme }, netloc, path)
}

/// Kontext der Admin-Seite (Python `_page_ctx`). Secrets nur als Hinweis („…abcd“).
pub fn page_ctx(req: &ReqInfo, new_token: Option<&str>) -> Row {
    let g = db::get_setting;
    let headers: Map<String, Value> = config::parse_json_headers(&security::decrypt(Some(&g("obs_otel_headers_enc"))))
        .into_iter()
        .map(|(k, v)| (k, Value::from(v)))
        .collect();
    let base = ui::public_base(req);
    let metrics_on = !g("metrics_token").is_empty();
    let token_hint = {
        let h = g("metrics_token_hint");
        if !h.is_empty() { h } else if metrics_on { "…".into() } else { String::new() }
    };
    let mut hdr_names: Vec<String> = headers.keys().cloned().collect();
    hdr_names.sort();
    // Python `_hint(v)`: leer → "" (nicht "…")
    let hint_of = |k: &str| {
        let v = security::decrypt(Some(&g(k)));
        Value::from(if v.is_empty() { String::new() } else { security::hint(&v) })
    };
    let mut ctx = Row::new();
    ctx.insert("base".into(), Value::from(base.clone()));
    ctx.insert("new_token".into(), new_token.map(Value::from).unwrap_or(Value::Null));
    ctx.insert("metrics_on".into(), Value::from(metrics_on));
    ctx.insert("token_hint".into(), Value::from(token_hint));
    ctx.insert("top_n".into(), Value::from(prom::top_n()));
    ctx.insert("scrape".into(), Value::from(scrape_config(&base, new_token)));
    ctx.insert("send_email".into(), Value::from(g("obs_send_email") == "1"));
    ctx.insert("wh".into(), json!({
        "on": g("obs_webhook_on") == "1", "url": g("obs_webhook_url"), "secret_hint": hint_of("obs_webhook_secret_enc"),
    }));
    ctx.insert("lf".into(), json!({
        "on": g("obs_langfuse_on") == "1", "host": g("obs_langfuse_host"), "public_key": g("obs_langfuse_public_key"),
        "mode": if g("obs_langfuse_mode") == "legacy" { "legacy" } else { "otel" },
        "env": g("obs_langfuse_env"), "secret_hint": hint_of("obs_langfuse_secret_enc"),
    }));
    let hints: Map<String, Value> = headers
        .iter()
        .map(|(k, v)| {
            let v = v.as_str().unwrap_or("");
            (k.clone(), Value::from(if v.is_empty() { String::new() } else { security::hint(v) }))
        })
        .collect();
    ctx.insert("ot".into(), json!({
        "on": g("obs_otel_on") == "1", "endpoint": g("obs_otel_endpoint"), "service": g("obs_otel_service"),
        "header_names": hdr_names, "header_hints": hints,
    }));
    ctx.insert("st".into(), queue::status());
    ctx.insert("labels".into(), json!({"webhook": "Webhook", "langfuse": "Langfuse", "otel": "OpenTelemetry"}));
    ctx.insert("queue_max".into(), Value::from(queue::QUEUE_MAX_DEFAULT));
    let _ = (TARGET_NAMES, config::CFG_TTL_SECS);
    ctx
}

/// GET /admin/observability
pub async fn admin_page(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, true, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    ui::render(&req, "ext/observe/admin.html", Some(&u), Some(&s), 200, page_ctx(&req, None))
}

/// GET /admin/observability/grafana.json (Download)
pub async fn admin_grafana(req: ReqInfo) -> Response {
    if let Err(e) = ui::need_user(&req, true, None) {
        return e;
    }
    let body = serde_json::to_string_pretty(&grafana::dashboard()).unwrap_or_default();
    (
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"llmrouter-grafana.json\"".to_string()),
        ],
        body,
    )
        .into_response()
}

/// POST /admin/observability/token – Token erzeugen/rotieren (`action` = new) oder löschen (`delete`) bzw. Top-N setzen.
pub async fn admin_token(req: ReqInfo, body: Bytes) -> Response {
    let f = parse_urlencoded(&body);
    let (u, s) = match ui::need_user(&req, true, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    match fget(&f, "action").unwrap_or("") {
        "delete" => {
            db::set_setting("metrics_token", "");
            db::set_setting("metrics_token_hint", "");
            db::audit("metrics_token_delete", "", Some(uid));
            prom::clear_cache();
            ui::go("/admin/observability", Some("Metrics-Token gelöscht – /metrics ist abgeschaltet."), None)
        }
        "topn" => {
            let raw = fget(&f, "top_n").unwrap_or("").trim();
            match raw.parse::<i64>() {
                Ok(n) if (1..=200).contains(&n) => {
                    db::set_setting("metrics_top_n", &n.to_string());
                    prom::clear_cache();
                    ui::go("/admin/observability", Some("Gespeichert."), None)
                }
                _ => ui::go("/admin/observability", None, Some("Top-N muss eine Zahl zwischen 1 und 200 sein.")),
            }
        }
        _ => {
            let tok = format!("lrm_{}", security::token_urlsafe(32));
            let rotated = !db::get_setting("metrics_token").is_empty();
            db::set_setting("metrics_token", &prom::token_hash(&tok));
            db::set_setting("metrics_token_hint", &security::hint(&tok));
            db::audit(if rotated { "metrics_token_rotate" } else { "metrics_token_create" }, "", Some(uid));
            prom::clear_cache();
            ui::render(&req, "ext/observe/admin.html", Some(&u), Some(&s), 200, page_ctx(&req, Some(&tok)))
        }
    }
}
