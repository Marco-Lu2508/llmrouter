//! Vereinheitlichte Web-Search-API (`POST /v1/search`).
//!
//! - `Use::Infer` (gesperrte, unbezahlte, budgeterschöpfte oder Management-Keys → 403/402).
//! - Guardrail-Prüfung (`check_input`) auf `query`; verwendet den **maskierten** Output `checked["input"]`!
//! - SSRF-Schutz über `net::public::client()` (`GuardResolver`, `.no_proxy()`, `Policy::none()`).
//! - Kosten- & Usage-Verbuchung via `core::record_usage`.

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::db::{self, Row, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::{Rq, read_limited};
use crate::state::AppState;
use crate::{core, net, proxy, security};

const MAX_SEARCH_RESP: usize = 4 * 1024 * 1024;
const SEARCH_COST_USD: f64 = 0.005;

/// POST /v1/search
pub async fn search_handler(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_use(&rq, "openai", Use::Infer, true) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };
    let query_raw = v.get("query").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if query_raw.is_empty() || query_raw.len() > 2000 {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "query muss 1..=2000 Zeichen lang sein"}}))).into_response();
    }

    // Datenresidenz prüfen: US-Such-APIs bei local/eu-Pflicht blocken!
    let host = proxy::prepare::request_host_of(&parts.headers);
    let wish = proxy::prepare::geo_wish_of(&parts.headers);
    let duties = proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
    if duties.unknown || duties.conflict {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültige Datenresidenz"}}))).into_response();
    }
    let search_geo = db::get_setting("search_geo");
    let sg = if search_geo.trim().is_empty() { "global" } else { search_geo.trim() };
    let geo_ok = match duties.canon().as_str() {
        "local" => sg == "local",
        "eu" => matches!(sg, "eu" | "local"),
        "eu+local" => sg == "local",
        "" => true,
        other => sg == other,
    };
    if duties.is_restricted() && !geo_ok {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Search-Provider verletzt Datenresidenz-Pflicht"}}))).into_response();
    }

    // Guardrail-Prüfung auf query — den MASKIERTEN Output weiterverwenden!
    let mut probe = json!({"input": query_raw, "_lr_host": host});
    if let Some(w) = &wish {
        probe["_lr_geo_wish"] = json!(w);
    }
    let (checked, ge) = proxy::hooks::check_input(&st, &user, &key, probe, "openai", "search").await;
    if let Some(ge) = ge {
        return (StatusCode::from_u16(ge.status as u16).unwrap_or(StatusCode::BAD_REQUEST), Json(json!({"error": {"message": ge.message}}))).into_response();
    }
    let query = checked.get("input").and_then(Value::as_str).unwrap_or(&query_raw).to_string();

    let provider = db::get_setting("search_provider");
    let raw_key_stored = security::decrypt(Some(&db::get_setting("search_api_key_enc")));
    let raw_key = match super::secrets::resolve_optional(&raw_key_stored).await {
        Ok(k) => k,
        Err(e) => return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": format!("Vault-Secret-Fehler: {e}")}}))).into_response(),
    };
    let base_url = db::get_setting("search_base_url");
    if provider.is_empty() || raw_key.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": {"message": "Kein Search-Provider konfiguriert (Admin → Enterprise)"}}))).into_response();
    }
    let max_results = v.get("max_results").and_then(Value::as_u64).unwrap_or(5).clamp(1, 20);
    let target = match provider.as_str() {
        "tavily" => "https://api.tavily.com/search".to_string(),
        "brave" => "https://api.search.brave.com/res/v1/web/search".to_string(),
        "exa" => "https://api.exa.ai/search".to_string(),
        "perplexity" => "https://api.perplexity.ai/chat/completions".to_string(),
        "firecrawl" if !base_url.trim().is_empty() => format!("{}/v1/search", base_url.trim_end_matches('/')),
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Unbekannter Search-Provider"}}))).into_response(),
    };
    let Ok(parsed) = url::Url::parse(&target) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültige Search-URL"}}))).into_response();
    };
    if net::public::check_url(&parsed).is_err() {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "Search-Ziel durch SSRF-Schutz blockiert"}}))).into_response();
    }
    let client = net::public::client();
    let tmo = std::time::Duration::from_secs(20);
    let resp = match provider.as_str() {
        "tavily" => client.post(&target).timeout(tmo).json(&json!({"api_key": raw_key, "query": query, "max_results": max_results})).send().await,
        "brave" => {
            let mut u = parsed.clone();
            u.query_pairs_mut().append_pair("q", &query).append_pair("count", &max_results.to_string());
            client.get(u).timeout(tmo).header("X-Subscription-Token", &raw_key).send().await
        }
        "exa" => client.post(&target).timeout(tmo).header("x-api-key", &raw_key).json(&json!({"query": query, "numResults": max_results})).send().await,
        "firecrawl" => client.post(&target).timeout(tmo).bearer_auth(&raw_key).json(&json!({"query": query, "limit": max_results})).send().await,
        _ => client.post(&target).timeout(tmo).bearer_auth(&raw_key).json(&json!({"model": "sonar", "messages": [{"role": "user", "content": query}]})).send().await,
    };
    let Ok(r) = resp else {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "Search-Upstream nicht erreichbar"}}))).into_response();
    };
    let st_code = r.status().as_u16();
    let Ok(raw_body) = read_limited(r, MAX_SEARCH_RESP).await else {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "Search-Antwort zu groß oder fehlerhaft"}}))).into_response();
    };
    if st_code < 400 {
        let mut kw = Row::new();
        kw.insert("gen_id".into(), json!(format!("srch_{}", uuid::Uuid::new_v4().simple())));
        kw.insert("user_id".into(), json!(user.i64("id")));
        kw.insert("key_id".into(), json!(key.i64("id")));
        kw.insert("model".into(), json!(format!("search/{provider}")));
        kw.insert("provider".into(), json!(provider));
        kw.insert("status".into(), json!(i64::from(st_code)));
        kw.insert("cost".into(), json!(SEARCH_COST_USD));
        kw.insert("api_format".into(), json!("search"));
        core::record_usage(kw);
    }
    let mut parsed_body: Value = serde_json::from_slice(&raw_body).unwrap_or_else(|_| json!({}));
    if super::output_guard::enabled() {
        let s = parsed_body.to_string();
        match super::output_guard::check_text(&s, None, &[], true, super::output_guard::block_pii()) {
            super::output_guard::OutAction::Block(reason) => {
                return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": format!("Suchergebnis durch Output-Guardrail blockiert ({reason})")}}))).into_response();
            }
            super::output_guard::OutAction::Mask(masked) => {
                parsed_body = serde_json::from_str(&masked).unwrap_or(parsed_body);
            }
            super::output_guard::OutAction::Allow(_) => {}
        }
    }
    (StatusCode::from_u16(st_code).unwrap_or(StatusCode::BAD_GATEWAY), Json(json!({"provider": provider, "results": parsed_body}))).into_response()
}
