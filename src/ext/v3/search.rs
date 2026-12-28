//! Vereinheitlichte Web-Search-API (`POST /v1/search`).
//!
//! Unterstützt Tavily, Brave, Exa, Perplexity und Self-Hosted Firecrawl — alle ausgehenden
//! Requests laufen über `net::public::check_url` (SSRF-Schutz) + `proxy::util::read_limited`.
//! Guardrail-Prüfung (`check_input`) auf dem `query`-Feld inklusive.

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core::gate::Use;
use crate::proxy::handle::authenticate_use;
use crate::proxy::util::{Rq, read_limited};
use crate::state::AppState;
use crate::{db, net, proxy, security};

const MAX_SEARCH_RESP: usize = 4 * 1024 * 1024;

/// POST /v1/search
pub async fn search_handler(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_use(&rq, "openai", Use::Read, true) {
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
    let query = v.get("query").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if query.is_empty() || query.len() > 2000 {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "query muss 1..=2000 Zeichen lang sein"}}))).into_response();
    }

    // Guardrail-Prüfung auf query inkl. _lr_host / _lr_geo_wish.
    let host = proxy::prepare::request_host_of(&parts.headers);
    let wish = proxy::prepare::geo_wish_of(&parts.headers);
    let mut probe = json!({"input": query, "_lr_host": host});
    if let Some(w) = &wish {
        probe["_lr_geo_wish"] = json!(w);
    }
    let (_, ge) = proxy::hooks::check_input(&st, &user, &key, probe, "openai", "search").await;
    if let Some(ge) = ge {
        return (StatusCode::from_u16(ge.status as u16).unwrap_or(StatusCode::BAD_REQUEST), Json(json!({"error": {"message": ge.message}}))).into_response();
    }

    let provider = db::get_setting("search_provider");
    let raw_key = security::decrypt(Some(&db::get_setting("search_api_key_enc")));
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
    let client = match reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(20)).build() {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "HTTP-Client-Fehler"}}))).into_response(),
    };
    let resp = match provider.as_str() {
        "tavily" => client.post(&target).json(&json!({"api_key": raw_key, "query": query, "max_results": max_results})).send().await,
        "brave" => {
            let mut u = parsed.clone();
            u.query_pairs_mut().append_pair("q", &query).append_pair("count", &max_results.to_string());
            client.get(u).header("X-Subscription-Token", &raw_key).send().await
        }
        "exa" => client.post(&target).header("x-api-key", &raw_key).json(&json!({"query": query, "numResults": max_results})).send().await,
        "firecrawl" => client.post(&target).bearer_auth(&raw_key).json(&json!({"query": query, "limit": max_results})).send().await,
        _ => client.post(&target).bearer_auth(&raw_key).json(&json!({"model": "sonar", "messages": [{"role": "user", "content": query}]})).send().await,
    };
    let Ok(r) = resp else {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "Search-Upstream nicht erreichbar"}}))).into_response();
    };
    let st_code = r.status().as_u16();
    let Ok(raw_body) = read_limited(r, MAX_SEARCH_RESP).await else {
        return (StatusCode::BAD_GATEWAY, Json(json!({"error": {"message": "Search-Antwort zu groß oder fehlerhaft"}}))).into_response();
    };
    let parsed_body: Value = serde_json::from_slice(&raw_body).unwrap_or_else(|_| json!({}));
    (StatusCode::from_u16(st_code).unwrap_or(StatusCode::BAD_GATEWAY), Json(json!({"provider": provider, "results": parsed_body}))).into_response()
}
