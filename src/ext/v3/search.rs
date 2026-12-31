//! Vereinheitlichte Web-Search-API (`POST /v1/search`).
//!
//! - `Use::Infer` (gesperrte, unbezahlte, budgeterschöpfte oder Management-Keys → 403/402).
//! - Guardrail-Prüfung (`check_input`) auf `query`; verwendet den **maskierten** Output `checked["input"]`!
//! - SSRF-Schutz über `net::public::client()` (`GuardResolver`, `.no_proxy()`, `Policy::none()`).
//! - Rechte und Regeln wie bei Modellen, unter dem Namen `search/<anbieter>`: Access Groups, Projekt, Budgets, CEL, Limits.
//! - Kosten- & Usage-Verbuchung via `core::record_usage`.

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::proxy::handle::{admit, authenticate_check};
use crate::proxy::util::{Rq, read_limited};
use crate::state::AppState;
use crate::{core, net, proxy, security};

const MAX_SEARCH_RESP: usize = 4 * 1024 * 1024;

/// Kosten einer Suche in USD, nach den teuersten öffentlichen Listenpreisen (Stand 12/2026) – der Betreiber
/// darf nie mehr zahlen, als dem Nutzer berechnet wird.
fn search_cost(provider: &str, max_results: u64, resp: &Value) -> f64 {
    let n = max_results.max(1);
    match provider {
        "tavily" => 0.008,                                      // 1 Credit (basic), Pay-as-you-go
        "exa" => 0.007 + n.saturating_sub(10) as f64 * 0.001,   // $7/1k bis 10 Treffer, danach $1/1k je Treffer
        "firecrawl" => n.div_ceil(10) as f64 * 0.01,            // 2 Credits je 10 Treffer, Nachkauf $5/1k Credits
        "perplexity" => {
            // Sonar: Anfragegebühr + Tokens ($1/M); meldet die API selbst mehr, gilt deren Wert.
            let tok = |k: &str| resp.pointer(&format!("/usage/{k}")).and_then(Value::as_f64).unwrap_or(0.0);
            let own = 0.005 + (tok("prompt_tokens") + tok("completion_tokens")) / 1_000_000.0;
            own.max(resp.pointer("/usage/cost/total_cost").and_then(Value::as_f64).filter(|c| c.is_finite()).unwrap_or(0.0))
        }
        _ => 0.005, // Brave: $5/1k
    }
}

/// Obergrenze vor dem Aufruf, für Limits und Budgets. Sonar rechnet zusätzlich nach Tokens ab.
fn search_estimate(provider: &str, max_results: u64, query: &str) -> f64 {
    let tokens = if provider == "perplexity" { json!({"usage": {"prompt_tokens": query.len(), "completion_tokens": 4000}}) } else { json!({}) };
    search_cost(provider, max_results, &tokens)
}

/// Buchung einer abgeschickten Suche. Sie zählt auch, wenn der Client abbricht oder die Antwort unlesbar ist – der Anbieter
/// berechnet sie trotzdem. Bis die echten Kosten feststehen, gilt die Schätzung.
struct Bill(Option<Row>);

impl Bill {
    fn new(user: &Row, key: &Row, provider: &str, model: &str, est: f64) -> Self {
        let mut kw = Row::new();
        kw.insert("gen_id".into(), json!(format!("srch_{}", uuid::Uuid::new_v4().simple())));
        kw.insert("user_id".into(), json!(user.i64("id")));
        kw.insert("key_id".into(), json!(key.i64("id")));
        kw.insert("model".into(), json!(model));
        kw.insert("provider".into(), json!(provider));
        kw.insert("status".into(), json!(200));
        kw.insert("cost".into(), json!(est));
        kw.insert("api_format".into(), json!("search"));
        Bill(Some(kw))
    }

    fn set(&mut self, k: &str, v: Value) {
        if let Some(kw) = &mut self.0 {
            kw.insert(k.into(), v);
        }
    }

    /// Gebuchte Kosten + gen_id (für interne Aufrufer, z. B. MCP web_search).
    fn booked(&self) -> (String, f64) {
        match &self.0 {
            Some(kw) => {
                let g = kw.get("gen_id").and_then(Value::as_str).unwrap_or("").to_string();
                let c = kw.get("cost").and_then(Value::as_f64).unwrap_or(0.0);
                (g, c)
            }
            None => (String::new(), 0.0),
        }
    }

    /// Der Anbieter hat nichts geliefert: nichts berechnen.
    fn cancel(&mut self) {
        self.0 = None;
    }
}

impl Drop for Bill {
    fn drop(&mut self) {
        if let Some(kw) = self.0.take() {
            core::record_usage(kw);
        }
    }
}

fn fail_inner(status: u16, msg: &str) -> (u16, Value, f64) {
    (status, json!({"error": {"message": msg}}), 0.0)
}

fn fail(status: u16, msg: &str) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), Json(json!({"error": {"message": msg}}))).into_response()
}

/// POST /v1/search
///
/// Reihenfolge: erst alles, was nichts kostet (Rechte, Regeln, Budgets, Limits), dann zählt der Request, danach
/// Guardrails und Anbieter.
pub async fn search_handler(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_check(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024).await else {
        return fail(413, "Body zu groß");
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return fail(400, "Ungültiges JSON"),
    };
    let (status, out, _cost) = run_search_inner(&st, &key, &user, &parts.headers, v).await;
    let sc = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    (sc, Json(out)).into_response()
}

/// Innere Suche (HTTP und MCP identisch): nimmt Key/Nutzer direkt, gibt
/// (Status, Antwort-JSON, gebuchte Kosten) zurück — kein Header-Auth nötig.
pub async fn run_search_inner(
    st: &AppState,
    key: &Row,
    user: &Row,
    headers: &axum::http::HeaderMap,
    v: Value,
) -> (u16, Value, f64) {
    let query_raw = v.get("query").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if query_raw.is_empty() || query_raw.len() > 2000 {
        return fail_inner(400, "query muss 1..=2000 Zeichen lang sein");
    }
    let max_results = v.get("max_results").and_then(Value::as_u64).unwrap_or(5).clamp(1, 20);

    // Datenresidenz prüfen: US-Such-APIs bei local/eu-Pflicht blocken!
    let host = proxy::prepare::request_host_of(headers);
    let wish = proxy::prepare::geo_wish_of(headers);
    let duties = proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish.as_deref(), &host);
    if let Err((status, why)) = super::residency::check(super::residency::Service::Search, &duties) {
        return fail_inner(status, why);
    }

    let provider = db::get_setting("search_provider");
    let raw_key_stored = security::decrypt(Some(&db::get_setting("search_api_key_enc")));
    if provider.is_empty() || raw_key_stored.is_empty() {
        return fail_inner(503, "Kein Search-Provider konfiguriert (Admin → Enterprise)");
    }
    // Name in erlaubten Modellen, Access Groups, Projekten, Modell-Budgets und CEL-Regeln
    let model = format!("search/{provider}");
    let (ok, status, why) = crate::core::key_state(key, Some(&model), false);
    if !ok {
        return fail_inner(status, &crate::brand::msg(&why));
    }
    let base_url = db::get_setting("search_base_url");
    let target = match provider.as_str() {
        "tavily" => "https://api.tavily.com/search".to_string(),
        "brave" => "https://api.search.brave.com/res/v1/web/search".to_string(),
        "exa" => "https://api.exa.ai/search".to_string(),
        "perplexity" => "https://api.perplexity.ai/chat/completions".to_string(),
        "firecrawl" => {
            let base = Some(base_url.trim().trim_end_matches('/')).filter(|b| !b.is_empty()).unwrap_or("https://api.firecrawl.dev");
            format!("{base}/v1/search")
        }
        _ => return fail_inner(400, "Unbekannter Search-Provider"),
    };
    let Ok(parsed) = url::Url::parse(&target) else {
        return fail_inner(400, "Ungültige Search-URL");
    };
    if net::public::check_url(&parsed).is_err() {
        return fail_inner(403, "Search-Ziel durch SSRF-Schutz blockiert");
    }
    let est = search_estimate(&provider, max_results, &query_raw);
    if let Err((status, why)) = super::enforce_media_policies(user, key, headers, &v, &model, est) {
        return fail_inner(status, &crate::brand::msg(&why));
    }
    // Zählt parallele Suchen mit, auch gegen das Kostenlimit eines Sub-Keys; gilt bis zur Buchung.
    let (ok, why, _guard) = crate::media_api::reserve(user, key, est);
    if !ok {
        return fail_inner(429, &crate::brand::msg(&why));
    }
    let raw_key = match super::secrets::resolve_optional(&raw_key_stored).await {
        Ok(k) if !k.is_empty() => k,
        Ok(_) => return fail_inner(503, "Kein Search-Provider konfiguriert (Admin → Enterprise)"),
        Err(e) => return fail_inner(502, &format!("Vault-Secret-Fehler: {e}")),
    };
    if let Err(e) = admit(key, user, "openai") {
        let st_code = e.status();
        return (st_code, json!({"error": {"message": "Request-Limit erreicht"}}), 0.0);
    }

    // Guardrail-Prüfung auf query — den MASKIERTEN Output weiterverwenden!
    let mut probe = json!({"input": query_raw, "_lr_host": host});
    if let Some(w) = &wish {
        probe["_lr_geo_wish"] = json!(w);
    }
    let (checked, ge) = proxy::hooks::check_input(st, user, key, probe, "openai", "search").await;
    if let Some(ge) = ge {
        return fail_inner(u16::try_from(ge.status).unwrap_or(400), &ge.message);
    }
    let query = checked.get("input").and_then(Value::as_str).unwrap_or(&query_raw).to_string();

    let client = net::public::client();
    let call = match provider.as_str() {
        "tavily" => client.post(&target).json(&json!({"api_key": raw_key, "query": query, "max_results": max_results})),
        "brave" => {
            let mut u = parsed.clone();
            u.query_pairs_mut().append_pair("q", &query).append_pair("count", &max_results.to_string());
            client.get(u).header("X-Subscription-Token", &raw_key)
        }
        "exa" => client.post(&target).header("x-api-key", &raw_key).json(&json!({"query": query, "numResults": max_results})),
        "firecrawl" => client.post(&target).bearer_auth(&raw_key).json(&json!({"query": query, "limit": max_results})),
        _ => client.post(&target).bearer_auth(&raw_key).json(&json!({"model": "sonar", "messages": [{"role": "user", "content": query}]})),
    };
    // Steht nach `_guard`, wird also vor dessen Freigabe gebucht.
    let mut bill = Bill::new(user, key, &provider, &model, est);
    let r = match call.timeout(std::time::Duration::from_secs(20)).send().await {
        Ok(r) => r,
        Err(e) => {
            if e.is_connect() || e.is_builder() {
                bill.cancel(); // nie angekommen
            }
            return fail_inner(502, "Search-Upstream nicht erreichbar");
        }
    };
    let st_code = r.status().as_u16();
    if st_code >= 400 {
        bill.cancel();
    }
    bill.set("status", json!(i64::from(st_code)));
    let Ok(raw_body) = read_limited(r, MAX_SEARCH_RESP).await else {
        return fail_inner(502, "Search-Antwort zu groß oder fehlerhaft");
    };
    let mut parsed_body: Value = match serde_json::from_slice(&raw_body) {
        Ok(b) => {
            bill.set("cost", json!(search_cost(&provider, max_results, &b)));
            b
        }
        Err(_) => json!({}), // unlesbar: Es bleibt bei der Schätzung
    };
    let (_gen_id_b, booked_before_guard) = bill.booked();
    drop(bill);
    // Feld für Feld statt im JSON-Text: Eine Maske in einer Zahl machte das JSON kaputt, und das Ergebnis ging ungeprüft raus.
    if let Err(reason) = super::output_guard::check_json(&mut parsed_body, &super::output_guard::terms(user, key)) {
        return fail_inner(502, &format!("Suchergebnis durch Output-Guardrail blockiert ({reason})"));
    }
    // Externe Ausgabe-Guardrails auch auf Suchergebnisse (async, JSON-Body vorhanden).
    if let Err(ge) = super::ext_guardrails::check_output(user, key, &mut parsed_body).await {
        return fail_inner(u16::try_from(ge.status).unwrap_or(400), &format!("Suchergebnis durch Output-Guardrail blockiert ({})", ge.message));
    }
    (st_code, json!({"provider": provider, "results": parsed_body}), booked_before_guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_never_below_list_price() {
        let none = json!({});
        assert_eq!(search_cost("tavily", 5, &none), 0.008);
        assert_eq!(search_cost("exa", 10, &none), 0.007);
        assert!((search_cost("exa", 20, &none) - 0.017).abs() < 1e-12);
        assert_eq!(search_cost("firecrawl", 11, &none), 0.02);
        let sonar = json!({"usage": {"prompt_tokens": 10, "completion_tokens": 990, "cost": {"total_cost": 0.02}}});
        assert_eq!(search_cost("perplexity", 5, &sonar), 0.02);
        assert!(search_estimate("perplexity", 5, "frage") > 0.009);
        assert_eq!(search_estimate("tavily", 5, "frage"), 0.008);
    }
}
