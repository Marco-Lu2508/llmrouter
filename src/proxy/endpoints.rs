//! Die API-Routen von proxy.py (20 Pfade): Modelle, Chat, Messages, Embeddings, count_tokens, Key, Generation, Root.
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::handle::{MAX_BODY, authenticate_any, handle, parse_body};
use super::models::models_bytes_key;
use super::util::{Rq, Rsp, err, json_response, raw_key, truthy};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::state::AppState;

const TEXT: &[&str] = &["text"];
const EMBEDDINGS: &[&str] = &["embeddings"];

fn rq_of(req: &Request) -> Rq {
    Rq {
        headers: req.headers().clone(),
        path: req.uri().path().to_string(),
        query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()),
    }
}

/// Request-Body mit Größenlimit lesen (413 wie Python).
async fn read_body(req: Request, fmt: &str) -> Result<Vec<u8>, Rsp> {
    let too_big = || err(fmt, 413, &format!("Request zu groß (max. {} MB)", MAX_BODY / 1_000_000), None);
    let cl: usize = req.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    if cl > MAX_BODY {
        return Err(too_big());
    }
    match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
        Ok(b) => Ok(b.to_vec()),
        Err(_) => Err(too_big()),
    }
}

async fn run(st: AppState, req: Request, in_fmt: &'static str, endpoint: &'static str) -> Response {
    let rq = rq_of(&req);
    let auth = match authenticate_any(&rq, in_fmt).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let raw = match read_body(req, in_fmt).await {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    let body = match parse_body(&raw, in_fmt) {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    drop(raw);
    handle(&st, &rq, in_fmt, endpoint, Some(auth), Some(body), None, None).await.into_response()
}

async fn chat(State(st): State<AppState>, req: Request) -> Response {
    run(st, req, "openai", "chat").await
}
async fn messages(State(st): State<AppState>, req: Request) -> Response {
    run(st, req, "anthropic", "chat").await
}
async fn embeddings(State(st): State<AppState>, req: Request) -> Response {
    run(st, req, "openai", "embeddings").await
}

/// Key + Nutzer aus dem Key (optional): leerer Key → anonym; ungültiger Key → 401.
fn optional_key_user(rq: &Rq) -> Result<Option<(Row, Row)>, Response> {
    let raw = raw_key(rq);
    if raw.is_empty() {
        return Ok(None);
    }
    match core::key::lookup_key(&raw) {
        Some((k, u)) => match core::gate::gate(&k, &u, core::gate::Use::Read, None, false) {
            Ok(()) => Ok(Some((k, u))),
            Err(d) => Err(err("openai", d.status, &d.why, Some(d.kind)).into_response()),
        },
        None => Err(err("openai", 401, "Ungültiger API-Key", None).into_response()),
    }
}

/// Modell-Freigabe des Keys (`api_keys.allowed_models`, leer = alle).
fn key_models(key: &Row) -> Option<std::collections::HashSet<String>> {
    let am = key.opt_str("allowed_models").filter(|s| !s.is_empty())?;
    let set: std::collections::HashSet<String> =
        serde_json::from_str::<Vec<Value>>(am).unwrap_or_default().iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
    (!set.is_empty()).then_some(set)
}

async fn models_resp(rq: Rq, default: &'static [&'static str]) -> Response {
    let (key, mut user) = match optional_key_user(&rq) {
        Ok(Some((k, u))) => (Some(k), Some(u)),
        Ok(None) => (None, None),
        Err(e) => return e,
    };
    if user.is_none() && db::get_setting("login_required") == "1" {
        let info = crate::ui::ReqInfo {
            headers: rq.headers.clone(),
            method: axum::http::Method::GET,
            path: rq.path.clone(),
            raw_query: String::new(),
            query: rq.query.clone(),
            netloc: String::new(),
            scheme: String::new(),
            peer: None,
        };
        if let Some((u, _)) = crate::ui::current(&info) {
            user = Some(u);
        } else {
            return err("openai", 401, "Anmeldung oder API-Key erforderlich", Some("invalid_api_key")).into_response();
        }
    }
    // P2-9: Key-Pflicht filtert die Liste (Cache-Schlüssel enthält die Key-ID).
    let mut body = models_bytes_key(&rq, user.as_ref(), key.as_ref(), default).await;
    // Key mit Modell-Freigabe: nur diese Modelle listen (Nutzer-Liste ist gecacht, Key-Filter danach)
    if let Some(allow) = key.as_ref().and_then(key_models)
        && let Ok(mut v) = serde_json::from_slice::<Value>(&body)
    {
        if let Some(arr) = v.get_mut("data").and_then(Value::as_array_mut) {
            arr.retain(|m| m.get("id").and_then(Value::as_str).is_some_and(|id| allow.contains(id)));
        }
        body = std::sync::Arc::new(serde_json::to_vec(&v).unwrap_or_default());
    }
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .header("content-length", body.len())
        .body(Body::from(body.as_ref().clone()))
        .unwrap_or_default()
}

async fn list_models(req: Request) -> Response {
    models_resp(rq_of(&req), TEXT).await
}
async fn list_embedding_models(req: Request) -> Response {
    models_resp(rq_of(&req), EMBEDDINGS).await
}

/// Kostenlos: an Anthropic weiterreichen, sonst schätzen.
async fn count_tokens(State(st): State<AppState>, req: Request) -> Response {
    let rq = rq_of(&req);
    let (req_key, user) = match authenticate_any(&rq, "anthropic").await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let raw = match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return err("anthropic", 413, &format!("Request zu groß (max. {} MB)", MAX_BODY / 1_000_000), None).into_response(),
    };
    let body: Value = match serde_json::from_slice(&raw) {
        Ok(b) => b,
        Err(_) => return err("anthropic", 400, "Body ist kein gültiges JSON", None).into_response(),
    };
    if !body.is_object() {
        return err("anthropic", 400, "Body muss ein Objekt sein", None).into_response();
    }
    let name = body.get("model").map(super::util::pystr).filter(|s| s != "None").unwrap_or_default();
    let model = core::models::resolve_model(&name).map(|(m, _)| m);
    if let Some(m) = &model {
        let slug = m.str("slug");
        if let Err(d) = core::models::model_rule(Some(&user), slug) {
            return err("anthropic", 403, &d.message, None).into_response();
        }
        let (ok, http_st, why) = core::key_state(&req_key, Some(slug), false);
        if !ok {
            return err("anthropic", http_st, &crate::brand::msg(&why), None).into_response();
        }
    }
    let host = super::prepare::request_host_of(&rq.headers);
    let wish = super::prepare::geo_wish_of(&rq.headers);
    let mut body = body;
    if let Some(o) = body.as_object_mut() {
        o.insert("_lr_host".into(), serde_json::json!(&host));
        if let Some(w) = &wish {
            o.insert("_lr_geo_wish".into(), serde_json::json!(w));
        }
    }
    let (mut body, ge) = super::hooks::check_input(&st, &user, &req_key, body, "anthropic", "count_tokens").await;
    if let Some(o) = body.as_object_mut() {
        o.remove("_lr_host");
        o.remove("_lr_geo_wish");
    }
    if let Some(ge) = ge {
        let st_code = u16::try_from(ge.status).unwrap_or(400);
        return err("anthropic", st_code, &ge.message, ge.kind.as_deref()).into_response();
    }
    if let Some(m) = &model {
        // M1: Datenresidenz hart filtern (Key/Nutzer/Abteilung/global/Geo-Host/Wish); ohne passende Route nur schätzen.
        let duties = super::prepare::effective_with_host_duties(Some(&user), Some(&req_key), wish.as_deref(), &host);
        let all = core::routing::routes_for(m.i64("id"), Some("anthropic"), Some(&user));
        let (geo_routes, _why) = super::prepare::geo_filter_duties(all, &duties, None);
        for r in geo_routes {
            let mut p = serde_json::Map::new();
            for k in ["messages", "system", "tools", "tool_choice", "thinking"] {
                if let Some(v) = body.get(k) {
                    p.insert(k.into(), v.clone());
                }
            }
            p.insert("model".into(), json!(r.upstream_model));
            let url = format!("{}/messages/count_tokens", r.base_url.trim_end_matches('/'));
            let beta = rq.header("anthropic-beta");
            let mut rb = st.client.post(url).timeout(Duration::from_secs(30)).body(serde_json::to_vec(&Value::Object(p)).unwrap_or_default());
            for (k, v) in crate::proxy::credentials::fixed_headers(&r, Some(beta).filter(|b| !b.is_empty())).await {
                rb = rb.header(k, v);
            }
            if let Ok(resp) = rb.send().await
                && resp.status().as_u16() < 400
                && let Ok(bytes) = super::util::read_limited(resp, 4 * 1024 * 1024).await
                && let Ok(j) = serde_json::from_slice::<Value>(&bytes)
            {
                return json_response(200, &j, &[]);
            }
        }
    }
    let mut est = serde_json::Map::new();
    for k in ["system", "messages", "tools"] {
        est.insert(k.into(), body.get(k).cloned().unwrap_or(Value::Null));
    }
    let n = super::billing::estimate(Some(&Value::Object(est)));
    json_response(200, &json!({"input_tokens": n}), &[])
}

async fn key_info(req: Request) -> Response {
    let rq = rq_of(&req);
    let Some((key, user)) = core::key::lookup_key(&raw_key(&rq)) else {
        return err("openai", 401, "Ungültiger API-Key", None).into_response();
    };
    // R4-6: abgelaufene Keys sind auch für Lese-Endpunkte tot
    if let Err(d) = core::gate::gate(&key, &user, core::gate::Use::Read, None, false) {
        return err("openai", d.status, &d.why, Some(d.kind)).into_response();
    }
    let (ok, why) = core::access_state(&user);
    let (kok, _, kwhy) = core::key_state(&key, None, false);
    // Abteilungs-/SSO-/Budget-Sperre ebenfalls melden (sonst „access: true“ für einen gesperrten Key)
    let (ook, _, owhy) = crate::ext::org::key_check(&key, &user);
    let (kok, kwhy) = if kok && !ook { (false, owhy) } else { (kok, kwhy) };
    let u = core::month_usage(user.i64("id"), None);
    let ku = core::key_usage(&key);
    let lim = key.opt_f64("limit_cost");
    let get = |r: &Row, k: &str| r.get(k).cloned().unwrap_or(Value::Null);
    let limit = match lim {
        Some(l) => json!(l),
        None => get(&user, "monthly_cost_limit"),
    };
    let remaining = lim.map(|l| json!((l - ku.f64("cost")).max(0.0))).unwrap_or(Value::Null);
    let lt = if truthy(key.get("limit_tokens")) { get(&key, "limit_tokens") } else { get(&user, "monthly_token_limit") };
    let rate = if truthy(key.get("rpm")) || truthy(key.get("tpm")) {
        json!({"requests": get(&key, "rpm"), "tokens": get(&key, "tpm"), "interval": "1m"})
    } else {
        Value::Null
    };
    let status = if !why.is_empty() { why } else { kwhy };
    let body = json!({"data": {
        "label": get(&key, "name"), "access": ok && kok, "status": status, "month": core::month_of(None),
        "usage": get(&u, "cost"), "tokens": get(&u, "tokens"), "requests": get(&u, "requests"),
        "limit": limit, "limit_remaining": remaining,
        "limit_reset": get(&key, "limit_reset"), "limit_tokens": lt,
        "key_usage": get(&ku, "cost"), "expires_at": get(&key, "expires_at"), "rate_limit": rate,
        "is_free_tier": false}});
    json_response(200, &body, &[])
}

async fn generation(req: Request) -> Response {
    let rq = rq_of(&req);
    // FastAPI-Validierung: fehlender Query-Parameter `id` → 422, noch vor der Authentifizierung
    let Some(id) = rq.qp("id") else {
        let b = json!({"detail": [{"type": "missing", "loc": ["query", "id"], "msg": "Field required", "input": null}]});
        return json_response(422, &b, &[]);
    };
    let Some((key, user)) = core::key::lookup_key(&raw_key(&rq)) else {
        return err("openai", 401, "Ungültiger API-Key", None).into_response();
    };
    if let Err(d) = core::gate::gate(&key, &user, core::gate::Use::Read, None, false) {
        return err("openai", d.status, &d.why, Some(d.kind)).into_response();
    }
    let Some(r) = db::q1("SELECT * FROM usage WHERE gen_id=? AND user_id=? AND status<400 ORDER BY id DESC LIMIT 1", &[&id, &user.i64("id")]) else {
        return err("openai", 404, "Generation nicht gefunden", None).into_response();
    };
    let g = |k: &str| r.get(k).cloned().unwrap_or(Value::Null);
    let created = chrono::DateTime::from_timestamp(r.f64("ts") as i64, 0).map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default();
    let mut data = json!({
        "id": g("gen_id"), "model": g("model"), "provider_name": g("provider"), "streamed": r.bool("stream"), "created_at": created,
        "tokens_prompt": g("prompt_tokens"), "tokens_completion": g("completion_tokens"), "total_cost": g("cost"),
        // Gebühren getrennt (ent-fees: Hosted-/Server-Tools als eigene Posten)
        "tool_fees": {"fee_cost": g("fee_cost"), "web_search_calls": g("web_search_calls"),
                      "container_sessions": g("container_sessions"), "image_calls": g("image_calls"),
                      "advisor_calls": g("advisor_calls"), "compaction_calls": g("compaction_calls")},
        "latency": g("ttft_ms"), "generation_time": g("gen_ms"), "tokens_per_second": g("tps"), "finish_reason": g("finish_reason"),
        // Router: warum dieser Provider (price | cache | sort | order | fallback) + Schätzung ggü. dem günstigsten
        "router": {"reason": g("route_why"), "note": g("route_note"), "est_cost": g("est_route"),
                   "cheapest_provider": g("best_provider"), "cheapest_est_cost": g("est_best")}});
    if req.uri().query().is_some_and(|q| q.split('&').any(|p| p == "receipt=1" || p == "receipt=true"))
        && let Some(gid) = r.opt_str("gen_id")
        && let Some(uid) = r.opt_i64("user_id")
        && let Some(rcpt) = crate::ext::v3::receipts::get_for_user(gid, uid)
        && let Some(o) = data.as_object_mut()
    {
        o.insert("receipt".into(), rcpt);
    }
    let body = json!({"data": data});
    json_response(200, &body, &[])
}

async fn api_root() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Body::from(
            "API – OpenAI: POST /v1/chat/completions · Responses: POST /v1/responses · Anthropic: POST /v1/messages · \
             Legacy: POST /v1/completions · FIM: POST /v1/fim/completions · GET /v1/models\n",
        ))
        .unwrap_or_default()
}

pub fn router() -> Router<AppState> {
    let mut r = Router::new();
    for p in ["/v1/models", "/api/v1/models"] {
        r = r.route(p, get(list_models));
    }
    for p in ["/v1/embeddings/models", "/api/v1/embeddings/models"] {
        r = r.route(p, get(list_embedding_models));
    }
    // Einzelabruf: Handler in models.rs (Logik + Filter dort); hier nur Registrierung.
    // Slugs enthalten oft einen Slash (autor/modell) → zusaetzlich die Zwei-Segment-Form.
    for p in ["/v1/models/{id}", "/api/v1/models/{id}", "/v1/models/{author}/{slug}", "/api/v1/models/{author}/{slug}"] {
        r = r.route(p, get(super::models::get_model));
    }
    for p in ["/v1/chat/completions", "/api/v1/chat/completions"] {
        r = r.route(p, post(chat));
    }
    for p in ["/v1/messages", "/api/v1/messages", "/anthropic/v1/messages"] {
        r = r.route(p, post(messages));
    }
    for p in ["/v1/embeddings", "/api/v1/embeddings"] {
        r = r.route(p, post(embeddings));
    }
    for p in ["/v1/messages/count_tokens", "/api/v1/messages/count_tokens", "/anthropic/v1/messages/count_tokens"] {
        r = r.route(p, post(count_tokens));
    }
    for p in ["/v1/key", "/api/v1/key"] {
        r = r.route(p, get(key_info));
    }
    for p in ["/api/v1/generation", "/v1/generation"] {
        r = r.route(p, get(generation));
    }
    for p in ["/v1", "/api/v1"] {
        r = r.route(p, get(api_root));
    }
    r
}
