//! Port von app/media_api.py – Medien-API: /v1/images, /v1/audio/speech, /v1/audio/transcriptions, /v1/rerank (+ Discovery).
//!
//! Abrechnung (Grundregel: der Betreiber zahlt nie mehr an Provider, als Nutzer zahlen):
//!   * kennt die Antwort die echten Kosten (usage.cost) → genau das × (1 + Gebühr), auf 1e-8 $ aufgerundet;
//!   * sonst die (vorsichtig hohe) Schätzung aus der Preisliste + Nachprüfung über OpenRouter /generation
//!     (cost_checks): ergibt die echte Abrechnung mehr, wird nachberechnet.
//!   * Limits werden VOR dem Request mit der Schätzung (Obergrenze) geprüft.
//!
//! Teildateien: `estimate` (Schätzungen, Audio-Dauer), `send` (Upstream-Requests + Failover), `form` (multipart),
//! `images`, `speech`, `stt`, `rerank`, `discovery`, `reconcile` (Nachprüfung), `bill` (charge/book/reserve).
pub mod bill;
pub mod discovery;
pub mod estimate;
pub mod form;
pub mod images;
pub mod reconcile;
pub mod rerank;
pub mod send;
pub mod speech;
pub mod stt;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use bytes::Bytes;
use serde_json::{Value, json};

use crate::core;
use crate::db::{Row, RowExt};
use crate::media;
use crate::media_direct::py::{bget, s_or_empty, truthy};
use crate::openrouter::split_up;
use crate::proxy::{self, util::{Rq, json_response}};
use crate::state::AppState;

pub use bill::{Book, book, ceil8, charge, reserve};
pub use discovery::{endpoint_info, media_models, model_info};
pub use estimate::{audio_seconds, est_image, est_rerank, est_speech, est_stt, speech_text};
pub use reconcile::reconcile_once;
pub use send::{Made, Up, or_body, run};
pub use images::{image_edits, images};
pub use rerank::rerank;
pub use speech::speech;
pub use stt::transcriptions;

pub const MAX_BODY: usize = 60_000_000; // Bilder/Audio als Base64
pub const MAX_OUT: usize = 200_000_000; // Audio-Antwort
pub const FMT: &str = "openai";

/// (Key, Nutzer) – vom API-Key bzw. (Playground) von der Session.
pub type Auth = (Row, Row);

/// API-Key prüfen. Fehler = fertige Antwort.
pub fn authed(rq: &Rq) -> Result<Auth, Response> {
    proxy::authenticate(rq, FMT).map_err(|e| e.into_response())
}

pub fn rq_of(req: &Request) -> Rq {
    Rq {
        headers: req.headers().clone(),
        path: req.uri().path().to_string(),
        query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()),
    }
}

/// Request in (Rq, Body) zerlegen.
pub fn split(req: Request) -> (Rq, Body) {
    let (parts, body) = req.into_parts();
    (Rq::from_parts(&parts), body)
}

pub fn err(status: u16, msg: &str) -> Response {
    proxy::err(FMT, status, msg, None).into_response()
}

pub fn err_code(status: u16, msg: &str, code: &str) -> Response {
    proxy::err(FMT, status, msg, Some(code)).into_response()
}

/// v3-Regeln (Projekt, Budgets, CEL) vor dem Upstream-Aufruf.
pub fn policies(headers: &axum::http::HeaderMap, user: &Row, key: &Row, body: &Value, mslug: &str, est: f64) -> Result<(), Response> {
    crate::ext::v3::enforce_media_policies(user, key, headers, body, mslug, est)
        .map_err(|(st, why)| err_code(st, &crate::brand::msg(&why), if st == 402 { "budget_exceeded" } else { "policy_block" }))
}

pub fn json_resp(status: u16, v: &Value) -> Response {
    json_response(status, v, &[])
}

pub fn too_big(limit: usize) -> Response {
    err(413, &format!("Request zu groß (max. {} MB)", limit / 1_000_000))
}

/// `int(request.headers.get("content-length") or 0)`.
pub fn content_length(h: &HeaderMap) -> usize {
    h.get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

pub fn tag_of(route: &Row) -> String {
    split_up(route.str("upstream_model")).1.unwrap_or_default()
}

pub fn slug_of(route: &Row) -> String {
    tag_of(route).split('/').next().unwrap_or("").to_string()
}

/// Anzeigename: `plabel or pname`.
pub fn label_of(route: &Row) -> String {
    let l = route.str("plabel");
    if l.is_empty() { route.str("pname").to_string() } else { l.to_string() }
}

pub fn app_of(h: &HeaderMap) -> Option<String> {
    let v = ["x-title", "x-openrouter-title"].iter().filter_map(|k| h.get(*k).and_then(|v| v.to_str().ok())).find(|s| !s.is_empty()).unwrap_or("");
    let v: String = v.chars().take(80).collect();
    (!v.is_empty()).then_some(v)
}

/// Body mit Größenlimit (Content-Length vorab, dann beim Lesen).
pub async fn read_body(headers: &HeaderMap, body: Body, limit: usize) -> Result<Bytes, Response> {
    if content_length(headers) > limit {
        return Err(too_big(limit));
    }
    axum::body::to_bytes(body, limit).await.map_err(|_| too_big(limit))
}

/// JSON-Objekt aus dem Body (leer → `{}`).
pub async fn read_json(headers: &HeaderMap, body: Body) -> Result<Value, Response> {
    let raw = read_body(headers, body, MAX_BODY).await?;
    let v: Value = if raw.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&raw).map_err(|_| err(400, "Body ist kein gültiges JSON"))?
    };
    if !v.is_object() {
        return Err(err(400, "Body muss ein JSON-Objekt sein"));
    }
    Ok(v)
}

fn label_of_kind(kind: &str) -> String {
    media::LABEL.iter().find(|(k, _)| *k == kind).map(|(_, v)| crate::ui::msgs::msg(v).into_owned()).unwrap_or_else(|| kind.to_string())
}

/// → (Modell, Routen). Nur Routen dieser Medien-Art, Freigaben/RPM wie bei Chat.
/// Datenresidenz (ent-pol): wirksame Pflicht (Key/Nutzer/Abteilung/Setting) + Host filtern hart;
/// ohne passende Route → 404 mit Datenresidenz-Meldung, nie Fallback über die Grenze.
pub fn model_routes(key: &Row, user: &Row, slug: &Value, kind: &str) -> Result<(Row, Vec<Row>), Response> {
    model_routes_host(key, user, slug, kind, None)
}

/// Wie `model_routes`, mit explizitem Host (für Playground ohne Rq-Header).
pub fn model_routes_host(key: &Row, user: &Row, slug: &Value, kind: &str, host: Option<&str>) -> Result<(Row, Vec<Row>), Response> {
    model_routes_host_wish(key, user, slug, kind, host, None)
}

/// Wie `model_routes_host`, zusätzlich mit Client-Geo-Wunsch (`X-LR-Geo`).
pub fn model_routes_host_wish(
    key: &Row,
    user: &Row,
    slug: &Value,
    kind: &str,
    host: Option<&str>,
    wish: Option<&str>,
) -> Result<(Row, Vec<Row>), Response> {
    let slug = s_or_empty(slug).trim().to_string();
    if slug.is_empty() {
        return Err(err(400, "Feld 'model' fehlt"));
    }
    let Some((model, _)) = core::models::resolve_model(&slug) else {
        return Err(err_code(404, &format!("Unbekanntes Modell '{slug}'. Liste: GET /v1/models?output_modalities={kind}"), "model_not_found"));
    };
    let mslug = model.str("slug").to_string();
    let om = model.opt_str("output_modalities").filter(|s| !s.is_empty()).unwrap_or("text").to_string();
    if om != kind {
        let art = label_of_kind(&om);
        return Err(err_code(400, &format!("'{mslug}' ist kein {}-Modell (Art: {art})", label_of_kind(kind)), "invalid_request_error"));
    }
    if let Err(d) = core::models::model_rule(Some(user), &mslug) {
        return Err(err(403, &d.message));
    }
    let (ok, st, why) = core::key_state(key, Some(&mslug), true);
    if !ok {
        return Err(err_code(st, &crate::brand::msg(&why), if why.contains("Minute") { "rate_limited" } else { "limit_exceeded" }));
    }
    let all_routes = core::routing::routes_for(model.i64("id"), None, Some(user));
    let host = host.unwrap_or("");
    let eff_duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish, host);
    let eff_conflict = eff_duties.conflict || eff_duties.unknown;
    let eff_geo = eff_duties.single.or(if eff_duties.eu && !eff_duties.local { Some("eu") } else if eff_duties.local && !eff_duties.eu { Some("local") } else { None });
    let (filtered, _why) = crate::proxy::prepare::geo_filter_duties(all_routes, &eff_duties, None);
    let rs: Vec<Row> = filtered
        .iter()
        .map(proxy::util::route_row)
        .filter(|r| media::pricing(r).and_then(|m| m.get("kind").and_then(Value::as_str).map(str::to_string)).as_deref() == Some(kind))
        .collect();
    if rs.is_empty() {
        if eff_conflict || eff_geo.is_some() || eff_duties.is_restricted() {
            let g = eff_duties.label();
            let msg = if eff_conflict {
                format!("Kein Anbieter erfüllt die Datenresidenz für '{mslug}' (widersprüchliche Pflichten)")
            } else {
                format!("Kein Anbieter erfüllt die Datenresidenz {g} für '{mslug}'")
            };
            return Err(err_code(404, &msg, "no_endpoints"));
        }
        return Err(err(503, &format!("Für '{mslug}' ist gerade kein Provider verfügbar")));
    }
    Ok((model, rs))
}

fn lc_set(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(|x| crate::media_direct::py::py_str(x).to_lowercase()).collect(),
        Value::String(s) => s.chars().map(|c| c.to_string().to_lowercase()).collect(),
        _ => Vec::new(),
    }
}

/// Günstigste Schätzung zuerst; Nutzer-Wünsche wie bei OpenRouter: provider.only / ignore / order (Slug oder Tag).
pub fn order(routes: Vec<Row>, est: &dyn Fn(&Row) -> f64, prefs: &Value) -> Vec<Row> {
    // gestört zuletzt; Abo mit „immer zuerst“ (pin_first, Qwen Token Plan) vor allen anderen; sonst günstigste Schätzung
    let mut keyed: Vec<((i64, i64, f64), Row)> = routes
        .into_iter()
        .map(|r| {
            let bad = i64::from(r.opt_f64("or_status").unwrap_or(0.0) < 0.0);
            let pin = -r.opt_i64("ppin").unwrap_or(0).min(1);
            ((bad, pin, crate::ui::pyfmt::round_py(est(&r), 8)), r)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.0.cmp(&b.0.0).then(a.0.1.cmp(&b.0.1)).then(a.0.2.partial_cmp(&b.0.2).unwrap_or(std::cmp::Ordering::Equal)));
    let mut rs: Vec<Row> = keyed.into_iter().map(|(_, r)| r).collect();
    if prefs.is_object() {
        // Strikter No-Fallback über provider-Vorgaben: allow_fallbacks:false bzw. no_fallback → nur erste Route.
        let strict = prefs.get("allow_fallbacks").and_then(Value::as_bool) == Some(false)
            || prefs.get("no_fallback").and_then(Value::as_bool) == Some(true);
        if strict {
            rs.truncate(1);
            return rs;
        }
        let hit = |r: &Row, xs: &Value| {
            let xs = lc_set(xs);
            xs.contains(&slug_of(r).to_lowercase()) || xs.contains(&tag_of(r).to_lowercase()) || xs.contains(&r.str("pname").to_lowercase())
        };
        if truthy(bget(prefs, "only")) {
            rs.retain(|r| hit(r, &prefs["only"]));
        }
        if truthy(bget(prefs, "ignore")) {
            rs.retain(|r| !hit(r, &prefs["ignore"]));
        }
        if truthy(bget(prefs, "order")) {
            let want = lc_set(&prefs["order"]);
            rs.sort_by_key(|r| {
                let (s, t) = (slug_of(r).to_lowercase(), tag_of(r).to_lowercase());
                want.iter().position(|w| *w == s || *w == t).unwrap_or(want.len())
            });
        }
    }
    // Anbieter-Striktheit (providers.no_fallback, als pno_fb in der Routen-Zeile): nur Routen
    // des besten Anbieters bleiben – kein Wechsel auf einen fremden Anbieter.
    if rs.first().is_some_and(|r| r.opt_i64("pno_fb").unwrap_or(0) != 0) {
        let pid = rs[0].i64("provider_id");
        rs.retain(|r| r.i64("provider_id") == pid);
    }
    rs
}

pub fn router() -> Router<AppState> {
    let mut r: Router<AppState> = Router::new();
    for p in ["/v1/images", "/api/v1/images", "/v1/images/generations", "/api/v1/images/generations"] {
        r = r.route(p, post(images::images_h));
    }
    for p in ["/v1/images/edits", "/api/v1/images/edits"] {
        r = r.route(p, post(images::image_edits_h).layer(DefaultBodyLimit::disable()));
    }
    for p in ["/v1/audio/speech", "/api/v1/audio/speech"] {
        r = r.route(p, post(speech::speech_h));
    }
    for p in ["/v1/audio/transcriptions", "/api/v1/audio/transcriptions"] {
        r = r.route(p, post(stt::transcriptions_h).layer(DefaultBodyLimit::disable()));
    }
    for p in ["/v1/rerank", "/api/v1/rerank"] {
        r = r.route(p, post(rerank::rerank_h));
    }
    for p in ["/v1/images/models", "/api/v1/images/models"] {
        r = r.route(p, get(discovery::image_models));
    }
    for p in ["/v1/audio/speech/models", "/api/v1/audio/speech/models"] {
        r = r.route(p, get(discovery::speech_models));
    }
    for p in ["/v1/images/models/{author}/{slug}/endpoints", "/api/v1/images/models/{author}/{slug}/endpoints"] {
        r = r.route(p, get(discovery::image_endpoints));
    }
    r
}
