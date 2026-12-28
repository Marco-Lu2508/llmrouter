//! Discovery wie OpenRouter: /v1/images/models, /v1/audio/speech/models, /v1/images/models/{author}/{slug}/endpoints.
use axum::extract::{Path, Request};
use axum::response::Response;
use serde_json::{Map, Value, json};

use super::*;
use crate::media_direct::PRIVATE;
use crate::proxy::util::raw_key;

pub fn media_models(kind: &str, user: Option<&Row>) -> Vec<(Row, Vec<Row>)> {
    media_models_host(kind, user, "")
}

/// Wie `media_models`, mit Host-Filter (Stufe 2).
pub fn media_models_host(kind: &str, user: Option<&Row>, host: &str) -> Vec<(Row, Vec<Row>)> {
    media_models_host_key(kind, user, None, host)
}

/// Wie `media_models_host`, mit Key (P2-9): Key-Pflicht filtert Endpunkte wie die Liste.
pub fn media_models_host_key(kind: &str, user: Option<&Row>, key: Option<&Row>, host: &str) -> Vec<(Row, Vec<Row>)> {
    let permitted = core::models::permitted_filter(user);
    let mut out = Vec::new();
    for m in crate::db::q("SELECT * FROM models WHERE enabled=1 AND output_modalities=? ORDER BY name", &[&kind]) {
        if !permitted(m.str("slug")) {
            continue;
        }
        let eff_duties = crate::proxy::prepare::effective_with_host_duties(user, key, None, host);
        let (geo_rs, _why) = crate::proxy::prepare::geo_filter_duties(core::routing::routes_for(m.i64("id"), None, user), &eff_duties, None);
        let rs: Vec<Row> = geo_rs
            .iter()
            .map(proxy::util::route_row)
            .filter(|r| media::pricing(r).and_then(|p| p.get("kind").and_then(Value::as_str).map(str::to_string)).as_deref() == Some(kind))
            .collect();
        if !rs.is_empty() {
            out.push((m, rs));
        }
    }
    out
}

pub fn endpoint_info(r: &Row) -> Value {
    let mp = media::pricing(r).unwrap_or_default();
    let pricing: Map<String, Value> = mp.into_iter().filter(|(k, _)| !PRIVATE.contains(&k.as_str())).collect();
    json!({"provider_name": label_of(r), "provider_tag": tag_of(r), "pricing": pricing,
           "status": r.get("or_status").cloned().unwrap_or(Value::Null), "uptime_last_30m": r.get("or_uptime").cloned().unwrap_or(Value::Null)})
}

pub fn model_info(m: &Row, rs: &[Row], kind: &str) -> Value {
    let mut params = Map::new();
    for r in rs {
        if let Some(Value::Object(p)) = media::pricing(r).and_then(|mp| mp.get("params").cloned()) {
            for (k, v) in p {
                params.entry(k).or_insert(v);
            }
        }
    }
    let im = m.opt_str("input_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
    json!({"id": m.str("slug"), "name": m.get("name").cloned().unwrap_or(Value::Null),
           "description": m.get("description").cloned().unwrap_or(Value::Null), "created": m.f64("created_at") as i64,
           "architecture": {"input_modalities": im.split(',').collect::<Vec<_>>(), "output_modalities": [kind]},
           "supported_parameters": params, "endpoints": rs.iter().map(endpoint_info).collect::<Vec<_>>()})
}

/// Optionaler Key: kein Key → anonym (bei `login_required=1` nur mit Session, sonst 401); ungültig → 401.
fn opt_key_user(req: &Request) -> Result<Option<(Row, Row)>, Response> {
    let rq = rq_of(req);
    let raw = raw_key(&rq);
    if !raw.is_empty() {
        return match core::key::lookup_key(&raw) {
            Some((k, u)) => match core::gate::gate(&k, &u, core::gate::Use::Read, None, false) {
                Ok(()) => Ok(Some((k, u))),
                Err(d) => Err(err(d.status, &d.why)),
            },
            None => Err(err(401, "Ungültiger API-Key")),
        };
    }
    if crate::db::get_setting("login_required") == "1" {
        let info = crate::ui::ReqInfo {
            headers: rq.headers,
            method: axum::http::Method::GET,
            path: rq.path,
            raw_query: String::new(),
            query: rq.query,
            netloc: String::new(),
            scheme: String::new(),
            peer: None,
        };
        if let Some((u, _)) = crate::ui::current(&info) {
            return Ok(Some((Row::new(), u)));
        }
        return Err(err(401, "Anmeldung oder API-Key erforderlich"));
    }
    Ok(None)
}

async fn list(req: Request, kind: &str) -> Response {
    let ku = match opt_key_user(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let (key, user) = ku.as_ref().map(|(k, u)| (Some(k), Some(u))).unwrap_or((None, None));
    let host = crate::proxy::prepare::request_host_of(&rq_of(&req).headers);
    let data: Vec<Value> = media_models_host_key(kind, user, key, &host).iter().map(|(m, rs)| model_info(m, rs, kind)).collect();
    json_resp(200, &json!({"data": data}))
}

pub async fn image_models(req: Request) -> Response {
    list(req, "image").await
}

pub async fn speech_models(req: Request) -> Response {
    list(req, "speech").await
}

pub async fn image_endpoints(Path((author, slug)): Path<(String, String)>, req: Request) -> Response {
    let ku = match opt_key_user(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let (key, user) = ku.as_ref().map(|(k, u)| (Some(k), Some(u))).unwrap_or((None, None));
    let want = format!("{author}/{slug}");
    let host = crate::proxy::prepare::request_host_of(&rq_of(&req).headers);
    for (m, rs) in media_models_host_key("image", user, key, &host) {
        if m.str("slug") == want {
            return json_resp(200, &json!({"id": m.str("slug"), "endpoints": rs.iter().map(endpoint_info).collect::<Vec<_>>()}));
        }
    }
    err(404, "Modell nicht gefunden")
}
