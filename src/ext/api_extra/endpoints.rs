//! Endpoints-API (Chat-/Text-Modelle): GET /api/v1/models/{author}/{slug}/endpoints (auch /v1/… und Varianten-Suffix).
//! Preise sind Effektivpreise wie in /v1/models; private Provider nur für ihren Besitzer; Batch-only-Routen fehlen.
use axum::Router;
use axum::extract::{Path, Request};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Map, Value, json};

use crate::core;
use crate::core::Route;
use crate::db::{self, Row, RowExt};
use crate::proxy::util::{raw_key, route_row};
use crate::proxy::Rq;
use crate::proxy::err as perr;

/// Fehlerantwort als `Response` (die Proxy-Helfer liefern `Rsp`).
fn err(fmt: &str, status: u16, msg: &str, code: Option<&str>) -> Response {
    perr(fmt, status, msg, code).into_response()
}
use crate::state::AppState;

/// $/1M → $/Token als String wie OpenRouter (proxy._models_payload).
pub fn tok(v: f64) -> String {
    let s = format!("{:.12}", v / 1e6);
    let t = s.trim_end_matches('0').trim_end_matches('.');
    if t.is_empty() { "0".into() } else { t.to_string() }
}

/// Hersteller → Tokenizer-Name (OpenRouter-Stil).
fn tokenizer(author: &str) -> Option<&'static str> {
    Some(match author {
        "openai" => "GPT",
        "anthropic" => "Claude",
        "google" => "Gemini",
        "x-ai" => "Grok",
        "mistralai" => "Mistral",
        "qwen" => "Qwen",
        "deepseek" => "DeepSeek",
        "meta-llama" => "Llama3",
        "cohere" => "Cohere",
        _ => return None,
    })
}

/// Eigene Messung: Anteil erfolgreicher Requests der letzten 30 min in % (gleiche Zählregel wie core.route_stats).
fn uptime_30m(route_id: i64) -> Option<f64> {
    let r = db::q1(
        "SELECT SUM(CASE WHEN status<400 THEN 1 ELSE 0 END) ok, COUNT(*) n FROM usage WHERE route_id=? AND ts>=? \
         AND status IS NOT NULL AND (status<400 OR status IN (401,402,403,429) OR status>=500)",
        &[&route_id, &(db::now() - 1800.0)],
    )?;
    let n = r.i64("n");
    (n > 0).then(|| (100.0 * r.f64("ok") / n as f64 * 100.0).round() / 100.0)
}

/// Ein Endpunkt-Objekt (wie api_extra._endpoint).
fn endpoint(m: &Row, route: &Route) -> Value {
    let (up, ortag) = crate::openrouter::split_up(&route.upstream_model);
    let pname = route.plabel.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| route.pname.clone());
    let quant = route.quant.clone();
    let tag = ortag.unwrap_or_else(|| match &quant {
        Some(q) if !q.is_empty() => format!("{}/{q}", route.pname),
        _ => route.pname.clone(),
    });
    let row = route_row(route);
    let ep = core::effective_prices(&row, 0, None, false, None);
    let st = core::stats::route_stats(route.route_id);
    let sick = core::routing::route_sick(route, &st);
    let status: i64 = match route.or_status {
        Some(s) if s < 0.0 => s as i64,
        _ => {
            if sick != 0 {
                -1
            } else {
                0
            }
        }
    };
    let upt = route.or_uptime.or_else(|| uptime_30m(route.route_id));
    let params: Vec<Value> = route
        .params
        .as_deref()
        .and_then(|p| serde_json::from_str::<Value>(p).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_else(|| {
            m.opt_str("supported_params")
                .unwrap_or("")
                .split(',')
                .filter(|x| !x.is_empty())
                .map(|x| Value::String(x.to_string()))
                .collect()
        });
    let discount = (ep.get("deal").and_then(Value::as_f64).unwrap_or(0.0) * 10000.0).round() / 10000.0;
    json!({
        "name": format!("{pname} | {up}"),
        "model_name": if m.str("name").is_empty() { m.str("slug") } else { m.str("name") },
        "context_length": route.context_length,
        "pricing": {
            "prompt": tok(ep.f64("in")),
            "completion": tok(ep.f64("out")),
            "input_cache_read": tok(ep.f64("cache_read")),
            "input_cache_write": tok(ep.f64("cache_write")),
            "discount": discount,
        },
        "provider_name": pname,
        "tag": tag,
        "quantization": quant.filter(|q| !q.is_empty()).unwrap_or_else(|| "unknown".into()),
        "max_completion_tokens": route.max_output,
        "max_prompt_tokens": route.max_prompt,
        "supported_parameters": params,
        "status": status,
        "uptime_last_30m": upt,
        "supports_implicit_caching": !core::stats::explicit_cache(route),
    })
}

/// Modell per „autor/slug“ (Varianten-Suffix `:nitro` u. ä. ignoriert) – aktiv, sonst über Alias-Auflösung.
fn find_model(author: &str, slug: &str) -> Option<Row> {
    let base = slug.split(':').next().unwrap_or(slug);
    let name = format!("{author}/{}", if slug.contains(':') { base } else { slug });
    db::q1("SELECT * FROM models WHERE slug=? COLLATE NOCASE AND enabled=1", &[&name])
        .or_else(|| core::models::resolve_model(&name).map(|(m, _)| m))
}

async fn model_endpoints(Path((author, slug)): Path<(String, String)>, req: Request) -> Response {
    let rq = Rq::from_parts(&req.into_parts().0);
    let raw = raw_key(&rq);
    let mut user: Option<Row> = None;
    let mut key: Option<Row> = None;
    if !raw.is_empty() {
        let Some((k, u)) = core::key::lookup_key(&raw) else {
            return err("openai", 401, "Ungültiger API-Key", Some("invalid_api_key"));
        };
        if let Err(d) = core::gate::gate(&k, &u, core::gate::Use::Read, None, false) {
            return err("openai", d.status, &d.why, Some(d.kind));
        }
        key = Some(k);
        user = Some(u);
    } else if db::get_setting("login_required") == "1" {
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
            return err("openai", 401, "Anmeldung oder API-Key erforderlich", Some("invalid_api_key"));
        }
    }
    let not_found = |msg: String| err("openai", 404, &msg, Some("not_found"));
    let Some(m) = find_model(&author, &slug) else {
        return not_found(format!("Modell '{author}/{slug}' nicht gefunden"));
    };
    if core::routing::hidden_for(m.i64("id"), user.as_ref()) {
        return not_found(format!("Modell '{author}/{slug}' nicht gefunden"));
    }
    let kind = m.opt_str("output_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
    if kind != "text" {
        let hint = if kind == "image" { " – Bild-Modelle: /api/v1/images/models/{author}/{slug}/endpoints" } else { "" };
        return not_found(format!("'{}' ist kein Chat-/Text-Modell{hint}", m.str("slug")));
    }
    let slug_full = m.str("slug").to_string();
    if core::models::model_rule(user.as_ref(), &slug_full).is_err() {
        return not_found(format!("Modell '{slug_full}' nicht gefunden"));
    }
    if let Some(k) = key.as_ref()
        && let Some(al) = k.opt_str("allowed_models").filter(|s| !s.is_empty())
    {
        let kl: Vec<String> = serde_json::from_str::<Value>(al)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        if !kl.is_empty() && !kl.contains(&slug_full) {
            return not_found(format!("Modell '{slug_full}' nicht gefunden"));
        }
    }
    // N1: Datenresidenz wie in der Modellliste filtern (Key/Nutzer/Host/Wish, inkl. geo_also) – keine fremden Endpunkte/Preise leaken.
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let duties = crate::proxy::prepare::effective_with_host_duties(user.as_ref(), key.as_ref(), wish.as_deref(), &host);
    let all = core::routing::routes_for(m.i64("id"), None, user.as_ref());
    let (geo_routes, _why) = crate::proxy::prepare::geo_filter_duties(all, &duties, None);
    let mut routes: Vec<Route> = geo_routes.into_iter().filter(|r| !r.batch_only()).collect();
    routes.sort_by(|a, b| {
        core::routing::route_price(a)
            .partial_cmp(&core::routing::route_price(b))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.priority.cmp(&b.priority))
            .then(a.route_id.cmp(&b.route_id))
    });
    let eps: Vec<Value> = routes.iter().map(|r| endpoint(&m, r)).collect();
    let ins: Vec<String> = m
        .opt_str("input_modalities")
        .unwrap_or("text")
        .split(',')
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect();
    let mut arch = Map::new();
    arch.insert("input_modalities".into(), json!(ins));
    arch.insert("output_modalities".into(), json!(["text"]));
    arch.insert("modality".into(), json!(format!("{}->text", ins.join("+"))));
    let author_key = m.opt_str("author").filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| {
        m.str("slug").split('/').next().unwrap_or("").to_string()
    });
    if let Some(tk) = tokenizer(&author_key.to_lowercase()) {
        arch.insert("tokenizer".into(), json!(tk));
    }
    let name = if m.str("name").is_empty() { m.str("slug") } else { m.str("name") };
    axum::Json(json!({"data": {
        "id": m.str("slug"),
        "name": name,
        "created": m.i64("created_at"),
        "description": crate::ui::clean_desc(m.str("description")),
        "architecture": Value::Object(arch),
        "endpoints": eps,
    }}))
    .into_response()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/models/{author}/{slug}/endpoints", get(model_endpoints))
        .route("/api/v1/models/{author}/{slug}/endpoints", get(model_endpoints))
}
