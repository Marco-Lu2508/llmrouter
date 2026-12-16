//! Port von app/media_video.py – Video-Generierung (asynchron) über OpenRouter /api/v1/videos + Hintergrund-Worker
//! (Video-Polling, Kosten-Nachprüfung).
//!
//! Ein Job gehört genau einem Nutzer (Ownership-Check bei jedem Zugriff). Inhalte laufen über unseren Proxy
//! (/v1/videos/{id}/content) – signierte OpenRouter-URLs und der Anbieter-Key verlassen den Router nie.
//! Abgerechnet wird beim Abschluss: usage.cost × Gebühr (sonst die Obergrenze aus der Preisliste).
//!
//! Teildateien: `poll` (Status + einmalige Abrechnung), `create` (POST /v1/videos, DeepInfra-Hintergrund-Job),
//! `routes` (GET-Routen, Content-Proxy), `worker` (Lifespan-Loop).
pub mod create;
pub mod poll;
pub mod routes;
pub mod worker;

use axum::Router;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::core;
use crate::db::{self, Row, RowExt};
use crate::media;
use crate::media_direct as md;
use crate::media_direct::py::{bget, numv, py_float, truthy};
use crate::state::AppState;

pub use create::create_video;
pub use poll::poll;
pub use routes::{get_video, video_content};
pub use worker::{run_once, start, stop};

pub const FINAL: &[&str] = &["completed", "failed", "cancelled", "expired"];
pub const POLL_EVERY: f64 = 20.0;
pub const VIDEO_FIELDS: &[&str] = &[
    "prompt", "duration", "resolution", "aspect_ratio", "size", "frame_images", "input_references", "generate_audio", "seed",
    "negative_prompt", "previous_job_id", "user",
];
const TOKENS_PER_SEC: f64 = 60_000.0; // Obergrenze für token-basierte SKUs (1080p, 24 fps)

/// Python `len(x or [])` für JSON-Werte.
pub fn plen(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.len(),
        Value::String(s) => s.chars().count(),
        Value::Object(o) => o.len(),
        _ => 0,
    }
}

fn max_f(it: impl Iterator<Item = f64>) -> f64 {
    it.fold(None, |a: Option<f64>, x| Some(match a { Some(m) if m >= x => m, _ => x })).unwrap_or(0.0)
}

pub fn est_video(route: &Row, body: &Value) -> f64 {
    let mp = media::pricing(route).unwrap_or_default();
    if !matches!(mp.get("api"), None | Some(Value::Null)) && mp.get("api").and_then(Value::as_str) != Some("openrouter") {
        return md::estimate(route, "video", body, 0.0, 0);
    }
    let skus: Vec<(String, Value)> = mp.get("skus").and_then(Value::as_object).map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
    let mut d = if truthy(bget(body, "duration")) { py_float(&body["duration"]).unwrap_or(0.0) } else { 0.0 };
    if d <= 0.0 {
        let ds = mp.get("durations").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_f64).filter(|x| *x > 0.0);
        let m = max_f(ds);
        d = if m > 0.0 { m } else { 10.0 }; // unbekannt → längste Dauer (lieber zu hoch)
    }
    let res = if truthy(bget(body, "resolution")) { md::py::py_str(&body["resolution"]).to_lowercase() } else { String::new() };
    let audio = bget(body, "generate_audio").as_bool();
    let fits = |k: &str| {
        let k = k.to_lowercase();
        if !res.is_empty() && ["360p", "480p", "540p", "720p", "768p", "1080p", "2k", "4k"].iter().any(|x| k.contains(x)) && !k.contains(&res) {
            return false;
        }
        if audio == Some(false) && k.contains("with_audio") {
            return false;
        }
        if audio == Some(true) && k.contains("without_audio") {
            return false;
        }
        true
    };
    let unit = |u: &str, f: &dyn Fn(&str) -> bool| -> Vec<f64> {
        let fit: Vec<f64> = skus.iter().filter(|(k, v)| bget(v, "unit").as_str() == Some(u) && f(k)).map(|(_, v)| numv(bget(v, "price"))).collect();
        if !fit.is_empty() {
            return fit;
        }
        skus.iter().filter(|(_, v)| bget(v, "unit").as_str() == Some(u)).map(|(_, v)| numv(bget(v, "price"))).collect()
    };
    let sec = unit("second", &fits);
    let tok = unit("mtok", &fits);
    let per_s = max_f(sec.into_iter()).max(max_f(tok.into_iter()) * TOKENS_PER_SEC / 1e6);
    let imgs = plen(bget(body, "frame_images")) + plen(bget(body, "input_references"));
    let img = max_f(skus.iter().filter(|(_, v)| bget(v, "unit").as_str() == Some("image")).map(|(_, v)| numv(bget(v, "price")))) * imgs as f64;
    let req = max_f(skus.iter().filter(|(_, v)| bget(v, "unit").as_str() == Some("request")).map(|(_, v)| numv(bget(v, "price"))));
    per_s * d + img + req
}

pub fn job_out(v: &Row, upstream: Option<&Value>) -> Value {
    let id = v.str("id");
    let status = v.str("status");
    let mut o = serde_json::Map::new();
    o.insert("id".into(), json!(id));
    o.insert("object".into(), json!("video"));
    o.insert("model".into(), v.get("model").cloned().unwrap_or(Value::Null));
    o.insert("status".into(), json!(status));
    o.insert("created_at".into(), json!(v.f64("created_at") as i64));
    o.insert("polling_url".into(), json!(format!("/v1/videos/{id}")));
    if let Some(p) = v.get("progress").filter(|p| !p.is_null()).filter(|_| status == "in_progress") {
        o.insert("progress".into(), p.clone());
    }
    if let Some(sd) = upstream.map(|u| bget(u, "status_detail")).filter(|s| truthy(s)) {
        o.insert("status_detail".into(), sd.clone());
    }
    if status == "completed" {
        let n = v.i64("outputs").max(1);
        o.insert("unsigned_urls".into(), json!((0..n).map(|i| format!("/v1/videos/{id}/content?index={i}")).collect::<Vec<_>>()));
        o.insert("usage".into(), json!({"cost": v.f64("cost")}));
    }
    if v.bool("error") {
        o.insert("error".into(), json!({"message": v.str("error")}));
    }
    Value::Object(o)
}

/// Route samt Zugangsdaten (Python `_route`).
pub fn route_by_id(rid: i64) -> Option<Row> {
    db::q1(
        &format!(
            "SELECT r.*, r.id route_id, p.name pname, p.label plabel, {} ptype, {} base_url, \
             COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, COALESCE(pv.fee_pct, p.fee_pct) or_fee \
             FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id WHERE r.id=?",
            core::routing::PTYPE_SQL,
            core::routing::BASE_SQL
        ),
        &[&rid],
    )
}

pub fn router() -> Router<AppState> {
    let mut r: Router<AppState> = Router::new();
    for p in ["/v1/videos", "/api/v1/videos"] {
        r = r.route(p, post(create::create_video_h).get(routes::list_videos));
    }
    for p in ["/v1/videos/models", "/api/v1/videos/models"] {
        r = r.route(p, get(routes::video_models));
    }
    for p in ["/v1/videos/{vid}", "/api/v1/videos/{vid}"] {
        r = r.route(p, get(routes::get_video_h));
    }
    for p in ["/v1/videos/{vid}/content", "/api/v1/videos/{vid}/content"] {
        r = r.route(p, get(routes::video_content_h));
    }
    r
}
