//! Frontend-JSON (/api/frontend/models, /api/favorite, /api/live…).
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{Value as J, json};

use super::{cache, json_resp, json_resp_h};
use crate::db::{self, RowExt};
use crate::ui::{ReqInfo, alogo_html, current, need_user};
use crate::{core, stats};

/// GET /api/frontend/models
pub async fn fe_models(req: ReqInfo) -> Response {
    let cur = current(&req);
    let u = cur.as_ref().map(|c| &c.0);
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let cat = cache::catalog_for_host(u, &host);
    let data: Vec<J> = cat
        .rows
        .iter()
        .map(|r| {
            let ctx = r.get("ctx").and_then(J::as_f64).unwrap_or(0.0);
            let cs = if ctx != 0.0 && ctx < 1e6 {
                format!("{}K", crate::ui::fmt::round_half_even(ctx / 1000.0))
            } else if ctx != 0.0 {
                format!("{:.1}M", ctx / 1e6)
            } else {
                String::new()
            };
            let author = r.get("author").and_then(J::as_str).unwrap_or("");
            json!({"slug": r.get("slug"), "name": r.get("name"), "author": r.get("author"), "tokens7": r.get("tokens7"), "ctx": cs,
                   "price_in": r.get("price_in"), "price_out": r.get("price_out"), "logo": alogo_html(Some(author), 22, false),
                   "providers": r.get("providers"), "tps": r.get("tps"), "kind": r.get("kind")})
        })
        .collect();
    json_resp(200, &json!({"data": data}))
}

/// POST /api/favorite
pub async fn favorite(req: ReqInfo, body: Bytes) -> Response {
    let (u, _) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(_) => {
            if crate::ui::current(&req).is_none() {
                return json_resp(401, &json!({"error": "login"}));
            }
            return json_resp(403, &json!({"error": "csrf"}));
        }
    };
    let b: J = serde_json::from_slice(&body).unwrap_or(J::Null);
    let slug = match b.get("slug") {
        Some(J::String(s)) => s.clone(),
        Some(J::Null) | None => String::new(),
        Some(o) => o.to_string(),
    };
    let Some(m) = super::model::model_by_slug(&slug) else {
        return json_resp(404, &json!({"error": "not found"}));
    };
    let (uid, mid) = (u.i64("id"), m.i64("id"));
    if db::q1("SELECT 1 FROM favorites WHERE user_id=? AND model_id=?", &[&uid, &mid]).is_some() {
        db::ex("DELETE FROM favorites WHERE user_id=? AND model_id=?", &[&uid, &mid]);
        cache::invalidate();
        return json_resp(200, &json!({"on": false}));
    }
    db::ex("INSERT INTO favorites(user_id, model_id) VALUES(?,?)", &[&uid, &mid]);
    cache::invalidate();
    json_resp(200, &json!({"on": true}))
}

fn filter_model(list: &J, slug: &str) -> Vec<J> {
    list.as_array().map(|a| a.iter().filter(|g| g.get("model").and_then(J::as_str) == Some(slug)).cloned().collect()).unwrap_or_default()
}

/// GET /api/live/model/{slug:path}
pub async fn live_model_empty(req: ReqInfo) -> Response {
    live_model(req, Path(String::new())).await
}

pub async fn live_model(req: ReqInfo, Path(slug): Path<String>) -> Response {
    let cur = current(&req);
    let u = cur.as_ref().map(|c| &c.0);
    let pct = req.query_param("pct").unwrap_or("p50").to_string();
    let days = match req.query_param("days") {
        None => 7,
        Some(d) => match d.trim().parse::<i64>() {
            Ok(n) => n,
            Err(_) => {
                return json_resp(422, &json!({"detail": [{"type": "int_parsing", "loc": ["query", "days"], "msg": "Input should be a valid integer, unable to parse string as an integer", "input": d}]}));
            }
        },
    };
    let m = super::model::model_by_slug(&slug).filter(|m| !core::routing::hidden_for(m.i64("id"), u));
    let Some(m) = m else {
        return json_resp(404, &json!({"error": "not found"}));
    };
    let viewer_uid = cur.as_ref().map(|c| c.0.i64("id"));
    let is_admin = cur.as_ref().is_some_and(|c| c.0.str("role") == "admin");
    let view = if is_admin { core::live::LiveView::Admin } else if viewer_uid.is_some() { core::live::LiveView::User } else { core::live::LiveView::Anon };
    let snap = core::live::live_snapshot_view(view, viewer_uid);
    let mslug = m.str("slug").to_string();
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let duties = crate::proxy::prepare::effective_with_host_duties(u, None, None, &host);
    let (filtered_provs, _why) = crate::proxy::prepare::geo_filter_duties(core::routing::routes_for(m.i64("id"), None, u), &duties, None);
    let provs: Vec<J> = filtered_provs
        .iter()
        .map(|r| {
            let st = core::stats::route_stats(r.route_id);
            let mut obj = json!({"provider": r.pname, "tps": st.tps, "tps_now": st.tps_now, "latency_ms": st.latency_json(), "uptime": st.uptime, "requests": st.requests});
            // Interne route_id nur für Admins (wie bei OpenRouter bleiben tok/s, Latenz & Uptime öffentlich).
            if is_admin {
                obj["route_id"] = json!(r.route_id);
            }
            obj
        })
        .collect();
    let mut recent = filter_model(snap.get("recent").unwrap_or(&J::Null), &mslug);
    recent.truncate(10);
    let active = filter_model(snap.get("active").unwrap_or(&J::Null), &mslug);
    let summary = core::live::summarize(&active, false);
    json_resp(
        200,
        &json!({"active": active, "summary": summary, "recent": recent, "providers": provs,
                "perf": stats::perf_series(&mslug, days.clamp(1, 30), &pct, 28), "now": snap.get("now")}),
    )
}

/// GET /api/live/me
pub async fn live_me(req: ReqInfo) -> Response {
    let Some((u, _)) = current(&req) else {
        return json_resp(401, &json!({"error": "login"}));
    };
    let uid = u.i64("id");
    let snap = core::live::live_snapshot(false, Some(uid));
    json_resp_h(
        200,
        &json!({"rev": core::live_rev(uid), "active": snap.get("active"), "summary": snap.get("summary"), "now": snap.get("now")}),
        &[("cache-control".to_string(), "no-store".to_string())],
    )
}

/// GET /api/live
pub async fn live_all(req: ReqInfo) -> Response {
    let cur = current(&req);
    let viewer_uid = cur.as_ref().map(|c| c.0.i64("id"));
    let is_admin = cur.as_ref().is_some_and(|c| c.0.str("role") == "admin");
    let view = if is_admin { core::live::LiveView::Admin } else if viewer_uid.is_some() { core::live::LiveView::User } else { core::live::LiveView::Anon };
    let snap = core::live::live_snapshot_view(view, viewer_uid);
    json_resp(StatusCode::OK.as_u16(), &J::Object(snap))
}
