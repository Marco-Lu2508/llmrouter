//! POST /v1/videos: Job anlegen (OpenRouter: Upstream-Job; DeepInfra: Hintergrund-Task) – Abrechnung beim Abschluss.
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use bytes::Bytes;
use axum::response::Response;
use serde_json::{Map, Value, json};

use super::poll::{book_done, secs_of};
use super::{VIDEO_FIELDS, est_video, job_out, plen, route_by_id};
use crate::db::{self, Row, RowExt};
use crate::media_api::bill::{ceil8, charge, reserve};
use crate::media_api::send::{Made, or_body, run};
use crate::media_api::*;
use crate::proxy::util::Rq;
use crate::state::AppState;
use crate::media_direct::py::bget;
use crate::media_direct as md;
use crate::media_direct::py::{py_str, truthy};
use crate::ui::pyfmt::round_py;

fn status_of(d: &Value) -> &'static str {
    match bget(d, "status").as_str() {
        Some("in_progress") => "in_progress",
        _ => "pending",
    }
}

/// Gespeicherter Request: erlaubte Felder ohne Referenzbilder + Anzahl Referenzen.
fn stored_of(body: &Value) -> Value {
    let mut stored = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if VIDEO_FIELDS.contains(&k.as_str()) && k != "frame_images" && k != "input_references" {
                stored.insert(k.clone(), v.clone());
            }
        }
    }
    stored.insert("refs".into(), json!(plen(bget(body, "frame_images")) + plen(bget(body, "input_references"))));
    Value::Object(stored)
}

pub async fn create_video_h(State(st): State<AppState>, req: Request) -> Response {
    let (rq, body) = split(req);
    match authed(&rq) {
        Ok(a) => create_video_body(&st, &rq, a, body).await,
        Err(e) => e,
    }
}

/// Playground (pages): Session-Auth, Body bereits gelesen.
pub async fn create_video(st: AppState, rq: Rq, auth: Auth, body: Bytes) -> Response {
    create_video_body(&st, &rq, auth, Body::from(body)).await
}

pub async fn create_video_body(st: &AppState, rq: &Rq, (key, user): Auth, body: Body) -> Response {
    let app = app_of(&rq.headers);
    let mut body = match read_json(&rq.headers, body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    if !truthy(bget(&body, "prompt")) && !truthy(bget(&body, "frame_images")) && !truthy(bget(&body, "input_references")) {
        return err(400, "Feld 'prompt' fehlt");
    }
    if truthy(bget(&body, "previous_job_id")) {
        // Fortsetzung: nur eigene Jobs, auf die Upstream-ID umschreiben
        let prev = body["previous_job_id"].clone();
        let pv = db::q1("SELECT upstream_id FROM videos WHERE id=? AND user_id=?", &[&py_str(&prev), &user.i64("id")]);
        let Some(pv) = pv else { return err(404, "previous_job_id: Video-Job nicht gefunden") };
        if let Some(o) = body.as_object_mut() {
            o.insert("previous_job_id".into(), pv.get("upstream_id").cloned().unwrap_or(Value::Null));
        }
    }
    // M2: Host-Pflicht serverseitig aus den Headern – nie ohne Filter anlegen.
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    if let Some(o) = body.as_object_mut() {
        o.insert("_lr_host".into(), serde_json::json!(&host));
        if let Some(w) = &wish {
            o.insert("_lr_geo_wish".into(), serde_json::json!(w));
        }
    }
    let (mut body, ge) = crate::proxy::hooks::check_input(st, &user, &key, body, "openai", "videos").await;
    if let Some(o) = body.as_object_mut() {
        o.remove("_lr_host");
        o.remove("_lr_geo_wish");
    }
    if let Some(ge) = ge {
        return err_code(u16::try_from(ge.status).unwrap_or(400), &ge.message, ge.kind.as_deref().unwrap_or("invalid_request_error"));
    }
    let (model, routes) = match model_routes_host_wish(&key, &user, bget(&body, "model"), "video", Some(&host), wish.as_deref()) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let mslug = model.str("slug").to_string();
    let rs = order(routes.clone(), &|r| est_video(r, &body), bget(&body, "provider"));
    if rs.is_empty() {
        return err(400, "Kein Provider passt zu deinen provider-Vorgaben");
    }
    let est = rs.iter().map(|r| est_video(r, &body)).fold(0.0f64, f64::max);
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&key) {
        return err(403, "Ephemeral Keys dürfen keine asynchronen Video-Jobs starten");
    }
    if let Err(e) = crate::media_api::policies(&rq.headers, &user, &key, &body, &mslug, est) {
        return e;
    }
    let (ok, why, _guard) = reserve(&user, &key, est);
    if !ok {
        return err_code(429, &crate::brand::msg(&why), "limit_exceeded");
    }
    if md::api_of(&rs[0]) == md::dashscope::API {
        let ds: Vec<Row> = rs.into_iter().filter(|r| md::api_of(r) == md::dashscope::API).collect();
        return start_ds(st, app, &key, &user, &mslug, ds, body).await;
    }
    if md::api_of(&rs[0]) == "deepinfra" {
        let di: Vec<Row> = rs.into_iter().filter(|r| md::api_of(r) == "deepinfra").collect();
        return start_direct(st, app, &key, &user, &mslug, di, body);
    }
    let rs: Vec<Row> = rs.into_iter().filter(|r| md::api_of(r) == "openrouter").collect();
    let n_or = routes.iter().filter(|r| md::api_of(r) == "openrouter").count();
    let make = |rt: &Row| -> Result<Made, String> {
        let mut b = or_body(rt, &body, VIDEO_FIELDS);
        if let Some(o) = b.as_object_mut() {
            if n_or == 1 {
                o.remove("provider"); // ein Anbieter → kein Pinning nötig (Video-API kennt nur only/ignore)
            } else {
                o.insert("provider".into(), json!({"only": [slug_of(rt)], "allow_fallbacks": false}));
            }
        }
        Ok(Made::Or("/videos".into(), b))
    };
    let (route, r, _lat) = match run(&st.client, &user, &key, &mslug, &rs, "video", &make).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (d, up_id) = match r.json() {
        Some(d) if d.is_object() && d.get("id").is_some() => {
            let id = py_str(&d["id"]);
            (d, id)
        }
        _ => return err(502, "Provider lieferte keine Job-ID"),
    };
    let vid = format!("vid_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
    let est_r = est_video(&route, &body);
    let now = db::now();
    db::ex(
        "INSERT INTO videos(id, user_id, key_id, model, route_id, upstream_id, status, request, est_cost, created_at, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        &[&vid, &user.i64("id"), &key.i64("id"), &mslug, &route.i64("route_id"), &up_id, &status_of(&d), &crate::pyjson::dumps(&stored_of(&body)), &est_r, &now, &now],
    );
    db::audit("video_create", json!({"id": vid, "model": mslug, "est": round_py(est_r, 4), "app": app}), Some(user.i64("id")));
    drop(_guard); // DB-Zeile (est_cost) trägt die Reservierung ab hier
    let row = db::q1("SELECT * FROM videos WHERE id=?", &[&vid]).unwrap_or_default();
    json_resp(202, &job_out(&row, None))
}

/// Qwen Token Plan: Task beim Anbieter anlegen (asynchron), Job mit `upstream_id = ds-<task_id>` speichern – der
/// Video-Worker fragt den Status ab und rechnet beim Abschluss genau einmal ab (übersteht Neustarts).
async fn start_ds(st: &AppState, app: Option<String>, key: &Row, user: &Row, mslug: &str, rs: Vec<Row>, body: Value) -> Response {
    let make = |rt: &Row| md::build(rt, "video", &body, None).map(Made::Direct);
    let (route, r, _lat) = match run(&st.client, user, key, mslug, &rs, "video", &make).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let Some(task) = r.json().as_ref().and_then(md::dashscope::task_id) else { return err(502, "Provider lieferte keine Task-ID") };
    let vid = md::new_vid();
    let est = est_video(&route, &body);
    let now = db::now();
    db::ex(
        "INSERT INTO videos(id, user_id, key_id, model, route_id, upstream_id, status, request, est_cost, created_at, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        &[&vid, &user.i64("id"), &key.i64("id"), &mslug, &route.i64("route_id"), &format!("ds-{task}"), &"pending", &crate::pyjson::dumps(&stored_of(&body)), &est, &now, &now],
    );
    db::audit("video_create", json!({"id": vid, "model": mslug, "est": round_py(est, 4), "app": app, "api": md::dashscope::API}), Some(user.i64("id")));
    let row = db::q1("SELECT * FROM videos WHERE id=?", &[&vid]).unwrap_or_default();
    json_resp(202, &job_out(&row, None))
}

/// DeepInfra: Request vorab prüfen (400 sofort), dann Job anlegen + Hintergrund-Task (Antwort kommt erst nach Minuten).
fn start_direct(st: &AppState, app: Option<String>, key: &Row, user: &Row, mslug: &str, rs: Vec<Row>, body: Value) -> Response {
    let mut errs: Vec<String> = Vec::new();
    for r in &rs {
        if let Err(e) = md::build(r, "video", &body, None) {
            errs.push(e);
        }
    }
    let ok_rs: Vec<Row> = rs.into_iter().filter(|r| md::build(r, "video", &body, None).is_ok()).collect();
    if ok_rs.is_empty() {
        return err(400, errs.first().map(String::as_str).unwrap_or("Request passt zu keinem Anbieter"));
    }
    let vid = md::new_vid();
    let est = est_video(&ok_rs[0], &body);
    let now = db::now();
    db::ex(
        "INSERT INTO videos(id, user_id, key_id, model, route_id, upstream_id, status, request, est_cost, created_at, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        &[&vid, &user.i64("id"), &key.i64("id"), &mslug, &ok_rs[0].i64("route_id"), &format!("di-{vid}"), &"in_progress", &crate::pyjson::dumps(&stored_of(&body)), &est, &now, &now],
    );
    db::audit("video_create", json!({"id": vid, "model": mslug, "est": round_py(est, 4), "app": app, "api": "deepinfra"}), Some(user.i64("id")));
    let (client, vid2) = (st.client.clone(), vid.clone());
    let booker: md::Booker = Arc::new(book_direct);
    tokio::spawn(async move { md::run_video(&vid2, &ok_rs, &body, &client, booker).await });
    let row = db::q1("SELECT * FROM videos WHERE id=?", &[&vid]).unwrap_or_default();
    json_resp(202, &job_out(&row, None))
}

/// Abschluss eines DeepInfra-Video-Jobs genau einmal buchen: exakte Kosten (inference_status.cost), sonst Schätzung.
pub fn book_direct(vid: &str, route: Option<&Row>, status: &str, url: Option<&str>, cost: Option<f64>, err: Option<&str>, latency: f64) {
    let Some(v) = db::q1("SELECT * FROM videos WHERE id=?", &[&vid]) else { return };
    if v.bool("booked") {
        return;
    }
    let body: Value = serde_json::from_str(if v.str("request").is_empty() { "{}" } else { v.str("request") }).unwrap_or_else(|_| json!({}));
    let rt = route.and_then(|r| route_by_id(r.i64("route_id")));
    let (amount, up) = if status == "completed" {
        let est = Some(v.f64("est_cost")).filter(|e| *e != 0.0).unwrap_or_else(|| rt.as_ref().map(|r| est_video(r, &body)).unwrap_or(0.0));
        match &rt {
            Some(r) => {
                let (a, u, _) = charge(r, Some(&json!({"cost": cost})), est);
                (a, u)
            }
            None => (ceil8(est), None),
        }
    } else {
        match cost.filter(|c| *c != 0.0) {
            Some(c) => (ceil8(c), Some(c)),
            None => (0.0, None),
        }
    };
    let now = db::now();
    let red: Option<String> = err.map(|e| crate::proxy::redact(e).chars().take(500).collect());
    let progress: Option<f64> = (status == "completed").then_some(100.0);
    let outs = i64::from(url.is_some());
    let rid: Option<i64> = rt.as_ref().map(|r| r.i64("route_id"));
    let n = db::ex_count(
        "UPDATE videos SET status=?, progress=?, outputs=?, error=?, ended_at=?, booked=1, cost=?, result_url=?, route_id=COALESCE(?, route_id) WHERE id=? AND booked=0",
        &[&status, &progress, &outs, &red, &now, &amount, &url, &rid, &vid],
    );
    if n == 0 {
        return;
    }
    let _ = secs_of(&body);
    if let Some(rt) = &rt {
        book_done(&v, rt, &body, status == "completed", amount, up, latency, err.map(str::to_string), outs);
    }
}
