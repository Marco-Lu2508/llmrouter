//! GET-Routen der Video-API: Liste, Modelle (Discovery), Job-Status, Inhalt (gestreamt über unseren Proxy).
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::response::Response;
use serde_json::{Value, json};

use super::poll::poll;
use super::{FINAL, job_out, route_by_id};
use crate::core::Route;
use crate::db::{self, Row, RowExt};
use crate::media_api::discovery::{media_models_host, model_info};
use crate::media_api::*;
use crate::media;
use crate::net::public;
use crate::state::AppState;
use crate::media_direct as md;
use crate::proxy::util::{Rq, raw_key};

#[derive(serde::Deserialize, Default)]
pub struct ListQ {
    pub limit: Option<String>,
}

#[derive(serde::Deserialize, Default)]
pub struct ContentQ {
    pub index: Option<String>,
}

/// Eigener Job (Ownership bei jedem Zugriff).
fn own(auth: &Auth, vid: &str) -> Result<Row, Response> {
    let user = &auth.1;
    db::q1("SELECT * FROM videos WHERE id=? AND user_id=?", &[&vid, &user.i64("id")]).ok_or_else(|| err(404, "Video-Job nicht gefunden"))
}

pub async fn list_videos(Query(q): Query<ListQ>, req: Request) -> Response {
    let (_key, user) = match authed(&rq_of(&req)) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let limit = match q.limit.as_deref() {
        None => 20,
        Some(s) => match s.trim().parse::<i64>() {
            Ok(n) => n,
            Err(_) => return int_err("limit"),
        },
    };
    let rows = db::q("SELECT * FROM videos WHERE user_id=? ORDER BY created_at DESC LIMIT ?", &[&user.i64("id"), &limit.clamp(1, 100)]);
    json_resp(200, &json!({"object": "list", "data": rows.iter().map(|v| job_out(v, None)).collect::<Vec<_>>()}))
}

/// FastAPI-422 bei kaputtem Integer-Query-Parameter.
fn int_err(name: &str) -> Response {
    json_resp(
        422,
        &json!({"detail": [{"type": "int_parsing", "loc": ["query", name], "msg": "Input should be a valid integer, unable to parse string as an integer"}]}),
    )
}

pub async fn video_models(req: Request) -> Response {
    let rq = rq_of(&req);
    let raw = raw_key(&rq);
    let user: Option<Row> = if !raw.is_empty() {
        match crate::core::key::lookup_key(&raw) {
            Some((k, u)) => match crate::core::gate::gate(&k, &u, crate::core::gate::Use::Read, None, false) {
                Ok(()) => Some(u),
                Err(d) => return err(d.status, &d.why),
            },
            None => return err(401, "Ungültiger API-Key"),
        }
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
        match crate::ui::current(&info) {
            Some((u, _)) => Some(u),
            None => return err(401, "Anmeldung oder API-Key erforderlich"),
        }
    } else {
        None
    };
    // M2: Discovery mit Host-Filter (Stufe 2) wie bei Bildern.
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let mut out = Vec::new();
    for (m, rs) in media_models_host("video", user.as_ref(), &host) {
        let mp = media::pricing(&rs[0]).unwrap_or_default();
        let mut info = model_info(&m, &rs, "video");
        if let Some(o) = info.as_object_mut() {
            let g = |k: &str| mp.get(k).cloned().unwrap_or(Value::Null);
            o.insert("supported_durations".into(), g("durations"));
            o.insert("supported_resolutions".into(), g("resolutions"));
            o.insert("supported_aspect_ratios".into(), g("aspect_ratios"));
            o.insert("supported_sizes".into(), g("sizes"));
            o.insert("supported_frame_images".into(), g("frame_images"));
            o.insert("generate_audio".into(), g("audio"));
            o.insert("seed".into(), g("seed"));
            let skus: serde_json::Map<String, Value> = mp
                .get("skus")
                .and_then(Value::as_object)
                .map(|s| s.iter().map(|(k, v)| (k.clone(), v.get("price").cloned().unwrap_or(Value::Null))).collect())
                .unwrap_or_default();
            o.insert("pricing_skus".into(), Value::Object(skus));
        }
        out.push(info);
    }
    json_resp(200, &json!({"data": out}))
}

pub async fn get_video_h(State(st): State<AppState>, Path(vid): Path<String>, req: Request) -> Response {
    match authed(&rq_of(&req)) {
        Ok(a) => get_video(st, rq_of(&req), a, vid).await,
        Err(e) => e,
    }
}

/// Auch vom Playground (pages) aufgerufen.
pub async fn get_video(st: AppState, _rq: Rq, auth: Auth, vid: String) -> Response {
    let st = &st;
    let v = match own(&auth, &vid) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (mut v, mut up) = (v, None);
    let checked = v.opt_f64("checked_at").filter(|c| *c != 0.0);
    if !FINAL.contains(&v.str("status")) && checked.is_none_or(|c| db::now() - c >= 5.0) {
        (v, up) = poll(st, v).await;
    }
    json_resp(200, &job_out(&v, up.as_ref()))
}

pub async fn video_content_h(State(st): State<AppState>, Path(vid): Path<String>, Query(q): Query<ContentQ>, req: Request) -> Response {
    let rq = rq_of(&req);
    let auth = match authed(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let index = match q.index.as_deref() {
        None => 0,
        Some(s) => match s.trim().parse::<i64>() {
            Ok(n) => n,
            Err(_) => return int_err("index"),
        },
    };
    video_content(st, rq, auth, vid, index).await
}

/// Host der Provider-API für eine Ergebnis-URL (DeepInfra: `di_api()`, sonst die Base-URL der Route).
pub fn provider_host(route: &Row, di: bool) -> Option<String> {
    if di {
        public::host_of(&md::di_api())
    } else {
        public::host_of(route.str("base_url"))
    }
}

/// Exakter Host-Vergleich (kein String-Präfix): `https://api.deepinfra.com.evil.example` ist fremd.
pub fn same_provider_host(url: &url::Url, expected: Option<&str>) -> bool {
    match (url.host_str(), expected) {
        (Some(h), Some(e)) => h.eq_ignore_ascii_case(e.trim_end_matches('.')),
        _ => false,
    }
}

/// Auch vom Playground (pages) aufgerufen.
pub async fn video_content(st: AppState, _rq: Rq, auth: Auth, vid: String, index: i64) -> Response {
    let st = &st;
    let vid = vid.as_str();
    let v = match own(&auth, vid) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if v.str("status") != "completed" {
        return err(409, &format!("Video ist noch nicht fertig (Status: {})", v.str("status")));
    }
    let Some(route) = route_by_id(v.i64("route_id")) else { return err(410, "Provider nicht mehr verfügbar") };
    let hdrs = crate::proxy::credentials::fixed_headers(&Route::from_row(&route), None).await;
    if v.str("upstream_id").starts_with("di-") || v.str("upstream_id").starts_with("ds-") {
        // Ergebnis-URL aus der Provider-Antwort: nur über den öffentlichen Client (DNS-Guard,
        // Redirect-Prüfung), Provider-Header NUR bei exakt gleichem Host (R2-3).
        let di = v.str("upstream_id").starts_with("di-");
        let url_str = v.str("result_url").to_string();
        let Ok(parsed) = url::Url::parse(&url_str) else {
            return err(410, "Video beim Provider nicht mehr abrufbar");
        };
        if public::check_url(&parsed).is_err() {
            return err(410, "Video beim Provider nicht mehr abrufbar");
        }
        let expected = provider_host(&route, di);
        let send_hdrs: Vec<(String, String)> = if same_provider_host(&parsed, expected.as_deref()) { hdrs } else { Vec::new() };
        let Some(up) = public::get_checked(public::Source::Foreign, &parsed, &send_hdrs).await else {
            return err(502, "Video beim Provider nicht abrufbar");
        };
        return stream_video(up, vid);
    }
    let up_id = v.str("upstream_id");
    if !crate::oai_store::common::valid_upstream_id(up_id) {
        return err(502, "Ungültige Upstream-Video-ID");
    }
    let url = format!("{}/videos/{}/content?index={}", route.str("base_url").trim_end_matches('/'), up_id, index.max(0));
    let mut rb = st.client.get(url).timeout(std::time::Duration::from_secs(600));
    for (k2, val) in hdrs {
        rb = rb.header(k2, val);
    }
    let Ok(up) = rb.send().await else { return err(502, "Video beim Provider nicht abrufbar") };
    stream_video(up, vid)
}

/// Provider-Antwort streamend an den Nutzer durchreichen (Größenlimit 2 GB, streamend abbrechend).
fn stream_video(up: reqwest::Response, vid: &str) -> Response {
    use futures::StreamExt;
    let status = up.status().as_u16();
    if status >= 400 {
        return err(if status >= 500 { 502 } else { status }, "Video beim Provider nicht abrufbar");
    }
    let raw_ct = up.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_ascii_lowercase();
    let media_ct = raw_ct.split(';').next().unwrap_or("").trim();
    let (ctype, disp_kind) = if matches!(
        media_ct,
        "video/mp4" | "video/webm" | "video/quicktime" | "video/ogg" | "video/x-matroska" | "video/mpeg" | "video/3gpp"
    ) {
        (media_ct.to_string(), "inline")
    } else if raw_ct.is_empty() {
        ("video/mp4".to_string(), "inline")
    } else {
        ("application/octet-stream".to_string(), "attachment")
    };
    let safe_vid: String = vid.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    let fname = if safe_vid.is_empty() { "video" } else { &safe_vid };
    let clen = up.headers().get("content-length").and_then(|v| v.to_str().ok()).map(str::to_string);
    const VIDEO_LIMIT: usize = 2_000_000_000;
    if let Some(l) = &clen
        && l.trim().parse::<u64>().is_ok_and(|n| n > VIDEO_LIMIT as u64)
    {
        return err(502, "Video-Download überschreitet das Größenlimit");
    }
    let mut total = 0usize;
    let capped = futures::stream::unfold(up.bytes_stream(), move |mut s| async move {
        match s.next().await {
            Some(Ok(chunk)) => {
                total += chunk.len();
                if total > VIDEO_LIMIT {
                    None
                } else {
                    Some((Ok(chunk), s))
                }
            }
            other => other.map(|x| (x, s)),
        }
    });
    let mut b = Response::builder()
        .status(200)
        .header("content-type", ctype)
        .header("x-content-type-options", "nosniff")
        .header("content-disposition", format!("{disp_kind}; filename=\"{fname}.mp4\""));
    if let Some(l) = clen {
        b = b.header("content-length", l);
    }
    b.body(Body::from_stream(capped)).unwrap_or_default()
}

#[cfg(test)]
mod unit {
    use super::same_provider_host;

    #[test]
    fn exact_host_only() {
        let u = |s: &str| url::Url::parse(s).unwrap();
        assert!(same_provider_host(&u("https://api.deepinfra.com/v1/x"), Some("api.deepinfra.com")));
        assert!(same_provider_host(&u("https://API.DeepInfra.COM/v1/x"), Some("api.deepinfra.com")));
        assert!(!same_provider_host(&u("https://api.deepinfra.com.evil.example/v1"), Some("api.deepinfra.com")));
        assert!(!same_provider_host(&u("https://evil.example/api.deepinfra.com"), Some("api.deepinfra.com")));
        assert!(!same_provider_host(&u("https://api.deepinfra.com/v1"), None));
    }
}
