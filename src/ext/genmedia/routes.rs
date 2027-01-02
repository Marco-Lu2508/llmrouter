//! Öffentliche Medien-API:
//! `GET /v1/media/models`, `GET /v1/media/models/{author}/{name}`,
//! `POST /v1/media/generations`, `GET …/{id}`, Liste, `POST …/{id}/cancel`,
//! `POST /v1/media/estimate`, `GET …/{id}/content/{n}` (Range), SSE-Stand,
//! Webhooks `POST /v1/media/webhooks/{driver}` (Signatur + Zeitfenster, Dedupe).
//!
//! Reihenfolge am kostenpflichtigen Eingang wie in `ext::v3::search`:
//! `authenticate_check` → Body → Rechte (`key_state` mit Modellname) →
//! `media_api::policies` → `media_api::reserve` → `admit` → Guardrails → Treiber.
//! Anbieter-URLs verlassen den Router nie (Inhalte nur über unseren Proxy).
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, Request, State};
use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::caps;
use crate::ext::genmedia::driver::driver_for;
use crate::ext::genmedia::store;
use crate::ext::genmedia::worker;
use crate::ext::genmedia::api as gapi;
use crate::proxy::handle::authenticate_check;
use crate::proxy::util::{Rq, json_response};
use crate::state::AppState;

const FMT: &str = "openai";
/// Maximaler Request-Body für Generierungen (Prompts + URLs, keine Dateiuploads).
const MAX_BODY: usize = 2_000_000;

fn err(status: u16, msg: &str) -> Response {
    crate::proxy::err(FMT, status, msg, None).into_response()
}
fn err_code(status: u16, msg: &str, code: &str) -> Response {
    crate::proxy::err(FMT, status, msg, Some(code)).into_response()
}
fn json_resp(status: u16, v: &Value) -> Response {
    json_response(status, v, &[])
}


fn model_info(m: &Row, rs: &[Row]) -> Value {
    let mut endpoints: Vec<Value> = Vec::new();
    let mut caps_pub: Vec<Value> = Vec::new();
    for r in rs {
        let mp = crate::media::pricing(r).unwrap_or_default();
        let driver_name = {
            let a = mp.get("api").and_then(Value::as_str).unwrap_or("").to_string();
            if !a.is_empty() {
                a
            } else if !r.str("pkind").is_empty() {
                r.str("pkind").to_string()
            } else {
                r.str("type").to_string()
            }
        };
        let gen_price = mp.get("gen_price").cloned().unwrap_or(Value::Null);
        let pricing: Map<String, Value> = mp
            .into_iter()
            .filter(|(k, _)| !["kind", "api", "schema", "gen_caps", "gen_price"].contains(&k.as_str()))
            .collect();
        endpoints.push(json!({
            "provider_name": r.str("pname"), "provider_tag": crate::media_api::tag_of(r),
            "driver": driver_name,
            "pricing": pricing,
            "gen_price": gen_price,
        }));
        if let Some(c) = caps::Caps::of_route(r) {
            caps_pub.push(caps::caps_public(&c));
        }
    }
    let im = m.opt_str("input_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
    json!({
        "id": m.str("slug"), "name": m.get("name").cloned().unwrap_or(Value::Null),
        "description": m.get("description").cloned().unwrap_or(Value::Null),
        "created": m.f64("created_at") as i64,
        "architecture": {"input_modalities": im.split(',').collect::<Vec<_>>(), "output_modalities": m.opt_str("output_modalities").filter(|s| !s.is_empty()).map(|s| s.split(',').filter(|x| !x.is_empty()).collect::<Vec<_>>()).unwrap_or_default()},
        "capabilities": caps_pub, "endpoints": endpoints,
    })
}

/// Nutzer wie bei der Medien-Discovery (optionaler Key; bei login_required Session).
fn opt_user(req: &Request) -> Result<Option<(Row, Row)>, Response> {
    let rq = Rq { headers: req.headers().clone(), path: req.uri().path().to_string(), query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()) };
    let raw = crate::proxy::util::raw_key(&rq);
    if !raw.is_empty() {
        return match crate::core::key::lookup_key(&raw) {
            Some((k, u)) => match crate::core::gate::gate(&k, &u, crate::core::gate::Use::Read, None, false) {
                Ok(()) => Ok(Some((k, u))),
                Err(d) => Err(err(d.status, &d.why)),
            },
            None => Err(err(401, "Ungültiger API-Key")),
        };
    }
    if db::get_setting("login_required") == "1" {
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
            return Ok(Some((Row::new(), u)));
        }
        return Err(err(401, "Anmeldung oder API-Key erforderlich"));
    }
    Ok(None)
}

/// GET /v1/media/models – alle genmedia-Modelle mit Fähigkeiten.
pub async fn list_models(req: Request) -> Response {
    let ku = match opt_user(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let (key, user) = ku.as_ref().map(|(k, u)| (Some(k.clone()), Some(u.clone()))).unwrap_or((None, None));
    let host = crate::proxy::prepare::request_host_of(req.headers());
    let permitted = user.as_ref().map(|u| crate::core::models::permitted_filter(Some(u)));
    let mut data: Vec<Value> = Vec::new();
    for m in db::q("SELECT * FROM models WHERE enabled=1 ORDER BY name", &[]) {
        if let Some(pf) = &permitted
            && !pf(m.str("slug"))
        {
            continue;
        }
        let Some(mid) = m.opt_i64("id") else { continue };
        let all = crate::core::routing::routes_for(mid, None, user.as_ref());
        let duties = crate::proxy::prepare::effective_with_host_duties(user.as_ref(), key.as_ref(), None, &host);
        let (filtered, _) = crate::proxy::prepare::geo_filter_duties(all, &duties, None);
        let rs: Vec<Row> = filtered.iter().map(crate::proxy::util::route_row).filter(|r| caps::Caps::of_route(r).is_some()).collect();
        if rs.is_empty() {
            continue;
        }
        data.push(model_info(&m, &rs));
    }
    json_resp(200, &json!({"object": "list", "data": data}))
}

/// GET /v1/media/models/{author}/{name}
pub async fn get_model(Path((author, name)): Path<(String, String)>, req: Request) -> Response {
    let ku = match opt_user(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let (key, user) = ku.as_ref().map(|(k, u)| (Some(k.clone()), Some(u.clone()))).unwrap_or((None, None));
    let host = crate::proxy::prepare::request_host_of(req.headers());
    let slug = format!("{author}/{name}");
    let Some((m, _)) = crate::core::models::resolve_model(&slug) else {
        return err(404, "Modell nicht gefunden");
    };
    let all = crate::core::routing::routes_for(m.i64("id"), None, user.as_ref());
    let duties = crate::proxy::prepare::effective_with_host_duties(user.as_ref(), key.as_ref(), None, &host);
    let (filtered, _) = crate::proxy::prepare::geo_filter_duties(all, &duties, None);
    let rs: Vec<Row> = filtered.iter().map(crate::proxy::util::route_row).filter(|r| caps::Caps::of_route(r).is_some()).collect();
    if rs.is_empty() {
        return err(404, "Modell nicht gefunden");
    }
    json_resp(200, &model_info(&m, &rs))
}

pub fn job_out(v: &Row) -> Value {
    let status = v.str("status");
    let id = v.str("id");
    let mut o = serde_json::Map::new();
    o.insert("id".into(), json!(id));
    o.insert("object".into(), json!("media.generation"));
    o.insert("model".into(), v.get("model").cloned().unwrap_or(Value::Null));
    o.insert("status".into(), json!(status));
    o.insert("mode".into(), json!(v.str("mode")));
    o.insert("created_at".into(), json!(v.f64("created_at") as i64));
    o.insert("polling_url".into(), json!(format!("/v1/media/generations/{id}")));
    o.insert("events_url".into(), json!(format!("/v1/media/generations/{id}/events")));
    if let Some(p) = v.get("progress").filter(|p| !p.is_null())
        && (status == "in_progress" || status == "queued")
    {
        o.insert("progress".into(), p.clone());
    }
    if status == "completed" {
        let outs = store::copied_outputs(id);
        let urls: Vec<Value> = if outs.is_empty() {
            // Noch nicht kopiert (Sync-Pfad): Nummern über unseren Proxy, nie Anbieter-URLs.
            let n = store::outputs_of(v).len() as i64;
            (0..n.max(1)).map(|i| json!(format!("/v1/media/generations/{id}/content/{i}"))).collect()
        } else {
            outs.iter().map(|o| json!(format!("/v1/media/generations/{id}/content/{}", o.i64("idx")))).collect()
        };
        o.insert("content_urls".into(), Value::Array(urls));
        o.insert("usage".into(), json!({"cost": v.f64("cost")}));
    }
    o.insert("cost".into(), json!(v.f64("cost")));
    o.insert("provider".into(), json!(v.str("driver")));
    if v.bool("error") {
        o.insert("error".into(), json!({"message": v.str("error")}));
    }
    Value::Object(o)
}

fn own_job(user: &Row, id: &str) -> Result<Row, Response> {
    store::own_job(user.i64("id"), id).ok_or_else(|| err(404, "Job nicht gefunden"))
}



/// POST /v1/media/generations – dünner HTTP-Adapter auf `api::start`.
pub async fn create_generation(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_check(&rq, FMT) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let raw = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return err(413, "Body zu groß"),
    };
    let body_v: Value = match serde_json::from_slice::<Value>(&raw) {
        Ok(v) if v.is_object() => v,
        _ => return err(400, "Body muss ein JSON-Objekt sein"),
    };
    let ctx = gapi::Ctx::new(st, key, user, parts.headers.clone());
    let idem = parts.headers.get("idempotency-key").and_then(|v| v.to_str().ok()).map(str::to_string);
    match gapi::start(&ctx, &body_v, idem.as_deref()).await {
        Ok(out) => json_resp(if out.created { 201 } else { 200 }, &job_out(&out.job)),
        Err((st2, msg, code)) => err_code(st2, &msg, &code),
    }
}

/// GET /v1/media/generations/{id} – Adapter auf `api::status`.
pub async fn get_generation(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let rq = Rq { headers: req.headers().clone(), path: req.uri().path().to_string(), query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()) };
    let (key, user) = match authenticate_check(&rq, FMT) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let ctx = gapi::Ctx::new(st, key, user, req.headers().clone());
    match gapi::status(&ctx, &id).await {
        Ok(v) => json_resp(200, &job_out(&v)),
        Err((st2, msg, code)) => err_code(st2, &msg, &code),
    }
}

#[derive(serde::Deserialize, Default)]
pub struct ListQ {
    pub limit: Option<String>,
    pub status: Option<String>,
}

/// GET /v1/media/generations (Liste eigener Jobs).
pub async fn list_generations(Query(q): Query<ListQ>, req: Request) -> Response {
    let rq = Rq { headers: req.headers().clone(), path: req.uri().path().to_string(), query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()) };
    let (key, user) = match authenticate_check(&rq, FMT) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let limit: i64 = match q.limit.as_deref() {
        None => 20,
        Some(s) => match s.trim().parse::<i64>() {
            Ok(n) => n.clamp(1, 100),
            Err(_) => return err(400, "limit muss eine Zahl sein"),
        },
    };
    let rows = if crate::ext::v3::ephemeral::is_ephemeral_key_row(&key) {
        Vec::new() // Sub-Keys starten keine Aufträge und sehen die des Eltern-Keys nicht
    } else if let Some(s2) = q.status.as_deref().filter(|s| !s.trim().is_empty()) {
        db::q("SELECT * FROM genmedia_jobs WHERE user_id=? AND status=? ORDER BY created_at DESC LIMIT ?", &[&user.i64("id"), &s2, &limit])
    } else {
        db::q("SELECT * FROM genmedia_jobs WHERE user_id=? ORDER BY created_at DESC LIMIT ?", &[&user.i64("id"), &limit])
    };
    json_resp(200, &json!({"object": "list", "data": rows.iter().map(job_out).collect::<Vec<_>>()}))
}

/// POST /v1/media/generations/{id}/cancel – Adapter auf `api::cancel`.
pub async fn cancel_generation(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let rq = Rq { headers: req.headers().clone(), path: req.uri().path().to_string(), query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()) };
    let (key, user) = match authenticate_check(&rq, FMT) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let ctx = gapi::Ctx::new(st, key, user, req.headers().clone());
    match gapi::cancel(&ctx, &id).await {
        Ok(v) => json_resp(200, &job_out(&v)),
        Err((st2, msg, code)) => err_code(st2, &msg, &code),
    }
}

/// POST /v1/media/estimate – Adapter auf `api::estimate`.
pub async fn estimate_generation(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_check(&rq, FMT) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    // Die Schätzung fragt teils beim Anbieter nach, zählt also wie eine Anfrage.
    let (ok, status, why) = crate::core::key_state(&key, None, true);
    if !ok {
        return err_code(status, &crate::brand::msg(&why), "rate_limited");
    }
    let raw = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return err(413, "Body zu groß"),
    };
    let body_v: Value = match serde_json::from_slice::<Value>(&raw) {
        Ok(v) if v.is_object() => v,
        _ => return err(400, "Body muss ein JSON-Objekt sein"),
    };
    let ctx = gapi::Ctx::new(st, key, user, parts.headers.clone());
    match gapi::estimate(&ctx, &body_v).await {
        Ok(v) => json_resp(200, &v),
        Err((st2, msg, code)) => err_code(st2, &msg, &code),
    }
}


fn parse_range(h: &str, len: i64) -> Option<(i64, i64)> {
    let s = h.trim().strip_prefix("bytes=")?;
    let s = s.split(',').next().unwrap_or(s);
    let (ss, ee) = s.split_once('-')?;
    if ss.is_empty() {
        let suffix: i64 = ee.trim().parse().ok()?;
        if suffix <= 0 || len <= 0 {
            return None;
        }
        return Some(((len - suffix).max(0), len - 1));
    }
    let start: i64 = ss.trim().parse().ok()?;
    if start < 0 || start >= len {
        return None;
    }
    let end: i64 = if ee.trim().is_empty() { len - 1 } else { ee.trim().parse().ok()? };
    Some((start, end.min(len - 1)))
}

/// Datei als Byte-Stream (ohne tokio-util-Abhängigkeit): liest in Blöcken.
fn file_stream<R>(mut f: R) -> futures::stream::BoxStream<'static, Result<Bytes, std::io::Error>>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
        let s = async_stream::stream! {
        use tokio::io::AsyncReadExt as _;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match f.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let chunk: Vec<u8> = buf[..n].to_vec();
                    yield Ok(Bytes::from(chunk));
                }
                Err(e) => {
                    yield Err(e);
                    break;
                }
            }
        }
    };
    futures::StreamExt::boxed(s)
}

/// Erlaubte Inline-Typen (feste Liste, ohne SVG/HTML) — alles andere als attachment.
fn inline_ct(ct: &str) -> Option<&'static str> {
    let base = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match base.as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        "video/mp4" => Some("video/mp4"),
        "video/webm" => Some("video/webm"),
        "video/quicktime" => Some("video/quicktime"),
        "video/ogg" => Some("video/ogg"),
        "video/x-matroska" => Some("video/x-matroska"),
        "video/mpeg" => Some("video/mpeg"),
        "audio/mpeg" => Some("audio/mpeg"),
        "audio/mp4" => Some("audio/mp4"),
        "audio/ogg" => Some("audio/ogg"),
        "audio/wav" | "audio/x-wav" => Some("audio/wav"),
        "audio/flac" => Some("audio/flac"),
        "audio/aac" => Some("audio/aac"),
        "application/pdf" => Some("application/pdf"),
        // 3D-Dateitypen (Meshy/Tripo/Rodin/Comfy-Ausgaben): als Download ausgeliefert,
        // nie inline (kein Browser-Rendering, Content-Disposition greift unten via Dateiname).
        "model/gltf-binary" => Some("model/gltf-binary"),
        "model/gltf+json" => Some("model/gltf+json"),
        "model/vnd.usdz+zip" => Some("model/vnd.usdz+zip"),
        "model/vnd.globalmediaproxy.fbx" => Some("model/vnd.globalmediaproxy.fbx"),
        "model/obj" => Some("model/obj"),
        "model/stl" => Some("model/stl"),
        "model/3mf" => Some("model/3mf"),
        _ => None,
    }
}

/// Inhaltstyp-Sniff aus den ersten Bytes (der Anbieter-Content-Type allein genügt nie).
fn sniff_ct(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if head.len() >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF {
        return Some("image/jpeg");
    }
    if head.starts_with(b"GIF8") {
        return Some("image/gif");
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let brand = &head[8..12];
        if brand.starts_with(b"mp4") || brand.starts_with(b"isom") || brand.starts_with(b"avc1") {
            return Some("video/mp4");
        }
        if brand.eq_ignore_ascii_case(b"qt  ") {
            return Some("video/quicktime");
        }
    }
    if head.starts_with(b"OggS") {
        return Some("video/ogg");
    }
    if head.starts_with(b"ID3") || (head.len() > 1 && head[0] == 0xFF && head[1] & 0xE0 == 0xE0) {
        return Some("audio/mpeg");
    }
    if head.starts_with(b"RIFF") && head.len() >= 12 && &head[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if head.starts_with(b"fLaC") {
        return Some("audio/flac");
    }
    if head.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }
    None
}

/// GET /v1/media/generations/{id}/content/{n} – kopierte Datei streamen (Range),
/// nur feste Inline-Liste, immer CSP-Sandbox. Signierte Eingabe-URLs (F13) ohne
/// Key sind ebenfalls erlaubt (exp/sig).
pub async fn generation_content(Path((id, n)): Path<(String, i64)>, req: Request) -> Response {
    let rq = Rq { headers: req.headers().clone(), path: req.uri().path().to_string(), query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()) };
    // Signierter Fremdzugriff (für Anbieter als Eingabe) oder eigener Key.
    let signed_ok = {
        let exp: i64 = rq.qp("exp").and_then(|s| s.parse().ok()).unwrap_or(0);
        let sig = rq.qp("sig").unwrap_or("");
        exp > 0 && !sig.is_empty() && gapi::verify_signed_content(&id, n, exp, sig)
    };
    let user = if signed_ok {
        match store::job_by_id(&id) {
            Some(j) => db::q1("SELECT * FROM users WHERE id=?", &[&j.i64("user_id")]).unwrap_or_default(),
            None => return err(404, "Job nicht gefunden"),
        }
    } else {
        match authenticate_check(&rq, FMT) {
            Ok((k, _)) if crate::ext::v3::ephemeral::is_ephemeral_key_row(&k) => return err(404, "Job nicht gefunden"),
            Ok(a) => a.1,
            Err(e) => return e.into_response(),
        }
    };
    let v = match store::own_job(user.i64("id"), &id) {
        Some(v) => v,
        None => return err(404, "Job nicht gefunden"),
    };
    if v.str("status") != "completed" {
        return err(409, &format!("Job ist noch nicht fertig (Status: {})", v.str("status")));
    }
    let outs = store::copied_outputs(&id);
    let Some(o) = outs.iter().find(|x| x.i64("idx") == n) else {
        return err(410, "Datei ist nicht mehr verfügbar (Aufbewahrung abgelaufen oder noch nicht kopiert)");
    };
    serve_file(o.str("file_path"), o.str("content_type"), o.str("file_name"), rq.header("range")).await
}

/// Eigene Mediendatei streamen (auch in Teilen): Typ aus dem Inhalt, feste Inline-Liste, CSP-Sandbox.
pub async fn serve_file(path: &str, declared: &str, file_name: &str, range: &str) -> Response {
    let Ok(mut file) = tokio::fs::File::open(path).await else {
        return err(410, "Datei ist nicht mehr verfügbar");
    };
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let len = file.metadata().await.map(|m| m.len() as i64).unwrap_or(0);
    // Typ aus Inhalt (erste 512 Byte) + gespeicherter Angabe: Sniff gewinnt.
    let mut head = vec![0u8; 512];
    let hn = file.read(&mut head).await.unwrap_or(0);
    head.truncate(hn);
    let _ = file.seek(std::io::SeekFrom::Start(0)).await;
    let sniffed = sniff_ct(&head);
    let declared = declared.to_string();
    // 3D-Dateien immer als Download (attachment) – Typ bleibt korrekt erhalten.
    let is_3d = declared.to_ascii_lowercase().starts_with("model/") || sniffed.is_some_and(|c| c.starts_with("model/"));
    let (ctype, disposition) = match sniffed {
        Some(ct) if !is_3d => (ct.to_string(), "inline"),
        Some(ct) => (ct.to_string(), "attachment"),
        None => match inline_ct(&declared) {
            Some(ct) if is_3d => (ct.to_string(), "attachment"),
            Some(ct) => (ct.to_string(), "inline"),
            None => ("application/octet-stream".to_string(), "attachment"),
        },
    };
    let fname = file_name;
    let mut b = Response::builder()
        .header(header::CONTENT_TYPE, &ctype)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("content-security-policy", "default-src 'none'; sandbox");
    if !fname.is_empty() {
        let safe: String = fname.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')).collect();
        if !safe.is_empty() {
            b = b.header(header::CONTENT_DISPOSITION, format!("{disposition}; filename=\"{safe}\""));
        }
    }
    b = b.header(header::ACCEPT_RANGES, "bytes");
    if let Some((s, e)) = parse_range(range, len) {
        if s > e || s >= len {
            return err(416, "Range außerhalb der Datei");
        }
        if file.seek(std::io::SeekFrom::Start(s as u64)).await.is_err() {
            return err(416, "Range außerhalb der Datei");
        }
        let want = (e - s + 1) as u64;
        let limited = file.take(want);
        use tokio::io::AsyncReadExt as _ARE;
        let stream = file_stream(limited);
        return b
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, format!("bytes {s}-{e}/{len}"))
            .header(header::CONTENT_LENGTH, (e - s + 1).to_string())
            .body(Body::from_stream(stream))
            .unwrap_or_default();
    }
    let _ = file.seek(std::io::SeekFrom::Start(0)).await;
    let stream = file_stream(file);
    b.status(StatusCode::OK).header(header::CONTENT_LENGTH, len.to_string()).body(Body::from_stream(stream)).unwrap_or_default()
}

/// Offene Ereignis-Ströme je Nutzer.
static STREAMS: crate::core::slots::Slots = crate::core::slots::Slots::new(64);

/// GET /v1/media/generations/{id}/events – SSE mit dem aktuellen Stand, dann Updates
/// bis zum Endzustand (mit Heartbeat). Auth wie bei den übrigen Job-Routen.
pub async fn generation_events(State(_st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let rq = Rq { headers: req.headers().clone(), path: req.uri().path().to_string(), query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()) };
    let (_key, user) = match authenticate_check(&rq, FMT) {
        Ok((k, _)) if crate::ext::v3::ephemeral::is_ephemeral_key_row(&k) => return err(404, "Job nicht gefunden"),
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let v = match own_job(&user, &id) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let first = job_out(&v);
    let uid = user.i64("id");
    let id2 = id.clone();
    let headers_c = rq.headers.clone();
    let ip = crate::ext::security_ext::current_ip();
    let Some(slot) = STREAMS.take(uid) else {
        return err(429, "Zu viele offene Verbindungen");
    };
    let stream = async_stream::stream! {
        let _slot = slot;
        let mut last_status = v.str("status").to_string();
        let mut last_prog = v.f64("progress").to_string();
        let mut last_auth = std::time::Instant::now();
        yield Ok::<_, std::convert::Infallible>(format!("event: status\ndata: {}\n\n", serde_json::to_string(&first).unwrap_or_default()));
        let mut since = std::time::Instant::now();
        let mut ticks = 0u32;
        loop {
            if matches!(last_status.as_str(), "completed" | "failed" | "blocked" | "canceled" | "expired") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            ticks += 1;
            // Regelmäßig neu berechtigen: Key gesperrt/abgelaufen/Ephemeral-Fenster vorbei
            // → Stream beenden statt ewig einen fremden Job zu zeigen (Fix Punkt 14).
            if last_auth.elapsed() >= std::time::Duration::from_secs(60) {
                last_auth = std::time::Instant::now();
                let rq_now = Rq { headers: headers_c.clone(), path: format!("/v1/media/generations/{id2}"), query: Vec::new() };
                if crate::ext::security_ext::with_ip(ip.as_deref(), || authenticate_check(&rq_now, FMT).is_err()) {
                    break;
                }
            }
            let Some(cur) = store::own_job(uid, &id2) else { break };
            let st_now = cur.str("status").to_string();
            let prog = cur.f64("progress").to_string();
            if st_now != last_status || prog != last_prog {
                last_status = st_now;
                last_prog = prog;
                yield Ok(format!("event: status\ndata: {}\n\n", serde_json::to_string(&job_out(&cur)).unwrap_or_default()));
            } else if since.elapsed() >= std::time::Duration::from_secs(15) {
                since = std::time::Instant::now();
                yield Ok(": heartbeat\n\n".to_string());
            }
            if ticks > 900 {
                break;
            }
        }
    };
    let mut r = Response::new(Body::from_stream(stream));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    r
}

/// POST /v1/media/webhooks/{driver} – Signatur prüfen, Dedupe, Update anwenden.
pub async fn webhook_handler(Path(driver_id): Path<String>, req: Request) -> Response {
    let driver_id_lc = driver_id.to_ascii_lowercase();
    let Some(driver) = driver_for(&driver_id_lc) else {
        return err(404, "Unbekannter Treiber");
    };
    // Gezählt werden nur abgelehnte Meldungen: Anbieter schicken viele echte von wenigen Adressen.
    let (parts, body) = req.into_parts();
    let ip = crate::ui::client_ip(&crate::ui::ReqInfo::from_parts(&parts));
    let bucket = format!("mwh:{}", crate::ui::session::rate_key_ip(&ip));
    if crate::ui::throttled(&bucket, 30, 60.0) {
        return err(429, "Zu viele ungültige Webhooks – kurz warten");
    }
    // Eine Antwort für alles, was nicht echt ist. Sonst verriete sie, welche Auftrags-IDs es gibt.
    let refuse = |why: &str| {
        crate::ui::hit(&bucket);
        tracing::warn!("Medien-Webhook {driver_id_lc} abgelehnt: {why}");
        err(401, "Ungültige Webhook-Signatur")
    };
    let headers = parts.headers;
    let raw = match axum::body::to_bytes(body, 2_000_000).await {
        Ok(b) => b,
        Err(_) => return err(413, "Body zu groß"),
    };
    // Route des Jobs bestimmen: über die Upstream-ID aus dem (noch ungeprüften) Body
    // nur zur Schlüssel-Auswahl – die Signaturprüfung entscheidet über die Annahme.
    let peek: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    // Tripo-Webhooks tragen die Task-ID unter data.task_id (dokumentiert);
    // dort steht sie vor der Ereignis-ID im Feld id, die der Peek sonst nähme.
    let up_peek = peek
        .pointer("/data/task_id")
        .or_else(|| peek.get("request_id"))
        .or_else(|| peek.get("id"))
        .or_else(|| peek.get("task_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let job = if up_peek.is_empty() { None } else { store::job_by_upstream(&driver_id_lc, &up_peek) };
    let Some(route) = job.as_ref().map(worker::route_of) else {
        return refuse("unbekannte Auftrags-ID");
    };
    let parsed = if driver_id_lc == "fal" {
        match crate::ext::genmedia::drivers::fal::verify_fal_webhook(&route, &headers, &raw).await {
            Ok(p) => p,
            Err(e) => return refuse(&e.message),
        }
    } else {
        match driver.parse_webhook(&route, &headers, &raw) {
            Ok(p) => p,
            Err(e) => return refuse(&e.message),
        }
    };
    // Zur Upstream-ID des Webhooks muss der Job passen (sonst fremd/falsch).
    if parsed.upstream_id != up_peek && !up_peek.is_empty() {
        return err(400, "Webhook-Auftrag passt nicht zum Job");
    }
    let job = match job {
        Some(j) => j,
        None => match store::job_by_upstream(&driver_id_lc, &parsed.upstream_id) {
            Some(j) => j,
            None => return err(404, "Unbekannte Auftrags-ID"),
        },
    };
    let jid = job.str("id").to_string();
    if db::q1("SELECT 1 FROM genmedia_webhook_events WHERE event_id=?", &[&parsed.event_id]).is_some() {
        return json_resp(200, &json!({"ok": true, "duplicate": true}));
    }
    // Erst verarbeiten, DANN als verarbeitet merken (Fix Punkt 11): schlägt das
    // Anwenden fehl, darf eine Wiederholung nicht als Dublette verkommen.
    // Kosten aus Webhooks sind nicht final -> from_webhook (Start-Schätzung statt Webhook-Kosten).
    if !worker::apply_update_mode(&job, parsed.update, true).await {
        return err(500, "Webhook konnte nicht angewendet werden");
    }
    store::claim_webhook_event(&parsed.event_id, &driver_id_lc, Some(&jid));
    json_resp(200, &json!({"ok": true}))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/media/models", get(list_models))
        .route("/v1/media/models/{author}/{name}", get(get_model))
        .route("/v1/media/generations", post(create_generation).get(list_generations))
        .route("/v1/media/generations/{id}", get(get_generation))
        .route("/v1/media/generations/{id}/cancel", post(cancel_generation))
        .route("/v1/media/generations/{id}/events", get(generation_events))
        .route("/v1/media/generations/{id}/content/{n}", get(generation_content))
        .route("/v1/media/estimate", post(estimate_generation))
        .route("/v1/media/webhooks/{driver}", post(webhook_handler))
}


