//! Vertragszusätze: Referenz-Auflösung (`ref`), Medien-Wege unter der Sitzung,
//! Modelle/Konnektoren/Skills für die Oberfläche, Einstellungen des Nutzers.
//! Eingaben überall als `ref`: `att_…`, `asset_…`, `gen_…/content/n` oder https.
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header;
use axum::response::Response;
use base64::Engine as _;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::ReqInfo;

use super::attachments;
use super::auth::{self, err, json_resp, no_store};
use super::library;
use super::runs;

/// Eingabe-Verweis prüfen und für `genmedia` auflösen: `att_…`, `asset_…`, `gen_…/content/n`, https.
/// None = fremd, gelöscht oder ungültig.
pub fn resolve_ref_for_input(uid: i64, rf: &str) -> Option<String> {
    let t = rf.trim();
    if t.starts_with("att_") {
        let att = attachments::own_attachment(uid, t)?;
        return Some(format!("data:{};base64,{}", att.str("mime"), attachments::content_b64(&att)?));
    }
    if t.starts_with("asset_") {
        let a = library::own_asset(uid, t)?;
        if let (Some(j), Some(idx)) = (a.opt_str("job_id"), a.opt_i64("output_idx")) {
            return resolve_ref_for_input(uid, &format!("{j}/content/{idx}"));
        }
        let bytes = std::fs::read(library::asset_path(&a)?).ok()?;
        return Some(format!("data:{};base64,{}", a.str("content_type"), base64::engine::general_purpose::STANDARD.encode(bytes)));
    }
    if t.starts_with("gen_") {
        let (job, n) = t.split_once("/content/")?;
        gen_output(uid, job, n.parse().ok()?)?;
        return Some(t.to_string());
    }
    t.starts_with("https://").then(|| t.to_string())
}

/// Verweis als Bild für ein Chat-Modell: Das Modell kann unsere Adressen nicht laden, also als `data:`-URL.
pub fn image_for_chat(uid: i64, rf: &str) -> Option<String> {
    let u = resolve_ref_for_input(uid, rf)?;
    let Some((job, n)) = u.split_once("/content/").filter(|_| u.starts_with("gen_")) else {
        return (u.starts_with("data:image/") || u.starts_with("https://")).then_some(u);
    };
    let o = gen_output(uid, job, n.parse().ok()?)?;
    let bytes = std::fs::read(o.str("file_path")).ok()?;
    let ct = attachments::sniff(&bytes);
    (ct.starts_with("image/") && bytes.len() <= attachments::MAX_BYTES).then(|| format!("data:{ct};base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes)))
}

/// Kopierte Ausgabe eines eigenen Auftrags.
fn gen_output(uid: i64, job: &str, n: i64) -> Option<Row> {
    crate::ext::genmedia::store::own_job(uid, job)?;
    crate::ext::genmedia::store::copied_outputs(job).into_iter().find(|o| o.i64("idx") == n)
}

/// `ref` für eine Eingabe aus einem Body-Feld lesen (verschiedene Formen toleriert).
pub fn ref_of(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    v.get("ref")
        .or_else(|| v.get("url"))
        .or_else(|| v.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

/// Eingaben eines Medien-Bodys über `ref` auflösen (Besitzprüfung), Fremdes → Fehler.
pub fn resolve_inputs(uid: i64, body: &mut Value) -> Result<(), (u16, String)> {
    let Some(inputs) = body.get("inputs").and_then(Value::as_array).cloned() else {
        // Einzelne Felder start_ref/end_ref/image_url als Eingabe verstehen.
        let mut out: Vec<Value> = Vec::new();
        if let Some(o) = body.as_object_mut() {
            for (k, role) in [("start_ref", "start_frame"), ("end_ref", "end_frame"), ("image_url", "reference")] {
                if let Some(rf) = o.get(k).and_then(Value::as_str).map(str::to_string) {
                    match resolve_ref_for_input(uid, &rf) {
                        Some(u) => out.push(json!({"role": role, "url": u})),
                        None => return Err((404, format!("Verweis '{k}' nicht gefunden oder fremd"))),
                    }
                }
            }
            o.remove("start_ref");
            o.remove("end_ref");
        }
        if !out.is_empty() {
            body["inputs"] = Value::Array(out);
        }
        return Ok(());
    };
    let mut out: Vec<Value> = Vec::new();
    for it in &inputs {
        let Some(rf) = ref_of(it) else { continue };
        match resolve_ref_for_input(uid, &rf) {
            Some(u) => {
                let role = it.get("role").and_then(Value::as_str).unwrap_or("reference").to_string();
                out.push(json!({"role": role, "url": u}));
            }
            None => return Err((404, "Eingabe-Verweis nicht gefunden oder fremd".into())),
        }
    }
    body["inputs"] = Value::Array(out);
    Ok(())
}

// --- Modelle ------------------------------------------------------------------

/// GET /api/studio/models – Vertrag: chat- und media-Listen getrennt.
pub async fn models_handler(req: ReqInfo) -> Response {
    let (_key, user) = match auth::pg_auth(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let cat = crate::pages::cache::catalog_for_host(Some(&user), &host);
    let chat_rows = crate::pages::chat::chat_models(&cat, &user);
    let chat: Vec<Value> = chat_rows
        .iter()
        .map(|c| {
            let slug = c["slug"].as_str().unwrap_or("").to_string();
            let files = crate::ext::studio::cost::model_accepts_files(&slug);
            json!({
                "slug": slug, "name": c["name"], "author": c["author"],
                "price_in": c["pin"], "price_out": c["pout"], "context": c["ctx"],
                "tools": c["tools"], "vision": c["img"], "files": files, "reasoning": c["rl"],
            })
        })
        .collect();
    let mut media: Vec<Value> = Vec::new();
    for kind in ["image", "video", "audio", "3d", "speech", "transcription"] {
        for (m, rs) in crate::pages::chat::media_models_host(kind, Some(&user), &host) {
            let (price, unit) = crate::pages::chat::min_head(&rs);
            let slug = m.str("slug").to_string();
            let caps_json: Value = rs
                .first()
                .and_then(|r0| {
                    let row = crate::pages::route_row(r0);
                    crate::ext::genmedia::caps::Caps::of_route(&row).map(|c| crate::ext::genmedia::caps::caps_public(&c))
                })
                .unwrap_or(Value::Null);
            media.push(json!({
                "slug": slug, "name": m.str("name"), "author": m.str("author"),
                "kind": kind, "price": price, "unit": unit, "caps": caps_json,
            }));
        }
    }
    no_store(json_resp(200, &json!({"chat": chat, "media": media})))
}

// --- Konnektoren ---------------------------------------------------------------

/// GET /api/studio/connectors – sichtbare Server mit Zustand und Werkzeugen.
pub async fn connectors_handler(State(st): State<AppState>, req: ReqInfo) -> Response {
    let (key, user) = match auth::pg_auth(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mctx = runs::RunCtx::new(st, key, user, req.headers.clone()).mcpx_ctx(None);
    let bundle = crate::ext::mcpx::aggregate::bundle(&mctx).await;
    let mut data: Vec<Value> = crate::ext::mcpx::catalog::visible_servers(&mctx.key, &mctx.user)
        .iter()
        .map(|s| {
            let name = s.str("name");
            let note = bundle.notes.iter().find_map(|n| n.strip_prefix(name).and_then(|n| n.strip_prefix(": ")));
            let state = match note {
                Some(n) if n.starts_with("Anmeldung nötig") => "needs_login",
                Some(_) => "error",
                None => "ready",
            };
            json!({
                "name": name, "label": if s.str("label").is_empty() { name } else { s.str("label") }, "builtin": false, "state": state,
                "message": note.filter(|_| state == "error"),
                "login_url": (state == "needs_login").then_some("/settings/connections"),
                "tools": bundle.tools.iter().filter(|t| t.srv_id == s.i64("id")).map(|t| tool_row(&t.def, Some(s))).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut local: Vec<Value> = bundle
        .local
        .iter()
        .map(|s| {
            let label = match s.alias() {
                "router" => "LLM Router",
                "admin" => "Administration",
                a => a,
            };
            json!({"name": s.alias(), "label": label, "builtin": true, "state": "ready", "login_url": Value::Null, "tools": s.tools().iter().map(|d| tool_row(d, None)).collect::<Vec<_>>()})
        })
        .collect();
    local.append(&mut data);
    no_store(json_resp(200, &json!({"data": local})))
}

/// Ein Werkzeug in der Liste. `srv` = angebundener Server (mit Preis- und Freigaberegeln), sonst eingebaut.
fn tool_row(d: &Value, srv: Option<&Row>) -> Value {
    let raw = d.get("name").and_then(Value::as_str).unwrap_or("");
    let hint = |k: &str| d.pointer(&format!("/annotations/{k}")).and_then(Value::as_bool).unwrap_or(false);
    let approval = match srv {
        Some(s) => crate::ext::mcpx::rules::asks(s, raw, d),
        None => hint("destructiveHint"),
    };
    json!({
        "name": raw, "title": d.get("title").or_else(|| d.pointer("/annotations/title")).and_then(Value::as_str).unwrap_or(raw),
        "description": d.get("description").and_then(Value::as_str).unwrap_or(""),
        "read_only": hint("readOnlyHint"), "needs_approval": approval,
        "price_usd": srv.and_then(|s| crate::ext::mcpx::billing::price_for(s, raw)).map(|p| p.reserve_usd()),
    })
}

// --- Skills ---------------------------------------------------------------------

/// GET /api/studio/skills – sichtbare Skills in Vertragsform.
pub async fn skills_handler(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let rows = crate::ext::skills::registry::list_for(&user);
    let data: Vec<Value> = rows
        .iter()
        .map(|r| {
            let vars: Vec<Value> = r["variables"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|v| {
                    json!({
                        "name": v.get("name").cloned().unwrap_or(Value::Null),
                        "description": v.get("description").cloned().unwrap_or(Value::Null),
                        "required": v.get("required").and_then(Value::as_bool).unwrap_or(false),
                        "default": v.get("default").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect();
            json!({
                "slug": r["slug"], "name": r["name"], "description": r["description"],
                "visibility": r["visibility"], "variables": vars,
            })
        })
        .collect();
    no_store(json_resp(200, &json!({"data": data})))
}

// --- Einstellungen (Nutzer) ------------------------------------------------------

/// GET /api/studio/settings – Vertrag der Oberfläche.
pub async fn settings_handler(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let first_model = |kind: &str| -> Option<String> {
        let host = crate::proxy::prepare::request_host_of(&req.headers);
        crate::pages::chat::media_models_host(kind, Some(&user), &host)
            .first()
            .map(|(m, _)| m.str("slug").to_string())
    };
    no_store(json_resp(200, &json!({
        "sync": {"global": super::syncdata::global_allowed(), "on": super::syncdata::sync_on(uid)},
        "confirm_usd": super::runs::confirm_threshold(),
        "max_run_cost_usd": super::runs::max_run_cost_setting(),
        "speech_model": first_model("speech"),
        "transcription_model": first_model("transcription"),
    })))
}

// --- Medien unter der Sitzung -----------------------------------------------------

fn media_ctx(st: &AppState, key: &Row, user: &Row, headers: &axum::http::HeaderMap) -> crate::ext::genmedia::api::Ctx {
    crate::ext::genmedia::api::Ctx::new(st.clone(), key.clone(), user.clone(), headers.clone())
}

/// Anzeige-Form eines Medien-Auftrags wie bei `/v1/media/generations`, mit Adressen für die Web-Sitzung.
pub fn job_json(job: &Row) -> Value {
    let id = job.str("id");
    let mut v = crate::ext::genmedia::routes::job_out(job);
    let urls: Vec<String> = crate::ext::genmedia::store::copied_outputs(id).iter().map(|x| format!("/api/studio/media/{id}/content/{}", x.i64("idx"))).collect();
    v["polling_url"] = json!(format!("/api/studio/media/{id}"));
    v["events_url"] = json!(format!("/api/studio/media/{id}/events"));
    v["media_kind"] = json!(job.str("media_kind"));
    v["estimated_cost"] = json!(job.opt_f64("est_cost"));
    if job.str("status") == "completed" {
        v["content_urls"] = json!(urls);
    }
    v
}

fn media_err(e: (u16, String, String)) -> Response {
    err(e.0, &e.1)
}

/// Anmeldung und vorbereiteter Körper für die beiden schreibenden Medien-Wege.
async fn media_request(req: Request) -> Result<(axum::http::HeaderMap, Row, Row, Value, Vec<String>), Response> {
    let (parts, body) = req.into_parts();
    let (key, user) = auth::pg_auth(&ReqInfo::from_parts(&parts))?;
    // Eingaben dürfen auch direkt als `data:` kommen, daher mehr Platz als für reinen Text.
    let raw = axum::body::to_bytes(body, 32_000_000).await.map_err(|_| err(413, "Body zu groß"))?;
    let mut v: Value = serde_json::from_slice(&raw).map_err(|_| err(400, "Body ist kein gültiges JSON"))?;
    let unknown = super::compilebody::prepare(user.i64("id"), &mut v).map_err(|(s, m)| err(s, &m))?;
    Ok((parts.headers, key, user, v, unknown))
}

/// POST /api/studio/media/estimate
pub async fn media_estimate(State(st): State<AppState>, req: Request) -> Response {
    let (headers, key, user, v, unknown) = match media_request(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    match crate::ext::genmedia::api::estimate(&media_ctx(&st, &key, &user, &headers), &v).await {
        Ok(mut x) => {
            x["unknown_cast"] = json!(unknown);
            no_store(json_resp(200, &x))
        }
        Err(e) => media_err(e),
    }
}

/// POST /api/studio/media (`Idempotency-Key` wird durchgereicht)
pub async fn media_start(State(st): State<AppState>, req: Request) -> Response {
    let (headers, key, user, v, _) = match media_request(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let idem = headers.get("idempotency-key").and_then(|h| h.to_str().ok()).map(str::to_string);
    match crate::ext::genmedia::api::start(&media_ctx(&st, &key, &user, &headers), &v, idem.as_deref()).await {
        Ok(out) => no_store(json_resp(201, &job_json(&out.job))),
        Err(e) => media_err(e),
    }
}

/// GET /api/studio/media/{id}
pub async fn media_get(State(st): State<AppState>, Path(id): Path<String>, req: ReqInfo) -> Response {
    let (key, user) = match auth::pg_auth(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let ctx = media_ctx(&st, &key, &user, &req.headers);
    match crate::ext::genmedia::api::status(&ctx, &id).await {
        Ok(job) => no_store(json_resp(200, &job_json(&job))),
        Err(e) => media_err(e),
    }
}

/// POST /api/studio/media/{id}/cancel
pub async fn media_cancel(State(st): State<AppState>, Path(id): Path<String>, req: ReqInfo) -> Response {
    let (key, user) = match auth::pg_auth(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let ctx = media_ctx(&st, &key, &user, &req.headers);
    match crate::ext::genmedia::api::cancel(&ctx, &id).await {
        Ok(job) => no_store(json_resp(200, &job_json(&job))),
        Err(e) => media_err(e),
    }
}

/// GET /api/studio/media/{id}/events (SSE, Stand wie bei genmedia)
pub async fn media_events(State(st): State<AppState>, Path(id): Path<String>, req: ReqInfo) -> Response {
    let (key, user) = match auth::pg_auth(&req) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let ctx = media_ctx(&st, &key, &user, &req.headers);
    let job = match crate::ext::genmedia::api::status(&ctx, &id).await {
        Ok(j) => j,
        Err(e) => return media_err(e),
    };
    let uid = user.i64("id");
    let first = job_json(&job);
    let mut watch = match auth::Watch::open(&req, uid) {
        Ok(w) => w,
        Err(e) => return e,
    };
    let stream = async_stream::stream! {
        let mut last = first.clone();
        yield Ok::<_, std::convert::Infallible>(format!("event: status\ndata: {}\n\n", serde_json::to_string(&first).unwrap_or_default()));
        while watch.ok() {
            let st_now = last.get("status").and_then(Value::as_str).unwrap_or("").to_string();
            if matches!(st_now.as_str(), "completed" | "failed" | "blocked" | "canceled" | "expired") { break; }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let Some(cur) = crate::ext::genmedia::store::own_job(uid, &id) else { break };
            let cur_v = job_json(&cur);
            if cur_v != last {
                let changed = cur_v.get("status") != last.get("status") || cur_v.get("progress") != last.get("progress");
                last = cur_v.clone();
                if changed {
                    yield Ok(format!("event: status\ndata: {}\n\n", serde_json::to_string(&cur_v).unwrap_or_default()));
                }
            }
        }
    };
    let mut r = Response::new(Body::from_stream(stream));
    r.headers_mut().insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("text/event-stream")));
    r.headers_mut().insert(header::CACHE_CONTROL, "no-cache".parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("no-cache")));
    no_store(r)
}

/// GET /api/studio/media/{id}/content/{n} (auch in Teilen, für das Springen im Video)
pub async fn media_content(Path((id, n)): Path<(String, i64)>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    if crate::ext::genmedia::store::own_job(uid, &id).is_none() {
        return err(404, "Auftrag nicht gefunden");
    }
    match gen_output(uid, &id, n) {
        Some(o) => private(crate::ext::genmedia::routes::serve_file(o.str("file_path"), o.str("content_type"), o.str("file_name"), req.header("range").unwrap_or("")).await),
        None => err(410, "Datei ist nicht mehr verfügbar"),
    }
}

/// Eigene Dateien ändern sich nie: im Browser behalten, aber in keinem gemeinsamen Zwischenspeicher.
pub fn private(mut r: Response) -> Response {
    if r.status().is_success() {
        r.headers_mut().insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("private, max-age=86400, immutable"));
    }
    r
}

// --- Anhänge: Inhalt ----------------------------------------------------------------

/// GET /api/studio/attachments/{id}/content
pub async fn attachment_content(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let Some(r) = attachments::own_attachment(user.i64("id"), &id) else {
        return err(404, "Anhang nicht gefunden");
    };
    let Some(b) = attachments::content_bytes(&r) else { return err(410, "Datei nicht mehr verfügbar") };
    let mut resp = Response::new(Body::from(b));
    let ct = if r.str("mime") == "text/plain" { "text/plain; charset=utf-8" } else { r.str("mime") };
    for (k, v) in [("content-type", ct), ("content-security-policy", "default-src 'none'; sandbox"), ("x-content-type-options", "nosniff")] {
        if let Ok(v) = v.parse() {
            resp.headers_mut().insert(k, v);
        }
    }
    private(resp)
}

// --- Sammlungen ----------------------------------------------------------------------

/// GET /api/studio/collections
pub async fn collections_handler(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let rows = db::q(
        "SELECT collection, COUNT(*) n FROM studio_assets WHERE user_id=? AND deleted=0 AND collection<>'' GROUP BY collection ORDER BY collection",
        &[&user.i64("id")],
    );
    let data: Vec<Value> = rows.iter().map(|r| json!({"name": r.str("collection"), "count": r.i64("n")})).collect();
    no_store(json_resp(200, &json!({"data": data})))
}

/// Aktive Läufe des Nutzers (für `GET /api/studio/runs?active=1`).
pub async fn active_runs(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let rows = db::q(
        "SELECT id, model, status, conversation_id FROM studio_runs WHERE user_id=? AND status IN ('running','waiting_approval') ORDER BY created_at DESC LIMIT 50",
        &[&user.i64("id")],
    );
    let data: Vec<Value> = rows
        .iter()
        .map(|r| json!({"id": r.str("id"), "model": r.str("model"), "status": r.str("status"), "conversation_id": r.opt_str("conversation_id")}))
        .collect();
    no_store(json_resp(200, &json!({"data": data})))
}
