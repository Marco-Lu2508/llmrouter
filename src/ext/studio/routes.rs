//! HTTP-Wege unter `/api/studio/…` (Sitzung statt API-Key, CSRF wie `pg_auth`).
//! Alle Wege filtern nach `user_id` – fremde Objekte liefern 404.
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::response::Response;
use axum::routing::{delete, get, post};
use serde_json::Map as JsonMap;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::state::AppState;
use crate::ui::ReqInfo;

use super::artifacts;
use super::assets as assets_mod;
use super::attachments;
use super::auth::{self, err, json_resp, no_store};
use super::cast;
use super::compilebody;
use super::contract;
use super::cost as scost;
use super::library;
use super::looks as looks_mod;
use super::runs;
use super::storyboard;
use super::syncdata;

/// Größter JSON-Body der Studio-Wege (Verlauf mit Bildern als Base64).
const MAX_BODY: usize = 32_000_000;

/// Router aller Studio-Wege.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/studio/chat", post(chat_handler))
        .route("/api/studio/preview-cost", post(preview_cost))
        .route("/api/studio/models", get(contract::models_handler))
        .route("/api/studio/connectors", get(contract::connectors_handler))
        .route("/api/studio/skills", get(contract::skills_handler))
        .route("/api/studio/settings", get(contract::settings_handler))
        .route("/api/studio/media/estimate", post(contract::media_estimate))
        .route("/api/studio/media", post(contract::media_start))
        .route("/api/studio/media/{id}", get(contract::media_get))
        .route("/api/studio/media/{id}/events", get(contract::media_events))
        .route("/api/studio/media/{id}/cancel", post(contract::media_cancel))
        .route("/api/studio/media/{id}/content/{n}", get(contract::media_content))
        .route("/api/studio/runs", get(list_runs))
        .route("/api/studio/runs/{id}/events", get(run_events))
        .route("/api/studio/runs/{id}/approve", post(run_approve))
        .route("/api/studio/runs/{id}/deny", post(run_deny))
        .route("/api/studio/runs/{id}/cancel", post(run_cancel))
        .route("/api/studio/runs/{id}", get(run_get))
        .route("/api/studio/attachments", get(list_attachments).post(upload_attachment))
        .route("/api/studio/attachments/{id}", get(get_attachment).delete(delete_attachment))
        .route("/api/studio/attachments/{id}/content", get(contract::attachment_content))
        .route("/api/studio/transcribe", post(transcribe_handler))
        .route("/api/studio/speech", post(speech_handler))
        .route("/api/studio/sync", get(sync_status).post(sync_set))
        .route("/api/studio/conversations", get(list_conversations).post(upsert_conversation))
        .route("/api/studio/conversations/purge", post(purge_conversations))
        .route("/api/studio/conversations/{id}", get(get_conversation).delete(delete_conversation))
        .route("/api/studio/assets", get(list_assets).post(create_asset))
        .route("/api/studio/assets/{id}", get(get_asset).patch(patch_asset).delete(delete_asset_h))
        .route("/api/studio/assets/{id}/content", get(asset_content))
        .route("/api/studio/assets/{id}/thumb", get(asset_thumb))
        .route("/api/studio/collections", get(contract::collections_handler))
        .route("/api/studio/cast", get(list_cast).post(upsert_cast))
        .route("/api/studio/cast/{id}", delete(delete_cast))
        .route("/api/studio/storyboards", get(list_boards).post(upsert_board_h))
        .route("/api/studio/storyboards/{id}", get(get_board).delete(delete_board_h))
        .route("/api/studio/storyboards/{id}/estimate", post(estimate_board_h))
        .route("/api/studio/storyboards/{id}/render", post(render_board_h))
        .route("/api/studio/storyboards/{id}/progress", get(progress_board_h))
        .route("/api/studio/shots/{id}/retry", post(retry_shot_h))
        .route("/api/studio/shots/{id}/frame", post(set_frame_h))
        .route("/api/studio/looks", get(list_looks).post(upsert_look_h))
        .route("/api/studio/looks/{id}", get(get_look).delete(delete_look_h))
        .route("/api/studio/batch", post(batch_handler))
        .route("/api/studio/artifacts", get(list_artifacts).post(upsert_artifact_h))
        .route("/api/studio/artifacts/{id}", get(get_artifact).delete(delete_artifact_h))
        .route("/api/studio/artifact/{id}", get(serve_artifact))
        .layer(axum::extract::DefaultBodyLimit::disable())
}

/// JSON-Body lesen (Objekt erzwungen).
async fn read_json(req: Request) -> Result<(ReqInfo, Value, axum::http::HeaderMap), Response> {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let headers = parts.headers.clone();
    let raw = axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| err(413, "Body zu groß"))?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| err(400, "Body ist kein gültiges JSON"))?;
    if !v.is_object() {
        return Err(err(400, "Body muss ein JSON-Objekt sein"));
    }
    Ok((info, v, headers))
}

fn fail(status: u16, msg: &str) -> Response {
    err(status, msg)
}

// --- Agent-Loop -------------------------------------------------------------

/// `{"type":"attachment","id":"att_…"}` in allen Nachrichten ersetzen (Punkt 5).
/// Fremde/fehlende Anhänge → 404 statt still Weglassen.
fn replace_attachment_parts(uid: i64, messages: &mut [Value], model_accepts_files: bool) -> Result<(), Response> {
    for m in messages.iter_mut() {
        let Some(parts) = m.get_mut("content").and_then(Value::as_array_mut) else { continue };
        let mut i = 0;
        while i < parts.len() {
            let is_att = parts[i].get("type").and_then(Value::as_str) == Some("attachment");
            if !is_att {
                i += 1;
                continue;
            }
            let id = parts[i].get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let att = attachments::own_attachment(uid, &id).ok_or_else(|| fail(404, "Anhang nicht gefunden"))?;
            parts[i] = attachments::message_part_with_file(&att, model_accepts_files);
            i += 1;
        }
    }
    Ok(())
}

/// `@Name` in der letzten Nachricht einsetzen; Referenzbilder kommen als Bild-Teile dazu, wenn das Modell Bilder sieht.
fn apply_cast(uid: i64, msgs: &mut [Value], images: bool) {
    let Some(last) = msgs.last_mut().filter(|m| m["role"] == "user") else { return };
    let mut parts: Vec<Value> = match &last["content"] {
        Value::String(t) => vec![json!({"type": "text", "text": t})],
        Value::Array(a) => a.clone(),
        _ => return,
    };
    let mut refs: Vec<String> = Vec::new();
    let mut hit = false;
    for p in parts.iter_mut().filter(|p| p["type"] == "text") {
        let ex = cast::expand_prompt(uid, p["text"].as_str().unwrap_or(""));
        if !ex.used.is_empty() {
            hit = true;
            p["text"] = json!(ex.text);
            refs.extend(ex.refs);
        }
    }
    if !hit {
        return;
    }
    if images {
        refs.truncate(cast::MAX_REFS);
        parts.extend(refs.iter().filter_map(|r| contract::image_for_chat(uid, r)).map(|u| json!({"type": "image_url", "image_url": {"url": u}})));
    }
    last["content"] = json!(parts);
}

/// POST /api/studio/chat – Lauf starten und seine Ereignisse streamen. Der Lauf lebt auf dem Server weiter, auch wenn
/// der Browser geht.
async fn chat_handler(State(st): State<AppState>, req: Request) -> Response {
    let (info, body, headers) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let text = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or("").trim();
    if text("model").is_empty() {
        return fail(400, "Feld 'model' fehlt");
    }
    let model = match scost::model_allowed(&key, &user, text("model")) {
        Ok(m) => m,
        Err((s, m)) => return fail(s, &m),
    };
    let mut msgs = body.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
    if msgs.is_empty() {
        return fail(400, "Feld 'messages' fehlt oder ist leer");
    }
    if msgs.len() > 400 {
        return fail(400, "Höchstens 400 Nachrichten je Lauf");
    }
    let max_steps = body.get("max_steps").and_then(Value::as_i64).unwrap_or(8);
    if max_steps < 1 {
        return fail(400, "max_steps muss mindestens 1 sein");
    }
    // Der Nutzer darf die Obergrenze des Admins senken, nicht anheben.
    let own = body.get("max_cost_usd").and_then(Value::as_f64).filter(|x| *x > 0.0 && x.is_finite());
    let max_cost = match (own, runs::max_run_cost_setting()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let tools: Vec<String> = body.get("tools_enabled").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    let uid = user.i64("id");
    if let Err(e) = replace_attachment_parts(uid, &mut msgs, scost::model_accepts_files(&model)) {
        return e;
    }
    let skill_text = match resolve_skill(&key, &user, &body) {
        Ok(t) => t,
        Err((s, m)) => return fail(s, &m),
    };
    apply_cast(uid, &mut msgs, scost::model_accepts_images(&model));
    if runs::running_count(uid) >= runs::MAX_RUNS_PER_USER {
        return fail(429, "Zu viele laufende Antworten – bitte warten oder eine abbrechen");
    }
    // Vor dem Start: Ein abgelehnter Strom ließe sonst einen Lauf zurück, der kostet und den niemand sieht.
    let watch = match auth::Watch::open(&info, uid) {
        Ok(w) => w,
        Err(e) => return e,
    };
    let conv = Some(text("conversation_id")).filter(|c| !c.is_empty());
    let run_id = runs::create_run(uid, key.i64("id"), &model, &json!(msgs), &tools, max_steps, max_cost, conv);
    runs::append_event(&run_id, "run", &json!({"run_id": run_id, "model": model, "max_steps": max_steps.min(runs::MAX_STEPS_HARD), "max_cost_usd": max_cost, "conversation_id": conv}));
    let stored = runs::capture_ctx(&headers);
    let opts = runs::RunOpts {
        skill_text,
        extra: ["temperature", "max_tokens", "reasoning", "service_tier"].iter().filter_map(|k| Some((k.to_string(), body.get(*k).filter(|v| !v.is_null())?.clone()))).collect(),
        endpoint: crate::core::endpoints::current(),
        tags: stored.tags,
        project_id: stored.project_id,
    };
    runs::spawn_run(runs::RunCtx::new(st, key, user, headers), run_id.clone(), msgs, opts);
    no_store(runs::stream_response(run_id, 0, watch))
}

/// Skill über die Registry auflösen (nach Merge aktiv). Fehler ehrlich mit Status.
fn resolve_skill(key: &Row, user: &Row, body: &Value) -> Result<Option<String>, (u16, String)> {
    let Some(skill) = body.get("skill").filter(|v| !v.is_null()) else { return Ok(None) };
    let slug = match skill {
        Value::String(s) => s.trim().to_string(),
        Value::Object(o) => o.get("slug").or_else(|| o.get("id")).and_then(Value::as_str).unwrap_or("").trim().to_string(),
        _ => return Err((400, "skill muss ein Name oder ein Objekt sein".into())),
    };
    if slug.is_empty() {
        return Err((400, "skill ohne Namen".into()));
    }
    let vars: JsonMap<String, Value> = match skill {
        Value::Object(o) => o.get("variables").and_then(Value::as_object).cloned().unwrap_or_default(),
        _ => body.get("skill_vars").and_then(Value::as_object).cloned().unwrap_or_default(),
    };
    let ep = crate::core::endpoints::current();
    let mut rctx = crate::ext::skills::registry::ResolveCtx::new(key.clone(), user.clone());
    if let Some(ep) = &ep {
        let ep2 = ep.clone();
        rctx.endpoint_allows = Some(std::sync::Arc::new(move |slug: &str| ep2.allows_model(slug)));
    }
    match crate::ext::skills::registry::resolve(&rctx, &slug, &vars) {
        Ok(resolved) => Ok(Some(resolved.instructions)),
        Err(m) => Err((404, m)),
    }
}

/// POST /api/studio/preview-cost – Kosten-Vorschau vor dem Senden.
async fn preview_cost(State(st): State<AppState>, req: Request) -> Response {
    let (info, body, headers) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let kind = body.get("kind").and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
    let model_in = body.get("model").and_then(Value::as_str).unwrap_or("").trim().to_string();
    match kind.as_str() {
        "text" => {
            let messages = body.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
            let est_in = if messages.is_empty() {
                let t = body.get("text").and_then(Value::as_str).unwrap_or("");
                (t.len() as i64 / 4).max(1)
            } else {
                scost::estimate_tokens(&messages)
            };
            let min_out = body.get("min_output_tokens").and_then(Value::as_i64).unwrap_or(1000).max(1);
            let max_out = body.get("max_output_tokens").and_then(Value::as_i64).unwrap_or(2000).max(min_out);
            match scost::preview_text(&key, &user, &model_in, est_in, min_out, max_out) {
                Ok(v) => no_store(json_resp(200, &v)),
                Err((s, m)) => fail(s, &m),
            }
        }
        "media" | "image" | "video" | "audio" | "3d" => {
            let mut mbody = body.clone();
            if let Some(o) = mbody.as_object_mut() {
                o.remove("kind");
            }
            if let Err((s, m)) = compilebody::prepare(user.i64("id"), &mut mbody) {
                return fail(s, &m);
            }
            match scost::preview_media(&st, &key, &user, &headers, &mbody).await {
                Ok(v) => no_store(json_resp(200, &v)),
                Err((s, m)) => fail(s, &m),
            }
        }
        _ => fail(400, "kind muss text oder media sein"),
    }
}

/// GET /api/studio/runs?active=1 (Vertragszusatz 2) – sonst jüngste eigene Läufe.
async fn list_runs(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    if req.query_param("active").and_then(|s| s.parse::<i64>().ok()) == Some(1) {
        return contract::active_runs(req).await;
    }
    let rows = db::q("SELECT * FROM studio_runs WHERE user_id=? ORDER BY created_at DESC LIMIT 50", &[&user.i64("id")]);
    no_store(json_resp(200, &json!({"data": rows.iter().map(runs::run_json).collect::<Vec<_>>()})))
}

/// GET /api/studio/runs/{id}/events?after=N – verpasste Ereignisse nachholen (SSE).
async fn run_events(State(_st): State<AppState>, Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let Some(_run) = runs::own_run(user.i64("id"), &id) else {
        return fail(404, "Lauf nicht gefunden");
    };
    let after: i64 = req.query_param("after").and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    match auth::Watch::open(&req, user.i64("id")) {
        Ok(w) => no_store(runs::stream_response(id, after, w)),
        Err(e) => e,
    }
}

/// GET /api/studio/runs/{id}
async fn run_get(req: ReqInfo, Path(id): Path<String>) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let Some(r) = runs::own_run(user.i64("id"), &id) else {
        return fail(404, "Lauf nicht gefunden");
    };
    no_store(json_resp(200, &runs::run_json(&r)))
}

async fn decide_run(req: Request, id: &str, approve: bool) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(run) = runs::own_run(user.i64("id"), id) else {
        return fail(404, "Lauf nicht gefunden");
    };
    let want = body.get("approval_id").and_then(Value::as_str).filter(|s| !s.trim().is_empty());
    if !runs::decide(user.i64("id"), &run, want, approve) {
        return fail(409, "Diese Freigabe ist nicht mehr offen");
    }
    no_store(json_resp(200, &json!({"id": id, "decision": if approve { "approved" } else { "denied" }})))
}

/// POST /api/studio/runs/{id}/approve
async fn run_approve(Path(id): Path<String>, req: Request) -> Response {
    decide_run(req, &id, true).await
}

/// POST /api/studio/runs/{id}/deny
async fn run_deny(Path(id): Path<String>, req: Request) -> Response {
    decide_run(req, &id, false).await
}

/// POST /api/studio/runs/{id}/cancel
async fn run_cancel(Path(id): Path<String>, req: Request) -> Response {
    let (info, _b, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(_r) = runs::own_run(user.i64("id"), &id) else {
        return fail(404, "Lauf nicht gefunden");
    };
    let was = runs::request_cancel(&id);
    no_store(json_resp(200, &json!({"id": id, "canceled": was})))
}

// --- Anhänge / Audio --------------------------------------------------------

/// POST /api/studio/attachments (multipart, Feld `file`).
async fn upload_attachment(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let form = match crate::media_api::form::parse(&parts.headers, body).await {
        Ok(f) => f,
        Err(crate::media_api::form::FormErr::TooBig) => return fail(413, "Datei zu groß"),
        Err(crate::media_api::form::FormErr::Broken) => return fail(400, "multipart/form-data kaputt"),
    };
    let Some(file) = form.file("file") else {
        return fail(400, "Feld 'file' fehlt");
    };
    let (uid, name, data) = (user.i64("id"), file.filename.clone(), file.data.clone());
    match tokio::task::spawn_blocking(move || attachments::store(uid, &name, &data)).await {
        Ok(Ok(r)) => no_store(json_resp(201, &attachments::attachment_json(&r))),
        Ok(Err((s, m))) => fail(s, &m),
        Err(_) => fail(500, "Datei konnte nicht gelesen werden"),
    }
}

/// GET /api/studio/attachments
async fn list_attachments(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let rows = db::q("SELECT * FROM studio_attachments WHERE user_id=? ORDER BY created_at DESC LIMIT ?", &[&user.i64("id"), &200]);
    no_store(json_resp(200, &json!({"data": rows.iter().map(attachments::attachment_json).collect::<Vec<_>>()})))
}

/// GET /api/studio/attachments/{id}
async fn get_attachment(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let Some(r) = attachments::own_attachment(user.i64("id"), &id) else {
        return fail(404, "Anhang nicht gefunden");
    };
    no_store(json_resp(200, &attachments::attachment_json(&r)))
}

/// DELETE /api/studio/attachments/{id}
async fn delete_attachment(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let n = db::ex_count("DELETE FROM studio_attachments WHERE id=? AND user_id=?", &[&id, &user.i64("id")]);
    if n == 0 {
        return fail(404, "Anhang nicht gefunden");
    }
    no_store(json_resp(200, &json!({"deleted": true})))
}

/// Erstes erlaubtes Modell einer Medien-Art.
fn first_allowed_model(user: &Row, headers: &axum::http::HeaderMap, kind: &str) -> Option<String> {
    let host = crate::proxy::prepare::request_host_of(headers);
    crate::pages::chat::media_models_host(kind, Some(user), &host)
        .first()
        .map(|(m, _)| m.str("slug").to_string())
}

/// POST /api/studio/transcribe – Mikrofon über die vorhandene Transkription.
async fn transcribe_handler(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let raw = match bytes_of(body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    // Optional über Query/Form: model/language – ohne model das erste erlaubte Transkriptions-Modell.
    let q_model = info.query_param("model").map(str::to_string);
    let headers = parts.headers.clone();
    let model = q_model.or_else(|| first_allowed_model(&user, &headers, "transcription"));
    let raw = with_fields(raw, &headers, &[("model", model.as_deref()), ("language", info.query_param("language"))]);
    let rq = crate::proxy::util::Rq { headers: parts.headers.clone(), path: "/v1/audio/transcriptions".into(), query: Vec::new() };
    let resp = crate::media_api::transcriptions(st, rq, (key, user), raw).await;
    // Vertrag: {text} zurückgeben (upstream liefert {text,...} als JSON-Body).
    let status = resp.status();
    let (parts, body) = resp.into_parts();
    let raw_resp = axum::body::to_bytes(body, 4_000_000).await.unwrap_or_default();
    if status.as_u16() < 400
        && let Ok(v) = serde_json::from_slice::<Value>(&raw_resp)
    {
        let text = v.get("text").and_then(Value::as_str).unwrap_or("").to_string();
        return no_store(json_resp(200, &json!({"text": text})));
    }
    let mut r = Response::new(Body::from(raw_resp));
    *r.status_mut() = status;
    r.headers_mut().extend(parts.headers);
    r
}

/// Fehlende Formularfelder vorn einsetzen. Hinter der Schlusszeile gelesen würde nichts mehr.
fn with_fields(raw: bytes::Bytes, headers: &axum::http::HeaderMap, fields: &[(&str, Option<&str>)]) -> bytes::Bytes {
    let ct = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(boundary) = ct.split("boundary=").nth(1).map(|b| b.split(';').next().unwrap_or(b).trim().trim_matches('"')) else { return raw };
    let mut out: Vec<u8> = Vec::with_capacity(raw.len() + 300);
    for (name, value) in fields {
        let there = format!("name=\"{name}\"");
        let Some(v) = value.filter(|v| !v.is_empty() && !v.contains(['\r', '\n'])) else { continue };
        if raw.windows(there.len()).any(|w| w == there.as_bytes()) {
            continue;
        }
        out.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; {there}\r\n\r\n{v}\r\n").as_bytes());
    }
    out.extend_from_slice(&raw);
    out.into()
}

/// POST /api/studio/speech – Vorlesen über die vorhandene Sprachausgabe (Sitzung).
async fn speech_handler(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let raw = match bytes_of(body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    // Vertrag: {input, model?, voice?} – ohne model das erste erlaubte Sprachmodell.
    let mut v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    if v.get("model").is_none_or(|m| m.is_null() || m.as_str() == Some(""))
        && let Some(m) = first_allowed_model(&user, &parts.headers, "speech")
        && let Some(o) = v.as_object_mut()
    {
        o.insert("model".into(), json!(m));
    }
    let raw = bytes::Bytes::from(v.to_string());
    let rq = crate::proxy::util::Rq { headers: parts.headers.clone(), path: "/v1/audio/speech".into(), query: Vec::new() };
    crate::media_api::speech(st, rq, (key, user), raw).await
}

async fn bytes_of(body: Body) -> Result<bytes::Bytes, Response> {
    axum::body::to_bytes(body, 60_000_000).await.map_err(|_| fail(413, "Datei zu groß"))
}

// --- Abgleich ---------------------------------------------------------------

/// GET /api/studio/sync
async fn sync_status(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    no_store(json_resp(200, &json!({
        "global": syncdata::global_allowed(), "on": syncdata::sync_on(user.i64("id")),
        "user_on": syncdata::user_on(user.i64("id")), "retention_days": syncdata::retention_days(),
    })))
}

/// POST /api/studio/sync {on: bool}
async fn sync_set(req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let on = body.get("on").and_then(Value::as_bool).unwrap_or(false);
    match syncdata::set_user_on(user.i64("id"), on) {
        Ok(()) => no_store(json_resp(200, &json!({"on": syncdata::sync_on(user.i64("id"))}))),
        Err(m) => fail(403, &m),
    }
}

/// GET /api/studio/conversations
async fn list_conversations(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    if !syncdata::sync_on(user.i64("id")) {
        return fail(403, "Abgleich ist aus");
    }
    let q = req.query_param("q").map(str::to_string);
    let rows = syncdata::list_convs(user.i64("id"), q.as_deref());
    no_store(json_resp(200, &json!({"data": rows.iter().map(syncdata::conv_json).collect::<Vec<_>>()})))
}

/// POST /api/studio/conversations (anlegen/fortschreiben mit `rev`, optional `data`)
async fn upsert_conversation(req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !syncdata::sync_on(user.i64("id")) {
        return fail(403, "Abgleich ist aus");
    }
    match syncdata::upsert_conv(user.i64("id"), &body) {
        Ok((row, Some(newer))) => {
            let mut v = newer;
            if let Some(o) = v.as_object_mut() {
                o.insert("conflict".into(), json!(true));
            }
            let mut resp = json_resp(409, &v);
            resp.headers_mut().insert("x-studio-rev", row.i64("rev").to_string().parse().unwrap_or_else(|_| axum::http::HeaderValue::from_static("0")));
            no_store(resp)
        }
        Ok((row, None)) => no_store(json_resp(200, &syncdata::conv_detail(user.i64("id"), row.str("id")).unwrap_or_else(|| syncdata::conv_json(&row)))),
        Err(m) if m == "NOT_FOUND" => fail(404, "Unterhaltung nicht gefunden"),
        Err(m) => fail(400, &m),
    }
}

/// GET /api/studio/conversations/{id}
async fn get_conversation(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    if !syncdata::sync_on(user.i64("id")) {
        return fail(403, "Abgleich ist aus");
    }
    match syncdata::conv_detail(user.i64("id"), &id) {
        Some(v) => no_store(json_resp(200, &v)),
        None => fail(404, "Unterhaltung nicht gefunden"),
    }
}

/// DELETE /api/studio/conversations/{id}
async fn delete_conversation(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _b) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !syncdata::sync_on(user.i64("id")) {
        return fail(403, "Abgleich ist aus");
    }
    if syncdata::delete_conv(user.i64("id"), &id) {
        no_store(json_resp(200, &json!({"deleted": true})))
    } else {
        fail(404, "Unterhaltung nicht gefunden")
    }
}

/// POST /api/studio/conversations/purge – alles löschen und Abgleich aus.
async fn purge_conversations(req: Request) -> Response {
    let (info, _b, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    syncdata::delete_all_and_off(user.i64("id"));
    no_store(json_resp(200, &json!({"purged": true, "on": false})))
}

// --- Mediathek --------------------------------------------------------------

/// GET /api/studio/assets (Vertrag: kind&model&favorite&collection&q&from&to&limit&before)
async fn list_assets(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    for job in db::q("SELECT * FROM genmedia_jobs WHERE user_id=? AND status='completed' ORDER BY created_at DESC LIMIT 100", &[&uid]) {
        library::ensure_asset_for_job(&job);
    }
    let kind = req.query_param("kind").map(str::to_string);
    let model = req.query_param("model").map(str::to_string);
    let coll = req.query_param("collection").map(str::to_string);
    let q = req.query_param("q").map(str::to_string);
    let fav = match req.query_param("favorite") {
        Some("1") | Some("true") => Some(true),
        Some("0") | Some("false") => Some(false),
        _ => None,
    };
    let limit: i64 = req.query_param("limit").and_then(|s| s.trim().parse().ok()).unwrap_or(50).clamp(1, 199);
    let from = req.query_param("from").and_then(|s| s.trim().parse().ok());
    let to = req.query_param("to").and_then(|s| s.trim().parse().ok());
    let before = req.query_param("before").and_then(|s| s.trim().parse().ok());
    let rows = library::list_assets_q(uid, kind.as_deref(), model.as_deref(), fav, coll.as_deref(), q.as_deref(), from, to, before, limit + 1);
    let has_more = rows.len() as i64 > limit;
    let page: Vec<Row> = rows.into_iter().take(limit.max(1) as usize).collect();
    let next = if has_more {
        page.last().map(|r| r.f64("created_at").to_string())
    } else {
        None
    };
    no_store(json_resp(200, &json!({"data": page.iter().map(library::asset_json).filter(|a| !a["url"].is_null()).collect::<Vec<_>>(), "next": next})))
}

/// POST /api/studio/assets {job_id, output_idx?, collection?, favorite?} oder Upload (multipart)
async fn create_asset(req: Request) -> Response {
    let ct = req.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if ct.contains("multipart/form-data") {
        return assets_mod::upload_asset(req).await;
    }
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let job_id = body.get("job_id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if job_id.is_empty() {
        return fail(400, "Feld 'job_id' fehlt (oder Datei als multipart hochladen)");
    }
    let Some(job) = crate::ext::genmedia::store::own_job(uid, &job_id) else {
        return fail(404, "Auftrag nicht gefunden");
    };
    if job.str("status") != "completed" {
        return fail(409, "Auftrag ist noch nicht fertig");
    }
    library::ensure_asset_for_job(&job);
    let idx = body.get("output_idx").and_then(Value::as_i64).unwrap_or(0);
    let Some(aid) = db::q1("SELECT id FROM studio_assets WHERE job_id=? AND output_idx=? AND user_id=? AND deleted=0", &[&job_id, &idx, &uid]).map(|r| r.str("id").to_string()) else {
        return fail(409, "Dieses Ergebnis ist nicht mehr verfügbar");
    };
    let coll = body.get("collection").and_then(Value::as_str).map(|c| auth::cut(c.trim(), 200));
    let fav = body.get("favorite").and_then(Value::as_bool);
    if let Some(c) = coll {
        db::ex("UPDATE studio_assets SET collection=? WHERE id=? AND user_id=?", &[&c, &aid, &uid]);
    }
    if let Some(f) = fav {
        db::ex("UPDATE studio_assets SET favorite=? WHERE id=? AND user_id=?", &[&i64::from(f), &aid, &uid]);
    }
    let Some(a) = library::own_asset(uid, &aid) else {
        return fail(404, "Asset nicht gefunden");
    };
    no_store(json_resp(201, &library::asset_json(&a)))
}

/// GET /api/studio/assets/{id}
async fn get_asset(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    match library::own_asset(user.i64("id"), &id) {
        Some(a) => no_store(json_resp(200, &library::asset_json(&a))),
        None => fail(404, "Asset nicht gefunden"),
    }
}

/// PATCH /api/studio/assets/{id} {favorite?, collection?}
async fn patch_asset(Path(id): Path<String>, req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    if library::own_asset(uid, &id).is_none() {
        return fail(404, "Asset nicht gefunden");
    }
    if let Some(f) = body.get("favorite").and_then(Value::as_bool) {
        db::ex("UPDATE studio_assets SET favorite=? WHERE id=? AND user_id=?", &[&i64::from(f), &id, &uid]);
    }
    if let Some(c) = body.get("collection").and_then(Value::as_str) {
        db::ex("UPDATE studio_assets SET collection=? WHERE id=? AND user_id=?", &[&auth::cut(c.trim(), 200), &id, &uid]);
    }
    match library::own_asset(uid, &id) {
        Some(a) => no_store(json_resp(200, &library::asset_json(&a))),
        None => fail(404, "Asset nicht gefunden"),
    }
}

/// DELETE /api/studio/assets/{id} (Vorschaubild wird mit aufgeräumt, Punkt 22)
async fn delete_asset_h(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _b) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let Some(a) = library::own_asset(uid, &id) else {
        return fail(404, "Asset nicht gefunden");
    };
    library::remove_files(&a);
    // Ergebnisse eines Auftrags nur ausblenden: Ohne Zeile legte sie der nächste Blick in die Mediathek neu an.
    db::ex("UPDATE studio_assets SET deleted=1, favorite=0, collection='' WHERE id=? AND user_id=? AND source='genmedia'", &[&id, &uid]);
    db::ex("DELETE FROM studio_assets WHERE id=? AND user_id=? AND source<>'genmedia'", &[&id, &uid]);
    no_store(json_resp(200, &json!({"deleted": true})))
}

/// GET /api/studio/assets/{id}/content
async fn asset_content(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let Some(a) = library::own_asset(user.i64("id"), &id) else {
        return fail(404, "Asset nicht gefunden");
    };
    let Some(path) = library::asset_path(&a) else { return fail(410, "Datei nicht mehr verfügbar") };
    contract::private(crate::ext::genmedia::routes::serve_file(&path, a.str("content_type"), a.str("file_name"), req.header("range").unwrap_or("")).await)
}

/// GET /api/studio/assets/{id}/thumb – Vorschaubild (512 px, zwischengespeichert).
async fn asset_thumb(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let Some(a) = library::own_asset(user.i64("id"), &id) else {
        return fail(404, "Asset nicht gefunden");
    };
    if !a.str("content_type").starts_with("image/") {
        return fail(400, "Nur Bilder haben Vorschaubilder");
    }
    let Ok(Some(b)) = tokio::task::spawn_blocking(move || assets_mod::thumb_bytes(&a)).await else { return fail(410, "Vorschau nicht verfügbar") };
    let mut r = Response::new(Body::from(b));
    for (k, v) in [("content-type", "image/webp"), ("content-security-policy", "default-src 'none'; sandbox"), ("x-content-type-options", "nosniff")] {
        r.headers_mut().insert(k, axum::http::HeaderValue::from_static(v));
    }
    contract::private(r)
}

// --- Besetzung --------------------------------------------------------------

/// GET /api/studio/cast
async fn list_cast(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let rows = cast::all_for(user.i64("id"));
    no_store(json_resp(200, &json!({"data": rows.iter().map(cast::cast_json).collect::<Vec<_>>()})))
}

/// POST /api/studio/cast
async fn upsert_cast(req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match cast::upsert(user.i64("id"), &body) {
        Ok(r) => no_store(json_resp(200, &cast::cast_json(&r))),
        Err(m) => fail(400, &m),
    }
}

/// DELETE /api/studio/cast/{id}
async fn delete_cast(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _b) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if cast::remove(user.i64("id"), &id) {
        no_store(json_resp(200, &json!({"deleted": true})))
    } else {
        fail(404, "Eintrag nicht gefunden")
    }
}

// --- Storyboards ------------------------------------------------------------

/// GET /api/studio/storyboards
async fn list_boards(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let rows = db::q("SELECT id, title, status, updated_at FROM studio_storyboards WHERE user_id=? ORDER BY created_at DESC LIMIT ?", &[&user.i64("id"), &storyboard::MAX_PER_USER]);
    let data: Vec<Value> = rows.iter().map(|b| json!({"id": b.str("id"), "title": b.str("title"), "status": b.str("status"), "updated_at": b.f64("updated_at")})).collect();
    no_store(json_resp(200, &json!({"data": data})))
}

/// POST /api/studio/storyboards
async fn upsert_board_h(req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match storyboard::upsert_board(user.i64("id"), &body) {
        Ok(b) => no_store(json_resp(200, &storyboard::board_json(&b))),
        Err(m) => fail(400, &m),
    }
}

/// GET /api/studio/storyboards/{id}
async fn get_board(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    match storyboard::own_board(user.i64("id"), &id) {
        Some(b) => no_store(json_resp(200, &storyboard::board_json(&b))),
        None => fail(404, "Storyboard nicht gefunden"),
    }
}

/// DELETE /api/studio/storyboards/{id}
async fn delete_board_h(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _b) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if storyboard::remove_board(user.i64("id"), &id) {
        no_store(json_resp(200, &json!({"deleted": true})))
    } else {
        fail(404, "Storyboard nicht gefunden")
    }
}

/// POST /api/studio/storyboards/{id}/estimate
async fn estimate_board_h(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (info, _b, headers) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match storyboard::estimate_board(&st, &key, &user, &headers, &id).await {
        Ok(v) => no_store(json_resp(200, &v)),
        Err((s, m)) => fail(s, &m),
    }
}

/// POST /api/studio/storyboards/{id}/render – Sequenz einmal bestätigen und starten.
async fn render_board_h(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (info, _b, headers) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match storyboard::start_render(&st, &key, &user, &headers, &id).await {
        Ok(v) => no_store(json_resp(200, &v)),
        Err((s, m)) => fail(s, &m),
    }
}

/// GET /api/studio/storyboards/{id}/progress
async fn progress_board_h(State(st): State<AppState>, Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let key = match auth::pg_key(&user) {
        Some(k) => auth::activate_playground(&k),
        None => return fail(500, "Playground-Key fehlt"),
    };
    match storyboard::progress(&st, &key, &user, &req.headers, &id).await {
        Ok(v) => no_store(json_resp(200, &v)),
        Err((s, m)) => fail(s, &m),
    }
}

/// POST /api/studio/shots/{id}/retry
async fn retry_shot_h(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (info, _b, headers) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match storyboard::retry_shot(&st, &key, &user, &headers, &id).await {
        Ok(v) => no_store(json_resp(200, &v)),
        Err((s, m)) => fail(s, &m),
    }
}

/// POST /api/studio/shots/{id}/frame {ref} – Start-Bild einer Aufnahme setzen (Punkt 13).
async fn set_frame_h(Path(id): Path<String>, req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let rf = body.get("ref").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if rf.is_empty() {
        return fail(400, "Feld 'ref' fehlt");
    }
    match storyboard::set_shot_frame(user.i64("id"), &id, &rf) {
        Ok(s) => no_store(json_resp(200, &storyboard::shot_json(&s))),
        Err((st, m)) => fail(st, &m),
    }
}

// --- Looks ------------------------------------------------------------------

/// GET /api/studio/looks
async fn list_looks(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let rows = looks_mod::visible_for(uid);
    no_store(json_resp(200, &json!({"data": rows.iter().map(|r| looks_mod::look_json_for(uid, r)).collect::<Vec<_>>()})))
}

/// POST /api/studio/looks
async fn upsert_look_h(req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match looks_mod::upsert(user.i64("id"), &body) {
        Ok(r) => no_store(json_resp(200, &looks_mod::look_json_for(user.i64("id"), &r))),
        Err(m) => fail(400, &m),
    }
}

/// GET /api/studio/looks/{id}
async fn get_look(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    match looks_mod::visible_look(user.i64("id"), &id) {
        Some(r) => no_store(json_resp(200, &looks_mod::look_json_for(user.i64("id"), &r))),
        None => fail(404, "Look nicht gefunden"),
    }
}

/// DELETE /api/studio/looks/{id}
async fn delete_look_h(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _b) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if looks_mod::remove(user.i64("id"), &id) {
        no_store(json_resp(200, &json!({"deleted": true})))
    } else {
        fail(404, "Look nicht gefunden")
    }
}

// --- Raster (Batch) ---------------------------------------------------------

/// Kennt das Modell `seed`?
fn model_knows_seed(model: &str) -> bool {
    let Some((mrow, _)) = crate::core::models::resolve_model(model) else { return false };
    let routes = crate::core::routing::routes_for(mrow.i64("id"), None, None);
    routes.iter().any(|r| crate::ext::genmedia::caps::Caps::of_route(&crate::proxy::util::route_row(r)).is_some_and(|c| c.seed))
}

/// POST /api/studio/batch – 1 bis 4 Varianten nebeneinander: `n` gleiche oder `variants` mit eigenen Angaben.
async fn batch_handler(State(st): State<AppState>, req: Request) -> Response {
    let (info, body, headers) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (key, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let variants = match body.get("variants").and_then(Value::as_array).filter(|v| !v.is_empty()) {
        Some(v) => v.clone(),
        None => vec![json!({}); usize::try_from(body.get("n").and_then(Value::as_i64).unwrap_or(1)).unwrap_or(0)],
    };
    if !(1..=4).contains(&variants.len()) {
        return fail(400, "1 bis 4 Varianten");
    }
    let ctx = crate::ext::genmedia::api::Ctx::new(st.clone(), key.clone(), user.clone(), headers.clone());
    let mut unknown: Vec<String> = Vec::new();
    let mut tiles: Vec<Result<(Value, f64), String>> = Vec::new();
    for (i, v) in variants.iter().enumerate() {
        // Gemeinsames zuerst, Angaben der Variante darüber.
        let mut b = body.clone();
        if let (Some(o), Some(v)) = (b.as_object_mut(), v.as_object()) {
            o.remove("variants");
            o.remove("n");
            o.extend(v.iter().map(|(k, x)| (k.clone(), x.clone())));
        }
        match compilebody::prepare(user.i64("id"), &mut b) {
            Ok(u) => unknown = u,
            Err((_, m)) => {
                tiles.push(Err(m));
                continue;
            }
        }
        // Ohne eigenen Startwert je Kachel ein anderer, sonst sähen alle gleich aus.
        if (i > 0 || b.get("seed").is_none_or(Value::is_null)) && v.get("seed").is_none() {
            if model_knows_seed(b["model"].as_str().unwrap_or("")) {
                b["seed"] = json!(rand::random::<u32>() >> 1);
            } else if let Some(o) = b.as_object_mut() {
                o.remove("seed");
            }
        }
        tiles.push(match crate::ext::genmedia::api::estimate(&ctx, &b).await {
            Ok(e) => Ok((b, e.get("estimated_cost").and_then(Value::as_f64).unwrap_or(0.0))),
            Err((_, m, _)) => Err(m),
        });
    }
    if let Some(Err(m)) = tiles.iter().find(|t| t.is_err()).filter(|_| tiles.iter().all(Result::is_err)) {
        return fail(400, m);
    }
    // Reicht das Budget für alle zusammen? Sonst liefe nur ein Teil des Rasters.
    let total: f64 = tiles.iter().flatten().map(|(_, e)| e).sum();
    let (ok, why, guard) = crate::media_api::reserve(&user, &key, total);
    if !ok {
        return fail(429, &crate::brand::msg(&why));
    }
    // Die Reservierung bleibt, bis jeder Auftrag seine eigenen Kosten trägt. Sonst nähme ein paralleles Raster das Geld weg.
    let started = futures::future::join_all(tiles.iter().map(|t| async {
        match t {
            Ok((b, est)) => crate::ext::genmedia::api::start_reserved(&ctx, b, None, *est).await.map(|o| o.job).map_err(|(_, m, _)| m),
            Err(m) => Err(m.clone()),
        }
    }))
    .await;
    drop(guard);
    let out: Vec<Value> = started
        .iter()
        .zip(&tiles)
        .enumerate()
        .map(|(i, (job, t))| {
            let (b, est) = t.as_ref().map_or((None, 0.0), |(b, e)| (Some(b), *e));
            let model = b.and_then(|b| b["model"].as_str()).or_else(|| variants[i].get("model").and_then(Value::as_str)).or_else(|| body.get("model").and_then(Value::as_str)).unwrap_or("");
            match job {
                Ok(j) => json!({"index": i, "job_id": j.str("id"), "status": j.str("status"), "model": model, "media_kind": j.str("media_kind"), "estimated_cost": est, "error": Value::Null}),
                Err(m) => json!({"index": i, "job_id": Value::Null, "status": "failed", "model": model, "media_kind": media_kind_for_model(model), "estimated_cost": 0.0, "error": {"message": m}}),
            }
        })
        .collect();
    no_store(json_resp(201, &json!({"object": "studio.batch", "estimated_total": total, "currency": "USD", "tiles": out, "unknown_cast": unknown})))
}

fn media_kind_for_model(slug: &str) -> String {
    let Some((m, _)) = crate::core::models::resolve_model(slug) else { return "image".into() };
    let mods = m.opt_str("output_modalities").unwrap_or_default();
    for k in ["image", "video", "audio", "3d", "speech", "transcription"] {
        if mods.split(',').any(|x| x.trim() == k) {
            return k.to_string();
        }
    }
    "image".into()
}

// --- Artefakte --------------------------------------------------------------

/// GET /api/studio/artifacts
async fn list_artifacts(req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let rows = db::q("SELECT * FROM studio_artifacts WHERE user_id=? ORDER BY created_at DESC LIMIT ?", &[&user.i64("id"), &100]);
    no_store(json_resp(200, &json!({"data": rows.iter().map(artifacts::artifact_json).collect::<Vec<_>>()})))
}

/// POST /api/studio/artifacts
async fn upsert_artifact_h(req: Request) -> Response {
    let (info, body, _h) = match read_json(req).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match artifacts::upsert(user.i64("id"), &body) {
        Ok(r) => no_store(json_resp(200, &artifacts::artifact_json(&r))),
        Err(m) => fail(400, &m),
    }
}

/// GET /api/studio/artifacts/{id} (Metadaten)
async fn get_artifact(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    match artifacts::own_artifact(user.i64("id"), &id) {
        Some(r) => no_store(json_resp(200, &artifacts::artifact_json(&r))),
        None => fail(404, "Artefakt nicht gefunden"),
    }
}

/// DELETE /api/studio/artifacts/{id}
async fn delete_artifact_h(Path(id): Path<String>, req: Request) -> Response {
    let (parts, _b) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let (_k, user) = match auth::pg_auth(&info) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if artifacts::remove(user.i64("id"), &id) {
        no_store(json_resp(200, &json!({"deleted": true})))
    } else {
        fail(404, "Artefakt nicht gefunden")
    }
}

/// GET /api/studio/artifact/{id} – Sandbox-Auslieferung (eigene Sitzung nötig).
async fn serve_artifact(Path(id): Path<String>, req: ReqInfo) -> Response {
    let user = match auth::session_only(&req) {
        Ok(u) => u,
        Err(e) => return e,
    };
    match artifacts::own_artifact(user.i64("id"), &id) {
        Some(r) => artifacts::serve(&r),
        None => fail(404, "Artefakt nicht gefunden"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Eingesetzte Felder müssen gelesen werden, vorhandene bleiben.
    #[tokio::test]
    async fn form_fields_are_readable() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("content-type", axum::http::HeaderValue::from_static("multipart/form-data; boundary=xx"));
        let raw = "--xx\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.webm\"\r\n\r\nTON\r\n--xx--\r\n";
        let out = with_fields(raw.into(), &h, &[("model", Some("a/b")), ("language", None)]);
        let f = crate::media_api::form::parse(&h, Body::from(out.clone())).await.ok().expect("lesbar");
        assert_eq!(f.fields, vec![("model".to_string(), "a/b".to_string())]);
        assert_eq!(f.file("file").map(|x| x.data.clone()), Some("TON".into()));
        assert_eq!(with_fields(out.clone(), &h, &[("model", Some("c"))]), out);
    }
}
