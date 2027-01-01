//! Eingebaute MCP-Server `router` (`/mcp/router`, gebündelt als `router__...`).
//!
//! Jeder Aufruf läuft durch genau die Prüfungen des entsprechenden HTTP-Wegs:
//! Medien-Erzeugung über `genmedia::api` (Rechte am Modell, Geo/ZDR,
//! Endpoint-Regeln, Policies, Reserve, admit, Guardrails, Buchung beim
//! Abschluss), Bilder/Sprache zusätzlich über die vorhandenen
//! `/v1/images`- bzw. `/v1/audio`-Wege (`images_body`/`speech_body`), Suche
//! über den vorhandenen Such-Aufrufpfad, Prompts über `v3::prompts`, WASM
//! über die vorhandene Sandbox. Es wird hier nichts selbst gebucht bzw.
//! reserviert: `cost` ist der vom vorhandenen Weg gebuchte Betrag.

use axum::body::Bytes;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::genmedia::api as gapi;
use crate::ext::genmedia::caps::{Caps, caps_public};
use crate::ext::genmedia::store as gstore;
use crate::ext::mcpx::catalog::{Ctx, LocalServer, ToolOutcome};

use super::helpers::*;

/// Werkzeug-Definitionen des Router-Servers (inputSchema, outputSchema, annotations).
pub fn tools() -> Vec<Value> {
    let media_in = json!({
        "type": "object",
        "properties": {
            "model": {"type": "string", "description": "Model slug, e.g. author/model"},
            "mode": {"type": "string", "description": "Generation mode, e.g. text-to-image, text-to-video"},
            "prompt": {"type": "string"},
            "params": {"type": "object", "description": "Model parameters (duration, aspect_ratio, ...)"},
            "inputs": {"type": "array", "items": {"type": "object", "properties": {"role": {"type": "string"}, "url": {"type": "string", "description": "Public https URL, an earlier result (gen_.../content/0), or a library/attachment reference (asset_..., att_...)"}}, "required": ["role", "url"]}},
            "shot": {"type": "object", "description": "Optional structured direction: camera_move, camera_angle, focal_mm, aperture, light, style, negative; compiled into the best prompt for the model"},
            "n": {"type": "integer", "minimum": 1},
            "provider": {"type": "object"},
            "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 50, "description": "Wait up to this many seconds for videos (default 0 = return job id immediately)"},
            "idempotency_key": {"type": "string", "description": "Idempotency key: repeats with the same key return the existing job instead of starting (and paying) again"}
        },
        "required": ["model"]
    });
    let media_out = json!({
        "type": "object",
        "properties": {
            "id": {"type": "string"}, "status": {"type": "string"}, "model": {"type": "string"},
            "cost": {"type": "number"}, "content_urls": {"type": "array", "items": {"type": "string"}}
        }
    });
    let gen_out = json!({
        "type": "object",
        "properties": {"id": {"type": "string"}, "status": {"type": "string"}, "model": {"type": "string"}, "cost": {"type": "number"}, "content_urls": {"type": "array", "items": {"type": "string"}}, "error": {"type": "object"}}
    });
    vec![
        json!({"name": "list_models", "title": "List models", "description": "List media models you may use, with prices and capabilities. Optional kind filter (image/video/audio/3d) and text search.", "inputSchema": {"type": "object", "properties": {"kind": {"type": "string", "description": "image|video|audio|3d"}, "query": {"type": "string"}}}, "outputSchema": {"type": "object", "properties": {"models": {"type": "array"}}}, "annotations": {"readOnlyHint": true}}),
        json!({"name": "generate_image", "title": "Generate image", "description": "Generate an image. Uses the media generation path, or /v1/images if the model sits there. Small images (up to 4 MB) are returned inline.", "inputSchema": media_in.clone(), "outputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "status": {"type": "string"}, "cost": {"type": "number"}, "data": {"type": "array"}}}, "annotations": {"readOnlyHint": false, "destructiveHint": false}}),
        json!({"name": "generate_video", "title": "Generate video", "description": "Start a video generation. Returns the job id immediately; wait_seconds (max 50) optionally waits with progress notifications.", "inputSchema": media_in.clone(), "outputSchema": media_out.clone(), "annotations": {"readOnlyHint": false, "destructiveHint": false}}),
        json!({"name": "generate_3d", "title": "Generate 3D", "description": "Start a 3D generation via the media generation path.", "inputSchema": media_in.clone(), "outputSchema": media_out.clone(), "annotations": {"readOnlyHint": false, "destructiveHint": false}}),
        json!({"name": "generate_audio", "title": "Generate audio", "description": "Generate audio/speech. Uses the media generation path, or /v1/audio/speech if the model sits there.", "inputSchema": media_in.clone(), "outputSchema": media_out.clone(), "annotations": {"readOnlyHint": false, "destructiveHint": false}}),
        json!({"name": "estimate_media", "title": "Estimate media cost", "description": "Quote a media generation without starting it. Free.", "inputSchema": {"type": "object", "properties": {"model": {"type": "string"}, "mode": {"type": "string"}, "prompt": {"type": "string"}, "params": {"type": "object"}, "inputs": {"type": "array"}, "n": {"type": "integer"}}, "required": ["model"]}, "outputSchema": {"type": "object", "properties": {"model": {"type": "string"}, "estimated_cost": {"type": "number"}, "currency": {"type": "string"}, "provider": {"type": "string"}}}, "annotations": {"readOnlyHint": true}}),
        json!({"name": "get_generation", "title": "Check generation", "description": "Read the status of your own media generation job, with result links you may open with your key.", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}, "outputSchema": gen_out.clone(), "annotations": {"readOnlyHint": true}}),
        json!({"name": "cancel_generation", "title": "Cancel generation", "description": "Cancel your own media generation job. A confirmed provider cancellation refunds; an unconfirmed one keeps running and is billed normally.", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}, "outputSchema": gen_out, "annotations": {"readOnlyHint": false, "destructiveHint": true}}),
        json!({"name": "transcribe_audio", "title": "Transcribe audio", "description": "Transcribe audio from a public URL or your own file id (file_...) via the /v1/audio/transcriptions path.", "inputSchema": {"type": "object", "properties": {"model": {"type": "string"}, "url": {"type": "string"}, "file_id": {"type": "string"}, "language": {"type": "string"}, "prompt": {"type": "string"}}, "required": ["model"]}, "outputSchema": {"type": "object", "properties": {"text": {"type": "string"}, "cost": {"type": "number"}}}, "annotations": {"readOnlyHint": false}}),
        json!({"name": "web_search", "title": "Web search", "description": "Search the web through the configured search provider (/v1/search path, same rights, policies and billing).", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "max_results": {"type": "integer", "minimum": 1, "maximum": 20}}, "required": ["query"]}, "outputSchema": {"type": "object", "properties": {"provider": {"type": "string"}, "cost": {"type": "number"}}}, "annotations": {"readOnlyHint": false}}),
        json!({"name": "list_prompts", "title": "List prompts", "description": "List your own and public prompt templates.", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object", "properties": {"data": {"type": "array"}}}, "annotations": {"readOnlyHint": true}}),
        json!({"name": "get_prompt", "title": "Read prompt", "description": "Render one of your own or a public prompt template with variables.", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "version": {"type": "integer"}, "variables": {"type": "object"}}, "required": ["id"]}, "outputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}, "annotations": {"readOnlyHint": true}}),
        json!({"name": "get_credits", "title": "Read balance", "description": "Your key's balance, limits and usage in the current period. Read-only.", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object", "properties": {"key_id": {"type": "integer"}, "limit_cost": {}, "spent_period_usd": {"type": "number"}, "remaining_usd": {}}}, "annotations": {"readOnlyHint": true}}),
        json!({"name": "run_wasm", "title": "Run WASM", "description": "Run a WASM module in the sandbox (only when the sandbox is enabled). Same checks as POST /api/v1/sandbox/wasm.", "inputSchema": {"type": "object", "properties": {"wasm_b64": {"type": "string"}, "export": {"type": "string"}, "input": {}, "a": {"type": "integer"}, "b": {"type": "integer"}, "fuel_limit": {"type": "integer"}}, "required": ["wasm_b64"]}, "outputSchema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "result": {}}}, "annotations": {"readOnlyHint": false}}),
    ]
}

/// Eingebaute Router-Server.
#[derive(Clone, Copy)]
pub struct RouterServer;

fn has_genmedia_route(ctx: &Ctx, model_slug: &str) -> bool {
    let Some((m, _)) = crate::core::models::resolve_model(model_slug) else { return false };
    routes_of(ctx, m.i64("id")).iter().any(|(disp, _)| Caps::of_route(disp).is_some())
}

fn has_plain_route(ctx: &Ctx, model_slug: &str) -> bool {
    let Some((m, _)) = crate::core::models::resolve_model(model_slug) else { return false };
    !routes_of(ctx, m.i64("id")).is_empty()
}

/// Anfrage für `genmedia`: Modell-Optionen bleiben in `params`, Verweise, Besetzung und Kamera-Angaben werden übersetzt.
fn media_body(ctx: &Ctx, args: &Value, kind: Option<&str>) -> Result<Value, ToolOutcome> {
    let mut b = serde_json::Map::new();
    for k in ["model", "mode", "prompt", "negative_prompt", "params", "inputs", "n", "seed", "provider", "shot", "look_id"] {
        if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
            b.insert(k.into(), v.clone());
        }
    }
    if let Some(k) = kind {
        b.insert("kind".into(), json!(k));
    }
    let mut b = Value::Object(b);
    match crate::ext::studio::compilebody::prepare(ctx.user.i64("id"), &mut b) {
        Ok(_) => Ok(b),
        Err((s, m)) => Err(err(s, m)),
    }
}

/// Läuft dieses Werkzeug für das Modell über den einfachen Weg (`/v1/images`, `/v1/audio/speech`)?
fn is_plain(ctx: &Ctx, tool: &str, model: &str) -> bool {
    matches!(tool, "generate_image" | "generate_audio") && !has_genmedia_route(ctx, model) && has_plain_route(ctx, model)
}

/// Voraussichtliche Kosten eines `generate_…`-Aufrufs. `None` = unbekannt (Modell, Eingabe oder Preis passt nicht).
pub async fn estimate(ctx: &Ctx, tool: &str, args: &Value) -> Option<f64> {
    let model = s(args.get("model")?);
    if is_plain(ctx, tool, &model) {
        let mut b = gen_body(args);
        if tool == "generate_image" {
            return Some(plain_estimate_image(ctx, &b, &model)).filter(|e| *e > 0.0);
        }
        b["input"] = args.get("input").or_else(|| args.get("prompt")).cloned().unwrap_or(Value::Null);
        return Some(plain_estimate_speech(ctx, &b, &model)).filter(|e| *e > 0.0);
    }
    let b = media_body(ctx, args, tool.strip_prefix("generate_")).ok()?;
    gapi::estimate(&gen_ctx(ctx), &b).await.ok()?.get("estimated_cost").and_then(Value::as_f64)
}

/// Anfrage für die einfachen Wege: dort liegen die Optionen auf oberster Ebene.
fn gen_body(args: &Value) -> Value {
    let mut b = serde_json::Map::new();
    for k in ["model", "mode", "prompt", "n", "provider", "start_frame", "end_frame", "reference", "image", "voice", "input", "response_format", "speed", "instructions", "language", "temperature"] {
        if let Some(v) = args.get(k) { b.insert(k.to_string(), v.clone()); }
    }
    if let Some(p) = args.get("params").and_then(Value::as_object) {
        for (k, v) in p { b.insert(k.clone(), v.clone()); }
    }
    if let Some(i) = args.get("inputs") { b.insert("inputs".into(), i.clone()); }
    Value::Object(b)
}

/// Ergebnis-Links, die der Aufrufer mit seinem Key öffnen kann (eigene
/// genmedia-Inhalte über unseren Proxy, nie Anbieter-URLs).
fn content_links(job: &Row) -> Vec<String> {
    let id = job.str("id");
    let outs = gstore::copied_outputs(id);
    if !outs.is_empty() {
        return outs.iter().map(|o| format!("/v1/media/generations/{}/content/{}", id, o.i64("idx"))).collect();
    }
    let n = gstore::outputs_of(job).len() as i64;
    (0..n.max(if job.str("status") == "completed" { 1 } else { 0 }))
        .map(|i| format!("/v1/media/generations/{id}/content/{i}"))
        .collect()
}

fn job_structured(job: &Row) -> Value {
    let status = job.str("status");
    let mut o = json!({
        "id": job.str("id"), "status": status, "model": job.str("model"),
        "mode": job.str("mode"), "cost": job.f64("cost"),
        "provider": job.str("driver"),
    });
    if status == "completed" {
        o["content_urls"] = json!(content_links(job));
    }
    if let Some(e) = job.opt_str("error").filter(|s| !s.is_empty()) {
        o["error"] = json!({"message": e});
    }
    if let Some(p) = job.opt_f64("progress").filter(|x| *x != 0.0) {
        o["progress"] = json!(p);
    }
    o
}

async fn wait_job(ctx: &Ctx, job_id: &str, wait_seconds: u64) -> Row {
    let gc = gen_ctx(ctx);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_seconds);
    loop {
        match gapi::status(&gc, job_id).await {
            Ok(j) => {
                let st = j.str("status").to_string();
                if matches!(st.as_str(), "completed" | "failed" | "blocked" | "canceled" | "expired") || std::time::Instant::now() >= deadline {
                    return j;
                }
            }
            Err(_) => return gstore::job_by_id(job_id).unwrap_or_default(),
        }
        if std::time::Instant::now() >= deadline { break; }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
    gstore::job_by_id(job_id).unwrap_or_default()
}

async fn gen_generate(ctx: &Ctx, tool: &str, args: &Value, kind: &str) -> ToolOutcome {
    let model = s(args.get("model").unwrap_or(&Value::Null));
    if model.is_empty() { return err(400, "Feld 'model' fehlt"); }
    let gc = gen_ctx(ctx);
    let body = match media_body(ctx, args, Some(kind)) {
        Ok(b) => b,
        Err(o) => return o,
    };
    match gapi::estimate(&gc, &body).await {
        Ok(est) => {
            let e = est.get("estimated_cost").and_then(Value::as_f64).unwrap_or(0.0);
            if let Err(o) = confirm_gate(ctx, tool, e, args) { return o; }
        }
        Err(e) => return api_err(e),
    }
    let wait = args.get("wait_seconds").and_then(Value::as_u64).unwrap_or(0).min(50);
    let idem = args.get("idempotency_key").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string);
    match gapi::start(&gc, &body, idem.as_deref()).await {
        Ok(out) => {
            let job_id = out.job.str("id").to_string();
            let mut job = out.job.clone();
            if wait > 0 && !matches!(job.str("status"), "completed" | "failed" | "blocked" | "canceled" | "expired") {
                job = wait_job(ctx, &job_id, wait).await;
            }
            let st = job_structured(&job);
            let mut blocks: Vec<Value> = Vec::new();
            if kind == "image" && job.str("status") == "completed" {
                let copied = gstore::copied_outputs(&job_id);
                for u in content_links(&job) {
                    let idx = u.rsplit('/').next().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
                    match copied.iter().find(|o| o.i64("idx") == idx) {
                        Some(o) => {
                            let path = o.str("file_path");
                            let mut done = false;
                            if let Ok(bytes) = tokio::fs::read(&path).await
                                && bytes.len() <= 4 * 1024 * 1024 {
                                    use base64::Engine;
                                    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                                    let mime = o.opt_str("content_type").filter(|c| !c.is_empty()).unwrap_or("image/png");
                                    blocks.push(json!({"type": "image", "data": b64, "mimeType": mime}));
                                    done = true;
                                }
                            if !done {
                                blocks.push(json!({"type": "resource_link", "uri": u, "name": format!("image-{idx}")}));
                            }
                        }
                        None => blocks.push(json!({"type": "resource_link", "uri": u, "name": format!("image-{idx}")})),
                    }
                }
            }
            let cost = job.f64("cost");
            let text = format!("Generation {} ({})", job.str("id"), job.str("status"));
            if blocks.is_empty() {
                ok(st, Some(text), cost)
            } else {
                ok_with_content(st, blocks, text, cost)
            }
        }
        Err(e) => api_err(e),
    }
}

/// Schätzung für den /v1/images-Weg (vorhandene Funktion, beste passende Route).
fn plain_estimate_image(ctx: &Ctx, body: &Value, model: &str) -> f64 {
    let host = ctx.host.clone();
    match crate::media_api::model_routes_host_wish(&ctx.key, &ctx.user, &json!(model), "image", Some(&host), ctx.wish.as_deref()) {
        Ok((_m, routes)) => routes.iter().map(|r| crate::media_api::est_image(r, body)).fold(0.0f64, f64::max),
        Err(_) => 0.0,
    }
}

fn plain_estimate_speech(ctx: &Ctx, body: &Value, model: &str) -> f64 {
    let host = ctx.host.clone();
    match crate::media_api::model_routes_host_wish(&ctx.key, &ctx.user, &json!(model), "speech", Some(&host), ctx.wish.as_deref()) {
        Ok((_m, routes)) => routes.iter().map(|r| crate::media_api::est_speech(r, body, None)).fold(0.0f64, f64::max),
        Err(_) => 0.0,
    }
}

async fn plain_image(ctx: &Ctx, tool: &str, args: &Value) -> ToolOutcome {
    let model = s(args.get("model").unwrap_or(&Value::Null));
    if model.is_empty() { return err(400, "Feld 'model' fehlt"); }
    if let Err(o) = pre_paid(ctx, &model) { return o; }
    let mut body = gen_body(args);
    if body.get("response_format").is_none()
        && let Some(o) = body.as_object_mut() { o.insert("response_format".into(), json!("url")); }
    // Schätzung VOR dem Aufruf (vorhandene Schätzfunktion), Freigabe, dann erst bezahlen.
    let est = plain_estimate_image(ctx, &body, &model);
    if let Err(o) = confirm_gate(ctx, tool, est, args) { return o; }
    let rq = rq_of(ctx, "/v1/images/generations");
    let resp = crate::media_api::images::images_body(&ctx.st, &rq, (ctx.key.clone(), ctx.user.clone()), axum::body::Body::from(Bytes::from(crate::pyjson::dumps(&body)))).await;
    match read_response(resp, 32 * 1024 * 1024).await {
        Ok((status, _h, bytes)) => {
            if status >= 400 {
                let t = String::from_utf8_lossy(&bytes).chars().take(400).collect::<String>();
                return err(status, t);
            }
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let genid = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let cost = v.pointer("/usage/cost").and_then(Value::as_f64).unwrap_or(0.0);
            let cost = if cost > 0.0 { cost } else { cost_by_genid(&genid) };
            let data = v.get("data").cloned().unwrap_or(json!([]));
            let mut blocks: Vec<Value> = Vec::new();
            if let Some(arr) = data.as_array() {
                for it in arr {
                    if let Some(b64) = it.get("b64_json").and_then(Value::as_str)
                        && crate::ext::genmedia::driver::decode_b64(b64, 4 * 1024 * 1024).is_ok()
                    {
                        let mime = it.get("media_type").and_then(Value::as_str).unwrap_or("image/png");
                        blocks.push(json!({"type": "image", "data": b64, "mimeType": mime}));
                        continue;
                    }
                    if let Some(u) = it.get("url").and_then(Value::as_str) {
                        blocks.push(json!({"type": "resource_link", "uri": u}));
                    }
                }
            }
            // Bilddaten nur einmal schicken (als Bild-Block), nicht noch einmal im strukturierten Teil.
            let mut data = data;
            for it in data.as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut) {
                it.remove("b64_json");
            }
            let st = json!({"id": genid, "status": "completed", "model": model, "cost": cost, "data": data});
            if blocks.is_empty() {
                ok(st, Some("Bild erzeugt".into()), cost)
            } else {
                ok_with_content(st, blocks, "Bild erzeugt".into(), cost)
            }
        }
        Err(o) => o,
    }
}

async fn plain_speech(ctx: &Ctx, tool: &str, args: &Value) -> ToolOutcome {
    let model = s(args.get("model").unwrap_or(&Value::Null));
    if model.is_empty() { return err(400, "Feld 'model' fehlt"); }
    if let Err(o) = pre_paid(ctx, &model) { return o; }
    let mut body = gen_body(args);
    if body.get("input").is_none()
        && let Some(p) = args.get("prompt")
            && let Some(o) = body.as_object_mut() { o.insert("input".into(), p.clone()); }
    let est = plain_estimate_speech(ctx, &body, &model);
    if let Err(o) = confirm_gate(ctx, tool, est, args) { return o; }
    let rq = rq_of(ctx, "/v1/audio/speech");
    let resp = crate::media_api::speech::speech_body(&ctx.st, &rq, (ctx.key.clone(), ctx.user.clone()), axum::body::Body::from(Bytes::from(crate::pyjson::dumps(&body)))).await;
    match read_response(resp, 32 * 1024 * 1024).await {
        Ok((status, headers, bytes)) => {
            if status >= 400 {
                let t = String::from_utf8_lossy(&bytes).chars().take(400).collect::<String>();
                return err(status, t);
            }
            let genid = headers.get("x-generation-id").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let cost = headers.get("x-llmrouter-cost").and_then(|v| v.to_str().ok()).and_then(|t| t.trim().parse::<f64>().ok()).unwrap_or(0.0);
            let cost = if cost > 0.0 { cost } else { cost_by_genid(&genid) };
            let ct = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("audio/mpeg").to_string();
            let st = json!({"id": genid, "status": "completed", "model": model, "cost": cost, "content_type": ct, "bytes": bytes.len()});
            if bytes.len() <= 4 * 1024 * 1024 {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                let blocks = vec![json!({"type": "audio", "data": b64, "mimeType": ct})];
                ok_with_content(st, blocks, "Audio erzeugt".into(), cost)
            } else {
                ok(st, Some("Audio erzeugt".into()), cost)
            }
        }
        Err(o) => o,
    }
}

/// Größte Audio-Datei für `transcribe_audio`.
const MAX_AUDIO: usize = 25 << 20;

async fn call_tool(ctx: Ctx, tool: &str, args: Value) -> ToolOutcome {
    match tool {
        "list_models" => {
            let kind_f = s(args.get("kind").unwrap_or(&Value::Null)).to_ascii_lowercase();
            let query = s(args.get("query").unwrap_or(&Value::Null)).to_ascii_lowercase();
            // Dieselben Filter wie /v1/models (permitted_filter, Key-Pflicht über duties,
            // Geo/ZDR, Endpoint-Scope) – alle Arten, nicht nur Medien-Caps.
            let rq = crate::proxy::util::Rq { headers: ctx.headers.clone().unwrap_or_default(), path: "/v1/models".into(), query: vec![("output_modalities".into(), "all".into())] };
            let payload = crate::proxy::models::models_payload_for_key(&rq, Some(&ctx.user), Some(&ctx.key), &["text"], &ctx.host);
            // Key-Modellgrenze (allowed_models am Key) wie key_state: Liste darauf schneiden.
            let key_allow: Option<Vec<String>> = ctx.key.opt_str("allowed_models").filter(|t| !t.is_empty())
                .map(|t| serde_json::from_str::<Vec<String>>(t).unwrap_or_default());
            let mut out: Vec<Value> = Vec::new();
            if let Some(arr) = payload.get("data").and_then(Value::as_array) {
                for e in arr {
                    let id = e.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                    if id.is_empty() { continue; }
                    if let Some(allow) = &key_allow
                        && !allow.is_empty() && !allow.iter().any(|p| crate::autorouter::glob_match(p, &id)) { continue; }
                    if !query.is_empty() && !id.to_ascii_lowercase().contains(&query) { continue; }
                    let om = e.pointer("/architecture/output_modalities/0").and_then(Value::as_str).unwrap_or("text").to_string();
                    if !kind_f.is_empty() && kind_f != om.to_ascii_lowercase() && kind_f != "all" { continue; }
                    // genmedia-Fähigkeiten/Preis zusätzlich anhängen, wenn vorhanden.
                    let mut item = e.clone();
                    if let Some((m, _)) = crate::core::models::resolve_model(&id) {
                        for (disp, _raw) in routes_of(&ctx, m.i64("id")) {
                            if let Some(caps) = Caps::of_route(&disp) {
                                if let Some(o) = item.as_object_mut() {
                                    o.insert("modes".into(), json!(caps.modes.iter().map(|x| x.as_str()).collect::<Vec<_>>()));
                                    o.insert("capabilities".into(), caps_public(&caps));
                                    if let Some((a, per)) = crate::ext::genmedia::caps::gen_price_of(&disp) {
                                        o.insert("gen_price".into(), json!({"amount": a, "per": per}));
                                    }
                                }
                                break;
                            }
                        }
                    }
                    out.push(item);
                }
            }
            ok(json!({"models": out}), None, 0.0)
        }
        "generate_image" | "generate_video" | "generate_3d" | "generate_audio" => {
            let model = s(args.get("model").unwrap_or(&Value::Null));
            if model.is_empty() { return err(400, "Feld 'model' fehlt"); }
            let kind = match tool { "generate_image" => "image", "generate_video" => "video", "generate_3d" => "3d", _ => "audio" };
            if is_plain(&ctx, tool, &model) {
                return if kind == "image" { plain_image(&ctx, tool, &args).await } else { plain_speech(&ctx, tool, &args).await };
            }
            gen_generate(&ctx, tool, &args, kind).await
        }
        "estimate_media" => {
            let model = s(args.get("model").unwrap_or(&Value::Null));
            if let Some(t) = ["generate_image", "generate_audio"].into_iter().find(|t| is_plain(&ctx, t, &model)) {
                return match estimate(&ctx, t, &args).await {
                    Some(e) => ok(json!({"model": model, "estimated_cost": e, "currency": "USD"}), None, 0.0),
                    None => err(402, "Preis für dieses Modell ist nicht hinterlegt"),
                };
            }
            let body = match media_body(&ctx, &args, None) {
                Ok(b) => b,
                Err(o) => return o,
            };
            match gapi::estimate(&gen_ctx(&ctx), &body).await {
                Ok(v) => ok(v, None, 0.0),
                Err(e) => api_err(e),
            }
        }
        "get_generation" => {
            let id = s(args.get("id").unwrap_or(&Value::Null));
            if id.is_empty() { return err(400, "Feld 'id' fehlt"); }
            let gc = gen_ctx(&ctx);
            match gapi::status(&gc, &id).await {
                Ok(job) => ok(job_structured(&job), None, 0.0),
                Err(e) => api_err(e),
            }
        }
        "cancel_generation" => {
            let id = s(args.get("id").unwrap_or(&Value::Null));
            if id.is_empty() { return err(400, "Feld 'id' fehlt"); }
            let gc = gen_ctx(&ctx);
            match gapi::cancel(&gc, &id).await {
                Ok(job) => ok(job_structured(&job), None, job.f64("cost")),
                Err(e) => api_err(e),
            }
        }
        "transcribe_audio" => {
            let model = s(args.get("model").unwrap_or(&Value::Null));
            if model.is_empty() { return err(400, "Feld 'model' fehlt"); }
            if let Err(o) = pre_paid(&ctx, &model) { return o; }
            let (raw, fmt): (Vec<u8>, String) = if let Some(fid) = args.get("file_id").and_then(Value::as_str).filter(|x| !x.trim().is_empty()) {
                let f = fid.trim().to_string();
                if !crate::oai_store::common::own_file(ctx.user.i64("id"), &f) {
                    return err(404, "Unbekannte oder fremde Datei-ID");
                }
                let size = db::q1("SELECT LENGTH(content) n FROM files WHERE id=?", &[&f]).map_or(0, |r| r.i64("n"));
                if size > MAX_AUDIO as i64 { return err(413, format!("Audio-Datei zu groß (max. {} MB)", MAX_AUDIO >> 20)); }
                let bytes: Vec<u8> = db::with_conn(|c| {
                    Ok(c.query_row("SELECT content FROM files WHERE id=? AND user_id=?", rusqlite::params![f, ctx.user.i64("id")], |r| {
                        Ok(r.get_ref(0)?.as_bytes().ok().map(<[u8]>::to_vec))
                    }).ok().flatten().unwrap_or_default())
                }).unwrap_or_default();
                if bytes.is_empty() { return err(410, "Datei ist leer oder nicht mehr verfügbar"); }
                let fmt = if bytes.starts_with(b"RIFF") { "wav".to_string() } else { "mp3".to_string() };
                (bytes, fmt)
            } else if let Some(u) = args.get("url").and_then(Value::as_str).filter(|x| !x.trim().is_empty()) {
                let u = u.trim().to_string();
                let parsed = match url::Url::parse(&u) { Ok(p) => p, Err(_) => return err(400, "url ist keine gültige Adresse") };
                if crate::net::public::check_url(&parsed).is_err() { return err(403, "Nur öffentliche https-Adressen erlaubt"); }
                let client = crate::net::public::client();
                let resp = match client.get(parsed.clone()).timeout(std::time::Duration::from_secs(30)).send().await {
                    Ok(r) => r,
                    Err(_) => return err(502, "Audio-URL nicht erreichbar"),
                };
                if !resp.status().is_success() { return err(502, format!("Audio-URL antwortete mit HTTP {}", resp.status().as_u16())); }
                let bytes = match crate::proxy::util::read_limited(resp, MAX_AUDIO).await {
                    Ok(b) => b,
                    Err(e) => return err(502, e),
                };
                let fmt = parsed.path().rsplit('.').next().filter(|x| !x.is_empty() && x.len() <= 5).unwrap_or("mp3").to_ascii_lowercase();
                (bytes, fmt)
            } else {
                return err(400, "url oder file_id fehlt");
            };
            use base64::Engine;
            let mut body = json!({"model": model, "input_audio": {"data": base64::engine::general_purpose::STANDARD.encode(&raw), "format": fmt}});
            if let Some(l) = args.get("language") { body["language"] = l.clone(); }
            if let Some(p) = args.get("prompt") { body["prompt"] = p.clone(); }
            if let Some(m) = args.get("response_format") { body["response_format"] = m.clone(); }
            let rq = rq_of(&ctx, "/v1/audio/transcriptions");
            let resp = crate::media_api::stt::transcriptions_body(&ctx.st, &rq, (ctx.key.clone(), ctx.user.clone()), axum::body::Body::from(Bytes::from(crate::pyjson::dumps(&body)))).await;
            match read_response(resp, 8 * 1024 * 1024).await {
                Ok((status, _headers, bytes)) => {
                    if status >= 400 {
                        let t = String::from_utf8_lossy(&bytes).chars().take(400).collect::<String>();
                        return err(status, t);
                    }
                    let text = String::from_utf8_lossy(&bytes).to_string();
                    let v: Value = serde_json::from_slice(&bytes).unwrap_or(json!({"text": text}));
                    let genid = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                    let cost = v.pointer("/usage/cost").and_then(Value::as_f64).unwrap_or(0.0);
                    let cost = if cost > 0.0 { cost } else { cost_by_genid(&genid) };
                    let txt = v.get("text").and_then(Value::as_str).map(|t| t.to_string()).unwrap_or(text);
                    ok(json!({"text": txt, "cost": cost, "model": model}), Some(txt), cost)
                }
                Err(o) => o,
            }
        }
        "web_search" => {
            let query = s(args.get("query").unwrap_or(&Value::Null));
            if query.is_empty() || query.len() > 2000 { return err(400, "query muss 1..=2000 Zeichen lang sein"); }
            let max_results = args.get("max_results").and_then(Value::as_u64).unwrap_or(5).clamp(1, 20);
            let headers = ctx.headers.clone().unwrap_or_default();
            let (status, v, cost) = crate::ext::v3::search::run_search_inner(&ctx.st, &ctx.key, &ctx.user, &headers, json!({"query": query, "max_results": max_results})).await;
            if status >= 400 {
                let t = v.get("error").and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("Suche fehlgeschlagen").to_string();
                return err(status, t);
            }
            let mut st = v.clone();
            if let Some(o) = st.as_object_mut() { o.insert("cost".into(), json!(cost)); }
            ok(st, None, cost)
        }
        "list_prompts" => {
            if let Err(d) = crate::core::gate::check(&ctx.key, &ctx.user, crate::core::gate::Use::Read, None, false) {
                return err(d.status, crate::brand::msg(&d.why));
            }
            let uid = ctx.user.i64("id");
            let rows = db::q(
                "SELECT p.id, p.slug, p.name, p.is_public, p.created_at, \
                 (SELECT MAX(version) FROM prompt_versions v WHERE v.prompt_id=p.id) AS latest_version, \
                 (SELECT version FROM prompt_versions v WHERE v.prompt_id=p.id AND v.is_prod=1 ORDER BY version DESC LIMIT 1) AS prod_version \
                 FROM prompts p WHERE p.user_id=? OR p.is_public=1 ORDER BY p.slug",
                &[&uid],
            );
            let data: Vec<Value> = rows.iter().map(|r| json!({
                "id": r.i64("id"), "slug": r.str("slug"), "name": r.str("name"),
                "is_public": r.i64("is_public") == 1,
                "latest_version": r.opt_i64("latest_version"), "prod_version": r.opt_i64("prod_version"),
            })).collect();
            ok(json!({"data": data}), None, 0.0)
        }
        "get_prompt" => {
            if let Err(d) = crate::core::gate::check(&ctx.key, &ctx.user, crate::core::gate::Use::Read, None, false) {
                return err(d.status, crate::brand::msg(&d.why));
            }
            let id = s(args.get("id").unwrap_or(&Value::Null));
            if id.is_empty() { return err(400, "Feld 'id' fehlt"); }
            let mut spec = json!({"id": id});
            if let Some(v) = args.get("version") { spec["version"] = v.clone(); }
            if let Some(v) = args.get("variables") { spec["variables"] = v.clone(); }
            match crate::ext::v3::prompts::resolve_for_user(ctx.user.i64("id"), &spec) {
                Ok(text) => ok(json!({"text": text}), Some(text), 0.0),
                Err(e) => err(404, e),
            }
        }
        "get_credits" => {
            if crate::ext::v3::ephemeral::is_ephemeral_key_row(&ctx.key) {
                let row = db::q1("SELECT * FROM ephemeral_keys WHERE key_hash=?", &[&ctx.key.str("key_hash")]);
                let (max_cost, used) = row.as_ref().map(|r| (r.opt_f64("max_cost"), r.f64("used_cost"))).unwrap_or((None, 0.0));
                return ok(json!({
                    "key_id": ctx.key.i64("id"), "ephemeral": true,
                    "limit_cost": max_cost, "spent_period_usd": used,
                    "remaining_usd": max_cost.map(|m| (m - used).max(0.0)),
                }), None, 0.0);
            }
            if let Err(d) = crate::core::gate::check(&ctx.key, &ctx.user, crate::core::gate::Use::Read, None, false) {
                return err(d.status, crate::brand::msg(&d.why));
            }
            let ku = crate::core::key_usage(&ctx.key);
            let lim = ctx.key.opt_f64("limit_cost").filter(|x| *x != 0.0);
            let spent = ku.f64("cost");
            ok(json!({
                "key_id": ctx.key.i64("id"), "ephemeral": false,
                "limit_cost": lim, "limit_reset": ctx.key.opt_str("limit_reset"),
                "spent_period_usd": spent, "spent_tokens_period": ku.i64("t"),
                "requests_period": ku.i64("n"),
                "remaining_usd": lim.map(|l| (l - spent).max(0.0)),
                "month_spent_usd": crate::core::month_usage(ctx.user.i64("id"), None).f64("cost"),
                "month_limit_usd": ctx.user.opt_f64("monthly_cost_limit").filter(|x| *x != 0.0),
            }), None, 0.0)
        }
        "run_wasm" => {
            if crate::db::get_setting("wasm_sandbox_on") != "1" {
                return err(403, "Die WASM-Sandbox ist ausgeschaltet – der Admin muss sie einschalten (Admin -> Enterprise)");
            }
            let b64 = s(args.get("wasm_b64").unwrap_or(&Value::Null));
            if b64.is_empty() { return err(400, "Feld 'wasm_b64' fehlt"); }
            let mut body = json!({"wasm_b64": b64});
            for k in ["export", "input", "a", "b", "fuel_limit"] {
                if let Some(v) = args.get(k) { body[k] = v.clone(); }
            }
            let headers = ctx.headers.clone().unwrap_or_default();
            let raw = crate::pyjson::dumps(&body);
            let (status, v) = crate::ext::v3::wasm_sandbox::run_wasm_inner(&ctx.key, &ctx.user, &headers, raw.as_bytes()).await;
            if status >= 400 {
                let t = v.get("error").and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("WASM fehlgeschlagen").to_string();
                return err(status, t);
            }
            ok(json!({"ok": true, "result": v.get("result").cloned().unwrap_or(Value::Null)}), None, 0.0)
        }
        _ => err(404, format!("Unbekanntes Werkzeug {tool}")),
    }
}

impl LocalServer for RouterServer {
    fn alias(&self) -> &str { "router" }

    fn tools(&self) -> Vec<Value> { tools() }

    fn visible(&self, ctx: &Ctx) -> bool {
        if crate::ext::api_extra::is_mgmt(&ctx.key) { return false; }
        if ctx.endpoint == "/mcp/admin" { return false; }
        if super::manual_server("router") { return false; }
        true
    }

    fn call(&self, ctx: Ctx, tool: &str, args: Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolOutcome> + Send>> {
        let tool = tool.to_string();
        Box::pin(async move { call_tool(ctx, &tool, args).await })
    }
}
