//! Runway-Treiber (Dev-API `https://api.dev.runwayml.com`, Doku: `runway/`).
//!
//! - Auth: `Authorization: Bearer <RUNWAYML_API_SECRET>` + Pflicht-Header
//!   `X-Runway-Version: 2024-11-06` auf **jeder** Anfrage.
//! - Generierung ist async: `POST /v1/text_to_video|image_to_video|text_to_image|
//!   video_to_video|video_upscale|image_upscale|text_to_speech|text_to_music|
//!   sound_effect` → `{id, estimatedCost}`; Status `GET /v1/tasks/{id}`
//!   (`PENDING`/`THROTTLED`/`RUNNING`/`SUCCEEDED`/`FAILED`/`CANCELLED`,
//!   `output[]`, `cost.credits`, `estimatedCost.credits`, `failureCode`).
//!   Ergebnis-URLs laufen in 24–48 h aus – der Worker kopiert sofort.
//! - Der Body ist je `model` eine eigene Form (OpenAPI `oneOf`); die Route
//!   trägt den Endpunkt in `caps.endpoint` und `model` in `upstream_model`.
//!   Wir setzen nur Felder, die die Fähigkeiten der Route führen.
//! - Kosten: die Aufgaben-Antwort meldet `cost.credits`/`estimatedCost.credits`
//!   (1 Credit = $0.01, Doku: Pricing). Fehlzeiten werden nie erfunden:
//!   ohne `estimatedCost` gilt die Preisregel der Route.
//! - Webhooks: in den heruntergeladenen Dokumenten **kein** Webhook-Endpunkt
//!   und keine Signatur beschrieben → wir nehmen keinen Webhook an (nur
//!   Polling), melden keinen an.
//! - Katalog: `GET /v1/model_catalog?includeSchema=true&includePrice=true`
//!   (Modelle je Endpunkt, `inputSchema`, `price`) – daraus Fähigkeiten+Preis.
use axum::http::{HeaderMap, Method};
use serde_json::{Map, Value, json};

use crate::db::Row;
use crate::ext::genmedia::caps::{MediaKind, Mode};
use crate::ext::genmedia::driver::*;

pub struct RunwayDriver;

/// API-Version fest (Doku: `api_details_versioning` + OpenAPI-Parameter).
const RW_VERSION: &str = "2024-11-06";
/// 1 Credit = $0.01 (Doku: Pricing, „minimum payment of $10 (at $0.01 per credit)“).
const CREDIT_USD: f64 = 0.01;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![
        ("Authorization".to_string(), format!("Bearer {key}")),
        ("X-Runway-Version".to_string(), RW_VERSION.to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ]
}

fn credits_of(v: &Value) -> Option<f64> {
    v.pointer("/cost/credits").and_then(Value::as_f64).filter(|x| *x > 0.0 && x.is_finite())
}

/// Fehler-Kategorien (Doku: errors_errors + errors_task_failures):
/// Inhalt blockiert (SAFETY.*/INPUT_PREPROCESSING.SAFETY), Guthaben leer
/// (Credits), zu schnell (429), vorübergehend (5xx/INTERNAL/THIRD_PARTY).
fn classify(http: u16, v: &Value, failure_code: Option<&str>) -> (u16, bool) {
    let fc = failure_code.unwrap_or("").to_ascii_uppercase();
    if fc.starts_with("SAFETY") || fc.starts_with("INPUT_PREPROCESSING.SAFETY") {
        return (400, true);
    }
    if http == 402 {
        return (402, false);
    }
    let msg = error_text(v, "").to_ascii_lowercase();
    if msg.contains("credit") || msg.contains("balance") || msg.contains("insufficient") {
        return (402, false);
    }
    if http == 429 {
        return (429, false);
    }
    if (500..600).contains(&http) {
        return (502, false);
    }
    (if (400..500).contains(&http) { http } else { 502 }, false)
}

fn err_of(code: u16, v: &Value, retry: Option<f64>) -> DriverError {
    let (st, blocked) = classify(code, v, None);
    let msg = error_text(v, "Anbieter lehnte die Anfrage ab");
    DriverError {
        status: st,
        message: if blocked { format!("Inhalt vom Anbieter blockiert: {msg}") } else { msg },
        retry_after: retry,
        accepted: false,
        never_sent: false,
    }
}

/// Endpunkt der Route: `caps.endpoint`, sonst aus der Arbeitsweise.
fn endpoint_of(req: &GenRequest) -> String {
    let e = req.caps.endpoint.trim().trim_matches('/');
    if !e.is_empty() {
        return if e.starts_with("v1/") { format!("/{e}") } else { format!("/v1/{e}") };
    }
    match req.mode.as_str() {
        "image-to-video" => "/v1/image_to_video".into(),
        "text-to-image" | "image-to-image" | "edit" | "inpaint" | "outpaint" => "/v1/text_to_image".into(),
        "video-to-video" => "/v1/video_to_video".into(),
        "upscale" => "/v1/video_upscale".into(),
        "extend" => "/v1/video_to_video".into(),
        "text-to-audio" => "/v1/text_to_speech".into(),
        "lip-sync" => "/v1/character_performance".into(),
        _ => "/v1/text_to_video".into(),
    }
}

/// Anfrage-Körper: `promptText`, `model`, Parameter aus den Fähigkeiten,
/// Eingaben als `uri`-Objekten (Doku: assets_inputs).
fn build_body(req: &GenRequest) -> Value {
    let mut b = Map::new();
    b.insert("model".into(), json!(req.upstream_model));
    if let Some(p) = &req.prompt {
        b.insert("promptText".into(), json!(p));
    }
    for p in &req.caps.params {
        if p.name == "prompt" || p.name == "n" {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    let mut start: Option<String> = None;
    let mut end: Option<String> = None;
    let mut refs: Vec<Value> = Vec::new();
    let ref_images: Vec<Value> = Vec::new();
    let mut ref_videos: Vec<Value> = Vec::new();
    let mut ref_audio: Vec<Value> = Vec::new();
    let mut video: Option<String> = None;
    let mut audio: Option<String> = None;
    for inp in &req.inputs {
        match inp.role.as_str() {
            "start_frame" => start = Some(inp.url.clone()),
            "end_frame" => end = Some(inp.url.clone()),
            "video" => {
                if video.is_none() {
                    video = Some(inp.url.clone());
                } else {
                    ref_videos.push(json!({"uri": inp.url}));
                }
            }
            "audio" => {
                if audio.is_none() {
                    audio = Some(inp.url.clone());
                } else {
                    ref_audio.push(json!(inp.url));
                }
            }
            "mask" => refs.push(json!({"uri": inp.url, "maskUri": inp.url})),
            _ => refs.push(json!({"uri": inp.url})),
        }
    }
    let mode = req.mode.as_str();
    let ep = endpoint_of(req);
    if ep.contains("image_to_video") {
        // `promptImage`: String oder [{uri, position}] (OpenAPI je Modell).
        if start.is_some() || end.is_some() {
            if end.is_some() {
                let mut arr = Vec::new();
                if let Some(s) = &start {
                    arr.push(json!({"uri": s, "position": "first"}));
                }
                if let Some(e) = &end {
                    arr.push(json!({"uri": e, "position": "last"}));
                }
                b.insert("promptImage".into(), json!(arr));
            } else if let Some(s) = &start {
                b.insert("promptImage".into(), json!(s));
            }
        }
    } else if ep.contains("text_to_image") {
        let mut all: Vec<Value> = ref_images.clone();
        for r in &refs {
            all.push(r.clone());
        }
        if start.is_some() {
            all.push(json!({"uri": start.clone().unwrap()}));
        }
        if !all.is_empty() {
            b.insert("referenceImages".into(), json!(all));
        }
        if let Some(m) = req.inputs.iter().find(|i| i.role == "mask") {
            b.insert("maskUri".into(), json!(m.url));
        }
    } else if ep.contains("video_to_video") || ep.contains("upscale") {
        if let Some(v) = &video {
            // Manche Modelle heißen das Feld `videoUri`, andere `promptVideo` –
            // die Fähigkeiten der Route steuern über `field` der Rolle `video`.
            let field = req.caps.input_role("video").and_then(|r| (!r.field.is_empty()).then(|| r.field.clone())).unwrap_or_else(|| "videoUri".into());
            b.insert(field, json!(v));
        }
    } else if ep.contains("character_performance") {
        // Act-Two: Figur (Bild/Video) + Referenz-Video (OpenAPI).
        if let Some(s) = &start {
            b.insert("character".into(), json!({"type": "image", "uri": s}));
        }
        if let Some(v) = &video {
            b.insert("reference".into(), json!({"type": "video", "uri": v}));
        }
    }
    if !refs.is_empty() && !ep.contains("text_to_image") {
        b.insert("references".into(), json!(refs));
    }
    if !ref_videos.is_empty() {
        b.insert("referenceVideos".into(), json!(ref_videos));
    }
    if !ref_audio.is_empty() {
        b.insert("referenceAudio".into(), json!(ref_audio));
    }
    if (mode == "audio-to-video" || mode == "lip-sync")
        && let Some(a) = &audio
    {
        b.entry("referenceAudio".to_string()).or_insert(json!([a]));
    }
    Value::Object(b)
}

fn parse_task(v: &Value) -> StatusUpdate {
    let st = v.get("status").and_then(Value::as_str).unwrap_or("PENDING");
    let fc = v.get("failureCode").and_then(Value::as_str).map(str::to_string);
    let mut u = StatusUpdate {
        status: match st {
            "SUCCEEDED" => JobStatus::Completed,
            "FAILED" => JobStatus::Failed,
            "CANCELLED" => JobStatus::Canceled,
            "RUNNING" => JobStatus::InProgress,
            _ => JobStatus::Queued,
        },
        progress: v.get("progress").and_then(Value::as_f64),
        upstream_cost: credits_of(v).map(|c| c * CREDIT_USD),
        error: v.get("failure").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string),
        ..Default::default()
    };
    if fc.as_deref().is_some_and(|c| c.starts_with("SAFETY") || c.starts_with("INPUT_PREPROCESSING.SAFETY")) {
        u.status = JobStatus::Blocked;
    }
    if u.status == JobStatus::Completed {
        if let Some(out) = v.get("output").and_then(Value::as_array) {
            for o in out {
                if let Some(u2) = o.as_str().filter(|s| s.starts_with("http")) {
                    u.outputs.push(OutputRef { url: u2.to_string(), content_type: None, file_name: None });
                }
            }
        }
        if u.outputs.is_empty() {
            u.status = JobStatus::Failed;
            if u.error.is_none() {
                u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
            }
        }
    }
    u
}

impl GenDriver for RunwayDriver {
    fn id(&self) -> &'static str {
        "runway"
    }

    fn estimate<'a>(&'a self, route: &'a Row, req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        Box::pin(async move {
            // Runway hat keine getrennte Schätz-API: `estimatedCost` kommt erst
            // mit der Aufgabe. Schätzung daher nur aus der Preisregel (None hier).
            let _ = (route, req);
            None
        })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            // Bewusst kein Webhook (keine Signatur beschrieben) – nur Polling.
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let url = format!("{}{}", base_of(route), endpoint_of(req));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &auth_header(&key), Some(&build_body(req))).await?;
            if code >= 400 {
                return Err(err_of(code, &v, retry));
            }
            let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if !crate::oai_store::common::valid_upstream_id(&up_id) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Aufgaben-ID"));
            }
            Ok(SubmitOutcome { upstream_id: up_id, status: JobStatus::Queued, retry_after: retry, expires_at: None })
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let url = format!("{}/v1/tasks/{upstream_id}", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(err_of(code, &v, retry));
            }
            let mut u = parse_task(&v);
            u.retry_after = retry;
            Ok(u)
        })
    }

    fn cancel<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::bad_request("Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            // DELETE bricht laufende Aufgaben ab (oder löscht fertige) – Doku: Task management.
            let url = format!("{}/v1/tasks/{upstream_id}", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::DELETE, &url, &auth_header(&key), None).await?;
            if code < 300 || code == 204 {
                return Ok(());
            }
            Err(err_of(code, &v, retry))
        })
    }

    fn parse_webhook(&self, _route: &Row, _headers: &HeaderMap, _raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Kein Webhook in der Doku beschrieben → nicht annehmen (nur Polling).
        Err(DriverError::upstream(503, "Webhooks werden für diesen Anbieter nicht angenommen (keine Signatur in der Doku)"))
    }

    fn upload_input<'a>(&'a self, route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        Box::pin(async move {
            // Doku (assets/uploads): ephemeral Upload – POST /v1/uploads {filename, type:"ephemeral"}
            // → {uploadUrl, fields, runwayUri}; dann multipart-POST der Bytes an uploadUrl
            // (fields zuerst, `file` zuletzt). runwayUri 24 h gültig, max 200 MB.
            if bytes.is_empty() {
                return Err(DriverError::bad_request("Leere Eingabedatei"));
            }
            if bytes.len() > 200_000_000 {
                return Err(DriverError::bad_request("Eingabedatei zu groß (max. 200 MB)"));
            }
            if bytes.len() < 512 {
                return Err(DriverError::bad_request("Eingabedatei zu klein (mind. 512 Bytes)"));
            }
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let fname = match content_type {
                "image/png" => "input.png",
                "image/jpeg" => "input.jpg",
                "image/webp" => "input.webp",
                "image/gif" => "input.gif",
                "video/mp4" => "input.mp4",
                "video/webm" => "input.webm",
                "audio/mpeg" => "input.mp3",
                "audio/wav" => "input.wav",
                _ => "input.bin",
            };
            let url = format!("{}/v1/uploads", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &auth_header(&key), Some(&json!({"filename": fname, "type": "ephemeral"}))).await?;
            if code >= 400 {
                return Err(err_of(code, &v, retry));
            }
            let up_url = v.get("uploadUrl").and_then(Value::as_str).unwrap_or("").to_string();
            let runway_uri = v.get("runwayUri").and_then(Value::as_str).unwrap_or("").to_string();
            if up_url.is_empty() || runway_uri.is_empty() {
                return Err(DriverError::unclear("Anbieter lieferte keine Upload-URL"));
            }
            let parsed = url::Url::parse(&up_url).map_err(|_| DriverError::bad_request("Ungültige Upload-URL vom Anbieter"))?;
            // Nur öffentliche Ziele (BRIEF): kein lokales/privates Presign-Ziel.
            if crate::net::public::check_url(&parsed).is_err() && std::env::var("LR_ALLOW_PRIVATE_FETCH").ok().as_deref() != Some("1") {
                return Err(DriverError::upstream(502, "Upload-Ziel vom Anbieter ist nicht erlaubt"));
            }
            let fields = v.get("fields").and_then(Value::as_object).cloned().unwrap_or_default();
            let mut form = reqwest::multipart::Form::new();
            for (k2, val) in &fields {
                if let Some(s) = val.as_str() {
                    form = form.text(k2.clone(), s.to_string());
                }
            }
            let part = reqwest::multipart::Part::bytes(bytes.to_vec()).file_name(fname).mime_str(content_type).map_err(|_| DriverError::bad_request("Ungültiger Dateityp"))?;
            form = form.part("file", part);
            let resp = crate::net::public::client().post(&up_url).multipart(form).send().await.map_err(|_| DriverError::unclear("Upload an den Anbieter fehlgeschlagen"))?;
            if !resp.status().is_success() {
                return Err(DriverError::unclear("Upload vom Anbieter abgelehnt"));
            }
            Ok(runway_uri)
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            let url = format!("{}/v1/model_catalog?includeSchema=true&includePrice=true", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await?;
            if code >= 400 {
                return Err(err_of(code, &v, retry));
            }
            let mut out: Vec<RemoteModel> = Vec::new();
            let collect = |models: &Value, out: &mut Vec<RemoteModel>| {
                let Some(arr) = models.as_array() else { return };
                for m in arr {
                    let name = m.get("name").and_then(Value::as_str).map(str::to_string);
                    let medium = m.get("medium").and_then(Value::as_str).unwrap_or("video");
                    let kind = match medium {
                        "image" => MediaKind::Image,
                        "audio" => MediaKind::Audio,
                        "mesh" => MediaKind::Model3d,
                        _ => MediaKind::Video,
                    };
                    if let Some(entries) = m.get("entries").and_then(Value::as_array) {
                        for e in entries {
                            if e.get("state").and_then(Value::as_str) != Some("available") {
                                continue;
                            }
                            let ep = e.get("path").and_then(Value::as_str).unwrap_or("").trim().to_string();
                            let model = e.get("requestName").and_then(Value::as_str).unwrap_or("").trim().to_string();
                            if ep.is_empty() || model.is_empty() {
                                continue;
                            }
                            let mode = mode_of_endpoint(&ep, kind);
                            let caps = e.get("inputSchema").cloned().map(|s| caps_from_input_schema(kind, mode, &model, &ep, &s));
                            let gen_price = gen_price_from_catalog(e.get("price"));
                            out.push(RemoteModel { upstream_id: model, name: name.clone(), description: None, caps, gen_price });
                        }
                    }
                }
            };
            collect(&v.get("models").cloned().unwrap_or(Value::Null), &mut out);
            if let Some(u) = v.get("ungroupedEntries") {
                collect(&json!([{"name": null, "medium": "video", "entries": u}]), &mut out);
            }
            out.sort_by(|a, b| a.upstream_id.cmp(&b.upstream_id));
            Ok(out)
        })
    }
}

/// Fähigkeiten aus dem Katalog-`inputSchema` (JSON Schema des Bodies).
fn caps_from_input_schema(kind: MediaKind, mode: Option<Mode>, model: &str, endpoint: &str, schema: &Value) -> crate::ext::genmedia::caps::Caps {
    let mut caps = crate::ext::genmedia::caps::caps_from_schema(kind, mode, endpoint, schema);
    caps.endpoint = endpoint.trim_start_matches('/').to_string();
    // `model` ist bei Runway Teil des Bodies, kein generischer Parameter.
    caps.params.retain(|p| p.name != "model" && p.name != "promptText");
    if caps.seed {
        // seed bleibt als Parameter (der Treiber sendet ihn, wenn gesetzt).
    }
    let _ = model;
    caps
}

/// Preisregel aus dem Katalog-`price` (Credits je Einheit → USD).
/// Nur einfache Fälle (ein Satz oder `credits` ohne `rates`-Vielfalt).
fn gen_price_from_catalog(price: Option<&Value>) -> Option<Value> {
    let p = price?;
    let unit = p.get("unit").and_then(Value::as_str).unwrap_or("");
    let credits = p.get("credits").and_then(Value::as_f64)?;
    if !(credits > 0.0 && credits.is_finite()) {
        return None;
    }
    // Bei mehreren Raten (Auflösungen/Audio) nicht raten – der Admin setzt die Regel.
    if let Some(rates) = p.get("rates").and_then(Value::as_array)
        && rates.len() > 1
    {
        return None;
    }
    let amount = credits * CREDIT_USD;
    let per = match unit {
        "credits_per_second" | "credits_per_output_second" => "second",
        "credits_per_image" | "credits_per_mesh" | "credits_per_generation" => "request",
        _ => return None,
    };
    Some(json!({"amount": amount, "per": per}))
}

fn mode_of_endpoint(ep: &str, kind: MediaKind) -> Option<Mode> {
    let e = ep.to_ascii_lowercase();
    if e.contains("image_to_video") {
        Some(Mode::ImageToVideo)
    } else if e.contains("text_to_video") {
        Some(match kind {
            MediaKind::Video => Mode::TextToVideo,
            _ => Mode::Other,
        })
    } else if e.contains("video_to_video") {
        Some(Mode::VideoToVideo)
    } else if e.contains("text_to_image") {
        Some(Mode::TextToImage)
    } else if e.contains("upscale") {
        Some(Mode::Upscale)
    } else if e.contains("mesh") {
        Some(Mode::TextTo3d)
    } else if e.contains("speech") || e.contains("music") || e.contains("sound") || e.contains("audio") {
        Some(Mode::TextToAudio)
    } else {
        None
    }
}
