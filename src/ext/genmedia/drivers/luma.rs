//! Luma-Treiber (Dream Machine API `https://api.lumalabs.ai/dream-machine/v1`,
//! Doku: `luma/`).
//!
//! - Auth: `Authorization: Bearer <API_KEY>` (Doku: Video/Image Generation).
//! - Video: `POST /generations/video` `{prompt, model, aspect_ratio, loop,
//!   keyframes{frame0,frame1}, resolution, duration, concepts[{key}],
//!   callback_url}`; Bild: `POST /generations/image` `{prompt, model,
//!   aspect_ratio, format, image_ref[], style_ref[], character_ref, modify_image_ref}`.
//! - Upscale: `POST /generations/{id}/upscale {resolution}`; Audio dazu:
//!   `POST /generations/{id}/audio {prompt, negative_prompt}`; Reframe:
//!   `POST /generations/image/reframe` bzw. `/generations/video/reframe`;
//!   Modify: `POST /generations/video/modify`.
//! - Status: `GET /generations/{id}` → `{state: queued|dreaming|completed|failed,
//!   failure_reason, assets{video,image,progress_video}}`.
//! - Abbruch: Die Doku nennt nur `DELETE /generations/{id}` (löschen, kein
//!   „cancel“) – wir löschen die (fremde) Erzeugung nicht als „Abbruch“;
//!   ehrlich melden, dass Abbrechen nicht angeboten wird.
//! - Webhook/Callback: `callback_url` bekommt undokumentiert POSTs ohne
//!   Signatur (Doku: changelog_callbacks) → wir nehmen **keinen** Webhook an
//!   und melden keinen an (nur Polling).
//! - Preise (Doku): Ray-2 5 s: 1080p $0.95, 4k $1.05 (changelog_upscale);
//!   Upscale pauschal (540→720 $0.31 … 1080→4k $0.10); Photon $0.015/Bild,
//!   Photon Flash $0.002/Bild (changelog_photon). Keine weiteren belegten
//!   Preise → keine Regel raten (Admin setzt), sonst 402.
//! - Katalog: kein Modell-Endpunkt → feste Beschreibung aus den OpenAPI-
//!   Schemata der Doku (`catalog()`).
use axum::http::{HeaderMap, Method};
use serde_json::{Map, Value, json};

use crate::db::Row;
use crate::ext::genmedia::caps::{Caps, InputRole, MediaKind, Mode, Param};
use crate::ext::genmedia::driver::*;

pub struct LumaDriver;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {key}")), ("Content-Type".to_string(), "application/json".to_string())]
}

/// Fehler-Kategorien (Doku: errors): Moderation (`failure_reason` enthält
/// „moderation“/„blacklisted“), Guthaben (Credits), sonst nach HTTP.
fn classify(http: u16, text: &str) -> (u16, bool) {
    let t = text.to_ascii_lowercase();
    if t.contains("moderation") || t.contains("blacklisted") || t.contains("not suitable") {
        return (400, true);
    }
    if http == 402 || t.contains("credit") || t.contains("insufficient") || t.contains("balance") {
        return (402, false);
    }
    if http == 429 || t.contains("rate limit") {
        return (429, false);
    }
    if (500..600).contains(&http) {
        return (502, false);
    }
    (if (400..500).contains(&http) { http } else { 502 }, false)
}

fn err_of(http: u16, v: &Value, retry: Option<f64>) -> DriverError {
    let msg0 = error_text(v, "Anbieter lehnte die Anfrage ab");
    let (st, blocked) = classify(http, &msg0);
    DriverError {
        status: st,
        message: if blocked { format!("Inhalt vom Anbieter blockiert: {msg0}") } else { msg0 },
        retry_after: retry,
        accepted: false,
        never_sent: false,
    }
}

/// Endpunkt je Arbeitsweise (OpenAPI-Pfade der Doku).
fn endpoint_of(req: &GenRequest) -> String {
    let ep = req.caps.endpoint.trim().trim_matches('/');
    if !ep.is_empty() {
        return ep.to_string();
    }
    match req.mode.as_str() {
        "text-to-image" | "image-to-image" | "edit" => "generations/image".into(),
        "upscale" => "generations/{id}/upscale".into(),
        "video-to-video" => "generations/video/modify".into(),
        _ => "generations/video".into(),
    }
}

fn is_image(req: &GenRequest) -> bool {
    req.caps.kind == MediaKind::Image || endpoint_of(req).contains("/image")
}

fn gen_ref(url: &str) -> Value {
    // Eigene frühere Erzeugung als Keyframe (`type: generation`) erkennen wir an
    // der von `check_input_urls` erzeugten Form nicht sicher – URLs bleiben Bild.
    json!({"type": "image", "url": url})
}

/// Anfrage-Körper (Video/Bild je nach Route).
fn build_body(req: &GenRequest) -> Value {
    let mut b = Map::new();
    let model = if req.upstream_model.trim().is_empty() {
        if is_image(req) { "photon-1".to_string() } else { "ray-2".to_string() }
    } else {
        req.upstream_model.trim().to_string()
    };
    b.insert("model".into(), json!(model));
    if let Some(p) = &req.prompt {
        b.insert("prompt".into(), json!(p));
    }
    for p in &req.caps.params {
        if p.name == "prompt" || p.name == "n" {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            // Luma erwartet `duration` als String ("5s") – Zahlen aus den Caps umwandeln.
            if field == "duration"
                && let Some(secs) = v.as_i64()
            {
                b.insert(field, json!(format!("{secs}s")));
            } else {
                b.insert(field, v.clone());
            }
        }
    }
    // Nicht als generische Parameter geführte Felder der Doku direkt übernehmen.
    if let Some(v) = req.params.get("concepts") {
        b.insert("concepts".into(), v.clone());
    }
    let mut frame0: Option<Value> = None;
    let mut frame1: Option<Value> = None;
    let mut image_refs: Vec<Value> = Vec::new();
    let mut style_refs: Vec<Value> = Vec::new();
    let mut char_imgs: Vec<String> = Vec::new();
    let mut modify: Option<Value> = None;
    for inp in &req.inputs {
        match inp.role.as_str() {
            "start_frame" => frame0 = Some(gen_ref(&inp.url)),
            "end_frame" => frame1 = Some(gen_ref(&inp.url)),
            "video" => {
                // Video-Eingabe: für Modify/Reframe als `media.url`.
                b.insert("media".into(), json!({"url": inp.url}));
            }
            "audio" => {
                // Kein Audio-Eingabefeld im Video-Create der Doku; ignorieren ist
                // falsch – die Rolle gehört zu „add audio“ (eigener Endpunkt).
            }
            _ => {
                if inp.role.contains("style") {
                    style_refs.push(json!({"url": inp.url}));
                } else if inp.role.contains("character") {
                    char_imgs.push(inp.url.clone());
                } else if inp.role.contains("modify") {
                    modify = Some(json!({"url": inp.url}));
                } else {
                    image_refs.push(json!({"url": inp.url}));
                }
            }
        }
    }
    if is_image(req) {
        if !image_refs.is_empty() {
            b.insert("image_ref".into(), json!(image_refs));
        }
        if !style_refs.is_empty() {
            b.insert("style_ref".into(), json!(style_refs));
        }
        if !char_imgs.is_empty() {
            b.insert("character_ref".into(), json!({"identity0": {"images": char_imgs}}));
        }
        if let Some(m) = modify.take() {
            b.insert("modify_image_ref".into(), m);
        }
        if frame0.is_some() && !b.contains_key("modify_image_ref") {
            // Bild-zu-Bild über modify_image_ref (Startbild).
            if let Some(f) = frame0 {
                b.insert("modify_image_ref".into(), json!({"url": f.get("url").cloned().unwrap_or(Value::Null)}));
            }
        }
    } else {
        let mut kf = Map::new();
        if let Some(f) = frame0 {
            kf.insert("frame0".into(), f);
        }
        if let Some(f) = frame1 {
            kf.insert("frame1".into(), f);
        }
        if !kf.is_empty() {
            b.insert("keyframes".into(), Value::Object(kf));
        }
    }
    Value::Object(b)
}

fn parse_generation(v: &Value) -> StatusUpdate {
    let st = v.get("state").and_then(Value::as_str).unwrap_or("queued");
    let fr = v.get("failure_reason").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let mut u = StatusUpdate {
        status: match st {
            "completed" => JobStatus::Completed,
            "failed" => {
                if fr.as_deref().is_some_and(|s| {
                    let t = s.to_ascii_lowercase();
                    t.contains("moderation") || t.contains("blacklisted") || t.contains("not suitable")
                }) {
                    JobStatus::Blocked
                } else {
                    JobStatus::Failed
                }
            }
            "dreaming" => JobStatus::InProgress,
            _ => JobStatus::Queued,
        },
        error: fr,
        ..Default::default()
    };
    if u.status == JobStatus::Completed {
        if let Some(a) = v.get("assets") {
            for (key, ct) in [("video", "video/*"), ("image", "image/*")] {
                if let Some(url) = a.get(key).and_then(Value::as_str).filter(|s| s.starts_with("http"))
                    && !u.outputs.iter().any(|o| o.url == url)
                {
                    u.outputs.push(OutputRef { url: url.to_string(), content_type: Some(ct.to_string()), file_name: None });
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

async fn call(route: &Row, key: &str, method: Method, path: &str, body: Option<&Value>) -> Result<(u16, Value, Option<f64>), DriverError> {
    let url = format!("{}{}", base_of(route), path);
    call_json(&crate::net::public::client(), route, method, &url, &auth_header(key), body).await
}

impl GenDriver for LumaDriver {
    fn id(&self) -> &'static str {
        "luma"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Keine Schätz-API in der Doku: Preisregel der Route gilt.
        Box::pin(async move { None })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            // Bewusst kein Callback (keine Signatur in der Doku) – nur Polling.
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let ep_raw = endpoint_of(req);
            // „add audio“ / „upscale“ brauchen die bestehende Erzeugungs-ID als
            // Eingabe (`reference`-Rolle mit Anbieter-ID der Erzeugung).
            let (ep, _is_ref_call) = if ep_raw.contains("{id}") {
                let src = req.inputs.iter().find(|i| i.role == "reference" || i.role == "video").map(|i| i.url.clone()).unwrap_or_default();
                (ep_raw.replace("{id}", &src), true)
            } else {
                (ep_raw, false)
            };
            let body = build_body(req);
            let path = if ep.starts_with('/') { ep.clone() } else { format!("/{ep}") };
            let (code, v, retry) = call(route, &key, Method::POST, &path, Some(&body)).await?;
            if code >= 400 {
                return Err(err_of(code, &v, retry));
            }
            let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if !crate::oai_store::common::valid_upstream_id(&up_id) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Erzeugungs-ID"));
            }
            let st = v.get("state").and_then(Value::as_str).unwrap_or("queued");
            Ok(SubmitOutcome {
                upstream_id: up_id,
                status: JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued),
                retry_after: retry,
                expires_at: None,
            })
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
            let path = format!("/generations/{upstream_id}");
            let (code, v, retry) = call(route, &key, Method::GET, &path, None).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(err_of(code, &v, retry));
            }
            let mut u = parse_generation(&v);
            u.retry_after = retry;
            Ok(u)
        })
    }

    fn cancel<'a>(&'a self, _route: &'a Row, _upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        // `DELETE /generations/{id}` löscht die Erzeugung; das ist kein Abbruch
        // laufender Arbeit im Sinne der Doku – ehrlich ablehnen.
        Box::pin(async move { Err(DriverError::upstream(409, "Abbrechen beim Anbieter nicht möglich (nur Löschen)")) })
    }

    fn parse_webhook(&self, _route: &Row, _headers: &HeaderMap, _raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Callback ohne Signatur in der Doku → nicht annehmen (nur Polling).
        Err(DriverError::upstream(503, "Webhooks werden für diesen Anbieter nicht angenommen (keine Signatur in der Doku)"))
    }

    fn models<'a>(&'a self, _route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move { Ok(catalog()) })
    }
}

fn prm(name: &str, ty: &str, values: &[Value], default: Option<Value>) -> Param {
    Param { name: name.to_string(), ty: ty.to_string(), values: values.to_vec(), default, ..Default::default() }
}

fn inrole(role: &str, min: i64, max: i64, field: &str) -> InputRole {
    InputRole { role: role.to_string(), min, max, formats: vec![], max_bytes: 0, field: field.to_string(), per_item_role: false }
}

fn remote(upstream: &str, name: &str, caps: Caps, gen_price: Option<Value>) -> RemoteModel {
    RemoteModel { upstream_id: upstream.to_string(), name: Some(name.to_string()), description: None, caps: Some(caps), gen_price }
}

/// Feste Beschreibung aus den OpenAPI-Schemata der Doku. Preise mit Quelle:
/// Ray-2 (changelog_upscale: 1080p 5s $0.95 → $0.19/s; 4k $1.05 → $0.21/s),
/// Photon ($0.015/Bild), Photon Flash ($0.002/Bild). Übrige Modelle ohne
/// belegten Einheitspreis → keine Regel (Admin setzt, sonst 402).
fn catalog() -> Vec<RemoteModel> {
    let ars = [json!("1:1"), json!("16:9"), json!("9:16"), json!("4:3"), json!("3:4"), json!("21:9"), json!("9:21")];
    let mut out = Vec::new();
    // Ray 2 Video (VideoModel-Enum + GenerationRequest der Doku).
    out.push(remote(
        "ray-2",
        "Ray 2",
        Caps {
            kind: MediaKind::Video,
            modes: vec![Mode::TextToVideo, Mode::ImageToVideo, Mode::Extend, Mode::Upscale],
            inputs: vec![inrole("start_frame", 0, 1, "frame0"), inrole("end_frame", 0, 1, "frame1")],
            params: vec![
                prm("aspect_ratio", "enum", &ars, Some(json!("16:9"))),
                prm("resolution", "enum", &[json!("540p"), json!("720p"), json!("1080p"), json!("4k")], Some(json!("720p"))),
                prm("duration", "enum", &[json!("5s"), json!("9s")], Some(json!("5s"))),
                prm("loop", "boolean", &[], None),
                prm("concepts", "string", &[], None),
            ],
            camera: true,
            endpoint: "generations/video".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.19, "per": "second"})),
    ));
    // Ray Flash 2 (kein belegter Einheitspreis in den Auszügen → keine Regel).
    out.push(remote(
        "ray-flash-2",
        "Ray Flash 2",
        Caps {
            kind: MediaKind::Video,
            modes: vec![Mode::TextToVideo, Mode::ImageToVideo, Mode::Extend, Mode::Upscale],
            inputs: vec![inrole("start_frame", 0, 1, "frame0"), inrole("end_frame", 0, 1, "frame1")],
            params: vec![
                prm("aspect_ratio", "enum", &ars, Some(json!("16:9"))),
                prm("resolution", "enum", &[json!("540p"), json!("720p"), json!("1080p"), json!("4k")], Some(json!("720p"))),
                prm("duration", "enum", &[json!("5s"), json!("9s")], Some(json!("5s"))),
                prm("loop", "boolean", &[], None),
                prm("concepts", "string", &[], None),
            ],
            camera: true,
            endpoint: "generations/video".into(),
            ..Default::default()
        },
        None,
    ));
    // Photon / Photon Flash Bild (ImageModel-Enum + ImageGenerationRequest).
    for (id, name, price) in [("photon-1", "Photon", 0.015), ("photon-flash-1", "Photon Flash", 0.002)] {
        out.push(remote(
            id,
            name,
            Caps {
                kind: MediaKind::Image,
                modes: vec![Mode::TextToImage, Mode::ImageToImage, Mode::Edit],
                inputs: vec![
                    inrole("reference", 0, 4, "image_ref"),
                    inrole("style", 0, 4, "style_ref"),
                    inrole("character", 0, 4, "character_ref"),
                    inrole("modify", 0, 1, "modify_image_ref"),
                ],
                params: vec![
                    prm("aspect_ratio", "enum", &ars, Some(json!("16:9"))),
                    prm("format", "enum", &[json!("jpg"), json!("png")], Some(json!("jpg"))),
                ],
                endpoint: "generations/image".into(),
                ..Default::default()
            },
            Some(json!({"amount": price, "per": "image"})),
        ));
    }
    out
}
