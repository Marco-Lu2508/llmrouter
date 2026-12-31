//! Kling-Treiber (neue API-Standards, Doku: `kling/`).
//!
//! - Auth (aktuelle Methode laut Doku `authentication`): `Authorization: Bearer <API_KEY>`
//!   mit dem neuen API-Key. Ein Feld; der alte Access/Secret-JWT gilt nur für
//!   Legacy-Endpunkte (`model_name`) und wird hier **nicht** verwendet.
//! - Basis: `https://api-singapore.klingai.com` (Doku: Authentication/Quick Start).
//! - Erstellen: `POST /text-to-video/{model}` mit `{prompt, settings, options}`
//!   oder `POST /image-to-video/{model}` / `/omni-video/{model}` /
//!   `/draft-to-video/{model}` mit `{contents[], settings, options}` bzw.
//!   `POST /image-generation/kling-4.0` für Bilder. `options.external_task_id`
//!   ist unsere Job-ID (eindeutig je Konto) – damit ist ein unklarer Start
//!   per `GET /tasks?external_task_ids=…` wiederauffindbar.
//! - Abfragen: `GET /tasks?task_ids={id}` → `{code, data:[{id, status, outputs[],
 //!   billing[]}]}`; Status `submitted|processing|succeeded|failed`.
//! - Kosten: `billing[]` mit `charge_type=cash` + `currency=USD` → `upstream_cost`.
//!   CNY-Beträge werden **nie** als USD gebucht (keine Umrechnung geraten).
//!   Sonst gilt die Preisregel der Route (Doku-Preise, siehe Bericht).
//! - Webhook: Callback per `options.callback_url`; Signatur = Standard-Webhooks
//!   (`webhook-id`/`webhook-timestamp`/`webhook-signature`, `whsec_…` aus
//!   `webhook_secret_enc` des Anbieters, ±5 min) – Prüfung über
//!   `driver::verify_standard_webhook`.
//! - Abbruch: Die heruntergeladene Doku nennt **keinen** Cancel-Endpunkt →
//!   ehrlich „nicht möglich“ melden (der Worker markiert nur lokal).
//! - Katalog: kein Endpunkt in der Doku → feste, belegte Beschreibungen
//!   (`catalog()`), Quelle je Modell als Kommentar.
use axum::http::{HeaderMap, Method};
use serde_json::{Map, Value, json};

use crate::db::Row;
use crate::ext::genmedia::caps::{Caps, InputRole, MediaKind, Mode, Param};
use crate::ext::genmedia::driver::*;

pub struct KlingDriver;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {key}")), ("Content-Type".to_string(), "application/json".to_string())]
}

fn svc_code(v: &Value) -> i64 {
    v.get("code").and_then(Value::as_i64).unwrap_or(-1)
}

/// Fehler-Kategorien (Doku: error_codes): Inhalt blockiert (1300/1301),
/// Guthaben leer (1101/1102), zu schnell (1100/1302/1303), vorübergehend (5xxx).
fn classify(http: u16, code: i64) -> (u16, bool) {
    match code {
        1300 | 1301 => (400, true),
        1101 | 1102 => (402, false),
        1000..=1004 => (401, false),
        1100 | 1302 | 1303 | 1304 => (429, false),
        5000..=5002 => (502, false),
        _ => {
            if http == 402 {
                (402, false)
            } else if http == 429 {
                (429, false)
            } else if (500..600).contains(&http) {
                (502, false)
            } else if (400..500).contains(&http) {
                (http, false)
            } else {
                (502, false)
            }
        }
    }
}

fn err_of(http: u16, v: &Value, retry: Option<f64>) -> DriverError {
    let (st, blocked) = classify(http, svc_code(v));
    let msg = v.get("message").and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty()).unwrap_or_else(|| error_text(v, "Anbieter lehnte die Anfrage ab"));
    DriverError {
        status: st,
        message: if blocked { format!("Inhalt vom Anbieter blockiert: {msg}") } else { crate::proxy::util::redact_cut(&msg, 400) },
        retry_after: retry,
        accepted: false,
        never_sent: false,
    }
}

/// Endpunkt-Pfad der Route: `caps.endpoint` (z. B. `text-to-video/kling-4.0`),
/// sonst aus Modus + `upstream_model` (Modell-ID im Pfad, neue Standards).
fn endpoint_of(req: &GenRequest) -> String {
    let e = req.caps.endpoint.trim().trim_matches('/');
    if !e.is_empty() {
        return e.to_string();
    }
    let model = req.upstream_model.trim().trim_matches('/');
    let prefix = match req.mode.as_str() {
        "image-to-video" => "image-to-video",
        "video-to-video" | "edit" => "omni-video",
        "extend" => "draft-to-video",
        _ => "text-to-video",
    };
    if model.is_empty() { prefix.to_string() } else { format!("{prefix}/{model}") }
}

fn is_image_endpoint(ep: &str) -> bool {
    ep.contains("image-generation") || ep.contains("long-image")
}

fn is_omni(ep: &str) -> bool {
    ep.contains("omni-video")
}

fn is_draft(ep: &str) -> bool {
    ep.contains("draft-to-video")
}

/// Anfrage bauen: Text-Endpunkte `{prompt, settings, options}`, Bild/Omni
/// `{contents[], settings, options}` (Doku je Endpunkt).
fn build_body(req: &GenRequest, idem_key: &str, webhook_url: Option<&str>) -> Value {
    let ep = endpoint_of(req);
    let image = is_image_endpoint(&ep);
    let mut settings = Map::new();
    // Bekannte settings-Felder direkt übernehmen (Namen aus der Doku).
    for p in &req.caps.params {
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            settings.insert(field, v.clone());
        }
    }
    // `n` für Bilder → settings.n (Kling Image 4.0: `n` 1–9).
    if image {
        let n = req.params.get("n").and_then(Value::as_i64).unwrap_or(1);
        settings.insert("n".into(), json!(n));
    }
    let mut options = Map::new();
    options.insert("external_task_id".into(), json!(idem_key));
    if let Some(w) = webhook_url.filter(|s| !s.trim().is_empty()) {
        options.insert("callback_url".into(), json!(w));
    }
    if is_draft(&ep) {
        // Draft→Final: nur `draft_id` (die Draft-Aufgaben-ID beim Anbieter).
        let draft_id = req.inputs.first().map(|i| i.url.clone()).unwrap_or_default();
        return json!({"draft_id": draft_id, "settings": settings, "options": options});
    }
    if !image && !is_omni(&ep) && !req.inputs.is_empty() {
        // Bild-zu-Video auf Text-Endpunkten gibt es nicht; der Admin muss den
        // Bild-Endpunkt führen. Trotzdem prompt + settings senden (Ablehnung
        // des Anbieters wird sauber als Fehler sichtbar).
    }
    if image || is_omni(&ep) || req.mode == "image-to-video" || req.mode == "video-to-video" || req.mode == "edit" {
        let mut contents: Vec<Value> = Vec::new();
        if let Some(p) = &req.prompt {
            contents.push(json!({"type": "prompt", "text": p}));
        }
        for (n_ref, inp) in req.inputs.iter().enumerate() {
            let role = inp.role.as_str();
            let (ty, id) = match role {
                "start_frame" => ("first_frame", None),
                "end_frame" => ("last_frame", None),
                "video" => ("feature_video", Some(format!("Video{}", n_ref + 1))),
                "audio" => ("voice", Some(format!("Voice{}", n_ref + 1))),
                _ => ("refer_image", Some(format!("Image{}", n_ref + 1))),
            };
            if ty == "voice" {
                contents.push(json!({"type": ty, "voice_id": inp.url, "id": id}));
            } else {
                let mut o = json!({"type": ty, "url": inp.url});
                if let Some(i) = id {
                    o.as_object_mut().map(|m| m.insert("id".into(), json!(i)));
                }
                contents.push(o);
            }
        }
        let mut b = Map::new();
        b.insert("contents".into(), json!(contents));
        b.insert("settings".into(), Value::Object(settings));
        b.insert("options".into(), Value::Object(options));
        // Text-Endpunkte mit contents (Image-to-Video) nutzen dieselbe Form.
        return Value::Object(b);
    }
    // Text-zu-Video: einfacher prompt-Körper.
    let mut b = Map::new();
    if let Some(p) = &req.prompt {
        b.insert("prompt".into(), json!(p));
    }
    b.insert("settings".into(), Value::Object(settings));
    b.insert("options".into(), Value::Object(options));
    Value::Object(b)
}

/// `billing[]` → echte USD-Kosten (nur `charge_type=cash` + `currency=USD`).
fn billing_usd(task: &Value) -> Option<f64> {
    let mut sum = 0.0;
    let mut any = false;
    if let Some(arr) = task.get("billing").and_then(Value::as_array) {
        for b in arr {
            if b.get("charge_type").and_then(Value::as_str) == Some("cash")
                && b.get("currency").and_then(Value::as_str) == Some("USD")
                && let Some(a) = b.get("amount").and_then(Value::as_str).and_then(|s| s.parse::<f64>().ok()).or_else(|| b.get("amount").and_then(Value::as_f64))
            {
                sum += a;
                any = true;
            }
        }
    }
    any.then_some(sum).filter(|x| *x > 0.0 && x.is_finite())
}

fn outputs_of_task(task: &Value) -> Vec<OutputRef> {
    let mut out: Vec<OutputRef> = Vec::new();
    if let Some(arr) = task.get("outputs").and_then(Value::as_array) {
        for o in arr {
            let ty = o.get("type").and_then(Value::as_str).unwrap_or("");
            let url = o.get("url").or_else(|| o.get("mp3_url")).or_else(|| o.get("wav_url")).and_then(Value::as_str);
            if let Some(u) = url.filter(|s| s.starts_with("http"))
                && !out.iter().any(|x| x.url == u)
            {
                let ct = match ty {
                    "video" => Some("video/*"),
                    "image" => Some("image/*"),
                    "audio" | "voice" => Some("audio/*"),
                    _ => None,
                };
                out.push(OutputRef { url: u.to_string(), content_type: ct.map(str::to_string), file_name: None });
            }
        }
    }
    out
}

fn parse_task(task: &Value) -> StatusUpdate {
    let st = task.get("status").and_then(Value::as_str).unwrap_or("submitted");
    let mut u = StatusUpdate {
        status: match st {
            "succeeded" | "succeed" => JobStatus::Completed,
            "failed" => JobStatus::Failed,
            "processing" => JobStatus::InProgress,
            _ => JobStatus::Queued,
        },
        error: task.get("message").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string),
        upstream_cost: billing_usd(task),
        expires_at: task.get("outputs").and_then(Value::as_array).and_then(|a| a.iter().find_map(|o| o.get("expires_at").and_then(Value::as_f64))).map(|ms| ms / 1000.0),
        ..Default::default()
    };
    if u.status == JobStatus::Completed {
        u.outputs = outputs_of_task(task);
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

fn task_id_of(v: &Value) -> String {
    v.pointer("/data/id").and_then(Value::as_str).unwrap_or("").to_string()
}

impl GenDriver for KlingDriver {
    fn id(&self) -> &'static str {
        "kling"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Keine Schätz-API in der Doku: Preisregel der Route (z. B. $/s aus der
        // Preisliste, siehe Bericht) – ohne Regel kein Start.
        Box::pin(async move { None })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, idem_key: &'a str, webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let ep = endpoint_of(req);
            let path = format!("/{ep}");
            let body = build_body(req, idem_key, webhook_url);
            let (code, v, retry) = call(route, &key, Method::POST, &path, Some(&body)).await?;
            let sc = svc_code(&v);
            if code >= 400 || (sc != 0 && sc != -1) {
                return Err(err_of(code, &v, retry));
            }
            let up_id = task_id_of(&v);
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
            let path = format!("/tasks?task_ids={upstream_id}");
            let (code, v, retry) = call(route, &key, Method::GET, &path, None).await?;
            if code >= 400 || (svc_code(&v) != 0 && svc_code(&v) != -1) {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(err_of(code, &v, retry));
            }
            // `data` ist eine Liste; unsere Aufgabe herausgreifen.
            let arr = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
            let task = arr.iter().find(|t| t.get("id").and_then(Value::as_str) == Some(upstream_id)).cloned().unwrap_or(Value::Null);
            if task.is_null() {
                return Ok(StatusUpdate { status: JobStatus::Queued, retry_after: retry, ..Default::default() });
            }
            let mut u = parse_task(&task);
            u.retry_after = retry;
            Ok(u)
        })
    }

    fn cancel<'a>(&'a self, _route: &'a Row, _upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        // Kein Cancel-Endpunkt in der heruntergeladenen Doku.
        Box::pin(async move { Err(DriverError::upstream(409, "Abbrechen beim Anbieter nicht möglich")) })
    }

    fn parse_webhook(&self, route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Standard-Webhooks (Doku: callbacks, Appendix B) – gleiche Prüfung wie Replicate.
        let (event_id, _) = verify_standard_webhook(&webhook_secret(route), headers, raw_body)?;
        let v: Value = serde_json::from_slice(raw_body).map_err(|_| DriverError::bad_request("Webhook-Body ist kein JSON"))?;
        // Neue Form `{id, status, outputs[], billing[]}` oder Legacy `{task_id, task_status, …}`.
        let up_id = v.get("id").or_else(|| v.get("task_id")).and_then(Value::as_str).unwrap_or("").to_string();
        if !crate::oai_store::common::valid_upstream_id(&up_id) {
            return Err(DriverError::bad_request("Webhook ohne gültige Auftrags-ID"));
        }
        let mut task = v.clone();
        if let Some(st) = v.get("task_status").and_then(Value::as_str)
            && let Some(o) = task.as_object_mut()
        {
            o.insert("status".into(), json!(st));
        }
        if let Some(o) = task.as_object_mut()
            && !o.contains_key("message")
            && let Some(m) = v.get("task_status_msg")
        {
            o.insert("message".into(), m.clone());
        }
        // Legacy-Ergebnisse `task_result.videos/images[].url` in `outputs` überführen.
        if task.get("outputs").is_none()
            && let Some(tr) = v.get("task_result")
        {
            let mut outs: Vec<Value> = Vec::new();
            if let Some(vids) = tr.get("videos").and_then(Value::as_array) {
                for x in vids {
                    outs.push(json!({"type": "video", "url": x.get("url")}));
                }
            }
            if let Some(imgs) = tr.get("images").and_then(Value::as_array) {
                for x in imgs {
                    outs.push(json!({"type": "image", "url": x.get("url")}));
                }
            }
            task.as_object_mut().map(|o| o.insert("outputs".into(), json!(outs)));
        }
        let u = parse_task(&task);
        // Test-Callbacks (`status: submitted`, leer) nicht als Ergebnis werten.
        if u.status == JobStatus::Completed && u.outputs.is_empty() {
            return Err(DriverError::bad_request("Webhook ohne Ergebnis"));
        }
        Ok(ParsedWebhook { event_id, upstream_id: up_id, update: u })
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

/// Feste Beschreibung aus der Doku (Capability-Maps + Preislisten, Quelle je Zeile).
/// Preise: USD-Listenpreise aus `pricing/base/video` bzw. `pricing/base/image`
/// (per second / per image); ohne belegten Preis keine Regel (Admin setzt).
fn catalog() -> Vec<RemoteModel> {
    let mut out: Vec<RemoteModel> = Vec::new();
    let ar4 = [json!("21:9"), json!("16:9"), json!("1:1"), json!("9:16"), json!("4:3"), json!("3:4")];
    let ar45 = [json!("21:9"), json!("16:9"), json!("4:3"), json!("1:1"), json!("3:4"), json!("9:16"), json!("adaptive")];
    // Kling 4.5 Preview (Capability Map video): 3–45 s, 480p/1080p, Text+Bild, First/Last, Multi-Image, Draft.
    // Preis (pricing/base/video): 480p $0.066/s, 1080p $0.246/s → Regel je Auflösung setzt der Admin
    // (hier die 1080p-Obergrenze als `second`).
    out.push(remote(
        "kling-4.5-preview",
        "Kling 4.5 Preview",
        Caps {
            kind: MediaKind::Video,
            modes: vec![Mode::TextToVideo, Mode::ImageToVideo],
            inputs: vec![inrole("start_frame", 0, 1, "first_frame"), inrole("end_frame", 0, 1, "last_frame"), inrole("reference", 0, 10, "refer_image")],
            params: vec![
                prm("resolution", "enum", &[json!("480p"), json!("1080p")], Some(json!("1080p"))),
                prm("aspect_ratio", "enum", &ar45, Some(json!("adaptive"))),
                prm("duration", "integer", &[], Some(json!(10))),
                prm("prompt_mode", "enum", &[json!("director"), json!("precision")], Some(json!("director"))),
            ],
            audio: true,
            camera: true,
            draft: true,
            endpoint: "text-to-video/kling-4.5-preview".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.246, "per": "second"})),
    ));
    // Kling 4.0 (Capability Map): 3–30 s, 720p/1080p/4K, Text/Bild/Video, Omni-Referenzen, HDR.
    // Preis: 720p $0.157/s, 1080p $0.235/s, 4K $0.549/s (ohne Eingabevideo).
    out.push(remote(
        "kling-4.0",
        "Kling 4.0",
        Caps {
            kind: MediaKind::Video,
            modes: vec![Mode::TextToVideo, Mode::ImageToVideo, Mode::VideoToVideo, Mode::Extend],
            inputs: vec![inrole("start_frame", 0, 1, "first_frame"), inrole("end_frame", 0, 1, "last_frame"), inrole("reference", 0, 10, "refer_image"), inrole("video", 0, 5, "feature_video")],
            params: vec![
                prm("resolution", "enum", &[json!("720p"), json!("1080p"), json!("4k")], Some(json!("1080p"))),
                prm("dynamic_range", "enum", &[json!("sdr"), json!("hdr")], Some(json!("sdr"))),
                prm("aspect_ratio", "enum", &ar4, Some(json!("16:9"))),
                prm("duration", "integer", &[], Some(json!(10))),
            ],
            audio: true,
            camera: true,
            endpoint: "text-to-video/kling-4.0".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.235, "per": "second"})),
    ));
    // Kling 4.0 Flash: 3–20 s, 720p, Text/Bild/Video. Preis 720p $0.094/s (ohne Eingabevideo).
    out.push(remote(
        "kling-4.0-flash",
        "Kling 4.0 Flash",
        Caps {
            kind: MediaKind::Video,
            modes: vec![Mode::TextToVideo, Mode::ImageToVideo, Mode::VideoToVideo],
            inputs: vec![inrole("start_frame", 0, 1, "first_frame"), inrole("reference", 0, 10, "refer_image"), inrole("video", 0, 5, "feature_video")],
            params: vec![
                prm("resolution", "enum", &[json!("720p")], Some(json!("720p"))),
                prm("aspect_ratio", "enum", &ar4, Some(json!("16:9"))),
                prm("duration", "integer", &[], Some(json!(10))),
            ],
            audio: true,
            camera: true,
            endpoint: "text-to-video/kling-4.0-flash".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.094, "per": "second"})),
    ));
    // Kling 3.0 Turbo (Doku 3-0-turbo): Text+First-Frame, 3–15 s, 720p/1080p.
    // Preis: mit Audio 720p $0.112/s, 1080p $0.140/s.
    out.push(remote(
        "kling-3.0-turbo",
        "Kling 3.0 Turbo",
        Caps {
            kind: MediaKind::Video,
            modes: vec![Mode::TextToVideo, Mode::ImageToVideo],
            inputs: vec![inrole("start_frame", 0, 1, "first_frame")],
            params: vec![
                prm("resolution", "enum", &[json!("720p"), json!("1080p")], Some(json!("720p"))),
                prm("aspect_ratio", "enum", &[json!("16:9"), json!("9:16"), json!("1:1")], Some(json!("16:9"))),
                prm("duration", "integer", &[], Some(json!(5))),
            ],
            audio: true,
            camera: true,
            endpoint: "text-to-video/kling-3.0-turbo".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.14, "per": "second"})),
    ));
    // Kling Image 4.0 (Usage Guide): Text+Referenz, `n` 1–9, 2K/4K/8K.
    // Preis (pricing/base/image): 2K $0.063/Bild (+ $0.003 je Referenz).
    out.push(remote(
        "kling-4.0-image",
        "Kling Image 4.0",
        Caps {
            kind: MediaKind::Image,
            modes: vec![Mode::TextToImage, Mode::ImageToImage],
            inputs: vec![inrole("reference", 0, 10, "refer_image")],
            params: vec![
                prm("resolution", "enum", &[json!("2k"), json!("4k"), json!("8k")], Some(json!("2k"))),
                prm("aspect_ratio", "enum", &[json!("16:9"), json!("9:16"), json!("1:1"), json!("4:3"), json!("3:4"), json!("3:2"), json!("2:3"), json!("21:9"), json!("auto")], Some(json!("auto"))),
                prm("n", "integer", &[], Some(json!(1))),
                prm("result_type", "enum", &[json!("single"), json!("series")], Some(json!("single"))),
            ],
            max_outputs: 9,
            seed: false,
            endpoint: "image-generation/kling-4.0".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.063, "per": "image"})),
    ));
    out
}
