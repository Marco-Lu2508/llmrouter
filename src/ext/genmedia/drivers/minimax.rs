//! MiniMax-Treiber (Platform-API `https://api.minimax.io`, Doku: `minimax/`).
//!
//! - Auth: `Authorization: Bearer <API_KEY>` auf allen Aufrufen.
//! - Video V2 (bevorzugt): `POST /v2/video_generation` mit
//!   `{model, content[{type:text|image_url|video_url|audio_url, role}],
//!   resolution, duration, ratio, generate_audio}` → `{task_id}`;
//!   Abfrage `GET /v2/query/video_generation/{task_id}` → `{task:{status,
//!   content{url}, error{code,message}, usage}}` (auch flach ohne `task`-Hülle).
//!   Abbrechen/Löschen: `DELETE /v2/video_generation/{task_id}`.
//! - Video V1 (Legacy-Modelle wie Hailuo): `POST /v1/video_generation` je nach
//!   Modell mit `{model, prompt, first_frame_image, last_frame_image,
//!   subject_reference, duration, resolution}` → `{task_id, base_resp}`;
//!   Abfrage `GET /v1/query/video_generation?task_id=` → `{status, file_id}`;
//!   Download erst über `GET /v1/files/retrieve?file_id=` → `file.download_url`.
//! - Bilder: `POST /v1/images/generations` (H3, synchron: `data[].url` oder
//!   Fehler je Bild) und `POST /v1/images/edits` (Referenzbilder); Legacy
//!   `POST /v1/image_generation` (`data.image_urls`). Synchrone Antworten
//!   werden als fertige Aufgabe vereitelt: `submit` liefert die Antwort
//!   gleich mit (über `status` wird sie nicht erneut gebaut) – dafür trägt
//!   der Treiber das Ergebnis in der Submit-Antwort (`sync_outputs`).
//! - Audio: `POST /v1/t2a_async_v2` → `{task_id, file_id}`; Abfrage
//!   `GET /v1/query/t2a_async_query_v2?task_id=` → `{status, file_id}`;
//!   Musik `POST /v1/music_generation` (synchron, hex oder URL).
//! - Fehler: `base_resp.status_code` (V1) bzw. OpenAI-artiges
//!   `{error:{type,message,http_code}}` (V2/Bilder). Kategorien getrennt:
//!   Inhalt blockiert (1026/1027/1040/1046), Guthaben leer (1008/2053/402),
//!   zu schnell (1002/1039/1045/2045…), vorübergehend (1000/1001/1024/1033).
//! - Preise (Doku: pricing_overview): Video je nach Modell/Auflösung pro
//!   Sekunde (z. B. MiniMax-H3 2K $0.13/s, 768P $0.08/s), Bilder tokenbasiert
//!   (Beispielkosten je Bild im Bericht), TTS je Zeichen ($100/M HD,
//!   $60/M Turbo), Musik $0.15/Track. Nur belegte Sätze als `gen_price` in
//!   der Katalog-Beschreibung; sonst keine Regel (Admin setzt, sonst 402).
//! - Webhook: Callback nur mit `challenge`-Echo (keine Signatur in der Doku)
//!   → wir nehmen **keinen** Webhook an und melden keinen an (nur Polling).
//! - Katalog: `GET /v1/models` (OpenAI-Form) liefert nur IDs → Fähigkeiten
//!   kommen aus der festen, belegten Beschreibung (`catalog()`).
use std::sync::Mutex;

use axum::http::{HeaderMap, Method};
use serde_json::{Map, Value, json};

use crate::db::Row;
use crate::ext::genmedia::caps::{Caps, InputRole, MediaKind, Mode, Param};
use crate::ext::genmedia::driver::*;

pub struct MinimaxDriver;

/// Synchrone Ergebnisse (Bilder/Musik) zwischen `submit` und dem Folge-`status`.
/// Schlüssel ist unsere upstream_id (bei synchronen Aufrufen die Request-ID des
/// Anbieters bzw. die Job-ID); der Worker pollt danach nur noch `status`, der
/// hier die zwischengespeicherten Ausgaben liefert. Einträge sind klein.
static SYNC_RESULTS: Mutex<Option<std::collections::HashMap<String, Vec<OutputRef>>>> = Mutex::new(None);

fn store_sync(key: &str, outs: Vec<OutputRef>) {
    if let Ok(mut g) = SYNC_RESULTS.lock() {
        g.get_or_insert_with(Default::default).insert(key.to_string(), outs);
    }
}

fn take_sync(key: &str) -> Option<Vec<OutputRef>> {
    SYNC_RESULTS.lock().ok().and_then(|mut g| g.as_mut().and_then(|m| m.remove(key)))
}

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {key}")), ("Content-Type".to_string(), "application/json".to_string())]
}

/// Fehler-Code aus einer Antwort (V1 `base_resp.status_code`, V2/H3 `error.message` mit `(code)`).
fn err_code(v: &Value) -> i64 {
    if let Some(c) = v.pointer("/base_resp/status_code").and_then(Value::as_i64) {
        return c;
    }
    let msg = v.pointer("/error/message").and_then(Value::as_str).unwrap_or("");
    // Format „… (1004)“ – Code in Klammern am Ende.
    msg.rsplit('(').next().and_then(|s| s.trim_end_matches(')').trim().parse::<i64>().ok()).unwrap_or(-1)
}

fn classify(http: u16, code: i64) -> (u16, bool) {
    match code {
        1026 | 1027 | 1040 | 1046 => (400, true),
        1008 | 2053 | 2067 => (402, false),
        1002 | 1039 | 1045 | 2045 | 2046 | 2047 | 2056 | 2062 => (429, false),
        1000 | 1001 | 1024 | 1033 | 2064 | 2066 | 2160 => (502, false),
        2013 | 2014 | 2022 | 2068 | 2069 => (400, false),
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
    let code = err_code(v);
    let (st, blocked) = classify(http, code);
    let msg = v
        .pointer("/error/message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| v.pointer("/base_resp/status_msg").and_then(Value::as_str).map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| error_text(v, "Anbieter lehnte die Anfrage ab"));
    DriverError {
        status: st,
        message: if blocked { format!("Inhalt vom Anbieter blockiert: {msg}") } else { crate::proxy::util::redact_cut(&msg, 400) },
        retry_after: retry,
        accepted: false,
        never_sent: false,
    }
}

fn base_ok(v: &Value) -> bool {
    // V1: base_resp.status_code == 0. V2/Bilder: kein Fehlerobjekt.
    if let Some(c) = v.pointer("/base_resp/status_code").and_then(Value::as_i64) {
        return c == 0;
    }
    v.get("error").is_none()
}

fn is_v2(req: &GenRequest) -> bool {
    let ep = req.caps.endpoint.trim();
    if ep.contains("/v2/") || ep.contains("v2/video") {
        return true;
    }
    if ep.contains("/v1/") || ep.contains("v1/") {
        return false;
    }
    // Modellnamen der Doku: H3-Video = V2, Hailuo/T2V/I2V/S2V = V1.
    let m = req.upstream_model.as_str();
    m.contains("H3") && !m.contains("Image")
}

fn is_image(req: &GenRequest) -> bool {
    req.caps.kind == MediaKind::Image
}

fn is_audio(req: &GenRequest) -> bool {
    req.caps.kind == MediaKind::Audio
}

fn is_music(req: &GenRequest) -> bool {
    req.upstream_model.contains("music")
}

/// V2-Körper: content-Array mit Rollen.
fn build_v2(req: &GenRequest) -> Value {
    let mut content: Vec<Value> = Vec::new();
    if let Some(p) = &req.prompt {
        content.push(json!({"type": "text", "text": p}));
    }
    for inp in &req.inputs {
        match inp.role.as_str() {
            "start_frame" => content.push(json!({"type": "image_url", "role": "first_frame", "image_url": {"url": inp.url}})),
            "end_frame" => content.push(json!({"type": "image_url", "role": "last_frame", "image_url": {"url": inp.url}})),
            "video" => content.push(json!({"type": "video_url", "role": "reference_video", "video_url": {"url": inp.url}})),
            "audio" => content.push(json!({"type": "audio_url", "role": "reference_audio", "audio_url": {"url": inp.url}})),
            _ => content.push(json!({"type": "image_url", "role": "reference_image", "image_url": {"url": inp.url}})),
        }
    }
    let mut b = Map::new();
    b.insert("model".into(), json!(req.upstream_model));
    b.insert("content".into(), json!(content));
    for p in &req.caps.params {
        if p.name == "concepts" {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    Value::Object(b)
}

/// V1-Körper je nach Rolle/Modell (T2V/I2V/FL2V/S2V teilen einen Endpunkt).
fn build_v1(req: &GenRequest) -> Value {
    let mut b = Map::new();
    b.insert("model".into(), json!(req.upstream_model));
    if let Some(p) = &req.prompt {
        b.insert("prompt".into(), json!(p));
    }
    for p in &req.caps.params {
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    let mut subj: Vec<Value> = Vec::new();
    for inp in &req.inputs {
        if inp.role.as_str() == "start_frame" {
            b.insert("first_frame_image".into(), json!(inp.url));
        } else if inp.role.as_str() == "end_frame" {
            b.insert("last_frame_image".into(), json!(inp.url));
        } else {
            subj.push(json!({"type": "character", "image": [inp.url]}));
        }
    }
    if !subj.is_empty() {
        b.insert("subject_reference".into(), json!(subj));
    }
    Value::Object(b)
}

/// H3-Bild (generations/edits) Körper.
fn build_h3_image(req: &GenRequest, edit: bool, n: i64) -> Value {
    let mut b = Map::new();
    b.insert("model".into(), json!(req.upstream_model));
    if let Some(p) = &req.prompt {
        b.insert("prompt".into(), json!(p));
    }
    b.insert("n".into(), json!(n));
    for p in &req.caps.params {
        if matches!(p.name.as_str(), "prompt" | "n" | "images") {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    if edit {
        let imgs: Vec<Value> = req.inputs.iter().map(|i| json!({"image_url": i.url})).collect();
        b.insert("images".into(), json!(imgs));
    }
    b.insert("response_format".into(), json!("url"));
    Value::Object(b)
}

/// Legacy-Bild Körper (`/v1/image_generation`).
fn build_legacy_image(req: &GenRequest, n: i64) -> Value {
    let mut b = Map::new();
    b.insert("model".into(), json!(req.upstream_model));
    if let Some(p) = &req.prompt {
        b.insert("prompt".into(), json!(p));
    }
    b.insert("n".into(), json!(n));
    for p in &req.caps.params {
        if p.name == "prompt" || p.name == "n" {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    if let Some(first) = req.inputs.first() {
        b.insert("subject_reference".into(), json!([{"type": "character", "image_file": first.url}]));
    }
    Value::Object(b)
}

fn image_outputs(v: &Value) -> Vec<OutputRef> {
    let mut out: Vec<OutputRef> = Vec::new();
    let push = |u: Option<&str>, out: &mut Vec<OutputRef>| {
        if let Some(u) = u.filter(|s| s.starts_with("http"))
            && !out.iter().any(|x| x.url == u)
        {
            out.push(OutputRef { url: u.to_string(), content_type: Some("image/*".into()), file_name: None });
        }
    };
    if let Some(data) = v.get("data").and_then(Value::as_array) {
        for d in data {
            push(d.get("url").and_then(Value::as_str), &mut out);
            if let Some(urls) = d.get("image_urls").and_then(Value::as_array) {
                for u in urls {
                    push(u.as_str(), &mut out);
                }
            }
        }
    } else if let Some(urls) = v.pointer("/data/image_urls").and_then(Value::as_array) {
        for u in urls {
            push(u.as_str(), &mut out);
        }
    }
    out
}

fn parse_v2_task(task: &Value) -> StatusUpdate {
    let st = task.get("status").and_then(Value::as_str).unwrap_or("queued");
    let err = task.get("error");
    let err_msg = err.and_then(|e| e.get("message")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let err_code_s = err.and_then(|e| e.get("code")).and_then(Value::as_str).unwrap_or("").to_string();
    let blocked = err_code_s.contains("sensitive") || err_msg.as_deref().is_some_and(|m| m.to_ascii_lowercase().contains("sensitive"));
    let mut u = StatusUpdate {
        status: match st {
            "succeeded" => JobStatus::Completed,
            "failed" => {
                if blocked {
                    JobStatus::Blocked
                } else {
                    JobStatus::Failed
                }
            }
            "cancelled" => JobStatus::Canceled,
            "running" => JobStatus::InProgress,
            _ => JobStatus::Queued,
        },
        error: err_msg,
        ..Default::default()
    };
    if u.status == JobStatus::Completed
        && let Some(url) = task.pointer("/content/url").and_then(Value::as_str).filter(|s| s.starts_with("http"))
    {
        u.outputs.push(OutputRef { url: url.to_string(), content_type: Some("video/*".into()), file_name: None });
    }
    if u.status == JobStatus::Completed && u.outputs.is_empty() {
        u.status = JobStatus::Failed;
        if u.error.is_none() {
            u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
        }
    }
    u
}

async fn call(route: &Row, key: &str, method: Method, path: &str, body: Option<&Value>) -> Result<(u16, Value, Option<f64>), DriverError> {
    let url = format!("{}{}", base_of(route), path);
    call_json(&crate::net::public::client(), route, method, &url, &auth_header(key), body).await
}

fn task_id_of(v: &Value) -> String {
    if let Some(id) = v.get("task_id") {
        return match id {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        };
    }
    v.get("id").and_then(Value::as_str).unwrap_or("").to_string()
}

impl GenDriver for MinimaxDriver {
    fn id(&self) -> &'static str {
        "minimax"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Keine Schätz-API in der Doku: Preisregel der Route gilt.
        Box::pin(async move { None })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            // Bewusst kein Webhook (keine Signatur in der Doku) – nur Polling.
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            if is_image(req) {
                return submit_image(route, req, &key).await;
            }
            if is_music(req) {
                return submit_music(route, req, &key).await;
            }
            if is_audio(req) {
                return submit_tts(route, req, &key).await;
            }
            let (path, body) = if is_v2(req) {
                ("/v2/video_generation".to_string(), build_v2(req))
            } else {
                ("/v1/video_generation".to_string(), build_v1(req))
            };
            let (code, v, retry) = call(route, &key, Method::POST, &path, Some(&body)).await?;
            if code >= 400 || !base_ok(&v) {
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
            if let Some(outs) = take_sync(upstream_id) {
                return Ok(StatusUpdate { status: JobStatus::Completed, outputs: outs, ..Default::default() });
            }
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            // Audio-Aufgaben (TTS async) haben eigene IDs/Felder.
            if upstream_id.starts_with("tts_") {
                return status_tts(route, &key, upstream_id.trim_start_matches("tts_")).await;
            }
            if looks_like_v2(upstream_id) {
                return status_v2(route, &key, upstream_id).await;
            }
            // V1-Video (Fallback) – V2-Antwortform wird defensiv erkannt.
            status_v1(route, &key, upstream_id).await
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
            if upstream_id.starts_with("tts_") || upstream_id.starts_with("img_") || upstream_id.starts_with("mus_") {
                return Err(DriverError::upstream(409, "Abbrechen beim Anbieter nicht möglich"));
            }
            // V2: DELETE bricht Queued ab bzw. löscht Fertiges (Doku).
            let path = format!("/v2/video_generation/{upstream_id}");
            let (code, v, retry) = call(route, &key, Method::DELETE, &path, None).await?;
            if code < 300 && base_ok(&v) {
                return Ok(());
            }
            if code == 404 {
                // V1-Aufgabe: kein Cancel-Endpunkt in der Doku.
                return Err(DriverError::upstream(409, "Abbrechen beim Anbieter nicht möglich"));
            }
            Err(err_of(code, &v, retry))
        })
    }

    fn parse_webhook(&self, _route: &Row, _headers: &HeaderMap, _raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Callback ohne Signatur (nur challenge-Echo) → nicht annehmen.
        Err(DriverError::upstream(503, "Webhooks werden für diesen Anbieter nicht angenommen (keine Signatur in der Doku)"))
    }

    fn upload_input<'a>(&'a self, route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        Box::pin(async move {
            // Doku (file-management/upload): POST /v1/files/upload multipart {purpose, file}
            // → {file:{file_id}, base_resp}; Referenz als mm_file://{file_id} (7 Tage).
            // purpose nach Dateityp: Bild→image_generation_input, Audio→voice_clone,
            // sonst video_generation_input.
            if bytes.is_empty() {
                return Err(DriverError::bad_request("Leere Eingabedatei"));
            }
            if bytes.len() > 200_000_000 {
                return Err(DriverError::bad_request("Eingabedatei zu groß"));
            }
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let (purpose, fname, limit) = if content_type.starts_with("image/") {
                ("image_generation_input", "input.png", 64_000_000usize)
            } else if content_type.starts_with("audio/") {
                ("voice_clone", "input.mp3", 200_000_000usize)
            } else {
                ("video_generation_input", "input.mp4", 512_000_000usize)
            };
            if bytes.len() > limit {
                return Err(DriverError::bad_request("Eingabedatei zu groß für diesen Zweck"));
            }
            let part = reqwest::multipart::Part::bytes(bytes.to_vec()).file_name(fname).mime_str(content_type).map_err(|_| DriverError::bad_request("Ungültiger Dateityp"))?;
            let form = reqwest::multipart::Form::new().text("purpose", purpose).part("file", part);
            let url = format!("{}/v1/files/upload", base_of(route));
            let resp = crate::net::public::client()
                .post(&url)
                .header("Authorization", format!("Bearer {key}"))
                .multipart(form)
                .send()
                .await
                .map_err(|e| {
                    if e.is_connect() {
                        DriverError::not_sent("Verbindung zum Anbieter fehlte")
                    } else {
                        DriverError::unclear("Upload an den Anbieter fehlgeschlagen")
                    }
                })?;
            let code = resp.status().as_u16();
            let v: Value = resp.json().await.unwrap_or(Value::Null);
            if code >= 400 || !base_ok(&v) {
                return Err(err_of(code, &v, None));
            }
            let fid = v.pointer("/file/file_id").map(|x| match x {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            });
            match fid.filter(|s| !s.is_empty()) {
                Some(fid) => Ok(format!("mm_file://{fid}")),
                None => Err(DriverError::unclear("Anbieter lieferte keine Datei-ID")),
            }
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            // Katalog-Endpunkt liefert nur IDs; Fähigkeiten aus fester Beschreibung.
            // (Aufruf trotzdem, damit ein leerer Key/Abbruch sichtbar wird.)
            let key = route_api_key(route).await;
            let _ = call(route, &key, Method::GET, "/v1/models", None).await;
            Ok(catalog())
        })
    }
}

fn looks_like_v2(_id: &str) -> bool {
    // V1- und V2-IDs sind beide numerische Strings; wir fragen zuerst V2 ab
    // und fallen bei 404 auf V1 zurück (in status_v2 behandelt).
    true
}

async fn status_v2(route: &Row, key: &str, upstream_id: &str) -> Result<StatusUpdate, DriverError> {
    let path = format!("/v2/query/video_generation/{upstream_id}");
    let (code, v, retry) = call(route, key, Method::GET, &path, None).await?;
    if code == 404 {
        // Keine V2-Aufgabe → V1-Fallback.
        return status_v1(route, key, upstream_id).await;
    }
    if code >= 400 || !base_ok(&v) {
        return Err(err_of(code, &v, retry));
    }
    let task = v.get("task").cloned().unwrap_or_else(|| v.clone());
    let mut u = parse_v2_task(&task);
    u.retry_after = retry;
    Ok(u)
}

async fn status_v1(route: &Row, key: &str, upstream_id: &str) -> Result<StatusUpdate, DriverError> {
    let path = format!("/v1/query/video_generation?task_id={upstream_id}");
    let (code, v, retry) = call(route, key, Method::GET, &path, None).await?;
    if code >= 400 || !base_ok(&v) {
        if code == 404 {
            return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
        }
        return Err(err_of(code, &v, retry));
    }
    // Flache V2-Antwort defensiv erkennen (falls der Pfad V2 liefert).
    if v.pointer("/task/status").is_some() || v.get("content").is_some() {
        let task = v.get("task").cloned().unwrap_or_else(|| v.clone());
        let mut u = parse_v2_task(&task);
        u.retry_after = retry;
        return Ok(u);
    }
    let st = v.get("status").and_then(Value::as_str).unwrap_or("Queueing");
    let mut u = StatusUpdate {
        status: match st {
            "Success" => JobStatus::Completed,
            "Fail" => JobStatus::Failed,
            "Processing" => JobStatus::InProgress,
            _ => JobStatus::Queued,
        },
        error: v.pointer("/base_resp/status_msg").and_then(Value::as_str).filter(|s| !s.is_empty() && *s != "success").map(str::to_string),
        retry_after: retry,
        ..Default::default()
    };
    if u.status == JobStatus::Completed {
        // Datei-URL erst über die File-API holen (Doku: Video Download).
        let file_id = v.get("file_id").map(|x| match x {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        });
        if let Some(fid) = file_id.filter(|s| !s.is_empty()) {
            let fpath = format!("/v1/files/retrieve?file_id={fid}");
            match call(route, key, Method::GET, &fpath, None).await {
                Ok((c2, fv, _)) if c2 < 400 && base_ok(&fv) => {
                    if let Some(url) = fv.pointer("/file/download_url").and_then(Value::as_str).filter(|s| s.starts_with("http")) {
                        u.outputs.push(OutputRef { url: url.to_string(), content_type: Some("video/*".into()), file_name: None });
                    }
                }
                _ => {}
            }
        }
        if u.outputs.is_empty() {
            u.status = JobStatus::Failed;
            if u.error.is_none() {
                u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
            }
        }
    }
    Ok(u)
}

async fn submit_image(route: &Row, req: &GenRequest, key: &str) -> Result<SubmitOutcome, DriverError> {
    let n = req.params.get("n").and_then(Value::as_i64).unwrap_or(1).max(1);
    let ep = req.caps.endpoint.trim().to_string();
    let (path, body) = if req.upstream_model.contains("H3-Image") || ep.contains("images") {
        if !req.inputs.is_empty() {
            ("/v1/images/edits".to_string(), build_h3_image(req, true, n))
        } else {
            ("/v1/images/generations".to_string(), build_h3_image(req, false, n))
        }
    } else {
        ("/v1/image_generation".to_string(), build_legacy_image(req, n))
    };
    let (code, v, retry) = call(route, key, Method::POST, &path, Some(&body)).await?;
    if code >= 400 || !base_ok(&v) {
        return Err(err_of(code, &v, retry));
    }
    let outs = image_outputs(&v);
    if outs.is_empty() {
        // Alle Bilder blockiert (422 mit usage) → ehrlich als Fehler melden.
        let (st, blocked) = classify(code, err_code(&v));
        let _ = blocked;
        return Err(DriverError { status: if st == 400 { 400 } else { 502 }, message: "Anbieter lieferte kein Bild (ggf. Inhalt blockiert)".into(), retry_after: retry, accepted: false, never_sent: false });
    }
    // Synchrone Antwort: wir synthetisieren eine Aufgaben-ID und merken die
    // Ausgaben; der Worker pollt `status` und bekommt Completed sofort.
    let up_id = format!("img_{}", crate::db::now() as i64);
    store_sync(&up_id, outs);
    Ok(SubmitOutcome { upstream_id: up_id, status: JobStatus::Completed, retry_after: retry, expires_at: None })
}

async fn submit_music(route: &Row, req: &GenRequest, key: &str) -> Result<SubmitOutcome, DriverError> {
    let mut b = Map::new();
    b.insert("model".into(), json!(req.upstream_model));
    if let Some(p) = &req.prompt {
        b.insert("prompt".into(), json!(p));
    }
    for p in &req.caps.params {
        if p.name == "prompt" {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    b.insert("output_format".into(), json!("url"));
    let body = Value::Object(b);
    let (code, v, retry) = call(route, key, Method::POST, "/v1/music_generation", Some(&body)).await?;
    if code >= 400 || !base_ok(&v) {
        return Err(err_of(code, &v, retry));
    }
    let url = v.pointer("/data/audio").and_then(Value::as_str).filter(|s| s.starts_with("http")).map(str::to_string);
    let outs = match url {
        Some(u) => vec![OutputRef { url: u, content_type: Some("audio/*".into()), file_name: None }],
        None => {
            // Hex-Antwort nicht als URL – ohne URL kein Ergebnispfad (Worker kopiert nur URLs).
            return Err(DriverError::unclear("Musik-Antwort ohne URL (hex) kann nicht kopiert werden"));
        }
    };
    let up_id = format!("mus_{}", crate::db::now() as i64);
    store_sync(&up_id, outs);
    Ok(SubmitOutcome { upstream_id: up_id, status: JobStatus::Completed, retry_after: retry, expires_at: None })
}

async fn submit_tts(route: &Row, req: &GenRequest, key: &str) -> Result<SubmitOutcome, DriverError> {
    let mut b = Map::new();
    b.insert("model".into(), json!(req.upstream_model));
    if let Some(p) = &req.prompt {
        b.insert("text".into(), json!(p));
    }
    // voice_setting ist Pflicht (Doku) – Stimmauswahl als Parameter `voice_id`.
    let voice = req.params.get("voice_id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| "male-qn-qingse".to_string());
    let mut vs = Map::new();
    vs.insert("voice_id".into(), json!(voice));
    for k in ["speed", "vol", "pitch"] {
        if let Some(v) = req.params.get(k) {
            vs.insert(k.into(), v.clone());
        }
    }
    b.insert("voice_setting".into(), Value::Object(vs));
    if let Some(v) = req.params.get("audio_setting") {
        b.insert("audio_setting".into(), v.clone());
    }
    if let Some(v) = req.params.get("language_boost") {
        b.insert("language_boost".into(), v.clone());
    }
    let body = Value::Object(b);
    let (code, v, retry) = call(route, key, Method::POST, "/v1/t2a_async_v2", Some(&body)).await?;
    if code >= 400 || !base_ok(&v) {
        return Err(err_of(code, &v, retry));
    }
    let tid = task_id_of(&v);
    if tid.is_empty() {
        return Err(DriverError::unclear("Anbieter lieferte keine Aufgaben-ID"));
    }
    Ok(SubmitOutcome { upstream_id: format!("tts_{tid}"), status: JobStatus::Queued, retry_after: retry, expires_at: None })
}

async fn status_tts(route: &Row, key: &str, task_id: &str) -> Result<StatusUpdate, DriverError> {
    let path = format!("/v1/query/t2a_async_query_v2?task_id={task_id}");
    let (code, v, retry) = call(route, key, Method::GET, &path, None).await?;
    if code >= 400 || !base_ok(&v) {
        return Err(err_of(code, &v, retry));
    }
    let st = v.get("status").and_then(Value::as_str).unwrap_or("Processing");
    let mut u = StatusUpdate {
        status: match st {
            "Success" => JobStatus::Completed,
            "Failed" => JobStatus::Failed,
            "Expired" => JobStatus::Expired,
            _ => JobStatus::InProgress,
        },
        retry_after: retry,
        ..Default::default()
    };
    if u.status == JobStatus::Completed {
        let fid = v.get("file_id").map(|x| match x {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        });
        if let Some(fid) = fid.filter(|s| !s.is_empty()) {
            let fpath = format!("/v1/files/retrieve?file_id={fid}");
            if let Ok((c2, fv, _)) = call(route, key, Method::GET, &fpath, None).await
                && c2 < 400
                && base_ok(&fv)
                && let Some(url) = fv.pointer("/file/download_url").and_then(Value::as_str).filter(|s| s.starts_with("http"))
            {
                u.outputs.push(OutputRef { url: url.to_string(), content_type: Some("audio/*".into()), file_name: None });
            }
        }
        if u.outputs.is_empty() {
            u.status = JobStatus::Failed;
            u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
        }
    }
    Ok(u)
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

/// Feste Beschreibung aus der Doku (V2-Schema, V1-Schemata, Pricing-Übersicht).
/// Preise: nur belegte Sätze (Video $/s je Auflösung, TTS $/Zeichen → als
/// Obergrenze über `request` nicht ehrlich abbildbar, daher Musik/Bild/Video).
fn catalog() -> Vec<RemoteModel> {
    let mut out: Vec<RemoteModel> = Vec::new();
    let v2_inputs = vec![inrole("start_frame", 0, 1, "first_frame"), inrole("end_frame", 0, 1, "last_frame"), inrole("reference", 0, 9, "reference_image"), inrole("video", 0, 3, "reference_video"), inrole("audio", 0, 3, "reference_audio")];
    let v2_params = vec![
        prm("resolution", "enum", &[json!("480P"), json!("768P"), json!("1080P"), json!("2K")], Some(json!("768P"))),
        prm("duration", "integer", &[], Some(json!(5))),
        prm("ratio", "enum", &[json!("adaptive"), json!("21:9"), json!("16:9"), json!("4:3"), json!("1:1"), json!("3:4"), json!("9:16")], Some(json!("adaptive"))),
        prm("generate_audio", "boolean", &[], Some(json!(true))),
    ];
    // MiniMax-H3 (V2, Pricing: 2K $0.13/s, 768P $0.08/s → Obergrenze 2K-Regel).
    out.push(remote(
        "MiniMax-H3",
        "MiniMax H3",
        Caps { kind: MediaKind::Video, modes: vec![Mode::TextToVideo, Mode::ImageToVideo], inputs: v2_inputs.clone(), params: v2_params.clone(), audio: true, camera: true, endpoint: "/v2/video_generation".into(), ..Default::default() },
        Some(json!({"amount": 0.13, "per": "second"})),
    ));
    out.push(remote(
        "MiniMax-H3-Highspeed",
        "MiniMax H3 Highspeed",
        Caps { kind: MediaKind::Video, modes: vec![Mode::TextToVideo, Mode::ImageToVideo], inputs: v2_inputs.clone(), params: v2_params.clone(), audio: true, camera: true, endpoint: "/v2/video_generation".into(), ..Default::default() },
        Some(json!({"amount": 0.06, "per": "second"})),
    ));
    out.push(remote(
        "MiniMax-H3-Lite",
        "MiniMax H3 Lite",
        Caps { kind: MediaKind::Video, modes: vec![Mode::TextToVideo, Mode::ImageToVideo], inputs: v2_inputs.clone(), params: v2_params.clone(), audio: true, camera: true, endpoint: "/v2/video_generation".into(), ..Default::default() },
        Some(json!({"amount": 0.04, "per": "second"})),
    ));
    // Hailuo V1 (Pricing legacy: 2.3 768P 6s $0.28 ≈ $0.047/s, 1080P 6s $0.49 → keine ehrliche Einzelregel je Dauer → keine).
    out.push(remote(
        "MiniMax-Hailuo-2.3",
        "MiniMax Hailuo 2.3",
        Caps {
            kind: MediaKind::Video,
            modes: vec![Mode::TextToVideo, Mode::ImageToVideo],
            inputs: vec![inrole("start_frame", 0, 1, "first_frame_image")],
            params: vec![
                prm("duration", "integer", &[], Some(json!(6))),
                prm("resolution", "enum", &[json!("768P"), json!("1080P")], Some(json!("768P"))),
                prm("prompt_optimizer", "boolean", &[], Some(json!(true))),
            ],
            audio: true,
            camera: true,
            endpoint: "/v1/video_generation".into(),
            ..Default::default()
        },
        None,
    ));
    // H3-Bild (Pricing: tokenbasiert, Beispiele $0.02179 (1K) … → keine feste Regel).
    out.push(remote(
        "MiniMax-H3-Image",
        "MiniMax H3 Image",
        Caps {
            kind: MediaKind::Image,
            modes: vec![Mode::TextToImage, Mode::ImageToImage, Mode::Edit],
            inputs: vec![inrole("reference", 0, 16, "images")],
            params: vec![
                prm("n", "integer", &[], Some(json!(1))),
                prm("area", "enum", &[json!("1K"), json!("2K"), json!("4K")], Some(json!("4K"))),
                prm("output_format", "enum", &[json!("png"), json!("jpeg"), json!("webp")], Some(json!("jpeg"))),
            ],
            max_outputs: 10,
            endpoint: "/v1/images/generations".into(),
            ..Default::default()
        },
        None,
    ));
    // Legacy-Bild image-01 ($0.0035/Bild, Pricing legacy).
    out.push(remote(
        "image-01",
        "MiniMax image-01",
        Caps {
            kind: MediaKind::Image,
            modes: vec![Mode::TextToImage, Mode::ImageToImage],
            inputs: vec![inrole("reference", 0, 1, "subject_reference")],
            params: vec![
                prm("aspect_ratio", "enum", &[json!("1:1"), json!("16:9"), json!("4:3"), json!("3:2"), json!("2:3"), json!("3:4"), json!("9:16"), json!("21:9")], Some(json!("1:1"))),
                prm("n", "integer", &[], Some(json!(1))),
                prm("seed", "integer", &[], None),
            ],
            max_outputs: 9,
            seed: true,
            endpoint: "/v1/image_generation".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.0035, "per": "image"})),
    ));
    // TTS async (Preis je Zeichen – als `request`-Regel nicht ehrlich → keine Regel;
    // der Admin setzt eine Obergrenze je Anfrage, sonst 402).
    out.push(remote(
        "speech-2.8-hd",
        "Speech 2.8 HD (async)",
        Caps {
            kind: MediaKind::Audio,
            modes: vec![Mode::TextToAudio],
            inputs: vec![],
            params: vec![
                prm("voice_id", "string", &[], Some(json!("male-qn-qingse"))),
                prm("speed", "number", &[], Some(json!(1.0))),
                prm("vol", "number", &[], Some(json!(1.0))),
                prm("pitch", "integer", &[], Some(json!(0))),
            ],
            endpoint: "/v1/t2a_async_v2".into(),
            ..Default::default()
        },
        None,
    ));
    // Musik ($0.15/Track bis 5 min, Pricing).
    out.push(remote(
        "music-3.0",
        "Music 3.0",
        Caps {
            kind: MediaKind::Audio,
            modes: vec![Mode::TextToAudio],
            inputs: vec![inrole("audio", 0, 1, "audio_url")],
            params: vec![
                prm("lyrics", "string", &[], None),
                prm("is_instrumental", "boolean", &[], Some(json!(false))),
            ],
            endpoint: "/v1/music_generation".into(),
            ..Default::default()
        },
        Some(json!({"amount": 0.15, "per": "request"})),
    ));
    out
}
