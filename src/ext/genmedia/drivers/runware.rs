//! Runware-Treiber (REST `POST https://api.runware.ai/v1`, Doku: `runware/`).
//!
//! - Auth: `Authorization: Bearer <API_KEY>` (Header-Auth der Doku; wir senden
//!   den Schlüssel nie im Body). Ein Schlüssel je Provider-Zeile.
//! - Ein Endpunkt für alles: Body ist ein JSON-Array mit einem Aufgaben-Objekt
//!   (`taskType`, `taskUUID`, `model`, `positivePrompt`, …). Wir senden immer
//!   `deliveryMethod: "async"` + `includeCost: true` und pollen mit
//!   `taskType: "getResponse"`.
//! - Antwort-Form: `{"data":[{taskUUID, taskType, status?, <Ergebnis-URL>, cost?}],
//!   "errors":[{code, message, taskUUID, retryable?, retryAfter?}]}`.
//!   Erfolgreich heißt hier: `imageURL`/`videoURL`/`audioURL` vorhanden oder
//!   `outputs.files[].url` (3D); `status` ist `processing`/`success`/`error`.
//! - `taskUUID` ist die Anbieter-ID des Auftrags. Sie leiten wir deterministisch
//!   aus unserer Job-ID ab (UUID-Form nötig): gleicher Resubmit → gleiche
//!   Aufgabe, kein Doppel-Start (Doku_conflictTaskUUID_).
//! - Kosten: die Antwort trägt `cost` (USD, nur mit `includeCost: true`).
//!   Für die Schätzung vorab gibt es keine Preis-API; die Preisregel der Route
//!   (`gen_price`) gilt – ohne Regel kein Start (402), nie kostenlos.
//! - Ergebnis-URLs laufen 7 Tage (unter ZDR nur 60 s) – der Worker kopiert
//!   sie sofort in unseren Speicher, Polling ist der verlässliche Pfad.
//! - Webhook (`webhookURL` im Auftrag): Die Doku beschreibt **keine**
//!   Signatur – nur URL-Parameter als Token. Wir nehmen daher **keinen**
//!   Webhook an und melden keinen an (nur Polling). Ein Token im
//!   Webhook-Pfad wäre rätbar und damit keine Prüfung.

use axum::http::{HeaderMap, Method};
use serde_json::{Map, Value, json};

use crate::db::Row;
use crate::ext::genmedia::caps::{MediaKind, Mode};
use crate::ext::genmedia::driver::*;

/// Aufgaben-Typ je Medienart (Doku: Introduction).
fn task_type(kind: MediaKind) -> &'static str {
    match kind {
        MediaKind::Image => "imageInference",
        MediaKind::Video => "videoInference",
        MediaKind::Audio => "audioInference",
        MediaKind::Model3d => "3dInference",
    }
}

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![
        ("Authorization".to_string(), format!("Bearer {key}")),
        ("Content-Type".to_string(), "application/json".to_string()),
    ]
}

/// Deterministische UUID (Version 4, Variante RFC 4122) aus unserer Job-ID.
/// Runware verlangt UUID-v4-Form für `taskUUID`; aus der Job-ID abgeleitet
/// bleibt ein erneutes Senden (unklarer Ausgang) dieselbe Aufgabe.
fn task_uuid(job_id: &str) -> String {
    use sha2::Digest;
    // SHA-256, weil das Ergebnis auch nach einem Update gleich bleiben muss: Eine andere Nummer wäre ein zweiter, bezahlter Auftrag.
    let mut b = [0u8; 16];
    b.copy_from_slice(&sha2::Sha256::digest(job_id.as_bytes())[..16]);
    b[6] = (b[6] & 0x0f) | 0x40; // Version 4
    b[8] = (b[8] & 0x3f) | 0x80; // Variante RFC 4122
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Auftragskörper bauen. Felder der Doku: `model` (AIR), `positivePrompt`,
/// `negativePrompt`, `width`/`height`, `resolution`, `duration`, `seed`,
/// `numberResults`, `outputFormat`, `inputs.frameImages|referenceImages|
/// referenceVideos|referenceAudios`. Übrige Caps-Parameter gehen unverändert
/// durch (Runware-Schema ist je Modell anders; unbekannte Parameter lehnt
/// Runware ab – die Fähigkeiten-Beschreibung der Route steuert die Namen).
fn build_task(req: &GenRequest, tid: &str) -> Value {
    let mut b = Map::new();
    b.insert("taskType".into(), json!(task_type(req.caps.kind)));
    b.insert("taskUUID".into(), json!(tid));
    b.insert("model".into(), json!(req.upstream_model));
    b.insert("deliveryMethod".into(), json!("async"));
    b.insert("includeCost".into(), json!(true));
    if req.caps.kind == MediaKind::Audio {
        // Audio-Modelle (TTS) bekommen den Text über `speech.text` (Doku: audioInference-Beispiel),
        // kein `positivePrompt`.
        if let Some(p) = &req.prompt {
            b.insert("speech".into(), json!({"text": p}));
        }
    } else if let Some(p) = &req.prompt {
        b.insert("positivePrompt".into(), json!(p));
    }
    if let Some(neg) = req.params.get("negative_prompt") {
        b.insert("negativePrompt".into(), neg.clone());
    }
    for p in &req.caps.params {
        if p.name == "negative_prompt" || p.name == "n" {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    // Ausgabenzahl: `n` wird zu `numberResults`; `num_images` (Caps-Name vieler
    // Modelle) ebenso, wenn das Schema ihn nicht selbst führt.
    let n = req.params.get("numberResults").or_else(|| req.params.get("n")).or_else(|| req.params.get("num_images")).and_then(Value::as_i64).unwrap_or(1);
    if n > 1 && !b.contains_key("numberResults") {
        b.insert("numberResults".into(), json!(n));
    }
    // Eingaben nach Rollen.
    let mut frames: Vec<Value> = Vec::new();
    let mut refs: Vec<Value> = Vec::new();
    let mut ref_videos: Vec<Value> = Vec::new();
    let mut ref_audios: Vec<Value> = Vec::new();
    for inp in &req.inputs {
        match inp.role.as_str() {
            "start_frame" => frames.push(json!({"image": inp.url, "frame": "first"})),
            "end_frame" => frames.push(json!({"image": inp.url, "frame": "last"})),
            "video" => ref_videos.push(json!(inp.url)),
            "audio" => ref_audios.push(json!(inp.url)),
            "mask" => refs.push(json!(inp.url)),
            _ => refs.push(json!(inp.url)),
        }
    }
    if !frames.is_empty() || !refs.is_empty() || !ref_videos.is_empty() || !ref_audios.is_empty() {
        let mut inputs = Map::new();
        if !frames.is_empty() {
            inputs.insert("frameImages".into(), json!(frames));
        }
        if !refs.is_empty() {
            inputs.insert("referenceImages".into(), json!(refs));
        }
        if !ref_videos.is_empty() {
            inputs.insert("referenceVideos".into(), json!(ref_videos));
        }
        if !ref_audios.is_empty() {
            inputs.insert("referenceAudios".into(), json!(ref_audios));
        }
        b.insert("inputs".into(), Value::Object(inputs));
    }
    Value::Object(b)
}

/// Ergebnis-URLs aus einem Daten-Eintrag (Doku: `imageURL`/`videoURL`/`audioURL`,
/// 3D über `outputs.files[].url`).
fn outputs_of(item: &Value) -> Vec<OutputRef> {
    let mut out: Vec<OutputRef> = Vec::new();
    let push = |u: Option<&str>, ct: Option<&str>, out: &mut Vec<OutputRef>| {
        if let Some(u) = u.filter(|s| s.starts_with("http"))
            && !out.iter().any(|x| x.url == u)
        {
            out.push(OutputRef { url: u.to_string(), content_type: ct.map(str::to_string), file_name: None });
        }
    };
    push(item.get("imageURL").and_then(Value::as_str), Some("image/*"), &mut out);
    push(item.get("videoURL").and_then(Value::as_str), Some("video/*"), &mut out);
    push(item.get("audioURL").and_then(Value::as_str), Some("audio/*"), &mut out);
    if let Some(files) = item.pointer("/outputs/files").and_then(Value::as_array) {
        for f in files {
            push(f.get("url").and_then(Value::as_str), None, &mut out);
        }
    }
    // Text-Ergebnisse sind keine Dateien – für Medien-Routen ignorieren.
    out
}

/// Fehler-Kategorien aus Code/HTTP (Doku: Errors): blockiert, Guthaben leer,
/// zu schnell, vorübergehend. Liefert (Status, Meldung, retry_after, blockiert?).
fn classify(code: &str, http: u16, retry_after: Option<f64>) -> (u16, bool) {
    let c = code.to_ascii_lowercase();
    if c.contains("reject") || c.contains("safety") || c.contains("moderation") || c.contains("blocked") {
        return (400, true);
    }
    if http == 402 || c.contains("balance") || c.contains("insufficient") || c.contains("credit") {
        return (402, false);
    }
    if http == 429 || c.contains("overload") || c.contains("rate") || c.contains("capacity") {
        return (429, false);
    }
    if (500..600).contains(&http) || c.contains("unavailable") || c.contains("timeout") || c.contains("failedgeneration") {
        return (502, false);
    }
    let _ = retry_after;
    (if (400..500).contains(&http) { http } else { 502 }, false)
}

fn first_error(v: &Value) -> Option<Value> {
    v.get("errors").and_then(Value::as_array).and_then(|a| a.first()).cloned()
}

fn err_of(code_http: u16, v: &Value, retry: Option<f64>) -> DriverError {
    let e = first_error(v).unwrap_or(Value::Null);
    let code = e.get("code").and_then(Value::as_str).unwrap_or("").to_string();
    let ra = e.get("retryAfter").and_then(Value::as_f64).or(retry);
    let (st, blocked) = classify(&code, code_http, ra);
    let msg = e.get("message").and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty()).unwrap_or_else(|| "Anbieter lehnte die Anfrage ab".to_string());
    let mut de = DriverError { status: st, message: crate::proxy::util::redact_cut(&msg, 400), retry_after: ra, accepted: false, never_sent: false };
    if blocked {
        de.message = format!("Inhalt vom Anbieter blockiert: {}", de.message);
    }
    de
}

/// Einen Daten-Eintrag (aus Submit-Ack, Polling oder – nicht genutzt – Webhook)
/// in ein StatusUpdate übersetzen.
fn parse_item(item: &Value) -> StatusUpdate {
    let st = item.get("status").and_then(Value::as_str).unwrap_or("");
    let outputs = outputs_of(item);
    let mut u = StatusUpdate {
        status: match st {
            "success" => JobStatus::Completed,
            "error" => JobStatus::Failed,
            "processing" => JobStatus::InProgress,
            _ if !outputs.is_empty() => JobStatus::Completed,
            _ => JobStatus::Queued,
        },
        progress: item.get("progress").and_then(Value::as_f64).map(|p| p / 100.0),
        upstream_cost: item.get("cost").and_then(Value::as_f64).filter(|x| *x > 0.0 && x.is_finite()),
        ..Default::default()
    };
    if u.status == JobStatus::Completed && outputs.is_empty() {
        u.status = JobStatus::Failed;
        u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
    }
    u.outputs = outputs;
    u
}

pub struct RunwareDriver;

async fn call(route: &Row, key: &str, body: &Value) -> Result<(u16, Value, Option<f64>), DriverError> {
    // Endpunkt ist die Basis selbst (`https://api.runware.ai/v1`, Doku: Authentication).
    let url = base_of(route);
    call_json(&crate::net::public::client(), route, Method::POST, &url, &auth_header(key), Some(body)).await
}

impl GenDriver for RunwareDriver {
    fn id(&self) -> &'static str {
        "runware"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Keine Preis-API bei Runware: die Preisregel der Route gilt (sonst 402).
        Box::pin(async move { None })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            // Bewusst kein Webhook (keine Signatur in der Doku) – nur Polling.
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            // `idem_key` ist unsere Job-ID; daraus die taskUUID ableiten.
            let tid = if is_uuid(idem_key) { idem_key.to_string() } else { task_uuid(idem_key) };
            let body = json!([build_task(req, &tid)]);
            let (code, v, retry) = call(route, &key, &body).await?;
            if first_error(&v).is_some() {
                // `conflictTaskUUID`: dieselbe Aufgabe läuft schon → als angenommen werten.
                let e = first_error(&v).unwrap_or(Value::Null);
                if e.get("code").and_then(Value::as_str) == Some("conflictTaskUUID") {
                    return Ok(SubmitOutcome { upstream_id: tid, status: JobStatus::InProgress, retry_after: retry, expires_at: None });
                }
                return Err(err_of(code, &v, retry));
            }
            if code >= 400 {
                return Err(err_of(code, &v, retry));
            }
            let item = v.get("data").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
            let up = item.get("taskUUID").and_then(Value::as_str).unwrap_or("").to_string();
            if !is_uuid(&up) {
                // Antwort ohne gültige taskUUID nach 2xx: Ausgang unklar (abgefragt wird
                // mit unserer taskUUID weiter – sie ist die Anbieter-ID).
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Aufgabe (taskUUID)"));
            }
            let upd = parse_item(&item);
            Ok(SubmitOutcome { upstream_id: up, status: upd.status, retry_after: retry, expires_at: None })
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !is_uuid(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let body = json!([{"taskType": "getResponse", "taskUUID": upstream_id}]);
            let (code, v, retry) = call(route, &key, &body).await?;
            if let Some(e) = first_error(&v) {
                let ec = e.get("code").and_then(Value::as_str).unwrap_or("");
                if code == 404 || ec == "taskNotFound" || ec == "notFound" {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                // Teil-Ergebnisse in data[] trotzdem nutzen: Fehler-Einträge daneben
                // sind fremde Bedingungen; unser Eintrag entscheidet.
            }
            if code >= 400 && first_error(&v).is_some() {
                return Err(err_of(code, &v, retry));
            }
            let items = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
            // Mehrere Ergebnisse je Aufgabe: alle erfolgreichen einsammeln.
            let mut upd = StatusUpdate { status: JobStatus::Queued, ..Default::default() };
            let mut any_success = false;
            let mut any_processing = false;
            for it in &items {
                let p = parse_item(it);
                upd.progress = upd.progress.or(p.progress);
                upd.upstream_cost = Some(upd.upstream_cost.unwrap_or(0.0) + p.upstream_cost.unwrap_or(0.0));
                match p.status {
                    JobStatus::Completed => {
                        any_success = true;
                        upd.outputs.extend(p.outputs);
                    }
                    JobStatus::InProgress | JobStatus::Queued => any_processing = true,
                    JobStatus::Failed => {
                        upd.error = p.error.clone().or_else(|| it.get("error").and_then(|e| e.get("message")).and_then(Value::as_str).map(str::to_string));
                    }
                    _ => {}
                }
            }
            if upd.upstream_cost == Some(0.0) {
                upd.upstream_cost = None;
            }
            if any_success && !any_processing {
                upd.status = JobStatus::Completed;
                if upd.outputs.is_empty() {
                    upd.status = JobStatus::Failed;
                    upd.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
                }
            } else if any_processing {
                upd.status = JobStatus::InProgress;
            } else if let Some(e) = first_error(&v) {
                let ec = e.get("code").and_then(Value::as_str).unwrap_or("").to_string();
                let (st, blocked) = classify(&ec, code, retry);
                let _ = st;
                upd.status = if blocked { JobStatus::Blocked } else { JobStatus::Failed };
                upd.error = Some(e.get("message").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| "Generierung fehlgeschlagen".into()));
                upd.retry_after = e.get("retryAfter").and_then(Value::as_f64).or(retry);
                return Ok(upd);
            }
            upd.retry_after = retry;
            Ok(upd)
        })
    }

    fn cancel<'a>(&'a self, _route: &'a Row, _upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        // Runware bietet (in der heruntergeladenen Doku) keinen Abbruch-Endpunkt:
        // ehrlich „nicht möglich“ melden – der Worker markiert dann nur lokal.
        Box::pin(async move { Err(DriverError::upstream(409, "Abbrechen beim Anbieter nicht möglich")) })
    }

    fn parse_webhook(&self, _route: &Row, _headers: &HeaderMap, _raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Keine Signatur in der Doku → Webhook wird nicht angenommen (nur Polling).
        Err(DriverError::upstream(503, "Webhooks werden für diesen Anbieter nicht angenommen (keine Signatur in der Doku)"))
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            // Katalog: öffentlicher Index (id, AIR, Fähigkeiten, Schema-URL) +
            // `modelSearch`-Aufgabe. Wir nutzen den Index und leiten je Modell die
            // Fähigkeiten aus dem Schema-Dokument ab. Beides ist öffentlich: Der
            // Schlüssel geht dabei nie mit.
            let base = base_of(route);
            // Basis kann `https://api.runware.ai/v1` sein; das Schema-Dokument
            // liegt unter `https://runware.ai/docs/models/<id>/schema.json`.
            // Aus der Basis ableiten: Host `api.runware.ai` → `runware.ai`.
            let docs_base = {
                let b = base.trim_end_matches('/');
                // Schema des Systems: `https://api.runware.ai/v1` → `https://runware.ai/docs`.
                if let Some(i) = b.find("://") {
                    let scheme = &b[..i];
                    let rest = &b[i + 3..];
                    let host = rest.split('/').next().unwrap_or("");
                    let bare = host.strip_prefix("api.").unwrap_or(host);
                    format!("{scheme}://{bare}/docs")
                } else {
                    "https://runware.ai/docs".to_string()
                }
            };
            let idx_url = format!("{docs_base}/models/index.json");
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &idx_url, &[], None).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Katalog konnte nicht geladen werden"), retry_after: retry, accepted: false, never_sent: false });
            }
            let arr = v.as_array().cloned().unwrap_or_default();
            let mut out: Vec<RemoteModel> = Vec::new();
            for m in arr.iter().filter(|m| m.get("status").and_then(Value::as_str) == Some("live")).take(60) {
                let air = m.get("air").and_then(Value::as_str).unwrap_or("").trim().to_string();
                let schema_url = m.get("schema").and_then(Value::as_str).unwrap_or("").trim().to_string();
                if air.is_empty() || schema_url.is_empty() {
                    continue;
                }
                let schema = fetch_schema(route, &docs_base, &schema_url).await;
                let caps = schema.as_ref().and_then(|v| caps_of_schema(v, &air, m));
                let gen_price = schema.as_ref().and_then(gen_price_of_schema);
                out.push(RemoteModel {
                    upstream_id: air,
                    name: m.get("name").and_then(Value::as_str).map(str::to_string),
                    description: m.get("creator").and_then(Value::as_str).map(str::to_string),
                    caps,
                    gen_price,
                });
            }
            out.sort_by(|a, b| a.upstream_id.cmp(&b.upstream_id));
            Ok(out)
        })
    }
}

/// Fähigkeiten aus dem Schema des Modells ableiten (OpenAPI `RequestBody.properties`,
/// `inputs.*` als Rollen, `info.x-capabilities` als Modi, `info.x-pricing` für die Regel).
fn caps_of_schema(v: &Value, air: &str, meta: &Value) -> Option<crate::ext::genmedia::caps::Caps> {
    let rb = v.pointer("/components/schemas/RequestBody/items")?.clone();
    let props_all = rb.get("properties")?.as_object()?.clone();
    // Nur echte Eingabe-Parameter übernehmen (keine Steuer-Felder der Aufgabe).
    let props: serde_json::Map<String, Value> = props_all
        .clone()
        .into_iter()
        .filter(|(k, _)| !matches!(k.as_str(), "model" | "taskType" | "taskUUID" | "webhookURL" | "includeCost" | "deliveryMethod" | "inputs" | "positivePrompt" | "speech" | "contentMarking" | "safety" | "ttl" | "outputType" | "uploadEndpoint"))
        .collect();
    let caps_list: Vec<String> = meta.get("capabilities").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    let kind = kind_of(&caps_list);
    let mut caps = crate::ext::genmedia::caps::caps_from_schema(kind, mode_of(&caps_list), air, &Value::Object({
        let mut m = Map::new();
        m.insert("properties".into(), Value::Object(props));
        m
    }));
    // Eingabe-Rollen aus `inputs.*` (Runware-Namen der Doku).
    let mut inputs: Vec<crate::ext::genmedia::caps::InputRole> = Vec::new();
    if let Some(inp) = props_all.get("inputs").and_then(|i| i.get("properties")).and_then(Value::as_object) {
        for (fname, _) in inp {
            let (role, max) = match fname.as_str() {
                "frameImages" => ("start_frame", 2),
                "referenceImages" => ("reference", 10),
                "referenceVideos" => ("video", 5),
                "referenceAudios" => ("audio", 5),
                _ => continue,
            };
            inputs.push(crate::ext::genmedia::caps::InputRole { role: role.to_string(), min: 0, max, formats: vec![], max_bytes: 0, field: fname.clone(), per_item_role: false });
        }
    }
    if !inputs.is_empty() {
        caps.inputs = inputs;
    }
    if let Some(p) = caps.param("numberResults") {
        caps.max_outputs = p.max.unwrap_or(4.0) as i64;
    }
    caps.endpoint = air.to_string();
    Some(caps)
}

/// Schema-Dokument laden. Die Adresse steht in einer fremden Antwort: nur vom Server der Doku und nur erlaubte Ziele.
async fn fetch_schema(route: &Row, docs_base: &str, schema_url: &str) -> Option<Value> {
    let (url, docs) = (url::Url::parse(schema_url).ok()?, url::Url::parse(docs_base).ok()?);
    if url.origin() != docs.origin() || crate::net::public::check_url(&url).is_err() {
        return None;
    }
    let (code, v, _) = call_json(&crate::net::public::client(), route, Method::GET, url.as_str(), &[], None).await.ok()?;
    (code < 400).then_some(v)
}

/// Preisregel aus `info["x-pricing"].rates` (Doku: `amount`/`unit`):
/// `durationSecond` → `second`, `output` → `request`. Nur wenn genau ein
/// einschlägiger Satz ohne Sale existiert – sonst keine Regel (Admin setzt).
fn gen_price_of_schema(v: &Value) -> Option<Value> {
    let pricing = v.pointer("/info/x-pricing")?;
    let rates = pricing.get("rates").and_then(Value::as_array)?;
    let mut found: Option<Value> = None;
    for r in rates {
        let amount = r.get("amount").and_then(Value::as_f64).filter(|x| *x > 0.0)?;
        let per = match r.get("unit").and_then(Value::as_str) {
            Some("durationSecond") => "second",
            Some("output") => "request",
            _ => continue,
        };
        let cand = json!({"amount": amount, "per": per});
        if let Some(prev) = &found
            && prev != &cand
        {
            return None; // mehrere Sätze (z. B. je Auflösung) – keine einzelne Regel raten
        }
        found = Some(cand);
    }
    found
}

fn kind_of(caps_list: &[String]) -> MediaKind {
    let j = caps_list.join(" ");
    if j.contains("text-to-3d") || j.contains("image-to-3d") {
        MediaKind::Model3d
    } else if j.contains("text-to-video") || j.contains("image-to-video") || j.contains("video-to-video") {
        MediaKind::Video
    } else if j.contains("text-to-audio") || j.contains("audio-to-audio") {
        MediaKind::Audio
    } else {
        MediaKind::Image
    }
}

fn mode_of(caps_list: &[String]) -> Option<Mode> {
    let j = caps_list.join(" ");
    for (needle, m) in [
        ("text-to-image", Mode::TextToImage),
        ("text-to-video", Mode::TextToVideo),
        ("text-to-audio", Mode::TextToAudio),
        ("text-to-3d", Mode::TextTo3d),
        ("image-to-video", Mode::ImageToVideo),
        ("image-to-image", Mode::ImageToImage),
        ("video-to-video", Mode::VideoToVideo),
        ("extend", Mode::Extend),
        ("upscale", Mode::Upscale),
        ("edit", Mode::Edit),
    ] {
        if j.contains(needle) {
            return Some(m);
        }
    }
    None
}

#[cfg(test)]
mod uuid_tests {
    /// Fester Wert: Ändert er sich, starten wiederholte Aufträge beim Anbieter doppelt.
    #[test]
    fn task_uuid_is_stable() {
        let u = super::task_uuid("gen_1");
        assert!(super::is_uuid(&u) && u != super::task_uuid("gen_2"));
        assert_eq!(u, "251f8146-4045-4e85-b185-bb9fc7a6e6bd");
    }
}
