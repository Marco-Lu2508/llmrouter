//! Tripo-Treiber (API v3, Doku: `tripo/`).
//!
//! - Auth: `Authorization: Bearer <key>`, Basis `https://openapi.tripo3d.ai/v3`
//!   (die Route trägt die Basis-URL inkl. `/v3`).
//! - Erzeugen: `POST /generation/{text-to-model,image-to-model,multiview-to-model,
//!   image-to-splat,text-to-image,image-to-image,image-to-multiview}`,
//!   `POST /models/{texture,convert,import}`, `POST /mesh/{decimate,uv,segment,…}`,
//!   `POST /animations/{rig-check,rig,retarget}` → `{code:0, data:{task_id, status}}`.
//!   Die Modellversion steht in `upstream_model` (`v3.5-20261108` u. a.) und wird als
//!   `model` gesendet; der Pfad kommt aus `caps.endpoint` oder der Arbeitsweise.
//! - Lesen: `GET /tasks/{task_id}` (`queued/running/success/failed/cancelled`,
//!   `output.model_url` + `rendered_image_url`, `credits_consumed`, `cost_amount` USD,
//!   `files_expire_at`). Abbrechen gibt es nicht (Doku task-query: nur Lesen) – wir
//!   melden das ehrlich; der Job läuft weiter und wird normal abgeschlossen.
//! - Webhook: `Tripo-Webhook-Signature: t=<unix>,v1=<hex>`, HMAC-SHA256 über
//!   `{t}.{raw}` mit dem `whsec_…`-Secret (Base64-Teil), Fenster 5 min, Dedupe über
//!   `Tripo-Webhook-Delivery`. Nur `task.completed`/`task.failed` werden angewendet;
//!   `balance.low` wird ignoriert.
//! - Preise: 1 Credit = $0,01 (Doku billing). `cost_amount` wird als echte Kosten
//!   gemeldet; die Start-Schätzung kommt aus der `gen_price`-Regel der Route.
use axum::http::{HeaderMap, Method};
use serde_json::{Value, json};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use crate::db::Row;
use crate::ext::genmedia::caps::{MediaKind, Mode};
use crate::ext::genmedia::driver::*;

pub struct TripoDriver;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {key}"))]
}

/// Endpunkt je Arbeitsweise (Vorgabe, wenn Caps keinen Pfad nennen).
fn default_endpoint(mode: &str) -> &'static str {
    match mode {
        "image-to-3d" => "/generation/image-to-model",
        "multi-image" => "/generation/multiview-to-model",
        "splat" => "/generation/image-to-splat",
        "texture" => "/models/texture",
        "convert" => "/models/convert",
        "import" => "/models/import",
        "decimate" => "/mesh/decimate",
        "smart-uv" => "/mesh/uv",
        "segment" => "/mesh/segment",
        "rig-check" => "/animations/rig-check",
        "rigging" => "/animations/rig",
        "retarget" => "/animations/retarget",
        "text-to-image" => "/generation/text-to-image",
        "image-to-image" => "/generation/image-to-image",
        "image-to-multiview" => "/generation/image-to-multiview",
        _ => "/generation/text-to-model",
    }
}

fn endpoint_of(req: &GenRequest) -> String {
    let e = req.caps.endpoint.trim();
    if !e.is_empty() {
        return if e.starts_with('/') { e.to_string() } else { format!("/{e}") };
    }
    default_endpoint(&req.mode).to_string()
}

fn field_of(inp: &GenInput, req: &GenRequest, fallback: &str) -> String {
    inp.field
        .clone()
        .filter(|f| !f.is_empty())
        .or_else(|| req.caps.input_role(&inp.role).and_then(|r| (!r.field.is_empty()).then(|| r.field.clone())))
        .unwrap_or_else(|| fallback.to_string())
}

fn build_body(req: &GenRequest) -> Value {
    let mut b = serde_json::Map::new();
    let mode = req.mode.as_str();
    // Modellversion: upstream_model trägt sie (z. B. v3.5-20261108); sonst Vorgabe.
    let model_ver = if req.upstream_model.trim().is_empty() { "v3.5-20261108".to_string() } else { req.upstream_model.trim().to_string() };
    let is_gen = endpoint_of(req).contains("generation");
    if is_gen {
        b.insert("model".to_string(), json!(model_ver));
    }
    // Prompt nur bei Generierung/Text-Aufgaben; Texture nimmt texture_prompt-Objekt.
    if mode == "texture" {
        if let Some(p) = &req.prompt {
            b.insert("texture_prompt".to_string(), json!({"text": p}));
        }
        b.insert("model".to_string(), json!(req.params.get("texture_model").cloned().unwrap_or(json!("v3.5-20260815"))));
    } else if !matches!(mode, "convert" | "decimate" | "smart-uv" | "rigging" | "rig-check" | "retarget")
        && let Some(p) = &req.prompt
    {
        b.insert(req.caps.prompt_field.clone(), json!(p));
    }
    for p in &req.caps.params {
        if p.name == "model" || p.name == "texture_model" {
            continue;
        }
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    if let Some(np) = req.params.get("negative_prompt") {
        b.entry("negative_prompt".to_string()).or_insert_with(|| np.clone());
    }
    // Eingaben: einzelne Datei → `input`, mehrere Ansichten → `inputs` (view-key-Objekte).
    let mut singles: Vec<String> = Vec::new();
    let mut views: Vec<Value> = Vec::new();
    for inp in &req.inputs {
        match inp.role.as_str() {
            "front" => views.push(json!({"front": inp.url})),
            "left" => views.push(json!({"left": inp.url})),
            "back" => views.push(json!({"back": inp.url})),
            "right" => views.push(json!({"right": inp.url})),
            _ => {
                let _f = field_of(inp, req, "input");
                singles.push(inp.url.clone());
            }
        }
    }
    if !views.is_empty() {
        b.insert("inputs".to_string(), json!(views));
    } else if mode == "multi-image" && !singles.is_empty() {
        // Ohne Rollen: erste Ansicht ist front, Rest in Reihenfolge left/back/right.
        let names = ["front", "left", "back", "right"];
        let arr: Vec<Value> = singles.iter().enumerate().take(4).map(|(i, u)| json!({names[i]: u})).collect();
        b.insert("inputs".to_string(), json!(arr));
    } else if let Some(u) = singles.first() {
        b.entry("input".to_string()).or_insert_with(|| json!(u));
        if singles.len() > 1 && mode == "image-to-image" {
            b.insert("inputs".to_string(), json!(singles.iter().map(|x| json!(x)).collect::<Vec<_>>()));
        }
    }
    Value::Object(b)
}

/// Dateityp aus URL-Endung ableiten.
fn ext_of(url: &str) -> String {
    let path = url.split('?').next().unwrap_or(url);
    path.rsplit('.').next().unwrap_or("").to_ascii_lowercase()
}
fn ct_for_ext(ext: &str) -> Option<String> {
    Some(match ext {
        "glb" => "model/gltf-binary",
        "gltf" => "model/gltf+json",
        "usdz" => "model/vnd.usdz+zip",
        "fbx" => "model/vnd.globalmediaproxy.fbx",
        "obj" => "model/obj",
        "stl" => "model/stl",
        "3mf" => "model/3mf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "splat" => "application/octet-stream",
        _ => return None,
    }.to_string())
}

/// Ergebnisse aus `data.output`: Modell zuerst (glb), dann Vorschaubild.
fn parse_outputs(v: &Value) -> Vec<OutputRef> {
    let mut out: Vec<OutputRef> = Vec::new();
    let push = |u: &str, fname: &str, out: &mut Vec<OutputRef>| {
        if u.starts_with("http") && !out.iter().any(|x| x.url == u) {
            out.push(OutputRef { url: u.to_string(), content_type: ct_for_ext(&ext_of(u)), file_name: Some(fname.to_string()) });
        }
    };
    // Bekannte Felder in Reihenfolge (Doku task-query).
    for (key, fname) in [
        ("model_url", "modell"),
        ("pbr_model_url", "modell-pbr"),
        ("rendered_image_url", "vorschau"),
        ("generated_image_url", "referenz"),
        ("image_url", "bild"),
        ("images", "bild"),
    ] {
        match v.pointer(&format!("/output/{key}")) {
            Some(Value::String(u)) => push(u, &format!("{fname}.{}", ext_of(u)), &mut out),
            Some(Value::Array(a)) => {
                for (i, x) in a.iter().enumerate() {
                    if let Some(u) = x.as_str().or_else(|| x.get("url").and_then(Value::as_str)) {
                        push(u, &format!("{fname}-{i}.{}", ext_of(u)), &mut out);
                    }
                }
            }
            _ => {}
        }
    }
    // Fallback: alle URL-Felder unter output einsammeln (glb zuerst).
    if out.is_empty()
        && let Some(o) = v.pointer("/output").and_then(Value::as_object)
    {
            let mut urls: Vec<String> = o.values().filter_map(|x| x.as_str()).filter(|s| s.starts_with("http")).map(str::to_string).collect();
            urls.sort_by_key(|u| (!u.to_ascii_lowercase().ends_with(".glb"), u.clone()));
        for u in urls {
            push(&u, &format!("ausgabe.{}", ext_of(&u)), &mut out);
        }
    }
    out
}

fn err_text(v: &Value) -> String {
    // Tripo-Fehlerform: {code, status, message, suggestion?, request_id?}
    let msg = v.get("message").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
    match msg {
        Some(m) => crate::proxy::util::redact_cut(&m, 400),
        None => error_text(v, "Anbieter-Fehler"),
    }
}

fn task_status(v: &Value) -> StatusUpdate {
    let d = v.get("data").filter(|x| x.is_object()).cloned().unwrap_or(Value::Null);
    let st = d.get("status").and_then(Value::as_str).unwrap_or("queued").to_string();
    let status = match st.as_str() {
        "success" => JobStatus::Completed,
        "failed" => JobStatus::Failed,
        "cancelled" | "canceled" => JobStatus::Canceled,
        "banned" => JobStatus::Blocked,
        "expired" => JobStatus::Expired,
        "running" => JobStatus::InProgress,
        _ => JobStatus::from_upstream(&st).unwrap_or(JobStatus::Queued),
    };
    let err_code = d.get("error_code").and_then(Value::as_i64);
    let err_msg = d.get("error_message").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
    let mut error = err_msg;
    if error.is_none()
        && let Some(c) = err_code
    {
        error = Some(format!("Anbieter-Fehler {c}"));
    }
    let mut u = StatusUpdate {
        status,
        progress: d.get("progress").and_then(Value::as_f64).map(|p| (p / 100.0).clamp(0.0, 1.0)),
        error,
        expires_at: d
            .get("files_expire_at")
            .and_then(Value::as_str)
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|x| x.timestamp() as f64),
        ..Default::default()
    };
    // Echte Kosten: cost_amount (USD, belegt 1 Credit = 0,01 $) hat Vorrang.
    u.upstream_cost = d
        .get("cost_amount")
        .and_then(|x| x.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| x.as_f64()))
        .filter(|x| *x > 0.0 && x.is_finite());
    u.units = d.get("credits_consumed").and_then(Value::as_f64).filter(|x| *x > 0.0);
    if u.status == JobStatus::Completed {
        // Abgelaufene Dateien: output fehlt → als expired statt completed werten.
        if d.get("files_expired").and_then(Value::as_bool) == Some(true) {
            u.status = JobStatus::Expired;
            if u.error.is_none() {
                u.error = Some("Ergebnis-Dateien sind beim Anbieter abgelaufen".into());
            }
            return u;
        }
        u.outputs = parse_outputs(&d);
        if u.outputs.is_empty() {
            u.status = JobStatus::Failed;
            if u.error.is_none() {
                u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
            }
        }
    }
    u
}

impl GenDriver for TripoDriver {
    fn id(&self) -> &'static str {
        "tripo"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Keine Schätz-API in der Doku belegt; Preise stehen fest je Aufgabe
        // (pricing.md) und gehören in die gen_price-Regel der Route.
        Box::pin(async move { None })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let url = format!("{}{}", base_of(route), endpoint_of(req));
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&build_body(req))).await?;
            // HTTP-Fehler ODER Body-Code != 0 (Doku: code im Fehlerfall mit HTTP 200 möglich? – wir prüfen beides).
            let body_code = v.get("code").and_then(Value::as_i64).unwrap_or(0);
            if code >= 400 || body_code != 0 {
                let st: u16 = if (400..500).contains(&code) { code } else { 502 };
                return Err(DriverError { status: st, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            let up_id = v.pointer("/data/task_id").and_then(Value::as_str).unwrap_or("").to_string();
            if !crate::oai_store::common::valid_upstream_id(&up_id) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Job-ID"));
            }
            let st = v.pointer("/data/status").and_then(Value::as_str).unwrap_or("queued");
            Ok(SubmitOutcome { upstream_id: up_id, status: JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued), retry_after: retry, expires_at: None })
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            let url = format!("{}/tasks/{upstream_id}", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            let body_code = v.get("code").and_then(Value::as_i64).unwrap_or(0);
            if body_code != 0 {
                if body_code == 2001 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some(err_text(&v)), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: 502, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            let mut u = task_status(&v);
            u.retry_after = retry;
            Ok(u)
        })
    }

    fn cancel<'a>(&'a self, _route: &'a Row, _upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        Box::pin(async move {
            // Doku task-query: „cannot cancel or modify running tasks“ – kein Cancel-Endpunkt belegt.
            Err(DriverError { status: 409, message: "Abbrechen wird vom Anbieter nicht unterstützt — der Auftrag läuft weiter und wird normal abgeschlossen".into(), retry_after: None, accepted: false, never_sent: false })
        })
    }

    fn parse_webhook(&self, route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Signatur: t=<unix>,v1=<HMAC-SHA256-hex(t + "." + raw)>; Secret whsec_… (Base64-Teil).
        let secret = webhook_secret(route);
        if secret.trim().is_empty() {
            return Err(DriverError::upstream(503, "Kein Webhook-Secret hinterlegt"));
        }
        let bad = || DriverError { status: 401, message: "Ungültige Webhook-Signatur".into(), retry_after: None, accepted: false, never_sent: false };
        let sig_hdr = headers.get("tripo-webhook-signature").and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
        let (mut ts_found, mut v1_found) = (String::new(), String::new());
        for part in sig_hdr.split(',') {
            let mut it = part.trim().splitn(2, '=');
            match (it.next().unwrap_or("").trim(), it.next().unwrap_or("").trim()) {
                ("t", val) => ts_found = val.to_string(),
                ("v1", val) => v1_found = val.to_string(),
                _ => {}
            }
        }
        if ts_found.is_empty() || v1_found.len() != 64 || !v1_found.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let ts_n: i64 = ts_found.parse().map_err(|_| bad())?;
        if (crate::db::now() as i64 - ts_n).abs() > 300 {
            return Err(bad());
        }
        let key_b64 = secret.strip_prefix("whsec_").unwrap_or(&secret);
        let key = B64.decode(key_b64).unwrap_or_else(|_| key_b64.as_bytes().to_vec());
        let expect = {
            use hmac::{Hmac, KeyInit, Mac};
            use sha2::Sha256;
            let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap_or_else(|_| <Hmac<Sha256> as KeyInit>::new_from_slice(b"").expect("hmac"));
            m.update(format!("{ts_found}.").as_bytes());
            m.update(raw_body);
            hex::encode(m.finalize().into_bytes())
        };
        if !crate::security::compare_digest(expect.as_bytes(), v1_found.as_bytes()) {
            return Err(bad());
        }
        let v: Value = serde_json::from_slice(raw_body).map_err(|_| DriverError::bad_request("Webhook-Body ist kein JSON"))?;
        let ev_type = v.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        // balance.low ist kein Job-Update – als Fehler ablehnen (201/ignorieren wäre Dedupe-Falle).
        if !matches!(ev_type.as_str(), "task.completed" | "task.failed") {
            return Err(DriverError::bad_request("Kein Aufgaben-Ereignis"));
        }
        let up_id = v.pointer("/data/task_id").and_then(Value::as_str).unwrap_or("").to_string();
        if !crate::oai_store::common::valid_upstream_id(&up_id) {
            return Err(DriverError::bad_request("Webhook ohne gültige Auftrags-ID"));
        }
        // Dedupe-ID: Delivery-Header laut Doku, sonst Ereignis-ID aus dem Body.
        let delivery = headers.get("tripo-webhook-delivery").and_then(|x| x.to_str().ok()).unwrap_or("").trim().to_string();
        let event_id = if !delivery.is_empty() {
            format!("tripo-{delivery}")
        } else {
            v.get("id").and_then(Value::as_str).map(|s| format!("tripo-{s}")).unwrap_or_else(|| format!("tripo-{up_id}-{ev_type}"))
        };
        // webhooks.md: data trägt task_id/type/status/output/credits – gleiche Form wie task_status.
        let wrapped = json!({"code": 0, "data": v.get("data").cloned().unwrap_or(Value::Null)});
        Ok(ParsedWebhook { event_id, upstream_id: up_id, update: task_status(&wrapped) })
    }

    fn upload_input<'a>(&'a self, route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        // Doku files.md: POST /files (multipart, Feld `file`) → {code:0, data:{file_token}}.
        // Der Token wird als Eingabe-Referenz zurückgegeben; submit erkennt `file_…`-Werte
        // und übergibt sie unverändert als `input` (Tripo akzeptiert file_token dort).
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            if bytes.is_empty() {
                return Err(DriverError::bad_request("Leere Eingabedatei"));
            }
            if bytes.len() > 20 * 1024 * 1024 {
                return Err(DriverError::bad_request("Datei zu groß für den Upload (max. 20 MB)"));
            }
            let fname = if content_type.contains("png") { "eingabe.png" } else if content_type.contains("jpeg") || content_type.contains("jpg") { "eingabe.jpg" } else if content_type.contains("webp") { "eingabe.webp" } else if content_type.contains("gltf") || content_type.contains("model/") { "eingabe.glb" } else { "eingabe" };
            let part = reqwest::multipart::Part::bytes(bytes.to_vec()).file_name(fname.to_string()).mime_str(content_type).map_err(|_| DriverError::bad_request("Eingabe konnte nicht vorbereitet werden"))?;
            let form = reqwest::multipart::Form::new().part("file", part);
            let url = format!("{}/files", base_of(route));
            let resp = crate::net::public::client().post(&url).timeout(std::time::Duration::from_secs(120)).bearer_auth(&key).multipart(form).send().await;
            let resp = match resp {
                Ok(r) => r,
                Err(e) if e.is_connect() || e.is_builder() => return Err(DriverError::not_sent("Anbieter nicht erreichbar")),
                Err(e) if e.is_timeout() => return Err(DriverError::unclear("Zeitüberschreitung beim Upload")),
                Err(_) => return Err(DriverError::unclear("Upload fehlgeschlagen")),
            };
            let (code, v, retry) = read_json_body(resp, 4 * 1024 * 1024).await?;
            let body_code = v.get("code").and_then(Value::as_i64).unwrap_or(0);
            if code >= 400 || body_code != 0 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            let tok = v.pointer("/data/file_token").and_then(Value::as_str).unwrap_or("").to_string();
            if tok.is_empty() {
                return Err(DriverError::unclear("Anbieter lieferte keinen Datei-Token"));
            }
            Ok(tok)
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            // Kein Katalog-Endpunkt in der Doku belegt; wir liefern die dokumentierten
            // Aufgaben als Modelle. upstream_model = Modellversion (Admin pflegt sie je Route).
            let _ = route;
            Ok(vec![
                gen3d("text-to-model-h35", "Text to 3D (H3.5)", Mode::TextTo3d, "/generation/text-to-model", "v3.5-20261108", vec![], true),
                gen3d("text-to-model-h31", "Text to 3D (H3.1)", Mode::TextTo3d, "/generation/text-to-model", "v3.1-20260211", vec![], true),
                gen3d("image-to-model-h35", "Image to 3D (H3.5)", Mode::ImageTo3d, "/generation/image-to-model", "v3.5-20261108", vec![role("start_frame", 1, 1, "input")], false),
                gen3d("multiview-to-model-h35", "Multiview to 3D (H3.5)", Mode::ImageTo3d, "/generation/multiview-to-model", "v3.5-20261108", vec![role("front", 1, 1, ""), role("left", 0, 1, ""), role("back", 0, 1, ""), role("right", 0, 1, "")], false),
                gen3d("texture", "Texture", Mode::Edit, "/models/texture", "v3.5-20260815", vec![role("model", 1, 1, "input")], false),
                gen3d("convert", "Convert Format", Mode::Other, "/models/convert", "", vec![role("model", 1, 1, "input")], false),
                gen3d("decimate", "Retopology (Remesh)", Mode::Other, "/mesh/decimate", "v2.0", vec![role("model", 1, 1, "input")], false),
                gen3d("rig", "Auto Rig", Mode::Other, "/animations/rig", "v1.0-20240301", vec![role("model", 1, 1, "input")], false),
                gen3d("retarget", "Animation Retarget", Mode::Other, "/animations/retarget", "", vec![role("model", 1, 1, "input")], false),
            ])
        })
    }
}

fn role(r: &str, min: i64, max: i64, field: &str) -> crate::ext::genmedia::caps::InputRole {
    crate::ext::genmedia::caps::InputRole { role: r.to_string(), min, max, formats: vec![], max_bytes: 0, field: field.to_string(), per_item_role: false }
}

fn gen3d(id: &str, name: &str, mode: Mode, endpoint: &str, version: &str, inputs: Vec<crate::ext::genmedia::caps::InputRole>, prompt: bool) -> RemoteModel {
    let _ = prompt;
    let caps = crate::ext::genmedia::caps::Caps {
        kind: MediaKind::Model3d,
        modes: vec![mode],
        inputs,
        params: gen_params(),
        endpoint: endpoint.to_string(),
        prompt_field: "prompt".to_string(),
        max_outputs: 1,
        ..Default::default()
    };
    RemoteModel { upstream_id: version.to_string(), name: Some(name.to_string()), description: Some(format!("Tripo {name} ({id})")), caps: Some(caps), gen_price: None }
}

fn gen_params() -> Vec<crate::ext::genmedia::caps::Param> {
    let p = |name: &str, ty: &str, values: Vec<Value>, default: Option<Value>| crate::ext::genmedia::caps::Param {
        name: name.to_string(),
        ty: ty.to_string(),
        values,
        min: None,
        max: None,
        default,
        required: false,
        field: String::new(),
        depends_on: None,
    };
    vec![
        p("texture", "boolean", vec![], Some(json!(true))),
        p("pbr", "boolean", vec![], Some(json!(true))),
        p("texture_quality", "enum", ["fast", "standard", "detailed", "extreme"].iter().map(|s| json!(s)).collect(), Some(json!("standard"))),
        p("geometry_quality", "enum", vec![json!("standard"), json!("detailed")], Some(json!("standard"))),
        p("quad", "boolean", vec![], Some(json!(false))),
        p("face_limit", "integer", vec![], None),
        p("negative_prompt", "string", vec![], None),
        p("draft", "boolean", vec![], Some(json!(false))),
    ]
}
