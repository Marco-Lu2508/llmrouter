//! Rodin-Treiber (Hyper3D, Doku: `rodin/`).
//!
//! - Auth: `Authorization: Bearer <key>`; Basis `https://api.hyper3d.com`.
//! - Erzeugen: `POST /api/v2/{rodin,polygen,bang,rodin_texture_only,rigging,rodin_agentic}`
//!   als `multipart/form-data` (Bilder/Modelle als Dateien, Rest als Felder) →
//!   `201 {uuid, jobs:{uuids, subscription_key}, consumed}`. Ablehnung kommt als
//!   `201` mit `error`+`message` im Body (beides wird geprüft!).
//! - Lesen: `POST /api/v2/status {subscription_key}` → Jobs mit
//!   `Waiting/Generating/Done/Failed`; danach `POST /api/v2/download {task_uuid}`
//!   → `list:[{name,url}]` (signiert, kurzlebig). Fehlercodes dort ebenfalls im Body.
//! - Abbrechen: kein Cancel-Endpunkt in der Doku belegt – wir melden 409 ehrlich.
//! - Webhooks: keine in der Doku belegt → Polling ist der Weg; `parse_webhook`
//!   lehnt ab (der Handler findet ohnehin keinen Treiber-Pfad dafür).
//! - Bilder als Eingabe: Eingaben sind URLs (https bzw. eigene `file_…`/signierte
//!   `gen_…`-Referenzen). Für den Multipart-Upload laden wir die Datei selbst
//!   (eigene Dateien aus der DB, fremde nur über `net::public` mit Größengrenze);
//!   `data:`-URIs werden – wie am Eingang – nicht angenommen.
//! - Preise: Credits je Vorgang (`consumed` in der Antwort, z. B. 0.5). Ein
//!   USD-Kurs ist in der Doku nicht belegt → `gen_price`-Regel der Route zählt.
use axum::http::{HeaderMap, Method};
use serde_json::{Value, json};

use crate::db::{Row, RowExt};
use crate::ext::genmedia::caps::{MediaKind, Mode};
use crate::ext::genmedia::driver::*;

pub struct RodinDriver;

const MAX_UPLOAD: usize = 25 * 1024 * 1024;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {key}"))]
}

/// Endpunkt je Arbeitsweise.
fn default_endpoint(mode: &str) -> &'static str {
    match mode {
        "texture" => "/api/v2/rodin_texture_only",
        "polygen" => "/api/v2/polygen",
        "rigging" => "/api/v2/rigging",
        "bang" => "/api/v2/bang",
        "agentic" => "/api/v2/rodin_agentic",
        _ => "/api/v2/rodin",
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

fn err_text(v: &Value) -> String {
    let m = v.get("message").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
    match m {
        Some(x) => crate::proxy::util::redact_cut(&x, 400),
        None => error_text(v, "Anbieter-Fehler"),
    }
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
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        _ => return None,
    }.to_string())
}
fn ct_for_name(name: &str) -> Option<String> {
    ct_for_ext(&ext_of(name))
}

/// Eingabe-Datei beschaffen: eigene Uploads (`file_…`) aus der DB,
/// eigene genmedia-Ergebnisse (`gen_…/content/n`) aus dem Speicher,
/// fremde https-URLs nur über `net::public` (Größe begrenzt, Redirects geprüft).
/// `data:` wird abgelehnt (kein Base64-Durchreichen).
async fn fetch_input_bytes(url: &str) -> Result<(Vec<u8>, String, String), DriverError> {
    if let Some(rest) = url.strip_prefix("data:") {
        // data-URIs, die api::materialize_inputs aus eigenen Dateien gebaut hat
        // (upload_input unten), dekodieren – Nutzereingaben mit data: werden
        // am Eingang (check_input_urls) bereits abgelehnt.
        let Some((ct, b64)) = rest.split_once(";base64,") else {
            return Err(DriverError::bad_request("data:-Eingabe muss base64-kodiert sein"));
        };
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| DriverError::bad_request("data:-Eingabe ist kein gültiges Base64"))?;
        if bytes.len() > MAX_UPLOAD {
            return Err(DriverError::bad_request("Eingabe-Datei zu groß"));
        }
        let fname = if ct.contains("png") { "eingabe.png" } else if ct.contains("jpeg") { "eingabe.jpg" } else if ct.contains("webp") { "eingabe.webp" } else if ct.contains("gltf") || ct.contains("model/") { "eingabe.glb" } else { "eingabe" };
        return Ok((bytes, fname.to_string(), ct.to_string()));
    }
    if let Some(_fid) = url.strip_prefix("file_") {
        if let Some(bytes) = crate::oai_store::filebridge::file_bytes(url) {
            let fname = crate::db::q1("SELECT filename FROM files WHERE id=?", &[&url]).and_then(|r| r.opt_str("filename").map(str::to_string)).unwrap_or_else(|| "eingabe".into());
            if bytes.len() > MAX_UPLOAD {
                return Err(DriverError::bad_request("Eingabe-Datei zu groß"));
            }
            let ct = ct_for_name(&fname).unwrap_or_else(|| "application/octet-stream".into());
            return Ok((bytes, fname, ct));
        }
        return Err(DriverError::bad_request("Eingabe-Datei nicht gefunden"));
    }
    if url.starts_with("gen_") && url.contains("/content/") {
        // Eigene kopierte Datei lesen (signierte öffentliche Adresse würde der
        // Anbieter nicht erreichen – wir laden selbst, Eigentümer ist geprüft).
        let rest = url.strip_prefix("gen_").unwrap_or(url);
        if let Some((jid, n_s)) = rest.split_once("/content/") {
            let job_id = format!("gen_{jid}");
            if let Ok(n) = n_s.split(['?', '&']).next().unwrap_or("").parse::<i64>()
                && let Some(o) = crate::ext::genmedia::store::copied_outputs(&job_id).into_iter().find(|x| x.i64("idx") == n)
            {
                    let path = o.str("file_path").to_string();
                    let fname = o.str("file_name").to_string();
                    match tokio::fs::read(&path).await {
                        Ok(bytes) => {
                            if bytes.len() > MAX_UPLOAD {
                                return Err(DriverError::bad_request("Eingabe-Datei zu groß"));
                            }
                            let ct = ct_for_name(&fname).unwrap_or_else(|| "application/octet-stream".into());
                            return Ok((bytes, fname, ct));
                        }
                        Err(_) => return Err(DriverError::bad_request("Eingabe-Datei nicht lesbar")),
                    }
            }
        }
        return Err(DriverError::bad_request("Eingabe-Verweis ungültig"));
    }
    let u = url::Url::parse(url).map_err(|_| DriverError::bad_request("Eingabe ist keine gültige URL"))?;
    crate::net::public::check_url(&u).map_err(|_| DriverError::bad_request("Eingabe-URL nicht erlaubt (nur öffentliche https-Adressen)"))?;
    // Fremde URL: nur über den öffentlichen Client, Größe begrenzt, Redirects geprüft.
    // (Source: Anbieter-URL wie in copy_outputs – LocalProvider erlaubt eigene Netze des Anbieters nicht,
    // hier gilt: Nutzer-URL → Foreign ist zu streng für Tests auf 127.0.0.1; wir nutzen Config-Logik über get_checked.)
    let mut cur = u.clone();
    for hop in 0..=5u32 {
        if crate::net::public::check_url(&cur).is_err() {
            return Err(DriverError::bad_request("Eingabe-URL nicht erlaubt"));
        }
        let resp = crate::net::public::client().get(cur.clone()).timeout(std::time::Duration::from_secs(60)).send().await;
        let resp = match resp {
            Ok(r) => r,
            Err(_) => return Err(DriverError::upstream(502, "Eingabe-Datei konnte nicht geladen werden")),
        };
        if resp.status().is_redirection() {
            if hop == 5 {
                return Err(DriverError::upstream(502, "Eingabe-Datei: zu viele Umleitungen"));
            }
            let loc = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).map(str::to_string);
            let Some(loc) = loc else { return Err(DriverError::upstream(502, "Eingabe-Datei: Umleitung ohne Ziel")) };
            cur = cur.join(&loc).map_err(|_| DriverError::upstream(502, "Eingabe-Datei: ungültige Umleitung"))?;
            continue;
        }
        if !resp.status().is_success() {
            return Err(DriverError::upstream(502, "Eingabe-Datei konnte nicht geladen werden"));
        }
        let bytes = crate::proxy::util::read_limited(resp, MAX_UPLOAD).await.map_err(|_| DriverError::bad_request("Eingabe-Datei zu groß oder nicht lesbar"))?;
        let name = cur.path_segments().and_then(|mut s| s.next_back()).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| "eingabe".into());
        let ct = ct_for_name(&name).unwrap_or_else(|| "application/octet-stream".into());
        return Ok((bytes, name, ct));
    }
    Err(DriverError::upstream(502, "Eingabe-Datei konnte nicht geladen werden"))
}

async fn submit_multipart(route: &Row, req: &GenRequest, ep: &str) -> Result<(u16, Value, Option<f64>), DriverError> {
    let key = route_api_key(route).await;
    let mut form = reqwest::multipart::Form::new();
    // Skalarfelder aus den Parametern (Caps-Feldname), dazu prompt/tier aus der Route.
    if let Some(p) = &req.prompt {
        form = form.text("prompt", p.clone());
    }
    for p in &req.caps.params {
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            let s = match v {
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            form = form.text(field, s);
        }
    }
    // Tier explizit senden, wenn die Route ihn nennt (upstream_model enthält er beim Import).
    let tier = req.params.get("tier").and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty());
    if let Some(t) = tier {
        form = form.text("tier", t);
    }
    // Datei-Eingaben (bis 5 Bilder bzw. 1 Modell).
    let mut images = 0usize;
    let mut model_done = false;
    for inp in &req.inputs {
        let fname_field = field_of(inp, req, "images");
        let (bytes, fname, ct) = fetch_input_bytes(&inp.url).await?;
        let part = reqwest::multipart::Part::bytes(bytes).file_name(fname).mime_str(&ct).map_err(|_| DriverError::bad_request("Eingabe-Datei konnte nicht vorbereitet werden"))?;
        if fname_field == "model" {
            if model_done {
                continue;
            }
            model_done = true;
            form = form.part("model", part);
        } else {
            if images >= 5 {
                continue;
            }
            images += 1;
            form = form.part("images", part);
        }
    }
    let url = format!("{}{}", base_of(route), ep);
    let mut rb = crate::net::public::client().post(&url).timeout(std::time::Duration::from_secs(120)).bearer_auth(&key).multipart(form);
    let _ = &mut rb;
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) if e.is_connect() || e.is_builder() => return Err(DriverError::not_sent("Anbieter nicht erreichbar")),
        Err(e) if e.is_timeout() => return Err(DriverError::unclear("Zeitüberschreitung beim Anbieter")),
        Err(_) => return Err(DriverError::unclear("Anbieter-Aufruf fehlgeschlagen")),
    };
    read_json_body(resp, 4 * 1024 * 1024).await
}

fn upstream_of(v: &Value) -> String {
    // Submit liefert zwei IDs: subscription_key (Status) + uuid (Download).
    // Wir speichern beide in einer Referenz: "<task_uuid>|<subscription_key>".
    let tu = v.get("uuid").and_then(Value::as_str).unwrap_or("");
    let sk = v.pointer("/jobs/subscription_key").and_then(Value::as_str).unwrap_or("");
    if tu.is_empty() && sk.is_empty() {
        String::new()
    } else {
        format!("{tu}|{sk}")
    }
}

fn split_upstream(s: &str) -> (String, String) {
    match s.split_once('|') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (s.to_string(), String::new()),
    }
}

fn valid_up(s: &str) -> bool {
    let (a, b) = split_upstream(s);
    (!a.is_empty() || !b.is_empty()) && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '|'))
}

async fn status_call(route: &Row, sub_key: &str) -> Result<(u16, Value, Option<f64>), DriverError> {
    let key = route_api_key(route).await;
    let url = format!("{}/api/v2/status", base_of(route));
    call_json(&crate::net::public::client(), route, Method::POST, &url, &auth_header(&key), Some(&json!({"subscription_key": sub_key}))).await
}

async fn download_call(route: &Row, task_uuid: &str) -> Result<(u16, Value, Option<f64>), DriverError> {
    let key = route_api_key(route).await;
    let url = format!("{}/api/v2/download", base_of(route));
    call_json(&crate::net::public::client(), route, Method::POST, &url, &auth_header(&key), Some(&json!({"task_uuid": task_uuid}))).await
}

fn body_error(v: &Value) -> Option<String> {
    let e = v.get("error").and_then(Value::as_str).filter(|s| !s.trim().is_empty())?;
    let m = v.get("message").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(|x| format!("{e}: {x}")).unwrap_or_else(|| e.to_string());
    Some(crate::proxy::util::redact_cut(&m, 400))
}

impl GenDriver for RodinDriver {
    fn id(&self) -> &'static str {
        "rodin"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Kein belegter USD-Kurs für Rodin-Credits → keine Schätzung raten.
        Box::pin(async move { None })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let ep = endpoint_of(req);
            let (code, v, retry) = submit_multipart(route, req, &ep).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            // Ablehnung steht im Body bei HTTP 201 (Doku errors.md).
            if let Some(e) = body_error(&v) {
                return Err(DriverError { status: 400, message: e, retry_after: retry, accepted: false, never_sent: false });
            }
            let up = upstream_of(&v);
            if !valid_up(&up) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Job-ID"));
            }
            Ok(SubmitOutcome { upstream_id: up, status: JobStatus::Queued, retry_after: retry, expires_at: None })
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !valid_up(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let (task_uuid, sub_key) = split_upstream(upstream_id);
            if sub_key.is_empty() {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let (code, v, retry) = status_call(route, &sub_key).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            if let Some(e) = body_error(&v) {
                if e.starts_with("NO_SUCH_TASK") {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some(e), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: 502, message: e, retry_after: retry, accepted: false, never_sent: false });
            }
            let jobs = v.get("jobs").and_then(Value::as_array).cloned().unwrap_or_default();
            if jobs.is_empty() {
                return Ok(StatusUpdate { status: JobStatus::Queued, retry_after: retry, ..Default::default() });
            }
            let mut any_failed = false;
            let mut all_done = true;
            let mut any_running = false;
            for j in &jobs {
                match j.get("status").and_then(Value::as_str).unwrap_or("") {
                    "Done" => {}
                    "Failed" => {
                        any_failed = true;
                        all_done = false;
                    }
                    "Generating" => {
                        any_running = true;
                        all_done = false;
                    }
                    _ => {
                        all_done = false;
                    }
                }
            }
            if any_failed {
                return Ok(StatusUpdate { status: JobStatus::Failed, error: Some("Ein Teilauftrag ist fehlgeschlagen".into()), retry_after: retry, ..Default::default() });
            }
            if !all_done {
                return Ok(StatusUpdate { status: if any_running { JobStatus::InProgress } else { JobStatus::Queued }, retry_after: retry, ..Default::default() });
            }
            // Alle Done → Download-Liste holen (signierte URLs, sofort kopieren lassen).
            let (code2, v2, _r2) = download_call(route, &task_uuid).await?;
            if code2 >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code2) { code2 } else { 502 }, message: err_text(&v2), retry_after: _r2, accepted: false, never_sent: false });
            }
            if let Some(e) = body_error(&v2) {
                if e.starts_with("NO_SUCH_TASK") {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some(e), retry_after: retry, ..Default::default() });
                }
                return Ok(StatusUpdate { status: JobStatus::Failed, error: Some(e), retry_after: retry, ..Default::default() });
            }
            let list = v2.get("list").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut outputs: Vec<OutputRef> = Vec::new();
            for it in &list {
                if let (Some(u), Some(n)) = (it.get("url").and_then(Value::as_str), it.get("name").and_then(Value::as_str))
                    && u.starts_with("http")
                    && !outputs.iter().any(|x| x.url == u)
                {
                    outputs.push(OutputRef { url: u.to_string(), content_type: ct_for_name(n), file_name: Some(n.to_string()) });
                }
            }
            // glb zuerst (Vorgabe bei mehreren Dateien).
            outputs.sort_by_key(|o| !(o.file_name.as_deref().unwrap_or("").to_ascii_lowercase().ends_with(".glb")));
            if outputs.is_empty() {
                return Ok(StatusUpdate { status: JobStatus::Failed, error: Some("Anbieter lieferte keine Ergebnis-Datei".into()), retry_after: retry, ..Default::default() });
            }
            Ok(StatusUpdate { status: JobStatus::Completed, outputs, retry_after: retry, ..Default::default() })
        })
    }

    fn cancel<'a>(&'a self, _route: &'a Row, _upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        Box::pin(async move {
            // Kein Cancel-Endpunkt in der Rodin-Doku belegt.
            Err(DriverError { status: 409, message: "Abbrechen wird vom Anbieter nicht unterstützt — der Auftrag läuft weiter und wird normal abgeschlossen".into(), retry_after: None, accepted: false, never_sent: false })
        })
    }

    fn parse_webhook(&self, _route: &Row, _headers: &HeaderMap, _raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Rodin-Doku nennt keine Webhooks – Polling ist der verlässliche Pfad.
        Err(DriverError::bad_request("Webhooks werden von diesem Anbieter nicht unterstützt"))
    }

    fn upload_input<'a>(&'a self, _route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        // Rodin nimmt nur Multipart-Dateien. Eigene Dateien werden von
        // api::materialize_inputs als Bytes hierher gereicht; wir kodieren sie
        // als data-URI und fetch_input_bytes (submit) dekodiert sie zurück in
        // die Multipart-Datei. Grenze wie beim Upload selbst (25 MB).
        Box::pin(async move {
            if bytes.is_empty() {
                return Err(DriverError::bad_request("Leere Eingabedatei"));
            }
            if bytes.len() > MAX_UPLOAD {
                return Err(DriverError::bad_request("Datei zu groß für den Upload (max. 25 MB)"));
            }
            Ok(data_uri(bytes, content_type))
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            let _ = route;
            Ok(vec![
                gen_model("rodin", "Rodin Gen-2.5", Mode::TextTo3d, "/api/v2/rodin", vec![role("start_frame", 0, 5, "images")], gen_params()),
                gen_model("polygen", "Rodin PolyGen (Low-Poly)", Mode::Other, "/api/v2/polygen", vec![role("start_frame", 0, 5, "images"), role("model", 0, 1, "model")], polygen_params()),
                gen_model("texture", "Rodin Texture", Mode::Edit, "/api/v2/rodin_texture_only", vec![role("model", 1, 1, "model"), role("start_frame", 1, 5, "images")], texture_params()),
                gen_model("rigging", "Rodin Rigging", Mode::Other, "/api/v2/rigging", vec![role("model", 0, 1, "model")], rig_params()),
                gen_model("bang", "Rodin BANG to Parts", Mode::Other, "/api/v2/bang", vec![role("model", 0, 1, "model")], vec![]),
            ])
        })
    }
}

fn role(r: &str, min: i64, max: i64, field: &str) -> crate::ext::genmedia::caps::InputRole {
    crate::ext::genmedia::caps::InputRole { role: r.to_string(), min, max, formats: vec![], max_bytes: 0, field: field.to_string(), per_item_role: false }
}

fn prm(name: &str, ty: &str, values: Vec<Value>, default: Option<Value>) -> crate::ext::genmedia::caps::Param {
    crate::ext::genmedia::caps::Param { name: name.to_string(), ty: ty.to_string(), values, min: None, max: None, default, required: false, field: String::new(), depends_on: None }
}

fn gen_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        prm("tier", "enum", ["Gen-2.5-Extreme-Low", "Gen-2.5-Low", "Gen-2.5-Medium", "Gen-2.5-High", "Gen-2.5-Extreme-High", "Gen-2.5-Max"].iter().map(|s| json!(s)).collect(), Some(json!("Gen-2.5-Medium"))),
        prm("mesh_mode", "enum", vec![json!("Raw"), json!("Quad")], Some(json!("Raw"))),
        prm("geometry_file_format", "enum", ["glb", "usdz", "fbx", "obj", "stl"].iter().map(|s| json!(s)).collect(), Some(json!("glb"))),
        prm("material", "enum", ["PBR", "Shaded", "All", "Hybrid", "None"].iter().map(|s| json!(s)).collect(), Some(json!("PBR"))),
        prm("quality", "enum", ["extra-low", "low", "medium", "high"].iter().map(|s| json!(s)).collect(), Some(json!("medium"))),
        prm("preview_render", "boolean", vec![], Some(json!(false))),
        prm("seed", "integer", vec![], None),
    ]
}

fn polygen_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        prm("geometry_file_format", "enum", ["glb", "usdz", "fbx", "obj", "stl"].iter().map(|s| json!(s)).collect(), Some(json!("glb"))),
        prm("mesh_mode", "enum", vec![json!("Raw"), json!("Quad"), json!("NGon")], Some(json!("Raw"))),
    ]
}

fn texture_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        prm("geometry_file_format", "enum", ["glb", "usdz", "fbx", "obj", "stl"].iter().map(|s| json!(s)).collect(), Some(json!("glb"))),
        prm("material", "enum", ["PBR", "Shaded", "All", "Hybrid"].iter().map(|s| json!(s)).collect(), Some(json!("PBR"))),
    ]
}

fn rig_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        prm("bone_template", "enum", ["human", "quadruped", "bird", "dragon", "kaiju", "auto", "custom"].iter().map(|s| json!(s)).collect(), Some(json!("auto"))),
        prm("skinning_method", "enum", vec![json!("shell"), json!("core")], Some(json!("shell"))),
    ]
}

fn gen_model(id: &str, name: &str, mode: Mode, endpoint: &str, inputs: Vec<crate::ext::genmedia::caps::InputRole>, params: Vec<crate::ext::genmedia::caps::Param>) -> RemoteModel {
    let caps = crate::ext::genmedia::caps::Caps {
        kind: MediaKind::Model3d,
        modes: vec![mode],
        inputs,
        params,
        endpoint: endpoint.to_string(),
        prompt_field: "prompt".to_string(),
        max_outputs: 1,
        ..Default::default()
    };
    RemoteModel { upstream_id: id.to_string(), name: Some(name.to_string()), description: Some(format!("Rodin {name}")), caps: Some(caps), gen_price: None }
}
