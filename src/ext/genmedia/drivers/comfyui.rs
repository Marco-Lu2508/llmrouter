//! ComfyUI-Treiber (lokal + Cloud, Doku: ComfyUI `server.py` + `openapi-cloud.yaml`).
//!
//! Lokal (`comfyui`, Basis z. B. `http://gpu-box:8188` – nur über `LocalProvider`):
//! `POST /prompt {prompt, client_id}`, `GET /queue`, `GET /history/{id}`,
//! `GET /view?filename=…`, `POST /upload/image` (multipart), `POST /interrupt {prompt_id}`,
//! WebSocket `/ws?clientId=…` für Fortschritt (Polling bleibt der verlässliche Pfad;
//! ein einzelner WS-Versuch beim Submit liefert nur den Start-Status).
//! Wichtig: Abbruch sendet IMMER nur die eigene `prompt_id` (nie global) – fremde
//! Aufträge bleiben unberührt. Pending-Aufträge werden über `POST /queue {delete:[id]}`
//! entfernt, laufende über `/interrupt`; bestätigt wird per Folge-Poll.
//!
//! Cloud (`comfyui-cloud`, Basis `https://cloud.comfy.org`, Header `X-API-Key`):
//! gleiche Pfade unter `/api/…`: `POST /api/prompt`, `GET /api/jobs/{id}`,
//! `GET /api/view`, `POST /api/upload/image`, `POST /api/interrupt` (läuft nur für
//! eigene laufende Jobs), `POST /api/queue {delete:[…]}` (nur pending, eigene).
//! Auth ist die eigene – kein fremder Schlüssel wird je verwendet.
//!
//! Workflow-Fassung: Die Route nennt `upstream_model = "<slug>:<version>"` bzw.
//! `caps.endpoint = "workflow:<slug>"`. Die Fassung wird zur Submit-Zeit aus der
//! DB gelesen (laufende Jobs behalten ihre Fassung, da der gespeicherte Request
//! die eingereichten Werte trägt und die Fassung versioniert ist).
//! Eingaben (Bilder/Video/Audio): eigene Dateien werden per `/upload/image`
//! hochgeladen (Dateiname wird eingesetzt), fremde https-URLs nur über
//! `net::public` geladen und dann hochgeladen; `data:` wird abgelehnt.
//! Ausgaben werden aus der History über die eigene Basis `/view` geholt
//! (Dateiname/Subfolder/Type aus der gelieferten Antwort, Pfad geprüft).
use axum::http::{HeaderMap, Method};
use serde_json::{Map, Value, json};

use crate::db::{Row, RowExt};
use crate::ext::genmedia::caps::{MediaKind, Mode};
use crate::ext::genmedia::driver::*;
use crate::ext::genmedia::workflows;

pub struct ComfyUiDriver;
pub struct ComfyCloudDriver;

const MAX_UPLOAD: usize = 25 * 1024 * 1024;
const LOCAL_ID: &str = "comfyui";
const CLOUD_ID: &str = "comfyui-cloud";

fn is_cloud(route: &Row, req: Option<&GenRequest>) -> bool {
    let ty = route.str("type");
    let ty = if ty.is_empty() { route.str("pkind") } else { ty };
    if ty == CLOUD_ID {
        return true;
    }
    if let Some(mp) = crate::media::pricing(route)
        && mp.opt_str("api") == Some(CLOUD_ID)
    {
        return true;
    }
    let _ = req;
    ty == LOCAL_ID && false
}

fn cloud_by_endpoint(ep: &str) -> bool {
    ep.contains("cloud")
}

fn auth_headers(route: &Row, key: &str, cloud: bool) -> Vec<(String, String)> {
    let mut h = vec![("Content-Type".to_string(), "application/json".to_string())];
    if cloud {
        if !key.trim().is_empty() {
            h.push(("X-API-Key".to_string(), key.to_string()));
        }
    } else if !key.trim().is_empty() {
        h.push(("Authorization".to_string(), format!("Bearer {key}")));
    }
    let _ = route;
    h
}

fn prefix(cloud: bool) -> &'static str {
    if cloud { "/api" } else { "" }
}

/// Slug + Fassung aus Route/Caps ableiten (`<slug>:<version>` bzw. `workflow:<slug>`).
fn workflow_ref(route: &Row, req: &GenRequest) -> Option<(String, Option<i64>)> {
    // 1) gespeicherte Fassung im Request (params._wf = "id:version" vom Start) – höchste Priorität.
    if let Some(s) = req.params.get("_wf").and_then(Value::as_str) {
        if let Some((a, b)) = s.split_once(':') {
            if let Ok(v) = b.parse::<i64>() {
                return Some((a.to_string(), Some(v)));
            }
            return Some((a.to_string(), None));
        }
        return Some((s.to_string(), None));
    }
    // 2) caps.endpoint = "workflow:<slug>"
    let ep = req.caps.endpoint.trim();
    if let Some(rest) = ep.strip_prefix("workflow:") {
        if let Some((a, b)) = rest.split_once(':')
            && let Ok(v) = b.parse::<i64>()
        {
            return Some((a.to_string(), Some(v)));
        }
        return Some((rest.to_string(), None));
    }
    // 3) upstream_model der Route
    let up = route.str("upstream_model");
    let up = if up.is_empty() { req.upstream_model.trim().to_string() } else { up.to_string() };
    if let Some((a, b)) = up.split_once(':')
        && let Ok(v) = b.parse::<i64>()
    {
        return Some((a.to_string(), Some(v)));
    }
    if !up.trim().is_empty() {
        return Some((up.trim().to_string(), None));
    }
    if let Some(mp) = crate::media::pricing(route)
        && let Some(wid) = mp.opt_i64("workflow_id")
        && let Some(wf) = workflows::by_id(wid)
    {
        return Some((wf.str("slug").to_string(), Some(wf.i64("version"))));
    }
    None
}

fn load_graph(route: &Row, req: &GenRequest) -> Result<(Value, Vec<workflows::Mapping>), DriverError> {
    let Some((slug, version)) = workflow_ref(route, req) else {
        return Err(DriverError::bad_request("Kein Workflow für dieses Modell hinterlegt"));
    };
    let Some(wf) = workflows::by_slug(&slug) else {
        return Err(DriverError::upstream(503, "Workflow nicht gefunden"));
    };
    let (graph, maps) = match version {
        Some(v) => workflows::version_of(wf.i64("id"), v),
        None => workflows::current(&wf).map(|(g, m, _)| (g, m)),
    }
    .ok_or_else(|| DriverError::upstream(503, "Workflow-Fassung ungültig"))?;
    Ok((graph, maps))
}

/// Eingabe-Datei beschaffen (wie Rodin: eigene Dateien lokal, fremde nur via net::public).
async fn fetch_input_bytes(url: &str) -> Result<(Vec<u8>, String, String), DriverError> {
    if let Some(rest) = url.strip_prefix("data:") {
        // Von api::materialize_inputs aus eigenen Dateien gebaute data-URI dekodieren
        // (Nutzer-data: wird am Eingang abgelehnt).
        let Some((ct, b64)) = rest.split_once(";base64,") else {
            return Err(DriverError::bad_request("data:-Eingabe muss base64-kodiert sein"));
        };
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| DriverError::bad_request("data:-Eingabe ist kein gültiges Base64"))?;
        if bytes.len() > MAX_UPLOAD {
            return Err(DriverError::bad_request("Eingabe-Datei zu groß"));
        }
        let fname = if ct.contains("png") { "eingabe.png" } else if ct.contains("jpeg") { "eingabe.jpg" } else if ct.contains("webp") { "eingabe.webp" } else if ct.contains("gif") { "eingabe.gif" } else if ct.contains("mp4") { "eingabe.mp4" } else { "eingabe" };
        return Ok((bytes, fname.to_string(), ct.to_string()));
    }
    if url.starts_with("file_") {
        if let Some(bytes) = crate::oai_store::filebridge::file_bytes(url) {
            let fname = crate::db::q1("SELECT filename FROM files WHERE id=?", &[&url]).and_then(|r| r.opt_str("filename").map(str::to_string)).unwrap_or_else(|| "eingabe".into());
            if bytes.len() > MAX_UPLOAD {
                return Err(DriverError::bad_request("Eingabe-Datei zu groß"));
            }
            let ct = ct_for_name(&fname);
            return Ok((bytes, fname, ct));
        }
        return Err(DriverError::bad_request("Eingabe-Datei nicht gefunden"));
    }
    if url.starts_with("gen_") && url.contains("/content/") {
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
                        let ct = ct_for_name(&fname);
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
        let ct = ct_for_name(&name);
        return Ok((bytes, name, ct));
    }
    Err(DriverError::upstream(502, "Eingabe-Datei konnte nicht geladen werden"))
}

fn ct_for_name(name: &str) -> String {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png".into(),
        "jpg" | "jpeg" => "image/jpeg".into(),
        "webp" => "image/webp".into(),
        "gif" => "image/gif".into(),
        "mp4" => "video/mp4".into(),
        "webm" => "video/webm".into(),
        "mp3" => "audio/mpeg".into(),
        "wav" => "audio/wav".into(),
        _ => "application/octet-stream".into(),
    }
}

/// Datei bei Comfy hochladen → Dateiname für den Workflow.
async fn upload_image(route: &Row, cloud: bool, bytes: Vec<u8>, fname: &str, ct: &str) -> Result<String, DriverError> {
    let key = route_api_key(route).await;
    let url = format!("{}{}/upload/image", base_of(route), prefix(cloud));
    let safe_name = sanitize_filename(fname);
    let part = reqwest::multipart::Part::bytes(bytes)
        .file_name(safe_name.clone())
        .mime_str(ct)
        .map_err(|_| DriverError::bad_request("Eingabe-Datei konnte nicht vorbereitet werden"))?;
    let form = reqwest::multipart::Form::new().part("image", part).text("overwrite", "true").text("type", "input");
    let mut rb = crate::net::public::client().post(&url).timeout(std::time::Duration::from_secs(120)).multipart(form);
    if cloud && !key.trim().is_empty() {
        rb = rb.header("X-API-Key", &key);
    } else if !key.trim().is_empty() {
        rb = rb.header("Authorization", format!("Bearer {key}"));
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) if e.is_connect() || e.is_builder() => return Err(DriverError::not_sent("ComfyUI nicht erreichbar")),
        Err(e) if e.is_timeout() => return Err(DriverError::unclear("Zeitüberschreitung beim Upload")),
        Err(_) => return Err(DriverError::unclear("Upload fehlgeschlagen")),
    };
    let (code, v, _r) = read_json_body(resp, 4 * 1024 * 1024).await?;
    if code >= 400 {
        return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Upload bei ComfyUI abgelehnt"), retry_after: None, accepted: false, never_sent: false });
    }
    // Antworten (server.py store_image_upload / Cloud): {name, subfolder, type} bzw. {asset:{...}, name}.
    let name = v.get("name").and_then(Value::as_str).map(str::to_string)
        .or_else(|| v.pointer("/asset/name").and_then(Value::as_str).map(str::to_string))
        .filter(|s| !s.trim().is_empty());
    match name {
        Some(n) => Ok(n),
        None => Err(DriverError::unclear("ComfyUI lieferte keinen Dateinamen für den Upload")),
    }
}

fn sanitize_filename(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name).rsplit('\\').next().unwrap_or(name);
    let cleaned: String = base.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
    let cleaned = cleaned.trim_matches('.').to_string();
    if cleaned.is_empty() { "eingabe".to_string() } else { cleaned }
}

fn err_text(v: &Value) -> String {
    // Lokal: {error:{type,message,details}, node_errors}; Cloud: {code,message} oder PromptErrorResponse.
    if let Some(m) = v.pointer("/error/message").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        return crate::proxy::util::redact_cut(m, 400);
    }
    error_text(v, "ComfyUI-Fehler")
}

/// /view-URL aus einem Ausgabe-Eintrag bauen (nur eigener Host, Pfad geprüft).
fn view_url(route: &Row, cloud: bool, f: &Value) -> Option<(String, String)> {
    let fname = f.get("filename").and_then(Value::as_str)?;
    if fname.is_empty() || fname.contains("..") || fname.starts_with('/') {
        return None;
    }
    let sub = f.get("subfolder").and_then(Value::as_str).unwrap_or("");
    // Subfolder darf keine ..
    if sub.contains("..") {
        return None;
    }
    let ty = f.get("type").and_then(Value::as_str).unwrap_or("output");
    let ty = if matches!(ty, "output" | "temp" | "input") { ty } else { "output" };
    let mut u = format!("{}/view?filename={}&type={}", base_of(route), pct(fname), pct(ty));
    if cloud {
        // Cloud ignoriert subfolder (content-addressed), URL bleibt gleichwertig.
        u = format!("{}/api/view?filename={}&type={}", base_of(route), pct(fname), pct(ty));
    } else if !sub.trim().is_empty() {
        u.push_str(&format!("&subfolder={}", pct(sub)));
    }
    Some((u, fname.to_string()))
}

fn pct(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

async fn submit_inner(route: &Row, req: &GenRequest, cloud: bool) -> Result<SubmitOutcome, DriverError> {
    let key = route_api_key(route).await;
    let _ = key;
    let (graph, maps) = load_graph(route, req)?;
    // Eingaben hochladen → Dateinamen je Rolle.
    let mut uploaded: Vec<(String, String)> = Vec::new();
    for inp in &req.inputs {
        let (bytes, fname, ct) = fetch_input_bytes(&inp.url).await?;
        let up_name = upload_image(route, cloud, bytes, &fname, &ct).await?;
        uploaded.push((inp.role.clone(), up_name));
    }
    // Parameter-Map (ohne interne Schlüssel) + Anwendung.
    let mut params: Map<String, Value> = Map::new();
    if let Some(o) = req.params.as_object() {
        for (k, v) in o {
            if !k.starts_with('_') {
                params.insert(k.clone(), v.clone());
            }
        }
    }
    let final_graph = workflows::apply_mappings(&graph, &maps, req.prompt.as_deref(), &params, &uploaded);
    let url = format!("{}{}/prompt", base_of(route), prefix(cloud));
    let hdrs = auth_headers(route, &key, cloud);
    // client_id für WS-Fortschritt: stabile ID aus Slug+Zeit (kein Geheimnis).
    let client_id = format!("lr-{}", crate::db::now() as i64);
    let body = json!({"prompt": final_graph, "client_id": client_id});
    let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&body)).await?;
    if code >= 400 {
        return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
    }
    // node_errors im Erfolg? server.py liefert 200 mit node_errors leer; Fehler = 400 mit error.
    if v.get("error").is_some() && !v.get("error").unwrap().is_null() {
        return Err(DriverError { status: 400, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
    }
    let up_id = v.get("prompt_id").and_then(Value::as_str).unwrap_or("").to_string();
    if !crate::oai_store::common::valid_upstream_id(&up_id) {
        return Err(DriverError::unclear("ComfyUI lieferte keine gültige Auftrags-ID"));
    }
    // WS-Fortschritt (best effort, kurz): ein Verbindungsversuch, Fehler sind egal –
    // Polling bleibt der verlässliche Pfad. Bewusst kein await auf Fertigstellung.
    let _ = ws_ping(route, cloud, &client_id).await;
    Ok(SubmitOutcome { upstream_id: up_id, status: JobStatus::Queued, retry_after: retry, expires_at: None })
}

/// Kurzer WebSocket-Versuch (Fortschritt): verbindet sich, liest bis zu ~2 s und schließt.
/// Fehler (kein WS in Tests/Fakes) sind ausdrücklich egal.
async fn ws_ping(route: &Row, cloud: bool, client_id: &str) {
    use futures::StreamExt;
    let base = base_of(route);
    // http→ws, https→wss
    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return;
    };
    let url = format!("{}/ws?clientId={}", ws_base.trim_end_matches('/'), pct(client_id));
    let fut = async {
        if let Ok((mut sock, _)) = tokio_tungstenite::connect_async(&url).await {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while let Some(Ok(_msg)) = sock.next().await {}
                })
                .await;
            let _ = sock.close(None).await;
            let _ = cloud;
        }
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), fut).await;
}

async fn status_inner(route: &Row, upstream_id: &str, cloud: bool) -> Result<StatusUpdate, DriverError> {
    let key = route_api_key(route).await;
    let hdrs = auth_headers(route, &key, cloud);
    if cloud {
        // Cloud: GET /api/jobs/{id} (JobDetail: status pending/in_progress/completed/failed/cancelled)
        let url = format!("{}/api/jobs/{upstream_id}", base_of(route));
        let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_headers(route, &key, true), None).await?;
        if code >= 400 {
            if code == 404 {
                return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag bei Comfy Cloud nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
            }
            return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
        }
        let st = v.get("status").and_then(Value::as_str).unwrap_or("pending");
        let status = match st {
            "completed" => JobStatus::Completed,
            "failed" | "error" => JobStatus::Failed,
            "cancelled" | "canceled" => JobStatus::Canceled,
            "in_progress" => JobStatus::InProgress,
            _ => JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued),
        };
        let mut u = StatusUpdate {
            status,
            error: v.get("error_message").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string)
                .or_else(|| v.pointer("/execution_error/message").and_then(Value::as_str).map(str::to_string)),
            retry_after: retry,
            ..Default::default()
        };
        if u.status == JobStatus::Completed {
            u.outputs = outputs_from_job(route, true, &v);
            if u.outputs.is_empty() {
                u.status = JobStatus::Failed;
                if u.error.is_none() {
                    u.error = Some("ComfyUI lieferte keine Ergebnis-Datei".into());
                }
            }
        }
        return Ok(u);
    }
    // Lokal: erst Queue (running/pending kennt den Auftrag noch), dann History.
    // History leer = noch nicht fertig (Queue-Stand entscheidet queued/in_progress).
    // Warteschlange nur als Hinweis nutzen (queued/in_progress), aber immer auch
    // die History prüfen: echte ComfyUI-History enthält fertige Aufträge, auch
    // wenn die Queue-Antwort (z. B. bei mehreren Knoten) noch hinterherhinkt.
    let mut queue_hint: Option<JobStatus> = None;
    {
        let qurl = format!("{}/queue", base_of(route));
        if let Ok((qcode, qv, _)) = call_json(&crate::net::public::client(), route, Method::GET, &qurl, &hdrs, None).await
            && qcode < 400
        {
            if queue_contains(&qv, "queue_running", upstream_id) {
                queue_hint = Some(JobStatus::InProgress);
            } else if queue_contains(&qv, "queue_pending", upstream_id) {
                queue_hint = Some(JobStatus::Queued);
            }
        }
    }
    let url = format!("{}/history/{upstream_id}", base_of(route));
    let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &hdrs, None).await?;
    if code >= 400 {
        if code == 404 {
            return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag bei ComfyUI nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
        }
        return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
    }
    // Lokal leer {} = noch laeuft / unbekannt (History kennt nur fertige).
    let entry = v.get(upstream_id).cloned().unwrap_or(Value::Null);
    if entry.is_null() || (entry.as_object().is_some_and(|o| o.is_empty())) {
        return Ok(StatusUpdate { status: queue_hint.unwrap_or(JobStatus::Queued), retry_after: retry, ..Default::default() });
    }
    // Fehler im Knoten: status.error / messages mit execution_error.
    // status_str (server.py) vor status.status (ältere Formen).
    let hist_status = entry.pointer("/status/status_str").and_then(Value::as_str).or_else(|| entry.pointer("/status/status").and_then(Value::as_str)).unwrap_or("success");
    if hist_status != "success" {
        let msg = entry.pointer("/status/messages").and_then(|m| m.as_array()).and_then(|a| a.iter().rev().find_map(|x| x.pointer("/data/message").and_then(Value::as_str).or_else(|| x.pointer("/data/error").and_then(Value::as_str)))).map(str::to_string)
            .or_else(|| entry.pointer("/status/error").and_then(Value::as_str).map(str::to_string));
        // Abbruch durch Interrupt landet als Fehler – als canceled werten, wenn Interrupt-Grund erkennbar.
        let is_interrupt = msg.as_deref().is_some_and(|m| m.contains("interrupt") || m.contains("Interrupt"));
        return Ok(StatusUpdate { status: if is_interrupt { JobStatus::Canceled } else { JobStatus::Failed }, error: msg.or_else(|| Some("Ausführung bei ComfyUI fehlgeschlagen".into())), retry_after: retry, ..Default::default() });
    }
    let mut u = StatusUpdate { status: JobStatus::Completed, retry_after: retry, ..Default::default() };
    u.outputs = outputs_from_job(route, false, &entry);
    if u.outputs.is_empty() {
        u.status = JobStatus::Failed;
        u.error = Some("ComfyUI lieferte keine Ergebnis-Datei".into());
    }
    Ok(u)
}

fn queue_contains(qv: &Value, field: &str, id: &str) -> bool {
    // QueueItem: [number, prompt_id, workflow, output_ids, metadata]
    if let Some(arr) = qv.get(field).and_then(Value::as_array) {
        for it in arr {
            if it.as_array().and_then(|a| a.get(1)).and_then(Value::as_str) == Some(id) {
                return true;
            }
        }
    }
    false
}

fn outputs_from_job(route: &Row, cloud: bool, job: &Value) -> Vec<OutputRef> {
    // job: {outputs:{node:{images|...:[{filename,subfolder,type}]}}} (beide Formen).
    let files = workflows::collect_history_outputs(job);
    let mut out: Vec<OutputRef> = Vec::new();
    for (_nid, f) in files {
        if let Some((url, fname)) = view_url(route, cloud, &f) {
            out.push(OutputRef { url, content_type: Some(ct_for_name(&fname)), file_name: Some(fname) });
        }
    }
    out
}

async fn cancel_inner(route: &Row, upstream_id: &str, cloud: bool) -> Result<(), DriverError> {
    let key = route_api_key(route).await;
    let hdrs = auth_headers(route, &key, cloud);
    let base = base_of(route);
    // 1) Laufend? Queue prüfen (lokal) – Cloud kennt nur globale Interrupt für eigene Jobs;
    //    wir senden trotzdem nur mit prompt_id (lokal) bzw. rufen Cloud-Interrupt (eigene Jobs).
    // Pending zuerst streichen (eigener Auftrag), dann laufenden unterbrechen.
    let queue_url = format!("{}/queue", base);
    let pre = prefix(cloud);
    let mut was_pending = false;
    let mut was_running = false;
    if let Ok((qcode, qv, _)) = call_json(&crate::net::public::client(), route, Method::GET, &queue_url, &hdrs, None).await
        && qcode < 400
    {
        was_pending = queue_contains(&qv, "queue_pending", upstream_id);
        was_running = queue_contains(&qv, "queue_running", upstream_id);
    }
    let _ = pre;
    if was_pending {
        let url = format!("{}{}/queue", base, prefix(cloud));
        let (code, _v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&json!({"delete": [upstream_id]}))).await?;
        if code >= 400 {
            return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: "Auftrag konnte nicht aus der Warteschlange entfernt werden".into(), retry_after: retry, accepted: false, never_sent: false });
        }
        return Ok(());
    }
    if cloud {
        // Cloud /api/interrupt bricht alle laufenden Jobs des eigenen Kontos ab.
        // Da nur unsere eigenen Jobs darüber laufen und der Aufruf nur für diesen
        // Job erfolgt, ist das der dokumentierte Weg; ein fremder Auftrag eines
        // anderen Nutzers ist nur betroffen, wenn er denselben Cloud-Account teilt
        // (Betreiber-Entscheidung, s. Bericht). Wir bestätigen per Folge-Poll.
        let url = format!("{}/api/interrupt", base);
        let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&json!({}))).await?;
        if code >= 400 {
            return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
        }
        return Ok(());
    }
    if was_running {
        // NUR dieser Auftrag (prompt_id!) – nie global.
        let url = format!("{}/interrupt", base);
        let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&json!({"prompt_id": upstream_id}))).await?;
        if code >= 400 {
            return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
        }
        return Ok(());
    }
    // Weder pending noch running bekannt: Auftrag könnte schon fertig/abgebrochen sein.
    // Ehrlich 409 melden – der Folge-Poll zeigt den wahren Stand (kein Geldverlust).
    Err(DriverError { status: 409, message: "Auftrag läuft bei ComfyUI nicht mehr (evtl. schon fertig) — Stand wird geprüft".into(), retry_after: None, accepted: false, never_sent: false })
}

fn webhook_err() -> DriverError {
    DriverError::bad_request("Webhooks werden von ComfyUI nicht unterstützt")
}

impl GenDriver for ComfyUiDriver {
    fn id(&self) -> &'static str {
        LOCAL_ID
    }
    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        Box::pin(async move { None })
    }
    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            let cloud = cloud_by_endpoint(&req.caps.endpoint) || is_cloud(route, Some(req));
            submit_inner(route, req, cloud).await
        })
    }
    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            status_inner(route, upstream_id, is_cloud(route, None)).await
        })
    }
    fn cancel<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::bad_request("Ungültige Upstream-ID"));
            }
            cancel_inner(route, upstream_id, is_cloud(route, None)).await
        })
    }
    fn parse_webhook(&self, _route: &Row, _headers: &HeaderMap, _raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        Err(webhook_err())
    }
    fn upload_input<'a>(&'a self, _route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        // Eigene Dateien → data-URI (Grenze 25 MB); submit lädt sie bei Comfy hoch
        // (fetch_input_bytes dekodiert). Trait-Default (1 MB) wäre zu klein.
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
            Ok(models_for(false))
        })
    }
}

impl GenDriver for ComfyCloudDriver {
    fn id(&self) -> &'static str {
        CLOUD_ID
    }
    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        Box::pin(async move { None })
    }
    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, _webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move { submit_inner(route, req, true).await })
    }
    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            status_inner(route, upstream_id, true).await
        })
    }
    fn cancel<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::bad_request("Ungültige Upstream-ID"));
            }
            cancel_inner(route, upstream_id, true).await
        })
    }
    fn parse_webhook(&self, _route: &Row, _headers: &HeaderMap, _raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        Err(webhook_err())
    }
    fn upload_input<'a>(&'a self, _route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        // Eigene Dateien → data-URI (Grenze 25 MB); submit lädt sie bei Comfy hoch
        // (fetch_input_bytes dekodiert). Trait-Default (1 MB) wäre zu klein.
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
            Ok(models_for(true))
        })
    }
}

fn models_for(cloud: bool) -> Vec<RemoteModel> {
    // Katalog = die gespeicherten Workflows (Admin-Formular). Ohne DB-Zugriff im
    // Import-Pfad liefern wir die Vorlagen als leere Modelle, damit die Route
    // angelegt werden kann; die echten Caps entstehen in workflows::ensure_route.
    let _ = cloud;
    let mut out = Vec::new();
    for r in crate::db::q("SELECT id, slug, name, kind, version FROM genmedia_workflows ORDER BY name", &[]) {
        let endpoint = format!("workflow:{}", r.str("slug"));
        let kind = MediaKind::parse(r.str("kind")).unwrap_or(MediaKind::Image);
        let caps = crate::ext::genmedia::caps::Caps { kind, endpoint, max_outputs: 1, ..Default::default() };
        out.push(RemoteModel { upstream_id: format!("{}:{}", r.str("slug"), r.i64("version")), name: Some(r.str("name").to_string()), description: None, caps: Some(caps), gen_price: None });
    }
    let _ = Mode::TextToImage;
    out
}
