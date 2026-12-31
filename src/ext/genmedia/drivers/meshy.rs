//! Meshy-Treiber (API v2, Doku: `meshy/`).
//!
//! - Auth: `Authorization: Bearer <key>` (Key aus der Route, nie loggen).
//! - Erzeugen: `POST /openapi/v2/{text-to-3d,image-to-3d,multi-image-to-3d,
//!   retexture,remesh,rigging,animations}` → `202` mit Task-Objekt (`id`, `status`).
//!   Der Pfad kommt aus `caps.endpoint` (Vorgabe je Aufgabe), sonst aus `upstream_model`.
//! - Lesen: `GET /openapi/v2/tasks/{id}` (PENDING/IN_PROGRESS/SUCCEEDED/FAILED/CANCELED,
//!   `progress`, `output.model_urls` je Format + `thumbnail_url`, `task_error`,
//!   `consumed_credits`, `expires_at` in ms). Die URLs aus der Antwort werden nie
//!   direkt vertraut – gelesen wird nur über die eigene Basis-URL.
//! - Abbrechen: es gibt kein Cancel; `DELETE /openapi/v2/tasks/{id}` löscht nur
//!   PENDING (inkl. Rückerstattung) und liefert sonst `409` – das melden wir ehrlich.
//! - Webhook: v2-Lieferung mit Header `X-MESHY-API-WEBHOOK-SECRET-KEY` (Secret im
//!   Klartext-Vergleich, Zeitfenster über `X-MESHY-API-WEBHOOK-TIMESTAMP` falls vorhanden).
//! - Preise: Credits je Anfrage (Doku `api_pricing.md`); ein USD-Kurs steht dort nicht,
//!   daher liefert `estimate` nichts und die Route braucht eine `gen_price`-Regel.
//!   Gemeldete `consumed_credits` kommen – falls der Admin einen Kurs hinterlegt hat
//!   (`gen_price` mit `per: credit` wäre Konfigurationsfehler, s. Bericht) – nie als USD.
use axum::http::{HeaderMap, Method};
use serde_json::{Value, json};

use crate::db::Row;
use crate::ext::genmedia::caps::{MediaKind, Mode, kind_from_hint, mode_from_hint};
use crate::ext::genmedia::driver::*;

/// Endpunkt je generischer Arbeitsweise (Vorgabe, wenn Caps keinen Pfad nennen).
fn default_endpoint(mode: &str) -> &'static str {
    match mode {
        "image-to-3d" => "/openapi/v2/image-to-3d",
        "multi-image" => "/openapi/v2/multi-image-to-3d",
        "retexture" => "/openapi/v2/retexture",
        "remesh" => "/openapi/v2/remesh",
        "rigging" => "/openapi/v2/rigging",
        "animation" => "/openapi/v2/animations",
        "rig-check" => "/openapi/v2/rigging/check",
        _ => "/openapi/v2/text-to-3d",
    }
}

pub struct MeshyDriver;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {key}"))]
}

fn endpoint_of(req: &GenRequest) -> String {
    let e = req.caps.endpoint.trim();
    if !e.is_empty() {
        return if e.starts_with('/') { e.to_string() } else { format!("/{e}") };
    }
    let up = req.upstream_model.trim().trim_matches('/');
    if !up.is_empty() && up.contains('/') {
        return format!("/{up}");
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
    // Texturieren/Remesh/Rigging/Animation nehmen eine Vorgänger-Aufgabe statt Prompt.
    let is_task_op = matches!(mode, "retexture" | "remesh" | "rigging" | "animation" | "rig-check");
    if !is_task_op
        && let Some(p) = &req.prompt
    {
        b.insert(req.caps.prompt_field.clone(), json!(p));
    }
    // Generische Parameter (Caps) mit Anbieter-Feldnamen.
    for p in &req.caps.params {
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    // Zusätzliche, in der Doku je Endpunkt genannte Felder, die als generische
    // Parameter geführt werden (texture_model u. a. stehen in den Caps).
    if let Some(v) = req.params.get("texture_prompt") {
        b.entry("texture_prompt".to_string()).or_insert_with(|| v.clone());
    }
    let mut image_urls: Vec<String> = Vec::new();
    for inp in &req.inputs {
        match inp.role.as_str() {
            "reference" | "start_frame" | "image" => {
                if matches!(mode, "image-to-3d" | "text-to-3d" | "multi-image") {
                    image_urls.push(inp.url.clone());
                } else {
                    // Bei Texturieren/Rigging ist eine Bild-Eingabe die Stil-Referenz.
                    let f = field_of(inp, req, "texture_image_url");
                    b.insert(f, json!(inp.url));
                }
            }
            "model" => {
                let f = field_of(inp, req, "model_url");
                b.insert(f, json!(inp.url));
            }
            "rig" => {
                let f = field_of(inp, req, "rig_task_id");
                b.insert(f, json!(inp.url));
            }
            "previous" => {
                let f = field_of(inp, req, "input_task_id");
                b.insert(f, json!(inp.url));
            }
            other => {
                let f = field_of(inp, req, other);
                b.insert(f, json!(inp.url));
            }
        }
    }
    // Bildfelder je Endpunkt (Doku): image-to-3d → image_url, multi → image_urls.
    if mode == "multi-image" {
        if !image_urls.is_empty() {
            b.insert("image_urls".to_string(), json!(image_urls));
        }
    } else if mode == "image-to-3d"
        && let Some(u) = image_urls.first()
    {
        b.entry("image_url".to_string()).or_insert_with(|| json!(u));
    }
    // Zwei-Stufen-Ablauf (Vorschau → Verfeinerung) als Entwurfs-/Endfassungs-Modus:
    // `draft=true` erzeugt nur die unveränderte Vorschau (mode=preview, deprecated in Doku,
    // wird aber noch unterstützt und bleibt abwärtskompatibel). Sonst Ein-Schritt.
    if req.params.get("draft").and_then(Value::as_bool) == Some(true) && mode == "text-to-3d" {
        b.insert("mode".to_string(), json!("preview"));
        b.remove("texture_model");
    }
    // Texturierte Ein-Schritt-Aufträge brauchen texture_model (Doku v2).
    // Ist keines angegeben und keine Vorschau gewünscht, setzen wir den Vorgabe-Wert meshy-7,
    // damit die Anfrage nicht mit 400 scheitert; should_texture=false bleibt unverändert.
    let textured = b.get("should_texture").and_then(Value::as_bool) != Some(false);
    if textured && !b.contains_key("texture_model") && !matches!(mode, "remesh" | "rigging" | "animation" | "rig-check") && b.get("mode").and_then(Value::as_str) != Some("preview") {
        b.insert("texture_model".to_string(), json!("meshy-7"));
    }
    Value::Object(b)
}

/// Dateityp aus der Endung einer Ergebnis-URL (für Content-Type/Dateiname).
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
        _ => return None,
    }.to_string())
}

/// Ergebnisse aus dem Task-Objekt: `output.model_urls` (je Format) zuerst,
/// dann Vorschaubild, dann endpunktspezifische Einzelfelder (Rigging/Animation).
fn parse_outputs(v: &Value) -> Vec<OutputRef> {
    let mut out: Vec<OutputRef> = Vec::new();
    let push = |u: &str, ct: Option<String>, fname: Option<String>, out: &mut Vec<OutputRef>| {
        if u.starts_with("http") && !out.iter().any(|x| x.url == u) {
            out.push(OutputRef { url: u.to_string(), content_type: ct, file_name: fname });
        }
    };
    if let Some(models) = v.pointer("/output/model_urls").and_then(Value::as_object) {
        // glb zuerst (Vorgabe), dann übrige Formate sortiert.
        let mut keys: Vec<&String> = models.keys().collect();
        keys.sort_by_key(|k| (*k != "glb", k.as_str()));
        for k in keys {
            if let Some(u) = models.get(k).and_then(Value::as_str) {
                let fname = format!("modell.{}", k.to_ascii_lowercase());
                push(u, ct_for_ext(&k.to_ascii_lowercase()), Some(fname), &mut out);
            }
        }
    }
    for key in ["thumbnail_url", "alpha_thumbnail_url"] {
        if let Some(u) = v.pointer(&format!("/output/{key}")).and_then(Value::as_str) {
            let fname = format!("vorschau.{}", ext_of(u));
            push(u, ct_for_ext(&ext_of(u)), Some(fname), &mut out);
        }
    }
    // Einzelfelder (Animation/Rigging/Print): rigged_character_glb_url u. a.
    if let Some(o) = v.get("output").and_then(Value::as_object) {
        let mut keys: Vec<&String> = o.keys().filter(|k| k.as_str().ends_with("_url") && *k != "thumbnail_url" && *k != "alpha_thumbnail_url").collect();
        keys.sort();
        for k in keys {
            if k == "model_urls" {
                continue;
            }
            match o.get(k.as_str()) {
                Some(Value::String(u)) => {
                    let fname = format!("{}.{}", k.trim_end_matches("_url"), ext_of(u));
                    push(u, ct_for_ext(&ext_of(u)), Some(fname), &mut out);
                }
                Some(Value::Object(inner)) => {
                    // basic_animations: {walking_glb_url, …}
                    let mut ik: Vec<&String> = inner.keys().collect();
                    ik.sort();
                    for kk in ik {
                        if let Some(u) = inner.get(kk.as_str()).and_then(Value::as_str) {
                            let fname = format!("{}.{}", kk.trim_end_matches("_url"), ext_of(u));
                            push(u, ct_for_ext(&ext_of(u)), Some(fname), &mut out);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Low-Poly-Ausgabe (`output.low_poly.model_urls`) als weitere Dateien anhängen.
    if let Some(models) = v.pointer("/output/low_poly/model_urls").and_then(Value::as_object) {
        for (k, u) in models {
            if let Some(u) = u.as_str() {
                let fname = format!("lowpoly.{}", k.to_ascii_lowercase());
                push(u, ct_for_ext(&k.to_ascii_lowercase()), Some(fname), &mut out);
            }
        }
    }
    out
}

fn err_text(v: &Value) -> String {
    // Meshy-Fehlerform: {type, code, message, doc_url?, param?}
    let msg = v.get("message").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
    match msg {
        Some(m) => crate::proxy::util::redact_cut(&m, 400),
        None => error_text(v, "Anbieter-Fehler"),
    }
}

fn task_error_text(v: &Value) -> Option<String> {
    let te = v.get("task_error")?;
    if te.is_null() {
        return None;
    }
    let m = te.get("message").and_then(Value::as_str).filter(|s| !s.trim().is_empty());
    let code = te.get("code").and_then(Value::as_str).filter(|s| !s.trim().is_empty());
    match (code, m) {
        (Some(c), Some(m)) => Some(crate::proxy::util::redact_cut(&format!("{c}: {m}"), 400)),
        (None, Some(m)) => Some(crate::proxy::util::redact_cut(m, 400)),
        (Some(c), None) => Some(format!("Anbieter-Fehler {c}")),
        _ => None,
    }
}

fn status_from(v: &Value) -> StatusUpdate {
    let st = v.get("status").and_then(Value::as_str).unwrap_or("PENDING");
    let status = match st {
        "SUCCEEDED" => JobStatus::Completed,
        "FAILED" => JobStatus::Failed,
        "CANCELED" | "CANCELLED" => JobStatus::Canceled,
        "IN_PROGRESS" => JobStatus::InProgress,
        _ => JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued),
    };
    let mut u = StatusUpdate {
        status,
        progress: v.get("progress").and_then(Value::as_f64).map(|p| (p / 100.0).clamp(0.0, 1.0)),
        error: task_error_text(v),
        expires_at: v.get("expires_at").and_then(Value::as_f64).map(|ms| ms / 1000.0),
        ..Default::default()
    };
    if u.status == JobStatus::Completed {
        u.outputs = parse_outputs(v);
        if u.outputs.is_empty() {
            u.status = JobStatus::Failed;
            if u.error.is_none() {
                u.error = Some("Anbieter lieferte keine Ergebnis-URL".to_string());
            }
        }
    }
    // consumed_credits ist KEIN USD-Betrag (kein belegter Kurs in der Doku) –
    // daher nie als upstream_cost. Als units (Credits) festhalten, falls vorhanden.
    u.units = v.get("consumed_credits").and_then(Value::as_f64).filter(|x| *x > 0.0);
    u
}

impl GenDriver for MeshyDriver {
    fn id(&self) -> &'static str {
        "meshy"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Kein USD-Kurs in der Doku belegt → keine Schätzung aus Credits raten.
        // Die Route braucht eine gen_price-Regel (per: request), sonst 402.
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
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if !crate::oai_store::common::valid_upstream_id(&up_id) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Job-ID"));
            }
            Ok(SubmitOutcome {
                upstream_id: up_id,
                status: status_from(&v).status,
                retry_after: retry,
                expires_at: v.get("expires_at").and_then(Value::as_f64).map(|ms| ms / 1000.0),
            })
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            let url = format!("{}/openapi/v2/tasks/{upstream_id}", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false });
            }
            let mut u = status_from(&v);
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
            // Meshy hat kein Cancel; DELETE löscht nur PENDING-Aufgaben (Doku tasks.md).
            let url = format!("{}/openapi/v2/tasks/{upstream_id}", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::DELETE, &url, &auth_header(&key), None).await?;
            if code < 300 {
                return Ok(());
            }
            if code == 409 {
                return Err(DriverError { status: 409, message: "Auftrag läuft bereits und kann nicht mehr abgebrochen werden".into(), retry_after: retry, accepted: false, never_sent: false });
            }
            Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: err_text(&v), retry_after: retry, accepted: false, never_sent: false })
        })
    }

    fn parse_webhook(&self, route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Doku: Header `X-MESHY-API-WEBHOOK-SECRET-KEY` trägt das Secret im Klartext.
        // Wir vergleichen ihn (konstant) mit dem hinterlegten Secret und prüfen –
        // falls ein Zeitstempel mitkommt – das 5-Minuten-Fenster.
        let secret = webhook_secret(route);
        if secret.trim().is_empty() {
            return Err(DriverError::upstream(503, "Kein Webhook-Secret hinterlegt"));
        }
        let bad = || DriverError { status: 401, message: "Ungültige Webhook-Signatur".into(), retry_after: None, accepted: false, never_sent: false };
        let got = headers.get("x-meshy-api-webhook-secret-key").and_then(|v| v.to_str().ok()).unwrap_or("").trim();
        if got.is_empty() || !crate::security::compare_digest(secret.as_bytes(), got.as_bytes()) {
            return Err(bad());
        }
        if let Some(ts) = headers.get("x-meshy-api-webhook-timestamp").and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<i64>().ok())
            && (crate::db::now() as i64 - ts).abs() > 300
        {
            return Err(bad());
        }
        let v: Value = serde_json::from_slice(raw_body).map_err(|_| DriverError::bad_request("Webhook-Body ist kein JSON"))?;
        let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        if !crate::oai_store::common::valid_upstream_id(&up_id) {
            return Err(DriverError::bad_request("Webhook ohne gültige Auftrags-ID"));
        }
        // Ereignis-ID für Dedupe: aus Task + Status (Doku nennt keine eigene ID, v2 trägt keine).
        let st = v.get("status").and_then(Value::as_str).unwrap_or("");
        let event_id = format!("meshy-{up_id}-{st}");
        Ok(ParsedWebhook { event_id, upstream_id: up_id, update: status_from(&v) })
    }

    fn upload_input<'a>(&'a self, _route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        // Meshy nimmt öffentliche URL oder data-URI (Doku image_url/model_url).
        // Eigene Dateien kommen hier als Bytes an → data-URI (Grenze 10 MB, sonst Fehler
        // statt still zu kürzen). Default des Traits (1 MB) wäre zu klein für Meshy-Bilder.
        Box::pin(async move {
            if bytes.is_empty() {
                return Err(DriverError::bad_request("Leere Eingabedatei"));
            }
            if bytes.len() > 10 * 1024 * 1024 {
                return Err(DriverError::bad_request("Datei zu groß für den data-URI-Weg (max. 10 MB) — bitte als https-URL eingeben"));
            }
            Ok(data_uri(bytes, content_type))
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            // Meshy hat keinen Katalog-Endpunkt in der Doku; wir liefern die
            // dokumentierten Aufgaben als Modelle mit festen Fähigkeiten.
            let _ = route;
            Ok(vec![
                m3d("text-to-3d", "Text to 3D", Mode::TextTo3d, "/openapi/v2/text-to-3d", vec![], text_params()),
                m3d("image-to-3d", "Image to 3D", Mode::ImageTo3d, "/openapi/v2/image-to-3d",
                    vec![role("start_frame", 1, 1, "image_url")], text_params()),
                m3d("multi-image-to-3d", "Multi-Image to 3D", Mode::ImageTo3d, "/openapi/v2/multi-image-to-3d",
                    vec![role("reference", 1, 4, "image_urls")], text_params()),
                m3d("retexture", "Retexture", Mode::Edit, "/openapi/v2/retexture",
                    vec![role("model", 0, 1, "model_url"), role("previous", 0, 1, "input_task_id")], retexture_params()),
                m3d("remesh", "Remesh", Mode::Other, "/openapi/v2/remesh",
                    vec![role("model", 0, 1, "model_url"), role("previous", 0, 1, "input_task_id")], remesh_params()),
                m3d("rigging", "Rigging", Mode::Other, "/openapi/v2/rigging",
                    vec![role("model", 0, 1, "model_url"), role("previous", 0, 1, "input_task_id")], rig_params()),
                m3d("animations", "Animation", Mode::Other, "/openapi/v2/animations",
                    vec![role("rig", 1, 1, "rig_task_id")], anim_params()),
            ])
        })
    }
}

fn role(r: &str, min: i64, max: i64, field: &str) -> crate::ext::genmedia::caps::InputRole {
    crate::ext::genmedia::caps::InputRole { role: r.to_string(), min, max, formats: vec![], max_bytes: 0, field: field.to_string(), per_item_role: false }
}

fn param(name: &str, ty: &str, values: Vec<Value>, default: Option<Value>, field: &str) -> crate::ext::genmedia::caps::Param {
    crate::ext::genmedia::caps::Param { name: name.to_string(), ty: ty.to_string(), values, min: None, max: None, default, required: false, field: field.to_string(), depends_on: None }
}

fn text_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        param("ai_model", "enum", ["latest", "meshy-7.5", "meshy-7.1", "meshy-6", "meshy-6-lite", "meshy-t2", "meshy-t2.5", "meshy-t3"].iter().map(|s| json!(s)).collect(), Some(json!("latest")), "ai_model"),
        param("texture_model", "enum", ["meshy-7", "meshy-n1", "meshy-6-lite"].iter().map(|s| json!(s)).collect(), Some(json!("meshy-7")), "texture_model"),
        param("should_texture", "boolean", vec![], Some(json!(true)), "should_texture"),
        param("texture_resolution", "enum", ["2k", "4k", "8k"].iter().map(|s| json!(s)).collect(), Some(json!("2k")), "texture_resolution"),
        param("enable_pbr", "boolean", vec![], Some(json!(false)), "enable_pbr"),
        param("geometry_resolution", "enum", ["standard", "2k", "4k"].iter().map(|s| json!(s)).collect(), Some(json!("standard")), "geometry_resolution"),
        param("target_formats", "string", vec![], Some(json!(["glb"])), "target_formats"),
        param("draft", "boolean", vec![], Some(json!(false)), "draft"),
    ]
}

fn retexture_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        param("texture_model", "enum", ["meshy-7", "meshy-n1", "meshy-6-lite"].iter().map(|s| json!(s)).collect(), Some(json!("meshy-7")), "texture_model"),
        param("texture_resolution", "enum", ["2k", "4k", "8k"].iter().map(|s| json!(s)).collect(), Some(json!("2k")), "texture_resolution"),
        param("target_formats", "string", vec![], Some(json!(["glb"])), "target_formats"),
    ]
}

fn remesh_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        param("topology", "enum", vec![json!("triangle"), json!("quad")], Some(json!("triangle")), "topology"),
        param("target_formats", "string", vec![], Some(json!(["glb"])), "target_formats"),
    ]
}

fn rig_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![
        param("animation_type", "enum", vec![json!("biped"), json!("quadruped")], Some(json!("biped")), "animation_type"),
        param("skeleton_template", "enum", ["meshyrig", "mixamo", "ue5_mannequin", "max_biped", "unity_humanoid", "maya_human_ik", "blender_rigify_basic_human", "cc5_hd_neutral_base", "daz_genesis9"].iter().map(|s| json!(s)).collect(), Some(json!("mixamo")), "skeleton_template"),
    ]
}

fn anim_params() -> Vec<crate::ext::genmedia::caps::Param> {
    vec![param("action_id", "integer", vec![], None, "action_id")]
}

fn m3d(id: &str, name: &str, mode: Mode, endpoint: &str, inputs: Vec<crate::ext::genmedia::caps::InputRole>, params: Vec<crate::ext::genmedia::caps::Param>) -> RemoteModel {
    let caps = crate::ext::genmedia::caps::Caps {
        kind: MediaKind::Model3d,
        modes: vec![mode],
        inputs,
        params,
        draft: id == "text-to-3d",
        endpoint: endpoint.to_string(),
        prompt_field: "prompt".to_string(),
        max_outputs: 1,
        ..Default::default()
    };
    let _ = kind_from_hint(id);
    let _ = mode_from_hint(id);
    RemoteModel { upstream_id: id.to_string(), name: Some(name.to_string()), description: Some(format!("Meshy {name}")), caps: Some(caps), gen_price: None }
}
