//! fal.ai-Treiber (Queue-API `https://queue.fal.run`, Doku: `fal/`).
//!
//! - Auth: `Authorization: Key <key>`.
//! - Submit: `POST /{endpoint_id}` (+ `?fal_webhook=…`) → `request_id`, `status_url`,
//!   `response_url`, `cancel_url`. Die URLs aus der Antwort nur auf dem Basis-Host nutzen.
//! - Status: `GET …/requests/{id}/status` (`IN_QUEUE`/`IN_PROGRESS`/`COMPLETED`);
//!   Ergebnis: `GET …/requests/{id}` (Modell-Antwort mit `images`/`video`/`audio`…).
//!   Fehler beim Ergebnis = `failed` (Status bleibt `COMPLETED`!).
//! - Cancel: `PUT …/requests/{id}/cancel`.
//! - Schätzung: `POST https://api.fal.ai/v1/models/pricing/estimate` (`items[].cost_total`).
//! - Webhook: Ed25519 über JWKS (`https://rest.fal.ai/.well-known/jwks.json`), Header
//!   `X-Fal-Webhook-*`, Nachricht `id\nuser_id\ntimestamp\nsha256hex(body)`, ±5 min.
//!   Payload: `{request_id, gateway_request_id, status: OK|ERROR, payload}`.
use std::sync::Mutex;

use axum::http::{HeaderMap, Method};
use serde_json::{Value, json};

use crate::db::{Row, RowExt};
use crate::ext::genmedia::caps::{MediaKind, caps_from_schema, kind_from_hint, mode_from_hint};
use crate::ext::genmedia::driver::*;

pub struct FalDriver;

/// JWKS-Cache (öffentliche Schlüssel, max. 24 h – siehe Doku).
static JWKS: Mutex<Option<(f64, Vec<Vec<u8>>)>> = Mutex::new(None);

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Key {key}"))]
}

fn endpoint_of(req: &GenRequest) -> String {
    let e = if !req.caps.endpoint.trim().is_empty() {
        req.caps.endpoint.trim().to_string()
    } else {
        req.upstream_model.trim().to_string()
    };
    e.trim_matches('/').to_string()
}

fn pct(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

fn build_input(req: &GenRequest) -> Value {
    let mut b = serde_json::Map::new();
    if let Some(p) = &req.prompt {
        b.insert(req.caps.prompt_field.clone(), json!(p));
    }
    for p in &req.caps.params {
        if let Some(v) = req.params.get(&p.name) {
            let field = if p.field.is_empty() { p.name.clone() } else { p.field.clone() };
            b.insert(field, v.clone());
        }
    }
    put_inputs(&mut b, req, |_| "image_url");
    Value::Object(b)
}

fn parse_payload_outputs(payload: &Value) -> Vec<OutputRef> {
    collect_output_urls(payload)
        .into_iter()
        .filter(|o| {
            let ct = o.content_type.clone().unwrap_or_default().to_lowercase();
            ct.is_empty() || ct.starts_with("image/") || ct.starts_with("video/") || ct.starts_with("audio/") || ct == "application/zip" || ct.contains("model") || ct.contains("octet")
        })
        .collect()
}

fn fal_status(v: &Value) -> StatusUpdate {
    let st = v.get("status").and_then(Value::as_str).unwrap_or("");
    let mut u = StatusUpdate { status: JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued), ..Default::default() };
    if let Some(pos) = v.get("queue_position").and_then(Value::as_i64) {
        let _ = pos;
        u.status = JobStatus::Queued;
    }
    u
}

async fn jwks_keys() -> Vec<Vec<u8>> {
    if let Ok(g) = JWKS.lock()
        && let Some((at, keys)) = &*g
        && crate::db::now() - *at < 24.0 * 3600.0
    {
        return keys.clone();
    }
    let url = "https://rest.fal.ai/.well-known/jwks.json";
    let mut keys = Vec::new();
    if let Ok(resp) = crate::net::public::client().get(url).timeout(std::time::Duration::from_secs(15)).send().await
        && resp.status().is_success()
        && let Ok(bytes) = crate::proxy::util::read_limited(resp, 1024 * 1024).await
        && let Ok(v) = serde_json::from_slice::<Value>(&bytes)
        && let Some(arr) = v.get("keys").and_then(Value::as_array)
    {
        for k in arr {
            if let Some(x) = k.get("x").and_then(Value::as_str)
                && let Some(b) = b64url_decode(x)
                && b.len() == 32
            {
                keys.push(b);
            }
        }
    }
    if !keys.is_empty()
        && let Ok(mut g) = JWKS.lock()
    {
        *g = Some((crate::db::now(), keys.clone()));
    }
    keys
}

impl GenDriver for FalDriver {
    fn id(&self) -> &'static str {
        "fal"
    }

    fn estimate<'a>(&'a self, route: &'a Row, req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return None;
            }
            // Plattform-API-Host aus der Basis ableiten (queue.fal.run → api.fal.ai).
            let plat = plat_base(route);
            let url = format!("{plat}/models/pricing/estimate?expand=account_pricing");
            let body = json!({"items": [{"endpoint_id": endpoint_of(req), "input": build_input(req)}]});
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            let Ok((code, v, _)) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&body)).await else { return None };
            if code >= 400 {
                return None;
            }
            let item0 = v.get("items").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
            let pick = |o: &Value| {
                o.get("cost_total")
                    .filter(|x| !x.is_null())
                    .and_then(|x| x.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| x.as_f64()))
                    .or_else(|| o.get("cost_subtotal").and_then(|x| x.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| x.as_f64())))
            };
            pick(&item0)
                .or_else(|| pick(&v))
                .filter(|x| *x > 0.0)
        })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let mut url = format!("{}/{}", base_of(route), endpoint_of(req));
            if let Some(w) = webhook_url.filter(|s| !s.trim().is_empty()) {
                url.push_str(&format!("?fal_webhook={}", pct(w)));
            }
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&build_input(req))).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Anbieter lehnte die Anfrage ab"), retry_after: retry, accepted: false, never_sent: false });
            }
            let up_id = v.get("request_id").and_then(Value::as_str).unwrap_or("").to_string();
            if !crate::oai_store::common::valid_upstream_id(&up_id) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Job-ID"));
            }
            Ok(SubmitOutcome { upstream_id: up_id, status: JobStatus::Queued, retry_after: retry, expires_at: None })
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            // Adresse aus Basis und App-ID bauen, nicht aus der Antwort übernehmen.
            let key = route_api_key(route).await;
            let ep_id = endpoint_id_of(route);
            let base = base_of(route);
            let status_url = format!("{base}/{ep_id}/requests/{upstream_id}/status");
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &status_url, &auth_header(&key), None).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Status-Abfrage fehlgeschlagen"), retry_after: retry, accepted: false, never_sent: false });
            }
            let mut u = fal_status(&v);
            u.retry_after = retry;
            if matches!(u.status, JobStatus::Completed) || v.get("status").and_then(Value::as_str) == Some("COMPLETED") {
                // Ergebnis holen: HTTP-Fehler hier heißt Modell-Fehler (failed+Refund).
                let result_url = format!("{base}/{ep_id}/requests/{upstream_id}");
                match call_json(&crate::net::public::client(), route, Method::GET, &result_url, &auth_header(&key), None).await {
                    Ok((c2, rv, _)) if c2 < 400 => {
                        u.outputs = parse_payload_outputs(&rv);
                        if u.outputs.is_empty() {
                            u.status = JobStatus::Failed;
                            u.error = Some(error_text(&rv, "Anbieter lieferte keine Ergebnis-URL"));
                        }
                    }
                    Ok((_, rv, _)) => {
                        u.status = JobStatus::Failed;
                        u.error = Some(error_text(&rv, "Modell-Aufruf beim Anbieter fehlgeschlagen"));
                    }
                    Err(e) => {
                        u.status = JobStatus::Failed;
                        u.error = Some(e.message);
                    }
                }
            }
            Ok(u)
        })
    }

    fn cancel<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<(), DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::bad_request("Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            let url = format!("{}/{}/requests/{upstream_id}/cancel", base_of(route), endpoint_id_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::PUT, &url, &auth_header(&key), None).await?;
            if code < 300 {
                return Ok(());
            }
            Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Abbrechen fehlgeschlagen"), retry_after: retry, accepted: false, never_sent: false })
        })
    }

    fn parse_webhook(&self, route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        // Ed25519-Prüfung ist synchron unmöglich ohne Schlüssel-Cache – wir prüfen hier
        // Format + Zeitfenster und verifizieren die Signatur im async-Pfad über
        // `verify_fal_webhook_async` (Aufrufer in routes). Diese sync-Variante dient
        // Tests mit festen Schlüsseln über extra_headers.fal_jwks (JSON mit x-Feldern).
        let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
        let (rid, uid, ts, sig) = (h("x-fal-webhook-request-id"), h("x-fal-webhook-user-id"), h("x-fal-webhook-timestamp"), h("x-fal-webhook-signature"));
        let bad = || DriverError { status: 401, message: "Ungültige Webhook-Signatur".into(), retry_after: None, accepted: false, never_sent: false };
        if rid.is_empty() || uid.is_empty() || ts.is_empty() || sig.is_empty() {
            return Err(bad());
        }
        let ts_n: i64 = ts.parse().map_err(|_| bad())?;
        if (crate::db::now() as i64 - ts_n).abs() > 300 {
            return Err(bad());
        }
        let sigb = hex_decode(&sig).ok_or_else(bad)?;
        let msg = format!("{rid}\n{uid}\n{ts}\n{}", sha256_hex(raw_body));
        // Test-/Fallback-Schlüssel aus extra_headers (sonst async-JWKS im Routenpfad).
        let raw = route.str("extra_headers");
        let extra: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
        let mut keys: Vec<Vec<u8>> = Vec::new();
        if let Some(arr) = extra.get("fal_jwks").and_then(Value::as_array) {
            for k in arr {
                if let Some(x) = k.get("x").and_then(Value::as_str)
                    && let Some(b) = b64url_decode(x)
                {
                    keys.push(b);
                }
            }
        }
        if let Ok(g) = JWKS.lock()
            && let Some((_, ks)) = &*g
        {
            keys.extend(ks.clone());
        }
        let ok = keys.iter().any(|k| {
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, k).verify(msg.as_bytes(), &sigb).is_ok()
        });
        if !ok {
            return Err(bad());
        }
        webhook_payload(&rid, raw_body)
    }

    fn upload_input<'a>(&'a self, route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        Box::pin(async move {
            // Doku (fal-cdn + file-access-controls, per curl nachgeholt): 
            // 1) POST https://rest.fal.ai/storage/upload/initiate?storage_type=fal-cdn-v3
            //    {file_name, content_type} → {upload_url, file_url}
            // 2) PUT bytes an upload_url (presigned, ohne Key); 3) file_url als Eingabe.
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
            // REST-Host aus der Basis ableiten (queue.fal.run → rest.fal.ai, api.fal.ai bleibt für v1);
            // Uploads laufen über rest.fal.ai — bei unbekanntem Host die Basis verwenden.
            let rest = rest_base(route);
            let url = format!("{rest}/storage/upload/initiate?storage_type=fal-cdn-v3");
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
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&json!({"file_name": fname, "content_type": content_type}))).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Upload konnte nicht gestartet werden"), retry_after: retry, accepted: false, never_sent: false });
            }
            let up_url = v.get("upload_url").and_then(Value::as_str).unwrap_or("").to_string();
            let file_url = v.get("file_url").and_then(Value::as_str).unwrap_or("").to_string();
            if up_url.is_empty() || file_url.is_empty() {
                return Err(DriverError::unclear("Anbieter lieferte keine Upload-URL"));
            }
            let parsed = url::Url::parse(&up_url).map_err(|_| DriverError::bad_request("Ungültige Upload-URL vom Anbieter"))?;
            if crate::net::public::check_url(&parsed).is_err() {
                return Err(DriverError::upstream(502, "Upload-Ziel vom Anbieter ist nicht erlaubt"));
            }
            let resp = crate::net::public::client()
                .put(parsed.as_str())
                .timeout(std::time::Duration::from_secs(120))
                .header("Content-Type", content_type)
                .body(bytes.to_vec())
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => Ok(file_url),
                Ok(r) => Err(DriverError::upstream(r.status().as_u16().max(502), "Upload zum Anbieter fehlgeschlagen")),
                Err(e) if e.is_connect() => Err(DriverError::not_sent("Upload-Ziel nicht erreichbar")),
                Err(_) => Err(DriverError::unclear("Upload zum Anbieter unklar")),
            }
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            let plat = plat_base(route);
            let url = format!("{plat}/models?limit=100&expand=openapi-3.0");
            let mut hdrs = auth_header(&key);
            if key.is_empty() {
                hdrs.clear();
            }
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &hdrs, None).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Katalog konnte nicht geladen werden"), retry_after: retry, accepted: false, never_sent: false });
            }
            let mut out = Vec::new();
            if let Some(models) = v.get("models").and_then(Value::as_array) {
                for m in models {
                    let ep = m.get("endpoint_id").and_then(Value::as_str).unwrap_or("").trim().to_string();
                    if ep.is_empty() {
                        continue;
                    }
                    let meta = m.get("metadata").cloned().unwrap_or(Value::Null);
                    let cat = meta.get("category").and_then(Value::as_str).unwrap_or("");
                    let kind = kind_from_hint(&format!("{cat} {ep}")).unwrap_or(MediaKind::Image);
                    let mode = mode_from_hint(&format!("{cat} {ep}"));
                    let mut caps: Option<crate::ext::genmedia::caps::Caps> = None;
                    if let Some(schema) = m.pointer("/openapi/components/schemas/Input").or_else(|| m.pointer("/openapi/components/schemas/input")) {
                        caps = Some(caps_from_schema(kind, mode, &ep, schema));
                    } else if let Some(oa) = m.get("openapi").filter(|o| o.is_object()) {
                        // OpenAPI-Wurzel: RequestBody-Schema des POST-Pfads suchen.
                        if let Some(paths) = oa.get("paths").and_then(Value::as_object) {
                            for (pth, ops) in paths {
                                if let Some(s) = ops.pointer("/post/requestBody/content/application~1json/schema") {
                                    caps = Some(caps_from_schema(kind, mode, &ep, s));
                                    let _ = pth;
                                    break;
                                }
                            }
                        }
                    }
                    out.push(RemoteModel {
                        upstream_id: ep.clone(),
                        name: meta.get("display_name").and_then(Value::as_str).map(str::to_string),
                        description: meta.get("description").and_then(Value::as_str).map(str::to_string),
                        caps,
                        gen_price: None,
                    });
                }
            }
            // Preise je Endpunkt ergänzen (erste Seite reicht für den Import; Rest folgt beim Sync).
            if !out.is_empty() {
                let ids: Vec<String> = out.iter().take(50).map(|m| m.upstream_id.clone()).collect();
                let q: Vec<String> = ids.iter().map(|i| format!("endpoint_id={}", pct(i))).collect();
                let purl = format!("{plat}/models/pricing?{}", q.join("&"));
                if let Ok((c2, pv, _)) = call_json(&crate::net::public::client(), route, Method::GET, &purl, &auth_header(&key), None).await
                    && c2 < 400
                    && let Some(prices) = pv.get("prices").and_then(Value::as_array)
                {
                    for pr in prices {
                        let ep = pr.get("endpoint_id").and_then(Value::as_str).unwrap_or("");
                        let unit_price = pr.get("unit_price").and_then(Value::as_f64).filter(|x| *x > 0.0);
                        let unit = pr.get("unit").and_then(Value::as_str).unwrap_or("image");
                        if let Some(p) = unit_price
                            && let Some(m) = out.iter_mut().find(|m| m.upstream_id == ep)
                        {
                            let per = match unit {
                                "second" => "second",
                                _ => "request",
                            };
                            m.gen_price = Some(json!({"amount": p, "per": per}));
                        }
                    }
                }
            }
            out.sort_by(|a, b| a.upstream_id.cmp(&b.upstream_id));
            Ok(out)
        })
    }
}

fn endpoint_id_of(route: &Row) -> String {
    let from_mp = crate::media::pricing(route)
        .and_then(|m| m.get("gen_caps").and_then(|c| c.get("endpoint")).and_then(Value::as_str).map(str::to_string))
        .filter(|s| !s.is_empty());
    app_id(&from_mp.unwrap_or_else(|| route.str("upstream_model").to_string()))
}

/// App-ID für `/requests/…`: Status, Ergebnis und Abbruch liegen unter `owner/alias`, ohne den Unterpfad des Modells
/// (`fal-ai/flux/dev` → `fal-ai/flux`). Nur `workflows/…` und `comfy/…` haben ein Segment mehr.
fn app_id(endpoint: &str) -> String {
    let parts: Vec<&str> = endpoint.trim().trim_matches('/').split('/').collect();
    let n = if matches!(parts[0], "workflows" | "comfy") { 3 } else { 2 };
    parts[..parts.len().min(n)].join("/")
}

fn rest_base(route: &Row) -> String {
    let b = base_of(route);
    if b.contains("queue.fal.run") || b.contains("queue.falrun.com") || b.contains("api.fal.ai") {
        "https://rest.fal.ai".to_string()
    } else {
        b.trim_end_matches("/v1").to_string()
    }
}

fn plat_base(route: &Row) -> String {
    let b = base_of(route);
    // queue.fal.run → api.fal.ai/v1 ; api.fal.ai/v1 bleibt.
    if b.contains("queue.fal.run") || b.contains("queue.falrun.com") {
        "https://api.fal.ai/v1".to_string()
    } else if b.ends_with("/v1") {
        b
    } else {
        format!("{b}/v1")
    }
}

fn webhook_payload(_header_rid: &str, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
    let v: Value = serde_json::from_slice(raw_body).map_err(|_| DriverError::bad_request("Webhook-Body ist kein JSON"))?;
    let up_id = v.get("request_id").or_else(|| v.get("gateway_request_id")).and_then(Value::as_str).unwrap_or("").to_string();
    if !crate::oai_store::common::valid_upstream_id(&up_id) {
        return Err(DriverError::bad_request("Webhook ohne gültige Auftrags-ID"));
    }
    let st = v.get("status").and_then(Value::as_str).unwrap_or("");
    let mut u = StatusUpdate {
        status: if st.eq_ignore_ascii_case("OK") {
            JobStatus::Completed
        } else if st.eq_ignore_ascii_case("ERROR") {
            JobStatus::Failed
        } else {
            JobStatus::from_upstream(st).unwrap_or(JobStatus::InProgress)
        },
        error: v.get("error").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string),
        ..Default::default()
    };
    if u.status == JobStatus::Completed {
        if let Some(p) = v.get("payload").filter(|p| !p.is_null()) {
            u.outputs = parse_payload_outputs(p);
            if u.outputs.is_empty() {
                u.status = JobStatus::Failed;
                if u.error.is_none() {
                    u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
                }
            }
        } else {
            u.status = JobStatus::Failed;
            u.error = Some("Webhook ohne Nutzdaten".into());
        }
    }
    Ok(ParsedWebhook { event_id: up_id.clone(), upstream_id: up_id, update: u })
}

/// Async-Variante für den Routenpfad: JWKS laden (gecacht) und dann wie oben prüfen.
pub async fn verify_fal_webhook(route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
    // Erst Schlüssel laden (JWKS), dann die synchrone Prüfung nutzen.
    let _ = jwks_keys().await;
    FalDriver.parse_webhook(route, headers, raw_body)
}

#[cfg(test)]
mod tests {
    #[test]
    fn requests_use_the_app_without_subpath() {
        for (ep, want) in [
            ("fal-ai/flux/dev", "fal-ai/flux"),
            ("/fal-ai/kling-video/v2/master/image-to-video", "fal-ai/kling-video"),
            ("fal-ai/flux-tiny", "fal-ai/flux-tiny"),
            ("workflows/me/flow/run", "workflows/me/flow"),
        ] {
            assert_eq!(super::app_id(ep), want);
        }
    }
}
