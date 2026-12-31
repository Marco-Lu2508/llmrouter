//! Higgsfield-Treiber (`https://api.higgsfield.ai`, Doku: `higgsfield/`).
//!
//! - Auth: `Authorization: Key <id>:<secret>` (der gespeicherte Schlüssel enthält beides).
//! - Generierung: `POST {endpoint}` (Modellpfad, z. B. `/higgsfield-ai/soul/standard`),
//!   optional `Idempotency-Key`, `Hf-Expires-After: 86400`, Webhook per Query `hf_webhook`.
//! - Status: `GET /requests/{id}/status`; Abbrechen nur in `queued`: `POST /requests/{id}/cancel`.
//! - Schätzung: `POST /estimate{endpoint}` → `{"usd": "0.094"}`.
//! - Webhook: Standard-Webhooks-Signatur (`whsec_…` aus `extra_headers.webhook_secret`).
use axum::http::{HeaderMap, Method};
use serde_json::{Value, json};

use crate::db::Row;
use crate::ext::genmedia::caps::{MediaKind, caps_from_schema, kind_from_hint, mode_from_hint};
use crate::ext::genmedia::driver::*;

pub struct HiggsfieldDriver;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Key {key}"))]
}

fn endpoint_of(req: &GenRequest) -> String {
    if !req.caps.endpoint.trim().is_empty() {
        let e = req.caps.endpoint.trim();
        return if e.starts_with('/') { e.to_string() } else { format!("/{e}") };
    }
    req.upstream_model.trim().to_string()
}

fn pct(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

fn build_body(req: &GenRequest) -> Value {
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
    put_inputs(&mut b, req, |role| match role {
        "video" => "video_url",
        "audio" => "audio_url",
        "end_frame" => "end_image_url",
        "reference" => "image_urls",
        _ => "image_url",
    });
    Value::Object(b)
}

fn parse_outputs(v: &Value) -> Vec<OutputRef> {
    let mut out: Vec<OutputRef> = Vec::new();
    let push = |u: Option<String>, ct: Option<String>, out: &mut Vec<OutputRef>| {
        if let Some(u) = u.filter(|s| s.starts_with("http"))
            && !out.iter().any(|x| x.url == u)
        {
            out.push(OutputRef { url: u, content_type: ct, file_name: None });
        }
    };
    if let Some(imgs) = v.get("images").and_then(Value::as_array) {
        for i in imgs {
            push(i.get("url").and_then(Value::as_str).map(str::to_string), i.get("content_type").and_then(Value::as_str).map(str::to_string), &mut out);
        }
    }
    if let Some(vid) = v.get("video") {
        push(vid.get("url").and_then(Value::as_str).map(str::to_string), vid.get("content_type").and_then(Value::as_str).map(str::to_string), &mut out);
    }
    if let Some(aud) = v.get("audio") {
        push(aud.get("url").and_then(Value::as_str).map(str::to_string), aud.get("content_type").and_then(Value::as_str).map(str::to_string), &mut out);
    }
    if let Some(auds) = v.get("audios").and_then(Value::as_array) {
        for i in auds {
            push(i.get("url").and_then(Value::as_str).map(str::to_string), None, &mut out);
        }
    }
    for key in ["zip", "mov", "jsx", "fbx", "ply"] {
        if let Some(a) = v.get(key) {
            push(a.get("url").and_then(Value::as_str).map(str::to_string), None, &mut out);
        }
    }
    out
}

fn status_from(v: &Value) -> StatusUpdate {
    let st = v.get("status").and_then(Value::as_str).unwrap_or("queued");
    let mut u = StatusUpdate {
        status: match st {
            "nsfw" => JobStatus::Blocked,
            _ => JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued),
        },
        error: v.get("error").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string),
        expires_at: v
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.timestamp() as f64),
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
    u
}

impl GenDriver for HiggsfieldDriver {
    fn id(&self) -> &'static str {
        "higgsfield"
    }

    fn estimate<'a>(&'a self, route: &'a Row, req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return None;
            }
            let url = format!("{}/estimate{}", base_of(route), endpoint_of(req));
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            match call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&build_body(req))).await {
                Ok((code, v, _)) if code < 400 => v
                    .get("usd")
                    .and_then(|x| x.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| x.as_f64()))
                    .filter(|x| *x > 0.0),
                _ => None,
            }
        })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, idem_key: &'a str, webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let mut url = format!("{}{}", base_of(route), endpoint_of(req));
            if let Some(w) = webhook_url.filter(|s| !s.trim().is_empty()) {
                url.push_str(&format!("?hf_webhook={}", pct(w)));
            }
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            hdrs.push(("Idempotency-Key".into(), idem_key.to_string()));
            hdrs.push(("Hf-Expires-After".into(), "86400".into()));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&build_body(req))).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Anbieter lehnte die Anfrage ab"), retry_after: retry, accepted: false, never_sent: false });
            }
            let up_id = v.get("request_id").and_then(Value::as_str).unwrap_or("").to_string();
            if !crate::oai_store::common::valid_upstream_id(&up_id) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Job-ID"));
            }
            let st = v.get("status").and_then(Value::as_str).unwrap_or("queued");
            Ok(SubmitOutcome {
                upstream_id: up_id,
                status: JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued),
                retry_after: retry,
                expires_at: v.get("expires_after").and_then(Value::as_f64).map(|s| crate::db::now() + s),
            })
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            let url = format!("{}/requests/{upstream_id}/status", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Status-Abfrage fehlgeschlagen"), retry_after: retry, accepted: false, never_sent: false });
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
            let url = format!("{}/requests/{upstream_id}/cancel", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &auth_header(&key), None).await?;
            if code < 300 {
                return Ok(());
            }
            Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Abbrechen war nicht mehr möglich"), retry_after: retry, accepted: false, never_sent: false })
        })
    }

    fn parse_webhook(&self, route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        let (event_id, _) = verify_standard_webhook(&webhook_secret(route), headers, raw_body)?;
        let v: Value = serde_json::from_slice(raw_body).map_err(|_| DriverError::bad_request("Webhook-Body ist kein JSON"))?;
        let up_id = v.get("request_id").and_then(Value::as_str).unwrap_or("").to_string();
        if !crate::oai_store::common::valid_upstream_id(&up_id) {
            return Err(DriverError::bad_request("Webhook ohne gültige Auftrags-ID"));
        }
        let mut merged = v.clone();
        if let Some(p) = v.get("payload").filter(|p| p.is_object())
            && let Some(o) = merged.as_object_mut()
        {
            for (k, val) in p.as_object().cloned().unwrap_or_default() {
                o.insert(k, val);
            }
        }
        let mut u = status_from(&merged);
        if u.error.is_none() {
            u.error = v.get("error").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        }
        Ok(ParsedWebhook { event_id, upstream_id: up_id, update: u })
    }

    fn upload_input<'a>(&'a self, route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        Box::pin(async move {
            // Doku (docs_concepts_file_uploads.md): 1) POST /files/generate-upload-url
            // {content_type} → {public_url, upload_url, upload_headers}; 2) PUT bytes an
            // upload_url MIT upload_headers, OHNE API-credentials; 3) public_url als Eingabe.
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
            let url = format!("{}/files/generate-upload-url", base_of(route));
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&json!({"content_type": content_type}))).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Upload-URL konnte nicht erstellt werden"), retry_after: retry, accepted: false, never_sent: false });
            }
            let up_url = v.get("upload_url").and_then(Value::as_str).unwrap_or("").to_string();
            let pub_url = v.get("public_url").and_then(Value::as_str).unwrap_or("").to_string();
            if up_url.is_empty() || pub_url.is_empty() {
                return Err(DriverError::unclear("Anbieter lieferte keine Upload-URL"));
            }
            // PUT ohne Credentials (Doku: credentials nie an die presigned URL).
            let parsed = url::Url::parse(&up_url).map_err(|_| DriverError::bad_request("Ungültige Upload-URL vom Anbieter"))?;
            if crate::net::public::check_url(&parsed).is_err() {
                return Err(DriverError::upstream(502, "Upload-Ziel vom Anbieter ist nicht erlaubt"));
            }
            let mut put_hdrs: Vec<(String, String)> = vec![("Content-Type".into(), content_type.to_string())];
            if let Some(obj) = v.get("upload_headers").and_then(Value::as_object) {
                for (k, val) in obj {
                    if let Some(s) = val.as_str()
                        && !put_hdrs.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(k))
                    {
                        put_hdrs.push((k.clone(), s.to_string()));
                    }
                }
            }
            let resp = crate::net::public::client()
                .put(parsed.as_str())
                .timeout(std::time::Duration::from_secs(120))
                .body(bytes.to_vec())
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => Ok(pub_url),
                Ok(r) => Err(DriverError::upstream(r.status().as_u16().max(502), "Upload zum Anbieter fehlgeschlagen")),
                Err(e) if e.is_connect() => Err(DriverError::not_sent("Upload-Ziel nicht erreichbar")),
                Err(_) => Err(DriverError::unclear("Upload zum Anbieter unklar")),
            }
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            let url = format!("{}/openapi.json", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Katalog konnte nicht geladen werden"), retry_after: retry, accepted: false, never_sent: false });
            }
            let mut out = Vec::new();
            if let Some(paths) = v.get("paths").and_then(Value::as_object) {
                for (path, ops) in paths {
                    let Some(post) = ops.get("post") else { continue };
                    if path.contains("/requests") {
                        continue;
                    }
                    let Some(body_schema) = post.pointer("/requestBody/content/application~1json/schema").cloned() else { continue };
                    let kind = kind_from_hint(path).unwrap_or(MediaKind::Image);
                    let caps = caps_from_schema(kind, mode_from_hint(path), path, &body_schema);
                    out.push(RemoteModel {
                        upstream_id: path.trim_start_matches('/').to_string(),
                        name: Some(path.trim_start_matches('/').to_string()),
                        description: post.get("summary").and_then(Value::as_str).map(str::to_string),
                        caps: Some(caps),
                        gen_price: None,
                    });
                }
            }
            out.sort_by(|a, b| a.upstream_id.cmp(&b.upstream_id));
            Ok(out)
        })
    }
}
