//! Replicate-Treiber (Predictions-API `https://api.replicate.com/v1`, Doku: `replicate/`).
//!
//! - Auth: `Authorization: Bearer <token>`.
//! - Offizielle Modelle: `POST /models/{owner}/{name}/predictions` mit
//!   `{input, webhook, webhook_events_filter}` (kein `version` nötig).
//! - Community-Modelle: `POST /v1/predictions` mit `{version, input, …}` – die Version
//!   muss der Admin in `upstream_model` als `owner/name:version_id` hinterlegen
//!   (läuft dann über die generische Predictions-Route).
//! - Status: `GET /v1/predictions/{id}` (starting/processing/succeeded/failed/canceled/aborted).
//! - Cancel: `POST /v1/predictions/{id}/cancel` (läuft weiter, Zahlung nach Laufzeit).
//! - Abrechnung nach Doku: `metrics.predict_time` (Sekunden) × Hardware-Preis; die
//!   Preisregel steht in `media_pricing.gen_price` (`per: predict_second`).
//! - Webhook: Standard-Webhooks-Signatur, Secret per `GET /v1/webhooks/default/secret`
//!   (wird beim Absenden nicht gebraucht; der Admin hinterlegt `whsec_…` in extra_headers).
use axum::http::{HeaderMap, Method};
use serde_json::{Value, json};

use crate::db::{Row, RowExt};
use crate::ext::genmedia::caps::{MediaKind, caps_from_schema, kind_from_hint, mode_from_hint};
use crate::ext::genmedia::driver::*;

pub struct ReplicateDriver;

fn auth_header(key: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {key}"))]
}

/// (owner, name, version?) aus `upstream_model` (`owner/name`, `owner/name:version`).
fn split_model(up: &str) -> (String, String, Option<String>) {
    let up = up.trim().trim_matches('/');
    let (main, ver) = match up.split_once(':') {
        Some((a, b)) if !a.contains('/') || b.len() >= 32 => (a.to_string(), Some(b.to_string())),
        _ => (up.to_string(), None),
    };
    match main.split_once('/') {
        Some((o, n)) => (o.to_string(), n.to_string(), ver),
        None => (String::new(), main, ver),
    }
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
    // Replicate nimmt URLs oder data: URLs.
    put_inputs(&mut b, req, |role| if role == "start_frame" { "image" } else { role });
    Value::Object(b)
}

fn parse_prediction(v: &Value) -> StatusUpdate {
    let st = v.get("status").and_then(Value::as_str).unwrap_or("starting");
    let mut u = StatusUpdate {
        status: JobStatus::from_upstream(st).unwrap_or(JobStatus::Queued),
        error: v.get("error").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string),
        units: v
            .pointer("/metrics/predict_time")
            .and_then(Value::as_f64)
            .or_else(|| v.pointer("/metrics/total_time").and_then(Value::as_f64)),
        ..Default::default()
    };
    if u.status == JobStatus::Completed {
        u.outputs = collect_output_urls(&v["output"].clone());
        // Replicate-Ausgaben sind oft reine URL-Strings/Listen – collect deckt beides ab.
        if u.outputs.is_empty() {
            u.status = JobStatus::Failed;
            if u.error.is_none() {
                u.error = Some("Anbieter lieferte keine Ergebnis-URL".into());
            }
        }
    }
    u
}

impl GenDriver for ReplicateDriver {
    fn id(&self) -> &'static str {
        "replicate"
    }

    fn estimate<'a>(&'a self, _route: &'a Row, _req: &'a GenRequest) -> Fut<'a, Option<f64>> {
        // Replicate hat keine Preis-Schätz-API (Abrechnung nach Laufzeit/Hardware) –
        // die Preisregel der Route gilt (predict_second mit Obergrenze).
        Box::pin(async move { None })
    }

    fn submit<'a>(&'a self, route: &'a Row, req: &'a GenRequest, _idem_key: &'a str, webhook_url: Option<&'a str>) -> Fut<'a, Result<SubmitOutcome, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            if key.is_empty() {
                return Err(DriverError::upstream(503, "Kein Anbieter-Schlüssel hinterlegt"));
            }
            let (owner, name, version) = split_model(&req.upstream_model);
            let official = !owner.is_empty() && version.is_none();
            let mut body = serde_json::Map::new();
            body.insert("input".to_string(), build_input(req));
            if let Some(w) = webhook_url.filter(|s| !s.trim().is_empty()) {
                body.insert("webhook".to_string(), json!(w));
                body.insert("webhook_events_filter".to_string(), json!(["start", "completed"]));
            }
            let url = if official {
                format!("{}/models/{owner}/{name}/predictions", base_of(route))
            } else {
                // Community-Modell: Version als `owner/name:version_id` oder nur ID.
                let ver = version.clone().unwrap_or_default();
                let vstr = if ver.is_empty() {
                    req.upstream_model.trim().to_string()
                } else if owner.is_empty() {
                    ver
                } else {
                    format!("{owner}/{name}:{ver}")
                };
                body.insert("version".to_string(), json!(vstr));
                format!("{}/predictions", base_of(route))
            };
            let mut hdrs = auth_header(&key);
            hdrs.push(("Content-Type".into(), "application/json".into()));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &hdrs, Some(&Value::Object(body))).await?;
            if code >= 400 {
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Anbieter lehnte die Anfrage ab"), retry_after: retry, accepted: false, never_sent: false });
            }
            let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if !crate::oai_store::common::valid_upstream_id(&up_id) {
                return Err(DriverError::unclear("Anbieter lieferte keine gültige Job-ID"));
            }
            let mut out = SubmitOutcome {
                upstream_id: up_id,
                status: JobStatus::from_upstream(v.get("status").and_then(Value::as_str).unwrap_or("starting")).unwrap_or(JobStatus::Queued),
                retry_after: retry,
                expires_at: None,
            };
            // Sync-Antwort (Prefer: wait wird von uns nicht gesetzt) kann schon fertig sein.
            if out.status == JobStatus::Completed {
                let _ = &mut out;
            }
            Ok(out)
        })
    }

    fn status<'a>(&'a self, route: &'a Row, upstream_id: &'a str) -> Fut<'a, Result<StatusUpdate, DriverError>> {
        Box::pin(async move {
            if !crate::oai_store::common::valid_upstream_id(upstream_id) {
                return Err(DriverError::upstream(502, "Ungültige Upstream-ID"));
            }
            let key = route_api_key(route).await;
            let url = format!("{}/predictions/{upstream_id}", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await?;
            if code >= 400 {
                if code == 404 {
                    return Ok(StatusUpdate { status: JobStatus::Expired, error: Some("Auftrag beim Anbieter nicht mehr vorhanden".into()), retry_after: retry, ..Default::default() });
                }
                return Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Status-Abfrage fehlgeschlagen"), retry_after: retry, accepted: false, never_sent: false });
            }
            let mut u = parse_prediction(&v);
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
            let url = format!("{}/predictions/{upstream_id}/cancel", base_of(route));
            let (code, v, retry) = call_json(&crate::net::public::client(), route, Method::POST, &url, &auth_header(&key), None).await?;
            if code < 300 {
                return Ok(());
            }
            Err(DriverError { status: if (400..500).contains(&code) { code } else { 502 }, message: error_text(&v, "Abbrechen fehlgeschlagen"), retry_after: retry, accepted: false, never_sent: false })
        })
    }

    fn parse_webhook(&self, route: &Row, headers: &HeaderMap, raw_body: &[u8]) -> Result<ParsedWebhook, DriverError> {
        let (event_id, _) = verify_standard_webhook(&webhook_secret(route), headers, raw_body)?;
        let v: Value = serde_json::from_slice(raw_body).map_err(|_| DriverError::bad_request("Webhook-Body ist kein JSON"))?;
        let up_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        if !crate::oai_store::common::valid_upstream_id(&up_id) {
            return Err(DriverError::bad_request("Webhook ohne gültige Auftrags-ID"));
        }
        Ok(ParsedWebhook { event_id, upstream_id: up_id, update: parse_prediction(&v) })
    }

    fn upload_input<'a>(&'a self, _route: &'a Row, bytes: &'a [u8], content_type: &'a str) -> Fut<'a, Result<String, DriverError>> {
        Box::pin(async move {
            // Doku (docs_topics_predictions_input_files.md): data-URI wird nur für
            // Dateien < 1 MB empfohlen; größere Dateien müssen als gehostete URL kommen.
            if bytes.is_empty() {
                return Err(DriverError::bad_request("Leere Eingabedatei"));
            }
            small_data_uri(bytes, content_type).await
        })
    }

    fn models<'a>(&'a self, route: &'a Row) -> Fut<'a, Result<Vec<RemoteModel>, DriverError>> {
        Box::pin(async move {
            let key = route_api_key(route).await;
            // Katalog: öffentliche Modelle paginiert; zusätzlich das in der Route
            // hinterlegte Modell mit voller Schema-Ableitung (latest_version).
            let mut out: Vec<RemoteModel> = Vec::new();
            let (owner, name, _) = split_model(route.str("upstream_model"));
            if !owner.is_empty() && !name.is_empty() {
                let url = format!("{}/models/{owner}/{name}", base_of(route));
                if let Ok((code, v, _)) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await
                    && code < 400
                {
                    out.push(self_model(&v, &format!("{owner}/{name}")));
                }
            }
            // Suche/list: GET /v1/models (öffentlich, cursor-Paginierung). Nur Titel
            // grob übernehmen – Fähigkeiten erst beim Einzel-Import (Admin) schärfen.
            let mut cursor: Option<String> = None;
            for _page in 0..3 {
                let mut url = format!("{}/models?limit=50", base_of(route));
                if let Some(c) = &cursor {
                    url.push_str(&format!("&cursor={c}"));
                }
                let Ok((code, v, _)) = call_json(&crate::net::public::client(), route, Method::GET, &url, &auth_header(&key), None).await else { break };
                if code >= 400 {
                    break;
                }
                if let Some(results) = v.get("results").and_then(Value::as_array) {
                    for m in results {
                        let o = m.get("owner").and_then(Value::as_str).unwrap_or("");
                        let n = m.get("name").and_then(Value::as_str).unwrap_or("");
                        if o.is_empty() || n.is_empty() {
                            continue;
                        }
                        let up = format!("{o}/{n}");
                        if out.iter().any(|x| x.upstream_id == up) {
                            continue;
                        }
                        out.push(RemoteModel {
                            upstream_id: up,
                            name: Some(n.to_string()),
                            description: m.get("description").and_then(Value::as_str).map(str::to_string),
                            caps: None,
                            gen_price: None,
                        });
                    }
                }
                cursor = v.get("next").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
                if cursor.is_none() {
                    break;
                }
            }
            Ok(out)
        })
    }
}

fn self_model(v: &Value, up: &str) -> RemoteModel {
    let desc = v.get("description").and_then(Value::as_str).map(str::to_string);
    let name = v.get("name").and_then(Value::as_str).map(str::to_string);
    let schema = v.pointer("/latest_version/openapi_schema/components/schemas/Input").cloned();
    let caps = schema.as_ref().map(|s| {
        let hint = format!("{} {}", v.get("name").and_then(Value::as_str).unwrap_or(""), up);
        let kind = kind_from_hint(&hint).unwrap_or(MediaKind::Image);
        caps_from_schema(kind, mode_from_hint(&hint), up, s)
    });
    RemoteModel { upstream_id: up.to_string(), name, description: desc, caps, gen_price: None }
}
