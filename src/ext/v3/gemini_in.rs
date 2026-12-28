//! Native Google Gemini API als eigener Eingang (`/v1beta/models/{model_action}`).
//!
//! Übersetzt Gemini `generateContent` / `streamGenerateContent` auf die echte
//! `proxy::handle`-Pipeline (Gate, Guardrails, Geo-Duties, ZDR, Billing, Receipts)
//! und die Antwort zurück ins native Gemini-JSON-Format.
//! API-Key ausschließlich über `x-goog-api-key` oder `Authorization: Bearer` (kein Query-Key-Leak!).

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::proxy::handle::{authenticate_use, handle};
use crate::proxy::util::{Rq, Rsp};
use crate::state::AppState;

/// Konvertiert ein Gemini `generateContent`-Request in ein OpenAI-Chat-Payload.
pub fn gemini_to_openai(model: &str, body: &Value, stream: bool) -> Result<Value, String> {
    let contents = body.get("contents").and_then(Value::as_array).ok_or("Feld 'contents' fehlt")?;
    let mut messages = Vec::new();
    if let Some(sys) = body
        .get("systemInstruction")
        .or_else(|| body.get("system_instruction"))
        .and_then(|s| s.get("parts"))
        .and_then(Value::as_array)
    {
        let txt: String = sys.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n");
        if !txt.is_empty() {
            messages.push(json!({"role": "system", "content": txt}));
        }
    }
    for c in contents {
        let role = match c.get("role").and_then(Value::as_str).unwrap_or("user") {
            "model" => "assistant",
            other => other,
        };
        let txt: String = c
            .get("parts")
            .and_then(Value::as_array)
            .map(|ps| ps.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();
        messages.push(json!({"role": role, "content": txt}));
    }
    let mut out = json!({
        "model": model,
        "messages": messages,
        "stream": stream,
    });
    if let Some(cfg) = body.get("generationConfig") {
        if let Some(t) = cfg.get("temperature").and_then(Value::as_f64) {
            out["temperature"] = json!(t);
        }
        if let Some(m) = cfg.get("maxOutputTokens").and_then(Value::as_i64) {
            out["max_tokens"] = json!(m);
        }
    }
    Ok(out)
}

/// Konvertiert eine OpenAI-Chat-Antwort zurück in das native Gemini-Antwortformat.
pub fn openai_to_gemini(v: &Value) -> Value {
    let text = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let pt = v.get("usage").and_then(|u| u.get("prompt_tokens")).and_then(Value::as_i64).unwrap_or(0);
    let ct = v.get("usage").and_then(|u| u.get("completion_tokens")).and_then(Value::as_i64).unwrap_or(0);
    json!({
        "candidates": [{
            "content": {"role": "model", "parts": [{"text": text}]},
            "finishReason": "STOP",
            "index": 0,
        }],
        "usageMetadata": {
            "promptTokenCount": pt,
            "candidatesTokenCount": ct,
            "totalTokenCount": pt + ct,
        },
        "modelVersion": v.get("model").and_then(Value::as_str).unwrap_or(""),
    })
}

/// POST /v1beta/models/{model_action} (z. B. `gemini-2.5-pro:generateContent`).
pub async fn handle_gemini(State(st): State<AppState>, Path(model_action): Path<String>, req: Request) -> Response {
    let Some((model, action)) = model_action.rsplit_once(':') else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Aktion fehlt (erwartet :generateContent oder :streamGenerateContent)"}}))).into_response();
    };
    let stream = match action {
        "generateContent" => false,
        "streamGenerateContent" => true,
        _ => return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": format!("Unbekannte Gemini-Aktion: {action}")}}))).into_response(),
    };
    let (mut parts, body) = req.into_parts();
    // x-goog-api-key auf Authorization: Bearer mappen, falls Bearer noch nicht gesetzt.
    if !parts.headers.contains_key("authorization")
        && let Some(gk) = parts.headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty())
        && let Ok(hv) = HeaderValue::from_str(&format!("Bearer {gk}"))
    {
        parts.headers.insert("authorization", hv);
    }
    // Authentifizieren BEVOR wir bis zu 16 MB Body in den RAM lesen — Auth weiterreichen (keine Doppelabbuchung!).
    let rq = Rq::from_parts(&parts);
    let auth_pair = match authenticate_use(&rq, "openai", crate::core::gate::Use::Infer, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let raw = match axum::body::to_bytes(body, 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let gem_body: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };
    let oai_body = match gemini_to_openai(model, &gem_body, stream) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": msg}}))).into_response(),
    };
    let rq = Rq::from_parts(&parts);
    let rsp = handle(&st, &rq, "openai", "chat", Some(auth_pair), Some(oai_body), None, Some("gemini")).await;
    if stream {
        // Echte Gemini-SSE-Übersetzung (OpenAI data: {...} -> Gemini candidates[0].content.parts[0].text)
        return match rsp {
            Rsp::Stream(resp) if resp.status().is_success() => {
                use futures::StreamExt;
                let upstream_body = resp.into_body();
                let s = async_stream::stream! {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut ds = upstream_body.into_data_stream();
                    while let Some(Ok(chunk)) = ds.next().await {
                        buf.extend_from_slice(&chunk);
                        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                            let raw_line: Vec<u8> = buf.drain(..=pos).collect();
                            let lt = raw_line.strip_suffix(b"\n").unwrap_or(&raw_line);
                            let lt = lt.strip_suffix(b"\r").unwrap_or(lt);
                            let line = String::from_utf8_lossy(lt).into_owned();
                            if let Some(data) = line.strip_prefix("data:") {
                                let d = data.trim();
                                if d == "[DONE]" {
                                    continue;
                                }
                                if let Ok(v) = serde_json::from_str::<Value>(d) {
                                    if v.get("error").is_some() {
                                        yield Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(format!("data: {v}\n\n")));
                                        break;
                                    }
                                    if let Some(txt) = v.pointer("/choices/0/delta/content").and_then(Value::as_str) {
                                        let gem = json!({"candidates": [{"content": {"role": "model", "parts": [{"text": txt}]}}]});
                                        yield Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(format!("data: {gem}\n\n")));
                                    }
                                }
                            }
                        }
                    }
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .header("cache-control", "no-cache")
                    .body(axum::body::Body::from_stream(s))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
            other => other.into_response(),
        };
    }
    match rsp {
        Rsp::Json(rep) => {
            if rep.status >= 400 {
                return Rsp::Json(rep).into_response();
            }
            let gem = openai_to_gemini(&rep.body);
            let mut h = HeaderMap::new();
            h.insert("content-type", HeaderValue::from_static("application/json"));
            (StatusCode::from_u16(rep.status).unwrap_or(StatusCode::OK), h, Json(gem)).into_response()
        }
        other => other.into_response(),
    }
}
