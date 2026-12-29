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

fn gemini_finish_reason(r: &str) -> &'static str {
    match r {
        "length" => "MAX_TOKENS",
        "content_filter" => "SAFETY",
        "tool_calls" | "function_call" => "STOP",
        _ => "STOP",
    }
}

/// Konvertiert ein Gemini `generateContent`-Request in ein OpenAI-Chat-Payload.
/// Unterstützt Text, multimodale Inputs (`inlineData`, `fileData`), Tool-Calling
/// (`tools[].functionDeclarations`, `toolConfig`, `functionCall`, `functionResponse`)
/// und `generationConfig.thinkingConfig`.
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
        let parts = c.get("parts").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        let mut content_parts: Vec<Value> = Vec::new();
        let mut tool_calls: Vec<Value> = Vec::new();
        let mut tool_results: Vec<Value> = Vec::new();
        let mut has_non_text = false;
        for (idx, p) in parts.iter().enumerate() {
            if let Some(txt) = p.get("text").and_then(Value::as_str) {
                content_parts.push(json!({"type": "text", "text": txt}));
            } else if let Some(inl) = p.get("inlineData").or_else(|| p.get("inline_data")) {
                let mime = inl.get("mimeType").or_else(|| inl.get("mime_type")).and_then(Value::as_str).unwrap_or("application/octet-stream");
                let data = inl.get("data").and_then(Value::as_str).unwrap_or("");
                if !data.is_empty() {
                    has_non_text = true;
                    let uri = format!("data:{mime};base64,{data}");
                    if mime.starts_with("image/") {
                        content_parts.push(json!({"type": "image_url", "image_url": {"url": uri}}));
                    } else {
                        content_parts.push(json!({"type": "file", "file": {"file_data": uri}}));
                    }
                }
            } else if let Some(fd) = p.get("fileData").or_else(|| p.get("file_data")) {
                let mime = fd.get("mimeType").or_else(|| fd.get("mime_type")).and_then(Value::as_str).unwrap_or("application/octet-stream");
                let uri = fd.get("fileUri").or_else(|| fd.get("file_uri")).and_then(Value::as_str).unwrap_or("");
                if !uri.is_empty() {
                    has_non_text = true;
                    if mime.starts_with("image/") {
                        content_parts.push(json!({"type": "image_url", "image_url": {"url": uri}}));
                    } else {
                        content_parts.push(json!({"type": "file", "file": {"file_id": uri}}));
                    }
                }
            } else if let Some(fc) = p.get("functionCall").or_else(|| p.get("function_call")) {
                let name = fc.get("name").and_then(Value::as_str).unwrap_or("");
                let args = fc.get("args").cloned().unwrap_or(json!({}));
                let id = fc.get("id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("call_gem_{idx}"));
                tool_calls.push(json!({
                    "id": id,
                    "type": "function",
                    "function": {"name": name, "arguments": serde_json::to_string(&args).unwrap_or_else(|_| "{}".into())}
                }));
            } else if let Some(fr) = p.get("functionResponse").or_else(|| p.get("function_response")) {
                let id = fr.get("id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("call_gem_{idx}"));
                let resp_val = fr.get("response").cloned().unwrap_or(json!({}));
                tool_results.push(json!({
                    "role": "tool",
                    "tool_call_id": id,
                    "content": serde_json::to_string(&resp_val).unwrap_or_else(|_| "{}".into())
                }));
            }
        }
        if !tool_results.is_empty() {
            messages.extend(tool_results);
        }
        if !content_parts.is_empty() || !tool_calls.is_empty() {
            let content_val = if has_non_text {
                Value::Array(content_parts)
            } else {
                Value::String(content_parts.iter().filter_map(|x| x.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n"))
            };
            let mut msg = json!({"role": role, "content": content_val});
            if !tool_calls.is_empty() {
                msg["tool_calls"] = Value::Array(tool_calls);
            }
            messages.push(msg);
        }
    }
    let mut out = json!({
        "model": model,
        "messages": messages,
        "stream": stream,
    });
    if stream {
        out["stream_options"] = json!({"include_usage": true});
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        let mut oai_tools: Vec<Value> = Vec::new();
        for t in tools {
            if let Some(decls) = t.get("functionDeclarations").or_else(|| t.get("function_declarations")).and_then(Value::as_array) {
                for d in decls {
                    let name = d.get("name").and_then(Value::as_str).unwrap_or("");
                    if name.is_empty() {
                        continue;
                    }
                    let mut func = json!({"name": name});
                    if let Some(desc) = d.get("description").and_then(Value::as_str) {
                        func["description"] = json!(desc);
                    }
                    if let Some(params) = d.get("parameters") {
                        func["parameters"] = params.clone();
                    }
                    oai_tools.push(json!({"type": "function", "function": func}));
                }
            }
        }
        if !oai_tools.is_empty() {
            out["tools"] = Value::Array(oai_tools);
        }
    }
    if let Some(mode) = body
        .get("toolConfig")
        .or_else(|| body.get("tool_config"))
        .and_then(|t| t.get("functionCallingConfig").or_else(|| t.get("function_calling_config")))
        .and_then(|f| f.get("mode"))
        .and_then(Value::as_str)
    {
        out["tool_choice"] = match mode {
            "NONE" => json!("none"),
            "ANY" => json!("required"),
            _ => json!("auto"),
        };
    }
    if let Some(cfg) = body.get("generationConfig").or_else(|| body.get("generation_config")) {
        if let Some(t) = cfg.get("temperature").and_then(Value::as_f64) {
            out["temperature"] = json!(t);
        }
        if let Some(p) = cfg.get("topP").or_else(|| cfg.get("top_p")).and_then(Value::as_f64) {
            out["top_p"] = json!(p);
        }
        if let Some(m) = cfg.get("maxOutputTokens").or_else(|| cfg.get("max_output_tokens")).and_then(Value::as_i64) {
            out["max_tokens"] = json!(m);
        }
        if let Some(stops) = cfg.get("stopSequences").or_else(|| cfg.get("stop_sequences")).and_then(Value::as_array) {
            out["stop"] = Value::Array(stops.clone());
        }
        if let Some(tb) = cfg
            .get("thinkingConfig")
            .or_else(|| cfg.get("thinking_config"))
            .and_then(|t| t.get("thinkingBudget").or_else(|| t.get("thinking_budget")))
            .and_then(Value::as_i64)
        {
            out["reasoning_effort"] = if tb <= 0 {
                json!("none")
            } else if tb <= 2048 {
                json!("low")
            } else if tb <= 8192 {
                json!("medium")
            } else {
                json!("high")
            };
        }
    }
    Ok(out)
}

/// Konvertiert eine OpenAI-Chat-Antwort zurück in das native Gemini-Antwortformat.
pub fn openai_to_gemini(v: &Value) -> Value {
    let choice = v.get("choices").and_then(Value::as_array).and_then(|a| a.first());
    let msg = choice.and_then(|c| c.get("message"));
    let mut parts: Vec<Value> = Vec::new();
    if let Some(rt) = msg.and_then(|m| m.get("reasoning_content").or_else(|| m.get("reasoning"))).and_then(Value::as_str).filter(|s| !s.is_empty()) {
        parts.push(json!({"text": rt, "thought": true}));
    }
    if let Some(text) = msg.and_then(|m| m.get("content")).and_then(Value::as_str).filter(|s| !s.is_empty()) {
        parts.push(json!({"text": text}));
    }
    if let Some(tcs) = msg.and_then(|m| m.get("tool_calls")).and_then(Value::as_array) {
        for tc in tcs {
            if let Some(f) = tc.get("function") {
                let name = f.get("name").and_then(Value::as_str).unwrap_or("");
                let args: Value = f.get("arguments").and_then(Value::as_str).and_then(|s| serde_json::from_str(s).ok()).unwrap_or(json!({}));
                let mut fc = json!({"name": name, "args": args});
                if let Some(id) = tc.get("id").and_then(Value::as_str) {
                    fc["id"] = json!(id);
                }
                parts.push(json!({"functionCall": fc}));
            }
        }
    }
    if parts.is_empty() {
        parts.push(json!({"text": ""}));
    }
    let fr = choice.and_then(|c| c.get("finish_reason")).and_then(Value::as_str).unwrap_or("stop");
    let pt = v.get("usage").and_then(|u| u.get("prompt_tokens")).and_then(Value::as_i64).unwrap_or(0);
    let ct = v.get("usage").and_then(|u| u.get("completion_tokens")).and_then(Value::as_i64).unwrap_or(0);
    let tt = v.pointer("/usage/completion_tokens_details/reasoning_tokens").and_then(Value::as_i64).unwrap_or(0);
    let mut um = json!({
        "promptTokenCount": pt,
        "candidatesTokenCount": ct,
        "totalTokenCount": pt + ct,
    });
    if tt > 0 {
        um["thoughtsTokenCount"] = json!(tt);
    }
    json!({
        "candidates": [{
            "content": {"role": "model", "parts": parts},
            "finishReason": gemini_finish_reason(fr),
            "index": 0,
        }],
        "usageMetadata": um,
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
                                    let mut parts_out: Vec<Value> = Vec::new();
                                    if let Some(rt) = v.pointer("/choices/0/delta/reasoning_content").or_else(|| v.pointer("/choices/0/delta/reasoning")).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                        parts_out.push(json!({"text": rt, "thought": true}));
                                    }
                                    if let Some(txt) = v.pointer("/choices/0/delta/content").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                        parts_out.push(json!({"text": txt}));
                                    }
                                    let fr_opt = v.pointer("/choices/0/finish_reason").and_then(Value::as_str);
                                    let usage_opt = v.get("usage");
                                    if !parts_out.is_empty() || fr_opt.is_some() || usage_opt.is_some() {
                                        let mut cand = json!({"content": {"role": "model", "parts": parts_out}, "index": 0});
                                        if let Some(fr) = fr_opt {
                                            cand["finishReason"] = json!(gemini_finish_reason(fr));
                                        }
                                        let mut gem = json!({"candidates": [cand]});
                                        if let Some(u) = usage_opt {
                                            let pt = u.get("prompt_tokens").and_then(Value::as_i64).unwrap_or(0);
                                            let ct = u.get("completion_tokens").and_then(Value::as_i64).unwrap_or(0);
                                            gem["usageMetadata"] = json!({
                                                "promptTokenCount": pt,
                                                "candidatesTokenCount": ct,
                                                "totalTokenCount": pt + ct,
                                            });
                                        }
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
