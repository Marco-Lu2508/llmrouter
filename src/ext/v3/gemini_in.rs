//! Native Google Gemini API als eigener Eingang (`/v1beta/models/{model_action}`).
//!
//! Übersetzt Gemini `generateContent` / `streamGenerateContent` auf die echte
//! `proxy::handle`-Pipeline (Gate, Guardrails, Geo-Duties, ZDR, Billing, Receipts)
//! und die Antwort zurück ins native Gemini-JSON-Format.
//! API-Key ausschließlich über `x-goog-api-key` oder `Authorization: Bearer` (kein Query-Key-Leak!).

use std::collections::BTreeMap;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::proxy::handle::{authenticate_any, handle};
use crate::proxy::stages::SseLines;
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
    // Gemini-Clients schicken bei Funktionsaufrufen meist keine IDs. Offene Aufrufe (Name, ID) merken, damit die Antwort
    // aus dem nächsten Turn denselben bekommt.
    let mut open_calls: Vec<(String, String)> = Vec::new();
    let mut n_calls = 0usize;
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
        for p in parts {
            if p.get("thought").and_then(Value::as_bool) == Some(true) {
                continue; // Gedanken einer früheren Antwort sind kein Gesprächsinhalt
            }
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
                let id = fc.get("id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("call_gem_{n_calls}"));
                n_calls += 1;
                open_calls.push((name.to_string(), id.clone()));
                tool_calls.push(json!({
                    "id": id,
                    "type": "function",
                    "function": {"name": name, "arguments": serde_json::to_string(&args).unwrap_or_else(|_| "{}".into())}
                }));
            } else if let Some(fr) = p.get("functionResponse").or_else(|| p.get("function_response")) {
                let name = fr.get("name").and_then(Value::as_str).unwrap_or("");
                let given = fr.get("id").and_then(Value::as_str);
                let pos = match given {
                    Some(id) => open_calls.iter().position(|(_, i)| i == id),
                    None => open_calls.iter().position(|(n, _)| n == name).or((!open_calls.is_empty()).then_some(0)),
                };
                let known = pos.map(|i| open_calls.remove(i).1);
                let id = given.map(str::to_string).or(known).unwrap_or_else(|| format!("call_gem_{n_calls}"));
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

fn function_call(id: &str, name: &str, args: &str) -> Value {
    let mut fc = json!({"name": name, "args": serde_json::from_str::<Value>(args).unwrap_or(json!({}))});
    if !id.is_empty() {
        fc["id"] = json!(id);
    }
    json!({"functionCall": fc})
}

fn usage_metadata(u: &Value) -> Value {
    let n = |p: &str| u.pointer(p).and_then(Value::as_i64).unwrap_or(0);
    let (pt, ct, tt) = (n("/prompt_tokens"), n("/completion_tokens"), n("/completion_tokens_details/reasoning_tokens"));
    let mut um = json!({"promptTokenCount": pt, "candidatesTokenCount": ct, "totalTokenCount": pt + ct});
    if tt > 0 {
        um["thoughtsTokenCount"] = json!(tt);
    }
    um
}

/// Übersetzt einen OpenAI-SSE-Strom Zeile für Zeile in Gemini-Events.
#[derive(Default)]
struct GeminiStream {
    lines: SseLines,
    /// Tool-Aufrufe kommen in Bruchstücken, Gemini kennt nur ganze: sammeln bis zum `finish_reason` (Index → ID, Name, Argumente).
    calls: BTreeMap<i64, (String, String, String)>,
    /// Nach einem Fehler kommt nichts mehr.
    failed: bool,
}

impl GeminiStream {
    fn push(&mut self, bytes: &[u8]) -> String {
        match self.lines.push(bytes) {
            Ok(lines) => lines.iter().map(|l| self.line(l)).collect(),
            Err(why) => self.fail(json!({"error": {"code": 502, "message": why, "status": "INTERNAL"}})),
        }
    }

    /// Ende des Stroms: letzte Zeile ohne Umbruch und Aufrufe, zu denen kein `finish_reason` kam.
    fn finish(&mut self) -> String {
        let mut out = self.lines.rest().map(|l| self.line(&l)).unwrap_or_default();
        let parts = self.take_calls();
        if !self.failed && !parts.is_empty() {
            out.push_str(&event(&json!({"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}]})));
        }
        out
    }

    fn fail(&mut self, error: Value) -> String {
        self.failed = true;
        event(&error)
    }

    fn take_calls(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.calls).into_values().map(|(id, name, args)| function_call(&id, &name, &args)).collect()
    }

    fn line(&mut self, line: &str) -> String {
        let Some(v) = line.strip_prefix("data:").and_then(|d| serde_json::from_str::<Value>(d.trim()).ok()).filter(|_| !self.failed) else {
            return String::new();
        };
        if v.get("error").is_some() {
            return self.fail(v);
        }
        let mut parts: Vec<Value> = Vec::new();
        let delta = v.pointer("/choices/0/delta").unwrap_or(&Value::Null);
        let text = |k: &str| delta.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
        if let Some(t) = text("reasoning_content").or_else(|| text("reasoning")) {
            parts.push(json!({"text": t, "thought": true}));
        }
        if let Some(t) = text("content") {
            parts.push(json!({"text": t}));
        }
        for (i, tc) in delta.get("tool_calls").and_then(Value::as_array).into_iter().flatten().enumerate() {
            let call = self.calls.entry(tc.get("index").and_then(Value::as_i64).unwrap_or(i as i64)).or_default();
            let s = |p: &str| tc.pointer(p).and_then(Value::as_str).unwrap_or("");
            if call.0.is_empty() {
                call.0 = s("/id").to_string();
            }
            if call.1.is_empty() {
                call.1 = s("/function/name").to_string();
            }
            call.2.push_str(s("/function/arguments"));
        }
        let finish = v.pointer("/choices/0/finish_reason").and_then(Value::as_str);
        if finish.is_some() {
            parts.extend(self.take_calls());
        }
        let usage = v.get("usage").filter(|u| u.is_object());
        if parts.is_empty() && finish.is_none() && usage.is_none() {
            return String::new();
        }
        let mut cand = json!({"content": {"role": "model", "parts": parts}, "index": 0});
        if let Some(fr) = finish {
            cand["finishReason"] = json!(gemini_finish_reason(fr));
        }
        let mut gem = json!({"candidates": [cand]});
        if let Some(u) = usage {
            gem["usageMetadata"] = usage_metadata(u);
        }
        if let Some(m) = v.get("model").and_then(Value::as_str) {
            gem["modelVersion"] = json!(m);
        }
        event(&gem)
    }
}

fn event(v: &Value) -> String {
    format!("data: {v}\n\n")
}

/// Router-Header (`x-generation-id`, `x-llmrouter-*`, `x-lr-*` …) in die übersetzte Antwort übernehmen.
fn x_headers<'a>(from: impl Iterator<Item = (&'a str, &'a str)>) -> HeaderMap {
    from.filter(|(k, _)| k.to_ascii_lowercase().starts_with("x-"))
        .filter_map(|(k, v)| Some((HeaderName::from_bytes(k.as_bytes()).ok()?, HeaderValue::from_str(v).ok()?)))
        .collect()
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
                let args = f.get("arguments").and_then(Value::as_str).unwrap_or("");
                parts.push(function_call(tc.get("id").and_then(Value::as_str).unwrap_or(""), name, args));
            }
        }
    }
    if parts.is_empty() {
        parts.push(json!({"text": ""}));
    }
    let fr = choice.and_then(|c| c.get("finish_reason")).and_then(Value::as_str).unwrap_or("stop");
    json!({
        "candidates": [{
            "content": {"role": "model", "parts": parts},
            "finishReason": gemini_finish_reason(fr),
            "index": 0,
        }],
        "usageMetadata": usage_metadata(v.get("usage").unwrap_or(&Value::Null)),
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
    let auth_pair = match authenticate_any(&rq, "openai").await {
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
    let rsp = handle(&st, &rq, "openai", "chat", Some(auth_pair), Some(oai_body), None, Some("gemini")).await;
    match rsp {
        Rsp::Stream(resp) if stream && resp.status().is_success() => {
            let (head, body) = resp.into_parts();
            let mut out = Response::new(Body::from_stream(translate(body)));
            *out.headers_mut() = x_headers(head.headers.iter().filter_map(|(k, v)| Some((k.as_str(), v.to_str().ok()?))));
            out.headers_mut().insert("content-type", HeaderValue::from_static("text/event-stream"));
            out.headers_mut().insert("cache-control", HeaderValue::from_static("no-cache"));
            out
        }
        Rsp::Json(rep) if rep.status < 400 => {
            let gem = openai_to_gemini(&rep.body);
            let h = x_headers(rep.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            let status = StatusCode::from_u16(rep.status).unwrap_or(StatusCode::OK);
            if stream {
                return (status, h, [("content-type", "text/event-stream")], event(&gem)).into_response();
            }
            (status, h, Json(gem)).into_response()
        }
        other => other.into_response(),
    }
}

fn translate(body: Body) -> impl futures::Stream<Item = Result<Bytes, std::convert::Infallible>> {
    use futures::StreamExt;
    async_stream::stream! {
        let mut gem = GeminiStream::default();
        let mut chunks = body.into_data_stream();
        while let Some(chunk) = chunks.next().await {
            let out = match chunk {
                Ok(b) => gem.push(&b),
                Err(_) => gem.fail(json!({"error": {"code": 502, "message": "upstream stream interrupted", "status": "UNAVAILABLE"}})),
            };
            if !out.is_empty() {
                yield Ok(Bytes::from(out));
            }
            if gem.failed {
                return;
            }
        }
        let out = gem.finish();
        if !out.is_empty() {
            yield Ok(Bytes::from(out));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(s: &str) -> Vec<Value> {
        s.split("\n\n").filter_map(|e| serde_json::from_str(e.strip_prefix("data: ")?).ok()).collect()
    }

    #[test]
    fn stream_collects_tool_calls_and_keeps_the_last_line() {
        let mut g = GeminiStream::default();
        let mut out = String::new();
        for d in [
            json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "wetter", "arguments": "{\"ort\":"}}]}}]}),
            json!({"choices": [{"delta": {"tool_calls": [{"index": 1, "id": "c2", "function": {"name": "zeit", "arguments": ""}}, {"index": 0, "function": {"arguments": "\"Köln\"}"}}]}}]}),
        ] {
            out.push_str(&g.push(event(&d).as_bytes()));
        }
        assert!(out.is_empty(), "Bruchstücke nie einzeln ausgeben");
        // letzte Zeile ohne Umbruch
        let last = json!({"model": "m", "choices": [{"delta": {}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 3, "completion_tokens": 4}});
        out.push_str(&g.push(format!("data: {last}").as_bytes()));
        out.push_str(&g.finish());
        let ev = events(&out);
        assert_eq!(ev.len(), 1);
        let parts = &ev[0]["candidates"][0]["content"]["parts"];
        assert_eq!(parts[0]["functionCall"], json!({"id": "c1", "name": "wetter", "args": {"ort": "Köln"}}));
        assert_eq!(parts[1]["functionCall"], json!({"id": "c2", "name": "zeit", "args": {}}));
        assert_eq!(ev[0]["usageMetadata"]["totalTokenCount"], 7);
    }

    #[test]
    fn stream_stops_after_an_error_or_an_endless_line() {
        let mut g = GeminiStream::default();
        let out = g.push(b"data: {\"error\":{\"message\":\"kaputt\"}}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n");
        assert_eq!(events(&out).len(), 1);
        assert!(g.failed && g.finish().is_empty());
        let mut g = GeminiStream::default();
        let out = g.push(&vec![b'a'; 300 * 1024]);
        assert!(g.failed && events(&out)[0]["error"]["message"].as_str().unwrap().contains("too large"));
    }

    #[test]
    fn answers_without_ids_find_their_call() {
        let body = json!({"contents": [
            {"role": "model", "parts": [{"text": "ich denke", "thought": true}, {"text": "Moment"}, {"functionCall": {"name": "a", "args": {}}}, {"functionCall": {"name": "b", "args": {}}}]},
            {"role": "user", "parts": [{"functionResponse": {"name": "b", "response": {"x": 1}}}, {"functionResponse": {"name": "a", "response": {"x": 2}}}]}
        ]});
        let m = gemini_to_openai("m", &body, false).unwrap()["messages"].clone();
        assert_eq!(m[0]["content"], "Moment");
        assert_eq!(m[1]["tool_call_id"], m[0]["tool_calls"][1]["id"]);
        assert_eq!(m[2]["tool_call_id"], m[0]["tool_calls"][0]["id"]);
    }
}
