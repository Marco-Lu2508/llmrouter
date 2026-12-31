//! Port von app/completions.py – Legacy-Completions (`POST /v1/completions`) und FIM (`POST /v1/fim/completions`).
//! Beides läuft als interner Chat-Request durch die normale Pipeline (`proxy::handle`: Routing, Fallback, Limits,
//! Abrechnung wie Chat). Prompt (+ `suffix` als Fill-in-the-Middle-Aufgabe) → Chat, Antwort zurück als `text_completion`
//! bzw. (FIM) im Chat-Format, wie Mistral es liefert. usage.api_format = completions>… bzw. fim>….
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use axum::routing::post;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use serde_json::{Map, Value, json};

use crate::proxy::util::{Reply, Rq, Rsp, err, truthy};
use crate::proxy::{MAX_BODY, authenticate_any, handle};
use crate::state::AppState;
use crate::translate::sse;
use crate::translate::stream::SseParser;
use crate::translate::util::{now_secs, text_of};

pub const FIM_SYSTEM: &str = "Du bist eine Code- und Textvervollständigung (Fill-in-the-Middle). Du bekommst den Text VOR einer Lücke \
(<prefix>) und den Text NACH der Lücke (<suffix>). Gib ausschließlich den fehlenden Text für die Lücke aus – \
genau so, wie er zwischen beide Teile eingefügt wird, mit passender Einrückung. Wiederhole weder Präfix noch \
Suffix, keine Erklärungen, kein Markdown-Codeblock. Ist nichts zu ergänzen, antworte mit einer leeren Ausgabe.";
pub const CONT_SYSTEM: &str = "Setze den Text des Nutzers direkt fort, als wärst du ein Textvervollständiger. Gib ausschließlich die Fortsetzung \
aus – ohne den vorhandenen Text zu wiederholen, ohne Erklärungen, ohne Markdown-Codeblock.";
pub const PASS: &[&str] = &[
    "temperature", "top_p", "stop", "presence_penalty", "frequency_penalty", "seed", "user", "logit_bias", "provider", "models", "reasoning",
    "reasoning_effort", "transforms", "usage", "stream", "stream_options", "max_tokens", "max_completion_tokens", "preset", "route", "service_tier",
];

/// `Bad` aus Python (→ 400 invalid_request_error).
#[derive(Debug, PartialEq)]
pub struct Bad(pub String);

/// `_prompt`: genau ein String (Liste mit einem String ist erlaubt).
pub fn prompt_of(b: &Value) -> Result<String, Bad> {
    match b.get("prompt") {
        Some(Value::Array(a)) => match a.as_slice() {
            [Value::String(s)] => Ok(s.clone()),
            _ => Err(Bad("`prompt` als Liste: genau ein String (mehrere Prompts bzw. Token-IDs gehen nicht – bitte einzeln senden)".into())),
        },
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(Bad("`prompt` fehlt (String)".into())),
    }
}

/// Python `x not in (None, 1)` für `n`/`best_of` (1, 1.0 und True gelten als 1).
fn is_one_or_none(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() == Some(1.0),
        _ => false,
    }
}

/// Completion-/FIM-Body → Chat-Body für `proxy::handle`.
pub fn to_chat(b: &Value, fim: bool) -> Result<Value, Bad> {
    let prompt = prompt_of(b)?;
    let suffix = match b.get("suffix") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(Bad("`suffix` muss ein String sein".into())),
    };
    for k in ["n", "best_of"] {
        if !is_one_or_none(b.get(k)) {
            return Err(Bad(format!("`{k}` > 1 wird nicht unterstützt (würde mehrfach generieren) – bitte mehrere Requests senden")));
        }
    }
    let msgs = match suffix.filter(|s| !s.is_empty()) {
        Some(suf) => json!([{"role": "system", "content": FIM_SYSTEM}, {"role": "user", "content": format!("<prefix>{prompt}</prefix><suffix>{suf}</suffix>")}]),
        None => json!([{"role": "system", "content": CONT_SYSTEM}, {"role": "user", "content": if prompt.is_empty() { "…" } else { prompt.as_str() }}]),
    };
    let mut out = Map::new();
    for k in PASS {
        if let Some(v) = b.get(*k).filter(|v| !v.is_null()) {
            out.insert((*k).into(), v.clone());
        }
    }
    out.insert("model".into(), b.get("model").cloned().unwrap_or(Value::Null));
    out.insert("messages".into(), msgs);
    if fim && let Some(rs) = b.get("random_seed").filter(|v| !v.is_null()) && !out.contains_key("seed") {
        out.insert("seed".into(), rs.clone()); // Mistral-Name
    }
    Ok(Value::Object(out))
}

/// Modelle packen Code trotz Anweisung gern in ```…``` – den Rahmen entfernen.
pub fn unfence(t: &str) -> String {
    let s = t.trim_matches('\n');
    if s.starts_with("```") && s.trim_end().ends_with("```") && s.contains('\n') {
        let rest = s.split_once('\n').map(|x| x.1).unwrap_or("");
        let r = rest.trim_end();
        let n = r.chars().count().saturating_sub(3); // Python: [:-3] zählt Zeichen
        let cut: String = r.chars().take(n).collect();
        return cut.trim_end_matches('\n').to_string();
    }
    t.to_string()
}

pub fn msg_text(msg: &Value) -> String {
    match msg.get("content") {
        Some(Value::String(s)) => s.clone(),
        other => text_of(other),
    }
}

fn s_data(v: &Value) -> Result<Bytes, std::io::Error> {
    Ok(Bytes::from(sse(v, None)))
}

/// Chat-SSE → text_completion-Chunks (inkrementell, Frame für Frame).
pub fn legacy_stream<S, E>(mut src: S, echo: String) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin + Send + 'static,
    E: Send + 'static,
{
    async_stream::stream! {
        let mut p = SseParser::new();
        let mut base: Option<Map<String, Value>> = None;
        let mut events: Vec<(Option<String>, String)> = Vec::new();
        let mut finished = false;
        while !finished {
            match src.next().await {
                Some(Ok(b)) => match p.push(&b) {
                    Ok(evs) => events.extend(evs),
                    Err(_) => {
                        // Über großes Event: sauberer Fehler statt RAM zu füllen, danach [DONE].
                        events.push((None, "{\"error\":{\"message\":\"Stream-Event vom Anbieter zu groß (Limit überschritten)\"}}".to_string()));
                        finished = true;
                    }
                },
                _ => {
                    events.extend(p.finish());
                    finished = true;
                }
            }
            for (_e, data) in std::mem::take(&mut events) {
                if data.trim() == "[DONE]" {
                    finished = true;
                    break;
                }
                let Ok(d) = serde_json::from_str::<Value>(&data) else { continue };
                if !d.is_object() { continue; }
                if d.get("error").is_some() && !truthy(d.get("choices")) {
                    yield s_data(&d);
                    continue;
                }
                if base.is_none() {
                    let mut m = Map::new();
                    m.insert("id".into(), d.get("id").cloned().unwrap_or(Value::Null));
                    m.insert("object".into(), json!("text_completion"));
                    m.insert("created".into(), if truthy(d.get("created")) { d["created"].clone() } else { json!(now_secs()) });
                    m.insert("model".into(), d.get("model").cloned().unwrap_or(Value::Null));
                    if truthy(d.get("provider")) {
                        m.insert("provider".into(), d["provider"].clone());
                    }
                    if !echo.is_empty() {
                        let mut f = m.clone();
                        f.insert("choices".into(), json!([{"text": echo, "index": 0, "logprobs": null, "finish_reason": null}]));
                        yield s_data(&Value::Object(f));
                    }
                    base = Some(m);
                }
                let Some(bm) = base.as_ref() else { continue };
                for ch in d.get("choices").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
                    let t = ch.get("delta").and_then(|x| x.get("content")).and_then(Value::as_str).unwrap_or("");
                    let fin = ch.get("finish_reason").filter(|v| truthy(Some(v)));
                    if !t.is_empty() || fin.is_some() {
                        let mut f = bm.clone();
                        f.insert("choices".into(), json!([{"text": t, "index": 0, "logprobs": null, "finish_reason": ch.get("finish_reason").cloned().unwrap_or(Value::Null)}]));
                        yield s_data(&Value::Object(f));
                    }
                }
                if truthy(d.get("usage")) && !truthy(d.get("choices")) {
                    let mut f = bm.clone();
                    f.insert("choices".into(), json!([]));
                    f.insert("usage".into(), d["usage"].clone());
                    yield s_data(&Value::Object(f));
                }
            }
        }
        yield Ok(Bytes::from_static(b"data: [DONE]\n\n"));
    }
}

/// Mistral-FIM streamt Chat-Chunks – nur Text-Deltas, ohne Denkspur.
pub fn fim_stream<S, E>(mut src: S) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin + Send + 'static,
    E: Send + 'static,
{
    async_stream::stream! {
        let mut p = SseParser::new();
        let mut events: Vec<(Option<String>, String)> = Vec::new();
        let mut finished = false;
        while !finished {
            match src.next().await {
                Some(Ok(b)) => match p.push(&b) {
                    Ok(evs) => events.extend(evs),
                    Err(_) => {
                        // Über großes Event: sauberer Fehler statt RAM zu füllen, danach [DONE].
                        events.push((None, "{\"error\":{\"message\":\"Stream-Event vom Anbieter zu groß (Limit überschritten)\"}}".to_string()));
                        finished = true;
                    }
                },
                _ => {
                    events.extend(p.finish());
                    finished = true;
                }
            }
            for (_e, data) in std::mem::take(&mut events) {
                if data.trim() == "[DONE]" {
                    finished = true;
                    break;
                }
                let Ok(mut d) = serde_json::from_str::<Value>(&data) else { continue };
                if let Some(chs) = d.get_mut("choices").and_then(Value::as_array_mut) {
                    for ch in chs {
                        if let Some(dl) = ch.get_mut("delta").and_then(Value::as_object_mut) {
                            for k in ["reasoning", "reasoning_content", "reasoning_details"] {
                                dl.shift_remove(k);
                            }
                        }
                    }
                }
                yield s_data(&d);
            }
        }
        yield Ok(Bytes::from_static(b"data: [DONE]\n\n"));
    }
}

fn keep_header(k: &str) -> bool {
    let k = k.to_lowercase();
    k.starts_with("x-") || k == "cache-control"
}

async fn read_body(req: Request) -> Result<Value, Rsp> {
    let too_big = || err("openai", 413, &format!("Request zu groß (max. {} MB)", MAX_BODY / 1_000_000), None);
    let cl: usize = req.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    if cl > MAX_BODY {
        return Err(too_big());
    }
    let raw = axum::body::to_bytes(req.into_body(), MAX_BODY).await.map_err(|_| too_big())?;
    serde_json::from_slice(&raw).map_err(|_| err("openai", 400, "Body ist kein gültiges JSON", None))
}

async fn run(st: AppState, req: Request, fim: bool) -> Response {
    let rq = Rq { headers: req.headers().clone(), path: req.uri().path().to_string(), query: crate::ui::req::parse_urlencoded(req.uri().query().unwrap_or("").as_bytes()) };
    let auth = match authenticate_any(&rq, "openai").await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let b = match read_body(req).await {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    if !b.is_object() || !truthy(b.get("model")) {
        return err("openai", 400, "Feld 'model' fehlt", None).into_response();
    }
    let cb = match to_chat(&b, fim) {
        Ok(c) => c,
        Err(e) => return err("openai", 400, &e.0, Some("invalid_request_error")).into_response(),
    };
    let out = handle(&st, &rq, "openai", "chat", Some(auth), Some(cb), None, Some(if fim { "fim" } else { "completions" })).await;
    let echo = if truthy(b.get("echo")) && !fim { prompt_of(&b).unwrap_or_default() } else { String::new() };
    match out {
        Rsp::Stream(resp) => {
            let (parts, body) = resp.into_parts();
            let src = body.into_data_stream().boxed();
            let body = if fim { Body::from_stream(fim_stream(src)) } else { Body::from_stream(legacy_stream(src, echo)) };
            let mut r = Response::builder().status(parts.status).header("content-type", "text/event-stream; charset=utf-8");
            for (k, v) in parts.headers.iter().filter(|(k, _)| keep_header(k.as_str())) {
                r = r.header(k, v.clone());
            }
            r.body(body).unwrap_or_default()
        }
        Rsp::Json(rep) if rep.status >= 400 => Rsp::Json(rep).into_response(),
        Rsp::Json(rep) => Rsp::Json(convert(rep, fim, &echo)).into_response(),
    }
}

/// Nicht-Stream-Antwort: Chat-Completion → text_completion bzw. (FIM) Chat-Format ohne Denkspur.
pub fn convert(rep: Reply, fim: bool, echo: &str) -> Reply {
    let headers: Vec<(String, String)> = rep.headers.iter().filter(|(k, _)| keep_header(k)).cloned().collect();
    let mut d = rep.body;
    let empty = json!({});
    let ch = d.get("choices").and_then(Value::as_array).and_then(|a| a.first()).filter(|c| truthy(Some(c))).cloned().unwrap_or_else(|| empty.clone());
    let msg = ch.get("message").filter(|m| truthy(Some(m))).cloned().unwrap_or(empty);
    let text = unfence(&msg_text(&msg));
    if fim {
        d["choices"] = json!([{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": ch.get("finish_reason").cloned().unwrap_or(Value::Null)}]);
        return Reply { status: 200, body: d, headers };
    }
    let g = |k: &str| d.get(k).cloned().unwrap_or(Value::Null);
    let fin = if truthy(ch.get("finish_reason")) { ch["finish_reason"].clone() } else { json!("stop") };
    let res = json!({"id": g("id"), "object": "text_completion", "created": if truthy(d.get("created")) { g("created") } else { json!(now_secs()) },
        "model": g("model"), "provider": g("provider"), "system_fingerprint": g("system_fingerprint"),
        "choices": [{"text": format!("{echo}{text}"), "index": 0, "logprobs": null, "finish_reason": fin}], "usage": g("usage")});
    Reply { status: 200, body: res, headers }
}

async fn completions(State(st): State<AppState>, req: Request) -> Response {
    run(st, req, false).await
}

async fn fim_completions(State(st): State<AppState>, req: Request) -> Response {
    run(st, req, true).await
}

pub fn router() -> Router<AppState> {
    let mut r = Router::new();
    for p in ["/v1/completions", "/api/v1/completions"] {
        r = r.route(p, post(completions));
    }
    for p in ["/v1/fim/completions", "/api/v1/fim/completions"] {
        r = r.route(p, post(fim_completions));
    }
    r
}
