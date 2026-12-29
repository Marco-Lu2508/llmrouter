//! /v1/audio/transcriptions (STT): multipart (OpenAI-Format) oder JSON (input_audio als Base64).
use axum::body::Body;
use axum::extract::{Request, State};
use bytes::Bytes;
use axum::response::Response;
use base64::Engine;
use serde_json::{Map, Value, json};

use super::bill::{Book, book, charge, gen_id, round2};
use super::estimate::{audio_seconds, est_stt};
use super::form::{self, FormErr};
use super::send::{Up, mk, or_body, run};
use super::*;
use crate::media_direct as md;
use crate::media_direct::py::{py_float, py_str};

const STT_FIELDS: &[&str] = &["input_audio", "language", "prompt", "response_format", "temperature", "timestamp_granularities", "diarize", "user"];

fn audio_ext(sub: &str) -> &'static str {
    match sub {
        "mpeg" | "mpga" => "mp3",
        "x-wav" | "wave" => "wav",
        "x-m4a" | "mp4" => "m4a",
        "ogg" => "ogg",
        "webm" => "webm",
        "flac" => "flac",
        _ => "mp3",
    }
}

fn plain(up: &Up, genid: &str) -> Response {
    let raw_ct = up.ctype().unwrap_or_default();
    let lower = raw_ct.to_ascii_lowercase();
    let safe_ct = if lower.starts_with("application/json") {
        "application/json"
    } else if lower.starts_with("text/vtt") {
        "text/vtt; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };
    Response::builder()
        .status(200)
        .header("content-type", safe_ct)
        .header("content-length", up.body.len())
        .header("x-content-type-options", "nosniff")
        .header("x-generation-id", genid)
        .body(Body::from(up.body.clone()))
        .unwrap_or_default()
}

/// Python `max(secs, float(v))` mit try/except (ungültig → unverändert).
fn longer(secs: f64, v: &Value) -> f64 {
    match py_float(v) {
        Some(f) if f > secs => f,
        _ => secs,
    }
}

/// → (Body, Rohdaten, Format) oder fertige Fehlerantwort.
async fn read_input(rq: &Rq, body: Body) -> Result<(Value, Vec<u8>, String), Response> {
    let ctype = rq.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if ctype.starts_with("multipart/") {
        if content_length(&rq.headers) > MAX_BODY {
            return Err(too_big(MAX_BODY));
        }
        let form = match form::parse(&rq.headers, body).await {
            Ok(f) => f,
            Err(FormErr::TooBig) => return Err(too_big(MAX_BODY)),
            Err(FormErr::Broken) => return Err(err(400, "multipart/form-data kaputt")),
        };
        let Some(f) = form.file("file") else { return Err(err(400, "Feld 'file' fehlt")) };
        let name = f.filename.clone();
        let fmt = if let Some((_, ext)) = name.rsplit_once('.') {
            ext.to_lowercase()
        } else {
            audio_ext(f.ctype.as_deref().unwrap_or("").rsplit('/').next().unwrap_or("")).to_string()
        };
        let mut body = Map::new();
        for k in ["model", "language", "prompt", "response_format", "temperature", "diarize"] {
            if let Some(v) = form.get(k).filter(|v| !v.is_empty()) {
                body.insert(k.to_string(), json!(v));
            }
        }
        let mut tg = form.getlist("timestamp_granularities[]");
        if tg.is_empty() {
            tg = form.getlist("timestamp_granularities");
        }
        if !tg.is_empty() {
            body.insert("timestamp_granularities".into(), json!(tg));
        }
        if let Some(t) = body.get("temperature").cloned() {
            match md::py::float_str(&py_str(&t)) {
                Some(x) => body.insert("temperature".into(), json!(x)),
                None => body.remove("temperature"),
            };
        }
        if let Some(d) = body.get("diarize").cloned() {
            let on = ["1", "true", "yes"].contains(&py_str(&d).to_lowercase().as_str());
            body.insert("diarize".into(), json!(on));
        }
        let raw = f.data.to_vec();
        body.insert("input_audio".into(), json!({"data": base64::engine::general_purpose::STANDARD.encode(&raw), "format": fmt}));
        return Ok((Value::Object(body), raw, fmt));
    }
    let body = read_json(&rq.headers, body).await?;
    let ia = body.get("input_audio").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
    let data = if truthy(bget(&ia, "data")) { py_str(&ia["data"]) } else { String::new() };
    let Some(raw) = md::py::b64_py(data.rsplit(',').next().unwrap_or("")) else {
        return Err(err(400, "input_audio.data ist kein Base64"));
    };
    let fmt = if truthy(bget(&ia, "format")) { py_str(&ia["format"]).to_lowercase() } else { "mp3".to_string() };
    Ok((body, raw, fmt))
}

pub async fn transcriptions_h(State(st): State<AppState>, req: Request) -> Response {
    let (rq, body) = split(req);
    match authed(&rq) {
        Ok(a) => transcriptions_body(&st, &rq, a, body).await,
        Err(e) => e,
    }
}

pub async fn transcriptions(st: AppState, rq: Rq, auth: Auth, body: Bytes) -> Response {
    transcriptions_body(&st, &rq, auth, Body::from(body)).await
}

pub async fn transcriptions_body(st: &AppState, rq: &Rq, (key, user): Auth, body: Body) -> Response {
    let app = app_of(&rq.headers);
    let (body, raw, fmt) = match read_input(rq, body).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    if raw.is_empty() {
        return err(400, "Keine Audiodaten (file bzw. input_audio.data)");
    }
    let mut secs = audio_seconds(&raw, Some(&fmt));
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let mut body = body;
    if let Some(p) = body.get("prompt").cloned().filter(|v| !v.is_null()) {
        let mut probe = serde_json::json!({"input": p, "_lr_host": &host});
        if let Some(w) = &wish {
            probe["_lr_geo_wish"] = serde_json::json!(w);
        }
        let (checked, ge) = crate::proxy::hooks::check_input(st, &user, &key, probe, "openai", "transcription").await;
        if let Some(ge) = ge {
            return err_code(u16::try_from(ge.status).unwrap_or(400), &ge.message, ge.kind.as_deref().unwrap_or("invalid_request_error"));
        }
        if let Some(new_p) = checked.get("input")
            && let Some(o) = body.as_object_mut()
        {
            o.insert("prompt".into(), new_p.clone());
        }
    }
    let (model, routes) = match model_routes_host_wish(&key, &user, bget(&body, "model"), "transcription", Some(&host), wish.as_deref()) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let mslug = model.str("slug").to_string();
    let rs = order(routes, &|r| est_stt(r, secs), bget(&body, "provider"));
    if rs.is_empty() {
        return err(400, "Kein Provider passt zu deinen provider-Vorgaben");
    }
    let est_max = rs.iter().map(|r| est_stt(r, secs)).fold(0.0f64, f64::max);
    if let Err(e) = super::policies(&rq.headers, &user, &key, &body, &mslug, est_max) {
        return e;
    }
    let (ok, why, _guard) = reserve(&user, &key, est_max);
    if !ok {
        return err_code(429, &crate::brand::msg(&why), "limit_exceeded");
    }
    let make = |rt: &Row| mk(rt, "transcription", &body, Some((&raw, &fmt)), || ("/audio/transcriptions".to_string(), or_body(rt, &body, STT_FIELDS)));
    let (route, r, lat) = match run(&st.client, &user, &key, &mslug, &rs, "transcription", &make).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let genid = gen_id("gen-stt-");
    let mut data: Option<Value> = r.json();
    let api = md::api_of(&route);
    let booked = |amount: f64, up: Option<f64>, exact: bool, secs: f64, upstream_gen: Option<String>| {
        let mut b = Book::new(&user, Some(&key), &mslug, &route, "transcription", genid.clone());
        b.units = round2(secs);
        b.amount = amount;
        b.upstream = up;
        b.latency = lat;
        b.detail = json!({"seconds": round2(secs), "format": fmt, "bytes": raw.len(), "language": bget(&body, "language").clone()});
        b.upstream_gen = upstream_gen;
        b.exact = exact;
        b.app_name = app.clone();
        book(b);
    };
    let is_obj = |d: &Option<Value>| d.as_ref().is_some_and(Value::is_object);
    if api == "xiaomi" && is_obj(&data) {
        let d = data.clone().unwrap_or_default();
        let txt = d.get("choices").and_then(Value::as_array).and_then(|c| c.first()).and_then(|c| c.get("message"))
            .map(|m| bget(m, "content")).filter(|v| truthy(v)).map(py_str).unwrap_or_default();
        let billed = secs.trunc() + if secs == secs.trunc() { 0.0 } else { 1.0 };
        let per = media::pricing(&route).and_then(|m| m.get("per_second").cloned()).map(|v| md::py::numv(&v)).unwrap_or(0.0);
        data = Some(json!({"text": txt, "duration": round2(secs), "usage": {"seconds": billed, "cost": billed * per}}));
    }
    if api == md::dashscope::API && is_obj(&data) {
        let d = data.clone().unwrap_or_default();
        let billed = md::dashscope::stt_seconds(&d, secs);
        secs = secs.max(billed);
        data = Some(json!({"text": md::dashscope::stt_text(&d), "duration": round2(secs),
                           "usage": {"seconds": billed, "cost": md::dashscope::stt_cost(&route, billed)}}));
    }
    if api == "meta" && is_obj(&data) {
        // {transcript, audioDurationMs, turns[{turnId,startMs,endMs,transcript,speaker?}]} → OpenAI-Form; abgerechnet werden
        // angefangene Sekunden der längeren Dauer (unsere Messung vs. Meta)
        let d = data.clone().unwrap_or_default();
        if let Some(ms) = d.get("audioDurationMs").and_then(py_float) {
            secs = secs.max(ms / 1000.0);
        }
        let billed = secs.ceil().max(1.0);
        let per = media::pricing(&route).and_then(|m| m.get("per_second").cloned()).map(|v| md::py::numv(&v)).unwrap_or(0.0);
        let mut out = Map::new();
        out.insert("text".into(), json!(if truthy(bget(&d, "transcript")) { py_str(&d["transcript"]) } else { String::new() }));
        out.insert("duration".into(), json!(round2(secs)));
        let turns: Vec<Value> = d.get("turns").and_then(Value::as_array).into_iter().flatten().enumerate().map(|(i, t)| {
            let mut s = json!({"id": i, "start": py_float(bget(t, "startMs")).unwrap_or(0.0) / 1000.0, "end": py_float(bget(t, "endMs")).unwrap_or(0.0) / 1000.0,
                "text": py_str(bget(t, "transcript"))});
            if truthy(bget(t, "speaker")) {
                s["speaker"] = t["speaker"].clone();
            }
            s
        }).collect();
        if !turns.is_empty() {
            out.insert("segments".into(), json!(turns));
        }
        out.insert("usage".into(), json!({"seconds": billed, "cost": billed * per}));
        data = Some(Value::Object(out));
    }
    if api == "openai" {
        let u = data.as_ref().and_then(|d| d.get("usage")).filter(|u| u.is_object()).cloned();
        if let Some(uu) = u.as_ref().filter(|u| truthy(u)) && bget(uu, "type").as_str() == Some("duration") && truthy(bget(uu, "seconds")) {
            secs = longer(secs, &uu["seconds"]);
        }
        let c = md::oai_cost(&route, "transcription", u.as_ref(), 0, secs);
        if is_obj(&data) {
            let mut uo = u.as_ref().and_then(Value::as_object).cloned().unwrap_or_default();
            uo.insert("cost".into(), json!(c));
            if let Some(o) = data.as_mut().and_then(Value::as_object_mut) {
                o.insert("usage".into(), Value::Object(uo));
            }
        } else if c.is_some_and(|c| c != 0.0) {
            // Text/SRT/VTT ohne usage: Dauer-Modelle trotzdem exakt
            let (amount, up, exact) = charge(&route, Some(&json!({"cost": c})), est_stt(&route, secs));
            booked(amount, up, exact, secs, None);
            return plain(&r, &genid);
        }
    } else if api == "deepinfra" && is_obj(&data) {
        let d = data.clone().unwrap_or_default();
        let mut dur = bget(&d, "duration").clone();
        if !truthy(&dur) && truthy(bget(&d, "input_length_ms")) {
            dur = json!(py_float(&d["input_length_ms"]).unwrap_or(0.0) / 1000.0);
        }
        let mut out = Map::new();
        out.insert("text".into(), json!(if truthy(bget(&d, "text")) { py_str(&d["text"]) } else { String::new() }));
        out.insert("language".into(), bget(&d, "language").clone());
        if truthy(&dur) {
            out.insert("duration".into(), json!(py_float(&dur).unwrap_or(0.0)));
        }
        if bget(&body, "response_format").as_str() == Some("verbose_json") && truthy(bget(&d, "segments")) {
            out.insert("segments".into(), d["segments"].clone());
        }
        let dsecs = if truthy(&dur) { py_float(&dur).unwrap_or(0.0) } else { 0.0 };
        out.insert("usage".into(), json!({"seconds": dsecs, "cost": md::cost_of(&d)}));
        data = Some(Value::Object(out));
    }
    let usage: Option<Value> = data.as_ref().and_then(|d| d.get("usage")).filter(|u| u.is_object()).cloned();
    if let Some(u) = usage.as_ref().filter(|u| truthy(bget(u, "seconds"))) {
        secs = longer(secs, &u["seconds"]); // vorsichtig: die längere Dauer
    }
    let (amount, up, exact) = charge(&route, usage.as_ref(), est_stt(&route, secs));
    let up_gen = r.header("x-generation-id").filter(|s| !s.is_empty()).or_else(|| {
        data.as_ref().and_then(|d| d.get("id")).filter(|v| truthy(v)).map(py_str)
    });
    booked(amount, up, exact, secs, up_gen);
    if let Some(Value::Object(mut d)) = data {
        let mut u = Map::new();
        for (k, v) in usage.as_ref().and_then(Value::as_object).into_iter().flatten() {
            if !["cost", "cost_details", "is_byok"].contains(&k.as_str()) {
                u.insert(k.clone(), v.clone());
            }
        }
        u.insert("cost".into(), json!(amount));
        d.insert("usage".into(), Value::Object(u));
        d.shift_remove("provider");
        d.insert("id".into(), json!(genid));
        return json_resp(200, &Value::Object(d));
    }
    plain(&r, &genid)
}
