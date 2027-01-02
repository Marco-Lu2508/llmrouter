//! /v1/audio/speech (TTS). Antwort = Audio-Bytes; Kosten im Header `x-llmrouter-cost`.
use axum::body::Body;
use axum::extract::{Request, State};
use bytes::Bytes;
use axum::response::Response;
use serde_json::{Value, json};

use super::bill::{Book, book, charge, gen_id, round2};
use super::estimate::{audio_seconds, est_speech, speech_text};
use super::send::{mk, or_body, run};
use super::*;
use crate::media_direct as md;
use crate::media_direct::py::py_str;

const SPEECH_FIELDS: &[&str] = &["input", "voice", "response_format", "speed", "instructions", "input_references", "user"];

fn audio_resp(audio: Vec<u8>, ctype: &str, genid: &str, amount: f64) -> Response {
    Response::builder()
        .status(200)
        .header("content-type", ctype)
        .header("content-length", audio.len())
        .header("x-generation-id", genid)
        .header("x-llmrouter-cost", format!("{amount:.8}"))
        .body(Body::from(audio))
        .unwrap_or_default()
}

/// `re.search(r"rate=(\d+)", mime)`.
fn mime_rate(mime: &str) -> Option<u32> {
    let i = mime.find("rate=")? + 5;
    let d: String = mime[i..].chars().take_while(char::is_ascii_digit).collect();
    d.parse().ok()
}

/// `str(body.get("response_format") or default)`.
fn rf_or(rf: &Value, default: &str) -> String {
    if truthy(rf) { py_str(rf) } else { default.to_string() }
}

fn cut(mut v: Vec<u8>) -> Vec<u8> {
    v.truncate(MAX_OUT);
    v
}

pub async fn speech_h(State(st): State<AppState>, req: Request) -> Response {
    let (rq, body) = split(req);
    match authed(&rq) {
        Ok(a) => speech_body(&st, &rq, a, body).await,
        Err(e) => e,
    }
}

pub async fn speech(st: AppState, rq: Rq, auth: Auth, body: Bytes) -> Response {
    speech_body(&st, &rq, auth, Body::from(body)).await
}

pub async fn speech_body(st: &AppState, rq: &Rq, (key, user): Auth, body: Body) -> Response {
    let app = app_of(&rq.headers);
    let mut body = match read_json(&rq.headers, body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    let text = speech_text(&body);
    if text.trim().is_empty() && !truthy(bget(&body, "input_references")) {
        return err(400, "Feld 'input' fehlt");
    }
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    if let Some(o) = body.as_object_mut() {
        o.insert("_lr_host".into(), serde_json::json!(&host));
        if let Some(w) = &wish {
            o.insert("_lr_geo_wish".into(), serde_json::json!(w));
        }
    }
    let (mut body, ge) = crate::proxy::hooks::check_input(st, &user, &key, body, "openai", "speech").await;
    if let Some(o) = body.as_object_mut() {
        o.remove("_lr_host");
        o.remove("_lr_geo_wish");
    }
    if let Some(ge) = ge {
        return err_code(u16::try_from(ge.status).unwrap_or(400), &ge.message, ge.kind.as_deref().unwrap_or("invalid_request_error"));
    }
    let text = speech_text(&body);
    let chars = text.chars().count();
    let (model, routes) = match model_routes_host_wish(&key, &user, bget(&body, "model"), "speech", Some(&host), wish.as_deref()) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let mslug = model.str("slug").to_string();
    let rs = order(routes, &|r| est_speech(r, &body, None), bget(&body, "provider"));
    if rs.is_empty() {
        return err(400, "Kein Provider passt zu deinen provider-Vorgaben");
    }
    let est_max = rs.iter().map(|r| est_speech(r, &body, None)).fold(0.0f64, f64::max);
    if let Err(e) = super::policies(&rq.headers, &user, &key, &body, &mslug, est_max) {
        return e;
    }
    let (ok, why, _guard) = reserve(&user, &key, est_max);
    if !ok {
        return err_code(429, &crate::brand::msg(&why), "limit_exceeded");
    }
    let make = |rt: &Row| mk(rt, "speech", &body, None, || ("/audio/speech".to_string(), or_body(rt, &body, SPEECH_FIELDS)));
    let (route, r, lat) = match run(&st.client, &user, &key, &mslug, &rs, "speech", &make).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut ctype = r.ctype().unwrap_or_else(|| "application/octet-stream".into());
    let api = md::api_of(&route);
    let rf = bget(&body, "response_format");
    let up_gen = r.header("x-generation-id");
    let no_audio = |usage: Value| {
        let (amount, up, exact) = charge(&route, Some(&usage), 0.0);
        let mut b = Book::new(&user, Some(&key), &mslug, &route, "speech", gen_id("gen-tts-"));
        b.amount = amount;
        b.upstream = up;
        b.latency = lat;
        b.detail = json!({"chars": chars});
        b.app_name = app.clone();
        b.upstream_gen = up_gen.clone();
        b.exact = exact;
        book(b);
        err(502, "Provider hat kein Audio geliefert")
    };
    let (audio, usage): (Vec<u8>, Option<Value>) = match api.as_str() {
        "google" => {
            let d = r.json().filter(Value::is_object).unwrap_or_else(|| json!({}));
            let pcm = md::g_parts(&d).into_iter().find(|x| py_str(&x["mime"]).starts_with("audio/"));
            let usage = json!({"cost": md::g_usage_cost(&route, "speech", &d)});
            let Some(pcm) = pcm else { return no_audio(usage) };
            let raw_pcm = md::py::b64_py(&py_str(&pcm["data"])).unwrap_or_default();
            if rf_or(rf, "wav") == "pcm" {
                ctype = "audio/pcm".into();
                (cut(raw_pcm), Some(usage))
            } else {
                // Gemini liefert PCM (24 kHz) → WAV; mp3/opus gibt es dort nicht
                ctype = "audio/wav".into();
                (cut(md::pcm_to_wav(&raw_pcm, mime_rate(&py_str(&pcm["mime"])).unwrap_or(24000))), Some(usage))
            }
        }
        "openai" => {
            let (audio, u) = if ctype.starts_with("text/event-stream") {
                let (a, u) = md::parse_sse_audio(&r.body);
                ctype = match rf_or(rf, "mp3").as_str() {
                    "mp3" => "audio/mpeg", "wav" => "audio/wav", "opus" => "audio/ogg", "aac" => "audio/aac", "flac" => "audio/flac",
                    "pcm" => "audio/pcm", _ => "application/octet-stream",
                }
                .to_string();
                (a, u)
            } else {
                (r.body.to_vec(), None)
            };
            let audio = cut(audio);
            if audio.is_empty() {
                return err(502, "Provider hat kein Audio geliefert");
            }
            (audio, Some(json!({"cost": md::oai_cost(&route, "speech", u.as_ref(), chars as i64, 0.0)})))
        }
        md::dashscope::API => {
            let d = r.json().filter(Value::is_object).unwrap_or_else(|| json!({}));
            let usage = json!({"cost": md::dashscope::speech_cost(&route, &d, chars)});
            let Some((a, ct)) = md::dashscope::speech_audio(&st.client, &d, &body).await else { return no_audio(usage) };
            ctype = ct;
            (cut(a), Some(usage))
        }
        "deepinfra" => {
            let d = r.json().filter(Value::is_object).unwrap_or_else(|| json!({}));
            let got = md::parse_audio(&d);
            let usage = json!({"cost": md::cost_of(&d)});
            let Some((a, ct)) = got else { return no_audio(usage) };
            ctype = ct;
            (cut(a), Some(usage))
        }
        _ => (cut(r.body.to_vec()), None),
    };
    let (amount, up, exact) = charge(&route, usage.as_ref(), est_speech(&route, &body, Some(&audio)));
    let genid = gen_id("gen-tts-");
    let secs = round2(audio_seconds(&audio, rf.as_str()));
    let mut b = Book::new(&user, Some(&key), &mslug, &route, "speech", genid.clone());
    b.units = chars as f64;
    b.amount = amount;
    b.upstream = up;
    b.latency = lat;
    b.detail = json!({"chars": chars, "seconds": secs, "voice": bget(&body, "voice").clone(),
                      "format": if truthy(rf) { rf.clone() } else { json!("pcm") }, "bytes": audio.len()});
    b.upstream_gen = r.header("x-generation-id");
    b.exact = exact;
    b.app_name = app;
    book(b);
    audio_resp(audio, &ctype, &genid, amount)
}
