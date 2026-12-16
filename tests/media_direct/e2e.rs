//! HTTP-End-to-End der direkten Medien-Anbieter über /v1/images, /v1/audio/*, /v1/rerank, /v1/videos (Gegenstücke zu den
//! API-Teilen von test_openai_direct_media, test_google_direct_media, test_meta_xiaomi_direct_media, test_deepinfra_media).
//! Die Tests in named.rs haben die Provider per Sync angelegt; hier wird die Basis-URL auf einen Fake mit den Medien-Routen gebogen.
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Multipart, Path};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use llmrouter::db::{self, RowExt};
use llmrouter::media_direct::py::b64_enc;
use parking_lot::Mutex;
use serde_json::{Map, Value, json};

use crate::common::{FakeUpstream, TestApp};

/// (Art, Body, Authorization, x-goog-api-key)
pub type Seen = (String, Value, Option<String>, Option<String>);
pub static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());

fn hdr(h: &HeaderMap, k: &str) -> Option<String> {
    h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string)
}

fn rec(kind: &str, b: Value, h: &HeaderMap) {
    SEEN.lock().push((kind.to_string(), b, hdr(h, "authorization"), hdr(h, "x-goog-api-key")));
}

pub fn last() -> Seen {
    SEEN.lock().last().cloned().expect("kein Upstream-Request aufgezeichnet")
}

/// Multipart → JSON-Objekt: Textfelder als String, Dateien als ["FILE", Länge]; `_files` zählt Dateien je Feldname.
async fn mp_value(mut m: Multipart) -> Value {
    let mut o = Map::new();
    let mut counts = Map::new();
    while let Ok(Some(f)) = m.next_field().await {
        let name = f.name().unwrap_or("").to_string();
        let is_file = f.file_name().is_some();
        let b = f.bytes().await.unwrap_or_default();
        if is_file {
            let c = counts.get(&name).and_then(Value::as_i64).unwrap_or(0) + 1;
            counts.insert(name.clone(), json!(c));
            o.insert(name, json!(["FILE", b.len()]));
        } else {
            o.insert(name, json!(String::from_utf8_lossy(&b)));
        }
    }
    o.insert("_files".into(), Value::Object(counts));
    Value::Object(o)
}

fn jr(status: u16, v: Value) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), Json(v)).into_response()
}

fn raw(ct: &'static str, body: Vec<u8>) -> Response {
    ([("content-type", ct)], Bytes::from(body)).into_response()
}

/// App + Nutzer (exempt) + Roh-Key.
pub async fn app_key(email: &str) -> (TestApp, String, reqwest::Client) {
    let app = TestApp::spawn().await;
    let (_uid, _kid, key) = {
        let uid = db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,'user',1,1,?)",
            &[&email, &llmrouter::security::hash_password("geheim1234"), &llmrouter::core::now_ts()],
        );
        let raw = llmrouter::security::new_api_key();
        let kid = db::ex(
            "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
            &[&uid, &"t", &&raw[raw.len() - 4..], &llmrouter::security::hash_key(&raw), &llmrouter::core::now_ts()],
        );
        (uid, kid, raw)
    };
    (app, key, reqwest::Client::builder().no_proxy().build().expect("client"))
}

async fn post_json(app: &TestApp, c: &reqwest::Client, key: &str, path: &str, body: &Value) -> reqwest::Response {
    c.post(app.url(path)).bearer_auth(key).json(body).send().await.expect("POST")
}

pub fn part(data: &[u8], name: &str, ct: &str) -> reqwest::multipart::Part {
    reqwest::multipart::Part::bytes(data.to_vec()).file_name(name.to_string()).mime_str(ct).expect("mime")
}

pub async fn post_form(app: &TestApp, c: &reqwest::Client, key: &str, path: &str, form: reqwest::multipart::Form) -> reqwest::Response {
    c.post(app.url(path)).bearer_auth(key).multipart(form).send().await.expect("POST")
}

fn rebase(pid: i64, base: &str) -> String {
    let old = db::q1("SELECT base_url FROM providers WHERE id=?", &[&pid]).map(|r| r.str("base_url").to_string()).unwrap_or_default();
    db::ex("UPDATE providers SET base_url=? WHERE id=?", &[&base, &pid]);
    llmrouter::core::reset_caches();
    old
}

fn round8(x: f64) -> f64 {
    (x * 1e8).round() / 1e8
}

pub fn usage_row(gen_id: &str) -> db::Row {
    db::q1("SELECT * FROM usage WHERE gen_id=?", &[&gen_id]).expect("usage-Zeile")
}

// ------------------------------------------------------------------------------------------------ OpenAI direkt
fn oaim_router() -> Router {
    Router::new()
        .route("/oaim/v1/images/generations", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("img", b.clone(), &h);
            let n = b["n"].as_i64().unwrap_or(1) as usize;
            jr(200, json!({"created": 1, "data": vec![json!({"b64_json": "aGVsbG8="}); n.max(1)],
                "usage": {"input_tokens": 50, "input_tokens_details": {"text_tokens": 50, "image_tokens": 0}, "output_tokens": 4160,
                          "output_tokens_details": {"image_tokens": 4160, "text_tokens": 0}, "total_tokens": 4210}}))
        }))
        .route("/oaim/v1/images/edits", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("edit", b, &h);
            jr(200, json!({"data": [{"b64_json": "aGVsbG8="}], "usage": {"input_tokens": 1000, "input_tokens_details": {"text_tokens": 10, "image_tokens": 990},
                "output_tokens": 1000, "output_tokens_details": {"image_tokens": 1000}}}))
        }))
        .route("/oaim/v1/audio/speech", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("tts", b.clone(), &h);
            if b["stream_format"] == "sse" {
                let a = b64_enc(&[b"ID3".as_slice(), &[1u8; 1000]].concat());
                let body = format!("data: {}\n\ndata: {}\n\n", json!({"type": "speech.audio.delta", "audio": a}),
                    json!({"type": "speech.audio.done", "usage": {"input_tokens": 10, "output_tokens": 1000, "total_tokens": 1010}}));
                return raw("text/event-stream", body.into_bytes());
            }
            raw("audio/mpeg", [b"ID3".as_slice(), &[2u8; 1000]].concat())
        }))
        .route("/oaim/v1/audio/transcriptions", post(|h: HeaderMap, m: Multipart| async move {
            let d = mp_value(m).await;
            rec("stt", d.clone(), &h);
            if d["model"] == "whisper-1" {
                if d["response_format"] == "text" {
                    return raw("text/plain", b"hallo text".to_vec());
                }
                return jr(200, json!({"text": "hallo", "usage": {"type": "duration", "seconds": 60}}));
            }
            jr(200, json!({"text": "hallo", "usage": {"type": "tokens", "input_tokens": 1500,
                "input_token_details": {"text_tokens": 0, "audio_tokens": 1500}, "output_tokens": 100, "total_tokens": 1600}}))
        }))
}

/// OpenAI direkt (HTTP): Abrechnung exakt aus usage (Tokens/Zeichen/Sekunden), TTS-Token-Modelle per SSE, Edits, Text-Formate.
pub async fn openai(pid: i64) {
    let fake = FakeUpstream::spawn(oaim_router()).await;
    let old = rebase(pid, &format!("{}/oaim/v1", fake.base));
    SEEN.lock().clear();
    let (app, key, c) = app_key("e2e-oai@example.org").await;
    // Bild: Tokens × Preis (Text 5 $, Bild-Ausgabe 32 $ / 1M)
    let r = post_json(&app, &c, &key, "/v1/images", &json!({"model": "openai/gpt-image-1.5", "prompt": "Fuchs", "quality": "medium", "size": "1024x1024"})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    let want = round8((50.0 * 5.0 + 4160.0 * 32.0) / 1e6);
    assert_eq!((j["usage"]["cost"].clone(), j["data"][0]["media_type"].clone()), (json!(want), json!("image/png")));
    let (k, b, auth, _) = last();
    assert_eq!((k.as_str(), auth.as_deref()), ("img", Some("Bearer sk-oai")));
    assert_eq!(b, json!({"prompt": "Fuchs", "quality": "medium", "size": "1024x1024", "model": "gpt-image-1.5"}));
    let u = usage_row(j["id"].as_str().unwrap_or(""));
    assert_eq!(u.str("api_format"), "openai>openai:image");
    assert!((u.f64("upstream_cost") - want).abs() < 1e-12);
    let r = post_json(&app, &c, &key, "/v1/images", &json!({"model": "openai/gpt-image-1.5", "prompt": "bunt",
        "input_references": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]})).await;
    assert_eq!(r.status(), 200);
    let (k, b, ..) = last();
    assert_eq!((k.as_str(), b["images"].clone()), ("edit", json!([{"image_url": "data:image/png;base64,AAAA"}])));
    let j: Value = r.json().await.expect("json");
    assert_eq!(j["usage"]["cost"], json!(round8((10.0 * 5.0 + 990.0 * 8.0 + 1000.0 * 32.0) / 1e6)));
    // TTS: tts-1 pro Zeichen exakt; gpt-4o-mini-tts per SSE-usage
    let r = post_json(&app, &c, &key, "/v1/audio/speech", &json!({"model": "openai/tts-1", "input": "Hallo Welt", "voice": "nova"})).await;
    assert_eq!(r.status(), 200);
    let cost: f64 = r.headers()["x-llmrouter-cost"].to_str().unwrap_or("").parse().unwrap_or(-1.0);
    assert!(r.bytes().await.expect("bytes").starts_with(b"ID3\x02"));
    assert_eq!(cost, 10.0 * 15.0 / 1e6);
    assert!(last().1.get("stream_format").is_none());
    assert_eq!(post_json(&app, &c, &key, "/v1/audio/speech", &json!({"model": "openai/tts-1", "input": "x", "voice": "marin"})).await.status(), 400);
    let r = post_json(&app, &c, &key, "/v1/audio/speech", &json!({"model": "openai/gpt-4o-mini-tts", "input": "Hallo", "voice": "marin", "instructions": "fröhlich"})).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap_or("").starts_with("audio/mpeg"));
    let cost: f64 = r.headers()["x-llmrouter-cost"].to_str().unwrap_or("").parse().unwrap_or(-1.0);
    assert!(r.bytes().await.expect("bytes").starts_with(b"ID3\x01"));
    let b = last().1;
    assert_eq!((b["stream_format"].clone(), b["instructions"].clone()), (json!("sse"), json!("fröhlich")));
    assert_eq!(cost, round8((10.0 * 0.6 + 1000.0 * 12.0) / 1e6));
    // STT: Dauer-Modell exakt (60 s × 0,006 $/min), auch als Text; Token-Modell aus usage
    let wav = [b"ID3".as_slice(), &[0u8; 400]].concat();
    let form = |extra: &[(&str, &str)]| {
        let mut f = reqwest::multipart::Form::new().part("file", part(&wav, "a.mp3", "audio/mpeg"));
        for (k, v) in extra {
            f = f.text(k.to_string(), v.to_string());
        }
        f
    };
    let r = post_form(&app, &c, &key, "/v1/audio/transcriptions", form(&[("model", "openai/whisper-1")])).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.expect("json")["usage"]["cost"], json!(0.006));
    let r = post_form(&app, &c, &key, "/v1/audio/transcriptions", form(&[("model", "openai/whisper-1"), ("response_format", "text")])).await;
    assert_eq!(r.status(), 200);
    let gid = r.headers()["x-generation-id"].to_str().unwrap_or("").to_string();
    assert_eq!(r.text().await.expect("text"), "hallo text");
    assert!(usage_row(&gid).f64("cost") > 0.0);
    let r = post_form(&app, &c, &key, "/v1/audio/transcriptions", form(&[("model", "openai/gpt-4o-transcribe"), ("language", "de")])).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.expect("json")["usage"]["cost"], json!(round8((1500.0 * 2.5 + 100.0 * 10.0) / 1e6)));
    let b = last().1;
    assert_eq!((b["language"].clone(), b["response_format"].clone()), (json!("de"), json!("json")));
    rebase(pid, &old);
}

// ------------------------------------------------------------------------------------------------ Google direkt
fn gg_router() -> Router {
    Router::new().route("/gg/v1beta/models/{mc}", post(|Path(mc): Path<String>, h: HeaderMap, Json(b): Json<Value>| async move {
        rec(&mc, b, &h);
        if mc.contains("tts") {
            return jr(200, json!({"candidates": [{"content": {"parts": [{"inlineData": {"mimeType": "audio/L16;codec=pcm;rate=24000", "data": b64_enc(&[0u8, 1].repeat(2400))}}]}}],
                "usageMetadata": {"promptTokenCount": 8, "candidatesTokenCount": 250, "totalTokenCount": 258}}));
        }
        jr(200, json!({"candidates": [{"content": {"parts": [{"text": "hier"}, {"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}]}}],
            "usageMetadata": {"promptTokenCount": 20, "candidatesTokenCount": 1130, "thoughtsTokenCount": 100,
                              "candidatesTokensDetails": [{"modality": "IMAGE", "tokenCount": 1120}, {"modality": "TEXT", "tokenCount": 10}]}}))
    }))
}

/// Google direkt (HTTP): TTS (PCM→WAV) und Bild nativ mit x-goog-api-key, exakt aus usageMetadata.
pub async fn google(pid: i64) {
    let fake = FakeUpstream::spawn(gg_router()).await;
    let old = rebase(pid, &format!("{}/gg/v1beta/openai", fake.base));
    SEEN.lock().clear();
    let (app, key, c) = app_key("e2e-gg@example.org").await;
    let r = post_json(&app, &c, &key, "/v1/audio/speech", &json!({"model": "google/gemini-2.5-flash-preview-tts", "input": "Hallo", "voice": "Puck", "instructions": "Sag fröhlich"})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "audio/wav");
    let cost: f64 = r.headers()["x-llmrouter-cost"].to_str().unwrap_or("").parse().unwrap_or(-1.0);
    assert!(r.bytes().await.expect("bytes").starts_with(b"RIFF"));
    let (mc, b, auth, gk) = last();
    assert_eq!((mc.as_str(), gk.as_deref(), auth), ("gemini-2.5-flash-preview-tts:generateContent", Some("g-key"), None));
    assert_eq!(b["contents"][0]["parts"][0]["text"], "Sag fröhlich: Hallo");
    assert_eq!(cost, round8((8.0 * 0.5 + 250.0 * 10.0) / 1e6));
    assert_eq!(post_json(&app, &c, &key, "/v1/audio/speech", &json!({"model": "google/gemini-2.5-flash-preview-tts", "input": "x", "voice": "alloy"})).await.status(), 400);
    let r = post_json(&app, &c, &key, "/v1/images", &json!({"model": "google/nano-banana-pro-preview", "prompt": "Fuchs", "aspect_ratio": "16:9", "resolution": "2K",
        "input_references": [{"image_url": {"url": "data:image/jpeg;base64,AAAA"}}]})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert_eq!(j["data"][0]["b64_json"], "aGVsbG8=");
    assert_eq!(j["usage"]["cost"], json!(round8((20.0 * 2.0 + 1120.0 * 120.0 + 110.0 * 12.0) / 1e6)));
    let (mc, b, ..) = last();
    assert!(mc == "gemini-3-pro-image-preview:generateContent" || mc == "nano-banana-pro-preview:generateContent");
    assert_eq!(b["generationConfig"]["imageConfig"], json!({"aspectRatio": "16:9", "imageSize": "2K"}));
    assert_eq!(b["contents"][0]["parts"][1], json!({"inlineData": {"mimeType": "image/jpeg", "data": "AAAA"}}));
    assert_eq!(post_json(&app, &c, &key, "/v1/images", &json!({"model": "google/gemini-3-pro-image-preview", "prompt": "x", "resolution": "8K"})).await.status(), 400);
    rebase(pid, &old);
}

// ------------------------------------------------------------------------------------------------ Meta + Xiaomi
fn cmp_router() -> Router {
    Router::new()
        .route("/meta/v1/images/generations", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("gen", b.clone(), &h);
            let n = b["n"].as_i64().unwrap_or(1) as usize;
            jr(200, json!({"data": vec![json!({"b64_json": "aGVsbG8="}); n.max(1)], "output_format": "webp", "usage": {"input_tokens": 9000}}))
        }))
        .route("/meta/v1/images/edits", post(|h: HeaderMap, m: Multipart| async move {
            let d = mp_value(m).await;
            rec("edit", d, &h);
            jr(200, json!({"data": [{"b64_json": "aGVsbG8="}], "output_format": "webp"}))
        }))
        .route("/mimo/v1/chat/completions", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("asr", b, &h);
            jr(200, json!({"choices": [{"message": {"role": "assistant", "content": "ni hao"}}], "usage": {"prompt_tokens": 50, "completion_tokens": 3}}))
        }))
}

/// Meta Muse Image ($0.01 pro Bild, Edits multipart image[]) und Xiaomi MiMo-ASR (angefangene Sekunden × $0.074/h) per HTTP.
pub async fn meta_xiaomi(meta_pid: i64, xiaomi_pid: i64) {
    let fake = FakeUpstream::spawn(cmp_router()).await;
    let (old_m, old_x) = (rebase(meta_pid, &format!("{}/meta/v1", fake.base)), rebase(xiaomi_pid, &format!("{}/mimo/v1", fake.base)));
    SEEN.lock().clear();
    let (app, key, c) = app_key("e2e-meta@example.org").await;
    let r = post_json(&app, &c, &key, "/v1/images", &json!({"model": "meta/muse-image", "prompt": "Fuchs", "n": 2})).await; // Alias
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert_eq!((j["data"].as_array().map(Vec::len), j["usage"]["cost"].clone(), j["data"][0]["media_type"].clone()), (Some(2), json!(0.02), json!("image/webp")));
    assert_eq!(last().1, json!({"model": "muse-image-1.0", "prompt": "Fuchs", "n": 2}));
    let form = reqwest::multipart::Form::new().text("model", "meta/muse-image-1.0").text("prompt", "bunter")
        .part("image[]", part(b"\x89PNG1", "a.png", "image/png")).part("image[]", part(b"\x89PNG2", "b.png", "image/png"));
    let r = post_form(&app, &c, &key, "/v1/images/edits", form).await;
    assert_eq!(r.status(), 200);
    let (k, b, ..) = last();
    assert_eq!((k.as_str(), b["_files"]["image[]"].clone(), b["prompt"].clone(), b["model"].clone()), ("edit", json!(2), json!("bunter"), json!("muse-image-1.0")));
    assert_eq!(r.json::<Value>().await.expect("json")["usage"]["cost"], json!(0.01));
    assert_eq!(post_json(&app, &c, &key, "/v1/images", &json!({"model": "meta/muse-image-1.0", "prompt": "x", "n": 9})).await.status(), 400);
    // 1,5 s → 2 s berechnet
    let mut w = b"RIFF".to_vec();
    w.extend((36u32 + 48000).to_le_bytes());
    w.extend(b"WAVEfmt ");
    for x in [16u32.to_le_bytes().to_vec(), 1u16.to_le_bytes().to_vec(), 1u16.to_le_bytes().to_vec(), 16000u32.to_le_bytes().to_vec(), 32000u32.to_le_bytes().to_vec(),
              2u16.to_le_bytes().to_vec(), 16u16.to_le_bytes().to_vec(), b"data".to_vec(), 48000u32.to_le_bytes().to_vec(), vec![0u8; 48000]] {
        w.extend(x);
    }
    let form = reqwest::multipart::Form::new().text("model", "xiaomi/mimo-v2.5-asr").text("language", "zh").part("file", part(&w, "a.wav", "audio/wav"));
    let r = post_form(&app, &c, &key, "/v1/audio/transcriptions", form).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert_eq!((j["text"].clone(), j["usage"]["cost"].clone()), (json!("ni hao"), json!(0.00004112))); // 2 × 0,074 $/h → AUFgerundet
    let (k, b, ..) = last();
    assert_eq!((k.as_str(), b["asr_options"].clone(), b["model"].clone()), ("asr", json!({"language": "zh"}), json!("mimo-v2.5-asr")));
    assert!(b["messages"][0]["content"][0]["input_audio"]["data"].as_str().unwrap_or("").starts_with("data:audio/wav;base64,UklGR"));
    rebase(meta_pid, &old_m);
    rebase(xiaomi_pid, &old_x);
}

// ------------------------------------------------------------------------------------------------ DeepInfra
fn di_router() -> Router {
    Router::new().route("/di/v1/inference/{a}/{b}", post(|Path((a, b)): Path<(String, String)>, h: HeaderMap, body: Bytes| async move {
        let mid = format!("{a}/{b}");
        let ct = hdr(&h, "content-type").unwrap_or_default();
        let jb: Value = if ct.starts_with("multipart/") {
            // Dateien/Felder grob auslesen: Namen + Textwerte genügen für die Prüfung
            let s = String::from_utf8_lossy(&body).into_owned();
            let mut o = Map::new();
            for part in s.split("Content-Disposition: form-data; name=\"").skip(1) {
                let name = part.split('"').next().unwrap_or("").to_string();
                let is_file = part.split("\r\n\r\n").next().unwrap_or("").contains("filename=");
                let val = part.split("\r\n\r\n").nth(1).unwrap_or("").split("\r\n--").next().unwrap_or("").to_string();
                o.insert(name, if is_file { json!(["FILE", val.len()]) } else { json!(val) });
            }
            Value::Object(o)
        } else {
            serde_json::from_slice(&body).unwrap_or(Value::Null)
        };
        rec(&mid, jb.clone(), &h);
        let st = json!({"status": "succeeded"});
        let with = |c: f64| { let mut s = st.clone(); s["cost"] = json!(c); s };
        if mid.starts_with("black-forest") {
            let n = jb["num_images"].as_i64().unwrap_or(1) as usize;
            return jr(200, json!({"images": vec![json!("data:image/png;base64,aGVsbG8="); n], "inference_status": with(0.0123)}));
        }
        match mid.as_str() {
            "Acme/Img-Edit" => jr(200, json!({"images": ["data:image/webp;base64,aGVsbG8="], "inference_status": with(0.04)})),
            "Wan-AI/Wan9-T2V" => jr(200, json!({"video_url": "https://cdn.example/vid.mp4", "inference_status": with(0.5)})),
            "hexgrad/Kokoro-test" => jr(200, json!({"audio": format!("data:audio/mpeg;base64,{}", b64_enc(&[b"ID3".as_slice(), &[0u8; 2000]].concat())),
                "output_format": "mp3", "inference_status": with(0.00001)})),
            "openai/whisper-test" => jr(200, json!({"text": "hallo welt", "duration": 1.0, "language": "de", "inference_status": with(0.000125)})),
            "Qwen/Rerank-test" => jr(200, json!({"scores": [0.1, 0.9], "input_tokens": 12, "inference_status": with(0.0000001)})),
            _ => jr(404, json!({"detail": "unbekannt"})),
        }
    }))
}

/// DeepInfra (HTTP): exakte Kosten (inference_status.cost), Video als Hintergrund-Job, URL bleibt intern, verwaiste Jobs ohne Kosten.
pub async fn deepinfra(route_id_wan: i64) {
    let fake = FakeUpstream::spawn(di_router()).await;
    llmrouter::media_direct::set_di_api(Some(format!("{}/di", fake.base)));
    SEEN.lock().clear();
    let (app, key, c) = app_key("e2e-di@example.org").await;
    // Bild: n → num_images, size → width/height, seed durchgereicht, Kosten exakt laut DeepInfra
    let r = post_json(&app, &c, &key, "/v1/images", &json!({"model": "black-forest-labs/flux-9-test", "prompt": "Fuchs", "n": 2, "size": "1024x768", "seed": 7})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let j: Value = r.json().await.expect("json");
    assert_eq!((j["data"].as_array().map(Vec::len), j["data"][0]["b64_json"].clone(), j["usage"]["cost"].clone(), j["provider"].clone()), (Some(2), json!("aGVsbG8="), json!(0.0123), json!("DeepInfra")));
    let (mid, ob, auth, _) = last();
    assert_eq!((mid.as_str(), auth.as_deref()), ("black-forest-labs/FLUX-9-test", Some("Bearer di-key")));
    assert_eq!(ob, json!({"prompt": "Fuchs", "num_images": 2, "width": 1024, "height": 768, "seed": 7}));
    let u = usage_row(j["id"].as_str().unwrap_or(""));
    assert_eq!((u.f64("cost"), u.f64("upstream_cost"), u.str("api_format"), u.f64("media_units")), (0.0123, 0.0123, "openai>deepinfra:image", 2.0));
    // Pflichtfeld fehlt → 400 ohne Upstream-Call; mit Bild + Maske (multipart wie OpenAI) → ok
    let n0 = SEEN.lock().len();
    let r = post_json(&app, &c, &key, "/v1/images", &json!({"model": "acme/img-edit", "prompt": "weg damit"})).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap_or_default().contains("image"));
    assert_eq!(SEEN.lock().len(), n0);
    let form = reqwest::multipart::Form::new().text("model", "acme/img-edit").text("prompt", "weg")
        .part("image", part(b"\x89PNG....", "a.png", "image/png")).part("mask", part(b"\x89PNGm", "m.png", "image/png"));
    let r = post_form(&app, &c, &key, "/v1/images/edits", form).await;
    assert_eq!(r.status(), 200);
    let b = last().1;
    assert!(b["image"].as_str().unwrap_or("").starts_with("data:image/png;base64,") && b["mask"].as_str().unwrap_or("").starts_with("data:image/png;base64,"), "{b}");
    let j: Value = r.json().await.expect("json");
    assert_eq!((j["usage"]["cost"].clone(), j["data"][0]["media_type"].clone()), (json!(0.04), json!("image/webp")));
    // Sprachausgabe: voice → preset_voice (Liste), Format, Audio-Bytes aus der Data-URL
    let r = post_json(&app, &c, &key, "/v1/audio/speech", &json!({"model": "hexgrad/kokoro-test", "input": "Hallo", "voice": "am_adam", "response_format": "mp3"})).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap_or("").starts_with("audio/mpeg"));
    let cost: f64 = r.headers()["x-llmrouter-cost"].to_str().unwrap_or("").parse().unwrap_or(-1.0);
    assert!(r.bytes().await.expect("bytes").starts_with(b"ID3"));
    assert_eq!(last().1, json!({"text": "Hallo", "preset_voice": ["am_adam"], "output_format": "mp3"}));
    assert_eq!(cost, 0.00001);
    // Transkription: Upload als multipart an DeepInfra (Binärfeld laut Schema)
    let form = reqwest::multipart::Form::new().text("model", "openai/whisper-test").text("language", "de")
        .part("file", part(&[b"ID3".as_slice(), &[0u8; 5000]].concat(), "a.mp3", "audio/mpeg"));
    let r = post_form(&app, &c, &key, "/v1/audio/transcriptions", form).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert_eq!((j["text"].clone(), j["usage"]["cost"].clone()), (json!("hallo welt"), json!(0.000125)));
    let b = last().1;
    assert_eq!((b["audio"][0].clone(), b["language"].clone(), b["task"].clone()), (json!("FILE"), json!("de"), json!("transcribe")));
    let form = reqwest::multipart::Form::new().text("model", "openai/whisper-test").text("language", "xx")
        .part("file", part(&[b"ID3".as_slice(), &[0u8; 500]].concat(), "a.mp3", "audio/mpeg"));
    let r = post_form(&app, &c, &key, "/v1/audio/transcriptions", form).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap_or_default().contains("language"));
    // Rerank: scores → sortierte results
    let r = post_json(&app, &c, &key, "/v1/rerank", &json!({"model": "qwen/rerank-test", "query": "q", "documents": ["a", "b"], "return_documents": true})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert_eq!((j["results"][0]["index"].clone(), j["results"][1]["index"].clone(), j["results"][0]["document"].clone()), (json!(1), json!(0), json!({"text": "b"})));
    assert_eq!(last().1, json!({"queries": ["q"], "documents": ["a", "b"]}));
    assert_eq!(j["usage"]["cost"], json!(1e-7));
    // Video: Größe aus Auflösung + Seitenverhältnis, Hintergrund-Job, exakte Kosten, URL bleibt intern
    let r = post_json(&app, &c, &key, "/v1/videos", &json!({"model": "wan-ai/wan9-t2v", "prompt": "Wellen", "duration": 5, "resolution": "720p", "aspect_ratio": "16:9"})).await;
    assert_eq!(r.status(), 202);
    let vid = r.json::<Value>().await.expect("json")["id"].as_str().unwrap_or("").to_string();
    let est = db::q1("SELECT est_cost FROM videos WHERE id=?", &[&vid]).expect("v").f64("est_cost");
    assert!((est - 0.75).abs() < 1e-9, "{est}"); // teuerste Zeile × Dauer
    let mut j = Value::Null;
    for _ in 0..50 {
        j = c.get(app.url(&format!("/v1/videos/{vid}"))).bearer_auth(&key).send().await.expect("GET").json().await.expect("json");
        if ["completed", "failed"].contains(&j["status"].as_str().unwrap_or("")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(j["status"] == "completed" && j["usage"]["cost"] == json!(0.5) && !j.to_string().contains("cdn.example"), "{j}");
    assert_eq!(last().1, json!({"prompt": "Wellen", "duration": 5, "size": "1280*720"}));
    assert_eq!(db::q1("SELECT result_url FROM videos WHERE id=?", &[&vid]).expect("v").str("result_url"), "https://cdn.example/vid.mp4");
    let s = db::q1("SELECT SUM(cost) c, COUNT(*) n FROM usage WHERE gen_id=?", &[&vid]).expect("u");
    assert_eq!((s.f64("c"), s.i64("n")), (0.5, 1));
    assert_eq!(post_json(&app, &c, &key, "/v1/videos", &json!({"model": "wan-ai/wan9-t2v", "prompt": "x", "resolution": "4k"})).await.status(), 400);
    // verwaister Job (Neustart) → fehlgeschlagen, nichts berechnet
    let uid = db::q1("SELECT user_id FROM videos WHERE id=?", &[&vid]).expect("v").i64("user_id");
    db::ex("INSERT INTO videos(id,user_id,model,route_id,upstream_id,status,created_at,booked) VALUES('vid_lost',?,?,?,'di-vid_lost','in_progress',?,0)",
        &[&uid, &"wan-ai/wan9-t2v", &route_id_wan, &(llmrouter::core::now_ts() - 300.0)]);
    llmrouter::media_video::run_once(&app.state).await;
    let lost = db::q1("SELECT status, cost FROM videos WHERE id='vid_lost'", &[]).expect("lost");
    assert_eq!((lost.str("status"), lost.f64("cost")), ("failed", 0.0));
    // Discovery ohne interne Felder
    let im: Value = c.get(app.url("/v1/images/models")).send().await.expect("get").json().await.expect("json");
    let ep = im["data"].as_array().and_then(|a| a.iter().find(|m| m["id"] == "black-forest-labs/flux-9-test")).map(|m| m["endpoints"][0].clone()).unwrap_or(Value::Null);
    assert_eq!(ep["provider_name"], "DeepInfra");
    assert!(ep["pricing"].get("schema").is_none() && ep["pricing"].get("api").is_none());
    llmrouter::media_direct::set_di_api(None);
}
