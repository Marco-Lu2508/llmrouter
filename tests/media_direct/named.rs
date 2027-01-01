//! Gegenstücke gleichen Namens zu den Python-Tests aus tests/test_app.py (Sync gegen FakeUpstream, Request-Bau und
//! Kostenrechnung direkt über die öffentlichen Funktionen). Der HTTP-End-to-End-Teil über /v1/images, /v1/audio/*,
//! /v1/rerank, /v1/videos steht in e2e.rs und wird aus den Tests hier aufgerufen.
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use llmrouter::db::{self, RowExt};
use llmrouter::media_direct as md;
use llmrouter::media_direct::py;
use llmrouter::openrouter::util::now;
use llmrouter::security;
use serde_json::{Value, json};

use super::vectors::SERIAL;
use crate::common::{FakeUpstream, init_env};

fn clean() {
    init_env();
    for t in ["routes", "models", "providers"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
}

fn provider(name: &str, label: &str, base: &str, key: &str) -> i64 {
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,'openai',?,?,1,?)",
        &[&name, &label, &base, &security::encrypt(key), &now()],
    )
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().expect("client")
}

fn rt_of(provider_id: i64, um: &str) -> db::Row {
    let mut r = db::q1("SELECT r.*, p.base_url AS base_url, p.api_key_enc AS api_key_enc FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.provider_id=? AND r.upstream_model=?", &[&provider_id, &um]).expect("Route");
    r.insert("plabel".into(), json!("L"));
    r
}

fn model_om(slug: &str) -> Option<String> {
    db::q1("SELECT output_modalities FROM models WHERE slug=?", &[&slug]).map(|r| r.str("output_modalities").to_string())
}

fn round8(x: f64) -> f64 {
    (x * 1e8).round() / 1e8
}

type Extra = Arc<Mutex<Vec<String>>>;

async fn oaim_models(State(extra): State<Extra>) -> Json<Value> {
    let mut ids: Vec<String> = ["gpt-image-1.5", "tts-1", "gpt-4o-mini-tts", "whisper-1", "gpt-4o-transcribe", "gpt-6-luna", "gpt-image-9-unbekannt"].iter().map(|s| s.to_string()).collect();
    ids.extend(extra.lock().map(|g| g.clone()).unwrap_or_default());
    Json(json!({"data": ids.iter().map(|x| json!({"id": x})).collect::<Vec<_>>()}))
}

/// OpenAI direkt: Routen nur für Modelle aus Liste ∩ Preistabelle, Abrechnung exakt aus usage (Tokens/Zeichen/Sekunden),
/// TTS-Token-Modelle per SSE (usage), Edits als JSON mit images[], Text-Formate bei Dauer-Modellen exakt.
#[tokio::test]
async fn test_openai_direct_media() {
    let _g = SERIAL.lock().await;
    clean();
    let extra: Extra = Arc::new(Mutex::new(Vec::new()));
    let fake = FakeUpstream::spawn(Router::new().route("/oaim/v1/models", get(oaim_models)).with_state(extra.clone())).await;
    let pid = provider("oai-media", "OpenAI", &format!("{}/oaim/v1", fake.base), "sk-oai");
    let c = client();
    let res = md::sync_openai(&c, Some(pid)).await;
    assert_eq!(res["routes"], 5, "{res:?}");
    assert_eq!(res["off"], 0);
    assert!(res["new_models"].as_i64().unwrap_or(0) >= 2, "{res:?}"); // 2 ohne Preistabelle / unbekannt → nie
    assert!(db::q1("SELECT 1 FROM models WHERE slug='openai/chat-latest'", &[]).is_none()); // nicht in der Modell-Liste → nicht anlegen
    assert_eq!(model_om("openai/tts-1").as_deref(), Some("speech"));
    assert!(db::q1("SELECT 1 FROM models WHERE slug='openai/gpt-image-9-unbekannt'", &[]).is_none());
    // Bild: Tokens × Preis (Text 5 $, Bild-Ausgabe 32 $ / 1M)
    let rt = rt_of(pid, "gpt-image-1.5");
    let usage = json!({"input_tokens": 50, "input_tokens_details": {"text_tokens": 50, "image_tokens": 0}, "output_tokens": 4160,
                       "output_tokens_details": {"image_tokens": 4160, "text_tokens": 0}, "total_tokens": 4210});
    let want = round8((50.0 * 5.0 + 4160.0 * 32.0) / 1e6);
    assert_eq!(round8(md::oai_cost(&rt, "image", Some(&usage), 0, 0.0).unwrap_or(-1.0)), want);
    let req = md::build(&rt, "image", &json!({"model": "openai/gpt-image-1.5", "prompt": "Fuchs", "quality": "medium", "size": "1024x1024"}), None).expect("build");
    assert_eq!(req.url, format!("{}/oaim/v1/images/generations", fake.base));
    assert_eq!(req.json_body, Some(json!({"prompt": "Fuchs", "quality": "medium", "size": "1024x1024", "model": "gpt-image-1.5"})));
    // Edit: JSON mit images[]
    let body = json!({"model": "openai/gpt-image-1.5", "prompt": "bunt", "input_references": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]});
    let req = md::build(&rt, "image", &body, None).expect("build");
    assert!(req.url.ends_with("/images/edits"));
    assert_eq!(req.json_body.as_ref().map(|b| b["images"].clone()), Some(json!([{"image_url": "data:image/png;base64,AAAA"}])));
    let u2 = json!({"input_tokens": 1000, "input_tokens_details": {"text_tokens": 10, "image_tokens": 990}, "output_tokens": 1000, "output_tokens_details": {"image_tokens": 1000}});
    assert_eq!(round8(md::oai_cost(&rt, "image", Some(&u2), 0, 0.0).unwrap_or(-1.0)), round8((10.0 * 5.0 + 990.0 * 8.0 + 1000.0 * 32.0) / 1e6));
    // TTS: tts-1 pro Zeichen exakt; gpt-4o-mini-tts per SSE-usage (Text 0,60 $ + Audio 12 $ / 1M)
    let t1 = rt_of(pid, "tts-1");
    assert_eq!(md::oai_cost(&t1, "speech", None, 10, 0.0).map(round8), Some(10.0 * 15.0 / 1e6)); // media_api rundet auf 8 Stellen
    let b1 = md::build(&t1, "speech", &json!({"model": "openai/tts-1", "input": "Hallo Welt", "voice": "nova"}), None).expect("tts");
    assert!(b1.json_body.as_ref().is_some_and(|b| b.get("stream_format").is_none()));
    assert!(md::build(&t1, "speech", &json!({"input": "x", "voice": "marin"}), None).is_err());
    let tm = rt_of(pid, "gpt-4o-mini-tts");
    let b2 = md::build(&tm, "speech", &json!({"input": "Hallo", "voice": "marin", "instructions": "fröhlich"}), None).expect("tts");
    let jb = b2.json_body.unwrap_or(Value::Null);
    assert_eq!((jb["stream_format"].clone(), jb["instructions"].clone()), (json!("sse"), json!("fröhlich")));
    let sse = format!("data: {}\n\ndata: {}\n\n", json!({"type": "speech.audio.delta", "audio": py::b64_enc(&[b"ID3".as_slice(), &[1u8; 1000]].concat())}),
                      json!({"type": "speech.audio.done", "usage": {"input_tokens": 10, "output_tokens": 1000, "total_tokens": 1010}}));
    let (audio, usage) = md::parse_sse_audio(sse.as_bytes());
    assert!(audio.starts_with(b"ID3\x01"));
    assert_eq!(round8(md::oai_cost(&tm, "speech", usage.as_ref(), 5, 0.0).unwrap_or(-1.0)), round8((10.0 * 0.6 + 1000.0 * 12.0) / 1e6));
    // STT: Dauer-Modell exakt (60 s × 0,006 $/min), Token-Modell aus usage
    let wh = rt_of(pid, "whisper-1");
    let du = json!({"type": "duration", "seconds": 60});
    assert_eq!(round8(md::oai_cost(&wh, "transcription", Some(&du), 0, 0.0).unwrap_or(-1.0)), 0.006);
    assert!(md::oai_cost(&wh, "transcription", None, 0, 0.0).is_some_and(|c| c >= 0.0));
    let t4 = rt_of(pid, "gpt-4o-transcribe");
    let tu = json!({"type": "tokens", "input_tokens": 1500, "input_token_details": {"text_tokens": 0, "audio_tokens": 1500}, "output_tokens": 100, "total_tokens": 1600});
    assert_eq!(round8(md::oai_cost(&t4, "transcription", Some(&tu), 0, 0.0).unwrap_or(-1.0)), round8((1500.0 * 2.5 + 100.0 * 10.0) / 1e6));
    let tb = md::build(&t4, "transcription", &json!({"language": "de"}), Some((b"ID3\0\0", "mp3"))).expect("stt");
    let data = tb.data.unwrap_or_default();
    assert_eq!((data["language"].clone(), data["response_format"].clone()), (json!("de"), json!("json")));
    // End-to-End über POST /v1/images, /v1/audio/speech, /v1/audio/transcriptions (usage.cost, x-llmrouter-cost, usage-Zeile)
    crate::e2e::openai(pid).await;
    // chat-latest (Text) – nur wenn OpenAI es listet; verschwindet es, geht die Route aus
    extra.lock().map(|mut g| g.push("chat-latest".into())).ok();
    md::sync_openai(&c, Some(pid)).await;
    let rt = db::q1("SELECT r.* FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug='openai/chat-latest' AND r.provider_id=?", &[&pid]).expect("chat-latest");
    assert_eq!((rt.f64("price_in"), rt.f64("price_out"), rt.f64("price_cache_read"), rt.i64("context_length")), (5.0, 30.0, 0.5, 400000));
    extra.lock().map(|mut g| g.clear()).ok();
    md::sync_openai(&c, Some(pid)).await;
    assert_eq!(db::q1("SELECT enabled FROM routes WHERE id=?", &[&rt.i64("id")]).map(|r| r.i64("enabled")), Some(0));
    clean();
}

const GG_NAMES: [&str; 9] = ["gemini-3.8-flash", "gemini-flash-latest", "gemini-pro-latest", "gemini-robotics-er-2-preview", "gemini-2.5-flash-preview-tts",
    "gemini-3.8-flash-tts", "gemini-3-pro-image-preview", "nano-banana-pro-preview", "gemma-4-31b-it"];

async fn gg_models(headers: axum::http::HeaderMap, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> Json<Value> {
    let l = |a: &[&str]| json!(a.iter().map(|n| json!({"name": format!("models/{n}")})).collect::<Vec<_>>());
    if q.get("pageToken").map(String::as_str) == Some("p2") {
        return Json(json!({"models": l(&GG_NAMES[5..])}));
    }
    assert_eq!(headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()), Some("g-key"));
    Json(json!({"models": l(&GG_NAMES[..5]), "nextPageToken": "p2"}))
}

/// Google direkt: Liste mit Seiten, -latest-Aliase teuerste Familie inkl. Erhöhung, Robotics mit Stichtag, TTS (PCM→WAV) und
/// Bild nativ mit x-goog-api-key, exakt aus usageMetadata; Stichtag-Preis greift; Alias nano-banana-pro-preview → selbes Modell.
#[tokio::test]
async fn test_google_direct_media() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = FakeUpstream::spawn(Router::new().route("/gg/v1beta/models", get(gg_models))).await;
    let pid = provider("gg-media", "Google", &format!("{}/gg/v1beta/openai", fake.base), "g-key");
    let m38 = db::ex("INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities,supported_params) VALUES('google/gemini-3.8-flash','G 3.8 Flash','google',1,?,'text','text,image','tools,reasoning')", &[&now()]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,context_length,max_output,price_cache_write) VALUES(?,?,?,0,1,0.75,3.75,1048576,65536,0.04)", &[&m38, &pid, &"gemini-3.8-flash"]);
    let c = client();
    let res = md::sync_google(&c, Some(pid)).await;
    assert_eq!(res["routes"], 3 + 4, "{res:?}"); // Gemma (kein Paid-Preis) nie
    assert!(res["new_models"].as_i64().unwrap_or(0) >= 3);
    let r = db::q1("SELECT r.* FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug='google/gemini-flash-latest' AND r.provider_id=?", &[&pid]).expect("route");
    assert_eq!((r.f64("price_in"), r.f64("price_out"), r.f64("price_in_next"), r.f64("price_out_next")), (0.75, 3.75, 1.5, 7.5));
    assert_eq!(r.f64("price_change_at"), md::JAN_2027);
    assert_eq!(db::q1("SELECT supported_params FROM models WHERE slug='google/gemini-flash-latest'", &[]).map(|r| r.str("supported_params").to_string()).as_deref(), Some("tools,reasoning"));
    let r = db::q1("SELECT r.* FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug='google/gemini-pro-latest'", &[]).expect("pro");
    assert_eq!((r.i64("long_threshold"), r.f64("price_in_long")), (200000, 4.0));
    assert!(db::q1("SELECT 1 FROM models WHERE slug='google/gemma-4-31b-it'", &[]).is_none());
    let al = db::q1("SELECT aliases FROM models WHERE slug='google/gemini-3-pro-image-preview'", &[]).map(|r| r.str("aliases").to_string()).unwrap_or_default();
    assert!(al.contains("nano-banana-pro-preview"));
    assert!(db::q1("SELECT 1 FROM models WHERE slug='google/nano-banana-pro-preview'", &[]).is_none());
    // TTS: Stimme + Anweisung, Kosten = Tokens × Preis (Text 0,50 $, Audio 10 $ / 1M)
    let tts = rt_of(pid, "gemini-2.5-flash-preview-tts");
    let rq = md::build(&tts, "speech", &json!({"input": "Hallo", "voice": "Puck", "instructions": "Sag fröhlich"}), None).expect("tts");
    assert_eq!(rq.url, format!("{}/gg/v1beta/models/gemini-2.5-flash-preview-tts:generateContent", fake.base));
    let jb = rq.json_body.unwrap_or(Value::Null);
    assert_eq!(jb["contents"][0]["parts"][0]["text"], "Sag fröhlich: Hallo");
    assert_eq!(jb["generationConfig"]["speechConfig"]["voiceConfig"]["prebuiltVoiceConfig"]["voiceName"], "Puck");
    let d = json!({"candidates": [], "usageMetadata": {"promptTokenCount": 8, "candidatesTokenCount": 250, "totalTokenCount": 258}});
    assert_eq!(round8(md::g_usage_cost(&tts, "speech", &d).unwrap_or(-1.0)), round8((8.0 * 0.5 + 250.0 * 10.0) / 1e6));
    assert!(md::build(&tts, "speech", &json!({"input": "x", "voice": "alloy"}), None).is_err());
    assert_eq!(md::pcm_to_wav(&[0u8; 4800], 24000)[..4], *b"RIFF");
    // Stichtag-Preis (3.8 Flash TTS: ab 2027 doppelt)
    let rt = rt_of(pid, "gemini-3.8-flash-tts");
    let mp = md::media_pricing_of(&rt);
    assert_eq!(md::gtok(&mp, Some(md::JAN_2027 - 1.0))["audio_out"], 9.0);
    assert_eq!(md::gtok(&mp, Some(md::JAN_2027 + 1.0))["audio_out"], 18.0);
    // Bild: Bild-Tokens 120 $, Text+Denken 12 $, Eingabe 2 $ / 1M; Referenzbild als inlineData
    let im = rt_of(pid, "gemini-3-pro-image-preview");
    let body = json!({"model": "google/nano-banana-pro-preview", "prompt": "Fuchs", "aspect_ratio": "16:9", "resolution": "2K", "input_references": [{"image_url": {"url": "data:image/jpeg;base64,AAAA"}}]});
    let jb = md::build(&im, "image", &body, None).expect("img").json_body.unwrap_or(Value::Null);
    assert_eq!(jb["generationConfig"]["imageConfig"], json!({"aspectRatio": "16:9", "imageSize": "2K"}));
    assert_eq!(jb["contents"][0]["parts"][1], json!({"inlineData": {"mimeType": "image/jpeg", "data": "AAAA"}}));
    let gd = json!({"candidates": [{"content": {"parts": [{"text": "hier"}, {"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}]}}],
                    "usageMetadata": {"promptTokenCount": 20, "candidatesTokenCount": 1130, "thoughtsTokenCount": 100,
                                      "candidatesTokensDetails": [{"modality": "IMAGE", "tokenCount": 1120}, {"modality": "TEXT", "tokenCount": 10}]}});
    assert_eq!(md::g_parts(&gd)[0]["data"], "aGVsbG8=");
    assert_eq!(round8(md::g_usage_cost(&im, "image", &gd).unwrap_or(-1.0)), round8((20.0 * 2.0 + 1120.0 * 120.0 + 110.0 * 12.0) / 1e6));
    assert!(md::build(&im, "image", &json!({"prompt": "x", "resolution": "8K"}), None).is_err());
    // End-to-End über POST /v1/audio/speech und /v1/images (x-llmrouter-cost, usage.cost, Header x-goog-api-key)
    crate::e2e::google(pid).await;
    clean();
}

/// Meta Muse Image ($0.01 pro geliefertem Bild, Edits multipart image[]) und Xiaomi MiMo-ASR (chat/completions + input_audio,
/// angefangene Sekunden × $0.074/h); TTS 'gratis' → nie angeboten.
#[tokio::test]
async fn test_meta_xiaomi_direct_media() {
    let _g = SERIAL.lock().await;
    clean();
    let ids = |xs: &[&str]| Json(json!({"data": xs.iter().map(|x| json!({"id": x})).collect::<Vec<_>>()}));
    let (m, x) = (ids(&["muse-image-1.0", "muse-spark-1.3", "sam-3.1"]), ids(&["mimo-v2.5-asr", "mimo-v2.5-tts", "mimo-v2.6-flash"]));
    let app = Router::new().route("/meta/v1/models", get(move || { let m = m.clone(); async move { m } })).route("/mimo/v1/models", get(move || { let x = x.clone(); async move { x } }));
    let fake = FakeUpstream::spawn(app).await;
    let mp_id = provider("meta-m", "Meta", &format!("{}/meta/v1", fake.base), "m-key");
    let xp_id = provider("mimo-m", "Xiaomi", &format!("{}/mimo/v1", fake.base), "x-key");
    let c = client();
    let (rm, rx) = (md::sync_meta(&c, Some(mp_id)).await, md::sync_xiaomi(&c, Some(xp_id)).await);
    assert_eq!((rm["routes"].clone(), rx["routes"].clone()), (json!(1), json!(1)), "{rm:?} {rx:?}");
    assert!(db::q1("SELECT 1 FROM models WHERE slug='xiaomi/mimo-v2.5-tts'", &[]).is_none());
    assert!(db::q1("SELECT 1 FROM models WHERE slug='meta/muse-image-1.0' AND aliases LIKE '%meta/muse-image%'", &[]).is_some()); // Alias
    let meta = rt_of(mp_id, "muse-image-1.0");
    let rq = md::build(&meta, "image", &json!({"model": "meta/muse-image", "prompt": "Fuchs", "n": 2}), None).expect("gen");
    assert_eq!(rq.json_body, Some(json!({"model": "muse-image-1.0", "prompt": "Fuchs", "n": 2})));
    assert_eq!(md::estimate(&meta, "image", &json!({"n": 2}), 0.0, 0), 0.02);
    let edit = md::build(&meta, "image", &json!({"prompt": "bunter", "input_references": ["data:image/png;base64,AAAA", "data:image/png;base64,BBBB"]}), None).expect("edit");
    assert_eq!(edit.files.as_ref().map(Vec::len), Some(2));
    assert!(edit.files.iter().flatten().all(|f| f.field == "image[]"));
    assert!(md::build(&meta, "image", &json!({"prompt": "x", "n": 9}), None).is_err());
    // ASR: 1,5 s → 2 s berechnet, 2 × 0,074 $/h = 4,1111e-5 → AUFgerundet (das rundet media_api; hier: Schätzung = 2 s)
    let asr = rt_of(xp_id, "mimo-v2.5-asr");
    let wav = [b"RIFF".as_slice(), &[0u8; 40]].concat();
    let rq = md::build(&asr, "transcription", &json!({"model": "xiaomi/mimo-v2.5-asr", "language": "zh"}), Some((&wav, "wav"))).expect("asr");
    let jb = rq.json_body.unwrap_or(Value::Null);
    assert_eq!(jb["asr_options"], json!({"language": "zh"}));
    assert_eq!(jb["model"], "mimo-v2.5-asr");
    assert!(jb["messages"][0]["content"][0]["input_audio"]["data"].as_str().is_some_and(|s| s.starts_with("data:audio/wav;base64,UklGR")));
    let est = md::estimate(&asr, "transcription", &json!({}), 1.5, 0);
    assert!((est - 2.0 * 0.074 / 3600.0).abs() < 1e-15, "{est}");
    // End-to-End über POST /v1/images, /v1/images/edits (multipart), /v1/audio/transcriptions (usage.cost 0.00004112)
    crate::e2e::meta_xiaomi(mp_id, xp_id).await;
    clean();
}

fn di_items() -> Value {
    json!([
        {"model_name": "black-forest-labs/FLUX-9-test", "type": "text-to-image", "description": "Flux Test",
         "pricing": {"type": "image_units", "cents_per_image_unit": 0.5, "default_width": 1024, "default_height": 1024, "default_iterations": 4}},
        {"model_name": "Acme/Img-Edit", "type": "text-to-image", "pricing": {"type": "image_units", "cents_per_image_unit": 4.0}},
        {"model_name": "Acme/Free-Img", "type": "text-to-image", "pricing": {"type": "image_units", "cents_per_image_unit": 0}},
        {"model_name": "Acme/Old-Img", "type": "text-to-image", "deprecated": 1000, "pricing": {"type": "image_units", "cents_per_image_unit": 1}},
        {"model_name": "Wan-AI/Wan9-T2V", "type": "text-to-video",
         "pricing": {"type": "output_length", "cents_per_output_sec": 10, "table": {"rows": [["720P", "$0.10/s"], ["1080P", "$0.15/s"]]}}},
        {"model_name": "hexgrad/Kokoro-test", "type": "text-to-speech", "pricing": {"type": "input_character_length", "cents_per_input_chars": 0.0001}},
        {"model_name": "openai/whisper-test", "type": "automatic-speech-recognition", "pricing": {"type": "input_length", "cents_per_input_sec": 0.0075}},
        {"model_name": "Qwen/Rerank-test", "type": "reranker", "pricing": {"type": "input_tokens", "cents_per_input_token": 0.000005}},
        {"model_name": "meta/llama-x", "type": "text-generation", "pricing": {"type": "tokens", "cents_per_input_token": 0.00001}}
    ])
}

fn di_schema(mid: &str) -> Value {
    match mid {
        "black-forest-labs/FLUX-9-test" => json!({"required": ["prompt"], "properties": {"prompt": {"type": "string"}, "width": {"type": "integer", "minimum": 256, "maximum": 1440},
            "height": {"type": "integer"}, "num_images": {"type": "integer", "minimum": 1, "maximum": 4}, "seed": {"type": "integer"}, "webhook": {"type": "string"}}}),
        "Acme/Img-Edit" => json!({"required": ["image"], "properties": {"prompt": {"type": "string"}, "image": {"type": "string"}, "mask": {"type": "string"}}}),
        "Wan-AI/Wan9-T2V" => json!({"required": ["prompt"], "properties": {"prompt": {"type": "string"}, "size": {"type": "string", "enum": ["1280*720", "720*1280", "1920*1080"]},
            "duration": {"type": "integer", "minimum": 2, "maximum": 10}, "image": {"type": "string"}}}),
        "hexgrad/Kokoro-test" => json!({"required": ["text"], "definitions": {"V": {"enum": ["af_bella", "am_adam"]}, "F": {"enum": ["mp3", "wav"]}},
            "properties": {"text": {"type": "string"}, "preset_voice": {"type": "array", "items": {"$ref": "#/definitions/V"}}, "output_format": {"$ref": "#/definitions/F", "type": "string"}}}),
        "openai/whisper-test" => json!({"required": ["audio"], "properties": {"audio": {"type": "string", "format": "binary"}, "language": {"type": "string", "enum": ["de", "en"]}, "task": {"type": "string"}}}),
        "Qwen/Rerank-test" => json!({"required": ["queries", "documents"], "properties": {"queries": {"type": "array"}, "documents": {"type": "array"}}}),
        _ => json!({}),
    }
}

async fn di_detail(axum::extract::Path((a, b)): axum::extract::Path<(String, String)>) -> Json<Value> {
    let mid = format!("{a}/{b}");
    Json(json!({"model_name": mid, "in_schema": di_schema(&mid), "description": format!("Test {mid}")}))
}

/// DeepInfra-Medien direkt: Katalog aus /models/list + in_schema, 0-Cent/abgekündigt nie, Request-Übersetzung je Art,
/// Abrechnung = inference_status.cost (exakt), Video als Hintergrund-Job, verwaiste Jobs ohne Kosten.
#[tokio::test]
async fn test_deepinfra_media() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = FakeUpstream::spawn(Router::new().route("/di/models/{a}/{b}", get(di_detail))).await;
    md::set_di_api(Some(format!("{}/di", fake.base)));
    db::ex("INSERT OR IGNORE INTO models(slug,name,author,enabled,created_at,output_modalities) VALUES('openai/whisper-test','Chat','openai',1,0,'text')", &[]);
    let pid = provider("di-media", "DeepInfra", "https://api.deepinfra.com/v1/openai", "di-key");
    let p = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]).expect("Provider");
    let items: Vec<Value> = di_items().as_array().cloned().unwrap_or_default();
    let hdr = llmrouter::proxy::credentials::fixed_provider_headers(&p).await;
    let c = client();
    let res = md::sync_deepinfra(&c, &p, &items, &hdr).await;
    let g = |k: &str| res[k].as_i64().unwrap_or(-1);
    assert_eq!((g("image"), g("video"), g("speech"), g("transcription"), g("rerank"), g("skipped")), (2, 1, 1, 0, 1, 2), "{res:?}");
    assert_eq!(model_om("openai/whisper-test").as_deref(), Some("text")); // nie umstempeln
    db::ex("DELETE FROM models WHERE slug='openai/whisper-test'", &[]);
    let res = md::sync_deepinfra(&c, &p, &items, &hdr).await;
    assert_eq!(res["transcription"], 1, "{res:?}");
    for (slug, om) in [("black-forest-labs/flux-9-test", "image"), ("wan-ai/wan9-t2v", "video"), ("hexgrad/kokoro-test", "speech")] {
        assert_eq!(model_om(slug).as_deref(), Some(om), "{slug}");
    }
    assert!(model_om("acme/free-img").is_none() && model_om("acme/old-img").is_none()); // 0 Cent / abgekündigt → nie
    let rt = rt_of(pid, "black-forest-labs/FLUX-9-test");
    let mp: Value = serde_json::from_str(rt.str("media_pricing")).unwrap_or(Value::Null);
    assert_eq!(mp["api"], "deepinfra");
    assert_eq!(mp["items"][0]["price"], 0.005);
    assert!(mp["schema"]["properties"].get("webhook").is_none());
    let kk: Value = serde_json::from_str(rt_of(pid, "hexgrad/Kokoro-test").str("media_pricing")).unwrap_or(Value::Null);
    assert_eq!(kk["params"], json!({"voice": ["af_bella", "am_adam"], "response_format": ["mp3", "wav"]}));
    // Bild: n → num_images, size → width/height, seed durchgereicht
    let rq = md::build(&rt, "image", &json!({"model": "black-forest-labs/flux-9-test", "prompt": "Fuchs", "n": 2, "size": "1024x768", "seed": 7}), None).expect("img");
    assert_eq!(rq.url, format!("{}/di/v1/inference/black-forest-labs/FLUX-9-test", fake.base));
    assert_eq!(rq.json_body, Some(json!({"prompt": "Fuchs", "num_images": 2, "width": 1024, "height": 768, "seed": 7})));
    assert_eq!(md::cost_of(&json!({"inference_status": {"cost": 0.0123}})), Some(0.0123));
    // Pflichtfeld fehlt → 400 ohne Upstream-Call; mit Bild + Maske → ok
    let edit = rt_of(pid, "Acme/Img-Edit");
    let e = md::build(&edit, "image", &json!({"prompt": "weg damit"}), None).err().unwrap_or_default();
    assert!(e.contains("image"), "{e}");
    let ok = md::build(&edit, "image", &json!({"prompt": "weg", "input_references": ["data:image/png;base64,AAAA"], "mask": "data:image/png;base64,BBBB"}), None).expect("edit");
    assert_eq!(ok.json_body.as_ref().map(|b| (b["image"].clone(), b["mask"].clone())), Some((json!("data:image/png;base64,AAAA"), json!("data:image/png;base64,BBBB"))));
    // Sprachausgabe: voice → preset_voice (Liste), Format
    let tts = rt_of(pid, "hexgrad/Kokoro-test");
    let rq = md::build(&tts, "speech", &json!({"model": "hexgrad/kokoro-test", "input": "Hallo", "voice": "am_adam", "response_format": "mp3"}), None).expect("tts");
    assert_eq!(rq.json_body, Some(json!({"text": "Hallo", "preset_voice": ["am_adam"], "output_format": "mp3"})));
    let got = md::parse_audio(&json!({"audio": format!("data:audio/mpeg;base64,{}", py::b64_enc(b"ID3\0\0")), "output_format": "mp3"})).expect("audio");
    assert!(got.0.starts_with(b"ID3"));
    // Transkription: Upload als multipart (Binärfeld laut Schema)
    let stt = rt_of(pid, "openai/whisper-test");
    let rq = md::build(&stt, "transcription", &json!({"model": "openai/whisper-test", "language": "de"}), Some((b"ID3\0\0\0", "mp3"))).expect("stt");
    let d = rq.data.clone().unwrap_or_default();
    assert_eq!((rq.files.as_ref().map(Vec::len), d["language"].clone(), d["task"].clone()), (Some(1), json!("de"), json!("transcribe")));
    let e = md::build(&stt, "transcription", &json!({"language": "xx"}), Some((b"ID3\0", "mp3"))).err().unwrap_or_default();
    assert!(e.contains("language"), "{e}");
    // Rerank: scores → sortierte results
    let rr = rt_of(pid, "Qwen/Rerank-test");
    let rq = md::build(&rr, "rerank", &json!({"model": "qwen/rerank-test", "query": "q", "documents": ["a", "b"], "return_documents": true}), None).expect("rr");
    assert_eq!(rq.json_body, Some(json!({"queries": ["q"], "documents": ["a", "b"]})));
    let out = md::parse_rerank(&json!({"scores": [0.1, 0.9]}), &json!({"documents": ["a", "b"], "return_documents": true}));
    assert_eq!((out[0]["index"].clone(), out[0]["document"].clone()), (json!(1), json!({"text": "b"})));
    // Video: Größe aus Auflösung + Seitenverhältnis; Schätzung = teuerste Zeile × Dauer
    let vid = rt_of(pid, "Wan-AI/Wan9-T2V");
    let rq = md::build(&vid, "video", &json!({"model": "wan-ai/wan9-t2v", "prompt": "Wellen", "duration": 5, "resolution": "720p", "aspect_ratio": "16:9"}), None).expect("vid");
    assert_eq!(rq.json_body, Some(json!({"prompt": "Wellen", "duration": 5, "size": "1280*720"})));
    assert!((md::estimate(&vid, "video", &json!({"duration": 5}), 0.0, 0) - 0.75).abs() < 1e-9);
    assert!(md::build(&vid, "video", &json!({"prompt": "x", "resolution": "4k"}), None).is_err());
    // End-to-End über /v1/images, /v1/images/edits, /v1/audio/*, /v1/rerank, /v1/videos (Hintergrund-Job, Ergebnis-URL bleibt intern, verwaiste Jobs)
    crate::e2e::deepinfra(vid.i64("id")).await;
    // Modell verschwindet bei DeepInfra → Route aus
    let rest: Vec<Value> = items.iter().filter(|x| x["model_name"] != "Qwen/Rerank-test").cloned().collect();
    md::sync_deepinfra(&c, &p, &rest, &hdr).await;
    assert_eq!(db::q1("SELECT enabled FROM routes WHERE upstream_model='Qwen/Rerank-test'", &[]).map(|r| r.i64("enabled")), Some(0));
    md::set_di_api(None);
    clean();
}

#[test]
fn test_deepinfra_deprecated_iso() {
    assert_eq!(py::dep_ts(&json!("2026-02-26T08:32:52+00:00")), Some(1772094772.0));
    assert_eq!(py::dep_ts(&json!(1000)), Some(1000.0));
    for v in [json!(null), json!("kaputt"), json!(true), json!(0)] {
        assert_eq!(py::dep_ts(&v), None, "{v}");
    }
}
