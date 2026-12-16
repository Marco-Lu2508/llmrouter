//! Qwen Token Plan (native DashScope-API): Bild, Video (Task + Polling), Sprachausgabe, Spracherkennung über
//! /v1/images, /v1/videos, /v1/audio/* gegen einen Fake-Plan auf 127.0.0.1 – Request-Übersetzung, Abo zuerst (auch wenn
//! ein anderer Anbieter billiger ist), Abrechnung zum Listenpreis aus `usage`, Sync idempotent.
use axum::Json;
use axum::Router;
use axum::extract::Path;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use llmrouter::db::{self, RowExt};
use llmrouter::media_direct::dashscope;
use llmrouter::media_direct::py::b64_enc;
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::fix::*;

/// (Art, Body, Authorization, X-DashScope-Async)
type Seen = (String, Value, Option<String>, Option<String>);
static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());

fn hdr(h: &HeaderMap, k: &str) -> Option<String> {
    h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string)
}

fn rec(kind: &str, b: Value, h: &HeaderMap) {
    SEEN.lock().push((kind.to_string(), b, hdr(h, "authorization"), hdr(h, "x-dashscope-async")));
}

fn last(kind: &str) -> (Value, Option<String>, Option<String>) {
    let s = SEEN.lock();
    let x = s.iter().rev().find(|x| x.0 == kind).cloned().unwrap_or_else(|| panic!("kein {kind}-Request"));
    (x.1, x.2, x.3)
}

fn tp_router() -> Router {
    Router::new()
        .route("/api/v1/services/aigc/multimodal-generation/generation", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            let model = b["model"].as_str().unwrap_or("").to_string();
            rec(&model, b, &h);
            if model.contains("asr") {
                return Json(json!({"output": {"choices": [{"message": {"content": [{"text": "hallo welt"}]}}]}, "usage": {"duration": 3}}));
            }
            let img = format!("data:image/png;base64,{}", b64_enc(b"\x89PNGfake"));
            Json(json!({"output": {"choices": [
                {"finish_reason": "stop", "message": {"role": "assistant", "content": [{"image": img}]}},
                {"finish_reason": "stop", "message": {"role": "assistant", "content": [{"image": img}]}}]},
                "usage": {"output_image_count": 2, "output_image_type": "qima_output_2k", "input_image_count": 1, "input_image_type": "qima_input_2k",
                          "output_width": 2720, "output_height": 1536}}))
        }))
        .route("/api/v1/services/aigc/video-generation/video-synthesis", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("video", b, &h);
            Json(json!({"request_id": "r1", "output": {"task_id": "task-123", "task_status": "PENDING"}}))
        }))
        .route("/api/v1/tasks/{id}", get(|h: HeaderMap, Path(id): Path<String>| async move {
            rec("task", json!({"id": id}), &h);
            Json(json!({"output": {"task_id": id, "task_status": "SUCCEEDED", "video_url": "https://oss.example.invalid/v.mp4"},
                        "usage": {"duration": 5, "SR": 720, "video_count": 1}}))
        }))
        .route("/api/v1/services/audio/tts/SpeechSynthesizer", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("tts", b, &h);
            Json(json!({"output": {"audio": {"data": b64_enc(b"RIFFfakewav")}}, "usage": {"characters": 10}}))
        }))
        // Konkurrent (billiger, OpenRouter-Format) – darf nie gefragt werden, solange der Plan läuft
        .route("/or/api/v1/images", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("or-image", b, &h);
            Json(json!({"data": [{"b64_json": "aGk=", "media_type": "image/png"}], "usage": {"cost": 0.001}}))
        }))
}

#[tokio::test]
async fn test_tokenplan_media() {
    let _g = SERIAL.lock().await;
    clean();
    SEEN.lock().clear();
    let up = spawn(tp_router()).await;
    let env = Env::new("tp@example.org").await;
    let tp = provider("qwen-tokenplan", "Qwen Token Plan (Abo)", "openai", &format!("{}/compatible-mode/v1", up.base), "sk-sp-test", None);
    db::ex("UPDATE providers SET pin_first=1 WHERE id=?", &[&tp]);
    let or = provider("or-media", "OpenRouter", "openrouter", &format!("{}/or/api/v1", up.base), "sk-or", Some(5.5));
    let img = model("qwen/qwen-image-3-pro", "image");
    model("alibaba/happyhorse-1.1", "video");
    model("qwen/qwen-audio-3.0-tts-plus", "speech");
    // billiger Konkurrent fürs Bild
    mroute(img, or, "qwen/qwen-image-3-pro@alibaba", &json!({"kind": "image", "items": [{"billable": "output_image", "unit": "image", "variant": null, "price": 0.001}]}));

    // --- Sync: legt Routen (und fehlende Katalog-Modelle mit Beschreibung) an, zweiter Lauf ändert nichts
    let r1 = dashscope::sync();
    // qwen-image (1 von 2 Slugs da), wan2.7 + Pro (neu), happyhorse, tts, asr (neu) = 6; wan3.0/happywan fehlen im Katalog
    assert_eq!(r1["new"], 6, "{r1}");
    assert_eq!(r1["models"], 3, "{r1}");
    let r2 = dashscope::sync();
    assert_eq!((r2["new"].as_i64(), r2["updated"].as_i64(), r2["models"].as_i64()), (Some(0), Some(0), Some(0)), "{r2}");
    let asr = db::q1("SELECT * FROM models WHERE slug='qwen/qwen-audio-3.0-asr-flash'", &[]).expect("ASR-Modell angelegt");
    assert_eq!(asr.str("output_modalities"), "transcription");
    assert!(!asr.str("description").is_empty());

    // --- Bild: Abo zuerst trotz billigerem Konkurrenten; Übersetzung ins DashScope-Format; Kosten aus usage
    let r = env.post("/v1/images", &json!({"model": "qwen/qwen-image-3-pro", "prompt": "Katze", "n": 2, "resolution": "2K", "aspect_ratio": "16:9",
        "input_references": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}}]})).await;
    assert_eq!(r.status(), 200);
    let jv: Value = r.json().await.expect("json");
    assert_eq!(jv["provider"], "Qwen Token Plan (Abo)");
    assert_eq!(jv["data"].as_array().map(Vec::len), Some(2));
    assert_eq!(jv["data"][0]["b64_json"], b64_enc(b"\x89PNGfake"));
    let (ob, auth, _) = last("qwen-image-3.0-pro");
    assert_eq!(auth.as_deref(), Some("Bearer sk-sp-test"));
    assert_eq!(ob["input"]["messages"][0]["content"], json!([{"text": "Katze"}, {"image": "data:image/png;base64,iVBORw0KGgo="}]));
    assert_eq!(ob["parameters"], json!({"n": 2, "size": "2720*1536", "watermark": false, "response_format": "b64_json"}));
    assert!(SEEN.lock().iter().all(|x| x.0 != "or-image"), "Konkurrent wurde gefragt");
    // 2 Bilder 2K à 0,075 + 1 Eingabebild à 0,003
    assert!(close(jv["usage"]["cost"].as_f64().unwrap_or(0.0), 0.153), "{}", jv["usage"]);
    let u = usage_of(jv["id"].as_str().unwrap_or(""));
    assert!(close(u.f64("cost"), 0.153));
    assert_eq!(u.str("provider"), "qwen-tokenplan");
    // passt nicht zum Plan (n > 6) → ohne Plan-Request weiter zum nächsten Anbieter
    let r = env.post("/v1/images", &json!({"model": "qwen/qwen-image-3-pro", "prompt": "x", "n": 9})).await;
    assert_eq!(r.status(), 200);
    let jv: Value = r.json().await.expect("json");
    assert_eq!(jv["provider"], "OpenRouter");
    assert_eq!(SEEN.lock().iter().filter(|x| x.0 == "qwen-image-3.0-pro").count(), 1);

    // --- Video: Startbild → happyhorse-1.1-i2v, asynchroner Task, Polling, Abrechnung nach Sekunden × 720p-Preis
    let r = env.post("/v1/videos", &json!({"model": "alibaba/happyhorse-1.1", "prompt": "Katze läuft", "duration": 5, "resolution": "720p",
        "aspect_ratio": "16:9", "frame_images": [{"type": "image_url", "image_url": {"url": "https://img.example.invalid/a.png"}, "frame_type": "first_frame"}]})).await;
    assert_eq!(r.status(), 202);
    let job: Value = r.json().await.expect("json");
    let vid = job["id"].as_str().unwrap_or("").to_string();
    let (ob, _, asynch) = last("video");
    assert_eq!(asynch.as_deref(), Some("enable"));
    assert_eq!(ob["model"], "happyhorse-1.1-i2v");
    assert_eq!(ob["input"], json!({"prompt": "Katze läuft", "media": [{"type": "first_frame", "url": "https://img.example.invalid/a.png"}]}));
    assert_eq!(ob["parameters"], json!({"resolution": "720P", "duration": 5, "watermark": false})); // i2v: Seitenverhältnis folgt dem Bild
    let row = db::q1("SELECT * FROM videos WHERE id=?", &[&vid]).expect("Job");
    assert_eq!(row.str("upstream_id"), "ds-task-123");
    db::ex("UPDATE videos SET checked_at=NULL WHERE id=?", &[&vid]); // sonst erst nach 5 s wieder abgefragt
    let r = env.get(&format!("/v1/videos/{vid}")).await;
    assert_eq!(r.status(), 200);
    let jv: Value = r.json().await.expect("json");
    assert_eq!(jv["status"], "completed", "{jv}");
    assert_eq!(last("task").1.as_deref(), Some("Bearer sk-sp-test"));
    let row = db::q1("SELECT * FROM videos WHERE id=?", &[&vid]).expect("Job");
    assert_eq!(row.str("result_url"), "https://oss.example.invalid/v.mp4");
    assert!(close(row.f64("cost"), 0.494), "cost {}", row.f64("cost")); // 5 s × 0,0988
    assert!(close(usage_of(&vid).f64("cost"), 0.494));
    // nochmal abfragen bucht nicht doppelt
    db::ex("UPDATE videos SET checked_at=NULL WHERE id=?", &[&vid]);
    let _ = env.get(&format!("/v1/videos/{vid}")).await;
    assert_eq!(db::q1("SELECT COUNT(*) n FROM usage WHERE gen_id=?", &[&vid]).map(|r| r.i64("n")), Some(1));
    // Text-zu-Video ohne Bild → t2v mit ratio; ungültige Dauer → 400
    let r = env.post("/v1/videos", &json!({"model": "alibaba/happyhorse-1.1", "prompt": "Meer", "duration": 4, "aspect_ratio": "9:16"})).await;
    assert_eq!(r.status(), 202);
    let (ob, _, _) = last("video");
    assert_eq!(ob["model"], "happyhorse-1.1-t2v");
    assert_eq!(ob["parameters"], json!({"duration": 4, "ratio": "9:16", "watermark": false}));
    let r = env.post("/v1/videos", &json!({"model": "alibaba/happyhorse-1.1", "prompt": "Meer", "duration": 40})).await;
    assert_eq!(r.status(), 400);

    // --- Sprachausgabe: Standardstimme, Format, Kosten = Zeichen laut usage × Listenpreis
    let r = env.post("/v1/audio/speech", &json!({"model": "qwen/qwen-audio-3.0-tts-plus", "input": "Hallo Welt", "response_format": "wav"})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"].to_str().unwrap_or(""), "audio/wav");
    let cost: f64 = r.headers()["x-llmrouter-cost"].to_str().unwrap_or("0").parse().unwrap_or(0.0);
    assert!(close(cost, 0.0002), "{cost}");
    assert_eq!(r.bytes().await.expect("bytes").as_ref(), b"RIFFfakewav");
    let (ob, _, _) = last("tts");
    assert_eq!(ob, json!({"model": "qwen-audio-3.0-tts-plus", "input": {"text": "Hallo Welt", "voice": "longanhuan_v3.6", "format": "wav"}}));

    // --- Spracherkennung: input_audio als Data-URI, Text zurück, abgerechnet die längere Dauer (aufgerundet)
    let form = reqwest::multipart::Form::new().text("model", "qwen/qwen-audio-3.0-asr-flash").text("language", "de")
        .part("file", reqwest::multipart::Part::bytes(wav(3.2)).file_name("a.wav").mime_str("audio/wav").expect("mime"));
    let r = env.post_multipart("/v1/audio/transcriptions", form).await;
    assert_eq!(r.status(), 200);
    let jv: Value = r.json().await.expect("json");
    assert_eq!(jv["text"], "hallo welt");
    assert!(close(jv["usage"]["cost"].as_f64().unwrap_or(0.0), 4.0 * 0.000035), "{}", jv["usage"]);
    let (ob, _, _) = last("qwen-audio-3.0-asr-flash");
    assert!(ob["input"]["messages"][0]["content"][0]["input_audio"]["data"].as_str().unwrap_or("").starts_with("data:audio/wav;base64,"));
    assert_eq!(ob["parameters"], json!({"format": "wav", "language_hints": ["de"]}));

    // --- Modellseite: Abo steht vorne („bevorzugt“), obwohl der Konkurrent billiger ist
    let page = env.http.get(env.app.url("/qwen/qwen-image-3-pro")).send().await.expect("GET").text().await.unwrap_or_default();
    let (a, b) = (page.find("Qwen Token Plan (Abo)"), page.find("OpenRouter</b>"));
    assert!(a.is_some() && b.is_some() && a < b, "Reihenfolge auf der Modellseite");
}
