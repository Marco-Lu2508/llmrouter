//! Port von `test_media_models` (HTTP-Teil): Bild/Video/TTS/STT/Rerank über OpenRouter – Abrechnung nie unter usage.cost × Gebühr,
//! Nachprüfung via /generation, Video-Jobs nur für den Besitzer, Content über unseren Proxy, Discovery.
//! Der Sync (media_pricing aus OpenRouter) ist in tests/w2_openrouter getestet; hier steht die Preisliste, die er schreibt.
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use llmrouter::db::{self, RowExt};
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;

static SEEN: Mutex<Vec<(String, Value, Option<String>)>> = Mutex::new(Vec::new());
static VID_GETS: AtomicI64 = AtomicI64::new(0);

fn rec(kind: &str, b: Value, h: &HeaderMap) {
    let auth = h.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
    SEEN.lock().push((kind.to_string(), b, auth));
}

fn jr(status: u16, v: Value, hdr: &[(&str, &str)]) -> Response {
    let mut r = (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), Json(v)).into_response();
    for (k, val) in hdr {
        if let (Ok(k), Ok(val)) = (axum::http::HeaderName::from_bytes(k.as_bytes()), axum::http::HeaderValue::from_str(val)) {
            r.headers_mut().insert(k, val);
        }
    }
    r
}

fn or_router() -> Router {
    Router::new()
        .route("/or/api/v1/images", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("image", b, &h);
            jr(200, json!({"created": 1795000000, "data": [{"b64_json": "aGVsbG8=", "media_type": "image/png"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 0, "total_tokens": 5, "cost": 0.02, "is_byok": false}}), &[("x-generation-id", "gen-img-fake")])
        }))
        .route("/or/api/v1/audio/speech", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("speech", b, &h);
            let mut body = vec![0xff, 0xfb, 0x90, 0x00];
            body.extend(vec![0u8; 16000]);
            ([("content-type", "audio/mpeg"), ("x-generation-id", "gen-tts-fake1")], Bytes::from(body)).into_response()
        }))
        .route("/or/api/v1/generation", get(|Query(q): Query<std::collections::HashMap<String, String>>| async move {
            let id = q.get("id").cloned().unwrap_or_default();
            if id == "gen-tts-fake1" {
                jr(200, json!({"data": {"id": id, "total_cost": 0.5}}), &[])
            } else {
                jr(404, json!({"error": {"message": "not found"}}), &[])
            }
        }))
        .route("/or/api/v1/audio/transcriptions", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("stt", b, &h);
            jr(200, json!({"text": "hallo welt", "usage": {"seconds": 1.0, "cost": 0.0002}}), &[])
        }))
        .route("/or/api/v1/rerank", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("rerank", b, &h);
            jr(200, json!({"id": "gen-rerank-x", "results": [{"index": 0, "relevance_score": 0.9}], "usage": {"total_tokens": 20, "cost": 0.001}}), &[])
        }))
        .route("/or/api/v1/videos", post(|h: HeaderMap, Json(b): Json<Value>| async move {
            rec("video", b, &h);
            jr(202, json!({"id": "job-1", "status": "pending", "polling_url": "/api/v1/videos/job-1"}), &[])
        }))
        .route("/or/api/v1/videos/job-1", get(|| async {
            if VID_GETS.fetch_add(1, Ordering::SeqCst) == 0 {
                return jr(200, json!({"id": "job-1", "status": "in_progress", "progress": 50, "status_detail": "generating"}), &[]);
            }
            jr(200, json!({"id": "job-1", "status": "completed", "urls": ["https://storage.openrouter.ai/secret?token=x"],
                "unsigned_urls": ["/api/v1/videos/job-1/content?index=0"], "usage": {"cost": 0.8, "is_byok": false}}), &[])
        }))
        .route("/or/api/v1/videos/job-1/content", get(|| async { ([("content-type", "video/mp4")], "FAKEMP4") }))
}

fn last() -> (String, Value, Option<String>) {
    SEEN.lock().last().cloned().expect("kein Upstream-Request")
}

/// Bild/Video/TTS/STT/Rerank über OpenRouter: Preise × Gebühr, Abrechnung nie unter usage.cost × Gebühr, Nachprüfung via
/// /generation, Video-Jobs nur für den Besitzer, Content über unseren Proxy.
#[tokio::test]
async fn test_media_models() {
    let _g = SERIAL.lock().await;
    clean();
    SEEN.lock().clear();
    VID_GETS.store(0, Ordering::SeqCst);
    let up = spawn(or_router()).await;
    let env = Env::new("chef@example.org").await;
    let pid = provider("or-media", "OpenRouter", "openrouter", &format!("{}/or/api/v1", up.base), "sk-or-test", Some(5.5));
    let img = model("acme/img-gen", "image");
    let vid = model("acme/vid-gen", "video");
    let tts = model("acme/tts-1", "speech");
    let stt = model("acme/stt-1", "transcription");
    let rr = model("acme/rerank-1", "rerank");
    let r_img = mroute(img, pid, "acme/img-gen@together", &json!({"kind": "image", "items": [
        {"billable": "output_image", "unit": "image", "variant": null, "price": 0.0211}, {"billable": "input_image", "unit": "image", "price": 0.005275}],
        "params": {"resolution": {"type": "enum", "values": ["1K", "2K"]}}}));
    mroute(vid, pid, "acme/vid-gen@together", &json!({"kind": "video", "durations": [4, 8], "resolutions": ["720p", "1080p"], "audio": false,
        "skus": {"duration_seconds_720p": {"price": 0.1055, "unit": "second"}, "duration_seconds_1080p": {"price": 0.211, "unit": "second"}}}));
    mroute(tts, pid, "acme/tts-1@together", &json!({"kind": "speech", "per_char": 0.00001055, "params": {"voice": ["anna", "ben"], "response_format": ["mp3", "pcm"]}}));
    mroute(stt, pid, "acme/stt-1@together", &json!({"kind": "transcription", "per_second": 0.0001055}));
    mroute(rr, pid, "acme/rerank-1@together", &json!({"kind": "rerank", "usage_only": true}));
    let _ = r_img;
    // --- Bild
    let r = env.post("/v1/images", &json!({"model": "acme/img-gen", "prompt": "ein Fuchs", "resolution": "1K"})).await;
    assert_eq!(r.status(), 200);
    let jv: Value = r.json().await.expect("json");
    assert_eq!(jv["data"][0]["b64_json"], "aGVsbG8=");
    assert_eq!(jv["usage"]["cost"], 0.0211);
    assert_eq!(jv["provider"], "OpenRouter");
    let (kind, ob, auth) = last();
    assert_eq!(kind, "image");
    assert_eq!(ob["model"], "acme/img-gen");
    assert_eq!(ob["provider"], json!({"order": ["together"], "allow_fallbacks": false}));
    assert_eq!(auth.as_deref(), Some("Bearer sk-or-test"));
    assert_eq!(ob["resolution"], "1K");
    let u = usage_of(jv["id"].as_str().unwrap_or(""));
    assert_eq!(u.str("media_kind"), "image");
    assert_eq!(u.f64("cost"), 0.0211);
    assert!((u.f64("upstream_cost") - 0.0211).abs() < 1e-12);
    assert_eq!(u.str("api_format"), "openai>openrouter:image");
    assert_eq!(env.post("/v1/images/generations", &json!({"model": "acme/img-gen", "prompt": "x"})).await.status(), 200);
    assert_eq!(env.post("/api/v1/images/generations", &json!({"model": "acme/img-gen", "prompt": "x"})).await.status(), 200);
    let r = env.post("/v1/images", &json!({"model": "deepseek/ds-test", "prompt": "x"})).await;
    assert!([400, 404].contains(&r.status().as_u16()));
    let form = reqwest::multipart::Form::new().text("model", "acme/img-gen").text("prompt", "bunter")
        .part("image", reqwest::multipart::Part::bytes(b"\x89PNG....".to_vec()).file_name("a.png").mime_str("image/png").expect("mime"));
    let r = env.post_multipart("/v1/images/edits", form).await;
    assert_eq!(r.status(), 200);
    assert!(last().1["input_references"][0]["image_url"]["url"].as_str().unwrap_or("").starts_with("data:image/png;base64,"));
    // --- Sprachausgabe: Schätzung pro Zeichen sofort, echte Kosten über /generation → nachberechnet
    let r = env.post("/v1/audio/speech", &json!({"model": "acme/tts-1", "input": "Hallo Welt", "voice": "anna", "response_format": "mp3"})).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap_or("").starts_with("audio/mpeg"));
    let cost: f64 = r.headers()["x-llmrouter-cost"].to_str().unwrap_or("0").parse().unwrap_or(0.0);
    let gid = r.headers()["x-generation-id"].to_str().unwrap_or("").to_string();
    assert!(r.bytes().await.map(|b| b.len()).unwrap_or(0) > 1000);
    assert_eq!(cost, 0.0001055);
    db::ex("UPDATE cost_checks SET created_at=created_at-60", &[]);
    assert!(llmrouter::media_api::reconcile_once(&env.app.state.client, 40).await >= 1);
    assert_eq!(usage_of(&gid).f64("cost"), 0.5275);
    // --- Transkription (multipart wie OpenAI, WAV 1 s)
    assert!((llmrouter::media_api::audio_seconds(&wav(1.0), Some("wav")) - 1.0).abs() < 1e-9);
    let form = reqwest::multipart::Form::new().text("model", "acme/stt-1").text("language", "de")
        .part("file", reqwest::multipart::Part::bytes(wav(1.0)).file_name("a.wav").mime_str("audio/wav").expect("mime"));
    let r = env.post_multipart("/v1/audio/transcriptions", form).await;
    assert_eq!(r.status(), 200);
    let jv: Value = r.json().await.expect("json");
    assert_eq!((jv["text"].clone(), jv["usage"]["cost"].clone()), (json!("hallo welt"), json!(0.000211)));
    let ob = last().1;
    assert_eq!((ob["input_audio"]["format"].clone(), ob["language"].clone()), (json!("wav"), json!("de")));
    // --- Rerank (ohne Preisliste → genau usage.cost × Gebühr)
    let r = env.post("/v1/rerank", &json!({"model": "acme/rerank-1", "query": "q", "documents": ["a", "b"]})).await;
    assert_eq!(r.status(), 200);
    let jv: Value = r.json().await.expect("json");
    assert_eq!((jv["usage"]["cost"].clone(), jv["results"][0]["index"].clone()), (json!(0.001055), json!(0)));
    // --- Video: Job anlegen, pollen, genau einmal abrechnen, Inhalt nur über unseren Proxy, nur für den Besitzer
    let r = env.post("/v1/videos", &json!({"model": "acme/vid-gen", "prompt": "Wellen", "duration": 4, "resolution": "720p"})).await;
    assert_eq!(r.status(), 202);
    let jv: Value = r.json().await.expect("json");
    let vid_id = jv["id"].as_str().unwrap_or("").to_string();
    assert!(vid_id.starts_with("vid_") && last().1.get("provider").is_none()); // ein Anbieter → kein Pinning
    let v = db::q1("SELECT * FROM videos WHERE id=?", &[&vid_id]).expect("video");
    assert!((v.f64("est_cost") - 0.422).abs() < 1e-9 && v.str("upstream_id") == "job-1");
    db::ex("UPDATE videos SET checked_at=0 WHERE id=?", &[&vid_id]);
    let jv: Value = env.get(&format!("/v1/videos/{vid_id}")).await.json().await.expect("json");
    assert_eq!((jv["status"].clone(), jv["progress"].clone()), (json!("in_progress"), json!(50.0)));
    db::ex("UPDATE videos SET checked_at=0 WHERE id=?", &[&vid_id]);
    let jv: Value = env.get(&format!("/v1/videos/{vid_id}")).await.json().await.expect("json");
    assert_eq!((jv["status"].clone(), jv["usage"]["cost"].clone()), (json!("completed"), json!(0.844)));
    assert_eq!(jv["unsigned_urls"], json!([format!("/v1/videos/{vid_id}/content?index=0")]));
    assert!(!jv.to_string().contains("storage.openrouter.ai"));
    env.get(&format!("/v1/videos/{vid_id}")).await;
    let s = db::q1("SELECT COUNT(*) n, SUM(cost) c FROM usage WHERE gen_id=?", &[&vid_id]).expect("usage");
    assert_eq!((s.i64("n"), s.f64("c")), (1, 0.844));
    assert_eq!(env.get(&format!("/v1/videos/{vid_id}/content")).await.bytes().await.expect("bytes").as_ref(), b"FAKEMP4");
    let owner = db::q1("SELECT user_id FROM videos WHERE id=?", &[&vid_id]).expect("v").i64("user_id");
    let other = db::q1("SELECT id FROM users WHERE id!=? LIMIT 1", &[&owner]).map(|r| r.i64("id")).unwrap_or_else(|| user_key("other@example.org", "user").0);
    db::ex("UPDATE videos SET user_id=? WHERE id=?", &[&other, &vid_id]); // fremder Job → für mich unsichtbar
    assert_eq!(env.get(&format!("/v1/videos/{vid_id}")).await.status(), 404);
    assert_eq!(env.get(&format!("/v1/videos/{vid_id}/content")).await.status(), 404);
    db::ex("UPDATE videos SET user_id=? WHERE id=?", &[&owner, &vid_id]);
    let list: Value = env.get("/v1/videos").await.json().await.expect("json");
    assert!(list["data"].as_array().is_some_and(|a| a.iter().any(|x| x["id"] == json!(vid_id))));
    // Limit greift vorab mit der Schätzung (auch beim ersten Request)
    let fake_user = json!({"id": -1, "role": "user", "monthly_cost_limit": 0.1}).as_object().cloned().unwrap_or_default();
    let key0 = json!({"limit_cost": null}).as_object().cloned().unwrap_or_default();
    assert!(!llmrouter::media_api::reserve(&fake_user, &key0, 0.422).0);
    // --- Discovery (ohne Key)
    let im: Value = env.app.client.get(env.app.url("/v1/images/models")).send().await.expect("get").json().await.expect("json");
    assert_eq!(im["data"].as_array().map(|a| a.iter().map(|m| m["id"].clone()).collect::<Vec<_>>()), Some(vec![json!("acme/img-gen")]));
    assert_eq!(im["data"][0]["endpoints"][0]["provider_name"], "OpenRouter");
    let vm: Value = env.app.client.get(env.app.url("/v1/videos/models")).send().await.expect("get").json().await.expect("json");
    assert_eq!(vm["data"][0]["pricing_skus"], json!({"duration_seconds_720p": 0.1055, "duration_seconds_1080p": 0.211}));
    assert_eq!(vm["data"][0]["supported_durations"], json!([4, 8]));
    let sm: Value = env.app.client.get(env.app.url("/v1/audio/speech/models")).send().await.expect("get").json().await.expect("json");
    assert_eq!(sm["data"][0]["supported_parameters"]["voice"], json!(["anna", "ben"]));
    let ep: Value = env.app.client.get(env.app.url("/v1/images/models/acme/img-gen/endpoints")).send().await.expect("get").json().await.expect("json");
    assert_eq!((ep["id"].clone(), ep["endpoints"][0]["provider_tag"].clone()), (json!("acme/img-gen"), json!("together")));
    assert_eq!(env.app.client.get(env.app.url("/v1/images/models/acme/nix/endpoints")).send().await.expect("get").status(), 404);
    clean();
}

/// Playground (/api/media/*): Session + CSRF-Header statt API-Key, dieselben Handler (Abrechnung, Besitzer-Prüfung); ohne CSRF → 403.
#[tokio::test]
async fn test_media_playground_api() {
    let _g = SERIAL.lock().await;
    clean();
    SEEN.lock().clear();
    VID_GETS.store(0, Ordering::SeqCst);
    let up = spawn(or_router()).await;
    let env = Env::new("chef@example.org").await;
    let pid = provider("or-media", "OpenRouter", "openrouter", &format!("{}/or/api/v1", up.base), "sk-or-test", Some(5.5));
    let img = model("acme/img-gen", "image");
    let vid = model("acme/vid-gen", "video");
    let rr = model("acme/rerank-1", "rerank");
    mroute(img, pid, "acme/img-gen@together", &json!({"kind": "image", "items": [{"billable": "output_image", "unit": "image", "variant": null, "price": 0.0211}]}));
    mroute(vid, pid, "acme/vid-gen@together", &json!({"kind": "video", "durations": [4, 8],
        "skus": {"duration_seconds_720p": {"price": 0.1055, "unit": "second"}}}));
    mroute(rr, pid, "acme/rerank-1@together", &json!({"kind": "rerank", "usage_only": true}));
    // ohne Login → 401, ohne CSRF → 403
    let anon = env.app.new_client(false);
    let r = anon.post(env.app.url("/api/media/images")).json(&json!({"model": "acme/img-gen", "prompt": "x"})).send().await.expect("post");
    assert_eq!(r.status(), 401);
    let c = env.app.new_client(false);
    let r = c.post(env.app.url("/login")).form(&[("email", "chef@example.org"), ("password", crate::common::PW)]).send().await.expect("login");
    assert_eq!(r.status(), 303);
    let r = c.post(env.app.url("/api/media/images")).json(&json!({"model": "acme/img-gen", "prompt": "x"})).send().await.expect("post");
    assert_eq!(r.status(), 403);
    let html = c.get(env.app.url("/settings/keys")).send().await.expect("get").text().await.unwrap_or_default();
    let csrf = TestApp::csrf_of(&html).unwrap_or_default();
    assert!(!csrf.is_empty());
    // Bild über die Session
    let r = c.post(env.app.url("/api/media/images")).header("x-csrf-token", &csrf).json(&json!({"model": "acme/img-gen", "prompt": "Fuchs"})).send().await.expect("post");
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.expect("json");
    assert_eq!(j["usage"]["cost"], 0.0211);
    assert_eq!(usage_of(j["id"].as_str().unwrap_or("")).str("media_kind"), "image");
    // Rerank
    let r = c.post(env.app.url("/api/media/rerank")).header("x-csrf-token", &csrf).json(&json!({"model": "acme/rerank-1", "query": "q", "documents": ["a"]})).send().await.expect("post");
    assert_eq!(r.status(), 200);
    // unbekannter Endpunkt
    let r = c.post(env.app.url("/api/media/nix")).header("x-csrf-token", &csrf).json(&json!({})).send().await.expect("post");
    assert_eq!(r.status(), 404);
    // Video: anlegen, pollen, Inhalt über unseren Proxy
    let r = c.post(env.app.url("/api/media/videos")).header("x-csrf-token", &csrf).json(&json!({"model": "acme/vid-gen", "prompt": "Wellen", "duration": 4})).send().await.expect("post");
    assert_eq!(r.status(), 202);
    let vid_id = r.json::<Value>().await.expect("json")["id"].as_str().unwrap_or("").to_string();
    for _ in 0..2 {
        db::ex("UPDATE videos SET checked_at=0 WHERE id=?", &[&vid_id]);
        c.get(env.app.url(&format!("/api/media/videos/{vid_id}"))).send().await.expect("get");
    }
    let j: Value = c.get(env.app.url(&format!("/api/media/videos/{vid_id}"))).send().await.expect("get").json().await.expect("json");
    assert_eq!(j["status"], "completed");
    let r = c.get(env.app.url(&format!("/api/media/videos/{vid_id}/content"))).send().await.expect("get");
    assert_eq!(r.status(), 200);
    assert_eq!(r.bytes().await.expect("bytes").as_ref(), b"FAKEMP4");
    clean();
}
