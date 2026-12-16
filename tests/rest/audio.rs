//! Audio im Chat nur über sichere Routen (tests/test_app.py: test_audio_chat_only_safe_routes).
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;

#[tokio::test]
async fn test_audio_chat_only_safe_routes() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (_uid, _kid, key) = user_key("audio-safe@example.org");
    assert!(llmrouter::openrouter::model_ok(&json!({"id": "openai/gpt-audio", "architecture": {"output_modalities": ["text", "audio"]}})));
    assert!(!llmrouter::openrouter::model_ok(&json!({"id": "google/x-image", "architecture": {"output_modalities": ["image", "text"]}})));
    db::ex("DELETE FROM models WHERE slug='openai/gpt-audio-t'", &[]);
    let mid = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities) VALUES('openai/gpt-audio-t','A','openai',1,0,'text','audio,text')",
        &[],
    );
    let rid = db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'gpt-audio-t',32,64,1)", &[&mid, &sc.oa]);
    let msg = json!([{"role": "user", "content": [{"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}]}]);
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "openai/gpt-audio-t", "messages": msg})).await;
    assert_eq!(r.status(), 400);
    let j: Value = r.json().await.unwrap_or(Value::Null);
    assert!(j["error"]["message"].as_str().unwrap_or("").contains("Audio-Abrechnung"), "{j}");
    db::ex("UPDATE routes SET audio_ok=1 WHERE id=?", &[&rid]);
    let r = post_an(&app, "/v1/messages", &key, &json!({"model": "openai/gpt-audio-t", "max_tokens": 10, "messages": msg})).await;
    assert_eq!(r.status(), 400);
    let t = r.text().await.unwrap_or_default();
    assert!(t.contains("chat/completions"), "{t}");

    SEEN.lock().clear();
    let body = json!({"model": "openai/gpt-audio-t", "messages": msg, "modalities": ["text", "audio"], "audio": {"voice": "alloy", "format": "wav"}});
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    let st = r.status();
    let t = r.text().await.unwrap_or_default();
    assert_eq!(st, 200, "{t}");
    let sent = last_seen().body;
    assert!(sent["modalities"] == json!(["text", "audio"]) && sent["audio"] == json!({"voice": "alloy", "format": "wav"}), "{sent}");
    let u = db::q1("SELECT cost FROM usage WHERE model='openai/gpt-audio-t' ORDER BY id DESC LIMIT 1", &[]).expect("usage");
    assert!((u.f64("cost") - (1000.0 * 32.0 + 500.0 * 64.0) / 1e6).abs() < 1e-9); // alles zum Audio-Tarif
    db::ex("DELETE FROM routes WHERE id=?", &[&rid]);
    db::ex("DELETE FROM models WHERE id=?", &[&mid]);
}
