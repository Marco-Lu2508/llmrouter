//! Port von test_endpoints_public_and_private, test_endpoints_errors_and_visibility.
use crate::common::TestApp;
use crate::{LOCK, get_k, js, world};
use llmrouter::db;
use serde_json::{Value, json};

fn names(eps: &Value) -> Vec<String> {
    eps.as_array().unwrap().iter().map(|e| e["provider_name"].as_str().unwrap_or("").to_string()).collect()
}

#[tokio::test]
async fn test_endpoints_public_and_private() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let w = world();
    let r = app.get("/api/v1/models/apxtest/chat-1/endpoints").await;
    let sc = r.status().as_u16();
    let body = r.text().await.unwrap_or_default();
    assert_eq!(sc, 200, "{body}");
    let r = app.get("/api/v1/models/apxtest/chat-1/endpoints").await;
    let d = js(r).await["data"].clone();
    assert!(d["id"] == "apxtest/chat-1" && d["name"] == "CHAT-1" && d["created"] == 1700000000);
    assert_eq!(d["architecture"]["input_modalities"], json!(["text", "image"]));
    assert_eq!(d["architecture"]["output_modalities"], json!(["text"]));
    let eps = d["endpoints"].clone();
    assert_eq!(names(&eps), vec!["Apx Pub", "APX-PUB2"]); // kein privater, kein Nur-Batch
    let (e0, e1) = (&eps[0], &eps[1]);
    assert!(e0["name"] == "Apx Pub | chat-1" && e0["model_name"] == "CHAT-1");
    assert!(e0["pricing"]["prompt"] == "0.000001" && e0["pricing"]["completion"] == "0.000002");
    assert!(e0["pricing"]["input_cache_read"] == "0.0000001" && e0["pricing"]["input_cache_write"] == "0.00000125");
    assert!(e0["quantization"] == "fp8" && e0["tag"] == "apx-pub/fp8" && e0["context_length"] == 100000);
    assert!(e0["max_completion_tokens"] == 8000 && e0["max_prompt_tokens"] == 90000);
    assert!(e0["supported_parameters"] == json!(["tools", "temperature"]) && e0["status"] == 0);
    assert_eq!(e0["supports_implicit_caching"], json!(true));
    assert!(e1["status"].as_i64().unwrap() < 0 && e1["uptime_last_30m"] == 50.0);
    assert_eq!(e1["supports_implicit_caching"], json!(false));
    assert_eq!(e1["quantization"], "unknown");
    // Preise wie /v1/models (gleiche Effektivpreis-Rechnung, bester Anbieter)
    let ms = js(app.get("/api/v1/models").await).await;
    let m = ms["data"].as_array().unwrap().iter().find(|x| x["id"] == "apxtest/chat-1").expect("Modell in /models").clone();
    assert!(m["pricing"]["prompt"] == e0["pricing"]["prompt"] && m["pricing"]["completion"] == e0["pricing"]["completion"]);
    // Variante + /v1-Pfad
    let v = js(app.get("/v1/models/apxtest/chat-1:nitro/endpoints").await).await;
    assert_eq!(v["data"]["id"], "apxtest/chat-1");
    // Besitzer des privaten Providers sieht seine Route, andere nicht
    let ra = js(get_k(&app, "/api/v1/models/apxtest/chat-1/endpoints", Some(&w.ka)).await).await;
    let ra = ra["data"]["endpoints"].clone();
    assert!(names(&ra).contains(&"APX-PRIV".to_string()) && ra.as_array().unwrap().len() == 3);
    let rb = js(get_k(&app, "/api/v1/models/apxtest/chat-1/endpoints", Some(&w.kb)).await).await;
    assert!(!names(&rb["data"]["endpoints"]).contains(&"APX-PRIV".to_string()));
}

#[tokio::test]
async fn test_endpoints_errors_and_visibility() {
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let w = world();
    let st = |r: reqwest::Response| r.status().as_u16();
    let p = "/api/v1/models/apxtest";
    assert_eq!(st(get_k(&app, &format!("{p}/chat-1/endpoints"), Some("sk-lr-falsch")).await), 401);
    assert_eq!(st(app.get(&format!("{p}/nope/endpoints")).await), 404);
    assert_eq!(st(app.get(&format!("{p}/secret-1/endpoints")).await), 404);
    assert_eq!(st(get_k(&app, &format!("{p}/secret-1/endpoints"), Some(&w.kb)).await), 404);
    assert_eq!(st(get_k(&app, &format!("{p}/secret-1/endpoints"), Some(&w.ka)).await), 200);
    let r = app.get(&format!("{p}/img-1/endpoints")).await;
    assert_eq!(r.status().as_u16(), 404);
    assert!(js(r).await["error"]["message"].as_str().unwrap_or("").contains("kein Chat"));
    // Bild-Endpunkte (media_api) bleiben unberührt
    assert_eq!(st(app.get("/api/v1/images/models/apxtest/chat-1/endpoints").await), 404);
    // Freigabe pro Account
    db::ex("UPDATE users SET allowed_models=? WHERE id=?", &[&"[\"openai/gpt-x\"]", &w.ub]);
    let s = st(get_k(&app, &format!("{p}/chat-1/endpoints"), Some(&w.kb)).await);
    db::ex("UPDATE users SET allowed_models=NULL WHERE id=?", &[&w.ub]);
    assert_eq!(s, 404);
}
