//! Medien-Webhooks: Nach zu vielen ungültigen Meldungen einer Adresse ist kurz Schluss. Eigene Datei, weil die Zählung je
//! Adresse gilt und sonst andere Webhook-Tests träfe.
mod common;
use common::TestApp;

#[tokio::test]
async fn invalid_media_webhooks_are_throttled() {
    let app = TestApp::spawn().await;
    let mut seen = Vec::new();
    for _ in 0..31 {
        let r = app.client.post(app.url("/v1/media/webhooks/higgsfield")).body(r#"{"request_id":"x"}"#).send().await.expect("webhook");
        seen.push(r.status().as_u16());
    }
    assert!(seen[..30].iter().all(|s| *s == 401), "{seen:?}");
    assert_eq!(seen[30], 429);
}
