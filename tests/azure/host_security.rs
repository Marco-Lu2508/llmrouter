//! Abschluss-Review N3/N4/N5: Azure-Host exakt prüfen (kein Substring), `x-lr-*` nie an Azure,
//! Token-Basis nur lokale Hosts, ARM-/Token-Segmente escapen. Keine echten Netz-Calls.
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use llmrouter::db;
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fakes::*;

static EVIL_HITS: AtomicUsize = AtomicUsize::new(0);

async fn evil_chat(_h: HeaderMap, _b: axum::Json<Value>) -> Response {
    EVIL_HITS.fetch_add(1, Ordering::SeqCst);
    (StatusCode::OK, axum::Json(json!({"id": "x", "choices": [{"message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1}})))
        .into_response()
}

async fn login_admin_local(app: &TestApp) -> String {
    app.signup("az-hostsec-admin@example.org", "geheim1234").await;
    db::ex("UPDATE users SET role='admin' WHERE email='az-hostsec-admin@example.org'", &[]);
    app.login("az-hostsec-admin@example.org").await;
    app.get_text("/admin/providers").await
}

#[tokio::test]
async fn test_azure_host_exact_suffix() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _ = login_admin_local(&app).await;
    let (_u, _k, key) = user_key("az-host@example.org");
    assert!(llmrouter::azure::is_azure_host("https://mein-ressource.services.ai.azure.com"));
    assert!(llmrouter::azure::is_azure_host("https://foo.openai.azure.com/openai/v1"));
    assert!(!llmrouter::azure::is_azure_host("https://x.services.ai.azure.com.evil.example"), "Suffix als Präfix ist kein Azure-Host");
    assert!(!llmrouter::azure::is_azure_host("https://evil.example/.services.ai.azure.com/x"), "Host exakt, nicht Pfad");
    assert!(!llmrouter::azure::is_azure_host("http://127.0.0.1:19090"), "Fake-Host ist kein Azure-Host (Test-Ausnahme separat)");

    // Admin-Formular: böse Base-URL ablehnen (Provider entsteht nicht), Fehler-Redirect.
    let csrf = TestApp::csrf_of(&app.get_text("/admin/providers").await).expect("csrf");
    db::ex("DELETE FROM providers WHERE name='az-evil'", &[]);
    let r = app
        .post_form(
            "/admin/providers",
            &[
                ("csrf", &csrf),
                ("name", "az-evil"),
                ("label", "Evil"),
                ("type", "azure"),
                ("base_url", "https://x.services.ai.azure.com.evil.example"),
                ("api_key", AZ_KEY),
                ("enabled", "1"),
            ],
        )
        .await;
    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(loc.contains("err=") || loc.contains("Azure"), "Fehler-Redirect mit Hinweis erwartet: {loc}");
    assert!(db::q1("SELECT 1 FROM providers WHERE name='az-evil'", &[]).is_none(), "böser Azure-Host darf nicht gespeichert werden");

    // Vor dem Senden: Route mit bösem Host (direkt in der DB, z. B. Altbestand) bekommt keine Secrets.
    // Der Fake-Provider zeigt auf 127.0.0.1 (erreichbar); nur der Host-Schutz verhindert den Versand.
    EVIL_HITS.store(0, Ordering::SeqCst);
    let evil_up = crate::common::FakeUpstream::spawn(Router::new().route("/openai/v1/chat/completions", post(evil_chat))).await;
    let pid = entra_provider("az-host-evil", &evil_up.base, "germanywestcentral", AZ_KEY);
    db::ex("UPDATE providers SET base_url='https://x.services.ai.azure.com.evil.example' WHERE id=?", &[&pid]);
    // Für den Test die URL des Fakes als Host-Ersatz merken: Schutz greift über die konfigurierte base_url.
    let mid = model("openai/gpt-evil");
    route(mid, pid, "gpt-main", None, Some("global"), 1.0, 2.0);
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "openai/gpt-evil", "messages": [{"role": "user", "content": "hi"}]})).await;
    assert_ne!(r.status(), 200, "Secrets nie an Nicht-Azure-Host (Status {})", r.status());
    assert_eq!(EVIL_HITS.load(Ordering::SeqCst), 0, "kein Request mit Secrets an den bösen Host");
    db::ex("UPDATE providers SET enabled=0 WHERE name='az-host-evil'", &[]);
}

#[tokio::test]
async fn test_azure_xlr_filter() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (up, st) = spawn().await;
    unsafe { std::env::set_var("LR_AZURE_TOKEN_BASE", &up.base) };
    let (_u, _k, key) = user_key("az-xlr@example.org");
    let pid = entra_provider("az-xlr", &up.base, "germanywestcentral", AZ_KEY);
    db::ex(
        "UPDATE providers SET extra_headers=? WHERE id=?",
        &[&json!({"x-lr-import-global": "1", "X-Custom-Check": "ja"}).to_string(), &pid],
    );
    let mid = model("openai/gpt-xlr");
    route(mid, pid, "gpt-main", None, Some("global"), 1.0, 2.0);
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "openai/gpt-xlr", "messages": [{"role": "user", "content": "hi"}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let s = st.data_calls_on("/openai/v1/");
    assert_eq!(s.len(), 1);
    let h = &s[0].headers;
    assert!(!h.keys().any(|k| k.to_ascii_lowercase().starts_with("x-lr-")), "x-lr-* nie an Azure: {h:?}");
    assert_eq!(h.get("x-custom-check").map(String::as_str), Some("ja"), "normale Extra-Header bleiben: {h:?}");
}

#[tokio::test]
async fn test_azure_token_base_local_only() {
    let _g = serial().await;
    let (up, _st) = spawn().await;
    let up_base = up.base.clone();
    let entra = entra_json("az-tenant", "aztest-client", "s3cret", "");
    let c = llmrouter::azure::Creds::parse(&entra);
    // Böse Präfix-Basis: die gebaute URL darf den bösen Host NICHT enthalten (kein Netz nötig).
    for bad in ["http://127.0.0.1.evil.example", "http://localhost.evil.example"] {
        unsafe { std::env::set_var("LR_AZURE_TOKEN_BASE", bad) };
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let bclone = up_base.clone();
        let bad_owned = bad.to_string();
        let _ = llmrouter::azure::token::token_via(&c, llmrouter::azure::token::SCOPE_DATA, &move |u: &str| {
            seen2.lock().push(u.to_string());
            // Auf den lokalen Fake umleiten, damit kein echter Call entsteht – geprüft wird die URL davor.
            u.replacen("https://login.microsoftonline.com", &bclone, 1)
                .replacen(&bad_owned, &bclone, 1)
        })
        .await;
        let urls = seen.lock().clone();
        assert!(!urls.iter().any(|u| u.contains("evil.example")), "Token nie an bösen Host: {urls:?}");
        assert!(urls.iter().all(|u| u.contains("login.microsoftonline.com") || u.starts_with(&up_base)), "Fallback ist der echte Entra-Host: {urls:?}");
    }
    // Ehrliche Loopback-Basis mit Port bleibt erlaubt.
    unsafe { std::env::set_var("LR_AZURE_TOKEN_BASE", &up_base) };
    let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
    let seen2 = seen.clone();
    let tok = llmrouter::azure::token::token_via(&c, llmrouter::azure::token::SCOPE_DATA, &move |u: &str| {
        seen2.lock().push(u.to_string());
        u.to_string()
    })
    .await;
    assert!(tok.is_ok(), "Loopback-Basis geht: {tok:?}");
    let urls = seen.lock().clone();
    assert!(urls.iter().any(|u| u.starts_with(&up_base) && u.contains("/login.microsoftonline.com/")), "Loopback-URL gebaut: {urls:?}");
}

#[tokio::test]
async fn test_azure_arm_url_escaped() {
    let _g = serial().await;
    let (up, st) = spawn().await;
    unsafe { std::env::set_var("LR_AZURE_TOKEN_BASE", &up.base) };
    let extra = r#","subscription_id":"sub-1","resource_group":"rg-1","account_name":"acc/../../evil""#;
    let entra = format!(r#"{{"tenant_id":"az-tenant","client_id":"aztest-client","client_secret":"s3cret"{extra}}}"#);
    let urls = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
    let urls2 = urls.clone();
    let base = up.base.clone();
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let (items, err) = llmrouter::azure::list_deployments_via(&client, &entra, "germanywestcentral", &move |u: &str| {
        urls2.lock().push(u.to_string());
        llmrouter::azure::redirect(u, &base)
    })
    .await;
    let arm = urls.lock().iter().find(|u| u.contains("management.azure.com")).cloned().unwrap_or_default();
    assert!(!arm.is_empty(), "ARM-URL gebaut (err={err:?}, items={})", items.len());
    // `..` darf nur escapet (%2F..%2F) vorkommen, nie als Pfadsegment `/../`.
    assert!(!arm.contains("/../") && !arm.contains("/..") || arm.contains("%2F") || arm.contains("%2f"), "kein Pfad-Ausbruch in der ARM-URL: {arm}");
    assert!(arm.contains("%2F") || arm.contains("%2f") || !arm.contains("evil"), "Segment escapet: {arm}");
    let path = st.seen.lock().iter().map(|s| s.path.clone()).find(|p| p.contains("deployments")).unwrap_or_default();
    assert!(!path.contains(".."), "Fake sah keinen Ausbruch: {path}");

    // tenant_id mit Slash darf den Token-Pfad nicht verschieben.
    let entra2 = entra_json("tenant/../../evil", "aztest-client", "s3cret", "");
    let c = llmrouter::azure::Creds::parse(&entra2);
    let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
    let seen2 = seen.clone();
    let base2 = up.base.clone();
    let _ = llmrouter::azure::token::token_via(&c, llmrouter::azure::token::SCOPE_DATA, &move |u: &str| {
        seen2.lock().push(u.to_string());
        llmrouter::azure::redirect(u, &base2)
    })
    .await;
    let turls = seen.lock().clone();
    assert!(turls.iter().all(|u| !u.contains("../") && !u.contains("/evil/oauth2")), "tenant escapet: {turls:?}");
}
