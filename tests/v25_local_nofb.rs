//! Integrationstests für v2.5.0:
//! - `local`-Geo-Tier & Hierarchie (`global` ⊇ `eu`/`us`/`local`, `local` niemals Cloud, `geo_also=eu`)
//! - Paar-Pflicht `{eu,local}` & gestapelte Suffixe (`:local:nitro`)
//! - Striktes No-Failover (`X-LR-No-Fallback: 1`, `X-LR-Geo: local`, `api_keys.no_fallback`, `models[]`)
//! - SSRF-Save-Guard (Link-Local/Metadata immer blockiert, `local` erlaubt `http://127.0.0.1:8080/v1`)
//! - Provider-INSERT respektiert `enabled`-Checkbox + unbekannte explizite `geo` wird abgelehnt
//! - Lokale KI-Server-Presets, `no_fallback` UI & Doku

mod common;
#[path = "proxy/fix.rs"]
mod fix;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Json;
use axum::routing::{get, post};
use common::{PW, TestApp};
use fix::serial;
use llmrouter::core::geo;
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;

async fn spawn_fake(hits: Arc<AtomicUsize>, tag: &'static str) -> String {
    let app = Router::new()
        .route("/v1/models", get(|| async { Json(json!({"data": []})) }))
        .route(
            "/v1/chat/completions",
            post(move |State(h): State<Arc<AtomicUsize>>, Json(_b): Json<Value>| async move {
                h.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": format!("chatcmpl-{tag}"),
                        "object": "chat.completion",
                        "model": "v25-model",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": format!("ok-{tag}")}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
                    })),
                )
            }),
        )
        .with_state(hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/v1")
}

async fn spawn_fail_500(hits: Arc<AtomicUsize>) -> String {
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |State(h): State<Arc<AtomicUsize>>| async move {
                h.fetch_add(1, Ordering::SeqCst);
                (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "boom"}})))
            }),
        )
        .with_state(hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/v1")
}

fn csrf(html: &str) -> String {
    let m = "name=\"csrf\" value=\"";
    let i = html.find(m).expect("csrf input") + m.len();
    let j = html[i..].find('"').expect("csrf end");
    html[i..i + j].to_string()
}

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

async fn login(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.unwrap();
    assert_eq!(st(&r), 303, "login {email}");
    c
}

#[test]
fn test_local_geo_hierarchy_and_host_detection() {
    assert_eq!(geo::norm("local"), Some("local"));
    assert_eq!(geo::norm("on-prem"), Some("local"));
    assert_eq!(geo::norm("onprem"), Some("local"));
    assert_eq!(geo::norm("self-hosted"), Some("local"));
    assert_eq!(geo::norm("lan"), Some("local"));

    // is_local_host
    assert!(geo::is_local_host("127.0.0.1"));
    assert!(geo::is_local_host("localhost"));
    assert!(geo::is_local_host("192.168.1.50"));
    assert!(geo::is_local_host("10.0.0.12"));
    assert!(geo::is_local_host("100.64.0.9"));
    assert!(geo::is_local_host("llama"));
    assert!(geo::is_local_host("gpu.internal"));
    assert!(!geo::is_local_host("api.openai.com"));
    assert!(!geo::is_local_host("8.8.8.8"));

    // Hierarchie-Matrix:
    // global/leer erlaubt alles inkl. local
    let d_none = geo::combine_duties(&[]);
    assert!(geo::satisfies_all(&d_none, Some("global"), None));
    assert!(geo::satisfies_all(&d_none, Some("eu"), None));
    assert!(geo::satisfies_all(&d_none, Some("local"), None));

    // local erlaubt NUR primär-local (niemals eu oder global cloud)
    let d_local = geo::combine_duties(&[Some("local")]);
    assert!(geo::satisfies_all(&d_local, Some("local"), None));
    assert!(geo::satisfies_all(&d_local, Some("local"), Some("eu")));
    assert!(!geo::satisfies_all(&d_local, Some("eu"), None));
    assert!(!geo::satisfies_all(&d_local, Some("global"), None));
    assert!(!geo::satisfies_all(&d_local, Some("eu"), Some("local")));

    // eu erlaubt eu ODER local+geo_also=eu (niemals reines local!)
    let d_eu = geo::combine_duties(&[Some("eu")]);
    assert!(geo::satisfies_all(&d_eu, Some("eu"), None));
    assert!(geo::satisfies_all(&d_eu, Some("local"), Some("eu")));
    assert!(!geo::satisfies_all(&d_eu, Some("local"), None));
    assert!(!geo::satisfies_all(&d_eu, Some("global"), None));

    // Paar {eu,local} erfordert local+geo_also=eu
    let d_pair = geo::combine_duties(&[Some("eu"), Some("local")]);
    assert!(!d_pair.conflict);
    assert!(d_pair.is_restricted());
    assert!(geo::satisfies_all(&d_pair, Some("local"), Some("eu")));
    assert!(!geo::satisfies_all(&d_pair, Some("local"), None));
    assert!(!geo::satisfies_all(&d_pair, Some("eu"), None));

    // Unbekannte Pflicht → fail-closed
    let d_bad = geo::combine_duties(&[Some("mars")]);
    assert!(d_bad.unknown || d_bad.conflict);
    assert!(!geo::satisfies_all(&d_bad, Some("local"), Some("eu")));
}

#[tokio::test]
async fn test_local_routing_no_failover_and_ssrf_guard() {
    let _g = serial();
    let app = TestApp::spawn().await;
    let c_su = app.new_client(false);
    let _ = c_su.post(app.url("/signup")).form(&[("email", "admin-v25@example.org"), ("password", PW), ("password2", PW)]).send().await;
    let adm_row = db::q1("SELECT id, email FROM users WHERE role='admin' ORDER BY id LIMIT 1", &[]).expect("admin");
    let admin_id = adm_row.i64("id");
    let admin_email = adm_row.str("email").to_string();
    let c_adm = login(&app, &admin_email).await;

    let cloud_hits = Arc::new(AtomicUsize::new(0));
    let local_hits = Arc::new(AtomicUsize::new(0));
    let fail_hits = Arc::new(AtomicUsize::new(0));
    let cloud_url = spawn_fake(cloud_hits.clone(), "cloud").await;
    let local_url = spawn_fake(local_hits.clone(), "local").await;
    let fail_url = spawn_fail_500(fail_hits.clone()).await;

    // 1) Provider-UI enthält lokale Presets & no_fallback / geo_also
    let prov_html = c_adm.get(app.url("/admin/providers")).send().await.unwrap().text().await.unwrap();
    assert!(prov_html.contains("llama.cpp") && prov_html.contains("Ollama") && prov_html.contains("vLLM") && prov_html.contains("SGLang") && prov_html.contains("LM Studio"));
    assert!(prov_html.contains("geo_also") && prov_html.contains("no_fallback"));

    // 2) SSRF-Save-Guard: Metadata-IP immer blockiert (auch als local), unbekannte geo abgelehnt
    let tok = csrf(&prov_html);
    let r_meta = c_adm.post(app.url("/admin/providers")).form(&[
        ("csrf", tok.as_str()), ("name", "v25-meta"), ("type", "openai"),
        ("base_url", "http://169.254.169.254/latest/meta-data"), ("geo", "local"),
    ]).send().await.unwrap();
    assert_eq!(st(&r_meta), 303);
    assert!(r_meta.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").contains("err="), "Metadata-IP muss blockiert werden");
    assert!(db::q1("SELECT id FROM providers WHERE name='v25-meta'", &[]).is_none());

    let r_bad_geo = c_adm.post(app.url("/admin/providers")).form(&[
        ("csrf", tok.as_str()), ("name", "v25-badgeo"), ("type", "openai"),
        ("base_url", cloud_url.as_str()), ("geo", "locl"),
    ]).send().await.unwrap();
    assert_eq!(st(&r_bad_geo), 303);
    assert!(r_bad_geo.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").contains("err="), "Unbekannte geo muss abgelehnt werden");

    // 3) Provider & Routen anlegen
    let now = db::now();
    let p_cloud = db::ex(
        "INSERT INTO providers(name,label,type,base_url,enabled,created_at,geo,no_fallback) VALUES('v25-cloud','Cloud','openai',?,1,?,'global',0)",
        &[&cloud_url, &now],
    );
    let p_local = db::ex(
        "INSERT INTO providers(name,label,type,base_url,enabled,created_at,geo,geo_also,no_fallback) VALUES('v25-local','Local AI','openai',?,1,?,'local','eu',0)",
        &[&local_url, &now],
    );
    let p_fail = db::ex(
        "INSERT INTO providers(name,label,type,base_url,enabled,created_at,geo,no_fallback) VALUES('v25-fail','Fail Primary','openai',?,1,?,'local',1)",
        &[&fail_url, &now],
    );

    // Modell 1: Cloud + Local (Cloud ist billiger!)
    let m1 = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at) VALUES('v25/hybrid','Hybrid','v25',1,?)",
        &[&now],
    );
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,context_length,enabled) VALUES(?,?, 'v25-model', 0.10, 0.20, 32768, 1)", &[&m1, &p_cloud]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,context_length,enabled) VALUES(?,?, 'v25-model', 1.00, 2.00, 32768, 1)", &[&m1, &p_local]);

    // Modell 2: Nur Cloud
    let m2 = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at) VALUES('v25/cloud-only','Cloud Only','v25',1,?)",
        &[&now],
    );
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,context_length,enabled) VALUES(?,?, 'v25-model', 0.10, 0.20, 32768, 1)", &[&m2, &p_cloud]);

    // Modell 3: Defekter Primär-Local (pno_fb=1) + Backup-Local
    let m3 = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at) VALUES('v25/strict-local','Strict Local','v25',1,?)",
        &[&now],
    );
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,context_length,enabled) VALUES(?,?, 'v25-model', 0.01, 0.01, 32768, 1)", &[&m3, &p_fail]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,context_length,enabled) VALUES(?,?, 'v25-model', 1.00, 2.00, 32768, 1)", &[&m3, &p_local]);

    let raw_key = "test-v25-local-bearer-0000000001";
    let kh = llmrouter::security::hash_key(raw_key);
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,'v25-test','test-v25',?,1,?)",
        &[&admin_id, &kh, &now],
    );
    let client = reqwest::Client::new();

    // 4) Unbekannter X-LR-Geo Header → 400 (fail-closed!)
    let r = client.post(app.url("/v1/chat/completions"))
        .bearer_auth(raw_key)
        .header("X-LR-Geo", "locl")
        .json(&json!({"model": "v25/hybrid", "messages": [{"role": "user", "content": "hi"}]}))
        .send().await.unwrap();
    assert_eq!(st(&r), 400, "Typo in X-LR-Geo muss 400 liefern");

    // 5) X-LR-Geo: local wählt LOCAL obwohl Cloud 10x billiger ist
    let r = client.post(app.url("/v1/chat/completions"))
        .bearer_auth(raw_key)
        .header("X-LR-Geo", "local")
        .json(&json!({"model": "v25/hybrid", "messages": [{"role": "user", "content": "hi"}]}))
        .send().await.unwrap();
    assert_eq!(st(&r), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "ok-local");
    assert_eq!(cloud_hits.load(Ordering::SeqCst), 0, "Cloud darf bei X-LR-Geo: local NIE getroffen werden");
    assert_eq!(local_hits.load(Ordering::SeqCst), 1);

    // 6) X-LR-Geo: local auf cloud-only Modell → 404 (fail-closed, kein Leak!)
    let r = client.post(app.url("/v1/chat/completions"))
        .bearer_auth(raw_key)
        .header("X-LR-Geo", "local")
        .json(&json!({"model": "v25/cloud-only", "messages": [{"role": "user", "content": "hi"}]}))
        .send().await.unwrap();
    assert_eq!(st(&r), 404, "Cloud-Only Modell unter local-Pflicht muss 404 liefern");
    assert_eq!(cloud_hits.load(Ordering::SeqCst), 0);

    // 7) Provider mit no_fallback=1 scheitert → KEIN Fallback auf Backup-Route!
    let r = client.post(app.url("/v1/chat/completions"))
        .bearer_auth(raw_key)
        .json(&json!({"model": "v25/strict-local", "messages": [{"role": "user", "content": "hi"}]}))
        .send().await.unwrap();
    assert!(st(&r) >= 500, "Erwartet Fehler ohne Fallback, bekam {}", st(&r));
    assert_eq!(fail_hits.load(Ordering::SeqCst), 1);
    assert_eq!(local_hits.load(Ordering::SeqCst), 1, "Backup-Local darf bei no_fallback=1 des Primär-Providers nicht aufgerufen werden");

    // 8) X-LR-No-Fallback: 1 unterdrückt auch Cross-Model-Fallback (`models: [...]`)!
    let r = client.post(app.url("/v1/chat/completions"))
        .bearer_auth(raw_key)
        .header("X-LR-No-Fallback", "1")
        .json(&json!({"model": "v25/strict-local", "models": ["v25/strict-local", "v25/cloud-only"], "messages": [{"role": "user", "content": "hi"}]}))
        .send().await.unwrap();
    assert!(st(&r) >= 500);
    assert_eq!(cloud_hits.load(Ordering::SeqCst), 0, "Cross-Model-Fallback auf Cloud muss bei X-LR-No-Fallback: 1 unterdrückt sein");

    // 9) Key-UI & Docs zeigen local + no_fallback
    let keys_html = c_adm.get(app.url("/settings/keys")).send().await.unwrap().text().await.unwrap();
    assert!(keys_html.contains("no_fallback") && keys_html.contains("local"));
    let docs_html = c_adm.get(app.url("/docs")).send().await.unwrap().text().await.unwrap();
    assert!(docs_html.contains("X-LR-No-Fallback") && docs_html.contains("X-LR-Geo"));
}
