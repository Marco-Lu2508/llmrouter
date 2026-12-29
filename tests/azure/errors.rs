//! Fehler/Limits (§2.8-5/6/7): Content-Filter (Prompt 400 ohne Hop, Completion 200 durchreichen),
//! 429 (quota/capacity, retry-after-ms), 401/403 (Konto down, nichts Internes), Entra-401-Retry einmal.
use std::collections::HashMap;

use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fakes::*;

fn chat() -> Value {
    json!({"model": "openai/gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
}

/// Provider-Paar: Azure zuerst (priorität 0), einfacher Fallback danach (priorität 1).
async fn setup(app: &TestApp, _st: &State, pfx: &str, azure_key: &str) -> (i64, i64, String) {
    let _ = app;
    let (_u, _k, key) = user_key(&format!("{pfx}@example.org"));
    let pid = entra_provider(&format!("{pfx}-az"), &fake_base(), "germanywestcentral", azure_key);
    let mid = model("openai/gpt-4o");
    route(mid, pid, "gpt-main", None, Some("global"), 2.5, 10.0);
    // Fallback als generischer openai-Provider mit /fb/v1-Basis:
    let fpid2 = {
        db::ex("DELETE FROM providers WHERE name=?", &[&format!("{pfx}-fb2")]);
        db::ex(
            "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
            &[&format!("{pfx}-fb2"), &format!("{pfx}-fb2"), &"openai", &format!("{}/fb/v1", fake_base()), &llmrouter::security::encrypt(FALLBACK_KEY), &now()],
        )
    };
    let rid = route(mid, fpid2, "gpt-fb", None, None, 2.5, 10.0);
    db::ex("UPDATE routes SET priority=1 WHERE id=?", &[&rid]);
    let arid = db::q1("SELECT id FROM routes WHERE provider_id=?", &[&pid]).unwrap().i64("id");
    db::ex("UPDATE routes SET priority=0 WHERE id=?", &[&arid]);
    (pid, fpid2, key)
}

/// Basis des Fake-Upstreams (wird je Test über AZ_TEST_BASE gesetzt, s. setup-Aufrufe).
fn fake_base() -> String {
    std::env::var("AZ_TEST_BASE").unwrap_or_default()
}


/// Route gesund machen (usage der Azure-Route löschen, damit sick_reason sie nicht aussortiert).
fn heal(pid: i64) {
    db::ex("DELETE FROM usage WHERE route_id=(SELECT id FROM routes WHERE provider_id=?)", &[&pid]);
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    llmrouter::core::reset_caches();
}

async fn run(app: &TestApp, key: &str) -> reqwest::Response {
    post_json(app, "/v1/chat/completions", key, &chat()).await
}

#[tokio::test]
async fn test_azure_content_filter_and_limits() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (up, st) = spawn().await;
    unsafe { std::env::set_var("AZ_TEST_BASE", &up.base); std::env::set_var("LR_AZURE_TOKEN_BASE", &up.base) };
    let (azpid, _fbpid, key) = setup(&app, &st, "az-err", AZ_KEY).await;

    // Prompt-Filter: 400 content_filter → KEIN Hop zum Fallback, Client sieht 400 mit Code.
    st.set_mode("prompt_filter");
    heal(azpid);
    let r = run(&app, &key).await;
    let st_status = r.status();
    let j: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(st_status, 400, "{j}");
    let code = j["error"]["code"].as_str().unwrap_or("");
    let typ = j["error"]["type"].as_str().unwrap_or("");
    assert!(code == "content_filter" || typ.contains("content_filter"), "Client-Code content_filter nötig: {j}");
    assert_eq!(st.data_calls_on("/fb/").len(), 0, "kein Hop auf anderen Anbieter");
    assert_eq!(st.data_calls_on("/openai/").len(), 1);
    // usage-Zeile mit status 400 existiert (Kosten-Log, kein 0-Buchen still).
    let u = db::q1("SELECT * FROM usage WHERE user_id=(SELECT id FROM users WHERE email='az-err@example.org') ORDER BY id DESC LIMIT 1", &[]).unwrap();
    assert_eq!(u.i64("status"), 400);
    st.clear();

    // Completion-Filter nicht-stream: 200 mit finish_reason content_filter → durchreichen + abrechnen.
    st.set_mode("completion_filter");
    heal(azpid);
    let r = run(&app, &key).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    assert_eq!(st.data_calls_on("/fb/").len(), 0);
    let u = db::q1("SELECT * FROM usage WHERE user_id=(SELECT id FROM users WHERE email='az-err@example.org') ORDER BY id DESC LIMIT 1", &[]).unwrap();
    assert_eq!(u.i64("status"), 200);
    assert!((u.f64("cost") - 1000.0 * 2.5 / 1e6).abs() < 1e-12, "abgerechnet: {}", u.f64("cost"));
    st.clear();

    // Completion-Filter stream: letzter Chunk finish_reason=content_filter → kein Fallback, 200.
    st.set_mode("completion_filter");
    heal(azpid);
    let body = json!({"model": "openai/gpt-4o", "stream": true, "messages": [{"role": "user", "content": "hi"}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    assert_eq!(r.status(), 200);
    let _text = r.text().await.unwrap_or_default();
    assert_eq!(st.data_calls_on("/fb/").len(), 0, "kein Fallback bei Completion-Filter (Stream)");
    st.clear();

    // Capacity-429: Route gekühlt, Fallback greift, Konto NICHT gesperrt.
    st.set_mode("capacity429");
    heal(azpid);
    let t0 = llmrouter::core::now_ts(); // die 200 ms können auf langsamen Rechnern vor der Prüfung um sein
    let r = run(&app, &key).await;
    assert_eq!(r.status(), 200, "Fallback nach Capacity-429");
    assert_eq!(r.json::<Value>().await.unwrap_or(Value::Null)["choices"][0]["message"]["content"], "fallback");
    assert_eq!(st.data_calls_on("/fb/").len(), 1);
    let down: HashMap<i64, f64> = llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clone();
    assert!(!down.contains_key(&azpid), "Capacity-429 darf das Konto nicht sperren: {down:?}");
    let cool: HashMap<i64, f64> = llmrouter::proxy::upstream::RATE_COOL.lock().clone();
    assert!(cool.values().any(|u| *u > t0), "Route muss gekühlt sein: {cool:?}");
    // Cooldown aus retry-after-ms=200 → kurz (nicht das 60s-Minimum): < 5s ab jetzt.
    let arid = db::q1("SELECT id FROM routes WHERE provider_id=?", &[&azpid]).unwrap().i64("id");
    let until = cool.get(&arid).copied().unwrap_or(0.0);
    assert!(until > 0.0 && until - llmrouter::core::now_ts() < 5.0, "retry-after-ms respektiert (until in {until}s)");
    st.clear();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();

    // Quota-429 mit TPM-Text: ebenfalls nur Route, Fallback.
    st.set_mode("quota429");
    heal(azpid);
    let r = run(&app, &key).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap_or(Value::Null)["choices"][0]["message"]["content"], "fallback");
    let down: HashMap<i64, f64> = llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clone();
    assert!(!down.contains_key(&azpid), "Quota-429 (Azure) nur Route kühlen: {down:?}");
    st.clear();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();

    // 401 (Key): Konto down, Client sieht nur 502-Text ohne Internes, Fallback greift.
    st.set_mode("auth401");
    heal(azpid);
    let r = run(&app, &key).await;
    let status401 = r.status();
    let body401 = r.text().await.unwrap_or_default();
    // je nach Fallback-Ausgang: entweder 200 vom Fallback oder 502 – beides ohne „Access denied“-Wortlaut an Client
    assert!(!body401.contains("Access denied"), "kein internes Detail an Client: {body401}");
    assert!(status401 == 200 || status401 == 502, "status {status401}");
    if status401 == 200 {
        assert_eq!(st.data_calls_on("/fb/").len(), 1);
    }
    let down: HashMap<i64, f64> = llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clone();
    assert!(down.contains_key(&azpid), "401 → ACCOUNT_DOWN: {down:?}");
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    st.clear();

    // 403 (RBAC/Netz): wie Konto-Fehler.
    st.clear();
    heal(azpid);
    st.set_mode("auth403");
    let r = run(&app, &key).await;
    let s403 = r.status();
    eprintln!("[az-err-403] status={s403} calls={:?}", st.calls().iter().map(|c| c.path.clone()).collect::<Vec<_>>());
    assert!(s403 == 200 || s403 == 502, "403: {s403}");
    let down: HashMap<i64, f64> = llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clone();
    assert!(down.contains_key(&azpid), "403 → ACCOUNT_DOWN: {down:?}");
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    st.clear();

    db::ex("UPDATE providers SET enabled=0 WHERE name LIKE 'az-err%'", &[]);
}

#[tokio::test]
async fn test_azure_entra_401_retry_once_with_fresh_token() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (up, st) = spawn().await;
    unsafe { std::env::set_var("AZ_TEST_BASE", &up.base); std::env::set_var("LR_AZURE_TOKEN_BASE", &up.base) };
    // Entra-Provider; Fake weist den ersten Daten-Call (altes Token) mit 401 ab, danach OK.
    // Wir steuern das über mode=always401 + Token-Sequenz nicht mittig – stattdessen: zweiter
    // Daten-Call muss mit frischem Token kommen. Vorbereitet über benutzerdefinierten Pfad:
    // Der Fake liefert bei mode=auth401 immer 401 – damit sehen wir: genau EIN Retry mit
    // frischem Token (2 Token-Fetches, 2 Daten-Calls), dann Konto-Fehler (kein Endlos-Retry).
    let entra = entra_json("az-tenant", "aztest-client", "s3cret", "");
    let (_u, _k, key) = user_key("az-entra-retry@example.org");
    let pid = entra_provider("az-entra-retry", &up.base, "germanywestcentral", &entra);
    let mid = model("openai/gpt-4o");
    route(mid, pid, "gpt-main", None, Some("global"), 2.5, 10.0);
    st.set_mode("auth401");
    heal(pid);
    let r = post_json(&app, "/v1/chat/completions", &key, &chat()).await;
    assert_eq!(r.status(), 502, "nach einem Retry: Konto-Fehler als 502");
    let text = r.text().await.unwrap_or_default();
    assert!(!text.contains("Access denied"), "kein Internes: {text}");
    assert_eq!(st.data_calls_on("/openai/").len(), 2, "401 → einmal frisches Token, einmal neu: {:?}", st.calls());
    let hits = st.authority_hits();
    assert_eq!(hits.len(), 2, "zwei Token-Fetches (erster + frischer): {hits:?}");
    let s = st.data_calls_on("/openai/");
    assert_eq!(s[0].headers.get("authorization").map(String::as_str), Some("Bearer entra-token-1"));
    assert_eq!(s[1].headers.get("authorization").map(String::as_str), Some("Bearer entra-token-2"));
    let down: HashMap<i64, f64> = llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clone();
    assert!(down.contains_key(&pid), "nach Retry weiterhin 401 → ACCOUNT_DOWN: {down:?}");
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    st.clear();
    db::ex("UPDATE providers SET enabled=0 WHERE name='az-entra-retry'", &[]);
}
