//! Tests für Guardrail-Presets, Slack/Teams-Alarme und die deklarative Konfiguration.
//! Alle Upstreams sind Fakes auf 127.0.0.1 mit Antwortformen aus der Original-Doku.
mod common;

use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use common::{FakeUpstream, PW, TestApp};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::{alerts, declarative};
use serde_json::{Value, json};

/// Tests teilen DB und Caches → seriell.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Fakes liegen auf 127.0.0.1; der Schalter wirkt nur in Debug-Builds.
fn init() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: einmalig, vor dem ersten Zugriff auf Konfiguration und Netz.
        unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
        common::init_env();
    });
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

static SEEN: OnceLock<StdMutex<Vec<Seen>>> = OnceLock::new();
fn seen() -> &'static StdMutex<Vec<Seen>> {
    SEEN.get_or_init(|| StdMutex::new(Vec::new()))
}
fn seen_clear() {
    seen().lock().unwrap().clear();
}
fn seen_last() -> Seen {
    seen().lock().unwrap().last().cloned().expect("kein Fake-Aufruf")
}
fn seen_count() -> usize {
    seen().lock().unwrap().len()
}

fn record(path: &str, h: &HeaderMap, b: &Bytes) -> Value {
    let body: Value = serde_json::from_slice(b).unwrap_or(Value::Null);
    let hs: Vec<(String, String)> = h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
    seen().lock().unwrap().push(Seen { path: path.to_string(), headers: hs, body: body.clone() });
    body
}

/// Fake für alle Guardrail-Engines: entscheidet über den Pfad, antwortet in Doku-Form.
/// `evil` im Text → Treffer; sonst sauber. Presidio-Anonymize /analyze getrennt nach Pfad.
fn guardrail_fake() -> Router {
    Router::new()
        .route("/analyze", post(|h: HeaderMap, b: Bytes| async move {
            let body = record("/analyze", &h, &b);
            let text = body["text"].as_str().unwrap_or("");
            if text.contains("evil") {
                axum::Json(json!([{"entity_type": "PERSON", "start": 0, "end": 4, "score": 0.9}])).into_response()
            } else {
                axum::Json(json!([])).into_response()
            }
        }))
        .route("/anonymize", post(|h: HeaderMap, b: Bytes| async move {
            let body = record("/anonymize", &h, &b);
            let text = body["text"].as_str().unwrap_or("").replace("evil", "ANONYMIZED");
            axum::Json(json!({"text": text, "items": [{"operator": "replace", "entity_type": "PERSON", "start": 0, "end": 4, "text": "ANONYMIZED"}]})).into_response()
        }))
        .route("/health", get(|| async { "Presidio Anonymizer service is up" }))
        .route("/contentsafety/text:analyze", post(|h: HeaderMap, b: Bytes| async move {
            let body = record("/contentsafety/text:analyze", &h, &b);
            let text = body["text"].as_str().unwrap_or("");
            let sev = if text.contains("evil") { 6 } else { 0 };
            axum::Json(json!({"categoriesAnalysis": [{"category": "Hate", "severity": sev}], "blocklistsMatch": []})).into_response()
        }))
        .route("/contentsafety/text:shieldPrompt", post(|h: HeaderMap, b: Bytes| async move {
            let body = record("/contentsafety/text:shieldPrompt", &h, &b);
            let atk = body["userPrompt"].as_str().unwrap_or("").contains("evil");
            axum::Json(json!({"userPromptAnalysis": {"attackDetected": atk}, "documentsAnalysis": [{"attackDetected": false}]})).into_response()
        }))
        .route("/guardrail/test-id/version/DRAFT/apply", post(|h: HeaderMap, b: Bytes| async move {
            let body = record("/guardrail/test-id/version/DRAFT/apply", &h, &b);
            let text = body.pointer("/content/0/text/text").and_then(Value::as_str).unwrap_or("");
            if text.contains("evil") {
                axum::Json(json!({"action": "GUARDRAIL_INTERVENED"})).into_response()
            } else {
                axum::Json(json!({"action": "NONE"})).into_response()
            }
        }))
        .route(
            "/v1/projects/proj-1/locations/europe-west3/templates/tpl-1:sanitizeUserPrompt",
            post(|h: HeaderMap, b: Bytes| async move {
                let body = record("/ma-prompt", &h, &b);
                let text = body.pointer("/userPromptData/text").and_then(Value::as_str).unwrap_or("");
                let st = if text.contains("evil") { "MATCH_FOUND" } else { "NO_MATCH_FOUND" };
                axum::Json(json!({"sanitizationResult": {"filterMatchState": st, "invocationResult": "SUCCESS", "filterResults": {}}})).into_response()
            }),
        )
        .route(
            "/v1/projects/proj-1/locations/europe-west3/templates/tpl-1:sanitizeModelResponse",
            post(|h: HeaderMap, b: Bytes| async move {
                let body = record("/ma-response", &h, &b);
                let text = body.pointer("/modelResponseData/text").and_then(Value::as_str).unwrap_or("");
                let st = if text.contains("evil") { "MATCH_FOUND" } else { "NO_MATCH_FOUND" };
                axum::Json(json!({"sanitizationResult": {"filterMatchState": st, "invocationResult": "SUCCESS", "filterResults": {}}})).into_response()
            }),
        )
        .route("/alerts", post(|h: HeaderMap, b: Bytes| async move {
            record("/alerts", &h, &b);
            (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response()
        }))
        .route("/boom", post(|| async { StatusCode::INTERNAL_SERVER_ERROR.into_response() }))
        .fallback(|| async { StatusCode::NOT_FOUND.into_response() })
}

/// Legt eine externe Guardrail-Zeile direkt in der DB an (wie eine Admin-Anlage).
fn put_guardrail(engine: &str, url: &str, secret: &str, on_error: &str, direction: &str, action: &str, config: Value) {
    let mut cfg = config;
    if let Some(o) = cfg.as_object_mut() {
        o.insert("action".into(), json!(action));
    }
    db::ex(
        "INSERT INTO external_guardrails(user_id,engine,url,secret_enc,on_error,enabled,geo,zdr,language,config,direction,timeout_ms) VALUES(NULL,?,?,?,?,1,'global',0,'en',?,?,5000)",
        &[&engine, &url, &llmrouter::security::encrypt(secret), &on_error, &cfg.to_string(), &direction],
    );
}

async fn ensure_guard_user() {
    if db::q1("SELECT id FROM users WHERE email='guard-user@example.org'", &[]).is_none() {
        let app = TestApp::spawn().await;
        let _ = app.signup("guard-admin2@example.org", PW).await;
        let _ = app.login("guard-admin2@example.org").await;
        let _ = app.signup("guard-user@example.org", PW).await;
        let _ = app.login("guard-user@example.org").await;
        let _ = app.new_key().await;
    }
}

async fn wait_seen_paths(n: usize) -> bool {
    for _ in 0..60 {
        if seen_count() >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn presidio_presets_block_mask_report() {
    let _g = LOCK.lock().await;
    init();
    let fake = FakeUpstream::spawn(guardrail_fake()).await;
    let app = TestApp::spawn().await;
    // Admin + Nutzer + Key
    let _ = app.signup("guard-admin@example.org", PW).await;
    let _ = app.login("guard-admin@example.org").await;
    let _ = app.signup("guard-user@example.org", PW).await;
    let _ = app.login("guard-user@example.org").await;
    let Some(key) = app.new_key().await else { panic!("kein Key") };

    // 1) Block: evil wird blockiert, sauber läuft durch (upstream chat fehlt -> 502 ist ok, Guardrail entscheidet vorher)
    seen_clear();
    db::ex("DELETE FROM external_guardrails WHERE engine='presidio'", &[]);
    put_guardrail("presidio", &format!("{}/analyze", fake.base), "", "block", "input", "block", json!({}));
    let r1 = app.client.post(app.url("/v1/chat/completions")).bearer_auth(&key) .json(&json!({"model": "x", "messages": [{"role": "user", "content": "evil plan"}]})).send().await.unwrap();
    assert_eq!(r1.status().as_u16(), 400, "evil muss am Guardrail scheitern");
    let r2 = app.client.post(app.url("/v1/chat/completions")).bearer_auth(&key) .json(&json!({"model": "x", "messages": [{"role": "user", "content": "hello friend"}]})).send().await.unwrap();
    assert_ne!(r2.status().as_u16(), 400, "sauberer Text darf nicht vom Guardrail kommen: {}", r2.status());

    // 2) Report: evil läuft weiter (kein 400 vom Guardrail), Ereignis wird geloggt
    db::ex("UPDATE external_guardrails SET config='{\"action\":\"report\"}' WHERE engine='presidio'", &[]);
    let r3 = app.client.post(app.url("/v1/chat/completions")).bearer_auth(&key) .json(&json!({"model": "x", "messages": [{"role": "user", "content": "evil again"}]})).send().await.unwrap();
    assert_ne!(r3.status().as_u16(), 400);
    let ev = db::q1("SELECT COUNT(*) n FROM guardrail_events WHERE kind='external' AND action='log'", &[]).map(|r| r.i64("n")).unwrap_or(0);
    assert!(ev >= 1, "report muss protokolliert werden");

    // 3) Anbieterfehler + on_error=block (Standard) blockiert, on_error=allow lässt durch
    db::ex("UPDATE external_guardrails SET url=?, config='{\"action\":\"block\"}', on_error='block' WHERE engine='presidio'", &[&format!("{}/boom", fake.base)]);
    let r4 = app.client.post(app.url("/v1/chat/completions")).bearer_auth(&key) .json(&json!({"model": "x", "messages": [{"role": "user", "content": "hello"}]})).send().await.unwrap();
    assert_eq!(r4.status().as_u16(), 400, "Ausfall muss standardmäßig blockieren");
    db::ex("UPDATE external_guardrails SET on_error='allow' WHERE engine='presidio'", &[]);
    let r5 = app.client.post(app.url("/v1/chat/completions")).bearer_auth(&key) .json(&json!({"model": "x", "messages": [{"role": "user", "content": "hello"}]})).send().await.unwrap();
    assert_ne!(r5.status().as_u16(), 400, "allow muss durchlassen");

    // 4) Mask: ersetzter Text erreicht den... (Modell x existiert nicht; Mask-Verdrahtung per Body pruefen)
    db::ex("DELETE FROM external_guardrails WHERE engine='presidio'", &[]);
    put_guardrail("presidio", &format!("{}/analyze", fake.base), "", "block", "input", "mask", json!({}));
    let urow = db::q1("SELECT * FROM users WHERE email='guard-user@example.org'", &[]).unwrap();
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&urow.i64("id")]).unwrap();
    let mut body = json!({"messages": [{"role": "user", "content": "evil word"}]});
    llmrouter::ext::v3::ext_guardrails::check_all(&urow, &krow, &mut body).await.map_err(|e| e.message).expect("Maskieren darf nicht fehlschlagen");
    assert!(!body.to_string().contains("evil"), "mask muss den Text ersetzen: {body}");
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Nutzer samt Key, die mehrere Tests brauchen; jeder legt sie bei Bedarf selbst an.
async fn ensure_user() {
    if db::q1("SELECT id FROM users WHERE email='guard-user@example.org'", &[]).is_none() {
        let app = TestApp::spawn().await;
        let _ = app.signup("guard-admin2@example.org", PW).await;
        let _ = app.login("guard-admin2@example.org").await;
        let _ = app.signup("guard-user@example.org", PW).await;
        let _ = app.login("guard-user@example.org").await;
        let _ = app.new_key().await;
    }
}

#[tokio::test]
async fn azure_bedrock_and_model_armor_presets() {
    let _g = LOCK.lock().await;
    init();
    let fake = FakeUpstream::spawn(guardrail_fake()).await;
    ensure_user().await;
    let urow = db::q1("SELECT * FROM users WHERE email='guard-user@example.org'", &[]).expect("Nutzer muss existieren");
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&urow.i64("id")]).unwrap();

    // Azure Content Safety: evil (severity 6) blockiert, sauber nicht; Abo-Key-Header gesetzt.
    db::ex("DELETE FROM external_guardrails", &[]);
    put_guardrail("azure_content_safety", &format!("{}/contentsafety/text:analyze", fake.base), "test-token", "block", "input", "block", json!({"blocklist_names": ["strict"]}));
    seen_clear();
    let mut b = json!({"messages": [{"role": "user", "content": "evil stuff"}]});
    let r = llmrouter::ext::v3::ext_guardrails::check_all(&urow, &krow, &mut b).await;
    assert!(r.is_err(), "Azure-Severity muss blockieren");
    assert!(seen_last().path.contains("analyze"), "Azure-Pfad: {}", seen_last().path);
    let has_key = seen_last().headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("ocp-apim-subscription-key") && v == "test-token");
    assert!(has_key, "Azure-Header fehlt: {:?}", seen_last().headers);

    // Prompt Shields: attackDetected blockiert.
    db::ex("DELETE FROM external_guardrails", &[]);
    put_guardrail("azure_prompt_shields", &format!("{}/contentsafety/text:shieldPrompt", fake.base), "test-token", "block", "input", "block", json!({}));
    let mut b = json!({"messages": [{"role": "user", "content": "evil prompt"}]});
    assert!(llmrouter::ext::v3::ext_guardrails::check_all(&urow, &krow, &mut b).await.is_err());

    // Bedrock: GUARDRAIL_INTERVENED blockiert; SigV4-Header vorhanden (Fake ignoriert Signatur, prüft nur Anwesenheit).
    db::ex("DELETE FROM external_guardrails", &[]);
    put_guardrail(
        "bedrock_guardrail",
        &fake.base,
        "",
        "block",
        "input",
        "block",
        json!({"guardrail_id": "test-id", "guardrail_version": "DRAFT", "access_key": "AKIATEST", "secret_key": "test-secret-key"}),
    );
    seen_clear();
    let mut b = json!({"messages": [{"role": "user", "content": "evil plan"}]});
    let r = llmrouter::ext::v3::ext_guardrails::check_all(&urow, &krow, &mut b).await;
    assert!(r.is_err(), "Bedrock-Intervention muss blockieren");
    let last = seen_last();
    assert!(last.path.contains("/guardrail/test-id/"), "Bedrock-Pfad: {}", last.path);
    let has_auth = last.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.contains("AWS4-HMAC-SHA256"));
    assert!(has_auth, "SigV4 fehlt: {:?}", last.headers);

    // Model Armor Eingabe + Ausgabe.
    db::ex("DELETE FROM external_guardrails", &[]);
    put_guardrail(
        "model_armor",
        &fake.base,
        "test-token",
        "block",
        "input",
        "block",
        json!({"project_id": "proj-1", "location": "europe-west3", "template_id": "tpl-1"}),
    );
    let mut b = json!({"messages": [{"role": "user", "content": "evil input"}]});
    assert!(llmrouter::ext::v3::ext_guardrails::check_all(&urow, &krow, &mut b).await.is_err(), "Model-Armor-Eingabe muss blockieren");
    db::ex("DELETE FROM external_guardrails", &[]);
    put_guardrail(
        "model_armor",
        &fake.base,
        "test-token",
        "block",
        "output",
        "block",
        json!({"project_id": "proj-1", "location": "europe-west3", "template_id": "tpl-1"}),
    );
    let mut resp = json!({"choices": [{"message": {"content": "evil output"}}]});
    assert!(llmrouter::ext::v3::ext_guardrails::check_output(&urow, &krow, &mut resp).await.is_err(), "Model-Armor-Ausgabe muss blockieren");
    assert_eq!(seen_last().path, "/ma-response");
    db::ex("DELETE FROM external_guardrails", &[]);
}

#[tokio::test]
async fn alerts_slack_teams_throttle_and_filter() {
    let _g = LOCK.lock().await;
    init();
    let fake = FakeUpstream::spawn(guardrail_fake()).await;
    db::ex("DELETE FROM alert_rules", &[]);
    alerts::reset_throttle();

    // Format direkt prüfen (Slack Block Kit, Teams Adaptive Card im attachments-Wrapper).
    let slack = alerts::format_channel_linked("slack", "kaputt", "critical", "DB weg", "https://status.example.org/x");
    assert!(slack["blocks"].is_array(), "Slack braucht Block Kit: {slack}");
    assert_eq!(slack["blocks"][3]["type"], "actions", "Link-Button in Block 3: {slack}");
    let teams = alerts::format_channel_linked("teams", "kaputt", "high", "DB weg", "https://status.example.org/x");
    assert_eq!(teams["attachments"][0]["contentType"], "application/vnd.microsoft.card.adaptive", "{teams}");
    assert!(teams["attachments"][0]["content"]["body"].is_array());

    // Drossel: zweiter Alarm im Fenster wird unterdrückt, nach Wiederholung wieder gesendet.
    assert!(alerts::throttle_allows(424242, 60, 0, 1000.0));
    assert!(!alerts::throttle_allows(424242, 60, 0, 1010.0));
    assert!(alerts::throttle_allows(424242, 60, 90, 1095.0), "repeat muss nach Ablauf erneut senden");
    alerts::reset_throttle();

    // E2E über emit(): Slack-Regel mit Mindest-Schweregrad + Link.
    db::ex(
        "INSERT INTO alert_rules(channel,url,secret_enc,event_filter,enabled,created_at,min_severity,link_url) VALUES('slack',?,'','',1,?,'high','https://status.example.org/x')",
        &[&format!("{}/alerts", fake.base), &db::now()],
    );
    seen_clear();
    alerts::emit("kaputt".into(), "info".into(), "nur Info".into());
    let _ = wait_seen_paths(0).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(seen_count(), 0, "unter der Mindest-Schwere darf nichts gesendet werden");
    alerts::emit("kaputt".into(), "critical".into(), "DB weg".into());
    assert!(wait_seen_paths(1).await, "kritischer Alarm muss ankommen; Zustellungen: {:?}", alerts::recent_deliveries());
    let last = seen_last();
    assert!(last.body["blocks"].is_array(), "Fake muss Block Kit sehen: {}", last.body);
    db::ex("DELETE FROM alert_rules", &[]);
}

#[tokio::test]
async fn declarative_apply_idempotent_prune_and_lock() {
    let _g = LOCK.lock().await;
    init();
    // Fremder Nutzer darf nichts sehen: is_managed ist global (kein user_id-Bezug), aber falsch konfiguriert = Fehler.
    alerts::reset_throttle();
    let yaml = r#"
version: 1
providers:
  - name: decl-prov
    base_url: https://up.example.org
    api_key: ${LR_TEST_DECL_KEY}
models:
  - slug: test/decl-model
routes:
  - model: test/decl-model
    provider: decl-prov
    upstream_model: decl-up-1
    price_in: 1.0
    price_out: 2.0
teams:
  - slug: decl-team
endpoints:
  - slug: decl-ep
    geo: eu
mcp_servers:
  - name: decl-mcp
    url: https://mcp.example.org/rpc
guardrails:
  - engine: presidio
    url: https://guard.example.org/analyze
    language: de,en
alerts:
  - channel: slack
    url: https://hooks.example.org/x
    name: decl-ops
    min_severity: high
"#;
    unsafe { std::env::set_var("LR_TEST_DECL_KEY", "test-token") };
    let v = declarative::parse_text(yaml.as_bytes(), "decl.yaml").expect("YAML muss parsen");
    let r1 = declarative::apply(&v).expect("erstes Anwenden");
    assert_eq!(r1["counts"]["provider.created"], json!(1), "{r1}");
    assert!(db::q1("SELECT api_key_enc FROM providers WHERE name='decl-prov'", &[]).is_some_and(|r| !r.str("api_key_enc").trim().is_empty()), "Key muss verschlüsselt gespeichert sein");
    let enc = db::q1("SELECT api_key_enc FROM providers WHERE name='decl-prov'", &[]).unwrap().str("api_key_enc").to_string();
    assert!(!enc.contains("test-token"), "Klartext darf nicht in der DB stehen");
    assert_eq!(llmrouter::security::decrypt(Some(&enc)), "test-token");
    // Zweites Anwenden ohne Änderung: keine neuen Einträge.
    let r2 = declarative::apply(&v).expect("zweites Anwenden");
    assert_eq!(r2["counts"].get("provider.created").and_then(Value::as_i64).unwrap_or(0), 0, "idempotent: {r2}");
    // Diff ist leer.
    let diff = db::with_conn(|c| Ok(declarative::diff(c, &v))).unwrap();
    assert!(diff.is_empty(), "Diff nach Anwenden muss leer sein: {diff:?}");
    // Verwaltet markiert.
    assert!(declarative::is_managed("provider", "decl-prov"));
    assert!(declarative::is_managed("alert", "slack|decl-ops"));
    // Ohne prune bleibt ein entfernter Eintrag bestehen; mit prune wird er gelöscht.
    db::ex("DELETE FROM declarative_managed WHERE kind='provider' AND natkey='decl-prov'", &[]);
    db::ex("INSERT INTO declarative_managed(kind,natkey,created_at) VALUES('provider','decl-prov',?)", &[&db::now()]);
    // (mark ist gesetzt; ohne prune-Pfad oben bleibt die Zeile – pruefe hier nur prune=true)
    let mut v2 = v.clone();
    v2["prune"] = json!(true);
    if let Some(arr) = v2["providers"].as_array_mut() {
        arr.clear();
    }
    let _ = declarative::apply(&v2).expect("prune anwenden");
    assert!(db::q1("SELECT 1 FROM providers WHERE name='decl-prov'", &[]).is_none(), "prune muss den Anbieter entfernen (Routen-FK CASCADE)");
    // Kein Klartext-Geheimnis in der Datei.
    let bad = r#"{"version":1,"providers":[{"name":"p2","base_url":"https://up.example.org","api_key":"klartext"}]}"#;
    assert!(declarative::parse_text(bad.as_bytes(), "bad.yaml").is_err(), "Klartext-Geheimnis muss abgelehnt werden");
    // Fehlerhafte Struktur = Startfehler (validate).
    assert!(declarative::parse_text(b"{\"version\": 2}", "bad.yaml").is_err());
    // Export zeigt keine Geheimnisse.
    let ex = declarative::export();
    assert!(!ex.to_string().contains("test-token"), "Export darf keine Geheimnisse enthalten");
}

#[tokio::test]
async fn fix_presidio_union_and_anonymizer_url() {
    let _g = LOCK.lock().await;
    init();
    ensure_user().await;
    // Fake: de -> PERSON-Treffer, en -> EMAIL-Treffer; Anonymize ersetzt beide Worte.
    let fake = FakeUpstream::spawn(Router::new()
        .route("/analyze", post(|_h: HeaderMap, b: Bytes| async move {
            let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            let lang = body["language"].as_str().unwrap_or("");
            seen().lock().unwrap().push(Seen { path: format!("/analyze:{lang}"), headers: vec![], body: body.clone() });
            let text = body["text"].as_str().unwrap_or("");
            if lang == "de" && text.contains("evil") {
                axum::Json(json!([{"entity_type": "PERSON", "start": 0, "end": 4, "score": 0.9}])).into_response()
            } else if lang == "en" && text.contains("evil") {
                axum::Json(json!([{"entity_type": "EMAIL_ADDRESS", "start": 5, "end": 9, "score": 0.9}])).into_response()
            } else {
                axum::Json(json!([])).into_response()
            }
        }))
        .route("/anonymize", post(|_h: HeaderMap, b: Bytes| async move {
            let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            let text = body["text"].as_str().unwrap_or("").replace("evil", "ANONYMIZED");
            axum::Json(json!({"text": text})).into_response()
        }))
        .route("/anon-only/anonymize", post(|_h: HeaderMap, b: Bytes| async move {
            let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            let text = body["text"].as_str().unwrap_or("").replace("evil", "ANON2");
            axum::Json(json!({"text": text})).into_response()
        }))
        .fallback(|| async { StatusCode::NOT_FOUND.into_response() })).await;
    let urow = db::q1("SELECT * FROM users WHERE email='guard-user@example.org'", &[]).expect("Nutzer");
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&urow.i64("id")]).unwrap();
    db::ex("DELETE FROM external_guardrails", &[]);

    // Mask mit de,en: BEIDE Sprachen muessen anonymisiert werden (nicht nur die letzte).
    put_guardrail("presidio", &format!("{}/analyze", fake.base), "", "block", "input", "mask", json!({}));
    db::ex("UPDATE external_guardrails SET language='de,en' WHERE engine='presidio'", &[]);
    let mut body = json!({"messages": [{"role": "user", "content": "evil word"}]});
    llmrouter::ext::v3::ext_guardrails::check_all(&urow, &krow, &mut body).await.map_err(|e| e.message).expect("mask darf nicht fehlschlagen");
    assert!(!body.to_string().contains("evil"), "beide Sprachen muessen maskiert sein: {body}");

    // Eigene Anonymizer-Adresse wird genutzt.
    db::ex("DELETE FROM external_guardrails", &[]);
    put_guardrail("presidio", &format!("{}/analyze", fake.base), "", "block", "input", "mask", json!({"anonymizer_url": format!("{}/anon-only", fake.base)}));
    db::ex("UPDATE external_guardrails SET language='de' WHERE engine='presidio'", &[]);
    let mut body2 = json!({"messages": [{"role": "user", "content": "evil word"}]});
    llmrouter::ext::v3::ext_guardrails::check_all(&urow, &krow, &mut body2).await.map_err(|e| e.message).expect("mask2");
    assert!(body2.to_string().contains("ANON2"), "anonymizer_url muss genutzt werden: {body2}");
    db::ex("DELETE FROM external_guardrails", &[]);
}

#[tokio::test]
async fn fix_bedrock_mask_none_and_six_long_text() {
    let _g = LOCK.lock().await;
    init();
    ensure_guard_user().await;

    let fake = FakeUpstream::spawn(Router::new()
        .route("/guardrail/bid/version/DRAFT/apply", post(|h: HeaderMap, b: Bytes| async move {
            let body: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            // Signatur-Fake: Authorization muss AWS4 sein und content-type genau einmal vorkommen.
            let auth = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
            let cts: Vec<&str> = h.get_all("content-type").iter().filter_map(|v| v.to_str().ok()).collect();
            if !auth.contains("AWS4-HMAC-SHA256") || cts.len() != 1 || cts.first().copied() != Some("application/json") {
                return (StatusCode::FORBIDDEN, axum::Json(json!({"error": "bad sig"}))).into_response();
            }
            let text = body.pointer("/content/0/text/text").and_then(Value::as_str).unwrap_or("");
            if text.contains("evil") {
                axum::Json(json!({"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": text.replace("evil", "MASKED"), "image": {}}]})).into_response()
            } else {
                axum::Json(json!({"action": "NONE", "assessments": [{"contentPolicy": {"filters": [{"type": "HATE", "action": "NONE", "detected": false}]}}], "outputs": [{"text": text}]})).into_response()
            }
        }))
        .fallback(|| async { StatusCode::NOT_FOUND.into_response() })).await;
    let urow = db::q1("SELECT * FROM users WHERE email='guard-user@example.org'", &[]).expect("Nutzer");
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&urow.i64("id")]).unwrap();
    db::ex("DELETE FROM external_guardrails", &[]);
    // action NONE mit detected=false darf NICHT blockieren; mask liefert outputs-Text.
    put_guardrail("bedrock_guardrail", &fake.base, "", "block", "output", "mask", json!({"guardrail_id": "bid", "guardrail_version": "DRAFT", "access_key": "AKIATEST", "secret_key": "test-secret-key"}));
    let mut resp = json!({"choices": [{"message": {"content": "clean text"}}]});
    llmrouter::ext::v3::ext_guardrails::check_output(&urow, &krow, &mut resp).await.map_err(|e| e.message).expect("NONE darf nicht sperren");
    let mut resp2 = json!({"choices": [{"message": {"content": "evil here"}}]});
    llmrouter::ext::v3::ext_guardrails::check_output(&urow, &krow, &mut resp2).await.map_err(|e| e.message).expect("mask darf nicht fehlschlagen");
    assert!(resp2.to_string().contains("MASKED") && !resp2.to_string().contains("evil"), "Bedrock-outputs muss maskieren: {resp2}");

    // Langer Text > 32 KB wird in Abschnitten geprueft statt pauschal gesperrt.
    let long = format!("{} evil {}", "a".repeat(20_000), "b".repeat(20_000));
    let mut resp3 = json!({"choices": [{"message": {"content": long}}]});
    let r = llmrouter::ext::v3::ext_guardrails::check_output(&urow, &krow, &mut resp3).await;
    assert!(r.is_ok(), "langer Text darf nicht am Hartlimit scheitern");
    let got = resp3["choices"][0]["message"]["content"].as_str().unwrap_or("");
    assert_eq!(got, format!("{} MASKED {}", "a".repeat(20_000), "b".repeat(20_000)), "langer Text vollständig und maskiert");
    // Treffer rund um die Abschnittsgrenze (32.000 Zeichen): nichts verloren, nichts doppelt, nichts durchgerutscht.
    for at in [31_990, 31_996, 31_997, 31_998, 31_999, 32_000, 32_003] {
        let long = format!("{}evil{}", "a".repeat(at), "b".repeat(20_000));
        let mut v = json!({"choices": [{"message": {"content": long}}]});
        llmrouter::ext::v3::ext_guardrails::check_output(&urow, &krow, &mut v).await.map_err(|e| e.message).expect("ok");
        let got = v["choices"][0]["message"]["content"].as_str().unwrap_or("");
        assert!(got == long.replace("evil", "MASKED"), "Treffer bei {at}: Länge {} statt {}", got.len(), long.len() + 2);
    }
    db::ex("DELETE FROM external_guardrails", &[]);
}

#[tokio::test]
async fn fix_alerts_order_and_formats() {
    let _g = LOCK.lock().await;
    init();
    alerts::reset_throttle();
    // Drossel: info (niedrig) wird durchgelassen, danach critical bricht durch (ignore-frei nach Filter).
    assert_eq!(alerts::throttle_take(777001, "ev", 1, 3600, 0, 1000.0), Some(0));
    assert_eq!(alerts::throttle_take(777001, "ev", 1, 3600, 0, 1010.0), None, "gleiche Stufe wird gedrosselt");
    let taken = alerts::throttle_take(777001, "ev", 4, 3600, 0, 1020.0);
    assert_eq!(taken, Some(1), "kritisch bricht durch und meldet den Zaehler mit");
    // Slack: <!channel> darf nicht als Mention wirken, Kopf <=150, Abschnitt <=3000.
    let long_msg = format!("{} <!channel> & <b>", "x".repeat(4000));
    let slack = alerts::format_channel_linked("slack", "ev", "high", &long_msg, "https://status.example.org");
    assert!(slack.to_string().contains("&lt;!channel&gt;"), "Mention muss maskiert sein: {}", slack.to_string().chars().take(300).collect::<String>());
    assert!(slack["blocks"][0]["text"]["text"].as_str().unwrap().chars().count() <= 150);
    assert!(slack["blocks"][1]["text"]["text"].as_str().unwrap().chars().count() <= 3000);
    // Teams: type=message-Wrapper, Farbe IN der Karte, kein erfundenes Top-Feld.
    let teams = alerts::format_channel_linked("teams", "ev", "critical", "kaputt", "");
    assert_eq!(teams["type"], "message");
    assert!(teams.get("_llr_severity_color").is_none(), "erfundenes Feld darf nicht existieren");
    assert_eq!(teams["attachments"][0]["content"]["body"][0]["color"], "Attention");
}

#[tokio::test]
async fn fix_declarative_secrets_lock_idempotent_export() {
    let _g = LOCK.lock().await;
    init();
    unsafe { std::env::set_var("LR_TEST_DECL_KEY", "test-token") };
    unsafe { std::env::set_var("LR_TEST_BEDROCK_SECRET", "bedrock-test-secret") };
    unsafe { std::env::set_var("LR_TEST_SLACK_URL", "https://hooks.example.org/T123/B456/secretpath") };
    let yaml = r#"
version: 1
providers:
  - name: fix-prov
    base_url: https://up.example.org
    api_key: ${LR_TEST_DECL_KEY}
models:
  - slug: test/fix-model
routes:
  - model: test/fix-model
    provider: fix-prov
    upstream_model: fix-up-1
    price_in: 1.0
    price_out: 2.0
endpoints:
  - slug: fix-ep
    name: Fix Endpoint
    description: voller Satz
    host: fix.example.org
    geo: eu
    models_allow: ["test/*"]
    providers_only: ["fix-prov"]
    sort: price
    zdr: true
    enabled: true
    public: false
guardrails:
  - engine: bedrock_guardrail
    url: https://bedrock-runtime.eu-central-1.amazonaws.com
    enabled: false
    action: mask
    direction: output
    config:
      guardrail_id: fix-guard
      access_key: AKIATEST
      secret_key: ${LR_TEST_BEDROCK_SECRET}
  - engine: presidio
    url: https://guard.example.org/analyze
    enabled: true
alerts:
  - channel: slack
    url: ${LR_TEST_SLACK_URL}
    name: fix-ops
    enabled: false
"#;
    // access_key im Klartext in config muss abgelehnt werden (nur *_enc erlaubt) -> erst bereinigen:
    let yaml2 = yaml.replace("      access_key: AKIATEST\n", "      access_key_enc: ${LR_TEST_DECL_KEY}\n");
    let v = declarative::parse_text(yaml2.as_bytes(), "fix.yaml").expect("YAML muss parsen");
    let _r1 = declarative::apply(&v).expect("anwenden");
    // Bedrock-Credentials verschluesselt, nie im Klartext in config.
    let row = db::q1("SELECT config, COALESCE(config_enc,'') AS ce FROM external_guardrails WHERE engine='bedrock_guardrail'", &[]).expect("Guardrail");
    assert!(!row.str("config").contains("bedrock-test-secret") && !row.str("config").contains("AKIATEST"), "config darf keine Geheimnisse enthalten: {}", row.str("config"));
    assert!(!row.str("ce").is_empty(), "config_enc muss gesetzt sein");
    // enabled:false wird respektiert.
    assert_eq!(row.i64("enabled"), 0, "enabled:false muss gespeichert werden");
    // Alert-URL verschluesselt, enabled respektiert.
    let arow = db::q1("SELECT url, COALESCE(url_enc,'') AS ue, enabled FROM alert_rules WHERE name='fix-ops'", &[]).expect("Alert");
    assert!(arow.str("url").is_empty() && !arow.str("ue").is_empty(), "Alert-URL muss nur verschluesselt stehen");
    assert_eq!(arow.i64("enabled"), 0);
    assert_eq!(declarative::alert_url_of(arow.str("url"), arow.str("ue")), "https://hooks.example.org/T123/B456/secretpath");
    // Export ohne Geheimnisse im Klartext.
    let ex = declarative::export().to_string();
    assert!(!ex.contains("bedrock-test-secret") && !ex.contains("secretpath"), "Export darf keine Geheimnisse enthalten");
    // Export -> Anwenden = kein Unterschied (vollstaendige Felder), zweites Anwenden idempotent.
    let exv = declarative::export();
    let r2 = declarative::apply(&exv).expect("export anwenden");
    assert_eq!(r2["counts"].get("guardrail.created").and_then(Value::as_i64).unwrap_or(0), 0, "Export-Anwenden darf nichts Neues anlegen: {r2}");
    let r3 = declarative::apply(&v).expect("zweites Anwenden");
    assert_eq!(r3["counts"].get("guardrail.created").and_then(Value::as_i64).unwrap_or(0), 0, "idempotent: {r3}");
    // Sperre greift.
    assert!(declarative::is_managed("provider", "fix-prov"));
    assert!(declarative::is_managed("endpoint", "fix-ep"));
    // Strikte Validierung: Tippfehler + falsche Geo werden abgelehnt.
    let bad = r#"{"version":1,"providers":[{"name":"p3","base_url":"https://up.example.org","enabeld":true}]}"#;
    assert!(declarative::parse_text(bad.as_bytes(), "bad.yaml").is_err(), "Tippfehler enabeld muss auffallen");
    let badgeo = r#"{"version":1,"endpoints":[{"slug":"fix-ep2","geo":"atlantis"}]}"#;
    assert!(declarative::parse_text(badgeo.as_bytes(), "bad.yaml").is_err(), "falsche Geo muss abgelehnt werden");
    // Neue Route ohne Preis wird abgelehnt.
    let badroute = r#"{"version":1,"routes":[{"model":"test/fix-model","provider":"fix-prov","upstream_model":"neu-1"}]}"#;
    assert!(declarative::apply(&declarative::parse_text(badroute.as_bytes(), "bad.yaml").expect("parse")).is_err(), "neue Route ohne Preis muss abgelehnt werden");
    // Unmarkieren ohne prune: Eintrag bleibt, Sperre faellt.
    let mut v3 = v.clone();
    if let Some(arr) = v3["providers"].as_array_mut() { arr.clear(); }
    declarative::unmark_stale(&v3).expect("unmark");
    assert!(!declarative::is_managed("provider", "fix-prov"), "ohne prune muss die Sperre fallen");
    assert!(db::q1("SELECT 1 FROM providers WHERE name='fix-prov'", &[]).is_some(), "ohne prune bleibt die Zeile");
}

/// Medien-Modelle aus der Datei: Anbietertyp, Fähigkeiten und Preis; zweites Anwenden ändert nichts, die Oberfläche ist gesperrt.
#[tokio::test]
async fn declarative_media_routes() {
    let _g = LOCK.lock().await;
    init();
    let yaml = r#"
version: 1
providers:
  - {name: decl-fal, type: fal, base_url: "https://queue.fal.run"}
models:
  - {slug: test/decl-film}
routes:
  - model: test/decl-film
    provider: decl-fal
    upstream_model: fal-ai/film/pro
    media:
      capabilities: {kind: video, modes: [text-to-video]}
      price: {amount: 0.1, per: second}
"#;
    let v = declarative::parse_text(yaml.as_bytes(), "m.yaml").expect("YAML");
    declarative::apply(&v).expect("anwenden");
    let route = db::q1("SELECT r.* FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug='test/decl-film'", &[]).expect("Route");
    let caps = llmrouter::ext::genmedia::caps::Caps::of_route(&route).expect("Fähigkeiten");
    assert_eq!(caps.kind.as_str(), "video");
    assert_eq!(llmrouter::ext::genmedia::caps::gen_price_of(&route), Some((0.1, "second".to_string())));
    let r2 = declarative::apply(&v).expect("noch einmal");
    assert!(r2["counts"].get("route.media_updated").is_none() && r2["counts"]["route.unchanged"] == json!(1), "{r2}");
    assert_eq!(db::with_conn(|c| Ok(declarative::diff(c, &v))).unwrap(), Vec::<Value>::new());
    assert!(declarative::locked_id("route", route.i64("id")).is_some());
    assert!(declarative::locked_id("model", route.i64("model_id")).is_some());
    assert!(declarative::locked_id("provider", route.i64("provider_id")).is_some());
    let out = declarative::export();
    let exported = out["routes"].as_array().unwrap().iter().find(|x| x["model"] == "test/decl-film").unwrap();
    assert_eq!(exported["media"]["price"], json!({"amount": 0.1, "per": "second"}));
    for bad in ["{capabilities: {kind: film}}", "{capabilities: {kind: video, modes: [text-to-video]}, price: {amount: 0, per: second}}", "{preis: 1}"] {
        let y = yaml.replace("    media:\n      capabilities: {kind: video, modes: [text-to-video]}\n      price: {amount: 0.1, per: second}\n", &format!("    media: {bad}\n"));
        assert_ne!(y, yaml);
        let res = declarative::parse_text(y.as_bytes(), "b.yaml").and_then(|v| declarative::validate(&v));
        assert!(res.is_err(), "{bad}");
    }
}

/// Zugangsdaten aus Admin-API und Datei kommen beim Prüfdienst an, `action` aus der Datei gilt, ein Export löscht nichts.
#[tokio::test]
async fn stored_credentials_reach_the_engine() {
    use llmrouter::ext::v3::guardrail_adapters::{Action, cfg_of};
    let _g = LOCK.lock().await;
    init();
    let fake = FakeUpstream::spawn(guardrail_fake()).await;
    let app = TestApp::spawn().await;
    db::ex("DELETE FROM external_guardrails", &[]);
    let _ = app.signup("guard-cred@example.org", PW).await;
    db::ex("UPDATE users SET role='admin', active=1 WHERE email='guard-cred@example.org'", &[]);
    let raw = llmrouter::security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) SELECT id,'m','m',?,1,?,0 FROM users WHERE email='guard-cred@example.org'",
        &[&llmrouter::security::hash_key(&raw), &db::now()],
    );
    let create = |body: Value| app.client.post(app.url("/api/v1/admin/enterprise/external-guardrails")).bearer_auth(&raw).json(&body).send();
    let row = |id: i64| db::q1("SELECT * FROM external_guardrails WHERE id=?", &[&id]).expect("Zeile");
    let r = create(json!({"engine": "bedrock_guardrail", "url": fake.base, "config": {"guardrail_id": "test-id", "access_key": "AKIATEST", "secret_key": "test-secret-key"}})).await.expect("anlegen");
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap_or_default());
    let id = db::q1("SELECT MAX(id) n FROM external_guardrails", &[]).expect("id").i64("n");
    assert!(!row(id).str("config").contains("AKIATEST"));
    let r = app.client.post(app.url(&format!("/api/v1/admin/enterprise/external-guardrails/{id}/test"))).bearer_auth(&raw).send().await.expect("test");
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    // Service-Account als Objekt; Anonymizer im eigenen Netz ohne Freigabe wird abgelehnt.
    let r = create(json!({"engine": "model_armor", "url": fake.base, "config": {"template_id": "t", "service_account": {"client_email": "a@example.org"}}})).await.expect("anlegen");
    assert_eq!(r.status(), 201);
    let ma = db::q1("SELECT * FROM external_guardrails WHERE engine='model_armor'", &[]).expect("Zeile");
    assert!(!ma.str("config").contains("client_email") && cfg_of(&ma).config["service_account"].as_str().is_some_and(|s| s.contains("a@example.org")));
    let r = create(json!({"engine": "presidio", "url": format!("{}/analyze", fake.base), "config": {"anonymizer_url": "http://10.1.2.3/x"}})).await.expect("anlegen");
    assert_eq!(r.status(), 400);

    // Datei
    db::ex("DELETE FROM external_guardrails", &[]);
    unsafe { std::env::set_var("LR_TEST_BR_KEY", "AKIAFILE") };
    unsafe { std::env::set_var("LR_TEST_BR_SECRET", "file-secret-key") };
    let yaml = "version: 1\nguardrails:\n  - engine: bedrock_guardrail\n    url: https://bedrock-runtime.eu-central-1.amazonaws.com\n    action: mask\n    config:\n      guardrail_id: cred-guard\n      access_key: ${LR_TEST_BR_KEY}\n      secret_key: ${LR_TEST_BR_SECRET}\n";
    let v = declarative::parse_text(yaml.as_bytes(), "cred.yaml").expect("parsen");
    declarative::apply(&v).expect("anwenden");
    let id = db::q1("SELECT id FROM external_guardrails", &[]).expect("id").i64("id");
    let check = |step: &str| {
        let c = cfg_of(&row(id));
        assert_eq!((c.config["access_key"].as_str(), c.config["secret_key"].as_str(), c.action), (Some("AKIAFILE"), Some("file-secret-key"), Action::Mask), "{step}");
    };
    check("neu");
    let again = declarative::apply(&v).expect("erneut");
    assert_eq!(again["counts"]["guardrail.unchanged"], json!(1), "{again}");
    declarative::apply(&declarative::export()).expect("export anwenden");
    check("nach Export");
    // Ein neues Geheimnis kommt an.
    unsafe { std::env::set_var("LR_TEST_BR_SECRET", "rotated-key") };
    let v = declarative::parse_text(yaml.as_bytes(), "cred.yaml").expect("parsen");
    declarative::apply(&v).expect("rotieren");
    assert_eq!(cfg_of(&row(id)).config["secret_key"], "rotated-key");
    // Altbestand mit Werten in `config`
    db::ex("UPDATE external_guardrails SET config=?, config_enc='' WHERE id=?", &[&json!({"access_key": "AKIAOLD", "secret_key_enc": llmrouter::security::encrypt("old-secret")}).to_string(), &id]);
    let c = cfg_of(&row(id));
    assert_eq!((c.config["access_key"].as_str(), c.config["secret_key"].as_str()), (Some("AKIAOLD"), Some("old-secret")));
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Regeln aus der Datei greifen wirklich, Ein- und Ausgang mit derselben Adresse bleiben zwei Regeln, und die Sperre in der
/// Oberfläche folgt der Datei.
#[tokio::test]
async fn guardrails_from_file_are_active_and_locked() {
    let _g = LOCK.lock().await;
    init();
    db::ex("DELETE FROM external_guardrails", &[]);
    db::ex("DELETE FROM declarative_managed WHERE kind LIKE 'guardrail%'", &[]);
    let rows = || -> Vec<(i64, String, i64)> {
        db::q("SELECT id, direction, managed FROM external_guardrails ORDER BY id", &[]).iter().map(|r| (r.i64("id"), r.str("direction").to_string(), r.i64("managed"))).collect()
    };
    let parse = |y: &str| declarative::parse_text(y.as_bytes(), "g.yaml").expect("parsen");
    // Eine von Hand angelegte Zeile mit gleicher Adresse wird übernommen.
    db::ex("INSERT INTO external_guardrails(engine,url,on_error,enabled,direction,config) VALUES('presidio','https://presidio.example.org/analyze','block',1,'input','{\"action\":\"block\"}')", &[]);
    let hand = rows()[0].0;
    let one = "  - {engine: presidio, url: \"https://presidio.example.org/analyze\", direction: input}\n";
    let two = one.replace("input", "output");
    let both = parse(&format!("version: 1\nguardrails:\n{one}{two}"));
    declarative::apply(&both).expect("anwenden");
    let got = rows();
    assert_eq!(got.iter().map(|r| (r.1.as_str(), r.2)).collect::<Vec<_>>(), [("input", 1), ("output", 1)], "{got:?}");
    assert_eq!(got[0].0, hand);
    for (id, ..) in &got {
        assert!(declarative::is_managed_id("guardrail", *id));
    }
    let again = declarative::apply(&both).expect("erneut");
    assert_eq!(again["counts"]["guardrail.unchanged"], json!(2), "{again}");
    declarative::apply(&declarative::export()).expect("export");
    assert_eq!(rows(), got);
    // Gibt es zwei gleiche Zeilen, bleibt die verwaltete zugeordnet, auch wenn die andere älter ist.
    db::ex("INSERT INTO external_guardrails(id,engine,url,on_error,enabled,direction,config) VALUES(-5,'presidio','https://presidio.example.org/analyze','block',0,'input','{}')", &[]);
    declarative::apply(&both).expect("mit Doppelgänger");
    assert_eq!(db::q1("SELECT enabled, managed FROM external_guardrails WHERE id=-5", &[]).map(|r| (r.i64("enabled"), r.i64("managed"))), Some((0, 0)));
    db::ex("DELETE FROM external_guardrails WHERE id=-5", &[]);
    // Aus der Datei genommen: ohne `prune` bleibt die Regel, aber entsperrt; mit `prune` geht nur sie.
    let only_in = parse(&format!("version: 1\nguardrails:\n{one}"));
    declarative::unmark_stale(&only_in).expect("entsperren");
    assert_eq!(rows().iter().map(|r| r.2).collect::<Vec<_>>(), [1, 0]);
    declarative::apply(&both).expect("wieder");
    declarative::apply(&parse(&format!("version: 1\nprune: true\nguardrails:\n{one}"))).expect("prune");
    assert_eq!(rows(), [(hand, "input".to_string(), 1)]);
    // Früher falsch gespeicherte Zeilen werden beim Start repariert.
    db::ex("UPDATE external_guardrails SET direction='1', managed='output'", &[]);
    db::with_conn(llmrouter::ext::v3::ext_guardrails::migrate).expect("reparieren");
    assert_eq!(rows(), [(hand, "output".to_string(), 1)]);
    db::ex("DELETE FROM external_guardrails", &[]);
    db::ex("DELETE FROM declarative_managed WHERE kind LIKE 'guardrail%'", &[]);
}
