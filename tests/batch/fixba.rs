//! fix-ba: Abschluss-Review-Befunde zu Batch beheben (K3/E1 Idempotenz, H3 Gebuehren/
//! Geo/Tier, M6 __betas, ACCESS-M3 Datenresidenz im Worker). Gegen FakeUpstream (127.0.0.1).
//! Rot gegen Basis 1e0c839, gruen nach den Fixes.

use llmrouter::batch::run_once_with;
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix::*;
use crate::formats::paid_user;
use crate::fake2::Seen;

fn an_hdr(key: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("x-api-key", key.parse().unwrap());
    h.insert("anthropic-version", "2023-06-01".parse().unwrap());
    h
}

fn oa_hdr(key: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("authorization", format!("Bearer {key}").parse().unwrap());
    h
}

async fn get_j(app: &TestApp, path: &str, h: HeaderMap) -> Value {
    app.client.get(app.url(path)).headers(h).send().await.unwrap().json().await.unwrap()
}

async fn get_t(app: &TestApp, path: &str, h: HeaderMap) -> String {
    app.client.get(app.url(path)).headers(h).send().await.unwrap().text().await.unwrap()
}

async fn post_j(app: &TestApp, path: &str, h: HeaderMap, body: &Value) -> (u16, Value) {
    let r = app.client.post(app.url(path)).headers(h).json(body).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

fn calls() -> Vec<Seen> {
    crate::fake2::calls()
}

/// Szenario wie fees/env: anthropic-direkt (pname anthropic, $5/$25) + openai (gpt-x $1/$2
/// und gpt-6.3-astra $8/$40) auf dem fix-ba-Fake. Gibt den Fake zurueck (Basis-URL).
async fn ba_scenario() -> FakeUpstream {
    let up = FakeUpstream::spawn(crate::fake2::router()).await;
    let _an = provider("anthropic", "anthropic", &format!("{}/anB/v1", up.base), "sk-an-test");
    let _oa = provider("openai", "openai", &format!("{}/oaB/v1", up.base), "sk-oa-test");
    let cs = model("anthropic/claude-opus-5-5", "Claude Opus", "anthropic");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&cs]);
    let r = route(cs, _an, "claude-opus-5-5", 5.0, 25.0);
    db::ex("UPDATE routes SET context_length=1000000, max_output=32000 WHERE id=?", &[&r]);
    let gx = model("openai/gpt-x", "GPT-X", "openai");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&gx]);
    route(gx, _oa, "gpt-x", 1.0, 2.0);
    let ast = model("openai/gpt-6.3-astra", "Astra", "openai");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&ast]);
    route(ast, _oa, "gpt-6.3-astra", 8.0, 40.0);
    up
}

fn set_batch_api(name: &str, api: &str, factor: f64) {
    db::ex("UPDATE providers SET batch_api=?, batch_factor=? WHERE name=?", &[&api, &factor, &name]);
}

fn an_item(cid: &str, params: Value) -> Value {
    json!({"custom_id": cid, "params": params})
}

fn an_params(model: &str, extra: Value) -> Value {
    let mut p = json!({"model": model, "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]});
    if let Some(o) = extra.as_object() {
        for (k, v) in o {
            p[k] = v.clone();
        }
    }
    p
}

/// Worker mehrfach durchlaufen lassen; `checked_at` zuruecksetzen, damit Jobs sofort erneut gepollt werden (wie in tests/batch.rs).
async fn pump(app: &TestApp, n: usize) {
    for _ in 0..n {
        run_once_with(&app.state).await;
        db::ex("UPDATE batch_jobs SET checked_at=0", &[]);
    }
}

fn usage_rows(batch_id: &str) -> Vec<llmrouter::db::Row> {
    db::q("SELECT * FROM usage WHERE batch_id=? ORDER BY id", &[&batch_id])
}

// ---------------------------------------------------------------------------
// K3/E1 Idempotenz
// ---------------------------------------------------------------------------

/// Crash zwischen Upstream-Annahme und Items-UPDATE: Die Upstream-ID steht am Job
/// (vor dem Items-UPDATE persistiert) -> der Wiederanlauf pollt weiter, reicht
/// NICHT erneut ein (CREATE_COUNT bleibt 1) und bucht genau einmal.
#[tokio::test]
async fn test_fixba_crash_after_submit_no_double() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("anthropic", "anthropic", 0.5);
    let (_uid, _kid, key) = paid_user("fixba-crash1@example.org", true);
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key),
        &json!({"requests": [an_item("c1", an_params("anthropic/claude-opus-5-5", json!({})))]})).await;
    assert_eq!(st, 200, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    // Erster Durchlauf: Einreichung (Job submitted + ID), dann Crash-Simulation:
    run_once_with(&app.state).await;
    assert_eq!(*crate::fake2::CREATE_COUNT.lock(), 1, "genau eine Upstream-Einreichung");
    // Crash zwischen Persistenz und Items-UPDATE nachstellen: Items zurueck auf pending,
    // job_id NULL – der Job traegt aber die Upstream-ID.
    let j = db::q1("SELECT * FROM batch_jobs WHERE batch_id=?", &[&bid]).expect("Job");
    assert_eq!(j.str("status"), "submitted");
    assert!(!j.str("upstream_id").is_empty(), "Upstream-ID vor Items-UPDATE persistiert");
    db::ex("UPDATE batch_items SET status='pending', job_id=NULL, result=NULL, cost=0, usage_id=NULL WHERE batch_id=?", &[&bid]);
    db::ex("DELETE FROM usage WHERE batch_id=?", &[&bid]);
    db::ex("UPDATE batches SET status='in_progress' WHERE id=?", &[&bid]);
    // Wiederanlauf (neuer `process`-Durchlauf = Neustart):
    pump(&app, 3).await;
    assert_eq!(*crate::fake2::CREATE_COUNT.lock(), 1, "keine Doppeleinreichung nach Crash (K3)");
    let rows = usage_rows(&bid);
    assert_eq!(rows.len(), 1, "genau eine Buchung: {:?}", rows.len());
    let it = db::q1("SELECT * FROM batch_items WHERE batch_id=?", &[&bid]).unwrap();
    assert_eq!(it.str("status"), "succeeded");
    assert!(it.opt_i64("usage_id").is_some());
}

/// Crash zwischen usage-Zeile und Statuswechsel (Alt-Stand ohne TX): Item ist
/// `submitted`, usage_id schon gesetzt -> kein zweiter Claim, keine Doppelbuchung.
#[tokio::test]
async fn test_fixba_crash_between_usage_and_status_no_double_book() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("anthropic", "anthropic", 0.5);
    let (uid, kid, key) = paid_user("fixba-crash2@example.org", true);
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key),
        &json!({"requests": [an_item("c2", an_params("anthropic/claude-opus-5-5", json!({})))]})).await;
    assert_eq!(st, 200, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    pump(&app, 3).await;
    assert_eq!(usage_rows(&bid).len(), 1);
    db::ex("UPDATE batches SET status='in_progress' WHERE id=?", &[&bid]);
    // Crash-Stand nachstellen: usage existiert, Item haengt auf submitted, usage_id gesetzt.
    let u = usage_rows(&bid)[0].clone();
    db::ex("UPDATE batch_items SET status='submitted', result=NULL, cost=0, usage_id=? WHERE batch_id=?",
        &[&u.i64("id"), &bid]);
    // Erneut pollen (gleiche Ergebnisdatei) -> darf NICHT ein zweites Mal buchen.
    db::ex("UPDATE batch_jobs SET status='in_progress' WHERE batch_id=?", &[&bid]);
    pump(&app, 3).await;
    assert_eq!(usage_rows(&bid).len(), 1, "keine Doppelbuchung nach Crash zwischen usage und Status (K3)");
    let it = db::q1("SELECT * FROM batch_items WHERE batch_id=?", &[&bid]).unwrap();
    assert_eq!(it.str("status"), "succeeded");
    let _ = (uid, kid);
}

/// `submitting`-Job ohne Upstream-ID (Crash waehrend des Calls): OpenAI-Wiederfindung
/// ueber metadata/list findet den Batch -> weiter pollen, keine Doppeleinreichung.
#[tokio::test]
async fn test_fixba_submitting_recovered_via_metadata() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("openai", "openai", 0.5);
    let (_uid, _kid, _key) = paid_user("fixba-meta@example.org", true);
    // Upstream-Fake kennt bereits einen Batch mit unserem Token (Crash nach POST /batches).
    let token = "subtok_deadbeefcafe1234";
    crate::fake2::OA_BATCHES.lock().push(("batch_up_found".into(), json!({"lr_submit_token": token})));
    // Lokalen Batch manuell anlegen wie nach einem Crash: Job submitting ohne ID, Items pending.
    let user = db::q1("SELECT * FROM users WHERE email=?", &[&"fixba-meta@example.org"]).unwrap();
    let krow = db::q1("SELECT * FROM api_keys WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&user.i64("id")]).unwrap();
    let now = core::now_ts();
    let bid = "batch_localcrash1";
    db::ex(
        "INSERT INTO batches(id,user_id,key_id,api,endpoint,status,input_file_id,metadata,total,created_at,expires_at,submit_token) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        &[&bid, &user.i64("id"), &krow.i64("id"), &"openai", &"chat", &"in_progress", &"file-in", &"{}", &1_i64, &now, &(now + 86400.0), &token],
    );
    let route = db::q1("SELECT id FROM routes WHERE upstream_model='gpt-x' LIMIT 1", &[]).unwrap();
    db::ex(
        "INSERT INTO batch_jobs(batch_id,provider_id,kind,status,created_at,route_id,submit_token) VALUES(?,?,?,?,?,?,?)",
        &[&bid, &db::q1("SELECT id FROM providers WHERE name='openai'", &[]).unwrap().i64("id"), &"openai", &"submitting", &(now - 700.0), &route.i64("id"), &token],
    );
    db::ex(
        "INSERT INTO batch_items(batch_id,custom_id,model,route_id,request,status,updated_at) VALUES(?,?,?,?,?,?,?)",
        &[&bid, &"r0", &"openai/gpt-x", &route.i64("id"),
          &json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}]}).to_string(), &"pending", &now],
    );
    let _ = up;
    pump(&app, 3).await;
    assert_eq!(*crate::fake2::CREATE_COUNT.lock(), 0, "keine Doppeleinreichung: Wiederfindung statt Neueinreichung (K3/E1)");
    let j = db::q1("SELECT * FROM batch_jobs WHERE batch_id=?", &[&bid]).unwrap();
    assert_eq!(j.str("upstream_id"), "batch_up_found");
    assert_eq!(usage_rows(bid).len(), 1, "genau eine Buchung aus dem wiedergefundenen Batch");
}

/// `submitting`-Job ohne Upstream-ID und ohne Wiederfindung (Anthropic kann das
/// laut Doku nicht): Items werden mit klarer Meldung fehlgeschlagen – NIE blind
/// lokal und NIE erneut nativ (keine Doppelzahlung des Betreibers, E1).
#[tokio::test]
async fn test_fixba_submitting_unrecoverable_failed_not_local() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("anthropic", "anthropic", 0.5);
    let (_uid, kid, key) = paid_user("fixba-lost@example.org", true);
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&_uid]).unwrap();
    let krow = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]).unwrap();
    let now = core::now_ts();
    let bid = "msgbatch_lost1";
    db::ex(
        "INSERT INTO batches(id,user_id,key_id,api,endpoint,status,metadata,total,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[&bid, &user.i64("id"), &krow.i64("id"), &"anthropic", &"chat", &"in_progress", &"{}", &1_i64, &now, &(now + 86400.0)],
    );
    let route = db::q1("SELECT r.id, p.id pid FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.upstream_model='claude-opus-5-5' LIMIT 1", &[]).unwrap();
    db::ex(
        "INSERT INTO batch_jobs(batch_id,provider_id,kind,status,created_at,route_id,submit_token) VALUES(?,?,?,?,?,?,?)",
        &[&bid, &route.i64("pid"), &"anthropic", &"submitting", &(now - 700.0), &route.i64("id"), &"subtok_x"],
    );
    db::ex(
        "INSERT INTO batch_items(batch_id,custom_id,model,route_id,request,status,updated_at) VALUES(?,?,?,?,?,?,?)",
        &[&bid, &"a1", &"anthropic/claude-opus-5-5", &route.i64("id"),
          &json!({"model": "anthropic/claude-opus-5-5", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}).to_string(), &"pending", &now],
    );
    let _ = key;
    pump(&app, 3).await;
    assert_eq!(*crate::fake2::CREATE_COUNT.lock(), 0, "keine Doppeleinreichung (E1)");
    assert!(usage_rows(bid).is_empty(), "kein blinder Lokallauf (kein zweiter Upstream-Call)");
    let it = db::q1("SELECT * FROM batch_items WHERE batch_id=?", &[&bid]).unwrap();
    assert_eq!(it.str("status"), "errored");
    let res = it.str("result");
    assert!(res.contains("abgebrochen") && res.contains("NICHT erneut"), "klare Meldung: {res}");
    let j = db::q1("SELECT * FROM batch_jobs WHERE batch_id=?", &[&bid]).unwrap();
    assert_eq!(j.str("status"), "failed");
}

// ---------------------------------------------------------------------------
// H3 Gebuehren / Geo / Tier
// ---------------------------------------------------------------------------

/// Batch mit Anthropic-Web-Suche bucht die Gebuehr ($10/1k) zusaetzlich zu den Tokens.
#[tokio::test]
async fn test_fixba_batch_web_search_fee() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("anthropic", "anthropic", 0.5);
    crate::fake2::AN_RESULTS.lock().clone_from(&json!({"custom_id": "w1", "result": {"type": "succeeded", "message": {
        "id": "msg_w", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
        "usage": {"input_tokens": 1000, "output_tokens": 500, "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0, "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
            "server_tool_use": {"web_search_requests": 3, "web_fetch_requests": 0, "code_execution_requests": 0}}}}}));
    let (_uid, _kid, key) = paid_user("fixba-fee1@example.org", true);
    let params = an_params("anthropic/claude-opus-5-5", json!({"tools": [{"type": "web_search_20260318", "name": "web_search"}]}));
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [an_item("w1", params)]})).await;
    assert_eq!(st, 200, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    pump(&app, 3).await;
    let rows = usage_rows(&bid);
    assert_eq!(rows.len(), 1, "eine Buchung: {rows:?}");
    let u = &rows[0];
    // Token: 1000×$5 + 500×$25 = 0,0175, Batch 0,5 -> 0,00875; Gebuehr 3×0,01 = 0,03 voll.
    let want = 0.00875 + 0.03;
    assert!((u.f64("fee_cost") - 0.03).abs() < 1e-9, "fee_cost {} != 0.03", u.f64("fee_cost"));
    assert!((u.f64("cost") - want).abs() < 1e-9, "cost {} != {want}", u.f64("cost"));
    assert_eq!(u.i64("web_search_calls"), 3);
}

/// `inference_geo: "us"` im Batch: 1,1x auf alle Token-Posten (Batch-Faktor bleibt).
#[tokio::test]
async fn test_fixba_batch_inference_geo_us() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("anthropic", "anthropic", 0.5);
    crate::fake2::AN_RESULTS.lock().clone_from(&json!({"custom_id": "g1", "result": {"type": "succeeded", "message": {
        "id": "msg_g", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
        "usage": {"input_tokens": 1000, "output_tokens": 500, "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0, "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}}}}}));
    let (_uid, _kid, key) = paid_user("fixba-geo@example.org", true);
    let params = an_params("anthropic/claude-opus-5-5", json!({"inference_geo": "us"}));
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [an_item("g1", params)]})).await;
    assert_eq!(st, 200, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    pump(&app, 3).await;
    let rows = usage_rows(&bid);
    assert_eq!(rows.len(), 1);
    // 1000×5 + 500×25 = 17,5/1e6; Batch 0,5 -> 0,00875; Geo 1,1x -> 0,009625.
    let want = 0.0175 * 0.5 * 1.1;
    assert!((rows[0].f64("cost") - want).abs() < 1e-12, "cost {} != {want} (1,1x Geo fehlt?)", rows[0].f64("cost"));
    assert!((rows[0].f64("cost_input") - 1000.0 * 5.0 / 1e6 * 0.5 * 1.1).abs() < 1e-12, "input {}", rows[0].f64("cost_input"));
}

/// Was sich nicht zaehlen laesst, wird bei der Annahme abgelehnt statt gratis gebucht:
/// Server-Tools auf einer Route ohne belegte Saetze (OpenAI-Provider als Anthropic-Route).
#[tokio::test]
async fn test_fixba_batch_fee_tool_rejected_on_unpriced_route() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    // Route fuer claude-opus auf den OpenAI-Provider-Fake legen (kein belegter Satz).
    let oa = db::q1("SELECT id FROM providers WHERE name='openai'", &[]).unwrap().i64("id");
    let mid = db::q1("SELECT id FROM models WHERE slug='anthropic/claude-opus-5-5'", &[]).unwrap().i64("id");
    let rid = db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)",
        &[&mid, &oa, &"claude-opus-5-5", &5.0f64, &25.0f64]);
    db::ex("UPDATE routes SET context_length=1000000 WHERE id=?", &[&rid]);
    // Die guenstigere echte Anthropic-Route deaktivieren, damit die Wahl sicher trifft.
    db::ex("UPDATE routes SET enabled=0 WHERE provider_id=(SELECT id FROM providers WHERE name='anthropic') AND model_id=?", &[&mid]);
    core::reset_caches();
    let (_uid, _kid, key) = paid_user("fixba-reject@example.org", true);
    let params = an_params("anthropic/claude-opus-5-5", json!({"tools": [{"type": "web_search_20260318", "name": "web_search"}]}));
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [an_item("r1", params)]})).await;
    assert_eq!(st, 400, "Annahme muss ablehnen statt gratis zu buchen: {b}");
    let msg = b["error"]["message"].as_str().unwrap_or("");
    assert!(msg.contains("nicht abgerechnet") || msg.contains("nicht unterstützt"), "klare Meldung: {msg}");
    db::ex("UPDATE routes SET enabled=1 WHERE id=?", &[&rid]);
}

/// Responses-Batch mit Web-Suche bucht die OpenAI-Gebuehr aus dem Output ($10/1k voll).
#[tokio::test]
async fn test_fixba_responses_batch_web_search_fee() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("openai", "openai", 0.5);
    crate::fake2::AN_RESULTS.lock().clone_from(&json!([{"custom_id": "r1",
        "response": {"status_code": 200, "body": {"id": "resp_r1", "object": "response", "status": "completed", "model": "gpt-6.3-astra",
            "output": [
                {"id": "ws_1", "type": "web_search_call", "status": "completed", "action": {"type": "search", "query": "wetter"}},
                {"id": "ws_2", "type": "web_search_call", "status": "completed", "action": {"type": "search", "query": "news"}},
                {"id": "m1", "type": "message", "status": "completed", "role": "assistant",
                    "content": [{"type": "output_text", "text": "ok", "annotations": []}]}],
            "usage": {"input_tokens": 1000, "output_tokens": 500, "total_tokens": 1500,
                "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0}}}},
        "error": null}]));
    crate::fake2::RESP_OUTPUT.lock().clone_from(&json!([
        {"id": "ws_1", "type": "web_search_call", "status": "completed", "action": {"type": "search", "query": "wetter"}},
        {"id": "ws_2", "type": "web_search_call", "status": "completed", "action": {"type": "search", "query": "news"}},
        {"id": "m1", "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "ok", "annotations": []}]}]));
    let (_uid, _kid, key) = paid_user("fixba-rfee@example.org", true);
    // OpenAI-Batch-Eingabedatei ueber die Files-API hochladen.
    let line = json!({"custom_id": "r1", "method": "POST", "url": "/v1/responses",
        "body": {"model": "openai/gpt-6.3-astra", "input": "wetter?",
            "tools": [{"type": "web_search"}]}}).to_string();
    let part = reqwest::multipart::Part::bytes(line.into_bytes()).file_name("in.jsonl").mime_str("application/jsonl").unwrap();
    let form = reqwest::multipart::Form::new().text("purpose", "batch").part("file", part);
    let f: Value = app.client.post(app.url("/v1/files")).headers(oa_hdr(&key)).multipart(form).send().await.unwrap().json().await.unwrap();
    let (st, b) = post_j(&app, "/v1/batches", oa_hdr(&key),
        &json!({"input_file_id": f["id"], "endpoint": "/v1/responses", "completion_window": "24h"})).await;
    assert_eq!(st, 200, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    pump(&app, 3).await;
    run_once_with(&app.state).await;
    let rows = usage_rows(&bid);
    assert_eq!(rows.len(), 1, "eine Buchung: {rows:?}");
    let u = &rows[0];
    // Token (life): 1000×$8 + 500×$40 = 0,028; Batch 0,5 -> 0,014; Gebuehr 2×0,01 = 0,02 voll.
    let want = 0.014 + 0.02;
    assert!((u.f64("fee_cost") - 0.02).abs() < 1e-9, "fee_cost {} != 0.02", u.f64("fee_cost"));
    assert!((u.f64("cost") - want).abs() < 1e-9, "cost {} != {want}", u.f64("cost"));
    assert_eq!(u.i64("web_search_calls"), 2);
}

// ---------------------------------------------------------------------------
// M6 __betas
// ---------------------------------------------------------------------------

/// `__betas` (Auto-Betas der Compaction) duerfen nie im Upstream-Body stehen;
/// sie muessen als `anthropic-beta`-Header ankommen (wie im Live-Pfad).
#[tokio::test]
async fn test_fixba_betas_never_in_upstream_body() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("anthropic", "anthropic", 0.5);
    let (_uid, _kid, key) = paid_user("fixba-betas@example.org", true);
    // context_management mit Compaction-Edit -> build_inner ergaenzt Auto-Betas (__betas).
    let params = an_params("anthropic/claude-opus-5-5", json!({
        "context_management": {"edits": [{"type": "compact_20260112", "trigger": {"type": "input_tokens", "value": 150000}}]}}));
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [an_item("b1", params)]})).await;
    assert_eq!(st, 200, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    run_once_with(&app.state).await;
    // Upstream-Create-Call des Fakes pruefen: kein __betas im Body, Header gesetzt.
    let seen = calls();
    let create = seen.iter().find(|c| c.path == "/anB/v1/messages/batches").expect("Create-Call");
    let body_s = create.body.to_string();
    assert!(!body_s.contains("__betas"), "__betas nie im Upstream-Body: {body_s}");
    let beta = create.headers.get("anthropic-beta").cloned().unwrap_or_default();
    assert!(beta.contains("compact-2026-01-12"), "Auto-Beta als Header: {beta}");
    assert!(beta.contains("context-management-2025-06-27"), "Auto-Beta als Header: {beta}");
    let _ = (bid, get_t, get_j);
}

// ---------------------------------------------------------------------------
// ACCESS-M3 Datenresidenz im Worker
// ---------------------------------------------------------------------------

/// EU-Host-Batch lokal ausgefuehrt: nie ueber die US-Route (Host-Pflicht bei der
/// Annahme festgehalten), selbst wenn die native Einreichung lokal faellt.
#[tokio::test]
async fn test_fixba_eu_host_batch_local_never_us_route() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    // Endpoint mit eigenem Host: EU-Host -> eu. Zwei Provider fuer dasselbe Modell (eu teuer, global billig).
    db::ex("DELETE FROM endpoints", &[]);
    db::ex("INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at) VALUES('eu','EU','eu.llm.firma.de','eu',1,1,0,0,0)", &[]);
    db::ex("INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at) VALUES('global','Global','global.llm.firma.de','',1,1,1,0,0)", &[]);
    llmrouter::core::endpoints::invalidate();
    db::set_setting("default_required_geo", "");
    llmrouter::proxy::models::invalidate();
    let up_base = db::q1("SELECT base_url FROM providers WHERE name='openai'", &[]).map(|r| r.str("base_url").to_string()).unwrap_or_default();
    let base = up_base.trim_end_matches("/oaB/v1").to_string();
    let eu = provider("fixba-eu", "openai", &format!("{base}/oaB/v1"), "sk-eu-test");
    let gl = provider("fixba-global", "openai", &format!("{base}/oaB/v1"), "sk-gl-test");
    db::ex("UPDATE providers SET geo='eu', region='eu-west-1' WHERE id=?", &[&eu]);
    db::ex("UPDATE providers SET geo='global', region='us-east-1' WHERE id=?", &[&gl]);
    let mid = model("acme/fixba-geo", "FixBA Geo", "acme");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id IN (?,?)", &[&mid, &eu, &gl]);
    route(mid, gl, "gp-up", 0.1, 0.2);
    route(mid, eu, "gp-up", 3.0, 15.0);
    // Lokaler Pfad (kein nativer Batch) – der Worker waehlt die Route selbst.
    set_batch_api("fixba-eu", "local", 1.0);
    set_batch_api("fixba-global", "local", 1.0);
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    let (_uid, _kid, key) = paid_user("fixba-euhost@example.org", true);
    // Batch ueber den EU-Host anlegen (Host-Header).
    let r = app.client.post(app.url("/v1/messages/batches"))
        .headers(an_hdr(&key)).header("Host", "eu.llm.firma.de")
        .json(&json!({"requests": [an_item("e1", an_params("acme/fixba-geo", json!({})))]})).send().await.unwrap();
    assert_eq!(r.status(), 200, "EU-Host-Annahme");
    let b: Value = r.json().await.unwrap();
    let bid = b["id"].as_str().unwrap().to_string();
    // Annahme speichert Host + Geo.
    let brow = db::q1("SELECT * FROM batches WHERE id=?", &[&bid]).unwrap();
    assert_eq!(brow.str("lr_host"), "eu.llm.firma.de");
    assert_eq!(brow.str("lr_geo"), "eu");
    pump(&app, 3).await;
    let rows = usage_rows(&bid);
    assert_eq!(rows.len(), 1, "lokale Buchung: {rows:?}");
    assert_eq!(rows[0].str("provider"), "fixba-eu", "EU-Host-Batch nur ueber EU-Route (M3)");
    db::ex("DELETE FROM endpoints", &[]);
    llmrouter::core::endpoints::invalidate();
    llmrouter::proxy::models::invalidate();
}

/// Native Einreichung: heutige Regeln des Endpoints gelten auch für schon angelegte Batches, ein Key mit ZDR-Endpoint kommt durch,
/// und ein Anbieter ohne primären Key nutzt seinen Pool-Key – beim Einreichen und beim Abholen.
#[tokio::test]
async fn test_fixba_native_submit_rechecks_endpoint_and_uses_pool_key() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    crate::fake2::clear();
    set_batch_api("anthropic", "anthropic", 0.5);
    let pid = db::q1("SELECT id FROM providers WHERE name='anthropic'", &[]).unwrap().i64("id");
    db::ex("UPDATE providers SET api_key_enc=NULL, zdr=0 WHERE id=?", &[&pid]);
    db::ex("INSERT INTO provider_keys(provider_id, label, api_key_enc, enabled, weight, created_at) VALUES(?,'p',?,1,1,?)", &[&pid, &llmrouter::security::encrypt("sk-pool"), &db::now()]);
    db::ex("DELETE FROM endpoints", &[]);
    let ep = db::ex("INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at) VALUES('zdr','ZDR','zdr.llm.firma.de','',1,1,0,0,0)", &[]);
    llmrouter::core::endpoints::invalidate();
    core::reset_caches();
    let (_uid, kid, key) = paid_user("fixba-epzdr@example.org", true);
    let create = async |host: &str| {
        let r = app.client.post(app.url("/v1/messages/batches")).headers(an_hdr(&key)).header("Host", host)
            .json(&json!({"requests": [an_item("c1", an_params("anthropic/claude-opus-5-5", json!({})))]})).send().await.unwrap();
        let st = r.status();
        let b: Value = r.json().await.unwrap();
        assert_eq!(st, 200, "{b}");
        b["id"].as_str().unwrap().to_string()
    };
    let bid = create("zdr.llm.firma.de").await;
    db::ex("UPDATE endpoints SET zdr=1 WHERE id=?", &[&ep]);
    llmrouter::core::endpoints::invalidate();
    pump(&app, 2).await;
    assert_eq!(*crate::fake2::CREATE_COUNT.lock(), 0, "Endpoint verlangt inzwischen ZDR");
    let it = db::q1("SELECT status, result FROM batch_items WHERE batch_id=?", &[&bid]).unwrap();
    assert!(it.str("status") == "errored" && it.str("result").contains("Regeln des Endpoints"), "{it:?}");

    db::ex("UPDATE providers SET zdr=1 WHERE id=?", &[&pid]);
    db::ex("UPDATE api_keys SET endpoints=? WHERE id=?", &[&json!([ep]).to_string(), &kid]);
    let bid = create("localhost").await;
    pump(&app, 3).await;
    assert_eq!(*crate::fake2::CREATE_COUNT.lock(), 1, "Key mit ZDR-Endpoint wird nativ eingereicht");
    assert_eq!(usage_rows(&bid).len(), 1);
    let seen: Vec<String> = calls().iter().filter(|c| c.path.contains("batches")).map(|c| c.headers.get("x-api-key").cloned().unwrap_or_default()).collect();
    assert!(seen.len() >= 2 && seen.iter().all(|k| k == "sk-pool"), "{seen:?}");
    db::ex("DELETE FROM provider_keys WHERE provider_id=?", &[&pid]);
    db::ex("DELETE FROM endpoints", &[]);
    llmrouter::core::endpoints::invalidate();
}

/// Neustart: Offene Batches zählen weiter gegen Limits und Budgets.
#[tokio::test]
async fn test_fixba_open_batches_keep_their_reservation_after_restart() {
    use llmrouter::batch::create::{forget_reservations, restore_reservations};
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    set_batch_api("anthropic", "local", 1.0);
    core::reset_caches();
    let (uid, kid, key) = paid_user("fixba-restart@example.org", true);
    db::ex("UPDATE api_keys SET limit_cost=0.4 WHERE id=?", &[&kid]); // ein Batch kostet bis zu 0,25 $
    let body = json!({"requests": [an_item("r1", an_params("anthropic/claude-opus-5-5", json!({"max_tokens": 10000})))]});
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &body).await;
    assert_eq!(st, 200, "{b}");
    forget_reservations();
    let sub = format!("sub:{uid}");
    assert_eq!(llmrouter::ext::v3::ledger::inflight(&sub), 0.0);
    restore_reservations();
    let held = llmrouter::ext::v3::ledger::inflight(&sub);
    assert!((0.24..0.3).contains(&held), "{held}");
    restore_reservations(); // nicht doppelt
    assert_eq!(llmrouter::ext::v3::ledger::inflight(&sub), held);
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &body).await;
    assert_eq!(st, 400, "{b}");
    db::ex("UPDATE batches SET status='cancelled' WHERE user_id=?", &[&uid]);
    db::ex("UPDATE batch_items SET status='canceled' WHERE batch_id IN (SELECT id FROM batches WHERE user_id=?)", &[&uid]);
    llmrouter::batch::create::release_finished();
    assert_eq!(llmrouter::ext::v3::ledger::inflight(&sub), 0.0);
}

/// Offene Batches sind zugesagtes Geld: Der Chat darf dasselbe Limit nicht noch einmal ausgeben.
#[tokio::test]
async fn open_batches_count_against_chat_and_media_limits() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _up = ba_scenario().await;
    set_batch_api("anthropic", "local", 1.0);
    core::reset_caches();
    let (uid, kid, key) = paid_user("fixba-held@example.org", true);
    let row = |t: &str, id: i64| db::q1(&format!("SELECT * FROM {t} WHERE id=?"), &[&id]).unwrap();
    let chat = || {
        let (ok, why, t) = core::limits::reserve(&row("users", uid), &json!({"messages": [], "max_tokens": 10}), None, Some(&row("api_keys", kid)));
        core::release(t);
        (ok, why)
    };
    let body = json!({"requests": [an_item("r1", an_params("anthropic/claude-opus-5-5", json!({"max_tokens": 10000})))]});
    let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &body).await;
    assert_eq!(st, 200, "{b}");
    db::ex("UPDATE api_keys SET limit_cost=0.2 WHERE id=?", &[&kid]); // der Batch hält rund 0,25 $
    let (ok, why) = chat();
    assert!(!ok && why.contains("offene Batches"), "{why}");
    let (ok, why, _) = llmrouter::media_api::bill::reserve(&row("users", uid), &row("api_keys", kid), 0.0001);
    assert!(!ok, "{why}");
    db::ex("UPDATE api_keys SET limit_cost=5 WHERE id=?", &[&kid]);
    assert!(chat().0, "mit Luft im Limit läuft der Chat weiter");
    db::ex("UPDATE api_keys SET limit_cost=0.2 WHERE id=?", &[&kid]);
    db::ex("UPDATE batches SET status='cancelled' WHERE user_id=?", &[&uid]);
    assert!(chat().0, "nach dem Ende des Batches ist das Limit wieder frei");
}

/// Fällt die günstige Route aus, darf die teurere nur einspringen, wenn ihr Aufschlag noch ins Limit passt.
#[tokio::test]
async fn pricier_fallback_needs_room_in_the_budget() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let up = ba_scenario().await;
    crate::fake2::clear();
    let cheap = provider("fixba-cheap", "openai", "http://127.0.0.1:1/v1", "sk-cheap-test");
    let dear = provider("fixba-dear", "openai", &format!("{}/oaB/v1", up.base), "sk-dear-test");
    let mid = model("acme/fixba-price", "FixBA Price", "acme");
    db::ex("UPDATE models SET output_modalities='text' WHERE id=?", &[&mid]);
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    route(mid, cheap, "gp-up", 0.1, 0.2);
    route(mid, dear, "gp-up", 100.0, 1000.0); // 100 Tokens Ausgabe ≈ 0,10 $
    set_batch_api("fixba-cheap", "local", 1.0);
    set_batch_api("fixba-dear", "local", 1.0);
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    let (_uid, kid, key) = paid_user("fixba-dear@example.org", true);
    for (limit, served) in [(0.05, 0), (5.0, 1)] {
        db::ex("UPDATE api_keys SET limit_cost=? WHERE id=?", &[&limit, &kid]);
        let body = json!({"requests": [an_item("p1", an_params("acme/fixba-price", json!({})))]});
        let (st, b) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &body).await;
        assert_eq!(st, 200, "{b}");
        pump(&app, 3).await;
        let rows = usage_rows(b["id"].as_str().unwrap());
        assert_eq!(rows.len(), served, "Limit {limit}: {rows:?}");
    }
}
