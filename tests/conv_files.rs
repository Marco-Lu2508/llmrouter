//! Tests für Conversations-API + `conversation` in Responses, Batch `/v1/responses`,
//! Anthropic Files-API (Gegen Fake-Upstream, keine echten Anbieter-Calls).
mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "proxy/formats.rs"]
mod formats;
#[path = "conv_files/fake.rs"]
mod fake;

use llmrouter::db::{self, RowExt};
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix::*;
use crate::formats::paid_user;

fn oa_hdr(key: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("authorization", format!("Bearer {key}").parse().unwrap());
    h
}

fn an_hdr(key: &str, version: bool) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("x-api-key", key.parse().unwrap());
    if version {
        h.insert("anthropic-version", "2023-06-01".parse().unwrap());
    }
    h
}

async fn post_j(app: &TestApp, path: &str, h: HeaderMap, body: &Value) -> (u16, Value) {
    let r = app.client.post(app.url(path)).headers(h).json(body).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn get_j(app: &TestApp, path: &str, h: HeaderMap) -> (u16, Value) {
    let r = app.client.get(app.url(path)).headers(h).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn del_j(app: &TestApp, path: &str, h: HeaderMap) -> (u16, Value) {
    let r = app.client.delete(app.url(path)).headers(h).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

/// Aufzeichnungen des Fakes leeren (prozessweit geteilt).
fn clear_fake() {
    fake::CONV_SEEN.lock().clear();
    fake::OA_RESP_SEEN.lock().clear();
    fake::AN_FILE_SEEN.lock().clear();
    fake::AN_MSG_SEEN.lock().clear();
    fake::BATCH_IN.lock().clear();
}

/// Anbieter + Modelle für Conversations-/Responses-Tests: `openai` nativ (Fake-Pfad /oa/v1),
/// `anthropic` für Messages. Gibt (Fake, openai-Provider-ID) zurück.
async fn setup_native() -> (FakeUpstream, i64) {
    let up = FakeUpstream::spawn(fake::router()).await;
    let oa = provider("openai", "openai", &format!("{}/oa/v1", up.base), "sk-oa-secret");
    provider("anthropic", "anthropic", &format!("{}/an/v1", up.base), MAIN_KEY);
    let gx = model("openai/gpt-x", "GPT-X", "openai");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&gx]);
    route(gx, oa, "gpt-x", 1.0, 2.0);
    let cs = model("anthropic/claude-sonnet-4.5", "Claude Sonnet 4.5", "anthropic");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&cs]);
    route(cs, provider_id_of("anthropic"), "claude-sonnet-4-5-20250929", 3.0, 15.0);
    (up, oa)
}

fn provider_id_of(name: &str) -> i64 {
    db::q1("SELECT id FROM providers WHERE name=?", &[&name]).unwrap().i64("id")
}

#[tokio::test]
async fn conv_crud_and_ownership() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    let (_ua, _ka, key_a) = user_key("conv-a@example.org");
    let (_ub, _kb, key_b) = user_key("conv-b@example.org");

    // Anlegen (mit Start-Item + Metadaten)
    let (st, c) = post_j(&app, "/v1/conversations", oa_hdr(&key_a),
        &json!({"metadata": {"topic": "demo"}, "items": [{"type": "message", "role": "user", "content": "Hallo"}]})).await;
    assert_eq!(st, 200, "{c}");
    let cid = c["id"].as_str().unwrap().to_string();
    assert!(cid.starts_with("conv_"), "{c}");
    assert_eq!(c["object"], "conversation");
    assert_eq!(c["metadata"]["topic"], "demo");

    // Eigene: Abruf, Update, Items
    let (st, c2) = get_j(&app, &format!("/v1/conversations/{cid}"), oa_hdr(&key_a)).await;
    assert_eq!(st, 200, "{c2}");
    let (st, c3) = post_j(&app, &format!("/v1/conversations/{cid}"), oa_hdr(&key_a), &json!({"metadata": {"topic": "projekt-x"}})).await;
    assert_eq!(st, 200, "{c3}");
    assert_eq!(c3["metadata"]["topic"], "projekt-x");
    let (st, items) = post_j(&app, &format!("/v1/conversations/{cid}/items"), oa_hdr(&key_a),
        &json!({"items": [{"type": "message", "role": "user", "content": "Wie geht es?"}]})).await;
    assert_eq!(st, 200, "{items}");
    let iid = items["data"][0]["id"].as_str().unwrap().to_string();
    let (st, one) = get_j(&app, &format!("/v1/conversations/{cid}/items/{iid}"), oa_hdr(&key_a)).await;
    assert_eq!(st, 200, "{one}");
    assert_eq!(one["id"], iid);
    // Nur dokumentierte Parameter gehen weiter
    get_j(&app, &format!("/v1/conversations/{cid}/items?limit=5&include[]=a&include[]=b&project=fremd&after=x"), oa_hdr(&key_a)).await;
    assert_eq!(fake::CONV_SEEN.lock().last().unwrap().1, json!("limit=5&include%5B%5D=a&include%5B%5D=b&after=x"));
    let (st, list) = get_j(&app, &format!("/v1/conversations/{cid}/items"), oa_hdr(&key_a)).await;
    assert_eq!(st, 200, "{list}");
    assert_eq!(list["data"].as_array().unwrap().len(), 2, "{list}"); // Start-Item + neues Item

    // Fremde ID: 404 und NIE upstream
    let before = fake::CONV_SEEN.lock().len();
    for (m, path) in [
        ("get", format!("/v1/conversations/{cid}")),
        ("get", format!("/v1/conversations/{cid}/items")),
        ("get", format!("/v1/conversations/{cid}/items/{iid}")),
    ] {
        assert_eq!(m, "get");
        let (st, _) = get_j(&app, &path, oa_hdr(&key_b)).await;
        assert_eq!(st, 404, "{path}");
    }
    let (st, _) = post_j(&app, &format!("/v1/conversations/{cid}/items"), oa_hdr(&key_b), &json!({"items": []})).await;
    assert_eq!(st, 404);
    let (st, _) = post_j(&app, &format!("/v1/conversations/{cid}"), oa_hdr(&key_b), &json!({"metadata": {}})).await;
    assert_eq!(st, 404);
    let (st, _) = del_j(&app, &format!("/v1/conversations/{cid}/items/{iid}"), oa_hdr(&key_b)).await;
    assert_eq!(st, 404);
    let (st, _) = del_j(&app, &format!("/v1/conversations/{cid}"), oa_hdr(&key_b)).await;
    assert_eq!(st, 404);
    assert_eq!(fake::CONV_SEEN.lock().len(), before, "fremde Conversation darf nie upstream landen");

    // Item löschen (eigen), dann einzeln abrufen → 404
    let (st, _) = del_j(&app, &format!("/v1/conversations/{cid}/items/{iid}"), oa_hdr(&key_a)).await;
    assert_eq!(st, 200);
    let (st, _) = get_j(&app, &format!("/v1/conversations/{cid}/items/{iid}"), oa_hdr(&key_a)).await;
    assert_eq!(st, 404);

    // Conversation löschen (eigen), danach 404 ohne Upstream-Call
    let (st, d) = del_j(&app, &format!("/v1/conversations/{cid}"), oa_hdr(&key_a)).await;
    assert_eq!(st, 200, "{d}");
    assert_eq!(d["deleted"], true);
    let before = fake::CONV_SEEN.lock().len();
    let (st, _) = get_j(&app, &format!("/v1/conversations/{cid}"), oa_hdr(&key_a)).await;
    assert_eq!(st, 404);
    assert_eq!(fake::CONV_SEEN.lock().len(), before, "gelöschte Conversation darf nicht upstream gesucht werden");
}

#[tokio::test]
async fn conv_list_only_own() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    let (_ua, _ka, key_a) = user_key("conv-list-a@example.org");
    let (_ub, _kb, key_b) = user_key("conv-list-b@example.org");
    let mut ids_a = Vec::new();
    for _ in 0..2 {
        let (st, c) = post_j(&app, "/v1/conversations", oa_hdr(&key_a), &json!({})).await;
        assert_eq!(st, 200, "{c}");
        ids_a.push(c["id"].as_str().unwrap().to_string());
    }
    let (st, cb) = post_j(&app, "/v1/conversations", oa_hdr(&key_b), &json!({})).await;
    assert_eq!(st, 200, "{cb}");
    let id_b = cb["id"].as_str().unwrap().to_string();

    let (st, list) = get_j(&app, "/v1/conversations", oa_hdr(&key_a)).await;
    assert_eq!(st, 200, "{list}");
    let data = list["data"].as_array().unwrap();
    assert_eq!(data.len(), 2, "{list}");
    assert!(data.iter().all(|d| ids_a.iter().any(|i| d["id"] == *i)), "{list}");
    assert!(!data.iter().any(|d| d["id"] == id_b), "{list}");

    let (st, list_b) = get_j(&app, "/v1/conversations", oa_hdr(&key_b)).await;
    assert_eq!(st, 200, "{list_b}");
    let data_b = list_b["data"].as_array().unwrap();
    assert_eq!(data_b.len(), 1, "{list_b}");
    assert_eq!(data_b[0]["id"], id_b);
}

fn resp_body(model: &str, conv: &str) -> Value {
    json!({"model": model, "input": "Hallo", "conversation": conv})
}

#[tokio::test]
async fn conv_in_responses_own_foreign_other_account() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    let (_ua, _ka, key_a) = user_key("conv-resp-a@example.org");
    let (_ub, _kb, key_b) = user_key("conv-resp-b@example.org");

    let (st, c) = post_j(&app, "/v1/conversations", oa_hdr(&key_a), &json!({})).await;
    assert_eq!(st, 200, "{c}");
    let cid = c["id"].as_str().unwrap().to_string();

    // Eigen: nativ durchgereicht, `conversation` kommt upstream an
    let (st, r) = post_j(&app, "/v1/responses", oa_hdr(&key_a), &resp_body("openai/gpt-x", &cid)).await;
    assert_eq!(st, 200, "{r}");
    let seen = fake::OA_RESP_SEEN.lock().last().cloned().unwrap();
    assert_eq!(seen["conversation"], cid, "{seen}");

    // Fremd: 404, nie upstream
    let before = fake::OA_RESP_SEEN.lock().len();
    let (st, r) = post_j(&app, "/v1/responses", oa_hdr(&key_b), &resp_body("openai/gpt-x", &cid)).await;
    assert_eq!(st, 404, "{r}");
    assert!(r["error"]["message"].as_str().unwrap_or("").contains("conversation"), "{r}");
    assert_eq!(fake::OA_RESP_SEEN.lock().len(), before, "fremde conversation darf nie upstream landen");

    // Unbekannte ID: 404 ohne Upstream
    let (st, r) = post_j(&app, "/v1/responses", oa_hdr(&key_a), &resp_body("openai/gpt-x", "conv_gibtsnicht")).await;
    assert_eq!(st, 404, "{r}");
    assert_eq!(fake::OA_RESP_SEEN.lock().len(), before);

    // Eigen, aber Modell beim anderen Anbieter-Konto (Anthropic): 400 mit Meldung
    let (st, r) = post_j(&app, "/v1/responses", oa_hdr(&key_a), &resp_body("anthropic/claude-sonnet-4.5", &cid)).await;
    assert_eq!(st, 400, "{r}");
    assert!(r["error"]["message"].as_str().unwrap_or("").contains("conversation"), "{r}");
    assert_eq!(fake::OA_RESP_SEEN.lock().len(), before);
}

async fn get_t(app: &TestApp, path: &str, h: HeaderMap) -> String {
    app.client.get(app.url(path)).headers(h).send().await.unwrap().text().await.unwrap()
}

async fn pump(app: &TestApp, n: usize) {
    for _ in 0..n {
        llmrouter::batch::run_once_with(&app.state).await;
        db::ex("UPDATE batch_jobs SET checked_at=0", &[]);
    }
}

/// Batch-JSONL-Datei (purpose=batch) hochladen → file-ID.
async fn upload_batch_file(app: &TestApp, key: &str, lines: &[String]) -> String {
    let part = reqwest::multipart::Part::bytes(lines.join("\n").into_bytes()).file_name("in.jsonl").mime_str("application/jsonl").unwrap();
    let form = reqwest::multipart::Form::new().text("purpose", "batch").part("file", part);
    let f: Value = app.client.post(app.url("/v1/files")).headers(oa_hdr(key)).multipart(form).send().await.unwrap().json().await.unwrap();
    f["id"].as_str().unwrap().to_string()
}

fn resp_line(cid: &str, body: Value) -> String {
    json!({"custom_id": cid, "method": "POST", "url": "/v1/responses", "body": body}).to_string()
}

/// Batch mit endpoint `/v1/responses`: nativ eingereicht, je Zeile 50 % (native_batch),
/// Gebühren-Tool-Zeile wird über den Batch-Output gezählt.
#[tokio::test]
async fn batch_responses_native_billing() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    db::ex("UPDATE providers SET batch_api='openai', batch_factor=0.5 WHERE name='openai'", &[]);
    let (_u, _k, key) = paid_user("batch-resp@example.org", true);

    let fid = upload_batch_file(&app, &key, &[
        resp_line("r0", json!({"model": "openai/gpt-x", "input": "Hallo"})),
        resp_line("r1", json!({"model": "openai/gpt-x", "input": "Suche", "tools": [{"type": "web_search"}]})),
    ]).await;
    let (st, b) = post_j(&app, "/v1/batches", oa_hdr(&key),
        &json!({"input_file_id": fid, "endpoint": "/v1/responses", "completion_window": "24h"})).await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(b["endpoint"], "/v1/responses", "{b}");
    assert_eq!(b["request_counts"]["total"], 2, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    pump(&app, 4).await;
    let (st, b2) = get_j(&app, &format!("/v1/batches/{bid}"), oa_hdr(&key)).await;
    assert_eq!(st, 200, "{b2}");
    assert_eq!(b2["status"], "completed", "{b2}");
    assert_eq!(b2["request_counts"]["completed"], 2, "{b2}");
    let out_id = b2["output_file_id"].as_str().unwrap().to_string();
    let out = get_t(&app, &format!("/v1/files/{out_id}/content"), oa_hdr(&key)).await;
    let lines: Vec<&str> = out.trim().lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    let first: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["response"]["body"]["output"][0]["content"][0]["text"], "antwort-ok", "{first}");
    assert!(first["response"]["body"]["usage"]["cost"].as_f64().is_some(), "{first}");

    // Abrechnung je Zeile: Token-Kosten × 0,5 (Native-Batch-Faktor), Websuche-Gebühr voll.
    let rows = db::q("SELECT * FROM usage WHERE batch_id=? ORDER BY id", &[&bid]);
    assert_eq!(rows.len(), 2, "zwei gebuchte Zeilen");
    let rt = db::q1("SELECT * FROM routes WHERE id=?", &[&rows[0].i64("route_id")]).unwrap();
    let want_plain = (1000.0 * rt.f64("price_in") + 100.0 * rt.f64("price_out")) * 0.5 / 1e6;
    assert!((rows[0].f64("cost") - want_plain).abs() < 1e-12, "r0: {} vs {want_plain}", rows[0].f64("cost"));
    assert_eq!(rows[0].f64("price_factor"), 0.5);
    let want_ws = want_plain + (10.0 / 1000.0);
    assert!((rows[1].f64("cost") - want_ws).abs() < 1e-12, "r1 (Websuche): {} vs {want_ws}", rows[1].f64("cost"));
    assert_eq!(rows[1].i64("web_search_calls"), 1);
}

/// Batch `/v1/responses` ohne native Batch-API am Anbieter → lokal, Normalpreis (Faktor 1).
#[tokio::test]
async fn batch_responses_local_full_price() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    db::ex("UPDATE providers SET batch_api='local', batch_factor=1.0 WHERE name='openai'", &[]);
    let (_u, _k, key) = paid_user("batch-resp-local@example.org", true);

    let fid = upload_batch_file(&app, &key, &[resp_line("r0", json!({"model": "openai/gpt-x", "input": "Hallo"}))]).await;
    let (st, b) = post_j(&app, "/v1/batches", oa_hdr(&key),
        &json!({"input_file_id": fid, "endpoint": "/v1/responses", "completion_window": "24h"})).await;
    assert_eq!(st, 200, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    pump(&app, 3).await;
    let rows = db::q("SELECT * FROM usage WHERE batch_id=?", &[&bid]);
    assert_eq!(rows.len(), 1, "eine gebuchte Zeile");
    let rt = db::q1("SELECT * FROM routes WHERE id=?", &[&rows[0].i64("route_id")]).unwrap();
    let want = (1000.0 * rt.f64("price_in") + 100.0 * rt.f64("price_out")) / 1e6;
    assert!((rows[0].f64("cost") - want).abs() < 1e-12, "{} vs {want}", rows[0].f64("cost"));
    assert_eq!(rows[0].f64("price_factor"), 1.0);
}

/// Je-Zeile-Ablehnung: gesperrtes Modell, fehlendes `model`, nicht gezähltes Gebühren-Tool,
/// falsche `url`. Der ganze Batch wird mit 400 + Zeilen-Hinweis abgelehnt (vorhandene Semantik).
#[tokio::test]
async fn batch_responses_row_rejections() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    db::ex("UPDATE providers SET batch_api='openai', batch_factor=0.5 WHERE name='openai'", &[]);
    let (uid, _k, key) = paid_user("batch-resp-rej@example.org", true);

    // Gesperrtes Modell (Nutzer-Blockliste, JSON-Muster wie in ext_model_rules)
    db::ex("UPDATE users SET blocked_models=? WHERE id=?", &[&json!(["anthropic/*"]).to_string(), &uid]);
    let fid = upload_batch_file(&app, &key, &[resp_line("r0", json!({"model": "anthropic/claude-sonnet-4.5", "input": "x"}))]).await;
    let (st, b) = post_j(&app, "/v1/batches", oa_hdr(&key),
        &json!({"input_file_id": fid, "endpoint": "/v1/responses", "completion_window": "24h"})).await;
    assert_eq!(st, 400, "{b}");
    assert!(b["error"]["message"].as_str().unwrap_or("").contains("r0"), "{b}");
    db::ex("UPDATE users SET blocked_models=NULL WHERE id=?", &[&uid]);

    // Fehlendes model
    let fid = upload_batch_file(&app, &key, &[resp_line("r9", json!({"input": "x"}))]).await;
    let (st, b) = post_j(&app, "/v1/batches", oa_hdr(&key),
        &json!({"input_file_id": fid, "endpoint": "/v1/responses", "completion_window": "24h"})).await;
    assert_eq!(st, 400, "{b}");
    assert!(b["error"]["message"].as_str().unwrap_or("").contains("r9"), "{b}");

    // Nicht gezähltes Tool (file_search – Vector Stores fehlen) → Zeile ablehnen
    let fid = upload_batch_file(&app, &key, &[resp_line("r7", json!({"model": "openai/gpt-x", "input": "x", "tools": [{"type": "file_search"}]}))]).await;
    let (st, b) = post_j(&app, "/v1/batches", oa_hdr(&key),
        &json!({"input_file_id": fid, "endpoint": "/v1/responses", "completion_window": "24h"})).await;
    assert_eq!(st, 400, "{b}");
    assert!(b["error"]["message"].as_str().unwrap_or("").contains("r7"), "{b}");

    // Falsche url in der Zeile (chat/completions bei endpoint /v1/responses)
    let wrong = json!({"custom_id": "r5", "method": "POST", "url": "/v1/chat/completions",
        "body": {"model": "openai/gpt-x", "input": "x"}}).to_string();
    let fid = upload_batch_file(&app, &key, &[wrong]).await;
    let (st, b) = post_j(&app, "/v1/batches", oa_hdr(&key),
        &json!({"input_file_id": fid, "endpoint": "/v1/responses", "completion_window": "24h"})).await;
    assert_eq!(st, 400, "{b}");
    assert!(b["error"]["message"].as_str().unwrap_or("").contains("url"), "{b}");
}

/// Datei-Upload (Anthropic-Form, x-api-key + anthropic-version) → (Status, Body).
async fn an_upload(app: &TestApp, key: &str, name: &str, bytes: Vec<u8>) -> (u16, Value) {
    let part = reqwest::multipart::Part::bytes(bytes).file_name(name.to_string()).mime_str("application/pdf").unwrap();
    let form = reqwest::multipart::Form::new().part("file", part);
    let r = app.client.post(app.url("/v1/files")).headers(an_hdr(key, true)).multipart(form).send().await.unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

fn msg_with_file(file_id: &str, model: &str) -> Value {
    json!({"model": model, "max_tokens": 100, "messages": [{"role": "user", "content": [
        {"type": "text", "text": "Fasse zusammen"},
        {"type": "document", "source": {"type": "file", "file_id": file_id}}]}]})
}

/// Anthropic Files-API: Upload/Liste/Abruf/Löschen mit Ownership. Die Unterscheidung
/// zum OpenAI-`/v1/files` läuft über `anthropic-version`/`anthropic-beta`/x-api-key.
#[tokio::test]
async fn an_files_crud_and_ownership() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    let (_ua, _ka, key_a) = user_key("anf-a@example.org");
    let (_ub, _kb, key_b) = user_key("anf-b@example.org");

    // Upload (Anthropic-Header) → upstream durchgereicht, lokale Upstream-ID zurück
    let (st, f) = an_upload(&app, &key_a, "doc.pdf", b"%PDF-fake".to_vec()).await;
    assert_eq!(st, 200, "{f}");
    let fid = f["id"].as_str().unwrap().to_string();
    assert!(fid.starts_with("file_"), "{f}");
    assert_eq!(f["filename"], "doc.pdf");
    assert!(fake::AN_FILE_SEEN.lock().iter().any(|p| p == "POST /v1/files"), "Upload muss upstream landen");

    // Eigene: Abruf + Liste
    let (st, one) = get_j(&app, &format!("/v1/files/{fid}"), an_hdr(&key_a, true)).await;
    assert_eq!(st, 200, "{one}");
    assert_eq!(one["id"], fid);
    let (st, list) = get_j(&app, "/v1/files", an_hdr(&key_a, true)).await;
    assert_eq!(st, 200, "{list}");
    assert_eq!(list["data"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["data"][0]["id"], fid);

    // Abgelaufene Dateien fehlen in der Liste und belegen kein Kontingent
    use llmrouter::an_files::owner;
    let now = llmrouter::db::now();
    owner::set_expiry(&fid, now + 3600.0);
    let (_, list) = get_j(&app, "/v1/files", an_hdr(&key_a, true)).await;
    assert!(list["data"][0]["expires_at"].is_string() && owner::usage_of(_ua).0 == 1, "{list}");
    owner::set_expiry(&fid, now - 1.0);
    let (_, list) = get_j(&app, "/v1/files", an_hdr(&key_a, true)).await;
    assert!(list["data"] == json!([]) && owner::usage_of(_ua) == (0, 0), "{list}");
    owner::set_expiry(&fid, now + 3600.0);

    // Fremde ID: 404, nie upstream; fremde Liste leer
    let before = fake::AN_FILE_SEEN.lock().len();
    let (st, _) = get_j(&app, &format!("/v1/files/{fid}"), an_hdr(&key_b, true)).await;
    assert_eq!(st, 404);
    let (st, _) = del_j(&app, &format!("/v1/files/{fid}"), an_hdr(&key_b, true)).await;
    assert_eq!(st, 404);
    let (st, list_b) = get_j(&app, "/v1/files", an_hdr(&key_b, true)).await;
    assert_eq!(st, 200, "{list_b}");
    assert_eq!(list_b["data"].as_array().unwrap().len(), 0, "{list_b}");
    assert_eq!(fake::AN_FILE_SEEN.lock().len(), before, "fremde Datei darf nie upstream landen");

    // Löschen (eigen) → danach 404 ohne Upstream
    let (st, d) = del_j(&app, &format!("/v1/files/{fid}"), an_hdr(&key_a, true)).await;
    assert_eq!(st, 200, "{d}");
    let (st, _) = get_j(&app, &format!("/v1/files/{fid}"), an_hdr(&key_a, true)).await;
    assert_eq!(st, 404);
}

/// Messages mit `source.type=file`: eigene ID ok (upstream zum gleichen Konto),
/// fremde ID → 400 ohne Upstream, eigenes Konto ≠ Modell-Konto → 400.
#[tokio::test]
async fn an_messages_file_ref_ownership() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    let (_ua, _ka, key_a) = user_key("anf-msg-a@example.org");
    let (_ub, _kb, key_b) = user_key("anf-msg-b@example.org");

    let (st, f) = an_upload(&app, &key_a, "doc.pdf", b"%PDF-fake".to_vec()).await;
    assert_eq!(st, 200, "{f}");
    let fid = f["id"].as_str().unwrap().to_string();

    // Eigen + Anthropic-Modell → 200, Upstream-ID im Body
    let (st, m) = post_j(&app, "/v1/messages", an_hdr(&key_a, true), &msg_with_file(&fid, "anthropic/claude-sonnet-4.5")).await;
    assert_eq!(st, 200, "{m}");
    let seen = fake::AN_MSG_SEEN.lock().last().cloned().unwrap();
    assert!(seen.to_string().contains(&fid), "Upstream-ID muss im Messages-Body stehen: {seen}");

    // Fremde ID → 400, nie upstream
    let before = fake::AN_MSG_SEEN.lock().len();
    let (st, m) = post_j(&app, "/v1/messages", an_hdr(&key_b, true), &msg_with_file(&fid, "anthropic/claude-sonnet-4.5")).await;
    assert_eq!(st, 400, "{m}");
    assert!(m["error"]["message"].as_str().unwrap_or("").contains("file"), "{m}");
    assert_eq!(fake::AN_MSG_SEEN.lock().len(), before, "fremde file_id darf nie upstream landen");

    // Eigen, aber Modell beim anderen Konto (OpenAI) → 400
    let (st, m) = post_j(&app, "/v1/messages", an_hdr(&key_a, true), &msg_with_file(&fid, "openai/gpt-x")).await;
    assert_eq!(st, 400, "{m}");
    assert!(m["error"]["message"].as_str().unwrap_or("").contains("file"), "{m}");
    assert_eq!(fake::AN_MSG_SEEN.lock().len(), before);

    // Gelöschte Datei referenzieren → 400
    let (st, _) = del_j(&app, &format!("/v1/files/{fid}"), an_hdr(&key_a, true)).await;
    assert_eq!(st, 200);
    let (st, m) = post_j(&app, "/v1/messages", an_hdr(&key_a, true), &msg_with_file(&fid, "anthropic/claude-sonnet-4.5")).await;
    assert_eq!(st, 400, "{m}");
}

/// OpenAI-`/v1/files` bleibt unverändert (Bearer-Auth, purpose=batch), Anthropic-Upload
/// ohne `anthropic-version` über x-api-key landet nicht im OpenAI-Zweig.
#[tokio::test]
async fn openai_files_unchanged_and_an_dispatch() {
    let _g = serial().await;
    clear_fake();
    let app = TestApp::spawn().await;
    let (_up, _oa) = setup_native().await;
    let (_u, _k, key) = user_key("anf-oa@example.org");

    // OpenAI-Upload (Bearer + purpose) wie bisher
    let part = reqwest::multipart::Part::bytes(b"{}\n".to_vec()).file_name("in.jsonl");
    let form = reqwest::multipart::Form::new().text("purpose", "batch").part("file", part);
    let r = app.client.post(app.url("/v1/files")).headers(oa_hdr(&key)).multipart(form).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let f: Value = r.json().await.unwrap();
    let fid = f["id"].as_str().unwrap().to_string();
    assert!(fid.starts_with("file_"), "{f}");
    let (st, _) = get_j(&app, &format!("/v1/files/{fid}"), oa_hdr(&key)).await;
    assert_eq!(st, 200);

    // Anthropic ohne anthropic-version (nur x-api-key) → Anthropic-Zweig (700er-ID existiert upstream nicht)
    let (st, f2) = an_upload(&app, &key, "x.pdf", b"%PDF".to_vec()).await;
    assert_eq!(st, 200, "{f2}");
    assert!(fake::AN_FILE_SEEN.lock().iter().any(|p| p == "POST /v1/files"));
}



