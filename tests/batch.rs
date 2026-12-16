//! Tests für src/batch/ (Gegenstücke zu test_batch_* aus tests/test_app.py, gleiche Namen). Gegen FakeUpstream (127.0.0.1).
//! Alle Tests teilen eine Temp-DB und prozessweite Caches → serialisiert über `fix::serial()`.

mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "proxy/formats.rs"]
mod formats;
#[path = "batch/fake.rs"]
mod fake;

use llmrouter::batch::common::MAX_JSON;
use llmrouter::batch::create::{insert, validate};
use llmrouter::batch::objs::request_cancel;
use llmrouter::batch::run_once_with;
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;
use crate::formats::paid_user;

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

/// Worker mehrfach durchlaufen lassen; `checked_at` zurücksetzen, damit Jobs sofort erneut gepollt werden.
async fn pump(app: &TestApp, n: usize) {
    for _ in 0..n {
        run_once_with(&app.state).await;
        db::ex("UPDATE batch_jobs SET checked_at=0", &[]);
    }
}

fn set_batch_api(name: &str, api: &str, factor: f64) {
    db::ex("UPDATE providers SET batch_api=?, batch_factor=? WHERE name=?", &[&api, &factor, &name]);
}

/// Anthropic-Eintrag für `/v1/messages/batches`.
fn an_item(cid: &str, model: &str) -> Value {
    json!({"custom_id": cid, "params": {"model": model, "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}})
}

/// Python `test_batch_native_and_local`: OpenAI-JSONL (nativ, Rabatt), Anthropic (nativ), lokal (Normalpreis),
/// Fremdnutzer, Validierung.
#[tokio::test]
async fn test_batch_native_and_local() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    // Batch-fähiger Fake-Anbieter: OpenAI- und Anthropic-Provider zeigen darauf
    let bu = crate::common::FakeUpstream::spawn(fake::router()).await;
    db::ex("UPDATE providers SET base_url=? WHERE name='openai'", &[&format!("{}/oaB/v1", bu.base)]);
    db::ex("UPDATE providers SET base_url=? WHERE name='anthropic'", &[&format!("{}/anB/v1", bu.base)]);
    db::ex("UPDATE providers SET enabled=0 WHERE name='kaputt'", &[]);
    let (_uid, _kid, key) = paid_user("batch-nl@example.org", true);
    set_batch_api("openai", "openai", 0.5);
    set_batch_api("anthropic", "anthropic", 0.5);

    // OpenAI-Datei mit 3 Items
    let lines: Vec<String> = (0..3)
        .map(|i| {
            json!({"custom_id": format!("r{i}"), "method": "POST", "url": "/v1/chat/completions",
                "body": {"model": "openai/gpt-x", "messages": [{"role": "user", "content": format!("Frage {i}")}]}})
                .to_string()
        })
        .collect();
    let part = reqwest::multipart::Part::bytes(lines.join("\n").into_bytes()).file_name("in.jsonl").mime_str("application/jsonl").unwrap();
    let form = reqwest::multipart::Form::new().text("purpose", "batch").part("file", part);
    let f: Value = app.client.post(app.url("/v1/files")).headers(oa_hdr(&key)).multipart(form).send().await.unwrap().json().await.unwrap();
    let (st, b) = post_j(
        &app,
        "/v1/batches",
        oa_hdr(&key),
        &json!({"input_file_id": f["id"], "endpoint": "/v1/chat/completions", "completion_window": "24h"}),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    assert!(matches!(b["status"].as_str(), Some("validating") | Some("in_progress")) && b["request_counts"]["total"] == 3, "{b}");
    pump(&app, 4).await;
    let bid = b["id"].as_str().unwrap().to_string();
    let b = get_j(&app, &format!("/v1/batches/{bid}"), oa_hdr(&key)).await;
    assert!(b["status"] == "completed" && b["request_counts"]["completed"] == 3, "{b}");
    let out_id = b["output_file_id"].as_str().unwrap().to_string();
    let out = get_t(&app, &format!("/v1/files/{out_id}/content"), oa_hdr(&key)).await;
    let out: Vec<&str> = out.trim().lines().collect();
    assert_eq!(out.len(), 3);
    let first: Value = serde_json::from_str(out[0]).unwrap();
    assert_eq!(first["response"]["body"]["choices"][0]["message"]["content"], "batch-oa");

    // Abrechnung: Rabatt 0.5 auf Basispreis, Zeilen tragen batch_id
    let rows = db::q("SELECT * FROM usage WHERE batch_id=?", &[&bid]);
    assert_eq!(rows.len(), 3);
    let rt = db::q1("SELECT * FROM routes WHERE id=?", &[&rows[0].i64("route_id")]).unwrap();
    let want = (1000.0 * rt.f64("price_in") + 100.0 * rt.f64("price_out")) * 0.5 / 1e6;
    assert!((rows[0].f64("cost") - want).abs() < 1e-12, "{} vs {want}", rows[0].f64("cost"));
    assert_eq!(rows[0].f64("price_factor"), 0.5);

    // Anthropic-Format, nativer Anthropic-Batch
    let (st, ab) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [an_item("a1", "anthropic/claude-sonnet-4.5")]})).await;
    assert_eq!(st, 200, "{ab}");
    assert_eq!(ab["type"], "message_batch");
    pump(&app, 4).await;
    let abid = ab["id"].as_str().unwrap().to_string();
    let ab = get_j(&app, &format!("/v1/messages/batches/{abid}"), an_hdr(&key)).await;
    assert_eq!(ab["processing_status"], "ended", "{ab}");
    assert_eq!(ab["request_counts"]["succeeded"], 1);
    let res = get_t(&app, &format!("/v1/messages/batches/{abid}/results"), an_hdr(&key)).await;
    let res: Value = serde_json::from_str(res.trim().lines().next().unwrap()).unwrap();
    assert_eq!(res["result"]["type"], "succeeded");
    assert_eq!(res["result"]["message"]["content"][0]["text"], "batch-an");

    // lokal (kein nativer Batch) → normaler Preis, Ergebnis vom Live-Endpunkt
    set_batch_api("openai", "local", 1.0);
    set_batch_api("anthropic", "local", 1.0);
    let (_, lb) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [an_item("l1", "openai/gpt-x")]})).await;
    for _ in 0..3 {
        run_once_with(&app.state).await;
    }
    let lbid = lb["id"].as_str().unwrap().to_string();
    let res = get_t(&app, &format!("/v1/messages/batches/{lbid}/results"), an_hdr(&key)).await;
    let res: Value = serde_json::from_str(res.trim().lines().next().unwrap()).unwrap();
    assert_eq!(res["result"]["type"], "succeeded");
    assert_eq!(res["result"]["message"]["content"][0]["text"], "ok-oa");
    let pf = db::q1("SELECT price_factor FROM usage WHERE batch_id=?", &[&lbid]).unwrap().f64("price_factor");
    assert_eq!(pf, 1.0);

    // fremder Nutzer sieht den Batch nicht
    let fremd = app.client.get(app.url(&format!("/v1/messages/batches/{lbid}"))).headers(an_hdr("sk-lr-falsch")).send().await.unwrap();
    assert_eq!(fremd.status(), 401);

    // Validierung: unbekanntes Modell, doppelte custom_id
    let (st, j) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [{"custom_id": "x", "params": {"model": "gibts/nicht", "messages": []}}]})).await;
    assert_eq!(st, 400);
    assert!(j["error"]["message"].as_str().unwrap().contains("Unbekanntes Modell"));
    let dup = json!({"requests": [
        {"custom_id": "d", "params": {"model": "openai/gpt-x", "messages": []}},
        {"custom_id": "d", "params": {"model": "openai/gpt-x", "messages": []}}]});
    let (st, j) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &dup).await;
    assert_eq!(st, 400);
    assert!(j["error"]["message"].as_str().unwrap().contains("doppelt"));
    db::ex("UPDATE providers SET enabled=1 WHERE name='kaputt'", &[]);
}

/// Python `test_batch_cancel_deterministic`: Abbruch vor dem Worker → Item `canceled`, Batch `ended`.
#[tokio::test]
async fn test_batch_cancel_deterministic() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, kid, key) = paid_user("batch-cancel@example.org", true);
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).unwrap();
    let k = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]).unwrap();
    let item = json!({"model": "openai/gpt-x", "max_tokens": 5, "messages": [{"role": "user", "content": "x"}]});
    let rows = validate(&user, &k, "anthropic", &[(json!("z1"), item)], "chat").expect("valide");
    let bid = insert(&user, &k, "anthropic", &rows, "chat", None, &Value::Null);
    let b = db::q1("SELECT * FROM batches WHERE id=?", &[&bid]).unwrap();
    request_cancel(&b);
    run_once_with(&app.state).await;
    let j = get_j(&app, &format!("/v1/messages/batches/{bid}"), an_hdr(&key)).await;
    assert_eq!(j["processing_status"], "ended", "{j}");
    assert_eq!(j["request_counts"]["canceled"], 1, "{j}");
    assert!(!j["cancel_initiated_at"].is_null());
}

/// Python `test_batch_robustness`: kaputte Items → 400 statt Worker-Crash, Key-Limit greift beim Anlegen,
/// Body-Limit 413, Zeitfenster 00:00–00:00 wird abgelehnt.
#[tokio::test]
async fn test_batch_robustness() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, kid, key) = paid_user("batch-robust@example.org", true);
    for bad in [
        json!({"model": "openai/gpt-x", "messages": "string"}),
        json!({"model": "openai/gpt-x", "messages": [1]}),
        json!({"model": "openai/gpt-x", "messages": [], "max_tokens": "abc"}),
    ] {
        let (st, j) = post_j(&app, "/v1/messages/batches", an_hdr(&key), &json!({"requests": [{"custom_id": "k", "params": bad}]})).await;
        assert!(st == 200 || st == 400, "{st} {j}");
        if st == 200 {
            run_once_with(&app.state).await;
            let id = j["id"].as_str().unwrap().to_string();
            let g = get_j(&app, &format!("/v1/messages/batches/{id}"), an_hdr(&key)).await;
            assert_eq!(g["request_counts"]["processing"], 0, "{g}");
        }
    }
    // Key-Limit greift beim Anlegen
    db::ex("UPDATE api_keys SET limit_cost=0.0000001 WHERE id=?", &[&kid]);
    let (st, j) = post_j(
        &app,
        "/v1/messages/batches",
        an_hdr(&key),
        &json!({"requests": [{"custom_id": "l", "params": {"model": "openai/gpt-x", "max_tokens": 100000, "messages": [{"role": "user", "content": "x"}]}}]}),
    )
    .await;
    assert!(st == 400 || st == 429, "{st}");
    assert!(j["error"]["message"].as_str().unwrap().contains("Limit"), "{j}");
    db::ex("UPDATE api_keys SET limit_cost=NULL WHERE id=?", &[&kid]);
    // Body zu groß
    // echter Body über dem Limit: Content-Length passt zur Größe, Server lehnt mit 413 ab
    let big = vec![b' '; MAX_JSON + 1];
    let r = app
        .client
        .post(app.url("/v1/messages/batches"))
        .headers(an_hdr(&key))
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    // Zeitfenster 00:00–00:00 wird abgelehnt
    assert!(core::parse_time_pricing(&json!({"factor": 2, "windows": [{"from": "00:00", "to": "00:00"}]})).is_none());
}

/// Upload > 2 MB (axum-Standardlimit) muss durchgehen – Limit der Route ist 100 MB (MAX_FILE).
#[tokio::test]
async fn test_files_upload_over_2mb() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, _kid, key) = paid_user("batch-big@example.org", true);
    let line = json!({"custom_id": "r", "method": "POST", "url": "/v1/chat/completions",
        "body": {"model": "openai/gpt-x", "messages": [{"role": "user", "content": "x".repeat(10_000)}]}}).to_string();
    let data = vec![line; 300].join("\n"); // ~3 MB
    assert!(data.len() > 3_000_000);
    let part = reqwest::multipart::Part::bytes(data.into_bytes()).file_name("big.jsonl").mime_str("application/jsonl").unwrap();
    let form = reqwest::multipart::Form::new().text("purpose", "batch").part("file", part);
    let r = app.client.post(app.url("/v1/files")).headers(oa_hdr(&key)).multipart(form).send().await.unwrap();
    let st = r.status().as_u16();
    let f: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(st, 200, "{f}");
    assert!(f["bytes"].as_u64().unwrap_or(0) > 3_000_000, "{f}");
}

/// R4-2: Sperren/Deaktivieren stoppt ausstehende Batch-Items im Worker (keine Upstream-Calls).
#[tokio::test]
async fn test_batch_worker_gate_blocks() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, kid, _key) = paid_user("batch-gate@example.org", true);
    let (_, kid2, _k2) = user_key("batch-gate@example.org");
    let u = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).unwrap();
    let item = json!({"model": "openai/gpt-x", "max_tokens": 5, "messages": [{"role": "user", "content": "x"}]});
    let k1 = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]).unwrap();
    let rows = validate(&u, &k1, "anthropic", &[(json!("g1"), item.clone())], "chat").expect("valide");
    let bid1 = insert(&u, &k1, "anthropic", &rows, "chat", None, &Value::Null);
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE id=?", &[&kid]);
    let k2 = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid2]).unwrap();
    let rows = validate(&u, &k2, "anthropic", &[(json!("g2"), item)], "chat").expect("valide");
    let bid2 = insert(&u, &k2, "anthropic", &rows, "chat", None, &Value::Null);
    db::ex("UPDATE api_keys SET active=0 WHERE id=?", &[&kid2]);
    run_once_with(&app.state).await;
    for (bid, why) in [(&bid1, "Abteilungsleitung"), (&bid2, "deaktiviert")] {
        let items = db::q("SELECT * FROM batch_items WHERE batch_id=?", &[&bid]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].str("status"), "errored", "{bid}: {:?}", items[0].get("result"));
        assert!(items[0].str("result").contains(why), "{}: {}", bid, items[0].str("result"));
    }
    let n = db::q1("SELECT COUNT(*) n FROM usage WHERE batch_id=? OR batch_id=?", &[&bid1, &bid2]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n, 0, "keine Upstream-Kosten fuer gesperrte Keys");
}

/// R4-5 + R5-6: Files-API folgt der zentralen Sperrlogik; Multipart-Gesamtgrenze ueber alle Felder.
#[tokio::test]
async fn test_files_gate_and_multipart_limits() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, _kid, key) = paid_user("files-gate@example.org", true);
    // Management-Key darf keine Dateien hochladen (R4-5)
    let raw = llmrouter::security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,is_mgmt) VALUES(?,'mgmt',?,?,1,?,1)",
        &[&uid, &&raw[raw.len() - 4..], &llmrouter::security::hash_key(&raw), &now()],
    );
    let part = reqwest::multipart::Part::bytes(b"{\"x\":1}\n".to_vec()).file_name("in.jsonl");
    let form = reqwest::multipart::Form::new().part("file", part);
    let r = app.client.post(app.url("/v1/files")).headers(oa_hdr(&raw)).multipart(form).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403, "Management-Key-Upload");
    // normale Datei hochladen
    let part = reqwest::multipart::Part::bytes(b"{\"x\":1}\n".to_vec()).file_name("in.jsonl");
    let form = reqwest::multipart::Form::new().text("purpose", "batch").part("file", part);
    let r = app.client.post(app.url("/v1/files")).headers(oa_hdr(&key)).multipart(form).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let f: Value = r.json().await.unwrap();
    let fid = f["id"].as_str().unwrap().to_string();
    // team-gesperrter Key (gleicher Nutzer) darf die Datei nicht loeschen (R4-5)
    let (_, tkey_id, tkey) = user_key("files-gate@example.org");
    db::ex("UPDATE api_keys SET team_id=424242, team_disabled=1 WHERE id=?", &[&tkey_id]);
    let r = app.client.delete(app.url(&format!("/v1/files/{fid}"))).headers(oa_hdr(&tkey)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403, "team_disabled-DELETE");
    // R5-6: grosses unbekanntes Feld vor `file` → 413 (Gesamtgrenze zaehlt alle Felder)
    let junk = vec![b'x'; 101_000_000];
    let form = reqwest::multipart::Form::new()
        .part("junk", reqwest::multipart::Part::bytes(junk))
        .part("file", reqwest::multipart::Part::bytes(b"{}\n".to_vec()).file_name("in.jsonl"));
    let r = app.client.post(app.url("/v1/files")).headers(oa_hdr(&key)).multipart(form).send().await;
    let st = r.map(|x| x.status().as_u16()).unwrap_or(0);
    assert_eq!(st, 413);
}
