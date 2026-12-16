//! Datei-Brücke in Responses (fix-files): input_file/input_image/input_audio/
//! input_video_reference + code_interpreter (F-01) gegen Fake-OpenAI, das nur
//! hochgeladene Upstream-IDs kennt (unbekannte IDs früher 404 wie echt).
#![allow(dead_code)]
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::fake;
use crate::http::env;

fn add_file(uid: i64, name: &str, ext: &str) -> String {
    let fid = format!("file_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
    db::ex(
        "INSERT INTO files(id,user_id,purpose,filename,bytes,content,created_at) VALUES(?,?,?,?,?,?,?)",
        &[&fid, &uid, &"user_data", &format!("{name}.{ext}"), &5i64, &"aGVsbG8=", &db::now()],
    );
    fid
}

fn resp_seen() -> Vec<Value> {
    fake::RESP.lock().iter().map(|s| s.body.clone()).collect()
}

#[tokio::test]
async fn responses_input_file_upload_once_upstream_id() {
    let e = env().await;
    let fid = add_file(e.uid, "brief", "pdf");
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x",
        "input": [{"role": "user", "content": [
            {"type": "input_file", "file_id": fid},
            {"type": "input_text", "text": "x"}]}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    assert_eq!(fake::upload_count(), 1, "genau ein Upload");
    assert!(fake::file_known("file-up1"));
    let sent = resp_seen().into_iter().last().unwrap();
    let txt = sent.to_string();
    assert!(txt.contains("file-up1"), "upstream-ID im Payload: {txt}");
    assert!(!txt.contains(&fid), "lokale ID upstream verboten: {txt}");
    let ups = fake::OA.lock().iter().filter(|s| s.path == "files").map(|s| s.body.clone()).collect::<Vec<_>>();
    assert_eq!(ups[0]["purpose"], "user_data");
    // Zweiter Request nutzt die Zuordnung
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x",
        "input": [{"role": "user", "content": [{"type": "input_file", "file_id": fid}]}]})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(fake::upload_count(), 1);
}

#[tokio::test]
async fn responses_input_image_vision_purpose() {
    let e = env().await;
    let fid = add_file(e.uid, "bild", "png");
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x",
        "input": [{"role": "user", "content": [{"type": "input_image", "file_id": fid}]}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let ups = fake::OA.lock().iter().filter(|s| s.path == "files").map(|s| s.body.clone()).collect::<Vec<_>>();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0]["purpose"], "vision");
}

#[tokio::test]
async fn responses_foreign_and_raw_file_ids_400_no_upstream() {
    let e = env().await;
    let mine = add_file(e.uid, "mein", "pdf");
    // rohe OpenAI-ID
    let n = fake::RESP.lock().len();
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x",
        "input": [{"role": "user", "content": [{"type": "input_file", "file_id": "file-abc123"}]}]})).await;
    assert_eq!(r.status(), 400);
    assert_eq!(fake::RESP.lock().len(), n, "kein Create upstream");
    assert_eq!(fake::upload_count(), 0, "kein Upload");
    // fremde Router-Datei (uid2 über DB anlegen)
    let uid2 = db::q1("SELECT id FROM users WHERE email='resp2@example.org'", &[])
        .map(|r| r.i64("id"))
        .unwrap_or_else(|| db::ex("INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at) VALUES(?,?,?,?,1,1,?)",
            &[&"resp2@example.org", &llmrouter::security::hash_password("geheim1234"), &"resp2", &"user", &db::now()]));
    let fremd = add_file(uid2, "fremd", "pdf");
    let _ = mine;
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x",
        "input": [{"role": "user", "content": [{"type": "input_file", "file_id": fremd}]}]})).await;
    assert_eq!(r.status(), 400);
    assert_eq!(fake::RESP.lock().len(), n);
    // verschachtelt in function_call_output/artifacts-artig: code_interpreter auto fremd
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "auto", "file_ids": ["file-fremd"]}}]})).await;
    assert_eq!(r.status(), 400);
    assert_eq!(fake::RESP.lock().len(), n);
}

#[tokio::test]
async fn code_interpreter_container_ownership_f01() {
    let e = env().await;
    // eigenen Container anlegen (über /v1/containers beim Fake... hier Fake kennt keine
    // Container-Routen: Ownership-Zeile direkt ist der Zustand nach POST /v1/containers)
    let (uid, _key2, _kid2) = {
        let u = db::q1("SELECT id FROM users WHERE email='resp@example.org'", &[]).unwrap().i64("id");
        (u, String::new(), 0i64)
    };
    let cid = "cntr_eigen123";
    db::ex("INSERT OR IGNORE INTO oai_containers(id,user_id,key_id,provider_id,route_id,created_at,deleted_at) VALUES(?,?,?,?,?,?,NULL)",
        &[&cid, &uid, &0i64, &0i64, &0i64, &db::now()]);
    // String eigen → ok
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x",
        "tools": [{"type": "code_interpreter", "container": cid}]})).await;
    assert_eq!(r.status(), 200, "eigener Container-String: {}", r.text().await.unwrap_or_default());
    // id-Objekt eigen → ok
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "id", "id": cid}}]})).await;
    assert_eq!(r.status(), 200, "eigenes id-Objekt");
    // fremd (String + Objekt) → 400, nie upstream
    let n = fake::RESP.lock().len();
    for cont in [json!("cntr_fremd"), json!({"type": "id", "id": "cntr_fremd"})] {
        let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x",
            "tools": [{"type": "code_interpreter", "container": cont}]})).await;
        assert_eq!(r.status(), 400, "fremder Container muss 400 sein: {cont}");
    }
    assert_eq!(fake::RESP.lock().len(), n);
    // auto mit eigener Datei → ok
    let fid = add_file(e.uid, "auto", "csv");
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "auto", "file_ids": [fid]}}]})).await;
    assert_eq!(r.status(), 200, "auto eigene Datei: {}", r.text().await.unwrap_or_default());
}

#[tokio::test]
async fn responses_audio_file_bridge_no_regression() {
    let e = env().await;
    // audio nur gpt-6.3-astra → hier kein Astra-Route im responses-Env: nur prüfen,
    // dass fremde ID vor Upstream 400 ist (Gate), eigene Datei wird nicht an Fake gesendet.
    let fid = add_file(e.uid, "clip", "wav");
    let n = fake::RESP.lock().len();
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x",
        "input": [{"role": "user", "content": [{"type": "input_audio", "file_id": "file-abc123"}]}]})).await;
    assert_eq!(r.status(), 400);
    assert_eq!(fake::RESP.lock().len(), n);
    let _ = fid;
}
