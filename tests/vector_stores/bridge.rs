//! Datei-Brücke (fix-files): Router-Dateien werden einmalig zum gewählten
//! OpenAI-Konto hochgeladen, IDs umgeschrieben und in Antworten zurückgebildet.
//! F-01 (code_interpreter.container), F-02/F-03/F-04 siehe je eigene Datei.
#![allow(dead_code)]
use llmrouter::db::{self, RowExt};
use serde_json::json;

use crate::env::{add_file, env, fresh_user};
use crate::fake;

fn seen_text(v: &serde_json::Value) -> String {
    v.to_string()
}

#[tokio::test]
async fn bridge_vs_files_upload_once_and_rewrite_back() {
    let e = env().await;
    let fid = add_file(e.uid, "wissen.txt");
    let (st, vs) = e.post("/v1/vector_stores", &json!({"name": "Wissen", "file_ids": [fid]})).await;
    assert_eq!(st, 200, "{vs}");
    let vsid = vs["id"].as_str().unwrap().to_string();
    assert_eq!(fake::upload_count(), 1, "genau ein Upload");
    assert!(fake::file_known("file-up1"));
    let up = fake::calls().into_iter().find(|c| c.path == "/oa/v1/files").unwrap();
    assert_eq!(up.body["purpose"], "assistants");
    let created = fake::calls().into_iter().find(|c| c.path.ends_with("/vector_stores") && c.method == "POST").unwrap();
    assert!(seen_text(&created.body).contains("file-up1"), "upstream bekam Upstream-ID: {}", created.body);
    assert!(!seen_text(&created.body).contains(&fid), "lokale ID darf upstream nicht auftauchen");
    // Anhang: Antwort zeigt Router-ID, Upstream erneut Upstream-ID; kein zweiter Upload
    let (st, vf) = e.post_k(&format!("/v1/vector_stores/{vsid}/files"), &json!({"file_id": fid}), &e.key).await;
    assert_eq!(st, 200, "{vf}");
    assert_eq!(vf["id"], fid, "Antwort muss Router-ID zeigen: {vf}");
    assert_eq!(fake::upload_count(), 1, "Zuordnung wird wiederverwendet");
    // file_batches mit files[].file_id
    let (st, b) = e.post_k(&format!("/v1/vector_stores/{vsid}/file_batches"), &json!({"files": [{"file_id": fid}]}), &e.key).await;
    assert_eq!(st, 200, "{b}");
    let fb = fake::calls().into_iter().rev().find(|c| c.path.contains("file_batches")).unwrap();
    assert!(seen_text(&fb.body).contains("file-up1") && !seen_text(&fb.body).contains(&fid), "batch upstream-id: {}", fb.body);
    // GET eines Anhangs: Pfad upstream mit Upstream-ID, Antwort Router-ID
    let (st, fg) = e.get_k(&format!("/v1/vector_stores/{vsid}/files/{fid}"), &e.key).await;
    assert_eq!(st, 200, "{fg}");
    assert_eq!(fg["id"], fid);
    // fremde/rohe ID → 400 ohne Upstream-Create
    let before = fake::calls().len();
    let (st, _) = e.post_k(&format!("/v1/vector_stores/{vsid}/files"), &json!({"file_id": "file-abc123"}), &e.key).await;
    assert_eq!(st, 400);
    assert_eq!(fake::calls().len(), before);
    // fremde Router-Datei → 400
    let fremd = add_file(e.uid2, "fremd.txt");
    let (st, _) = e.post_k(&format!("/v1/vector_stores/{vsid}/files"), &json!({"file_id": fremd}), &e.key).await;
    assert_eq!(st, 400);
    assert_eq!(fake::calls().len(), before);
}

#[tokio::test]
async fn bridge_container_json_form_and_create_file_ids() {
    let e = env().await;
    let fid = add_file(e.uid, "calc.csv");
    let (st, c) = e.post("/v1/containers", &json!({"name": "C", "file_ids": [fid]})).await;
    assert_eq!(st, 200, "{c}");
    let cid = c["id"].as_str().unwrap().to_string();
    assert_eq!(fake::upload_count(), 1);
    let created = fake::calls().into_iter().find(|c| c.path == "/containers").unwrap();
    assert!(seen_text(&created.body).contains("file-up1"), "{}", created.body);
    // JSON-Form {file_id}
    let (st, cf) = e.post_k(&format!("/v1/containers/{cid}/files"), &json!({"file_id": fid}), &e.key).await;
    assert_eq!(st, 200, "{cf}");
    // multipart (roh) bleibt durchgeleitet, kein Upload-Zwang
    let part = reqwest::multipart::Part::bytes(b"roh".to_vec()).file_name("roh.txt");
    let form = reqwest::multipart::Form::new().part("file", part);
    let r = e.app.client.post(e.app.url(&format!("/v1/containers/{cid}/files")))
        .header("Authorization", format!("Bearer {}", e.key)).multipart(form).send().await.unwrap();
    assert_eq!(r.status(), 200);
    // fremde ID im JSON → 400 ohne Upstream
    let before = fake::calls().len();
    let (st, _) = e.post_k(&format!("/v1/containers/{cid}/files"), &json!({"file_id": "file-xyz"}), &e.key).await;
    assert_eq!(st, 400);
    assert_eq!(fake::calls().len(), before);
}

#[tokio::test]
async fn bridge_responses_input_files_and_code_interpreter() {
    let e = env().await;
    let (uid, key, _kid) = fresh_user(&e, "br");
    let fid = add_file(uid, "brief.pdf");
    let fid2 = add_file(uid, "bild.png");
    // input_file mit eigener Router-Datei → Upload user_data, Upstream-ID im Payload
    let (st, d) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs",
        "input": [{"role": "user", "content": [
            {"type": "input_file", "file_id": fid},
            {"type": "input_image", "file_id": fid2},
            {"type": "input_text", "text": "x"}]}]}), &key).await;
    assert_eq!(st, 200, "{d}");
    assert_eq!(fake::upload_count(), 2, "beide Dateien einmalig hochgeladen");
    let sent = fake::calls().into_iter().rev().find(|c| c.path == "oai-create").unwrap().body;
    let txt = seen_text(&sent);
    assert!(txt.contains("file-up1") && txt.contains("file-up2"), "upstream-ids: {txt}");
    assert!(!txt.contains(&fid) && !txt.contains(&fid2), "lokale ids upstream verboten: {txt}");
    // zweiter Request nutzt die Zuordnung (kein neuer Upload)
    let (st, _) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs",
        "input": [{"role": "user", "content": [{"type": "input_file", "file_id": fid}]}]}), &key).await;
    assert_eq!(st, 200);
    assert_eq!(fake::upload_count(), 2);
    // rohe OpenAI-ID → 400 ohne Upstream-Create und ohne Upload
    let before = fake::calls().len();
    let (st, _) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs",
        "input": [{"role": "user", "content": [{"type": "input_file", "file_id": "file-abc123"}]}]}), &key).await;
    assert_eq!(st, 400);
    assert_eq!(fake::calls().len(), before);
    // code_interpreter container eigen (String) → ok; fremd (String und id-Objekt) → 400
    let (st, c) = e.post_k("/v1/containers", &json!({"name": "CI"}), &key).await;
    assert_eq!(st, 200, "{c}");
    let cid = c["id"].as_str().unwrap().to_string();
    let (st, _) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs", "input": "x",
        "tools": [{"type": "code_interpreter", "container": cid}]}), &key).await;
    assert_eq!(st, 200, "eigener Container (String)");
    let n = fake::calls().iter().filter(|c| c.path == "oai-create").count();
    for cont in [json!("cntr_fremd"), json!({"type": "id", "id": "cntr_fremd"})] {
        let (st, _) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs", "input": "x",
            "tools": [{"type": "code_interpreter", "container": cont}]}), &key).await;
        assert_eq!(st, 400, "fremder Container {cont} muss 400 sein");
    }
    assert_eq!(fake::calls().iter().filter(|c| c.path == "oai-create").count(), n, "fremde Container-ID nie upstream");
    // auto mit eigener Datei → ok (Upstream-ID); auto mit fremder Datei → 400 ohne Upstream
    let (st, _) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "auto", "file_ids": [fid]}}]}), &key).await;
    assert_eq!(st, 200, "auto mit eigener Datei");
    let n = fake::calls().iter().filter(|c| c.path == "oai-create").count();
    let (st, _) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "auto", "file_ids": ["file-fremd"]}}]}), &key).await;
    assert_eq!(st, 400);
    assert_eq!(fake::calls().iter().filter(|c| c.path == "oai-create").count(), n);
    let _ = (uid, key);
}

#[tokio::test]
async fn files_delete_bridge_and_user_lock() {
    let e = env().await;
    let (uid, key, _kid) = fresh_user(&e, "delb");
    let fid = add_file(uid, "weg.txt");
    let (st, _) = e.post_k("/v1/vector_stores", &json!({"name": "Del", "file_ids": [fid]}), &key).await;
    assert_eq!(st, 200);
    let up_id = fake::known_files().into_iter().next().unwrap();
    // F-03: deleted korrekt; Upstream-Kopie wird vorgemerkt und vom Job gelöscht
    let (st, d) = e.del_k(&format!("/v1/files/{fid}"), &key).await;
    assert_eq!(st, 200, "{d}");
    assert_eq!(d["deleted"], true, "F-03: deleted muss true sein: {d}");
    let row = db::q1("SELECT upstream_id, pending_delete FROM oai_file_map WHERE router_id=?", &[&fid]).expect("Zuordnung vor Vormerkung vorhanden");
    assert_eq!(row.opt_i64("pending_delete"), Some(1), "Aufräumen vorgemerkt");
    let n = llmrouter::oai_store::billing::cleanup_files_once(&e.app.state).await;
    assert_eq!(n, 1);
    assert!(!fake::file_known(&up_id), "Upstream-Kopie muss weg sein");
    assert!(db::q1("SELECT 1 FROM oai_file_map WHERE router_id=?", &[&fid]).is_none());
    // Fehler beim Upstream-Löschen → vorgemerkt, bleibt bis Erfolg (ex_count-Fix allein genügt nicht)
    let fid2 = add_file(uid, "fehler.txt");
    let (st, _) = e.post_k("/v1/vector_stores", &json!({"name": "Del2", "file_ids": [fid2]}), &key).await;
    assert_eq!(st, 200);
    let up2 = fake::known_files().iter().find(|x| **x != up_id).cloned().unwrap();
    fake::FAIL_FILE_DELETE.store(true, std::sync::atomic::Ordering::SeqCst);
    // lokales Löschen via Bridge-Aufräumen vormerken (Handler braucht AppState – hier Job direkt)
    llmrouter::oai_store::filebridge::mark_file_pending_delete(&fid2);
    let n = llmrouter::oai_store::billing::cleanup_files_once(&e.app.state).await;
    assert_eq!(n, 0, "bei Fehler bleibt nichts geschlossen");
    assert!(fake::file_known(&up2));
    let row2 = db::q1("SELECT pending_delete FROM oai_file_map WHERE router_id=?", &[&fid2]).unwrap();
    assert_eq!(row2.opt_i64("pending_delete"), Some(1));
    fake::FAIL_FILE_DELETE.store(false, std::sync::atomic::Ordering::SeqCst);
    let n = llmrouter::oai_store::billing::cleanup_files_once(&e.app.state).await;
    assert_eq!(n, 1);
    assert!(!fake::file_known(&up2));
    assert!(db::q1("SELECT 1 FROM oai_file_map WHERE router_id=?", &[&fid2]).is_none(), "erst nach bestätigtem Löschen geschlossen");

    // Nutzer-Lösch-Sperre: offene Upstream-Dateien blocken (Hinweis an Admin)
    let fid3 = add_file(uid, "block.txt");
    let (st, _) = e.post_k("/v1/vector_stores", &json!({"name": "Del3", "file_ids": [fid3]}), &key).await;
    assert_eq!(st, 200);
    let admin_mail = "bridge-admin@example.org";
    if db::q1("SELECT id FROM users WHERE email=?", &[&admin_mail]).is_none() {
        db::ex("INSERT INTO users(email,pw_hash,name,role,active,exempt,created_at) VALUES(?,?,?,?,1,1,?)",
            &[&admin_mail, &llmrouter::security::hash_password(crate::common::PW), &"Admin", &"admin", &db::now()]);
    }
    e.app.login(admin_mail).await;
    let page = e.app.get_text(&format!("/admin/users/{uid}")).await;
    let csrf = crate::common::TestApp::csrf_of(&page).expect("csrf");
    e.app.post_form(&format!("/admin/users/{uid}/delete"), &[("csrf", &csrf)]).await;
    assert!(db::q1("SELECT id FROM users WHERE id=?", &[&uid]).is_some(), "Nutzer mit offenen Upstream-Dateien bleibt");
    let mrow = db::q1("SELECT pending_delete FROM oai_file_map WHERE router_id=?", &[&fid3]).unwrap();
    assert_eq!(mrow.opt_i64("pending_delete"), Some(1), "Aufräumen vorgemerkt");
    // Nach Aufräumen lässt sich der Nutzer löschen (Stores sind hier noch offen → erst Store schließen)
    db::ex("UPDATE oai_vector_stores SET deleted_at=COALESCE(deleted_at,?) WHERE user_id=?", &[&db::now(), &uid]);
    let _ = llmrouter::oai_store::billing::cleanup_files_once(&e.app.state).await;
    let page = e.app.get_text(&format!("/admin/users/{uid}")).await;
    let csrf = crate::common::TestApp::csrf_of(&page).expect("csrf");
    e.app.post_form(&format!("/admin/users/{uid}/delete"), &[("csrf", &csrf)]).await;
    assert!(db::q1("SELECT id FROM users WHERE id=?", &[&uid]).is_none(), "nach Aufräumen gelöscht");
}
