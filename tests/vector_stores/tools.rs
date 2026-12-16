//! file_search nativ (eigene Store-IDs, Gebühr je Call) + Containers-API
//! (Erstellung bucht Gebühr nach Größe, Wiederverwendung nicht doppelt,
//! container_reference nur für eigene Container).
#![allow(dead_code)]
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use serde_json::json;

use crate::env::{add_file, approx, env, fresh_user};

fn oai_usage(gen_id: &str) -> llmrouter::db::Row {
    db::q1("SELECT * FROM usage WHERE gen_id=? ORDER BY id DESC LIMIT 1", &[&gen_id]).expect("usage")
}

#[tokio::test]
async fn file_search_native_own_store_booked() {
    let e = env().await;
    let (uid, key, _kid) = fresh_user(&e, "fs");
    let _ = uid;
    let (_st, vs) = e.post_k("/v1/vector_stores", &json!({"name": "Wissen"}), &key).await;
    let vsid = vs["id"].as_str().unwrap().to_string();
    // nativ mit eigener Store-ID: 200, Gebühr $2,50/1k je file_search_call
    let r = e.req("POST", "/v1/responses", &key,
        Some(&json!({"model": "openai/gpt-vs", "input": "x",
            "tools": [{"type": "file_search", "vector_store_ids": [vsid]}]}))).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    // erneut lesen für die ID (Antwort oben nicht behalten) – frischer Request unten zählt separat
    let (_st, d) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs", "input": "x",
        "tools": [{"type": "file_search", "vector_store_ids": [vsid]}]}), &key).await;
    let u = oai_usage(d["id"].as_str().unwrap());
    assert!(approx(u.f64("fee_cost"), 0.0025, 1e-9), "file_search-Gebühr {} != 0.0025", u.f64("fee_cost"));
    assert_eq!(u.i64("file_search_calls"), 1);
    // Stream: Gebühr ebenfalls aus dem Stream-Item
    let r = e.req("POST", "/v1/responses", &key,
        Some(&json!({"model": "openai/gpt-vs", "input": "x", "stream": true,
            "tools": [{"type": "file_search", "vector_store_ids": [vsid]}]}))).await;
    let txt = r.text().await.unwrap_or_default();
    assert!(txt.contains("response.completed"), "{txt}");
    let u2 = db::q1("SELECT * FROM usage WHERE api_format='responses>responses' AND user_id=? ORDER BY id DESC LIMIT 1", &[&uid]).unwrap();
    assert!(approx(u2.f64("fee_cost"), 0.0025, 1e-9), "Stream-Gebühr {}", u2.f64("fee_cost"));
    // fremde Store-ID → 400/404, nie upstream
    let before = crate::fake::calls().iter().filter(|c| c.path == "oai-create").count();
    let r = e.req("POST", "/v1/responses", &key,
        Some(&json!({"model": "openai/gpt-vs", "input": "x",
            "tools": [{"type": "file_search", "vector_store_ids": ["vs_fremd123"]}]}))).await;
    let st = r.status().as_u16();
    assert!(st == 400 || st == 404, "fremde Store-ID muss 400/404 sein, war {st}");
    let after = crate::fake::calls();
    assert_eq!(after.iter().filter(|c| c.path == "oai-create").count(), before, "fremde ID wurde upstream gesendet");
}

#[tokio::test]
async fn containers_crud_ownership_and_fee() {
    let e = env().await;
    let (_uid, key, _kid) = fresh_user(&e, "cn");
    // Erstellung mit 4g bucht $0,12 (Container-Session) als usage-Zeile
    let (st, c) = e.post_k("/v1/containers", &json!({"name": "C1", "memory_limit": "4g"}), &key).await;
    assert_eq!(st, 200, "{c}");
    let cid = c["id"].as_str().unwrap().to_string();
    assert!(cid.starts_with("cntr_"), "{cid}");
    let rows = db::q("SELECT * FROM usage WHERE user_id=? AND media_kind='container_fee'", &[&_uid]);
    assert_eq!(rows.len(), 1, "eine Container-Gebühr gebucht: {rows:?}");
    assert!(approx(rows[0].f64("cost"), 0.12, 1e-9), "4g muss $0.12 kosten: {}", rows[0].f64("cost"));
    // Wiederverwendung im selben Fenster: fee_containers-Eintrag → keine Doppelbuchung
    let before = db::q1("SELECT COUNT(*) n FROM usage WHERE media_kind='container_fee' AND user_id=?", &[&_uid]).map(|r| r.i64("n")).unwrap_or(0);
    let fee = core::fees::container_fee(Some(&cid), 4.0, core::now_ts());
    assert_eq!(fee, 0.0, "Wiederverwendung im Fenster darf nicht doppelt zählen");
    let after_n = db::q1("SELECT COUNT(*) n FROM usage WHERE media_kind='container_fee' AND user_id=?", &[&_uid]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(before, after_n);
    // GET/List
    let (st, g) = e.get_k(&format!("/v1/containers/{cid}"), &key).await;
    assert_eq!(st, 200, "{g}");
    let (st, l) = e.get_k("/v1/containers", &key).await;
    assert_eq!(st, 200);
    assert!(l["data"].as_array().is_some_and(|a| a.iter().any(|x| x["id"] == cid)), "{l}");
    // fremder Nutzer: 404, nie upstream
    let (_u2, k2, _k2) = fresh_user(&e, "cn2");
    let (st, _) = e.get_k(&format!("/v1/containers/{cid}"), &k2).await;
    assert_eq!(st, 404);
    // Files: erzeugen (multipart wird durchgeleitet), Liste, Retrieve, Delete
    let part = reqwest::multipart::Part::bytes(b"hallo".to_vec()).file_name("a.txt");
    let form = reqwest::multipart::Form::new().part("file", part);
    let r = e.app.client.post(e.app.url(&format!("/v1/containers/{cid}/files")))
        .header("Authorization", format!("Bearer {key}")).multipart(form).send().await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let (st, fl) = e.get_k(&format!("/v1/containers/{cid}/files"), &key).await;
    assert_eq!(st, 200, "{fl}");
    // fremder Nutzer: 404
    let (st, _) = e.get_k(&format!("/v1/containers/{cid}/files"), &k2).await;
    assert_eq!(st, 404);
    // container_reference in Responses nur für eigene Container
    let (st, d) = e.post_k("/v1/responses", &json!({"model": "openai/gpt-vs", "input": "x",
        "tools": [{"type": "shell", "environment": {"type": "container_reference", "container_id": cid}}]}), &key).await;
    assert_eq!(st, 200, "{d}");
    let before = crate::fake::calls().iter().filter(|c| c.path == "oai-create").count();
    let r = e.req("POST", "/v1/responses", &key,
        Some(&json!({"model": "openai/gpt-vs", "input": "x",
            "tools": [{"type": "shell", "environment": {"type": "container_reference", "container_id": "cntr_fremd"}}]}))).await;
    let st = r.status().as_u16();
    assert!(st == 400 || st == 404, "fremder Container muss 400/404 sein, war {st}");
    assert_eq!(crate::fake::calls().iter().filter(|c| c.path == "oai-create").count(), before, "fremder Container upstream");
    // Löschen löscht upstream und lokal
    let (st, d) = e.del_k(&format!("/v1/containers/{cid}"), &key).await;
    assert_eq!(st, 200, "{d}");
    let (st, _) = e.get_k(&format!("/v1/containers/{cid}"), &key).await;
    assert_eq!(st, 404);
    // Azure ohne Beleg → 400
    db::ex("UPDATE providers SET enabled=0 WHERE name IN ('openai','openai-eu')", &[]);
    let (st, j) = e.post_k("/v1/containers", &json!({"name": "AZ"}), &key).await;
    assert_eq!(st, 400, "Azure-Container ohne Beleg muss 400 sein: {j}");
    db::ex("UPDATE providers SET enabled=1 WHERE name IN ('openai','openai-eu')", &[]);
    llmrouter::core::reset_caches();
    llmrouter::proxy::models::invalidate();
}

#[tokio::test]
async fn container_create_sizes_fee_table() {
    let e = env().await;
    for (mem, price) in [("1g", 0.03), ("16g", 0.48), ("64g", 1.92)] {
        let (uid, key, _kid) = fresh_user(&e, "sz");
        let _ = uid;
        let (st, c) = e.post_k("/v1/containers", &json!({"name": "S", "memory_limit": mem}), &key).await;
        assert_eq!(st, 200, "{mem}: {c}");
        let cid = c["id"].as_str().unwrap().to_string();
        let row = db::q1("SELECT * FROM usage WHERE media_kind='container_fee' AND user_id=? ORDER BY id DESC LIMIT 1", &[&uid]).unwrap();
        assert!(approx(row.f64("cost"), price, 1e-9), "{mem} muss ${price} kosten, war {}", row.f64("cost"));
        assert!(row.str("gen_id").contains(&cid), "gen_id muss Container-ID sein");
    }
    // ungültige Größe → 400 (nur 1g/4g/16g/64g laut Doku)
    let (_u, key, _k) = fresh_user(&e, "bad");
    let (st, _) = e.post_k("/v1/containers", &json!({"name": "B", "memory_limit": "2g"}), &key).await;
    assert_eq!(st, 400);
    // eigene Datei in datei_ids muss dem Nutzer gehören
    let (uid3, key3, _k3) = fresh_user(&e, "ff");
    let fremd = add_file(e.uid, "fremd.txt");
    let (st, _) = e.post_k("/v1/containers", &json!({"name": "B", "file_ids": [fremd]}), &key3).await;
    assert_eq!(st, 400, "fremde Datei in file_ids muss 400 sein");
    let _ = uid3;
}
