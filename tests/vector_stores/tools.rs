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

#[tokio::test]
async fn container_limits_quota_and_ids() {
    let e = env().await;
    let body = json!({"name": "L", "memory_limit": "64g"});
    // Key-Limit gilt auch für Admins; ohne Limit bleiben sie frei
    let (uid, key, kid) = fresh_user(&e, "adm");
    db::ex("UPDATE users SET role='admin' WHERE id=?", &[&uid]);
    db::ex("UPDATE api_keys SET limit_cost=1 WHERE id=?", &[&kid]);
    assert_eq!(e.post_k("/v1/containers", &body, &key).await.0, 402);
    db::ex("UPDATE api_keys SET limit_cost=NULL WHERE id=?", &[&kid]);
    assert_eq!(e.post_k("/v1/containers", &body, &key).await.0, 200);
    db::ex("UPDATE users SET role='user' WHERE id=?", &[&uid]);

    // 50 aktive; alte zählen nur, wenn sie zuletzt noch benutzt wurden
    let (uid, key, kid) = fresh_user(&e, "cq");
    let now = llmrouter::core::now_ts();
    for i in 0..50 {
        db::ex("INSERT INTO oai_containers(id,user_id,key_id,mem_gb,created_at) VALUES(?,?,?,1,?)", &[&format!("cntr_q{uid}_{i}"), &uid, &kid, &(now - 3600.0)]);
    }
    let small = json!({"name": "Q"});
    assert_eq!(e.post_k("/v1/containers", &small, &key).await.0, 200, "abgelaufene belegen nichts");
    for i in 0..49 {
        db::ex("INSERT INTO fee_containers(container_id,mem_gb,last_seen,first_seen) VALUES(?,1,?,?)", &[&format!("cntr_q{uid}_{i}"), &now, &(now - 3600.0)]);
    }
    let (st, b) = e.post_k("/v1/containers", &small, &key).await;
    assert_eq!(st, 429, "{b}");

    // Eine Kennung, die den Pfad ändern würde, wird nicht gespeichert
    let (uid, key, _) = fresh_user(&e, "bid");
    assert_eq!(e.post_k("/v1/containers", &json!({"name": "böse"}), &key).await.0, 502);
    assert!(db::q1("SELECT 1 FROM oai_containers WHERE user_id=?", &[&uid]).is_none());
}

#[tokio::test]
async fn container_list_is_parallel_and_drops_expired() {
    use std::sync::atomic::Ordering;
    let e = env().await;
    let (uid, key, kid) = fresh_user(&e, "cl");
    let route = db::q1("SELECT r.id FROM routes r JOIN providers p ON p.id=r.provider_id WHERE p.name='openai'", &[]).unwrap().i64("id");
    let now = llmrouter::core::now_ts();
    for i in 0..20 {
        let id = if i == 3 { format!("cntr_weg{uid}") } else { format!("cntr_lahm{uid}_{i:02}") };
        db::ex("INSERT INTO oai_containers(id,user_id,key_id,route_id,mem_gb,created_at) VALUES(?,?,?,?,1,?)", &[&id, &uid, &kid, &route, &(now - f64::from(i))]);
    }
    let t0 = std::time::Instant::now();
    let (st, l) = e.get_k("/v1/containers?limit=100", &key).await;
    assert!(st == 200 && t0.elapsed() < std::time::Duration::from_millis(1500), "{st} nach {:?}", t0.elapsed());
    let max = crate::fake::LIST_MAX.load(Ordering::SeqCst);
    assert!((2..=8).contains(&max), "höchstens acht gleichzeitig: {max}");
    let ids: Vec<&str> = l["data"].as_array().unwrap().iter().filter_map(|c| c["id"].as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert!(ids.len() == 19 && ids == sorted, "Reihenfolge bleibt, der abgelaufene fehlt: {ids:?}");
    assert!(db::q1("SELECT deleted_at FROM oai_containers WHERE id=?", &[&format!("cntr_weg{uid}")]).unwrap().opt_f64("deleted_at").is_some());
    // Zwei Listen gleichzeitig, die dritte wartet nicht
    let (a, b, c) = tokio::join!(e.get_k("/v1/containers", &key), e.get_k("/v1/containers", &key), e.get_k("/v1/containers", &key));
    let mut st = [a.0, b.0, c.0];
    st.sort_unstable();
    assert_eq!(st, [200, 200, 429]);
}

#[tokio::test]
async fn store_search_results_are_checked() {
    let e = env().await;
    let (_, key, _) = fresh_user(&e, "sg");
    let (_, v) = e.post_k("/v1/vector_stores", &json!({"name": "S"}), &key).await;
    let path = format!("/v1/vector_stores/{}/search", v["id"].as_str().unwrap());
    let q = json!({"query": "Konto"});
    assert!(e.post_k(&path, &q, &key).await.1.to_string().contains("DE89370400440532013000"));
    db::set_setting("output_guardrails_on", "1");
    let (st, r) = e.post_k(&path, &q, &key).await;
    db::set_setting("output_guardrails_pii_mode", "block");
    let (blocked, _) = e.post_k(&path, &q, &key).await;
    db::set_setting("output_guardrails_on", "0");
    db::set_setting("output_guardrails_pii_mode", "");
    assert!(st == 200 && !r.to_string().contains("DE89370400440532013000"), "{r}");
    assert_eq!(blocked, 502);
}
