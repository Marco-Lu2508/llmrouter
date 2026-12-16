//! OpenAI Responses (nativ): web_search / Container / image_generation / mcp exakt buchen,
//! Background + Stream + Abbruch, Container-Wiederverwendung, Freischaltung/400.
#![allow(dead_code)]
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::env::{approx, env, fresh_user, msg_block, usage_of};
use crate::fake;

// --- 1. web_search nativ non-stream: Tokens + 2 × $10/1000 ------------------------------------

#[tokio::test]
async fn oai_web_search_billed_exact() {
    let e = env().await;
    fake::set_output(json!([
        {"id": "ws_1", "type": "web_search_call", "status": "completed",
         "action": {"type": "search", "query": "wetter"}},
        {"id": "ws_2", "type": "web_search_call", "status": "completed",
         "action": {"type": "search", "query": "news"}},
        msg_block("fertig")
    ]));
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "web_search"}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "web_search"}]})).await.json().await.unwrap();
    let rid = d["id"].as_str().unwrap().to_string();
    let u = usage_of(&rid);
    // Tokens: 6000×8 + 500×40 = 0,048 + 0,020 = 0,068 · Gebühren: 2 × 0,01 = 0,02
    assert!(approx(u.f64("fee_cost"), 0.02, 1e-9), "fee_cost {} != 0.02", u.f64("fee_cost"));
    assert!(approx(u.f64("cost"), 0.068 + 0.02, 1e-9), "cost {} != 0.088", u.f64("cost"));
    assert_eq!(u.i64("web_search_calls"), 2);
    assert!(approx(u.f64("cost_input") + u.f64("cost_output"), 0.068, 1e-9), "Token-Anteile müssen ohne Gebühr bleiben");
    assert_eq!(d["usage"]["fee_details"]["web_search_calls"], json!(2), "usage.fee_details {d}");
    // GET /api/v1/generation zeigt Gebühren getrennt (total_cost enthält sie).
    let g = e.get_k(&format!("/api/v1/generation?id={rid}"), &e.key).await;
    assert_eq!(g.status(), 200);
    let gj: Value = g.json().await.unwrap();
    assert!(approx(gj["data"]["tool_fees"]["fee_cost"].as_f64().unwrap_or(0.0), 0.02, 1e-9), "generation tool_fees: {gj}");
    assert_eq!(gj["data"]["tool_fees"]["web_search_calls"], json!(2));
    assert!(approx(gj["data"]["total_cost"].as_f64().unwrap_or(0.0), 0.088, 1e-9), "generation total: {gj}");
}

// --- 2. web_search nativ stream: Gebühren-Items im Stream zählen ------------------------------

#[tokio::test]
async fn oai_web_search_stream_billed() {
    let e = env().await;
    fake::set_output(json!([
        {"id": "ws_1", "type": "web_search_call", "status": "completed",
         "action": {"type": "search", "query": "x"}},
        msg_block("fertig")
    ]));
    let txt = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "stream": true, "tools": [{"type": "web_search"}]})).await.text().await.unwrap();
    assert!(txt.contains("response.completed"), "stream ohne completed: {txt}");
    let rid = "resp_sse1";
    let u = usage_of(rid);
    assert!(approx(u.f64("fee_cost"), 0.01, 1e-9), "fee {} != 0.01", u.f64("fee_cost"));
    assert!(approx(u.f64("cost"), 0.068 + 0.01, 1e-9), "cost {} != 0.078", u.f64("cost"));
    assert_eq!(u.i64("web_search_calls"), 1);
}

// --- 3. Abbruch mitten im Stream: gesehene Gebühren-Items trotzdem buchen ---------------------

#[tokio::test]
async fn oai_stream_abort_books_seen_fees() {
    let e = env().await;
    fake::set_output(json!([
        {"id": "ws_1", "type": "web_search_call", "status": "completed",
         "action": {"type": "search", "query": "x"}},
        msg_block("fertig")
    ]));
    // Stream nur teilweise lesen (erste Bytes), dann fallenlassen → Drop-Wächter bucht.
    let mut resp = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "stream": true, "tools": [{"type": "web_search"}]})).await;
    assert_eq!(resp.status(), 200);
    let _chunk = resp.chunk().await.expect("chunk");
    drop(resp);
    // Drop-Buchung läuft asynchron (spawn_blocking) – kurz polln.
    let mut found = None;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if let Some(u) = db::q1("SELECT * FROM usage WHERE api_format='responses>responses' AND user_id=? ORDER BY id DESC LIMIT 1",
            &[&e.uid]) {
            found = Some(u);
            break;
        }
    }
    let u = found.expect("Abbruch-Buchung fehlt");
    assert!(u.f64("fee_cost") >= 0.01 - 1e-9, "gesehene Gebühr fehlt nach Abbruch: {}", u.f64("fee_cost"));
    assert!(u.f64("cost") > 0.0, "Abbruch ohne Kostenzeile: {u:?}");
}

// --- 4. Code Interpreter: neue Container-Session, Wiederverwendung, Ablauf --------------------

fn ci_item(cid: &str) -> Value {
    json!({"id": "ci_1", "type": "code_interpreter_call", "status": "completed",
        "container_id": cid, "code": "print(1)", "outputs": []})
}

#[tokio::test]
async fn oai_container_session_and_reuse() {
    let e = env().await;
    let (uid, key, _) = fresh_user(&e, "ci");
    let _ = uid;
    fake::set_output(json!([ci_item("cntr_aaa"), msg_block("ok")]));
    let r = e.post_k("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "auto", "memory_limit": "4g"}}]}), &key).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    // 4 GB → $0,12 pro 20-min-Session (Preis-Seite, belegt).
    assert!(approx(u.f64("fee_cost"), 0.12, 1e-9), "fee {} != 0.12", u.f64("fee_cost"));
    assert_eq!(u.i64("container_sessions"), 1);

    // Gleiche Container-ID kurz danach → keine neue Gebühr.
    let r2 = e.post_k("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "auto", "memory_limit": "4g"}}]}), &key).await;
    assert_eq!(r2.status(), 200);
    let d2: Value = r2.json().await.unwrap();
    let u2 = usage_of(d2["id"].as_str().unwrap());
    assert!(approx(u2.f64("fee_cost"), 0.0, 1e-9), "Wiederverwendung darf nicht doppelt zählen: {}", u2.f64("fee_cost"));

    // Neue Container-ID → neue Session, erneut $0,12.
    fake::set_output(json!([ci_item("cntr_bbb"), msg_block("ok")]));
    let r3 = e.post_k("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "code_interpreter", "container": {"type": "auto", "memory_limit": "4g"}}]}), &key).await;
    assert_eq!(r3.status(), 200);
    let d3: Value = r3.json().await.unwrap();
    let u3 = usage_of(d3["id"].as_str().unwrap());
    assert!(approx(u3.f64("fee_cost"), 0.12, 1e-9), "neue Session fee {} != 0.12", u3.f64("fee_cost"));
}

#[tokio::test]
async fn oai_container_expired_rebilled() {
    let e = env().await;
    let (_uid, key, _) = fresh_user(&e, "ciexp");
    fake::set_output(json!([ci_item("cntr_exp"), msg_block("ok")]));
    let tool = json!({"type": "code_interpreter", "container": {"type": "auto", "memory_limit": "1g"}});
    let r = e.post_k("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x", "tools": [tool.clone()]}), &key).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    assert!(approx(u.f64("fee_cost"), 0.03, 1e-9), "1g fee {} != 0.03", u.f64("fee_cost"));
    // Ablauf simulieren: last_seen weit in die Vergangenheit schieben (20 min laut Doku).
    db::ex("UPDATE fee_containers SET last_seen=? WHERE container_id='cntr_exp'", &[&(llmrouter::core::now_ts() - 3600.0)]);
    let r2 = e.post_k("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x", "tools": [tool]}), &key).await;
    assert_eq!(r2.status(), 200);
    let d2: Value = r2.json().await.unwrap();
    let u2 = usage_of(d2["id"].as_str().unwrap());
    assert!(approx(u2.f64("fee_cost"), 0.03, 1e-9), "nach Ablauf erneut: {}", u2.f64("fee_cost"));
}

// --- 5. Hosted Shell (Container) ---------------------------------------------------------------

#[tokio::test]
async fn oai_hosted_shell_billed() {
    let e = env().await;
    let (_uid, key, _) = fresh_user(&e, "shell");
    fake::set_output(json!([
        {"id": "sh_1", "type": "shell_call", "status": "completed", "call_id": "call_1",
         "environment": {"type": "container_auto"}, "action": {"commands": ["ls"]}},
        msg_block("ok")]));
    let r = e.post_k("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "shell", "environment": {"type": "container_auto"}}]}), &key).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    // Standard 1 GB → $0,03 (Container-Session, Preis-Seite belegt).
    assert!(approx(u.f64("fee_cost"), 0.03, 1e-9), "shell fee {} != 0.03", u.f64("fee_cost"));
    assert_eq!(u.i64("container_sessions"), 1);
}

// --- 6. image_generation: Bild-Tokens zu Bildraten (usage-Bilddetails) ---------------------------

#[tokio::test]
async fn oai_image_generation_billed() {
    let e = env().await;
    fake::set_usage(json!({"input_tokens": 1000, "output_tokens": 800, "total_tokens": 1800,
        "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0,
            "image_tokens": 200, "text_tokens": 800},
        "output_tokens_details": {"image_tokens": 800, "text_tokens": 0}}));
    fake::set_output(json!([
        {"id": "ig_1", "type": "image_generation_call", "status": "completed",
         "model": "gpt-image-2.5-sunburst", "size": "1024x1024", "quality": "medium", "result": "abc"},
        msg_block("ok")]));
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "image_generation", "model": "gpt-image-2.5-sunburst"}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    // Hauptmodell: 800 Text-in × $8 + 200 Bild-in × $8 (Bild-in-Tarif gpt-image-2.5-sunburst
    // $8/1M, Preis-Seite) = 1000×8/1e6 = 0,008. Bild-out: 800 × $30/1e6 = 0,024.
    // Text-out 0. Gesamt = 0,032. Fee-Anteil = Bildout-Überschuss über Textrate:
    // 800 × (30-40)/1e6 wäre negativ → Fee = Bildkosten 0,024 (Tokens bleiben Hauptmodell).
    assert!(u.f64("cost") >= 0.032 - 1e-9, "cost {} < 0.032", u.f64("cost"));
    assert!(u.f64("fee_cost") >= 0.024 - 1e-9, "fee {} < Bildkosten-Anteil", u.f64("fee_cost"));
    assert_eq!(u.i64("image_calls"), 1);
}

// --- 7. Remote-MCP: nur Tokens (keine Zusatzgebühr, Guide belegt) --------------------------------

#[tokio::test]
async fn oai_mcp_tokens_only() {
    let e = env().await;
    fake::set_output(json!([
        {"id": "mcp_1", "type": "mcp_call", "name": "suche", "server_label": "srv", "arguments": "{}"},
        msg_block("ok")]));
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "mcp", "server_label": "srv", "server_url": "https://mcp.example.org/sse",
                   "authorization": "geheim"}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    assert!(approx(u.f64("fee_cost"), 0.0, 1e-9), "MCP darf keine Gebühr haben: {}", u.f64("fee_cost"));
    assert!(approx(u.f64("cost"), 0.068, 1e-9), "MCP nur Tokens: cost {} != 0.068", u.f64("cost"));
    // authorization darf nicht ins Usage-Log
    let s = format!("{:?}", u);
    assert!(!s.contains("geheim"), "MCP-Token im Log: {s}");
}

// --- 8. Background: Gebühren erst bei terminal buchen (2× Suche) ---------------------------------

#[tokio::test]
async fn oai_background_fees_booked_terminal() {
    let e = env().await;
    fake::set_output(json!([
        {"id": "ws_1", "type": "web_search_call", "status": "completed", "action": {"type": "search", "query": "a"}},
        {"id": "ws_2", "type": "web_search_call", "status": "completed", "action": {"type": "search", "query": "b"}},
        msg_block("ok")]));
    fake::set_bg_status("completed");
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "background": true, "tools": [{"type": "web_search"}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let rid = d["id"].as_str().unwrap().to_string();
    let u = usage_of(&rid);
    assert!(approx(u.f64("fee_cost"), 0.02, 1e-9), "bg fee {} != 0.02", u.f64("fee_cost"));
    assert_eq!(u.i64("web_search_calls"), 2);
    assert!(approx(u.f64("cost"), 0.068 + 0.02, 1e-9), "bg cost {} != 0.088", u.f64("cost"));
}

// --- 9. Nicht belegte Tools bleiben 400 (file_search ohne Vector Stores, computer) ---------------

#[tokio::test]
async fn oai_unbilled_tools_stay_400() {
    let e = env().await;
    for (tool, name) in [
        (json!({"type": "file_search", "vector_store_ids": ["vs_1"]}), "file_search"),
        (json!({"type": "computer_use_preview", "display_width": 800, "display_height": 600}), "computer"),
        (json!({"type": "tool_search"}), "tool_search"),
    ] {
        let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
            "tools": [tool]})).await;
        assert_eq!(r.status(), 400, "{name} muss 400 bleiben");
        let txt = r.text().await.unwrap_or_default();
        assert!(!txt.is_empty(), "{name}: Fehlermeldung leer");
    }
    // Nicht-native Route (hx): web_search darf nicht still entfallen → 400 mit Feldname.
    let r = e.post("/v1/responses", &json!({"model": "hx/fees-model", "input": "x",
        "tools": [{"type": "web_search"}]})).await;
    let st = r.status();
    let txt = r.text().await.unwrap_or_default();
    assert_eq!(st, 400, "hx web_search muss 400 sein: {txt}");
    assert!(txt.contains("web_search"), "Meldung muss web_search nennen: {txt}");
}

// --- 10. Reservierung kennt die Gebühr (Limits nicht überrennbar) --------------------------------

#[tokio::test]
async fn oai_fee_reserve_counts() {
    let e = env().await;
    let (uid, key, kid) = fresh_user(&e, "resv");
    // Key-Limit knapp unter der Gebührenschätzung: zwei parallele web_search-Requests
    // dürfen das Limit nicht gemeinsam überrollen.
    db::ex("UPDATE api_keys SET limit_cost=? WHERE id=?", &[&0.005f64, &kid]);
    let body = json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "web_search"}], "max_tool_calls": 5});
    let a = e.post_k("/v1/responses", &body, &key).await;
    assert_eq!(a.status(), 200, "erster Request startet wie bisher");
    let _ = a.text().await;
    let inflight = core::limits::INFLIGHT.lock().get(&uid).map(|c| c.cost).unwrap_or(0.0);
    let _ = inflight; // erste Reservierung ist nach dem Request wieder frei; Prüfung unten direkt:
    // Direkt: Schätzung eines web_search-Requests muss diemax. Gebühr (5 × $0,01) enthalten.
    let route_row = db::q1("SELECT r.*, r.id route_id FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug='openai/gpt-6.3-astra' LIMIT 1", &[]).unwrap();
    let route = core::Route::from_row(&route_row);
    let (cost, _toks) = core::limits::est_request(&body, Some(&route));
    assert!(cost > 0.068, "Schätzung ohne Gebühr: {cost}");
    assert!(cost >= 0.068 + 0.05 - 1e-9, "Schätzung muss max_tool_calls×Gebühr enthalten: {cost}");
}

// --- Nachprüfung Orchestrator: Abbruch-/Fallback-Pfade nie zu niedrig -------------------------------

/// Stream-Abbruch ohne Final: Container-Größe kommt aus dem Request (64 GB → 1,92 $), nicht pauschal 1 GB;
/// Bild ohne Final-usage wird konservativ gebucht.
#[test]
fn oai_stream_abort_uses_request_sizes_and_image_fallback() {
    use llmrouter::core::fees::{OAI_IMAGE_FALLBACK_TOKENS, OAI_IMAGE_OUT_PER_MTOK, StreamFees, oai_fee_params};
    let req = json!({"model": "gpt-6.3-astra", "tools": [
        {"type": "code_interpreter", "container": {"type": "auto", "memory_limit": "64g"}},
        {"type": "image_generation"}]});
    let (ws, ci, sh) = oai_fee_params(&req);
    assert!((ci - 64.0).abs() < 1e-9 && (sh - 1.0).abs() < 1e-9, "Größen aus dem Request: ci={ci} sh={sh}");
    let mut sf = StreamFees::default();
    let now = core::now_ts();
    sf.on_item(&json!({"id": "ci_x", "type": "code_interpreter_call", "status": "in_progress",
        "container_id": "cntr_abort_64g_unique"}), ws, ci, sh, now);
    sf.on_item(&json!({"id": "ig_x", "type": "image_generation_call", "status": "in_progress"}), ws, ci, sh, now);
    let img = OAI_IMAGE_FALLBACK_TOKENS * OAI_IMAGE_OUT_PER_MTOK / 1e6;
    // Abbruch: Final ohne Output → Stream-Summe bleibt
    let out = sf.finish(&json!({"output": []}), Some(&req), now);
    assert!(out.total >= 1.92 + img - 1e-9, "Abbruch bucht 64-GB-Container + Bild-Fallback: {}", out.total);
}

/// Bild-Tool ohne `image_tokens` in der Final-usage: nie 0 $ fürs Bild.
#[tokio::test]
async fn oai_image_without_usage_tokens_fallback() {
    use llmrouter::core::fees::{OAI_IMAGE_FALLBACK_TOKENS, OAI_IMAGE_OUT_PER_MTOK};
    let e = env().await;
    fake::set_usage(json!({"input_tokens": 1000, "output_tokens": 50, "total_tokens": 1050}));
    fake::set_output(json!([
        {"id": "ig_2", "type": "image_generation_call", "status": "completed", "result": "abc"},
        msg_block("ok")]));
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-6.3-astra", "input": "x",
        "tools": [{"type": "image_generation", "model": "gpt-image-2.5-sunburst"}]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let d: Value = r.json().await.unwrap();
    let u = usage_of(d["id"].as_str().unwrap());
    let img = OAI_IMAGE_FALLBACK_TOKENS * OAI_IMAGE_OUT_PER_MTOK / 1e6;
    assert!(u.f64("fee_cost") >= img - 1e-9, "Bild ohne usage-Tokens: fee {} < {img}", u.f64("fee_cost"));
}
