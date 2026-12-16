//! Regressionstests der Abschluss-Review-Befunde K4/M5/H4/H5/M1/M2/M3/M7/E10 (fix-st).
//! Reine Einheiten ohne Netz: Meter-Akkumulation, Gebühren-Arithmetik, Schätzungen.
//! Jeder Test ist gegen die Basis rot (Gebühr fehlt / zu niedrig / überschrieben).
#![allow(dead_code)]
use llmrouter::core::fees::{
    AN_CODE_EXEC_PER_HOUR, OAI_WEB_SEARCH_PER_CALL, OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL, StreamFees,
    fees_from_an_usage, fees_from_oai_response, is_reasoning_model, iteration_fees, oai_fee_params,
};
use llmrouter::db;
use llmrouter::translate::stream::{AnToAnStream, Ctx, Meter, StreamConv};
use serde_json::{Value, json};

fn feed_an(m: &mut Meter, ev: &Value) {
    let mut conv = AnToAnStream::new("claude-opus-5-5", "gen-test");
    let mut rec = llmrouter::thoughts::Recorder::new(None);
    let mut live = |_n: i64| {};
    let data = serde_json::to_string(ev).unwrap();
    let mut ctx = Ctx { meter: m, live: &mut live, rec: &mut rec, now: 100.0 };
    conv.push(None, &data, &mut ctx);
}

fn an_usage_with(stu: &Value, extra: &Value) -> Value {
    let mut u = json!({"input_tokens": 1000, "output_tokens": 10,
        "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}});
    if let Some(o) = u.as_object_mut() {
        o.insert("server_tool_use".into(), stu.clone());
        if let Value::Object(e) = extra {
            o.extend(e.clone());
        }
    }
    u
}

// --- K4: gefüllte message_start-Usage darf kein leeres {} im message_delta überschreiben --------

#[test]
fn meter_empty_usage_never_overwrites_filled() {
    crate::common::init_env();
    let mut m = Meter::new(100.0);
    let good = an_usage_with(&json!({"web_search_requests": 3, "code_execution_requests": 1}), &json!({}));
    feed_an(&mut m, &json!({"type": "message_start", "message": {"id": "x", "usage": good}}));
    // message_delta ohne usage-Feld (leeres {} wie im Code-Pfad) darf die Gebühren nicht löschen.
    feed_an(&mut m, &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}}));
    let f = fees_from_an_usage(m.usage.as_ref(), false);
    assert_eq!(f.web_search_calls, 3, "3 Web-Suchen müssen nach leerem Delta stehen bleiben");
    assert!(f.total >= 0.03 - 1e-9, "Gebühr {} < 0.03", f.total);
}

#[test]
fn meter_server_tool_max_and_iterations_accumulate() {
    crate::common::init_env();
    let mut m = Meter::new(100.0);
    let it1 = json!([{"type": "compaction", "input_tokens": 100, "output_tokens": 10}]);
    let it2 = json!([{"type": "advisor_message", "model": "claude-opus-5-5", "input_tokens": 50, "output_tokens": 5}]);
    feed_an(&mut m, &json!({"type": "message_start", "message": {"id": "x",
        "usage": an_usage_with(&json!({"web_search_requests": 1}), &json!({"iterations": it1}))}}));
    feed_an(&mut m, &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
        "usage": an_usage_with(&json!({"web_search_requests": 3}), &json!({"iterations": it2}))}));
    let u = m.usage.clone().expect("Usage");
    let stu = &u["server_tool_use"];
    assert_eq!(fees_from_an_usage(m.usage.as_ref(), true).web_search_calls, 3, "Maximum der Suchen");
    let _ = stu;
    let iters = u["iterations"].as_array().expect("iterations akkumuliert");
    assert_eq!(iters.len(), 2, "Iterationen beider Events müssen stehen bleiben");
}

// --- K4: Abbruch nach server_tool_use-Blöcken – Blöcke als Untergrenze buchen -------------------

#[test]
fn meter_server_tool_blocks_count_as_floor() {
    crate::common::init_env();
    let mut m = Meter::new(100.0);
    // Nur message_start (ohne server_tool_use) + zwei Web-Such-Blöcke, dann Abbruch ohne Delta.
    feed_an(&mut m, &json!({"type": "message_start", "message": {"id": "x",
        "usage": an_usage_with(&json!({}), &json!({}))}}));
    for _ in 0..2 {
        feed_an(&mut m, &json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "server_tool_use", "id": "srvtoolu_x", "name": "web_search"}}));
    }
    let f = fees_from_an_usage(m.usage.as_ref(), true);
    assert_eq!(f.web_search_calls, 2, "geschehene server_tool_use-Blöcke sind die Untergrenze");
    assert!(f.total >= 0.02 - 1e-9, "Abbruch-Gebühr {} < 0.02", f.total);
}

// --- M5: leere message_start-Usage setzt got_usage NICHT ----------------------------------------

#[test]
fn meter_empty_message_start_is_not_usage() {
    crate::common::init_env();
    let mut m = Meter::new(100.0);
    feed_an(&mut m, &json!({"type": "message_start", "message": {"id": "x", "content": []}}));
    assert!(!m.got_usage, "ohne Input-Zähler darf got_usage nicht gesetzt sein (Schätzung greift)");
}

// --- H4: Code-Execution-Gebühr folgt der gemessenen Dauer ---------------------------------------

#[test]
fn code_execution_fee_uses_duration() {
    crate::common::init_env();
    let usage = an_usage_with(&json!({"code_execution_requests": 1}), &json!({}));
    let f60 = fees_from_an_usage_dur(Some(&usage), false, Some(3600.0));
    assert!(f60.total >= 0.05 - 1e-9, "60 min Code-Execution: {} < 0.05 $", f60.total);
    let fmin = fees_from_an_usage_dur(Some(&usage), false, Some(60.0));
    let want_min = AN_CODE_EXEC_PER_HOUR * 5.0 / 60.0;
    assert!((fmin.total - want_min).abs() < 1e-9, "5-min-Minimum bleibt: {} != {want_min}", fmin.total);
    assert!(f60.total > fmin.total, "längere Dauer muss mehr kosten");
}

fn fees_from_an_usage_dur(u: Option<&Value>, free: bool, dur_s: Option<f64>) -> llmrouter::core::fees::Fees {
    // Aufruf über den (zu bauenden) Dauer-Zweig; vor dem Fix: Basis ohne Dauerparameter.
    llmrouter::core::fees::fees_from_an_usage_d(u, free, dur_s)
}

// --- H5: Advisor/Iterations ohne Modell – nie Executor-Rate, immer teuerste bekannte ------------

#[test]
fn iteration_without_model_never_executor_rate() {
    crate::common::init_env();
    // Executor Sonnet ($3/$15); teuerste bekannte Rate des Anbieters $5/$25 (Opus).
    let usage = json!({"iterations": [
        {"type": "advisor_message", "input_tokens": 100_000, "output_tokens": 10_000},
        {"type": "zukunftstyp", "input_tokens": 100_000, "output_tokens": 10_000}]});
    let rates = |model: &str| -> (f64, f64, f64, f64) {
        if model == "claude-opus-5-5" || model.is_empty() { (5.0, 25.0, 0.5, 6.25) } else { (3.0, 15.0, 0.3, 3.75) }
    };
    let it = iteration_fees(Some(&usage), &rates, "claude-sonnet-5.5", None).expect("Iterationen");
    // Advisor ohne Modell: teuerste Rate 100k×5 + 10k×25 = 0,75 — nicht 0,45 (Executor).
    assert!(it.advisor_cost >= 0.75 - 1e-9, "Advisor ohne Modell: {} < 0.75", it.advisor_cost);
    // Unbekannter Typ: ebenso teuerste Rate, nie Executor.
    assert!(it.compaction_cost >= 0.75 - 1e-9, "unbekannter Typ: {} < 0.75", it.compaction_cost);
}

// --- M3: Preview-Default $25; $10 nur belegte Reasoning-Familien; StreamFees::finish mit Satz ----

#[test]
fn web_search_preview_default_is_25() {
    crate::common::init_env();
    for unknown in ["gpt-6.3-astra", "irgendein-neues-modell", "gpt-5-mini"] {
        let body = json!({"model": unknown, "tools": [{"type": "web_search_preview"}]});
        let (ws, _, _) = oai_fee_params(&body);
        assert!((ws - OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL).abs() < 1e-12,
            "{unknown}: Preview-Satz {ws} statt 25 $/1k");
    }
    // Belegte Reasoning-Familien bleiben bei $10.
    for rea in ["o3-mini", "o4-mini", "gpt-5", "gpt-5.2", "codex-mini-latest"] {
        let body = json!({"model": rea, "tools": [{"type": "web_search_preview"}]});
        let (ws, _, _) = oai_fee_params(&body);
        assert!((ws - OAI_WEB_SEARCH_PER_CALL).abs() < 1e-12, "{rea}: Reasoning-Satz {ws} statt 10 $/1k");
        assert!(is_reasoning_model(rea), "{rea} muss als Reasoning gelten");
    }
}

#[test]
fn stream_fees_finish_uses_preview_rate() {
    crate::common::init_env();
    // Stream sah 3 Suchen, Final nur 1 → Differenz 2 zum tatsächlichen Preview-Satz (25 $/1k).
    let mut sf = StreamFees::default();
    let now = 1000.0;
    for i in 0..3 {
        sf.on_item(&json!({"id": format!("ws_{i}"), "type": "web_search_call"}),
            OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL, 1.0, 1.0, now);
    }
    let req = json!({"model": "gpt-6.3-astra", "tools": [{"type": "web_search_preview"}]});
    let fin = json!({"output": [{"id": "ws_0", "type": "web_search_call"}],
        "usage": {"input_tokens": 10, "output_tokens": 5}});
    let out = sf.finish(&fin, Some(&req), now);
    let want = 3.0 * OAI_WEB_SEARCH_PREVIEW_OTHER_PER_CALL;
    assert!(out.total >= want - 1e-9, "finish muss Preview-Satz nehmen: {} < {want}", out.total);
}

// --- M1: gb_for = Maximum je Typ; M2: eine Shell-Session je Konfig/Antwort -----------------------

#[test]
fn container_gb_is_maximum() {
    crate::common::init_env();
    let req = json!({"model": "gpt-x", "tools": [
        {"type": "code_interpreter", "container": {"type": "auto", "memory_limit": "1g"}},
        {"type": "code_interpreter", "container": {"type": "auto", "memory_limit": "64g"}}]});
    let resp = json!({"output": [
        {"id": "ci_1", "type": "code_interpreter_call", "container_id": "cntr_m1_a"},
        {"id": "ci_2", "type": "code_interpreter_call", "container_id": "cntr_m1_b"}],
        "usage": {"input_tokens": 10, "output_tokens": 5}});
    let f = fees_from_oai_response(&resp, Some(&req), 1000.0);
    assert!(f.total >= 2.0 * 1.92 - 1e-9, "beide Container zum Maximum (64 GB): {} < 3.84", f.total);
}

#[test]
fn shell_calls_count_one_session_per_answer() {
    crate::common::init_env();
    let req = json!({"model": "gpt-x", "tools": [
        {"type": "shell", "environment": {"type": "container_auto", "memory_limit": "4g"}}]});
    let mut items = Vec::new();
    for i in 0..5 {
        items.push(json!({"id": format!("sh_{i}"), "type": "shell_call",
            "environment": {"type": "container_auto"}}));
    }
    let resp = json!({"output": items, "usage": {"input_tokens": 10, "output_tokens": 5}});
    let f = fees_from_oai_response(&resp, Some(&req), 2000.0);
    assert_eq!(f.container_sessions, 1, "fünf shell_calls = eine Session");
    assert!((f.total - 0.12).abs() < 1e-9, "eine 4-GB-Session 0.12: {}", f.total);
}

// --- M7: Advisor/Compaction-Schätzung an Prompt-Größe + Zielmodell-Raten -------------------------

#[test]
fn estimate_fee_advisor_scales_with_prompt() {
    crate::common::init_env();
    let route = llmrouter::core::Route {
        ptype: "anthropic".into(), pname: "anthropic".into(),
        base_url: "https://api.anthropic.com/v1".into(),
        upstream_model: "claude-opus-5-5".into(), price_in: 5.0, price_out: 25.0,
        ..Default::default()
    };
    let big = "x".repeat(200_000 * 3);
    let body = json!({"model": "claude-opus-5-5",
        "messages": [{"role": "user", "content": big}],
        "tools": [{"type": "advisor_20260301", "name": "advisor", "model": "claude-opus-5-5"}],
        "context_management": {"edits": [{"type": "compact_20260112",
            "trigger": {"type": "input_tokens", "value": 150_000}}]}});
    let est = llmrouter::core::fees::estimate_fee(&body, Some(&route));
    // Größenordnung echter Iterationen: ≥ 1 $ bei 200k-Prompt (Pauscheln wären 0,05 + 0,10).
    assert!(est >= 1.0, "Advisor/Compaction-Schätzung {} zu klein (Pauscheln 0.15)", est);
}

// --- E10: billing_sync-Obergrenze inkl. Gebührenanteil ------------------------------------------

#[test]
fn billing_sync_cap_includes_fees() {
    crate::common::init_env();
    let now = llmrouter::core::now_ts();
    // Provider + Route + Nutzer direkt in der DB (wie tests/fees/env.rs, aber ohne HTTP).
    let base = "http://127.0.0.1:1/an/v1";
    let _ = db::ex("DELETE FROM providers WHERE name='rs-e10'", &[]);
    let enc = llmrouter::security::encrypt("sk-test");
    db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,?,?,?,1,?)",
        &[&"rs-e10", &"RS-E10", &"anthropic", &base, &enc, &now]);
    let prow = db::q1("SELECT * FROM providers WHERE name='rs-e10'", &[]).expect("Provider");
    let pid = prow.i64("id");
    let mid = match db::q1("SELECT id FROM models WHERE slug='rs/mod-e10'", &[]) {
        Some(m) => m.i64("id"),
        None => db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,?,?)",
            &[&"rs/mod-e10", &"mod-e10", &"rs", &1i64, &now]),
    };
    let _ = db::ex("DELETE FROM routes WHERE model_id=? AND provider_id=?", &[&mid, &pid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)",
        &[&mid, &pid, &"claude-opus-5-5", &5.0f64, &25.0f64]);
    let rid = db::q1("SELECT id FROM routes WHERE model_id=? AND provider_id=? LIMIT 1", &[&mid, &pid]).unwrap().i64("id");
    let pw = llmrouter::security::hash_password("geheim1234");
    let uid = match db::q1("SELECT id FROM users WHERE email='rs-e10@example.org'", &[]) {
        Some(u) => u.i64("id"),
        None => db::ex("INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&"rs-e10@example.org", &pw, &"user", &now]),
    };
    // Unsichere Zeile: Token-Cap 0 (pt/ct klein), aber fee_cost 2 $ → ohne Gebührenanteil
    // wäre die Obergrenze 0 und die Nachbuchung bliebe stecken.
    let t0 = now - 90000.0;
    let t1 = now - 1000.0;
    db::ex("DELETE FROM usage WHERE user_id=?", &[&uid]);
    let month = llmrouter::core::month_of(Some(t0));
    db::ex("INSERT INTO usage(ts,month,user_id,route_id,provider,model,prompt_tokens,completion_tokens,cost,status,cost_src,fee_cost) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        &[&t0, &month, &uid, &rid, &"rs-e10", &"rs/mod-e10", &1i64, &1i64, &0.0f64, &200i64, &"est", &2.0f64]);
    // Anbieter gemeldet 2.018 $ real: Token-Teil ~0.00003 + Gebühr 2 $. ours() muss die
    // Gebühr schon enthalten (cost inkl. Gebühren) → diff klein; cap muss ≥ diff sein,
    // sonst bliebe der Rest als „nicht erklärbar“ ungebucht.
    let r = llmrouter::billing_sync::settle(&prow, t0, t1, 2.018, "Testtag");
    let booked = r["booked"].as_f64().unwrap_or(0.0);
    assert!(booked >= 1.5, "Nachbuchung mit Gebührenanteil fehlt: booked={booked} r={r}");
    let _ = llmrouter::billing_sync::ceil8(1.0);
}

trait F64Or {
    fn f64_or(&self, k: &str, d: f64) -> f64;
}
impl F64Or for db::Row {
    fn f64_or(&self, k: &str, d: f64) -> f64 { self.opt_f64(k).unwrap_or(d) }
}
use llmrouter::db::RowExt as _;
