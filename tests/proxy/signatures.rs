//! Thinking-Signaturen über Tool-Loops, Kiro-Provider (Ende zu Ende), Bedrock-Routen im Proxy, Tiers/Responses-Weg,
//! Audio-Ablehnung, Hooks (Management-Key, Team-Budget).
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::thoughts;
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;
use crate::formats::paid_user;

fn with(mut b: Value, k: &str, v: Value) -> Value {
    b[k] = v;
    b
}

fn first_assistant(seen: &Seen) -> Value {
    seen.body["messages"].as_array().unwrap().iter().find(|m| m["role"] == "assistant").cloned().unwrap()
}

#[tokio::test]
async fn test_thinking_signatures_survive_tool_loops() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    thoughts::clear();
    let (uid, _k, key) = paid_user("thinker@example.org", true);
    let tools = json!([{"type": "function", "function": {"name": "wetter", "parameters": {"type": "object", "properties": {"ort": {"type": "string"}}}}}]);
    let base = json!({"model": "anthropic/claude-sonnet-4.5", "tools": tools, "reasoning": {"effort": "high"}});
    // 1) nicht-streamend: Antwort trägt die Signatur
    let r = post_json(&app, "/api/v1/chat/completions", &key, &with(base.clone(), "messages", json!([{"role": "user", "content": "THINKTOOL Wetter Ulm?"}]))).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    let msg = j["choices"][0]["message"].clone();
    assert_eq!(msg["tool_calls"][0]["id"], "toolu_t1");
    assert_eq!(msg["reasoning_details"][0]["signature"], "sig-abc");
    assert_eq!(msg["reasoning_details"][0]["format"], "anthropic-claude-v1");
    // 2) Client wirft reasoning_details weg → der Router setzt den Denkblock wieder ein
    let mut follow = json!([{"role": "user", "content": "THINKTOOL Wetter Ulm?"},
        {"role": "assistant", "content": null, "tool_calls": msg["tool_calls"]},
        {"role": "tool", "tool_call_id": "toolu_t1", "content": "12 Grad"}]);
    SEEN.lock().clear();
    let r = post_json(&app, "/api/v1/chat/completions", &key, &with(base.clone(), "messages", follow.clone())).await;
    assert_eq!(r.status(), 200);
    let am = first_assistant(&last_seen());
    assert_eq!(am["content"][0], json!({"type": "thinking", "thinking": "Ich brauche das Wetter.", "signature": "sig-abc"}));
    assert_eq!(am["content"][1]["type"], "tool_use");
    // 3) Client schickt reasoning_details selbst zurück → genau die werden genommen
    thoughts::clear();
    follow[1]["reasoning_details"] = msg["reasoning_details"].clone();
    SEEN.lock().clear();
    let r = post_json(&app, "/api/v1/chat/completions", &key, &with(base.clone(), "messages", follow.clone())).await;
    assert_eq!(r.status(), 200);
    assert_eq!(first_assistant(&last_seen())["content"][0]["signature"], "sig-abc");
    // 4) Streaming: reasoning_details mit Signatur am Blockende, danach Wiederherstellung über das Gedächtnis
    let b = with(with(base.clone(), "stream", json!(true)), "messages", json!([{"role": "user", "content": "THINKTOOL Stream"}]));
    let txt = post_json(&app, "/api/v1/chat/completions", &key, &b).await.text().await.unwrap();
    let dets: Vec<Value> = read_sse(&txt)
        .iter()
        .filter(|e| e.get("choices").is_some_and(|c| c.as_array().is_some_and(|a| !a.is_empty())))
        .filter_map(|e| e["choices"][0]["delta"].get("reasoning_details").cloned())
        .filter(|d| d.as_array().is_some_and(|a| !a.is_empty()))
        .collect();
    assert!(!dets.is_empty());
    assert_eq!(dets[0][0]["signature"], "sig-stream");
    assert_eq!(dets[0][0]["text"], "Ich brauche das Wetter.");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    SEEN.lock().clear();
    let b = with(
        base.clone(),
        "messages",
        json!([{"role": "user", "content": "THINKTOOL Stream"},
            {"role": "assistant", "content": null, "tool_calls": [{"id": "toolu_s1", "type": "function", "function": {"name": "wetter", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "toolu_s1", "content": "13 Grad"}]),
    );
    let r = post_json(&app, "/api/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(first_assistant(&last_seen())["content"][0]["signature"], "sig-stream");
    // 5) Gedächtnis ist pro Nutzer getrennt
    assert!(thoughts::recall(Some(uid), "toolu_s1").is_some() && thoughts::recall(Some(uid + 999), "toolu_s1").is_none());
    // 6) Denken aus → nichts einsetzen
    let mut p = json!({"thinking": {"type": "disabled"}, "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_s1", "name": "w", "input": {}}]}]});
    assert_eq!(thoughts::inject_an(&mut p, Some(uid)), 0);
    assert_eq!(p["messages"][0]["content"][0]["type"], "tool_use");
    thoughts::clear();
}

#[tokio::test]
async fn test_audio_rejected_e2e() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("audio@example.org", true);
    let body = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": [{"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}]}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    assert_eq!(r.status(), 400);
    let j: Value = r.json().await.unwrap();
    assert!(j["error"]["message"].as_str().unwrap().contains("Audio"));
}

#[tokio::test]
async fn test_kiro_provider_private_end_to_end() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let admin = db::q1("SELECT id FROM users WHERE role='admin' LIMIT 1", &[]).map(|u| u.i64("id")).unwrap_or_else(|| {
        db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES('kiro-admin@example.org',?,'admin',1,1,?)",
            &[&llmrouter::security::hash_password("geheim1234"), &now()],
        )
    });
    let (_k, kid, key) = (0, 0, {
        let raw = llmrouter::security::new_api_key();
        db::ex(
            "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
            &[&admin, &"kiro", &&raw[raw.len() - 4..], &llmrouter::security::hash_key(&raw), &now()],
        );
        raw
    });
    let _ = kid;
    // privater Kiro-Provider (Besitzer = Admin), Modelle ohne Preis (Kiro rechnet in Credits)
    let pid = provider("kiro", "kiro", &format!("{}/kiro", sc.up.base), "ksk_test");
    db::ex("UPDATE providers SET owner_user_id=?, batch_api='off' WHERE id=?", &[&admin, &pid]);
    let m1 = model("kiro/claude-opus-5.5", "Kiro: claude-opus-5.5", "kiro");
    db::ex("UPDATE models SET input_modalities='text,image' WHERE id=?", &[&m1]);
    let m2 = model("kiro/qwen3-coder-next", "Kiro: qwen3-coder-next", "kiro");
    db::ex("DELETE FROM routes WHERE model_id IN (?,?)", &[&m1, &m2]);
    let r1 = route(m1, pid, "claude-opus-5.5", 0.0, 0.0);
    db::ex("UPDATE routes SET context_length=200000, max_output=64000 WHERE id=?", &[&r1]);
    let r2 = route(m2, pid, "qwen3-coder-next", 0.0, 0.0);
    db::ex("UPDATE routes SET context_length=200000 WHERE id=?", &[&r2]);
    let adm = db::q1("SELECT * FROM users WHERE id=?", &[&admin]).unwrap();
    assert_eq!(core::routing::routes_for(m1, None, Some(&adm)).len(), 1);
    assert!(core::routing::routes_for(m1, None, None).is_empty()); // privat: ohne Besitzer unsichtbar

    // OpenAI-Format, ohne Stream
    let b = json!({"model": "kiro/claude-opus-5.5", "reasoning": {"effort": "max"}, "messages": [{"role": "system", "content": "sys"}, {"role": "user", "content": "hallo"}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["choices"][0]["message"]["content"], "Moin aus Kiro");
    assert_eq!(j["choices"][0]["message"]["reasoning"], "kurz nachdenken");
    assert!(j["usage"]["prompt_tokens"] == 40 && j["usage"]["completion_tokens"] == 12 && j["usage"]["cost"] == 0.0, "{}", j["usage"]);
    let sent = KIRO_SEEN.lock().last().cloned().unwrap();
    assert_eq!(sent.headers["authorization"], "Bearer ksk_test");
    assert_eq!(sent.body["additionalModelRequestFields"]["output_config"]["effort"], "max");
    let u = db::q1("SELECT * FROM usage WHERE provider='kiro' ORDER BY id DESC LIMIT 1", &[]).unwrap();
    assert!(u.i64("status") == 200 && u.f64("cost") == 0.0 && u.i64("prompt_tokens") == 40);

    // Anthropic-Format mit Stream
    let b = json!({"model": "kiro/claude-opus-5.5", "max_tokens": 100, "stream": true, "messages": [{"role": "user", "content": "hallo"}]});
    let txt = post_json(&app, "/v1/messages", &key, &b).await.text().await.unwrap();
    assert!(txt.contains("Moin ") && txt.contains("aus Kiro") && txt.contains("message_stop"), "{txt}");

    // OpenAI-Stream mit Tool-Call
    let tools = json!([{"type": "function", "function": {"name": "wetter", "description": "Wetter", "parameters": {"type": "object", "properties": {"ort": {"type": "string"}}}}}]);
    let b = json!({"model": "kiro/qwen3-coder-next", "stream": true, "tools": tools, "messages": [{"role": "user", "content": "nutze tool"}]});
    let evs = read_sse(&post_json(&app, "/v1/chat/completions", &key, &b).await.text().await.unwrap());
    let calls: Vec<Value> = evs
        .iter()
        .filter_map(|e| e["choices"].as_array().cloned())
        .flatten()
        .flat_map(|ch| ch["delta"]["tool_calls"].as_array().cloned().unwrap_or_default())
        .collect();
    assert_eq!(calls[0]["function"]["name"], "wetter");
    let args: String = calls.iter().filter_map(|x| x["function"]["arguments"].as_str()).collect();
    assert_eq!(args, "{\"ort\":\"Bonn\"}");
    assert!(evs.iter().filter_map(|e| e["choices"].as_array().cloned()).flatten().any(|ch| ch["finish_reason"] == "tool_calls"));

    // Fehler-Event → 502, nicht 200
    let b = json!({"model": "kiro/qwen3-coder-next", "messages": [{"role": "user", "content": "FEHLER"}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 502);
    assert!(r.text().await.unwrap().contains("ThrottlingException"));

    // Bild an ein Nicht-Claude-Kiro-Modell → keine Route (statt das Bild still zu verwerfen)
    let img = json!({"model": "kiro/qwen3-coder-next", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}}]}]});
    assert_eq!(post_json(&app, "/v1/chat/completions", &key, &img).await.status(), 503);

    // /v1/models zeigt die Reasoning-Stufen
    let mods: Value = app.client.get(app.url("/v1/models")).header("Authorization", format!("Bearer {key}")).send().await.unwrap().json().await.unwrap();
    let m = mods["data"].as_array().unwrap().iter().find(|x| x["id"] == "kiro/claude-opus-5.5").unwrap().clone();
    assert_eq!(m["reasoning"]["supported_efforts"][0], "max");

    // Öffentlich: nie unter Credits × $0.04
    db::ex("UPDATE providers SET owner_user_id=NULL WHERE id=?", &[&pid]);
    db::ex("UPDATE routes SET price_in=0.0001, price_out=0.0001 WHERE provider_id=?", &[&pid]);
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "kiro/claude-opus-5.5", "messages": [{"role": "user", "content": "hallo"}]})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert!((j["usage"]["cost"].as_f64().unwrap() - 1.25 * llmrouter::kiro::CREDIT_USD).abs() < 1e-9, "{}", j["usage"]);
    assert!(j["usage"].get("kiro_credits").is_none());
    db::ex("DELETE FROM routes WHERE provider_id=?", &[&pid]);
    db::ex("DELETE FROM providers WHERE id=?", &[&pid]);
}

#[tokio::test]
async fn test_ext_hooks_in_proxy() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (uid, _k, _key) = paid_user("hooks@example.org", true);
    // Management-Keys: nur Key-Verwaltung, keine Modell-Requests
    let raw = llmrouter::security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, is_mgmt) VALUES(?,?,?,?,1,?,1)",
        &[&uid, &"mgmt", &&raw[raw.len() - 4..], &llmrouter::security::hash_key(&raw), &now()],
    );
    let b = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}]});
    let r = post_json(&app, "/v1/chat/completions", &raw, &b).await;
    assert_eq!(r.status(), 403);
    assert_eq!(r.json::<Value>().await.unwrap()["error"]["type"], "management_key");
    // Team-Budget
    db::ex("INSERT OR IGNORE INTO teams(name, slug, monthly_cost_limit, created_by, created_at) VALUES('T','t-hook',0.000001,?,?)", &[&uid, &now()]);
    let tid = db::q1("SELECT id FROM teams WHERE slug='t-hook'", &[]).unwrap().i64("id");
    db::ex("INSERT OR IGNORE INTO team_members(team_id, user_id, role, added_at) VALUES(?,?,'owner',?)", &[&tid, &uid, &now()]);
    let raw2 = llmrouter::security::new_api_key();
    let k2 = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, team_id) VALUES(?,?,?,?,1,?,?)",
        &[&uid, &"team", &&raw2[raw2.len() - 4..], &llmrouter::security::hash_key(&raw2), &now(), &tid],
    );
    let mut kw = db::Row::new();
    for (k, v) in [("user_id", json!(uid)), ("key_id", json!(k2)), ("model", json!("hook/m")), ("provider", json!("x")), ("status", json!(200)), ("cost", json!(1.0)), ("prompt_tokens", json!(1)), ("completion_tokens", json!(1))] {
        kw.insert(k.into(), v);
    }
    core::record_usage(kw);
    db::ex("UPDATE usage SET team_id=? WHERE key_id=?", &[&tid, &k2]);
    let r = post_json(&app, "/v1/chat/completions", &raw2, &b).await;
    assert_eq!(r.status(), 429);
    assert!(r.text().await.unwrap().contains("Team-Budget"));
}

/// Chat → OpenAI-Modell, das es nur über /responses gibt (404-Hinweis → Route lernt `upstream_api='responses'`).
#[tokio::test]
async fn test_chat_falls_back_to_responses_for_pro_models() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (_u, _k, key) = paid_user("pro@example.org", true);
    let mid = model("openai/gpt-x-pro", "GPT-X Pro", "openai");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    let rid = route(mid, sc.oa, "gpt-x-pro", 30.0, 180.0);
    llmrouter::proxy::upstream::RESP_ONLY.lock().clear();
    let b = json!({"model": "openai/gpt-x-pro", "messages": [{"role": "user", "content": "Hi"}], "max_tokens": 50});
    let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    assert_eq!(d["choices"][0]["message"]["content"], "ok-resp");
    assert_eq!(d["choices"][0]["message"]["reasoning"], "denke");
    let seen = RESP_SEEN.lock().last().cloned().unwrap();
    assert_eq!(seen.body["input"][0]["content"], "Hi");
    assert_eq!(seen.body["max_output_tokens"], 50);
    assert_eq!(db::q1("SELECT upstream_api FROM routes WHERE id=?", &[&rid]).unwrap().str("upstream_api"), "responses");
    let u = db::q1("SELECT * FROM usage WHERE model='openai/gpt-x-pro' AND status=200 ORDER BY id DESC LIMIT 1", &[]).unwrap();
    assert!(u.i64("prompt_tokens") == 1000 && (u.f64("cost") - (1000.0 * 30.0 + 500.0 * 180.0) / 1e6).abs() < 0.01);
    assert_eq!(u.str("api_format"), "openai>responses");
    // Stream über Responses
    let bs = json!({"model": "openai/gpt-x-pro", "stream": true, "messages": [{"role": "user", "content": "Hi"}]});
    let txt = post_json(&app, "/v1/chat/completions", &key, &bs).await.text().await.unwrap();
    assert!(txt.replace(' ', "").contains("\"content\":\"ok\"") && txt.contains("[DONE]"), "{txt}");
    // Anthropic-Client gegen Responses-only-Modell
    let bm = json!({"model": "openai/gpt-x-pro", "max_tokens": 50, "messages": [{"role": "user", "content": "Hi"}]});
    let r = post_an(&app, "/v1/messages", &key, &bm).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["content"].as_array().unwrap().last().unwrap()["text"], "ok-resp");
    db::ex("DELETE FROM routes WHERE id=?", &[&rid]);
}

/// OpenCode/Claude Code: block_binding nur mit adaptivem Denken und nur dort, wo der Beta-Header ankommt.
#[tokio::test]
async fn test_opencode_config_and_block_binding() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let (_u, _k, key) = paid_user("oc@example.org", true);
    let caps = json!({"enabled": false, "adaptive": true, "disabled": true, "efforts": ["low", "medium", "high", "max"]}).to_string();
    db::ex("UPDATE routes SET reasoning_caps=? WHERE provider_id=? AND upstream_model LIKE 'claude-sonnet%'", &[&caps, &sc.an]);
    let bb = json!({"prefix_mismatch_behavior": "drop_block"});
    let msg = json!({"model": "anthropic/claude-sonnet-4.5", "max_tokens": 50, "messages": [{"role": "user", "content": "hi"}]});
    let send = |thinking: Value| {
        let (app, key, msg) = (&app, key.clone(), msg.clone());
        async move {
            let mut b = msg;
            b["thinking"] = thinking;
            app.client
                .post(app.url("/api/v1/messages"))
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .header("anthropic-beta", "interleaved-thinking-2025-05-14,thinking-binding-controls-2026-08-01,structured-outputs-2025-11-13")
                .json(&b)
                .send()
                .await
                .unwrap()
        }
    };
    SEEN.lock().clear();
    let r = send(json!({"type": "adaptive", "block_binding": bb})).await;
    assert_eq!(r.status(), 200);
    let up = last_seen();
    assert_eq!(up.headers["anthropic-beta"], "interleaved-thinking-2025-05-14,thinking-binding-controls-2026-08-01");
    assert_eq!(up.body["thinking"], json!({"type": "adaptive", "block_binding": bb}));
    // Denken aus + block_binding wäre bei Anthropic 400 → Feld fliegt raus
    let r = send(json!({"type": "disabled", "block_binding": bb})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(last_seen().body["thinking"], json!({"type": "disabled"}));
    // alter Client: enabled+budget → adaptive, block_binding bleibt erhalten
    let r = send(json!({"type": "enabled", "budget_tokens": 2048, "block_binding": bb})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(last_seen().body["thinking"], json!({"type": "adaptive", "block_binding": bb}));
    db::ex("UPDATE routes SET reasoning_caps=NULL WHERE provider_id=?", &[&sc.an]);
}
