//! OpenRouter-Parität im Kern (tests/test_app.py: test_openrouter_parity_core): models-Fallback, middle-out,
//! max_price/require_parameters/data_collection, Presets, Auto-Router, Antwort-Cache, Websuche, TPM pro Key.
use axum::{Router, routing::post};
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix::*;

static OR_SEEN: Mutex<Vec<Value>> = Mutex::new(Vec::new());

async fn or_chat(axum::Json(b): axum::Json<Value>) -> axum::Json<Value> {
    OR_SEEN.lock().push(b.clone());
    let usage = json!({"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120, "cost": 0.5, "is_byok": false,
        "cost_details": {"upstream_inference_cost": null}});
    axum::Json(json!({"id": "gen-1", "provider": "Wafer", "model": b["model"], "choices": [{"index": 0,
        "message": {"role": "assistant", "content": "Moin von Wafer"}, "finish_reason": "stop"}], "usage": usage}))
}

fn mk(slug: &str, aa: Option<f64>, sp: Option<&str>) -> i64 {
    db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
    let author = slug.split('/').next().unwrap_or("x").to_string();
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,aa_intel,supported_params) VALUES(?,?,?,1,?,?,?)",
        &[&slug, &slug, &author, &now(), &aa, &sp],
    )
}

fn prov(name: &str, base: &str, ty: &str, dc: Option<&str>) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,enabled,created_at,data_collection) VALUES(?,?,?,?,1,?,?)",
        &[&name, &name.to_uppercase(), &ty, &base, &now(), &dc],
    )
}

fn rt(mid: i64, pid: i64, pin: f64, pout: f64, up: &str, ctx: i64) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,context_length) VALUES(?,?,?,?,?,1,?)",
        &[&mid, &pid, &up, &pin, &pout, &ctx],
    )
}

async fn chat(app: &TestApp, key: &str, body: Value) -> (u16, Value, String, reqwest::header::HeaderMap) {
    let r = post_json(app, "/v1/chat/completions", key, &body).await;
    let st = r.status().as_u16();
    let h = r.headers().clone();
    let t = r.text().await.unwrap_or_default();
    (st, serde_json::from_str(&t).unwrap_or(Value::Null), t, h)
}

#[tokio::test]
async fn test_openrouter_parity_core() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let orup = FakeUpstream::spawn(Router::new().route("/or/api/v1/chat/completions", post(or_chat))).await;
    llmrouter::autorouter::clear_cache();
    db::ex("DELETE FROM presets", &[]);
    let (uid, kid, key) = user_key("parity@example.org");
    let _ = (uid, kid);
    let base = &sc.up.base;
    let pgood = prov("parok", &format!("{base}/oa/v1"), "openai", Some("deny"));
    let pdown = prov("pardown", &format!("{base}/down/v1"), "openai", None);
    let (m_a, m_b) = (mk("par/a", None, None), mk("par/b", None, None));
    rt(m_a, pdown, 0.1, 0.1, "gpt-x", 100000);
    rt(m_b, pgood, 1.0, 1.0, "gpt-x", 100000);
    let msg = json!([{"role": "user", "content": "hi"}]);
    // 1) models-Fallback: par/a nur über einen ausgefallenen Provider → par/b
    let (st, j, t, _) = chat(&app, &key, json!({"model": "par/a", "models": ["par/b"], "messages": msg})).await;
    assert!(st == 200 && j["model"] == "par/b", "{t}");
    let row = db::q1("SELECT * FROM usage WHERE model='par/b' ORDER BY id DESC LIMIT 1", &[]).expect("usage");
    assert!(row.str("route_why") == "fallback" && row.str("route_note").contains("Modell-Fallback: par/a → par/b"), "{row:?}");
    assert_eq!(chat(&app, &key, json!({"models": ["par/b"], "messages": msg})).await.0, 200); // nur models
    // 2) provider.max_price / data_collection=deny / require_parameters
    let m_c = mk("par/c", None, Some("temperature,max_tokens"));
    rt(m_c, pgood, 5.0, 5.0, "gpt-x", 100000);
    let (st, _, t, _) = chat(&app, &key, json!({"model": "par/c", "messages": msg, "provider": {"max_price": {"prompt": 1}}})).await;
    assert!(st == 404 && t.contains("provider-Vorgaben"), "{st} {t}");
    assert_eq!(chat(&app, &key, json!({"model": "par/c", "messages": msg, "provider": {"max_price": {"prompt": 10, "completion": 10}}})).await.0, 200);
    assert_eq!(chat(&app, &key, json!({"model": "par/c", "messages": msg, "provider": {"data_collection": "deny"}})).await.0, 200);
    assert_eq!(chat(&app, &key, json!({"model": "par/a", "messages": msg, "provider": {"data_collection": "deny"}})).await.0, 404);
    let tools = json!([{"type": "function", "function": {"name": "x", "parameters": {"type": "object"}}}]);
    let (st, _, t, _) = chat(&app, &key, json!({"model": "par/c", "messages": msg, "tools": tools, "provider": {"require_parameters": true}})).await;
    assert!(st == 404 && t.contains("require_parameters"), "{st} {t}");
    assert_eq!(chat(&app, &key, json!({"model": "par/c", "messages": msg, "provider": {"sort": {"by": "throughput", "partition": "none"}}})).await.0, 200);
    // 3) middle-out: Verlauf passt nicht in 3000 Tokens Kontext → Mitte fällt weg, Anfang + Ende bleiben, Tool-Paare intakt
    let m_d = mk("par/d", None, None);
    rt(m_d, pgood, 1.0, 1.0, "gpt-x", 3000);
    let mut hist = vec![json!({"role": "system", "content": "SYS"}), json!({"role": "user", "content": "ERSTE FRAGE"})];
    for i in 0..40 {
        hist.push(json!({"role": "assistant", "content": null, "tool_calls": [{"id": format!("c{i}"), "type": "function", "function": {"name": "f", "arguments": "{}"}}]}));
        hist.push(json!({"role": "tool", "tool_call_id": format!("c{i}"), "content": "x".repeat(1200)}));
    }
    hist.push(json!({"role": "user", "content": "LETZTE FRAGE"}));
    let (st, _, t, _) = chat(&app, &key, json!({"model": "par/d", "messages": hist, "transforms": []})).await;
    assert!(st == 400 && t.contains("context_length_exceeded"), "{st} {t}"); // middle-out aus: klare 400
    SEEN.lock().clear();
    let (st, _, t, _) = chat(&app, &key, json!({"model": "par/d", "messages": hist})).await; // ≤ 8k Kontext: automatisch an
    assert_eq!(st, 200, "{t}");
    let sent = last_seen().body["messages"].as_array().cloned().unwrap_or_default();
    assert!(sent[0]["content"] == "SYS" && sent[1]["content"] == "ERSTE FRAGE" && sent[sent.len() - 1]["content"] == "LETZTE FRAGE");
    assert!(sent.len() < hist.len());
    let ids_call: std::collections::BTreeSet<String> =
        sent.iter().flat_map(|m| m["tool_calls"].as_array().cloned().unwrap_or_default()).filter_map(|tc| tc["id"].as_str().map(String::from)).collect();
    let ids_res: std::collections::BTreeSet<String> =
        sent.iter().filter(|m| m["role"] == "tool").filter_map(|m| m["tool_call_id"].as_str().map(String::from)).collect();
    assert_eq!(ids_call, ids_res); // kein Tool-Ergebnis ohne Aufruf
    let note = db::q1("SELECT route_note FROM usage WHERE model='par/d' ORDER BY id DESC LIMIT 1", &[]).expect("usage");
    assert!(note.str("route_note").contains("middle-out"));
    presets_autorouter_cache(&app, &key, &msg, pgood, m_b, m_c).await;
    web_and_tpm(&app, &key, &msg, &orup, pgood, kid).await;
    db::ex("UPDATE routes SET enabled=0 WHERE model_id IN (SELECT id FROM models WHERE slug LIKE 'par/%' OR slug LIKE 'auto/%')", &[]);
}

fn now() -> f64 {
    core::now_ts()
}

async fn presets_autorouter_cache(app: &TestApp, key: &str, msg: &Value, pgood: i64, _m_b: i64, _m_c: i64) {
    // 4) Presets
    let admin_cookie_user = "preset-user@example.org";
    let uid = db::q1("SELECT user_id FROM api_keys WHERE key_hash=?", &[&llmrouter::security::hash_key(key)]).expect("key").i64("user_id");
    let _ = admin_cookie_user;
    db::ex("UPDATE users SET pw_hash=? WHERE id=?", &[&llmrouter::security::hash_password(crate::common::PW), &uid]);
    let em = db::q1("SELECT email FROM users WHERE id=?", &[&uid]).expect("user").str("email").to_string();
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", em.as_str()), ("password", crate::common::PW)]).send().await.expect("login");
    assert_eq!(r.status().as_u16(), 303);
    let html = c.get(app.url("/settings/presets")).send().await.expect("get").text().await.unwrap_or_default();
    let tok = TestApp::csrf_of(&html).unwrap_or_default();
    let r = c
        .post(app.url("/settings/presets"))
        .form(&[("csrf", tok.as_str()), ("slug", "kurz"), ("name", "Kurz"), ("model", "par/b"), ("models", "par/c"), ("sort", "price"),
            ("params", "{\"temperature\": 0.1}"), ("system", "Antworte kurz.")])
        .send()
        .await
        .expect("post");
    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(r.status().as_u16() == 303 && loc.contains("gespeichert") || loc.contains("gespeichert"), "{} {loc}", r.status());
    SEEN.lock().clear();
    let (st, j, t, _) = chat(app, key, json!({"model": "@preset/kurz", "messages": msg})).await;
    assert!(st == 200 && j["model"] == "par/b", "{t}");
    let up = last_seen().body;
    assert!(up["messages"][0] == json!({"role": "system", "content": "Antworte kurz."}) && up["temperature"] == json!(0.1), "{up}");
    let (st, j, t, _) = chat(app, key, json!({"model": "par/c@preset/kurz", "messages": msg, "temperature": 0.9})).await;
    assert!(st == 200 && j["model"] == "par/c" && last_seen().body["temperature"] == json!(0.9), "{t}");
    assert_eq!(chat(app, key, json!({"model": "par/b", "preset": "kurz", "messages": msg})).await.0, 200);
    let (st, _, t, _) = chat(app, key, json!({"model": "@preset/gibtsnicht", "messages": msg})).await;
    assert!(st == 404 && t.contains("Preset"), "{st} {t}");
    assert!(c.get(app.url("/settings/presets")).send().await.expect("get").text().await.unwrap_or_default().contains("@preset/kurz"));
    // 5) Auto-Router: kurze Frage → günstigstes Modell mit AA ≥ 30; schwere Frage → bestes der Top-5
    let (m_e, m_f, m_g) = (mk("auto/cheap", Some(35.0), None), mk("auto/strong", Some(70.0), None), mk("auto/weak", Some(10.0), None));
    rt(m_e, pgood, 0.2, 0.4, "gpt-x", 100000);
    rt(m_f, pgood, 3.0, 15.0, "gpt-x", 100000);
    rt(m_g, pgood, 0.01, 0.01, "gpt-x", 100000);
    llmrouter::autorouter::clear_cache();
    let plug = json!([{"id": "auto-router", "allowed_models": ["auto/*"]}]);
    let q = json!([{"role": "user", "content": "Wie spät ist es in Tokio?"}]);
    let (st, j, t, _) = chat(app, key, json!({"model": "router/auto", "messages": q, "plugins": plug})).await;
    assert!(st == 200 && j["model"] == "auto/cheap", "{t}");
    let n = db::q1("SELECT route_note FROM usage WHERE model='auto/cheap' ORDER BY id DESC LIMIT 1", &[]).expect("usage");
    assert!(n.str("route_note").contains("Auto-Router: Stufe leicht"), "{n:?}");
    let hard = "Beweise das Theorem und optimiere den Algorithmus Schritt für Schritt:\n```python\ndef f(x):\n    return x\n```";
    let (st, j, t, _) = chat(app, key, json!({"model": "openrouter/auto", "messages": [{"role": "user", "content": hard}], "plugins": plug})).await;
    assert!(st == 200 && (j["model"] == "auto/strong" || j["model"] == "auto/cheap"), "{t}");
    let n = db::q1("SELECT route_note FROM usage WHERE model LIKE 'auto/%' ORDER BY id DESC LIMIT 1", &[]).expect("usage");
    assert!(n.str("route_note").contains("Stufe schwer"), "{n:?}");
    // 6) Antwort-Cache: 1. MISS, 2. HIT (0 $, Provider Cache), auch als Stream; ohne Opt-in kein Cache
    let q = json!({"model": "par/b", "messages": [{"role": "user", "content": "cache mich"}]});
    let cache_hdr = |k: &str| {
        let mut r = app.client.post(app.url("/v1/chat/completions")).header("Authorization", format!("Bearer {k}")).header("X-LLMRouter-Cache", "true");
        r = r.json(&q);
        r
    };
    let r1 = cache_hdr(key).send().await.expect("r1");
    assert!(r1.status() == 200 && r1.headers().get("x-llmrouter-cache").and_then(|v| v.to_str().ok()) == Some("MISS"));
    let j1: Value = r1.json().await.unwrap_or(Value::Null);
    let r2 = cache_hdr(key).send().await.expect("r2");
    assert_eq!(r2.headers().get("x-llmrouter-cache").and_then(|v| v.to_str().ok()), Some("HIT"));
    let j2: Value = r2.json().await.unwrap_or(Value::Null);
    assert!(j2["choices"][0]["message"]["content"] == j1["choices"][0]["message"]["content"]);
    assert!(j2["id"] != j1["id"] && j2["usage"]["cost"].as_f64() == Some(0.0), "{j2}");
    let hrow = db::q1("SELECT * FROM usage WHERE provider='Cache' ORDER BY id DESC LIMIT 1", &[]).expect("cache-usage");
    assert!(hrow.f64("cost") == 0.0 && hrow.str("route_why") == "rcache");
    let mut qs = q.clone();
    qs["stream"] = json!(true);
    qs["cache"] = json!(true);
    let (st, _, t, h) = chat(app, key, qs).await;
    assert!(st == 200 && h.get("x-llmrouter-cache").and_then(|v| v.to_str().ok()) == Some("HIT") && t.contains("data: [DONE]") && t.contains("ok-oa"), "{t}");
    let (_, _, _, h) = chat(app, key, q.clone()).await;
    assert!(h.get("x-llmrouter-cache").is_none());
    let (st, _, t, h) = chat(app, key, json!({"model": "par/b", "messages": [{"role": "user", "content": "neu im stream"}], "stream": true, "cache": {"ttl": 60}})).await;
    assert!(st == 200 && h.get("x-llmrouter-cache").and_then(|v| v.to_str().ok()) == Some("MISS") && t.contains("ok-oa") && t.contains("[DONE]"), "{t}");
}

async fn web_and_tpm(app: &TestApp, key: &str, msg: &Value, orup: &FakeUpstream, pgood: i64, _kid: i64) {
    // 7) Websuche: nur über OpenRouter-Anbieter, Plugin geht mit
    let (st, _, t, _) = chat(app, key, json!({"model": "par/b:online", "messages": msg})).await;
    assert!(st == 400 && t.contains("Websuche"), "{st} {t}");
    db::ex("DELETE FROM providers WHERE name='orweb'", &[]);
    let por = db::ex(
        "INSERT INTO providers(name,label,type,base_url,enabled,created_at,fee_pct) VALUES('orweb','OR Web','openrouter',?,1,?,5.5)",
        &[&format!("{}/or/api/v1", orup.base), &now()],
    );
    let m_w = mk("par/web", None, None);
    rt(m_w, por, 1.0, 1.0, "par/web@wafer/us", 100000);
    rt(m_w, pgood, 0.1, 0.1, "gpt-x", 100000);
    OR_SEEN.lock().clear();
    let (st, _, t, _) = chat(app, key, json!({"model": "par/web:online", "messages": msg})).await;
    assert_eq!(st, 200, "{t}");
    assert_eq!(OR_SEEN.lock().last().map(|b| b["plugins"].clone()), Some(json!([{"id": "web"}])));
    let (st, _, t, _) = chat(app, key, json!({"model": "par/web", "messages": msg, "plugins": [{"id": "web", "max_results": 3}]})).await;
    assert_eq!(st, 200, "{t}");
    assert_eq!(OR_SEEN.lock().last().map(|b| b["plugins"].clone()), Some(json!([{"id": "web", "max_results": 3}])));
    // 8) TPM pro Key
    let kid = db::q1("SELECT id FROM api_keys WHERE key_hash=?", &[&llmrouter::security::hash_key(key)]).expect("key").i64("id");
    db::ex("UPDATE api_keys SET tpm=100 WHERE id=?", &[&kid]);
    core::reset_caches();
    llmrouter::core::key::key_tokens_minute(-1); // Cache-Eintrag anlegen; echte Keys werden unten frisch gelesen
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await; // TPM-Cache (2 s) ablaufen lassen (Python: _TPM.clear())
    let (st, _, t, _) = chat(app, key, json!({"model": "par/b", "messages": msg})).await;
    assert!(st == 429 && t.contains("Tokens/Minute"), "{st} {t}");
    db::ex("UPDATE api_keys SET tpm=NULL WHERE id=?", &[&kid]);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
}
