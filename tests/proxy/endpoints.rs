//! Endpunkte: /v1/models (+ Cache), /v1/embeddings/models, /v1/key, /v1/generation, /v1/messages/count_tokens, /v1,
//! Fehlerformate (OpenAI/Anthropic), Model-Fallback, Websuche/Hosted Tools.
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fix::*;
use crate::formats::paid_user;

async fn get_json(app: &TestApp, path: &str, key: Option<&str>) -> (u16, Value) {
    let mut rb = app.client.get(app.url(path));
    if let Some(k) = key {
        rb = rb.header("Authorization", format!("Bearer {k}"));
    }
    let r = rb.send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

fn ids(v: &Value) -> Vec<String> {
    v["data"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn test_models_api_pricing_and_desc() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (st, j) = get_json(&app, "/v1/models", None).await;
    assert_eq!(st, 200);
    let m = j["data"].as_array().unwrap().iter().find(|x| x["id"] == "anthropic/claude-sonnet-4.5").unwrap().clone();
    let p = &m["pricing"];
    for k in ["prompt", "completion", "input_cache_read", "input_cache_write"] {
        assert!(p.get(k).is_some(), "{k}");
    }
    let f = |k: &str| p[k].as_str().unwrap().parse::<f64>().unwrap();
    assert!(f("input_cache_read") <= f("prompt") && f("prompt") <= f("input_cache_write"));
    assert_eq!(p["prompt"], "0.000003");
    assert!(!j["data"].as_array().unwrap().iter().any(|x| x["description"].as_str().unwrap_or("").ends_with("...")));
    let provs: std::collections::HashSet<String> = m["providers"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert_eq!(provs, ["anthropic", "openai"].iter().map(|s| s.to_string()).collect());
    // Anthropic-Format
    let r = app.client.get(app.url("/v1/models")).header("anthropic-version", "2023-06-01").send().await.unwrap();
    let an: Value = r.json().await.unwrap();
    assert_eq!(an["data"][0]["type"], "model");
    assert_eq!(an["has_more"], false);
}

#[tokio::test]
async fn test_models_endpoint_only_chat_by_default() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at,output_modalities) VALUES('x/emb-only','Emb','x',1,?,'embeddings')", &[&now()]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'emb',0.1,0,1)", &[&mid, &sc.oa]);
    let (_, j) = get_json(&app, "/v1/models", None).await;
    let all = ids(&j);
    assert!(!all.contains(&"x/emb-only".to_string()) && !all.is_empty());
    let (_, e) = get_json(&app, "/api/v1/embeddings/models", None).await;
    assert!(ids(&e).contains(&"x/emb-only".to_string()));
    assert!(e["data"].as_array().unwrap().iter().all(|m| m["architecture"]["output_modalities"] == json!(["embeddings"])));
    assert!(ids(&get_json(&app, "/v1/models?output_modalities=embeddings", None).await.1).contains(&"x/emb-only".to_string()));
    assert!(ids(&get_json(&app, "/v1/models?output_modalities=all", None).await.1).contains(&"x/emb-only".to_string()));
    assert_eq!(get_json(&app, "/api/v1/embeddings/models", Some("sk-lr-falsch")).await.0, 401);
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("DELETE FROM models WHERE id=?", &[&mid]);
}

/// Modell-Liste kommt aus dem Cache und wird bei Änderungen an routes/models/providers sofort neu gebaut.
#[tokio::test]
async fn test_models_cache_invalidates_on_changes() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    let a = get_json(&app, "/v1/models", None).await.1;
    let b = get_json(&app, "/v1/models", None).await.1;
    assert_eq!(a, b);
    let mid = model("cache/new-model", "New", "cache");
    route(mid, sc.oa, "x", 1.0, 2.0);
    assert!(ids(&get_json(&app, "/v1/models", None).await.1).contains(&"cache/new-model".to_string()));
    db::ex("UPDATE routes SET price_in=7 WHERE model_id=?", &[&mid]);
    let m = get_json(&app, "/v1/models", None).await.1["data"].as_array().unwrap().iter().find(|m| m["id"] == "cache/new-model").unwrap().clone();
    assert_eq!(m["pricing"]["prompt"], "0.000007");
    db::ex("UPDATE providers SET enabled=0 WHERE id=?", &[&sc.oa]);
    assert!(!ids(&get_json(&app, "/v1/models", None).await.1).contains(&"cache/new-model".to_string()));
    db::ex("UPDATE providers SET enabled=1 WHERE id=?", &[&sc.oa]);
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
}

#[tokio::test]
async fn test_private_provider_only_for_owner() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (admin_id, _k, admin_key) = user_key("owner-priv@example.org");
    let (_o, _k2, other_key) = user_key("other-priv@example.org");
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,owner_user_id) VALUES('privx','Privat','openai','http://192.0.2.10:8765/v1','x',1,?,?)",
        &[&now(), &admin_id],
    );
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('privx/only-x','Only X','privx',1,?)", &[&now()]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'m',0,0,1)", &[&mid, &pid]);
    let admin = db::q1("SELECT * FROM users WHERE id=?", &[&admin_id]).unwrap();
    assert!(llmrouter::core::routing::routes_for(mid, None, None).is_empty());
    assert_eq!(llmrouter::core::routing::routes_for(mid, None, Some(&admin)).len(), 1);
    let want = "privx/only-x".to_string();
    assert!(ids(&get_json(&app, "/v1/models", Some(&admin_key)).await.1).contains(&want));
    assert!(!ids(&get_json(&app, "/v1/models", Some(&other_key)).await.1).contains(&want));
    assert!(!ids(&get_json(&app, "/v1/models", None).await.1).contains(&want));
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("DELETE FROM models WHERE id=?", &[&mid]);
    db::ex("DELETE FROM providers WHERE id=?", &[&pid]);
}

#[tokio::test]
async fn test_key_generation_and_root_endpoints() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("keyinfo@example.org", true);
    // /v1/key
    let (st, j) = get_json(&app, "/api/v1/key", Some(&key)).await;
    assert_eq!(st, 200);
    let d = &j["data"];
    assert!(d["access"] == true && d["is_free_tier"] == false && d["limit"].is_null() && d["limit_remaining"].is_null() && d["rate_limit"].is_null());
    assert!(d["month"].as_str().unwrap().len() == 7 && d["usage"].is_number());
    assert_eq!(get_json(&app, "/v1/key", None).await.0, 401);
    // /generation: Antwort liefert x-generation-id
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}]})).await;
    let gid = r.headers()["x-generation-id"].to_str().unwrap().to_string();
    assert!(gid.starts_with("gen-"));
    let (st, g) = get_json(&app, &format!("/v1/generation?id={gid}"), Some(&key)).await;
    assert_eq!(st, 200);
    assert!(g["data"]["id"] == gid.as_str() && g["data"]["model"] == "openai/gpt-x" && g["data"]["streamed"] == false);
    assert!(g["data"]["created_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(get_json(&app, "/v1/generation?id=gibtsnicht", Some(&key)).await.0, 404);
    assert_eq!(get_json(&app, "/v1/generation?id=x", None).await.0, 401);
    // fehlender id-Parameter → 422 wie FastAPI
    assert_eq!(get_json(&app, "/v1/generation", Some(&key)).await.0, 422);
    // Root
    let r = app.client.get(app.url("/api/v1")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/plain"));
    assert!(r.text().await.unwrap().starts_with("API – OpenAI: POST /v1/chat/completions"));
}

#[tokio::test]
async fn test_count_tokens_and_error_formats() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("count@example.org", true);
    let body = json!({"model": "anthropic/claude-sonnet-4.5", "messages": [{"role": "user", "content": "hallo welt"}]});
    // Anthropic-Provider im Fake kennt count_tokens nicht (404) → Schätzung
    let r = post_an(&app, "/v1/messages/count_tokens", &key, &body).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert!(j["input_tokens"].as_i64().unwrap() > 0);
    // kaputter Body → Anthropic-Fehlerformat
    let r = app.client.post(app.url("/v1/messages/count_tokens")).header("x-api-key", &key).header("content-type", "application/json").body("nope").send().await.unwrap();
    assert_eq!(r.status(), 400);
    let j: Value = r.json().await.unwrap();
    assert!(j["type"] == "error" && j["error"]["type"] == "invalid_request_error");
    // Fehlerformate: unbekanntes Modell (OpenAI) / ohne Modell / kaputtes JSON / ungültiger Key (Anthropic)
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "gibt/es-nicht", "messages": []})).await;
    assert_eq!(r.status(), 404);
    let j: Value = r.json().await.unwrap();
    assert!(j["error"]["type"] == "model_not_found" && j["error"]["code"] == 404 && j["error"]["message"].as_str().unwrap().contains("Unbekanntes Modell"));
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"messages": []})).await;
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<Value>().await.unwrap()["error"]["message"], "Feld 'model' fehlt");
    let r = app.client.post(app.url("/v1/chat/completions")).header("Authorization", format!("Bearer {key}")).body("{kaputt").send().await.unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<Value>().await.unwrap()["error"]["message"], "Body ist kein gültiges JSON");
    let r = post_an(&app, "/v1/messages", "sk-lr-falsch", &json!({"model": "x"})).await;
    assert_eq!(r.status(), 401);
    let j: Value = r.json().await.unwrap();
    assert!(j["type"] == "error" && j["error"]["type"] == "authentication_error" && j["error"]["message"] == "Ungültiger API-Key");
}

#[tokio::test]
async fn test_model_fallback_and_hosted_tools() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("fb@example.org", true);
    // `models`: erstes unbekannt (404 model_not_found) → nächstes Modell
    let b = json!({"model": "gibt/es-nicht", "models": ["openai/gpt-x"], "messages": [{"role": "user", "content": "hi"}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["model"], "openai/gpt-x");
    let u = last_usage();
    assert!(u.str("route_note").contains("Modell-Fallback: gibt/es-nicht → openai/gpt-x") && u.str("route_why") == "fallback");
    // Nur `models` angegeben → erstes wird `model`
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"models": ["openai/gpt-x"], "messages": [{"role": "user", "content": "hi"}]})).await;
    assert_eq!(r.status(), 200);
    // Hosted Tools werden entfernt (Header), erzwungen → 400
    let b = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "web_search_preview"}, {"type": "function", "function": {"name": "f", "parameters": {}}}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-llmrouter-dropped-tools"], "web_search_preview");
    assert_eq!(last_seen().body["tools"].as_array().unwrap().len(), 1);
    let b2 = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}], "tools": [{"type": "web_search_preview"}], "tool_choice": {"type": "web_search_preview"}});
    let r = post_json(&app, "/v1/chat/completions", &key, &b2).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("tool_choice erzwingt 'web_search_preview'"));
    // :batch-Variante → 400
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "openai/gpt-x:batch", "messages": []})).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("Batch-Variante"));
    // :online ohne OpenRouter-Anbieter → 400
    let r = post_json(&app, "/v1/chat/completions", &key, &json!({"model": "openai/gpt-x:online", "messages": [{"role": "user", "content": "hi"}]})).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("Websuche"));
    let _ = db::q1("SELECT 1", &[]).map(|r| r.i64("1"));
}

/// Antwort-Cache: exakter Treffer, `x-llmrouter-cache`-Header, Kosten 0.
#[tokio::test]
async fn test_response_cache_hit_and_miss() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_u, _k, key) = paid_user("rcache@example.org", true);
    db::ex("DELETE FROM response_cache", &[]);
    let b = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "cache me please"}]});
    let hit = |r: &reqwest::Response| r.headers().get("x-llmrouter-cache").map(|v| v.to_str().unwrap().to_string());
    let send = |b: Value| {
        let (app, key) = (&app, key.clone());
        async move {
            app.client
                .post(app.url("/v1/chat/completions"))
                .header("Authorization", format!("Bearer {key}"))
                .header("x-llmrouter-cache", "true")
                .json(&b)
                .send()
                .await
                .unwrap()
        }
    };
    let r1 = send(b.clone()).await;
    assert_eq!(hit(&r1).as_deref(), Some("MISS"));
    let j1: Value = r1.json().await.unwrap();
    let n = SEEN.lock().len();
    let r2 = send(b.clone()).await;
    assert_eq!(hit(&r2).as_deref(), Some("HIT"));
    let j2: Value = r2.json().await.unwrap();
    assert_eq!(j2["choices"][0]["message"]["content"], j1["choices"][0]["message"]["content"]);
    assert_eq!(j2["usage"]["cost"], 0.0);
    assert_eq!(SEEN.lock().len(), n); // kein zweiter Upstream-Request
    assert_ne!(j1["id"], j2["id"]); // frische ID
    let u = last_usage();
    assert!(u.str("provider") == "Cache" && u.str("route_why") == "rcache" && u.f64("cost") == 0.0);
    // Stream-Treffer
    let mut bs = b.clone();
    bs["stream"] = json!(true);
    let r3 = send(bs).await;
    assert_eq!(hit(&r3).as_deref(), Some("HIT"));
    let txt = r3.text().await.unwrap();
    assert!(txt.contains("ok-oa") && txt.contains("[DONE]"));
}

/// R4-6: Abgelaufener Key ist ueberall tot – auch bei /v1/key und /v1/generation.
#[tokio::test]
async fn test_key_endpoints_expired_key() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let _sc = scenario().await;
    let (_uid, kid, key) = paid_user("key-exp@example.org", true);
    db::ex("UPDATE api_keys SET expires_at=? WHERE id=?", &[&(now() - 10.0), &kid]);
    let (st, _) = get_json(&app, "/v1/key", Some(&key)).await;
    assert_eq!(st, 401);
    let (st, _) = get_json(&app, "/v1/generation?id=gen_x", Some(&key)).await;
    assert_eq!(st, 401);
}
