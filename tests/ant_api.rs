//! Aktuelle Claude-API sauber durchreichen: Allowlists, Client-/Server-Tools, MCP-Connector,
//! Compaction-Abrechnung, Bedrock-Betas, Thinking-Regeln. Nur Fake-Upstreams auf 127.0.0.1.
#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use llmrouter::core::Route;
use llmrouter::db::{self, RowExt};
use llmrouter::proxy::fields::{AN_BETAS, AN_FIELDS, clean_an, client_betas};
use llmrouter::proxy::tools::drop_hosted_tools;
use llmrouter::proxy::upstream::build_upstream;
use llmrouter::{security, translate as tr};
use parking_lot::Mutex;
use serde_json::{Value, json};

mod common;

use common::{FakeUpstream, TestApp};

static SEEN: Mutex<Vec<(HashMap<String, String>, Value)>> = Mutex::new(Vec::new());
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn hdrs(h: &HeaderMap) -> HashMap<String, String> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect()
}

async fn an_msgs(h: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    SEEN.lock().push((hdrs(&h), body.clone()));
    let stream = body.get("stream").is_some_and(|v| v.as_bool() == Some(true));
    if stream {
        let ev = |d: Value| format!("event: {}\ndata: {}\n\n", d["type"].as_str().unwrap_or(""), d);
        let out = vec![
            ev(json!({"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "model": body["model"], "content": [], "usage": {"input_tokens": 20, "output_tokens": 1}}})),
            ev(json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})),
            ev(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}})),
            ev(json!({"type": "content_block_stop", "index": 0})),
            ev(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 10}})),
            ev(json!({"type": "message_stop"})),
        ];
        let s = async_stream::stream! {
            for c in out { yield Ok::<Bytes, Infallible>(Bytes::from(c)); }
        };
        return Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default();
    }
    (StatusCode::OK, axum::Json(json!({"id": "m", "type": "message", "role": "assistant", "model": body["model"],
        "content": [{"type": "text", "text": "ok-an"}], "stop_reason": "end_turn",
        "usage": {"input_tokens": 100, "output_tokens": 50}})))
        .into_response()
}

async fn setup() -> (FakeUpstream, Route, String) {
    common::init_env();
    let up = FakeUpstream::spawn(Router::new().route("/an/v1/messages", post(an_msgs))).await;
    // Provider + Route + Modell für einen Anthropic-nativen Fake-Upstream
    let key = "***";
    let pid = insert_provider("anthropic-anttest", "anthropic", &format!("{}/an/v1", up.base), key);
    let mid = insert_model("anttest/claude-opus-5-5");
    let rt = insert_route(mid, pid, "anthropic.claude-opus-5-5");
    let route = Route {
        route_id: rt,
        model_id: mid,
        provider_id: pid,
        ptype: "anthropic".into(),
        pname: "anthropic-anttest".into(),
        base_url: format!("{}/an/v1", up.base),
        upstream_model: "anthropic.claude-opus-5-5".into(),
        max_output: Some(32000),
        ..Route::default()
    };
    let (_uid, _kid, raw) = insert_user_key("anttest@example.org");
    (up, route, raw)
}

fn insert_provider(name: &str, ty: &str, base: &str, key: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
        &[&name, &name.to_uppercase(), &ty, &base, &security::encrypt(key), &llmrouter::core::now_ts()],
    )
}

fn insert_model(slug: &str) -> i64 {
    db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)",
        &[&slug, &slug, &"anthropic", &llmrouter::core::now_ts()],
    )
}

fn insert_route(mid: i64, pid: i64, up_model: &str) -> i64 {
    db::ex("DELETE FROM routes WHERE model_id=? AND provider_id=?", &[&mid, &pid]);
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,max_output) VALUES(?,?,?,?,?,1,32000)",
        &[&mid, &pid, &up_model, &5.0f64, &25.0f64],
    )
}

fn insert_user_key(email: &str) -> (i64, i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &llmrouter::core::now_ts()],
        ),
    };
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &llmrouter::core::now_ts()],
    );
    (uid, kid, raw)
}

async fn post_msgs(app: &TestApp, key: &str, body: &Value, beta: Option<&str>) -> reqwest::Response {
    let mut b = app.client.post(app.url("/v1/messages")).header("x-api-key", key).header("anthropic-version", "2023-06-01");
    if let Some(beta) = beta {
        b = b.header("anthropic-beta", beta);
    }
    b.json(body).send().await.expect("POST")
}

fn tool_types(body: &Value) -> Vec<String> {
    body["tools"].as_array().map(|a| a.iter().filter_map(|t| t["type"].as_str().map(String::from)).collect()).unwrap_or_default()
}

fn seen_last() -> (HashMap<String, String>, Value) {
    SEEN.lock().last().cloned().expect("kein Upstream-Request")
}

// --- 1. Allowlists: Betas, Felder, top-level cache_control -------------------------------------------

#[test]
fn ant_allowlists_current() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    for b in ["compact-2026-01-12", "compact-2026-09-04", "mcp-client-2025-11-20", "advisor-tool-2026-03-01", "computer-use-2025-11-24", "output-300k-2026-03-24"] {
        assert!(AN_BETAS.contains(&b), "Beta {b} fehlt in AN_BETAS");
    }
    for b in ["mcp-client-2025-04-04", "context-1m-2025-08-07", "teuer-xyz-2099-01-01"] {
        assert!(!AN_BETAS.contains(&b), "Beta {b} darf nicht erlaubt sein");
    }
    for f in ["cache_control", "compaction", "mcp_servers"] {
        assert!(AN_FIELDS.contains(&f), "Feld {f} fehlt in AN_FIELDS");
    }
    assert!(AN_FIELDS.contains(&"inference_geo"), "inference_geo-Feld erlaubt (Gate: Route/Faktor in build_upstream)");
    assert!(!AN_FIELDS.contains(&"container"), "container (Gebühren) bleibt draußen");
}

#[test]
fn ant_clean_an_top_fields() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    let body = json!({"model": "x", "messages": [], "cache_control": {"type": "ephemeral"},
        "compaction": {"type": "summarize"}, "inference_geo": "us", "container": {"skills": []},
        "mcp_servers": [{"type": "url", "url": "https://mcp.example.org/sse", "name": "s", "authorization_token": "geheim-token-123"}]});
    let p = clean_an(&body);
    assert_eq!(p["cache_control"], json!({"type": "ephemeral"}));
    assert_eq!(p["compaction"], json!({"type": "summarize"}));
    assert!(p["mcp_servers"].as_array().is_some_and(|a| !a.is_empty()));
    assert_eq!(p["inference_geo"], json!("us"), "inference_geo us muss in clean_an bleiben (Faktor-Gate in build_upstream)");
    assert!(p.get("container").is_none());
    // authorization_token muss im Upstream-Body stehen (sonst geht MCP-OAuth nicht),
    // darf aber nie in Logs landen (geprüft in ant_mcp_connector_passes_and_token_not_logged).
    assert_eq!(p["mcp_servers"][0]["authorization_token"], json!("geheim-token-123"));
}

#[tokio::test]
async fn ant_native_client_tools_pass() {
    let _g = SERIAL.lock().await;
    let (_up, _route, key) = setup().await;
    let app = TestApp::spawn().await;
    SEEN.lock().clear();
    let body = json!({"model": "anttest/claude-opus-5-5", "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [
            {"type": "bash_20250124", "name": "bash"},
            {"type": "text_editor_20250728", "name": "str_replace_based_edit_tool"},
            {"type": "computer_toolset_20260801"},
            {"type": "browser_toolset_20260801"},
            {"type": "memory_20250818", "name": "memory"},
            {"type": "custom_tool_x", "name": "eigenes"}
        ],
        "cache_control": {"type": "ephemeral"}});
    let r = post_msgs(&app, &key, &body, None).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let (_h, up) = seen_last();
    let types = tool_types(&up);
    for want in ["bash_20250124", "text_editor_20250728", "computer_toolset_20260801", "browser_toolset_20260801", "memory_20250818", "custom_tool_x"] {
        assert!(types.iter().any(|t| t == want), "Client-Tool {want} fehlt beim Upstream: {types:?}");
    }
    assert_eq!(up["cache_control"], json!({"type": "ephemeral"}), "Top-Level cache_control muss ankommen");
}

#[tokio::test]
async fn ant_mcp_connector_passes_and_token_not_logged() {
    let _g = SERIAL.lock().await;
    let (_up, _route, key) = setup().await;
    let app = TestApp::spawn().await;
    SEEN.lock().clear();
    let body = json!({"model": "anttest/claude-opus-5-5", "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}],
        "mcp_servers": [{"type": "url", "url": "https://mcp.example.org/sse", "name": "srv", "authorization_token": "geheim-token-xyz"}],
        "tools": [{"type": "mcp_toolset", "mcp_server_name": "srv"}]});
    let r = post_msgs(&app, &key, &body, Some("mcp-client-2025-11-20")).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let (h, up) = seen_last();
    assert!(up["mcp_servers"].as_array().is_some_and(|a| !a.is_empty()), "mcp_servers muss ankommen");
    assert!(tool_types(&up).iter().any(|t| t == "mcp_toolset"), "mcp_toolset muss ankommen");
    assert!(h.get("anthropic-beta").map(|b| b.contains("mcp-client-2025-11-20")).unwrap_or(false), "Beta muss im Header stehen: {h:?}");
    // authorization_token darf nie in Usage-/Audit-Logzeilen landen
    let logs = db::q("SELECT * FROM usage ORDER BY id DESC LIMIT 3", &[]);
    for row in &logs {
        let s = format!("{:?}", row);
        assert!(!s.contains("geheim-token-xyz"), "Token im Log: {s}");
    }
}

#[tokio::test]
async fn ant_new_betas_reach_upstream() {
    let _g = SERIAL.lock().await;
    let (_up, _route, key) = setup().await;
    let app = TestApp::spawn().await;
    SEEN.lock().clear();
    let body = json!({"model": "anttest/claude-opus-5-5", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]});
    let r = post_msgs(&app, &key, &body, Some("compact-2026-01-12,compact-2026-09-04,mcp-client-2025-11-20,computer-use-2025-11-24,output-300k-2026-03-24,advisor-tool-2026-03-01,teuer-xyz")).await;
    assert_eq!(r.status(), 200);
    let (h, _up) = seen_last();
    let got = h.get("anthropic-beta").cloned().unwrap_or_default();
    for want in ["compact-2026-01-12", "compact-2026-09-04", "mcp-client-2025-11-20", "computer-use-2025-11-24", "output-300k-2026-03-24", "advisor-tool-2026-03-01"] {
        assert!(got.contains(want), "Beta {want} fehlt im Header: {got}");
    }
    assert!(!got.contains("teuer-xyz"), "unbekannte Beta muss raus: {got}");
}

#[test]
fn ant_old_betas_still_allowed() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    for b in ["prompt-caching-2024-07-31", "extended-cache-ttl-2025-04-11", "token-efficient-tools-2025-02-19", "interleaved-thinking-2025-05-14", "fine-grained-tool-streaming-2025-05-14", "output-128k-2025-02-19", "thinking-binding-controls-2026-08-01", "advanced-tool-use-2025-11-20", "effort-2025-11-24", "context-management-2025-06-27"] {
        assert!(AN_BETAS.contains(&b), "alte Beta {b} muss bleiben (nicht als tot entfernt)");
    }
}

// --- 2. Server-Tools blockiert mit Meldung; inference_geo ------------------------------------------

#[tokio::test]
async fn ant_server_tools_billed_now_allowed() {
    let _g = SERIAL.lock().await;
    let (_up, _route, key) = setup().await;
    let app = TestApp::spawn().await;
    SEEN.lock().clear();
    // ent-fees: Server-Tools sind jetzt abrechnungssicher freigeschaltet (Gebühr aus der Antwort).
    // Die Fake-Antwort enthält keine server_tool_use-Zähler – die Buchung bleibt 0, aber der
    // Request läuft nativ durch (vorher: 400).
    for (ty, name) in [
        ("web_search_20260318", "web_search"),
        ("code_execution_20260521", "code_execution"),
        ("advisor_20260301", "advisor"),
    ] {
        let mut tool = json!({"type": ty, "name": name});
        if name == "advisor" { tool["model"] = json!("anthropic.claude-opus-5-5"); }
        let body = json!({"model": "anttest/claude-opus-5-5", "max_tokens": 100,
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [tool, {"name": "eigenes", "input_schema": {"type": "object"}}]});
        let r = post_msgs(&app, &key, &body, Some("advisor-tool-2026-03-01")).await;
        let st = r.status();
        let txt = r.text().await.unwrap_or_default();
        assert_eq!(st, 200, "{ty}: {txt}");
        assert!(SEEN.lock().iter().any(|(_h, b)| b["tools"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == json!(ty)))), "{ty} muss beim Upstream ankommen");
    }
}

#[tokio::test]
async fn ant_web_fetch_allowed() {
    let _g = SERIAL.lock().await;
    let (_up, _route, key) = setup().await;
    let app = TestApp::spawn().await;
    SEEN.lock().clear();
    let body = json!({"model": "anttest/claude-opus-5-5", "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "web_fetch_20260318", "name": "web_fetch"}]});
    let r = post_msgs(&app, &key, &body, None).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let (_h, up) = seen_last();
    assert!(tool_types(&up).iter().any(|t| t == "web_fetch_20260318"), "Web-Fetch (gebührenfrei) muss nativ durch: {:?}", tool_types(&up));
}

#[test]
fn ant_drop_hosted_tools_classification() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    // Client-Tools bleiben, Server-Tools fliegen raus – mit Typenliste
    let body = json!({"tools": [
        {"type": "bash_20250124", "name": "bash"},
        {"type": "text_editor_20250728", "name": "str_replace_based_edit_tool"},
        {"type": "computer_toolset_20260801"},
        {"type": "browser_toolset_20260801"},
        {"type": "memory_20250818", "name": "memory"},
        {"type": "web_search_20250305", "name": "web_search"},
        {"type": "code_execution_20250825", "name": "code_execution"},
        {"type": "web_fetch_20250910", "name": "web_fetch"}
    ]});
    let (out, gone, why) = drop_hosted_tools(&body, "anthropic");
    assert!(why.is_none(), "{why:?}");
    let kept: Vec<String> = out["tools"].as_array().unwrap().iter().filter_map(|t| t["type"].as_str().map(String::from)).collect();
    for want in ["bash_20250124", "text_editor_20250728", "computer_toolset_20260801", "browser_toolset_20260801", "memory_20250818", "web_fetch_20250910"] {
        assert!(kept.iter().any(|t| t == want), "{want} muss bleiben: {kept:?}");
    }
    // ent-fees: Anthropic-Server-Tools bleiben (Gebühr wird aus der Antwort gezählt, kein Drop).
    assert!(kept.iter().any(|t| t == "web_search_20250305") && kept.iter().any(|t| t == "code_execution_20250825"), "Server-Tools müssen jetzt bleiben: {kept:?} (gone={gone:?})");
    // erzwungenes Server-Tool laeuft nativ (Gebühr gebucht) statt Fehlertext.
    let forced = json!({"tools": [{"type": "web_search_20250305", "name": "web_search"}],
        "tool_choice": {"type": "tool", "name": "web_search"}});
    let (_o, _g2, why) = drop_hosted_tools(&forced, "anthropic");
    assert!(why.is_none(), "forced server tool darf kein Fehler sein: {why:?}");
}

#[tokio::test]
async fn ant_inference_geo_us_billed_global_dropped() {
    let _g = SERIAL.lock().await;
    let (_up, _route, key) = setup().await;
    let app = TestApp::spawn().await;
    SEEN.lock().clear();
    let base = json!({"model": "anttest/claude-opus-5-5", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]});
    let mut us = base.clone();
    us["inference_geo"] = json!("us");
    let r = post_msgs(&app, &key, &us, None).await;
    assert_eq!(r.status(), 200, "inference_geo us muss jetzt laufen (1,1× gebucht): {}", r.text().await.unwrap_or_default());
    let (_h, up_us) = seen_last();
    assert_eq!(up_us["inference_geo"], json!("us"), "us muss an den Upstream");
    let mut gl = base.clone();
    gl["inference_geo"] = json!("global");
    let r = post_msgs(&app, &key, &gl, None).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let (_h, up) = seen_last();
    assert!(up.get("inference_geo").is_none(), "global darf entfallen (Default)");
}

// --- 3. Übersetzung Anthropic → OpenAI: bash/text_editor/memory als Function, computer/browser 400 --

#[test]
fn ant_translate_bash_texteditor_memory_to_function() {
    // web_fetch ist Anthropic-server-seitig beigelegt → in OA-Übersetzung 400 (kein Nachbau)
    {
        let _g2 = SERIAL.blocking_lock();
        common::init_env();
        let b = json!({"model": "x", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]});
        let e = tr::an_to_oa_request(&b, "gpt-x", "max_tokens").expect_err("web_fetch muss bei Übersetzung 400 geben");
        assert!(e.contains("web_fetch"), "{e}");
    }
    let _g = SERIAL.blocking_lock();
    common::init_env();
    let body = json!({"model": "x", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}],
        "tools": [
            {"type": "bash_20250124", "name": "bash"},
            {"type": "text_editor_20250728", "name": "str_replace_based_edit_tool"},
            {"type": "memory_20250818", "name": "memory"},
            {"name": "eigenes", "input_schema": {"type": "object", "properties": {"a": {"type": "string"}}}}
        ]});
    let out = tr::an_to_oa_request(&body, "gpt-x", "max_tokens").expect("an_to_oa");
    let names: Vec<String> = out["tools"].as_array().map(|a| a.iter().filter_map(|t| t["function"]["name"].as_str().map(String::from)).collect()).unwrap_or_default();
    for want in ["bash", "str_replace_based_edit_tool", "memory", "eigenes"] {
        assert!(names.iter().any(|n| n == want), "Function {want} fehlt: {names:?} in {out}");
    }
    // bash-Schema laut Doc: command (+ restart)
    let bash = out["tools"].as_array().unwrap().iter().find(|t| t["function"]["name"] == "bash").unwrap();
    let props = &bash["function"]["parameters"]["properties"];
    assert!(props.get("command").is_some(), "bash braucht command-Parameter: {bash}");
    drop(SEEN.lock()); // kein Netz nötig
}

#[test]
fn ant_translate_computer_browser_rejected() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    for ty in ["computer_toolset_20260801", "browser_toolset_20260801", "computer_20250124"] {
        let body = json!({"model": "x", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": ty}]});
        let err = tr::an_to_oa_request(&body, "gpt-x", "max_tokens");
        let msg = err.expect_err("computer/browser muss bei Übersetzung 400 geben");
        assert!(msg.contains(ty) || msg.contains("computer") || msg.contains("browser"), "{ty}: {msg}");
    }
}

// --- 4. Bedrock: Betas per Body anthropic_beta, kein Header -------------------------------------------

fn bedrock_route() -> Route {
    Route {
        ptype: "anthropic".into(),
        pname: "bedrock".into(),
        base_url: "http://127.0.0.1:9/bedrock-runtime/eu-central-1/anthropic/v1".into(),
        upstream_model: "eu.anthropic.claude-sonnet-4-5".into(),
        max_output: Some(8192),
        ..Route::default()
    }
}

#[test]
fn ant_bedrock_betas_via_body() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    SEEN.lock().clear();
    let mut body = json!({"model": "x", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}],
        "context_management": {"edits": [{"type": "clear_tool_uses_20250919"}]},
        "tools": [{"name": "Read", "input_schema": {"type": "object"}, "defer_loading": true},
                  {"type": "tool_search_tool_regex_20251119", "name": "tool_search_tool_regex"}]});
    body["messages"] = json!([{"role": "user", "content": "hi"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "ToolSearch", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "tool_reference", "tool_name": "Read"}]}]}]);
    body["_lr_betas"] = json!("advanced-tool-use-2025-11-20,context-management-2025-06-27,compact-2026-01-12");
    let (url, payload) = build_upstream("anthropic", &body, &bedrock_route(), "chat", None).expect("build");
    assert!(url.contains("bedrock"), "{url}");
    let betas: Vec<String> = payload["anthropic_beta"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
    for want in ["advanced-tool-use-2025-11-20", "context-management-2025-06-27", "compact-2026-01-12"] {
        assert!(betas.iter().any(|b| b == want), "Bedrock-Beta {want} muss im Body stehen: {payload}");
    }
    // beta-pflichtige Felder bleiben erhalten (nicht gestrippt)
    assert!(payload["tools"].as_array().is_some_and(|a| a.len() == 2), "tool_search muss auf Bedrock bleiben: {payload}");
    assert!(payload["context_management"].is_object(), "context_management muss bleiben: {payload}");
    assert_eq!(payload["messages"][2]["content"][0]["content"][0]["type"], "tool_reference");
    // Header-Transport darf auf Bedrock nicht passieren: route_headers ohne amazonaws enthält kein anthropic-beta
    let r = bedrock_route();
    let h = llmrouter::proxy::route_headers(&r, Some("advanced-tool-use-2025-11-20"));
    assert!(!h.iter().any(|(k, _)| k == "anthropic-beta"), "Bedrock-Header darf kein anthropic-beta tragen: {h:?}");
}

#[test]
fn ant_client_betas_bedrock_empty_but_body_carries() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    let body = json!({"_lr_betas": "advanced-tool-use-2025-11-20"});
    // Bedrock: client_betas liefert die Body-Menge (für strip_betas), Header bleibt leer
    assert!(client_betas(&body, &bedrock_route()).contains("advanced-tool-use-2025-11-20"));
    // native Route: Beta kommt durch
    let native = Route { ptype: "anthropic".into(), base_url: "http://127.0.0.1:9/an/v1".into(), ..Route::default() };
    assert!(client_betas(&body, &native).contains("advanced-tool-use-2025-11-20"));
}

// --- 5. Compaction: CTX-Edit bleibt blockiert (Abrechnung via usage.iterations nicht im Router), Feld nur mit Beta ---

#[test]
fn ant_compaction_edit_enabled_iterations_billed() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    // ent-fees: compact_20260112 ist in CTX_EDITS_OK, weil usage.iterations vollständig gebucht wird.
    let body = json!({"tools": [{"name": "x"}]});
    let _ = body;
    // Direkter Aufruf über build_upstream nativ mit Beta: Edit bleibt (Iterations-Abrechnung)
    let native = Route { ptype: "anthropic".into(), base_url: "http://127.0.0.1:9/an/v1".into(), upstream_model: "anthropic.claude-opus-5-5".into(), max_output: Some(8192), ..Route::default() };
    let b = json!({"model": "x", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}],
        "context_management": {"edits": [{"type": "compact_20260112"}, {"type": "clear_tool_uses_20250919"}]},
        "_lr_betas": "context-management-2025-06-27,compact-2026-01-12"});
    let (_u, p) = build_upstream("anthropic", &b, &native, "chat", None).expect("build");
    let edits: Vec<String> = p["context_management"]["edits"].as_array().map(|a| a.iter().filter_map(|e| e["type"].as_str().map(String::from)).collect()).unwrap_or_default();
    assert!(edits.iter().any(|e| e.starts_with("compact_")), "compact-Edit muss jetzt durchkommen (iterations werden abgerechnet): {p}");
    assert!(edits.iter().any(|e| e == "clear_tool_uses_20250919"), "clear-Edit bleibt: {p}");
}

#[tokio::test]
async fn ant_compaction_field_requires_beta() {
    let _g = SERIAL.lock().await;
    let (_up, _route, key) = setup().await;
    let app = TestApp::spawn().await;
    SEEN.lock().clear();
    let body = json!({"model": "anttest/claude-opus-5-5", "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}], "compaction": {"type": "summarize"}});
    // ohne Beta: der Client fordert Compaction ausdrücklich an → der Router ergänzt die Beta (kein stilles Strippen)
    let r = post_msgs(&app, &key, &body, None).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let (h, up) = seen_last();
    assert_eq!(up["compaction"], json!({"type": "summarize"}));
    assert!(h.get("anthropic-beta").is_some_and(|b| b.contains("compact-2026-09-04")), "{h:?}");
    SEEN.lock().clear();
    let r = post_msgs(&app, &key, &body, Some("compact-2026-09-04")).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let (h, up) = seen_last();
    assert_eq!(up["compaction"], json!({"type": "summarize"}));
    assert!(h.get("anthropic-beta").map(|b| b.contains("compact-2026-09-04")).unwrap_or(false));
    // Konflikt compaction + context_management → 400 (Doc verbietet die Kombination)
    let mut both = body.clone();
    both["context_management"] = json!({"edits": [{"type": "clear_tool_uses_20250919"}]});
    let r = post_msgs(&app, &key, &both, Some("compact-2026-09-04,context-management-2025-06-27")).await;
    assert_eq!(r.status(), 400, "compaction+context_management muss 400 geben");
}

// --- 6. Thinking: between_tools + adaptive-only-Regeln ---------------------------------------------

fn native_route(up: &str, caps: Option<&str>) -> Route {
    Route {
        ptype: "anthropic".into(),
        base_url: "http://127.0.0.1:9/an/v1".into(),
        upstream_model: up.into(),
        max_output: Some(32000),
        reasoning_caps: caps.map(String::from),
        ..Route::default()
    }
}

fn build_native(body: Value, r: &Route) -> Value {
    build_upstream("anthropic", &body, r, "chat", None).expect("build").1
}

fn msgs_body(thinking: Value) -> Value {
    json!({"model": "x", "max_tokens": 32000, "messages": [{"role": "user", "content": "hi"}], "thinking": thinking})
}

#[test]
fn ant_thinking_between_tools_and_adaptive_rules() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    // between_tools wird durchgereicht, wenn das Modell es kann (Sonnet 5.5 per Doc-Tabelle)
    let p = build_native(msgs_body(json!({"type": "between_tools"})), &native_route("claude-sonnet-5-5", None));
    assert_eq!(p["thinking"]["type"], "between_tools", "between_tools muss durchkommen: {p}");
    // wo between_tools nicht unterstützt ist (Opus 5.5) → auf adaptive abbilden statt 400
    let p = build_native(msgs_body(json!({"type": "between_tools"})), &native_route("claude-opus-5-5", None));
    assert_eq!(p["thinking"]["type"], "adaptive", "Opus 5.5: between_tools → adaptive statt 400: {p}");
    // enabled+budget auf adaptiven-only-Modellen → adaptive+effort (bestehend, regression)
    let p = build_native(msgs_body(json!({"type": "enabled", "budget_tokens": 10000})), &native_route("claude-opus-5-5", None));
    assert_eq!(p["thinking"]["type"], "adaptive");
    assert_eq!(p["output_config"]["effort"], "medium");
    // disabled auf Opus 5.5 (400 per Doc) → Feld entfernen (Modell denkt immer), kein 400
    let p = build_native(msgs_body(json!({"type": "disabled"})), &native_route("claude-opus-5-5", None));
    assert!(p.get("thinking").is_none(), "disabled auf Opus 5.5 muss entfallen statt 400: {p}");
    // disabled auf Sonnet 5 → bleibt (unterstützt)
    let p = build_native(msgs_body(json!({"type": "disabled"})), &native_route("claude-sonnet-5", None));
    assert_eq!(p["thinking"]["type"], "disabled", "Sonnet 5 unterstützt disabled: {p}");
    // disabled auf Haiku 5.5 nur bis high effort; bei max → entweder deaktiviert mit high-clamp oder Feld entfernen.
    // Aktuell: caps sagen disabled=true, effort max wird geklemmt – Hauptsache kein 400-Auslöser disabled+xhigh/max.
    let mut b = msgs_body(json!({"type": "disabled"}));
    b["output_config"] = json!({"effort": "max"});
    let p = build_native(b, &native_route("claude-haiku-5-5", None));
    let dis = p.get("thinking").and_then(|t| t.get("type")).and_then(Value::as_str) == Some("disabled");
    let eff = p.get("output_config").and_then(|o| o.get("effort")).and_then(Value::as_str).unwrap_or("");
    assert!(!(dis && (eff == "xhigh" || eff == "max")), "disabled+xhigh/max wäre 400: {p}");
    // adaptive auf alten Modellen (4.5) → enabled-Budget (bestehend)
    let p = build_native(msgs_body(json!({"type": "adaptive"})), &native_route("claude-sonnet-4-5-20250929", None));
    assert_eq!(p["thinking"]["type"], "enabled");
}

#[test]
fn ant_caps_between_tools_heuristik() {
    let _g = SERIAL.blocking_lock();
    common::init_env();
    let c = tr::an_caps("claude-sonnet-5-5", None);
    assert_eq!(c["between_tools"], json!(true), "Sonnet 5.5 kann between_tools: {c}");
    assert_eq!(c["disabled"], json!(false), "Sonnet 5.5 kann disabled nicht: {c}");
    let c = tr::an_caps("claude-opus-5-5", None);
    assert_eq!(c["between_tools"], json!(false), "Opus 5.5 kann between_tools nicht: {c}");
    assert_eq!(c["disabled"], json!(false));
    for m in ["claude-opus-5-6", "claude-sonnet-5-6", "anthropic.claude-sonnet-5-6"] {
        let c = tr::an_caps(m, None);
        assert!(c["disabled"] == json!(false) && c["between_tools"] == json!(false) && c["adaptive"] == json!(true), "{m}: {c}");
    }
    let c = tr::an_caps("claude-sonnet-5", None);
    assert_eq!(c["disabled"], json!(true), "Sonnet 5 kann disabled: {c}");
}
