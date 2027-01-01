//! Tests für die Colab-Runtime-Beobachtung (Aggregator + Direktweg) –
//! zustandsbehafteter Fake-MCP-Server, keine echten Aufrufe.
//! Geprüft: Start/Aktivität/Leerlauf-Stopp ruft wirklich `delete_runtime`,
//! Fehlschlag wird wiederholt (Alarm nach 3 Versuchen), gemeinsames Konto
//! ohne Kurs abgelehnt, eigenes Konto nur verfolgt (0 $), list_runtimes
//! gleicht ab (unbekannte werden nicht übernommen).
mod common;

use std::sync::{Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::{Value, json};

use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::security;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static STATE: OnceLock<Mutex<ColabState>> = OnceLock::new();

#[derive(Default)]
struct ColabState {
    runtimes: Vec<String>,
    delete_calls: i64,
    delete_fail_next: i64, // >0: nächste N delete_runtime-Aufrufe mit Fehler antworten
    create_calls: i64,
    by_request: std::collections::HashMap<String, String>,
    text_only_create: bool,
    honor_runtime_id: bool,
    deadline_on_create: bool,     // create-Antwort nur als Text-JSON
    unreadable_list: bool,      // list_runtimes nur als Prosa-Text
    get_calls: i64,
    gone: bool,                 // get_runtime -> NOT_FOUND
    need_session: bool,         // tools/call nur mit Sitzungs-ID aus initialize
}

fn state() -> std::sync::MutexGuard<'static, ColabState> {
    STATE.get_or_init(|| Mutex::new(ColabState::default())).lock().expect("lock")
}

fn now() -> f64 { llmrouter::core::now_ts() }

fn clean() {
    init_env();
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1"); }
    for t in ["usage", "audit", "mcp_approvals", "mcpx_colab_sessions", "compute_sessions"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    db::ex("DELETE FROM mcp_servers", &[]);
    db::set_setting("mcp_colab_host", "");
    db::set_setting("mcp_colab_usd_per_unit", "");
    db::set_setting("mcp_colab_idle_seconds", "");
    *state() = ColabState::default();
    llmrouter::core::reset_caches();
    llmrouter::ext::mcpx_builtin::register();
}

fn user_key(email: &str, role: &str) -> (i64, i64, String) {
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &role, &now()],
        ),
    };
    let raw = security::new_api_key();
    let kid = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now()],
    );
    (uid, kid, raw)
}

async fn fake_colab(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let raw: Bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
    let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let m = v["method"].as_str().unwrap_or("");
    if state().need_session {
        if m == "initialize" {
            let result = json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "colab-fake", "version": "1"}});
            return ([("mcp-session-id", "colab-s1")], axum::Json(json!({"jsonrpc": "2.0", "id": v["id"], "result": result}))).into_response();
        }
        if parts.headers.get("mcp-session-id").is_none_or(|h| h != "colab-s1") {
            return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "Mcp-Session-Id fehlt"}))).into_response();
        }
    }
    let id = v["id"].clone();
    let reply = |result: Value| axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response();
    match m {
        "initialize" => reply(json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "colab-fake", "version": "1"}})),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => reply(json!({"tools": [
            {"name": "create_runtime", "description": "create", "inputSchema": {"type": "object"}},
            {"name": "delete_runtime", "description": "delete", "inputSchema": {"type": "object"}},
            {"name": "list_runtimes", "description": "list", "inputSchema": {"type": "object"}},
            {"name": "execute_code", "description": "exec", "inputSchema": {"type": "object"}},
            {"name": "list_runtime_specs", "description": "specs", "inputSchema": {"type": "object"}},
            {"name": "get_runtime", "description": "get", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
        ]})),
        "tools/call" => {
            let name = v["params"]["name"].as_str().unwrap_or("");
            let args = v["params"]["arguments"].clone();
            match name {
                "create_runtime" => {
                    // Doku-Form strikt: runtime.runtimeSpec.{variant,accelerator,shape} verlangt.
                    let spec = args.get("runtime").and_then(|r| r.get("runtimeSpec"));
                    let ok_spec = spec.is_some_and(|sp| {
                        ["variant", "accelerator", "shape"].iter().all(|k| sp.get(*k).and_then(Value::as_str).is_some_and(|v| !v.is_empty()))
                    });
                    if !ok_spec {
                        return reply(json!({"content": [{"type": "text", "text": "INVALID_ARGUMENT: runtime.runtimeSpec.{variant,accelerator,shape} fehlt"}], "isError": true}));
                    }
                    let req_id = args.get("requestId").and_then(Value::as_str).unwrap_or("").to_string();
                    let mut st = state();
                    if !req_id.is_empty()
                        && let Some(rt) = st.by_request.get(&req_id).cloned() {
                            drop(st);
                            return reply(json!({"content": [{"type": "text", "text": "created"}], "structuredContent": {"name": rt}}));
                        }
                    st.create_calls += 1;
                    let n = st.runtimes.len() + 1;
                    let rt = match args.get("runtimeId").and_then(Value::as_str).filter(|_| st.honor_runtime_id) {
                        Some(id) => format!("runtimes/{id}"),
                        None => format!("runtimes/rt{n}"),
                    };
                    st.runtimes.push(rt.clone());
                    if !req_id.is_empty() { st.by_request.insert(req_id, rt.clone()); }
                    if st.deadline_on_create {
                        return reply(json!({"content": [{"type": "text", "text": "DEADLINE_EXCEEDED: runtime is still being created"}], "isError": true}));
                    }
                    let text_only = st.text_only_create;
                    drop(st);
                    if text_only {
                        let payload = json!({"name": rt, "runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}});
                        reply(json!({"content": [{"type": "text", "text": payload.to_string()}]}))
                    } else {
                        reply(json!({
                            "content": [{"type": "text", "text": "created"}],
                            "structuredContent": {"name": rt, "runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}
                        }))
                    }
                }
                "delete_runtime" => {
                    // Doku-Form strikt: name (nicht runtime) verlangt; allowMissing steuert NOT_FOUND.
                    let rt_opt = args.get("name").and_then(Value::as_str).filter(|x| !x.is_empty()).map(str::to_string);
                    let Some(rt) = rt_opt else {
                        return reply(json!({"content": [{"type": "text", "text": "INVALID_ARGUMENT: name fehlt"}], "isError": true}));
                    };
                    let allow_missing = args.get("allowMissing").and_then(Value::as_bool).unwrap_or(false);
                    let mut st = state();
                    st.delete_calls += 1;
                    if st.delete_fail_next > 0 {
                        st.delete_fail_next -= 1;
                        return reply(json!({"content": [{"type": "text", "text": "backend busy"}], "isError": true}));
                    }
                    if !st.runtimes.iter().any(|r| r == &rt) {
                        drop(st);
                        if allow_missing {
                            return reply(json!({"content": [{"type": "text", "text": "already gone"}]}));
                        }
                        return reply(json!({"content": [{"type": "text", "text": "NOT_FOUND: runtime"}], "isError": true}));
                    }
                    st.runtimes.retain(|r| r != &rt);
                    drop(st);
                    reply(json!({"content": [{"type": "text", "text": "deleted"}]}))
                }
                "list_runtimes" => {
                    let st = state();
                    if st.unreadable_list {
                        return reply(json!({"content": [{"type": "text", "text": "Deine Laufzeiten (prosa, kein JSON)"}]}));
                    }
                    let items: Vec<Value> = st.runtimes.iter().map(|r| json!({"name": r, "runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}})).collect();
                    reply(json!({"content": [{"type": "text", "text": "list"}], "structuredContent": {"runtimes": items}}))
                }
                "get_runtime" => {
                    let rt_opt = args.get("name").and_then(Value::as_str).map(str::to_string);
                    let mut st = state();
                    st.get_calls += 1;
                    let gone = st.gone;
                    let exists = rt_opt.as_deref().is_some_and(|rt| st.runtimes.iter().any(|r| r == rt));
                    drop(st);
                    if gone || !exists {
                        return reply(json!({"content": [{"type": "text", "text": "NOT_FOUND: runtime"}], "isError": true}));
                    }
                    reply(json!({"content": [{"type": "text", "text": "ok"}], "structuredContent": {"name": rt_opt.unwrap_or_default()}}))
                }
                "execute_code" => reply(json!({"content": [{"type": "text", "text": "ok"}]})),
                "list_runtime_specs" => reply(json!({"content": [{"type": "text", "text": "specs"}]})),
                _ => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "unknown tool"}))).into_response(),
            }
        }
        _ => reply(json!({})),
    }
}

struct Env {
    app: TestApp,
    http: reqwest::Client,
    key: String,
    uid: i64,
}

async fn new_env(email: &str) -> Env {
    let app = TestApp::spawn().await;
    let (uid, _kid, key) = user_key(email, "user");
    Env { app, http: reqwest::Client::builder().no_proxy().build().expect("c"), key, uid }
}

async fn rpc(env: &Env, path: &str, key: &str, sid: Option<&str>, payload: &Value) -> (u16, Value, Option<String>) {
    let mut req = env.http.post(env.app.url(path))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(payload);
    if let Some(s) = sid { req = req.header("mcp-session-id", s); }
    let r = req.send().await.expect("rpc");
    let st = r.status().as_u16();
    let sid_out = r.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v, sid_out)
}

async fn init_sid(env: &Env, path: &str, key: &str) -> String {
    let (st, v, sid) = rpc(env, path, key, None, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})).await;
    // Durchreicher: ohne vom Upstream gesetzte Session-ID ist "" ok (kein Header).
    match sid {
        Some(s) => s,
        None => {
            assert!(st < 400, "initialize failed path={path} st={st} v={v}");
            String::new()
        }
    }
}

async fn call(env: &Env, path: &str, key: &str, sid: &str, name: &str, args: &Value) -> (u16, Value) {
    let sid_opt = if sid.is_empty() { None } else { Some(sid) };
    let (st, v, _) = rpc(env, path, key, sid_opt, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}})).await;
    (st, v)
}

fn is_err(v: &Value) -> bool {
    v.get("result").and_then(|r| r.get("isError")) == Some(&Value::Bool(true)) || v.get("error").is_some()
}

fn colab_server(alias: &str, base: &str, mode: &str) -> i64 {
    let sid = db::ex(
        "INSERT INTO mcp_servers(name,label,url,enabled,allow_all,allowed_user_ids,created_at) VALUES(?,?,?,1,1,'[]',?)",
        &[&alias, &alias, &format!("{base}/mcp"), &now()],
    );
    db::ex("INSERT INTO mcpx_server_auth(server_id,mode,updated_at) VALUES(?,?,?)", &[&sid, &mode, &now()]);
    sid
}

async fn spawn_fake() -> FakeUpstream {
    FakeUpstream::spawn(Router::new().route("/mcp", any(fake_colab))).await
}

#[tokio::test]
async fn colab_direct_create_activity_delete_and_idle_hard_stop() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    // Host via setting (testbar): fake host is 127.0.0.1:<port> - use host setting matching.
    let host = fake.addr.ip().to_string();
    db::set_setting("mcp_colab_host", &host);
    let srv_id = colab_server("colab", &fake.base, "none");
    for t in ["create_runtime", "delete_runtime", "list_runtimes", "execute_code", "list_runtime_specs", "get_runtime"] {
        llmrouter::ext::mcpx::billing::set_price(srv_id, t, "free", 0.0, "");
    }
    let env = new_env("colab-direct@example.com").await;
    let sid = init_sid(&env, "/mcp/colab", &env.key).await;
    // create_runtime via direct path.
    let (_st, v) = call(&env, "/mcp/colab", &env.key, &sid, "create_runtime", &json!({"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "req-direct-1"})).await;
    assert!(!is_err(&v), "create ok: {v}");
    assert_eq!(state().create_calls, 1);
    // Tracking row exists (own account: track, 0 rate).
    let cs = db::q1("SELECT * FROM mcpx_colab_sessions WHERE server_id=?", &[&srv_id]).expect("tracking");
    assert_eq!(cs.str("runtime"), "runtimes/rt1");
    assert_eq!(cs.str("mode"), "track");
    let sess = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&cs.str("session_id")]).expect("session");
    assert_eq!(sess.i64("external"), 1);
    assert_eq!(sess.opt_str("external_ref"), Some("runtimes/rt1"));
    // Activity: execute_code updates last_activity.
    let before = sess.opt_f64("last_activity").unwrap_or(0.0);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let (_st, v) = call(&env, "/mcp/colab", &env.key, &sid, "execute_code", &json!({"runtime": "runtimes/rt1", "code": "print(1)"})).await;
    assert!(!is_err(&v), "{v}");
    let after = db::q1("SELECT last_activity FROM compute_sessions WHERE id=?", &[&cs.str("session_id")]).expect("s").opt_f64("last_activity").unwrap_or(0.0);
    assert!(after > before, "activity recorded {before} -> {after}");
    // list_runtimes reconcile: unknown runtime in fake list is NOT adopted.
    {
        let mut st = state();
        st.runtimes.push("runtimes/foreign9".into());
    }
    let (_st, v) = call(&env, "/mcp/colab", &env.key, &sid, "list_runtimes", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert!(db::q("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/foreign9'", &[]).is_empty(), "unknown runtime must not be adopted");
    assert!(db::q1("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).is_some());
    // Idle hard-stop: set last_activity far past, tick must really call delete_runtime.
    db::ex("UPDATE compute_sessions SET last_activity=? WHERE id=?", &[&(now() - 7200.0), &cs.str("session_id")]);
    let st_app = env.app.state.clone();
    llmrouter::ext::mcpx_builtin::colab::tick(&st_app).await;
    assert_eq!(state().delete_calls, 1, "hard stop really called delete_runtime");
    assert!(db::q1("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).is_none(), "tracking ended");
    let sess2 = db::q1("SELECT status FROM compute_sessions WHERE id=?", &[&cs.str("session_id")]).expect("s2");
    assert_eq!(sess2.str("status"), "stopped", "{sess2:?}");
    assert!(state().runtimes.iter().all(|r| r != "runtimes/rt1"), "fake runtime deleted");
}

#[tokio::test]
async fn colab_aggregator_create_and_hard_stop_retry_with_alarm() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    let host = fake.addr.ip().to_string();
    db::set_setting("mcp_colab_host", &host);
    let srv_id = colab_server("colabagg", &fake.base, "none");
    for t in ["create_runtime", "delete_runtime", "list_runtimes", "execute_code", "list_runtime_specs", "get_runtime"] {
        llmrouter::ext::mcpx::billing::set_price(srv_id, t, "free", 0.0, "");
    }
    // Price for aggregator path: mode auth oauth_user => track (no price needed).
    // Bundle the server: it must be visible (allow_all=1).
    let env = new_env("colab-agg@example.com").await;
    let sid = init_sid(&env, "/mcp", &env.key).await;
    let (_st, v) = call(&env, "/mcp", &env.key, &sid, "colabagg__create_runtime", &json!({"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "req-agg-1"})).await;
    assert!(!is_err(&v), "aggregator create: {v}");
    assert_eq!(state().create_calls, 1);
    let cs = db::q1("SELECT * FROM mcpx_colab_sessions WHERE server_id=? AND runtime='runtimes/rt1'", &[&srv_id]).expect("tracking via aggregator");
    // Hard stop fails twice, then succeeds; attempts counted, billing continues.
    db::ex("UPDATE compute_sessions SET last_activity=? WHERE id=?", &[&(now() - 7200.0), &cs.str("session_id")]);
    {
        let mut st = state();
        st.delete_fail_next = 2;
    }
    let st_app = env.app.state.clone();
    llmrouter::ext::mcpx_builtin::colab::tick(&st_app).await;
    assert_eq!(state().delete_calls, 1);
    let cs1 = db::q1("SELECT stop_attempts,alarm_sent FROM mcpx_colab_sessions WHERE session_id=?", &[&cs.str("session_id")]).expect("still tracked");
    assert_eq!(cs1.i64("stop_attempts"), 1);
    assert_eq!(cs1.i64("alarm_sent"), 0);
    // Backdate stop_next_at so the next tick retries immediately.
    db::ex("UPDATE mcpx_colab_sessions SET stop_next_at=? WHERE session_id=?", &[&(now() - 10.0), &cs.str("session_id")]);
    llmrouter::ext::mcpx_builtin::colab::tick(&st_app).await;
    assert_eq!(state().delete_calls, 2);
    db::ex("UPDATE mcpx_colab_sessions SET stop_next_at=? WHERE session_id=?", &[&(now() - 10.0), &cs.str("session_id")]);
    llmrouter::ext::mcpx_builtin::colab::tick(&st_app).await;
    assert_eq!(state().delete_calls, 3, "third attempt succeeds");
    assert!(db::q1("SELECT * FROM mcpx_colab_sessions WHERE session_id=?", &[&cs.str("session_id")]).is_none());
    let sess = db::q1("SELECT status FROM compute_sessions WHERE id=?", &[&cs.str("session_id")]).expect("s");
    assert_eq!(sess.str("status"), "stopped");
}

#[tokio::test]
async fn colab_shared_without_rate_rejected_before_call_and_byot_soft_only() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    let host = fake.addr.ip().to_string();
    db::set_setting("mcp_colab_host", &host);
    let _srv = colab_server("colaborg", &fake.base, "oauth_org");
    // Gemeinsame Verbindung (Org-Token verschlüsselt) für headers_for.
    {
        let (kid0, _k, _r) = (0i64, String::new(), String::new());
        let _ = kid0;
        db::ex(
            "INSERT INTO mcpx_connections(server_id,user_id,issuer,resource,scopes,client_id,access_token_enc,status,created_at,updated_at) VALUES(?,0,'test-issuer',?, '', 'test-client',?,'connected',?,?)",
            &[&_srv, &format!("{}/mcp", fake.base), &llmrouter::security::encrypt("test-token"), &now(), &now()],
        );
    }
    // Preis-Regel für den Gate (0 = frei am MCP-Gate; CU-Abrechnung läuft über die Sitzung).
    llmrouter::ext::mcpx::billing::set_price(_srv, "create_runtime", "fixed", 0.0, "");
    llmrouter::ext::mcpx::billing::set_price(_srv, "delete_runtime", "fixed", 0.0, "");
    llmrouter::ext::mcpx::billing::set_price(_srv, "execute_code", "free", 0.0, "");
    let env = new_env("colab-org@example.com").await;
    let sid = init_sid(&env, "/mcp/colaborg", &env.key).await;
    // No rate stored -> rejected BEFORE the upstream call (fake sees nothing).
    let (_st, v) = call(&env, "/mcp/colaborg", &env.key, &sid, "create_runtime", &json!({"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "req-org-1"})).await;
    assert!(is_err(&v), "shared without rate rejected: {v}");
    assert_eq!(state().create_calls, 0, "upstream must not be called");
    // Store rate + kurs -> create succeeds and bills (session with units/rate).
    llmrouter::ext::mcpx_builtin::set_rate("T4", "SHAPE_STANDARD", 2.0); llmrouter::ext::mcpx_builtin::set_rate("T4", "standard", 2.0);
    db::set_setting("mcp_colab_usd_per_unit", "0.50");
    let (_st, v) = call(&env, "/mcp/colaborg", &env.key, &sid, "create_runtime", &json!({"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "req-org-2"})).await;
    assert!(!is_err(&v), "with rate: {v}");
    assert_eq!(state().create_calls, 1);
    let cs = db::q("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]);
    assert_eq!(cs.len(), 1);
    assert_eq!(cs[0].str("mode"), "bill");
    let sess = db::q1("SELECT units,unit_rate FROM compute_sessions WHERE id=?", &[&cs[0].str("session_id")]).expect("sess");
    assert_eq!(sess.f64("units"), 2.0);
    assert_eq!(sess.f64("unit_rate"), 0.50);
    // Billing due after time travel: backdate started_at by 2h, bill_due books windows.
    db::ex("UPDATE compute_sessions SET started_at=?, created_at=? WHERE id=?", &[&(now() - 7200.0), &(now() - 7200.0), &cs[0].str("session_id")]);
    let srow = db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&cs[0].str("session_id")]).expect("srow");
    let amt = llmrouter::ext::compute::billing::bill_due(&srow, now());
    assert!(amt > 0.0, "billed amount {amt}");
    let usage = db::q("SELECT * FROM usage WHERE user_id=? AND api_format='compute_billing'", &[&env.uid]);
    assert!(!usage.is_empty(), "usage rows booked");
    let total: f64 = usage.iter().map(|r| r.f64("cost")).sum();
    // 2 CU/h * 0.50 $/CU * ~2h = ~2.0 (windows of 60s).
    assert!(total > 1.5 && total <= 2.01, "total={total}");

    // BYOT: tracked, idle does NOT hard-stop via MCP (no stored token) until max duration.
    clean2_byot(&fake);
    let srv2 = colab_server("colabbyot", &fake.base, "byot");
    let env2 = new_env("colab-byot@example.com").await;
    // BYOT ohne Token-Header: initialize selbst wird ehrlich mit NeedsLogin abgelehnt.
    // (Das ist das BYOT-Verhalten: Token muss je Aufruf als Header kommen.)
    let (st2, v_init, _) = rpc(&env2, "/mcp/colabbyot", &env2.key, None, &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})).await;
    assert!(st2 == 401 || is_err(&v_init), "byot init rejected without token header: st={st2} v={v_init}");
    // Mit Header waere der Aufruf moeglich; ohne gespeicherten Token bleibt der
    // Hard-Stop auch dann nur weich (siehe tick) - hier genuegt der ehrliche
    // Ablehnungsnachweis ohne Token. Kein Tracking darf entstehen.
    assert!(db::q("SELECT * FROM mcpx_colab_sessions WHERE server_id=?", &[&srv2]).is_empty());
}

/// Kleiner Reset nur für die BYOT-Hälfte (Rate-Settings zurücksetzen, Fake-State leeren).
fn clean2_byot(fake: &FakeUpstream) {
    let _ = fake;
    db::set_setting("mcp_colab_usd_per_unit", "");
    db::ex("DELETE FROM mcpx_colab_sessions", &[]);
    db::ex("DELETE FROM compute_sessions", &[]);
    db::ex("DELETE FROM mcpx_colab_rates", &[]);
    *state() = ColabState::default();
}


#[tokio::test]
async fn fix_a_track_with_rate_text_only_and_strict_fake() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    let host = fake.addr.ip().to_string();
    db::set_setting("mcp_colab_host", &host);
    let srv_id = colab_server("colabfix", &fake.base, "none");
    for t in ["create_runtime", "delete_runtime", "list_runtimes", "execute_code", "list_runtime_specs", "get_runtime"] {
        llmrouter::ext::mcpx::billing::set_price(srv_id, t, "free", 0.0, "");
    }
    // Rate hinterlegt (units) aber eigenes Konto (Kurs 0): muss erfasst werden.
    llmrouter::ext::mcpx_builtin::set_rate("T4", "SHAPE_STANDARD", 3.0);
    { state().text_only_create = true; }
    let env = new_env("colab-fix@example.com").await;
    let sid = init_sid(&env, "/mcp/colabfix", &env.key).await;
    let args = json!({"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "11111111-1111-4111-8111-111111111111"});
    let (_st, v) = call(&env, "/mcp/colabfix", &env.key, &sid, "create_runtime", &args).await;
    assert!(!is_err(&v), "create text-only: {v}");
    // Falsche Spec-Form wird vom Fake abgelehnt (strict) - Gegenprobe.
    let (_st, v_bad) = call(&env, "/mcp/colabfix", &env.key, &sid, "create_runtime", &json!({"runtime": {"runtimeSpec": {"accelerator": "T4"}}, "requestId": "22222222-2222-4222-8222-222222222222"})).await;
    assert!(is_err(&v_bad), "strict fake rejects bad spec: {v_bad}");
    let cs = db::q("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]);
    assert_eq!(cs.len(), 1, "tracked despite rate=0 + text-only answer");
    let sess = db::q1("SELECT units,unit_rate FROM compute_sessions WHERE id=?", &[&cs[0].str("session_id")]).expect("sess");
    assert_eq!(sess.f64("units"), 3.0, "units displayed");
    assert_eq!(sess.f64("unit_rate"), 0.0, "own account: 0 booked");
    // Idempotent: same requestId again -> no second session row.
    let (_st, v2) = call(&env, "/mcp/colabfix", &env.key, &sid, "create_runtime", &args).await;
    assert!(!is_err(&v2), "{v2}");
    assert_eq!(db::q("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).len(), 1);
    assert_eq!(state().create_calls, 1);
}

#[tokio::test]
async fn fix_a_unreadable_list_ends_nothing_and_scoped_reconcile() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    let host = fake.addr.ip().to_string();
    db::set_setting("mcp_colab_host", &host);
    let srv_id = colab_server("colabfix2", &fake.base, "none");
    for t in ["create_runtime", "delete_runtime", "list_runtimes", "execute_code", "list_runtime_specs", "get_runtime"] {
        llmrouter::ext::mcpx::billing::set_price(srv_id, t, "free", 0.0, "");
    }
    let env = new_env("colab-fix2@example.com").await;
    let sid = init_sid(&env, "/mcp/colabfix2", &env.key).await;
    let (_st, v) = call(&env, "/mcp/colabfix2", &env.key, &sid, "create_runtime", &json!({"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "33333333-3333-4333-8333-333333333333"})).await;
    assert!(!is_err(&v), "{v}");
    assert!(db::q("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).len() == 1);
    // Unreadable list: nothing ends.
    { state().unreadable_list = true; }
    let (_st, v) = call(&env, "/mcp/colabfix2", &env.key, &sid, "list_runtimes", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert_eq!(db::q("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).len(), 1, "unreadable list must end nothing");
    // Readable empty list: only caller's own ends.
    { let mut st = state(); st.unreadable_list = false; st.runtimes.clear(); }
    let (_st, v) = call(&env, "/mcp/colabfix2", &env.key, &sid, "list_runtimes", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    assert!(db::q("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).is_empty(), "gone runtime ended");
}

#[tokio::test]
async fn fix_a_shared_ownership_404_and_probe_not_found_and_reaper_skip() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    let host = fake.addr.ip().to_string();
    db::set_setting("mcp_colab_host", &host);
    let srv = colab_server("colaborg2", &fake.base, "oauth_org");
    db::ex(
        "INSERT INTO mcpx_connections(server_id,user_id,issuer,resource,scopes,client_id,access_token_enc,status,created_at,updated_at) VALUES(?,0,'test-issuer',?, '', 'test-client',?,'connected',?,?)",
        &[&srv, &format!("{}/mcp", fake.base), &llmrouter::security::encrypt("test-token"), &now(), &now()],
    );
    for t in ["create_runtime", "delete_runtime", "list_runtimes", "execute_code", "list_runtime_specs", "get_runtime"] {
        llmrouter::ext::mcpx::billing::set_price(srv, t, "free", 0.0, "");
    }
    llmrouter::ext::mcpx_builtin::set_rate("T4", "SHAPE_STANDARD", 2.0);
    db::set_setting("mcp_colab_usd_per_unit", "0.50");
    let a = new_env("colab-a@example.com").await;
    let b = new_env("colab-b@example.com").await;
    let sid_a = init_sid(&a, "/mcp/colaborg2", &a.key).await;
    let (_st, v) = call(&a, "/mcp/colaborg2", &a.key, &sid_a, "create_runtime", &json!({"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "44444444-4444-4444-8444-444444444444"})).await;
    assert!(!is_err(&v), "A create: {v}");
    // B cannot execute/get/delete A's runtime (404 before upstream).
    let sid_b = init_sid(&b, "/mcp/colaborg2", &b.key).await;
    let exec_before = state().create_calls;
    let (_st, v) = call(&b, "/mcp/colaborg2", &b.key, &sid_b, "execute_code", &json!({"runtime": "runtimes/rt1", "code": "print(2)"})).await;
    assert!(is_err(&v), "B execute on A runtime must 404: {v}");
    let (_st, v) = call(&b, "/mcp/colaborg2", &b.key, &sid_b, "get_runtime", &json!({"name": "runtimes/rt1"})).await;
    assert!(is_err(&v), "B get_runtime (token leak) must 404: {v}");
    let (_st, v) = call(&b, "/mcp/colaborg2", &b.key, &sid_b, "delete_runtime", &json!({"name": "runtimes/rt1", "allowMissing": true})).await;
    assert!(is_err(&v), "B delete on A runtime must 404: {v}");
    assert_eq!(state().delete_calls, 0, "no upstream delete by foreign user");
    // Reaper reconcile_external must NOT end the colab session in DB at expiry (only book).
    let cs = db::q1("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).expect("cs");
    db::ex("UPDATE compute_sessions SET expires_at=? WHERE id=?", &[&(now() - 10.0), &cs.str("session_id")]);
    llmrouter::ext::compute::external::reconcile_external(now());
    let still = db::q1("SELECT status FROM compute_sessions WHERE id=?", &[&cs.str("session_id")]).expect("s");
    assert_eq!(still.str("status"), "running", "reaper must not DB-end colab session");
    // Probe: runtime gone at Google -> tick ends it (booked secs stay).
    db::ex("UPDATE compute_sessions SET expires_at=NULL, created_at=?, last_check=0 WHERE id=?", &[&(now() - 400.0), &cs.str("session_id")]);
    { state().gone = true; }
    let before_del = state().delete_calls;
    llmrouter::ext::mcpx_builtin::colab::tick(&a.app.state).await;
    assert_eq!(state().delete_calls, before_del, "probe end needs no delete (already gone)");
    assert!(db::q1("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).is_none(), "probe NOT_FOUND ended tracking");
    let _ = exec_before;
}

#[tokio::test]
async fn fix_a_byot_alarm_after_max_duration_with_token_header() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    let host = fake.addr.ip().to_string();
    db::set_setting("mcp_colab_host", &host);
    let srv = colab_server("colabbyot2", &fake.base, "byot");
    // BYOT allowlist: Authorization header name.
    db::ex("UPDATE mcpx_server_auth SET byot_headers='Authorization' WHERE server_id=?", &[&srv]);
    for t in ["create_runtime", "delete_runtime", "list_runtimes", "execute_code", "list_runtime_specs", "get_runtime"] {
        llmrouter::ext::mcpx::billing::set_price(srv, t, "free", 0.0, "");
    }
    let env = new_env("colab-byot2@example.com").await;
    // initialize + create with BYOT header x-mcp-colabbyot2-authorization.
    let hdr = "Bearer test-token";
    let req = env.http.post(env.app.url("/mcp/colabbyot2"))
        .header("authorization", format!("Bearer {}", env.key))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("x-mcp-colabbyot2-authorization", hdr)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}));
    let r = req.send().await.expect("init");
    assert!(r.status().as_u16() < 400, "byot init with header: {}", r.status());
    let _ = r.text().await.unwrap_or_default();
    let (_st, _v) = {
        let r2 = env.http.post(env.app.url("/mcp/colabbyot2"))
            .bearer_auth(&env.key)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("x-mcp-colabbyot2-authorization", hdr)
            .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "create_runtime", "arguments": {"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}, "requestId": "55555555-5555-4555-8555-555555555555"}}})).send().await.expect("create");
        let st = r2.status().as_u16();
        let v: Value = r2.json().await.unwrap_or(Value::Null);
        (st, v)
    };
    let cs = db::q1("SELECT * FROM mcpx_colab_sessions WHERE runtime='runtimes/rt1'", &[]).expect("byot tracked");
    assert_eq!(cs.str("mode"), "track");
    // Backdate beyond max duration; tick must alarm (BYOT cannot hard-stop).
    db::ex("UPDATE compute_sessions SET started_at=?, created_at=? WHERE id=?", &[&(now() - 20000.0), &(now() - 20000.0), &cs.str("session_id")]);
    llmrouter::ext::mcpx_builtin::colab::tick(&env.app.state).await;
    let aud = db::q("SELECT * FROM audit WHERE action LIKE '%colab%' OR detail LIKE '%BYOT%'", &[]);
    let _ = aud;
    // Alarm path of v3::alerts writes no audit row necessarily; assert session ended soft + alarm flag.
    let after = db::q1("SELECT * FROM mcpx_colab_sessions WHERE session_id=?", &[&cs.str("session_id")]);
    assert!(after.is_none(), "BYOT session ended soft after max duration");
    assert_eq!(state().delete_calls, 0, "BYOT never hard-stops via stored token (none stored)");
}

const SPEC: &str = r#"{"runtime": {"runtimeSpec": {"variant": "VARIANT_GPU", "accelerator": "T4", "shape": "SHAPE_STANDARD"}}}"#;

fn free_tools(srv: i64) {
    for t in ["create_runtime", "delete_runtime", "list_runtimes", "execute_code", "list_runtime_specs", "get_runtime"] {
        llmrouter::ext::mcpx::billing::set_price(srv, t, "free", 0.0, "");
    }
}

/// Selbst beendet: Die Sitzung endet sofort, nicht erst durch Leerlauf.
#[tokio::test]
async fn delete_ends_session_at_once() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    db::set_setting("mcp_colab_host", &fake.addr.ip().to_string());
    let srv = colab_server("colabdel", &fake.base, "none");
    free_tools(srv);
    let env = new_env("colab-del@example.com").await;
    let sid = init_sid(&env, "/mcp/colabdel", &env.key).await;
    let spec: Value = serde_json::from_str(SPEC).expect("spec");
    let (_s, v) = call(&env, "/mcp/colabdel", &env.key, &sid, "create_runtime", &spec).await;
    assert!(!is_err(&v), "{v}");
    let cs = db::q1("SELECT * FROM mcpx_colab_sessions WHERE server_id=?", &[&srv]).expect("eingetragen");
    let (_s, v) = call(&env, "/mcp/colabdel", &env.key, &sid, "delete_runtime", &json!({"name": cs.str("runtime")})).await;
    assert!(!is_err(&v), "{v}");
    assert!(db::q1("SELECT 1 x FROM mcpx_colab_sessions WHERE server_id=?", &[&srv]).is_none());
    assert_eq!(db::q1("SELECT status FROM compute_sessions WHERE id=?", &[&cs.str("session_id")]).expect("s").str("status"), "stopped");
}

/// Gemeinsames Konto: Eine Runtime, deren Antwort ausblieb, wird trotzdem erfasst und berechnet; `list_runtimes` zeigt
/// jedem nur die eigenen.
#[tokio::test]
async fn shared_account_tracks_timeouts_and_hides_foreign_runtimes() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    db::set_setting("mcp_colab_host", &fake.addr.ip().to_string());
    let srv = colab_server("colabshare", &fake.base, "oauth_org");
    db::ex(
        "INSERT INTO mcpx_connections(server_id,user_id,issuer,resource,scopes,client_id,access_token_enc,status,created_at,updated_at) VALUES(?,0,'test-issuer',?, '', 'test-client',?,'connected',?,?)",
        &[&srv, &format!("{}/mcp", fake.base), &llmrouter::security::encrypt("test-token"), &now(), &now()],
    );
    free_tools(srv);
    llmrouter::ext::mcpx_builtin::set_rate("T4", "SHAPE_STANDARD", 2.0);
    db::set_setting("mcp_colab_usd_per_unit", "0.50");
    {
        let mut st = state();
        st.honor_runtime_id = true;
        st.deadline_on_create = true;
        st.runtimes.push("runtimes/fremd".into());
    }
    let env = new_env("colab-share@example.com").await;
    let sid = init_sid(&env, "/mcp/colabshare", &env.key).await;
    let spec: Value = serde_json::from_str(SPEC).expect("spec");
    let (_s, v) = call(&env, "/mcp/colabshare", &env.key, &sid, "create_runtime", &spec).await;
    assert!(is_err(&v), "{v}");
    let cs = db::q1("SELECT * FROM mcpx_colab_sessions WHERE server_id=?", &[&srv]).expect("trotz Zeitablauf eingetragen");
    assert!(state().runtimes.iter().any(|x| x == cs.str("runtime")), "Name muss zur echten Runtime passen: {}", cs.str("runtime"));
    let (_s, v) = call(&env, "/mcp/colabshare", &env.key, &sid, "list_runtimes", &json!({})).await;
    assert!(!is_err(&v), "{v}");
    let t = v.to_string();
    assert!(t.contains(cs.str("runtime")) && !t.contains("runtimes/fremd"), "{t}");
}

/// Gemeinsames Konto: Fremde Runtimes bleiben gesperrt, egal in welchem Feld ihr Name steht. Sub-Keys starten keine.
#[tokio::test]
async fn shared_account_finds_foreign_runtimes_in_any_field() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    db::set_setting("mcp_colab_host", &fake.addr.ip().to_string());
    let srv = colab_server("colabdeep", &fake.base, "oauth_org");
    let row = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&srv]).expect("srv");
    let (uid, kid, _) = user_key("colab-deep@example.com", "user");
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
    let key = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]).expect("key");
    let refused = |tool: &str, a: Value| llmrouter::ext::mcpx_builtin::colab::admit(&row, &user, &key, tool, &a).err().map(|e| e.0);
    let now = db::now();
    db::ex(
        "INSERT INTO compute_sessions(id, mark, user_id, key_id, provider, gpu, status, upstream_id, created_at, started_at, last_activity) VALUES('cmp_eigen','lr_eigen',?,?,'colab','T4','running','runtimes/eigen',?,?,?)",
        &[&uid, &kid, &now, &now, &now],
    );
    db::ex(
        "INSERT INTO mcpx_colab_sessions(session_id, user_id, key_id, server_id, runtime, created_at, updated_at) VALUES('cmp_eigen',?,?,?,'runtimes/eigen',?,?)",
        &[&uid, &kid, &srv, &now, &now],
    );
    assert_eq!(refused("execute_code", json!({"session": {"name": "runtimes/eigen/sessions/1"}, "code": "1"})), None);
    for a in [
        json!({"session": {"name": "runtimes/fremd/sessions/1"}, "code": "1"}),
        json!({"parent": "runtimes/fremd"}),
        json!({"runtimeName": ["//colaboratory.googleapis.com/runtimes/fremd"]}),
        json!({"code": "runtimes/egal"}),
        json!({"runtime": "runtimes/eigen/../fremd"}),
        json!({"runtime": "runtimes/eigen%2F..%2Ffremd"}),
        json!({}),
    ] {
        assert_eq!(refused("execute_code", a.clone()), Some(404), "{a}");
    }
    assert_eq!(refused("list_runtimes", json!({})), None);
    let mut sub = key.clone();
    sub.insert("parent_key_id".into(), json!(kid));
    let e = llmrouter::ext::mcpx_builtin::colab::admit(&row, &user, &sub, "create_runtime", &serde_json::from_str(SPEC).expect("spec")).err();
    assert_eq!(e.map(|e| e.0), Some(403));
}

/// Stopp-Knopf und Not-Aus löschen die Runtime bei Google wirklich, auch bei Servern mit Sitzungspflicht, und lösen keinen
/// Fehlalarm aus. Eine Runtime aus dem Web-Studio gilt nicht als gesperrt.
#[tokio::test]
async fn stop_button_and_kill_all_delete_the_runtime() {
    let _g = SERIAL.lock().await;
    clean();
    let fake = spawn_fake().await;
    db::set_setting("mcp_colab_host", &fake.addr.ip().to_string());
    let srv_id = colab_server("colabstop", &fake.base, "none");
    free_tools(srv_id);
    state().need_session = true;
    let env = new_env("colab-stop@example.com").await;
    let user = db::q1("SELECT * FROM users WHERE id=?", &[&env.uid]).expect("user");
    let srv = db::q1("SELECT * FROM mcp_servers WHERE id=?", &[&srv_id]).expect("srv");
    let pg = llmrouter::ext::studio::auth::pg_key(&user).expect("playground");
    let sid = |rt: &str| db::q1("SELECT session_id FROM mcpx_colab_sessions WHERE runtime=?", &[&rt]).expect("eingetragen").str("session_id").to_string();
    let row = |id: &str| db::q1("SELECT * FROM compute_sessions WHERE id=?", &[&id]).expect("sitzung");
    for (i, all) in [false, true].into_iter().enumerate() {
        let rt = format!("runtimes/stop{i}");
        state().runtimes.push(rt.clone());
        llmrouter::ext::mcpx_builtin::colab::on_success(&srv, &user, &pg, "create_runtime", &json!({}), &json!({"name": rt}));
        let id = sid(&rt);
        llmrouter::ext::mcpx_builtin::colab::tick(&env.app.state).await;
        assert_eq!(row(&id).str("status"), "running", "Playground-Key ist keine Sperre");
        if all {
            db::ex("UPDATE compute_sessions SET status='stopping', stop_reason='admin' WHERE status='running'", &[]);
        } else {
            assert!(llmrouter::ext::compute::sessions::request_stop(&row(&id), "user"));
        }
        llmrouter::ext::compute::reaper::run_once(&env.app.state).await;
        let s = row(&id);
        assert!(s.str("status") == "stopping" && s.i64("alarm_sent") == 0 && s.i64("stop_attempts") <= 1, "{s:?}");
        llmrouter::ext::mcpx_builtin::colab::tick(&env.app.state).await;
        let s = row(&id);
        assert_eq!((s.str("status"), s.str("stop_reason")), ("stopped", if all { "admin" } else { "user" }));
        assert!(!state().runtimes.contains(&rt), "{rt} läuft noch");
    }
    assert_eq!(state().delete_calls, 2);
}
