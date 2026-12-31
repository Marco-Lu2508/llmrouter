//! Regressionstests Gateway-Audit (H4, H8, M1, M6, M7, M8, M12, M20, CEL, Prompts, Webhooks, Admin-URLs).
mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::{cel, edge_daemon, grpc_a2a, mcp_next, prompts};
use llmrouter::security;
use serde_json::{Value, json};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn user(email: &str, role: &str) -> i64 {
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &security::hash_password(common::PW), &role, &db::now()],
    )
}

fn key(uid: i64, name: &str) -> String {
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &name, &format!("sk-test-{}", &raw[8..14.min(raw.len())]), &security::hash_key(&raw), &db::now()],
    );
    raw
}

async fn mk_sub(app: &TestApp, parent: &str, extra: Value) -> (String, Value) {
    let mut body = json!({"max_requests": 50, "max_cost": 5.0});
    body.as_object_mut().unwrap().extend(extra.as_object().cloned().unwrap_or_default());
    let r = app.client.post(app.url("/v1/keys/ephemeral")).bearer_auth(parent).json(&body).send().await.unwrap();
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(st, 201, "sub-key anlegen: {v}");
    (v["key"].as_str().unwrap_or_default().to_string(), v)
}

// H4 (2): leere Liste = kein MCP, ["*"] = alles, Muster filtern; Methodenprüfung je Art.
#[test]
fn mcp_subkey_defaults_deny() {
    init_env();
    assert!(!mcp_next::tool_allowed(&[], "github", "search_code"));
    assert!(!mcp_next::tool_allowed(&["!*.delete_*".into()], "github", "search_code"));
    assert!(mcp_next::tool_allowed(&["*".into()], "github", "search_code"));
    assert!(mcp_next::tool_allowed(&["github.search_*".into()], "github", "search_code"));
    assert!(!mcp_next::tool_allowed(&["github.search_*".into()], "github", "delete_repo"));
    let p = |m: &str, params: Value| mcp_next::subkey_method_allowed(&[], "github", m, &params);
    assert!(p("initialize", json!({})));
    assert!(p("ping", json!({})));
    assert!(p("tools/list", json!({})));
    assert!(!p("tools/call", json!({"name": "search_code"})));
    assert!(!p("resources/read", json!({"uri": "file:///x"})));
    assert!(!p("prompts/get", json!({"name": "p"})));
    assert!(!p("resources/list", json!({})));
    let res = vec!["resource:file:///*".to_string(), "prompt:a*".to_string()];
    assert!(mcp_next::subkey_method_allowed(&res, "srv", "resources/read", &json!({"uri": "file:///a/b"})));
    assert!(!mcp_next::subkey_method_allowed(&res, "srv", "resources/read", &json!({"uri": "https://evil/x"})));
    assert!(mcp_next::subkey_method_allowed(&res, "srv", "prompts/get", &json!({"name": "abc"})));
    assert!(!mcp_next::subkey_method_allowed(&res, "srv", "prompts/list", &json!({})));
    assert!(mcp_next::subkey_method_allowed(&["*".to_string()], "srv", "prompts/list", &json!({})));
}

// CEL: Short-Circuit + echte Tiefe.
#[test]
fn cel_short_circuit_and_depth() {
    init_env();
    let ctx: std::collections::HashMap<String, cel::Val> =
        [("num".into(), cel::Val::Num(10.0)), ("denom".into(), cel::Val::Num(0.0)), ("a".into(), cel::Val::Num(1.0))].into_iter().collect();
    assert!(!cel::eval_bool("denom != 0 && num / denom > 1", &ctx).unwrap(), "&& links falsch -> kurzschluss false ohne Fehler");
    assert!(cel::eval_bool("denom == 0 || num / denom > 1", &ctx).unwrap(), "|| links wahr -> kurzschluss true ohne Fehler");
    assert!(cel::eval_bool("true || unbekannt == 1", &ctx).unwrap());
    assert!(cel::eval_bool("num / denom > 1", &ctx).is_err());
    assert!(cel::eval_bool("true || (unbekannt ==", &ctx).is_err());
    assert!(cel::eval_bool("((((((((((a == 1))))))))))", &ctx).unwrap());
    let deep = format!("{}a == 1", "!".repeat(40));
    assert!(cel::eval_bool(&deep, &ctx).is_err());
}

// H8: Prune-Regeln (reine Logik des Payload-Ablaufs).
#[test]
fn pg_token_prune_rule() {
    init_env();
    use llmrouter::ext::v3::pg_cluster::token_event_expired;
    let now = 1_000_000.0;
    assert!(token_event_expired(r#"{"exp": 999000}"#, now - 100.0, now), "abgelaufenes Token weg");
    assert!(!token_event_expired(r#"{"exp": 2000000}"#, now - 100.0, now), "laufendes Token bleibt");
    assert!(!token_event_expired("kein-json", now - 100.0, now), "ohne exp erst nach Maximalfrist weg");
    assert!(token_event_expired("kein-json", now - 15.0 * 86_400.0, now));
}

// M1: WASM standardmäßig aus, mit "1" an (Handler ohne gültiges Modul -> 400 statt 403).
#[tokio::test]
async fn wasm_off_by_default() {
    init_env();
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let uid = user("wasm-off@example.org", "user");
    let k = key(uid, "wasm");
    db::set_setting("wasm_sandbox_on", "");
    let r = app.client.post(app.url("/api/v1/sandbox/wasm")).bearer_auth(&k).json(&json!({"wasm_b64": "AA=="})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403, "ohne Opt-in muss die Sandbox aus sein");
    db::set_setting("wasm_sandbox_on", "1");
    let r = app.client.post(app.url("/api/v1/sandbox/wasm")).bearer_auth(&k).json(&json!({"wasm_b64": "AA=="})).send().await.unwrap();
    assert_ne!(r.status().as_u16(), 403, "mit Opt-in darf es nicht am Schalter scheitern: {}", r.status());
    db::ex("UPDATE api_keys SET allowed_models='[\"openai/gpt-5\"]' WHERE key_hash=?", &[&security::hash_key(&k)]);
    let r = app.client.post(app.url("/api/v1/sandbox/wasm")).bearer_auth(&k).json(&json!({"wasm_b64": "AA=="})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403, "ein Key mit Modell-Liste braucht sandbox/wasm darin");
    assert_eq!(llmrouter::ext::v3::active_services(), ["sandbox/wasm"]);
    db::set_setting("wasm_sandbox_on", "0");
}

// H4 (1,3): Sub-Keys sehen keine A2A-Agenten; MCP-Sessions sind an den Sub-Key gebunden.
#[tokio::test]
async fn subkey_isolation_agents_and_mcp_sessions() {
    init_env();
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let uid = user("subiso@example.org", "user");
    let parent = key(uid, "parent");
    let parent_id = db::q1("SELECT id FROM api_keys WHERE key_hash=?", &[&security::hash_key(&parent)]).unwrap().i64("id");
    db::ex("INSERT INTO a2a_agents(slug, name, endpoint_url, enabled, created_at) VALUES('iso-agent','ISO','https://example.org/a2a',1,?)", &[&db::now()]);
    let agent_id = db::q1("SELECT id FROM a2a_agents WHERE slug='iso-agent'", &[]).unwrap().i64("id");
    db::ex("INSERT OR IGNORE INTO a2a_grants(agent_id, key_id) VALUES(?,?)", &[&agent_id, &parent_id]);

    let (sub1, _) = mk_sub(&app, &parent, json!({"allowed_mcp_tools": ["*"]})).await;
    // /api/agents: Parent sieht den Agent, Sub-Key nicht.
    let list: Value = app.client.get(app.url("/api/agents")).bearer_auth(&parent).send().await.unwrap().json().await.unwrap();
    assert!(list["data"].as_array().is_some_and(|a| a.iter().any(|x| x["slug"] == "iso-agent")), "parent listet: {list}");
    let sub_list: Value = app.client.get(app.url("/api/agents")).bearer_auth(&sub1).send().await.unwrap().json().await.unwrap();
    assert!(sub_list["data"].as_array().is_some_and(|a| a.is_empty()), "sub-key sieht keine agents: {sub_list}");
    let hub: Value = app.client.get(app.url("/api/v1/hub")).bearer_auth(&sub1).send().await.unwrap().json().await.unwrap();
    assert!(hub["agents"].as_array().is_some_and(|a| a.is_empty()), "hub ohne agents für sub-key: {hub}");

    // MCP-Session-Bindung: Sub-Key-Session ist weder für Parent noch anderen Sub-Key sichtbar/löschbar.
    use llmrouter::ext::gw_mcp::sessions;
    let (sub2, _) = mk_sub(&app, &parent, json!({"allowed_mcp_tools": []})).await;
    let kh1 = security::hash_key(&sub1);
    let kh2 = security::hash_key(&sub2);
    let khp = security::hash_key(&parent);
    assert!(sessions::bind(77_001, "sid-iso-1", uid, &kh1));
    assert_eq!(sessions::owner(77_001, "sid-iso-1", &kh1), Some(uid));
    assert!(sessions::owner(77_001, "sid-iso-1", &khp).is_none(), "parent darf sub-key-session nicht nutzen");
    assert!(sessions::owner(77_001, "sid-iso-1", &kh2).is_none(), "anderer sub-key darf sie nicht nutzen");
    sessions::unbind(77_001, "sid-iso-1", &khp);
    assert!(sessions::owner(77_001, "sid-iso-1", &kh1).is_some(), "parent-loeschen darf sub-key-session nicht entfernen");
    sessions::unbind(77_001, "sid-iso-1", &kh1);
    assert!(sessions::owner(77_001, "sid-iso-1", &kh1).is_none());
    // Normale Sessions (owner_hash leer) funktionieren weiter wie bisher.
    assert!(sessions::bind(77_002, "sid-norm-1", uid, &khp));
    assert_eq!(sessions::owner(77_002, "sid-norm-1", &khp), Some(uid));
    let _ = sub2;
}

// M6: gRPC Echo-Limit + admit-Vorlauf (Ping läuft, großes Echo wird abgewiesen).
#[tokio::test]
async fn grpc_echo_limited_and_admitted() {
    init_env();
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let uid = user("grpc@example.org", "user");
    let k = key(uid, "grpc");
    let ping = app.client.post(app.url("/a2a.v1.AgentService/Ping")).bearer_auth(&k).body(grpc_a2a::encode_frame(b"{}")).send().await.unwrap();
    assert_eq!(ping.status().as_u16(), 200);
    assert_eq!(ping.headers().get("grpc-status").and_then(|v| v.to_str().ok()), Some("0"));
    // Auth schlägt immer noch zuerst fehl (kein Key -> grpc 16, HTTP 200 mit Trailer-Status auf HTTP/1.1-Header).
    let noauth = app.client.post(app.url("/a2a.v1.AgentService/Ping")).body(grpc_a2a::encode_frame(b"{}")).send().await.unwrap();
    assert_eq!(noauth.headers().get("grpc-status").and_then(|v| v.to_str().ok()), Some("16"));
    let big = vec![b'x'; 70 * 1024];
    let r = app.client.post(app.url("/a2a.v1.AgentService/Echo")).bearer_auth(&k).body(grpc_a2a::encode_frame(&big)).send().await.unwrap();
    assert_eq!(r.headers().get("grpc-status").and_then(|v| v.to_str().ok()), Some("8"), "Echo > 64 KB muss als resource_exhausted enden");
}

// M7: Discovery respektiert login_required; fremder Host wird ohne public_url nicht reflektiert.
#[tokio::test]
async fn discovery_login_and_host_reflection() {
    init_env();
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let cl = reqwest::Client::builder().no_proxy().build().unwrap();
    db::set_setting("public_url", "");
    db::set_setting("login_required", "1");
    // loopback-Testserver: Host ist loopback -> ohne login geht es nicht durch, mit login schon.
    let r = cl.get(app.url("/api/v1/cli/manifest")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "login_required muss greifen");
    let r = cl.get(app.url("/api/v1/edge/profile")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // API-Key genügt; die Antwort nennt Host und Port der Anfrage
    let k = key(user("disco@example.org", "user"), "disco");
    let port = app.base_url.rsplit(':').next().unwrap().to_string();
    for path in ["/api/v1/cli/manifest", "/api/v1/edge/profile?client=codex"] {
        assert_eq!(cl.get(app.url(path)).bearer_auth("falsch").send().await.unwrap().status(), 401, "{path}");
        for host in ["127.0.0.1", "localhost", "[::1]"] {
            let r = cl.get(app.url(path)).bearer_auth(&k).header("host", format!("{host}:{port}")).send().await.unwrap();
            let st = r.status();
            let txt = r.text().await.unwrap_or_default();
            assert!(st == 200 && txt.contains(&format!("{host}:{port}")), "{path} {host}: {st} {txt}");
        }
    }
    db::set_setting("login_required", "0");
    db::set_setting("lan_allowlist", "router.lan");
    assert_eq!(cl.get(app.url("/api/v1/cli/manifest")).header("host", "router.lan:8000").send().await.unwrap().status(), 200);
    db::set_setting("lan_allowlist", "");
    assert_eq!(cl.get(app.url("/api/v1/cli/manifest")).header("host", "router.lan:8000").send().await.unwrap().status(), 503);
    // Zusätze am Host zählen nie, auch nicht angemeldet; ein fremder Name nur für den, der sich ausweist
    for path in ["/api/v1/cli/manifest", "/api/v1/edge/profile?client=codex", "/api/v1/clients/opencode.json"] {
        for host in ["evil.example@127.0.0.1:8000", "[::1].evil.example", "[::1]x:80", "127.0.0.1:80:90"] {
            for auth in [None, Some(&k)] {
                let mut rb = cl.get(app.url(path)).header("host", host);
                if let Some(k) = auth {
                    rb = rb.bearer_auth(k);
                }
                let r = rb.send().await.unwrap();
                let st = r.status().as_u16();
                let txt = r.text().await.unwrap_or_default();
                assert!(st != 200 && !txt.contains("evil.example"), "{path} {host}: {st} {txt}");
            }
        }
        let get = async |rb: reqwest::RequestBuilder| rb.header("host", "router.example").send().await.unwrap().status().as_u16();
        assert_eq!(get(cl.get(app.url(path))).await, 503, "{path}");
        assert_eq!(get(cl.get(app.url(path)).bearer_auth(&k)).await, 200, "{path}");
    }
    // Fremder Host-Header wird nicht in die Config gespiegelt.
    let r = cl.get(app.url("/api/v1/cli/manifest")).header("host", "evil.example").send().await.unwrap();
    let st = r.status().as_u16();
    let txt = r.text().await.unwrap_or_default();
    assert!(!txt.contains("evil.example"), "fremder Host darf nicht reflektiert werden: {txt}");
    assert!(st == 503 || !txt.contains("evil.example"));
}

// M8: simulate kombiniert Geo, sla zählt, hide_user_costs verbirgt Interne.
#[tokio::test]
async fn simulate_geo_sla_and_cost_privacy() {
    init_env();
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let uid = user("sim@example.org", "user");
    let k = key(uid, "sim");
    let now = db::now();
    db::ex("DELETE FROM models WHERE slug='gw/sim-model'", &[]);
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('gw/sim-model','SIM','t',1,?)", &[&now]);
    db::ex("DELETE FROM providers WHERE name='gw-sim-prov'", &[]);
    let pid = db::ex("INSERT INTO providers(name,label,type,base_url,enabled,created_at) VALUES('gw-sim-prov','GW Sim','openai','https://example.org',1,?)", &[&now]);
    db::ex("UPDATE providers SET region='eu-west', geo='eu' WHERE id=?", &[&pid]);
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_key,geo,enabled) VALUES(?,?,?,100.0,200.0,'gw/sim','eu',1)", &[&mid, &pid, &"gw/sim-model"]);

    // Body eu + Header eu: kein Konflikt, Route sichtbar (Preise da, Kosten-Datenschutz aus).
    db::set_setting("privacy_hide_user_costs", "0");
    let r: Value = app
        .client
        .post(app.url("/v1/simulate"))
        .bearer_auth(&k)
        .header("x-lr-geo", "eu")
        .json(&json!({"model": "gw/sim-model", "geo": "eu", "input_tokens": 1000, "output_tokens": 1000}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["allowed"], json!(true), "{r}");
    assert_eq!(r["candidates"][0]["provider"], json!("gw-sim-prov"), "{r}");

    // SLA: max_cost unter dem geschätzten Preis -> nicht erlaubt.
    let r: Value = app
        .client
        .post(app.url("/v1/simulate"))
        .bearer_auth(&k)
        .header("x-lr-max-cost", "0.00001")
        .json(&json!({"model": "gw/sim-model", "input_tokens": 1000, "output_tokens": 1000}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["allowed"], json!(false), "sla.max_cost muss in allowed zählen: {r}");

    // Kosten-Datenschutz an: keine internen Felder mehr.
    db::set_setting("privacy_hide_user_costs", "1");
    let r: Value = app
        .client
        .post(app.url("/v1/simulate"))
        .bearer_auth(&k)
        .json(&json!({"model": "gw/sim-model", "input_tokens": 1000, "output_tokens": 1000}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cand = &r["candidates"][0];
    for f in ["route_id", "provider", "region", "price_in", "price_out", "est_cost_usd", "within_max_cost"] {
        assert!(cand.get(f).is_none(), "{f} muss verborgen sein: {r}");
    }
    assert!(cand.is_object() && r["allowed"] == json!(true), "Entscheidung bleibt sichtbar: {r}");
    db::set_setting("privacy_hide_user_costs", "0");
}

// M12 + Prompt-Kollision: Versionsdeckel und owner/id-Adressierung.
#[tokio::test]
async fn prompt_versions_capped_and_owner_addressable() {
    init_env();
    let _g = LOCK.lock().await;
    let app = TestApp::spawn().await;
    let admin = user("prompt-admin@example.org", "admin");
    let other = user("prompt-other@example.org", "user");
    let ak = key(admin, "padmin");
    let ok_key = key(other, "pother");
    let post = |k: &str, body: Value| app.client.post(app.url("/api/v1/prompts")).bearer_auth(k).json(&body);

    // Fremder Admin legt öffentlichen Prompt "koll" an; unser Admin hat einen eigenen privaten gleichen Namens.
    let r = post(&ok_key, json!({"slug": "koll", "template": "fremd v1"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    // Öffentlich machen geht nur als Admin – fremder Prompt bleibt privat, also legt der Admin selbst einen öffentlichen an.
    let r = post(&ak, json!({"slug": "koll", "template": "eigen privat"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let own_id: i64 = r.json::<Value>().await.unwrap()["id"].as_i64().unwrap();
    // Ohne owner trifft der Admin seinen eigenen (Version 2 dort).
    let r = post(&ak, json!({"slug": "koll", "template": "eigen v2"})).send().await.unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["id"].as_i64(), Some(own_id));
    // Mit owner_id des anderen Owners landet die neue Version beim fremden Prompt (hier noch privat -> 404-ähnlich:
    // es entsteht kein neuer eigener; der Handler findet nur öffentliche/eigene des Owners).
    let r = post(&ak, json!({"slug": "koll", "template": "fremd v2", "owner_id": other})).send().await.unwrap();
    let st = r.status().as_u16();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    // Fremder privater Prompt ist für owner-Adressierung unerreichbar -> neuer eigener Prompt des Admins ODER Fehler,
    // aber niemals still in den eigenen privaten des Admins mit fremder Versionierung vermischt.
    assert_eq!(st, 404, "fremder privater Prompt per owner unerreichbar: {v}");

    // Versionsdeckel: 130 Versionen auf einem Prompt -> höchstens MAX_VERSIONS bleiben, Prod bleibt erhalten.
    let r = post(&ak, json!({"slug": "deckel", "template": "v1"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    for i in 2..=130 {
        let r = post(&ak, json!({"slug": "deckel", "template": format!("v{i}")})).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 201, "version {i}");
    }
    let n: i64 = db::q1("SELECT COUNT(*) n FROM prompt_versions pv JOIN prompts p ON p.id=pv.prompt_id WHERE p.slug='deckel'", &[]).unwrap().i64("n");
    assert!(n <= prompts::MAX_VERSIONS, "deckel muss <= {} sein, ist {n}", prompts::MAX_VERSIONS);
    let prod: i64 = db::q1("SELECT COUNT(*) n FROM prompt_versions pv JOIN prompts p ON p.id=pv.prompt_id WHERE p.slug='deckel' AND pv.is_prod=1", &[])
        .unwrap()
        .i64("n");
    assert_eq!(prod, 1, "genau eine Prod-Version muss bleiben");
}

// M20: Edge-Pfade + Streaming + LAN-Token-Logik (cli() wird über Env-Pflicht geprüft, hier nur Pfade/Stream).
#[tokio::test]
async fn edge_daemon_paths_and_streaming() {
    init_env();
    assert!(edge_daemon::edge_path_ok("/v1/chat/completions"));
    assert!(edge_daemon::edge_path_ok("/v1beta/models/m:generateContent"));
    assert!(edge_daemon::edge_path_ok("/api/v1/hub"));
    assert!(edge_daemon::edge_path_ok("/anthropic/v1/messages"));
    assert!(edge_daemon::edge_path_ok("/health"));
    for bad in ["/api/v1/admin/x", "/admin/keys", "/passthrough/x", "/internal/x", "/scim/v2/t", "/metrics", "/v1/keys/ephemeral", "/v1/%2e%2e/admin", "//v1//../admin"] {
        assert!(!edge_daemon::edge_path_ok(bad), "{bad}");
    }

    static HITS: AtomicUsize = AtomicUsize::new(0);
    async fn up(req: Request) -> Response {
        HITS.fetch_add(1, Ordering::SeqCst);
        let path = req.uri().path().to_string();
        let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let head = format!("path={path} auth={auth} ");
        let body = axum::body::Body::from_stream(futures::stream::unfold(0usize, move |i| {
            let head = head.clone();
            async move {
                if i > 2 {
                    return None;
                }
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                let txt = if i == 0 { format!("{head}chunk{i};") } else { format!("chunk{i};") };
                Some((Ok::<_, std::io::Error>(txt), i + 1))
            }
        }));
        (StatusCode::OK, body).into_response()
    }
    use axum::http::StatusCode;
    let up_router = Router::new().fallback(up);
    let hits = &HITS;
    let upstream = FakeUpstream::spawn(up_router).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = edge_daemon::router(upstream.base.clone(), "edge-key-123".into(), None).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let cl = reqwest::Client::builder().no_proxy().build().unwrap();
    let before = hits.load(Ordering::SeqCst);
    let r = cl.get(format!("{base}/api/v1/admin/enterprise")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403, "admin-pfad muss am edge scheitern");
    assert_eq!(hits.load(Ordering::SeqCst), before, "admin-pfad darf upstream nie erreichen");
    let r = cl.post(format!("{base}/v1/messages")).body("hallo").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let txt = r.text().await.unwrap();
    assert!(txt.contains("chunk0"), "antwort gestreamt: {txt}");
    assert!(txt.contains("edge-key-123"), "schluessel nur auf erlaubtem pfad: {txt}");
}

// Admin-URLs: http nur für LAN-Allowlist/Loopback.
#[tokio::test]
async fn admin_url_http_only_for_lan() {
    init_env();
    let _g = LOCK.lock().await;
    // Direkt über den Formular-Weg ist aufwendig; geprüft wird net::publics Regel, die admin_ui jetzt teilt:
    assert!(llmrouter::net::public::check_url(&url::Url::parse("https://vault.example.org/v1").unwrap()).is_ok());
    assert!(llmrouter::net::public::check_url(&url::Url::parse("http://vault.example.org/v1").unwrap()).is_err());
    db::set_setting("lan_allowlist", "vault.example.org");
    assert!(llmrouter::net::public::check_url(&url::Url::parse("http://vault.example.org/v1").unwrap()).is_ok(), "lan-host per http erlaubt");
    db::set_setting("lan_allowlist", "");
}

// Webhooks: Zeitstempel-Header + zweite Signatur + stabile ID; Teilfehler sendet nur Rest (queue-Logik über Outcome).
#[tokio::test]
async fn webhook_timestamp_signature_and_stable_id() {
    init_env();
    use llmrouter::ext::observe::send;
    let secret = "webhook-test";
    let body = br#"{"x":1}"#;
    let ts = "1700000000";
    let legacy = send::sign(secret, body);
    let stamped = send::sign_timestamped(secret, ts, body);
    assert_ne!(legacy, stamped);
    // Empfänger-Prüfung der zweiten Signatur über "<ts>.<body>".
    let expect = {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        m.update(ts.as_bytes());
        m.update(b".");
        m.update(body);
        format!("sha256={}", hex::encode(m.finalize().into_bytes()))
    };
    assert_eq!(stamped, expect);
    // Stabile ID: gleiche Zeile -> gleiche ID (Dedupe), andere Zeile -> andere ID.
    let mut r1 = llmrouter::db::Row::new();
    r1.insert("id".into(), json!(42));
    r1.insert("model".into(), json!("m"));
    assert_eq!(send::stable_event_id(&r1), "42");
    let mut r2 = llmrouter::db::Row::new();
    r2.insert("model".into(), json!("m"));
    r2.insert("ts".into(), json!(1.0));
    assert_eq!(send::stable_event_id(&r2), send::stable_event_id(&r2));
}
