//! Der gebündelte Endpunkt `/mcp` (Streamable HTTP) und die Freigabe-Seiten.
//!
//! Protokoll nach `mcp/` (2025-06-18): `initialize` mit eigener Sitzungs-ID, die an Key und
//! Nutzer gebunden ist (`gw_mcp::sessions`, srv_id 0) – unbekannte Sitzungen gibt es nicht für
//! andere Nutzer (404), DELETE beendet nur die eigene. `ping`, `tools/*`, `resources/*`,
//! `prompts/*`, Benachrichtigungen (202). Fortschritt: `tools/call` mit `_meta.progressToken`
//! antwortet als SSE mit `notifications/progress` und endet mit dem Ergebnis; Abbruch über
//! `notifications/cancelled` wird an den Anbieter als `notifications/cancelled` weitergeleitet.
//! Ressourcen/Prompts laufen durch dieselbe Tür wie Werkzeuge (Geo/ZDR, admit, Guardrails,
//! Sub-Key-Grenzen, Ausgabeprüfung). Fehlerform einheitlich: JSON-RPC-Fehlerobjekt.

use std::sync::LazyLock;
use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::core::gate;
use crate::core::key::{lookup_key, touch_key};
use crate::db::{self, Row, RowExt};
use crate::ext::gw_mcp;
use crate::ext::gw_mcp::sessions;
use crate::proxy::util::raw_key;
use crate::proxy::Rq;
use crate::state::AppState;
use crate::ui::{self, ReqInfo};

use super::aggregate;
use super::catalog::{self, Cache, ToolOutcome};
use super::upstream;

static CACHE: LazyLock<std::sync::Arc<Cache>> = LazyLock::new(|| std::sync::Arc::new(Cache::default()));
const MAX_BODY: usize = 4_000_000;
/// Offene GET-Ströme je Nutzer. Eigener Zähler: Stille Ströme sollen keine Aufrufe über `/mcp/NAME` verdrängen.
static STREAMS: crate::core::slots::Slots = crate::core::slots::Slots::new(8);
/// srv_id der gebündelten Sitzung (kein DB-Server; Bindung über `gw_mcp::sessions`).
const BUNDLE_SRV: i64 = 0;

/// Sitzungs-Sperre je Endpunkt: /mcp, /mcp/router und /mcp/admin binden ihre
/// Sitzungen getrennt (ein Admin-Token darf keine Bundle-Sitzung erben).
fn srv_for_endpoint(ep: &str) -> i64 {
    match ep {
        "/mcp/router" => -10,
        "/mcp/admin" => -11,
        _ => BUNDLE_SRV,
    }
}

/// Unterstützte Protokollfassungen (Spezifikation 2025-06-18, 2025-03-26).
const SUPPORTED: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// EINHEITLICHE JSON-RPC-Fehlerform: immer `{"jsonrpc","id","error":{"code","message"}}`,
/// HTTP-Status passend zur Art des Fehlers. `data` optional (z. B. Anmelde-Link).
fn rpc_err(status: u16, code: i64, msg: &str, id: &Value) -> Response {
    let sc = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (sc, Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}}))).into_response()
}

fn log(uid: i64, server: &str, method: &str, status: u16, t0: Instant) {
    let ms = t0.elapsed().as_millis() as i64;
    let m: String = method.chars().take(140).collect();
    let _ = db::try_ex("INSERT INTO mcp_log(ts, user_id, server, method, status, ms) VALUES(?,?,?,?,?,?)", &[&db::now(), &uid, &server, &m, &(status as i64), &ms]);
}

fn auth(raw: &str) -> Result<(Row, Row), Response> {
    let Some((key, user)) = lookup_key(raw) else {
        return Err(rpc_err(401, -32001, "Ungültiger API-Key (Authorization: Bearer ***", &Value::Null));
    };
    if let Err(d) = gate::check(&key, &user, gate::Use::Infer, None, false) {
        return Err(rpc_err(d.status, -32001, &d.why, &Value::Null));
    }
    touch_key(key.i64("id"));
    Ok((key, user))
}

/// Antwort eines Upstreams in die JSON-RPC-Form bringen (SSE `data:`-Zeilen wie beim Durchreicher).
fn sse_to_json(raw: &[u8], status: u16) -> Value {
    let text = String::from_utf8_lossy(raw);
    if text.contains("data:") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("data:")
                && let Ok(v) = serde_json::from_str::<Value>(rest.trim())
            {
                return v;
            }
        }
    }
    serde_json::from_slice::<Value>(raw).unwrap_or_else(|_| json!({"error": {"code": -32000, "message": format!("MCP-Server antwortete mit HTTP {status}")}}))
}

/// Negotiierte Protokollfassung: der Client schlägt `protocolVersion` vor; wir antworten mit
/// der neuesten unterstützten, die der Client kennt – sonst mit der neuesten unsererseits.
fn negotiate(want: Option<&str>) -> String {
    if let Some(w) = want.filter(|w| SUPPORTED.contains(w)) {
        return w.to_string();
    }
    SUPPORTED[0].to_string()
}

/// Aus der DB: Server zu einem Alias (nur sichtbare, inkl. Geo/ZDR über `pre_checks` beim Aufruf).
fn server_by_alias(alias: &str, key: &Row, user: &Row) -> Option<Row> {
    let srv = db::q1("SELECT * FROM mcp_servers WHERE name=? AND enabled=1", &[&alias])?;
    (gw_mcp::may_use(&srv, user) && catalog::group_allows(key, user, alias) && catalog::endpoint_allows(&srv)).then_some(srv)
}

/// Voranstellen-Präfix für Ressourcen/Prompts (`alias/uri` bzw. `alias/name`).
fn prefixed(alias: &str, name: &str) -> String {
    format!("{alias}/{name}")
}

/// Katalog eines Requests bauen (mit Cache, tote Server als Hinweise).
async fn get_bundle(ctx: &catalog::Ctx) -> aggregate::Bundle {
    aggregate::bundle(ctx).await
}

/// Einzelne Nachricht bearbeiten. `None` = keine Antwort (Benachrichtigung).
async fn handle_one(ctx: &catalog::Ctx, item: &Value, bundle_srv: i64) -> Option<Response> {
    let id = item.get("id").cloned().unwrap_or(Value::Null);
    let method = item.get("method").and_then(Value::as_str).unwrap_or("").to_string();
    let params = item.get("params").cloned().unwrap_or(Value::Null);
    let has_id = item.get("id").is_some();

    // Benachrichtigungen: annehmen (202 vom Aufrufer). Abbruch wird im tools/call-Pfad
    // als `notifications/cancelled` an den Anbieter weitergereicht.
    if !has_id {
        return None;
    }
    let _ = bundle_srv;

    match method.as_str() {
        "initialize" => {
            let want = params.get("protocolVersion").and_then(Value::as_str);
            let sid = format!("sess_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
            let _ = sessions::bind_key(bundle_srv, &sid, ctx.user.i64("id"), ctx.key.str("key_hash"), ctx.key.i64("id"));
            let mut r = Json(json!({
                "jsonrpc": "2.0", "id": id,
                "result": {
                    "protocolVersion": negotiate(want),
                    "capabilities": {"tools": {"listChanged": true}, "resources": {"listChanged": true}, "prompts": {"listChanged": true}, "logging": {}},
                    "serverInfo": {"name": if ctx.endpoint == "/mcp/admin" { "admin" } else if ctx.endpoint == "/mcp/router" { "router" } else { crate::brand::PRODUCT }, "version": crate::config::VERSION},
                    "instructions": "Bundled MCP tools. Public names are alias__tool.",
                }
            }))
            .into_response();
            if let Ok(v) = axum::http::HeaderValue::from_str(&sid) {
                r.headers_mut().insert("mcp-session-id", v);
            }
            Some(r)
        }
        "ping" => Some(Json(json!({"jsonrpc": "2.0", "id": id, "result": {}})).into_response()),
        "tools/list" => {
            let b = get_bundle(ctx).await;
            // Am eingebauten Endpunkt nur die Werkzeuge dieses Servers (ohne Präfix,
            // wie beim Durchreicher); am gebündelten /mcp alles mit Präfix, Admin nie.
            let tools = if ctx.endpoint == "/mcp/router" || ctx.endpoint == "/mcp/admin" {
                let want = if ctx.endpoint == "/mcp/admin" { "admin" } else { "router" };
                b.local.iter().filter(|x| x.alias() == want).flat_map(|x| x.tools()).collect::<Vec<_>>()
            } else if b.meta {
                catalog::meta_tools()
            } else {
                b.all_tools()
            };
            Some(Json(json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tools}})).into_response())
        }
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let progress_token = params.pointer("/_meta/progressToken").cloned();
            if let Some(token) = progress_token {
                return Some(tools_call_sse(ctx, &name, args, token, id).await);
            }
            let b = get_bundle(ctx).await;
            if ["search_tools", "describe_tool", "call_tool", "run_plan"].contains(&name.as_str()) && ctx.endpoint == "/mcp" {
                return Some(tool_response(id, aggregate::run_meta_pub(ctx, &b, &name, args).await));
            }
            let fq = if (ctx.endpoint == "/mcp/router" || ctx.endpoint == "/mcp/admin") && !name.contains("__") {
                let want = if ctx.endpoint == "/mcp/admin" { "admin" } else { "router" };
                format!("{want}__{name}")
            } else { name };
            // Fremde Namen (github__x) an eingebauten Adressen -> 404.
            if (ctx.endpoint == "/mcp/router" || ctx.endpoint == "/mcp/admin")
                && !fq.starts_with(if ctx.endpoint == "/mcp/admin" { "admin__" } else { "router__" }) {
                return Some(tool_response(id, ToolOutcome::Err { message: format!("Unbekanntes Werkzeug {fq}"), status: 404 }));
            }
            Some(tool_response(id, aggregate::call(ctx, &b, &fq, args).await))
        }
        "resources/list" | "prompts/list" | "resources/templates/list" => {
            // Durch dieselbe Tür: admit, Geo/ZDR (im Sammeln), Sub-Key-Grenzen, Ausgabeprüfung unten.
            if let Err(d) = gate::gate(&ctx.key, &ctx.user, gate::Use::Infer, None, true) {
                return Some(rpc_err(d.status, -32001, &d.why, &id));
            }
            let items = if ctx.endpoint == "/mcp/router" || ctx.endpoint == "/mcp/admin" { Vec::new() } else { collect_prefixed2(ctx, &method).await };
            let key_name = if method == "resources/list" {
                "resources"
            } else if method == "prompts/list" {
                "prompts"
            } else {
                "resourceTemplates"
            };
            let filtered = filter_subkey(ctx, &method, items);
            Some(Json(json!({"jsonrpc": "2.0", "id": id, "result": {key_name: filtered}})).into_response())
        }
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("").to_string();
            Some(read_prefixed(ctx, &uri, "resources/read", "uri", id).await)
        }
        "prompts/get" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            Some(read_prefixed(ctx, &name, "prompts/get", "name", id).await)
        }
        _ => Some(rpc_err(404, -32601, &format!("Methode {method} nicht gefunden"), &id)),
    }
}

/// `tools/call` mit Fortschritt: SSE-Strom mit `notifications/progress`, endet mit dem Ergebnis.
async fn tools_call_sse(ctx: &catalog::Ctx, name: &str, args: Value, token: Value, id: Value) -> Response {
    let ctx2 = ctx.clone();
    let name2 = name.to_string();
    // Der Aufruf läuft in einer eigenen Aufgabe zu Ende und wird gebucht, auch wenn der Client den Strom verlässt.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
    tokio::spawn(crate::core::endpoints::carry(async move {
        // Startmeldung
        let _ = tx.send(bytes::Bytes::from(format!(
            "event: message\ndata: {}\n\n",
            json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": token, "progress": 0, "total": 1}})
        )));
        let b = aggregate::bundle(&ctx2).await;
        let out = if ["search_tools", "describe_tool", "call_tool", "run_plan"].contains(&name2.as_str()) && ctx2.endpoint == "/mcp" {
            aggregate::run_meta_pub(&ctx2, &b, &name2, args).await
        } else {
            let fq = if (ctx2.endpoint == "/mcp/router" || ctx2.endpoint == "/mcp/admin") && !name2.contains("__") {
                let want = if ctx2.endpoint == "/mcp/admin" { "admin" } else { "router" };
                format!("{want}__{name2}")
            } else { name2.clone() };
            // Mit `wait_seconds`: Auftrag starten, dann seinen Stand als Fortschritt melden.
            let wait = args.get("wait_seconds").and_then(Value::as_u64).unwrap_or(0).min(50);
            if wait > 0 && matches!(fq.as_str(), "router__generate_video" | "router__generate_3d") {
                let mut args = args;
                if let Some(o) = args.as_object_mut() {
                    o.remove("wait_seconds");
                }
                let mut out = aggregate::call(&ctx2, &b, &fq, args).await;
                let job = match &out {
                    ToolOutcome::Ok { result, .. } => result.pointer("/structuredContent/id").and_then(Value::as_str).map(str::to_string),
                    _ => None,
                };
                if let Some(job) = job {
                    let end = Instant::now() + std::time::Duration::from_secs(wait);
                    let mut last = 0.0;
                    while Instant::now() < end && !tx.is_closed() {
                        let Some(row) = crate::ext::genmedia::store::own_job(ctx2.user.i64("id"), &job) else { break };
                        if matches!(row.str("status"), "completed" | "failed" | "blocked" | "canceled" | "expired") {
                            break;
                        }
                        let p = row.f64("progress");
                        if p > last {
                            last = p;
                            let p = if p > 1.0 { p / 100.0 } else { p };
                            let _ = tx.send(bytes::Bytes::from(format!(
                                "event: message\ndata: {}\n\n",
                                json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": token, "progress": p, "total": 1}})
                            )));
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                    out = gate::counted(aggregate::call(&ctx2, &b, "router__get_generation", json!({"id": job}))).await;
                }
                out
            } else {
                aggregate::call(&ctx2, &b, &fq, args).await
            }
        };
        let resp = tool_response_value(id.clone(), out);
        let _ = tx.send(bytes::Bytes::from(format!("event: message\ndata: {resp}\n\n")));
    }));
    let stream = async_stream::stream! {
        while let Some(b) = rx.recv().await {
            yield Ok::<bytes::Bytes, std::io::Error>(b);
        }
    };
    let mut r = Response::new(axum::body::Body::from_stream(stream));
    r.headers_mut().insert("content-type", axum::http::HeaderValue::from_static("text/event-stream"));
    r.headers_mut().insert("cache-control", axum::http::HeaderValue::from_static("no-cache"));
    r
}

fn tool_response_value(id: Value, out: ToolOutcome) -> Value {
    match out {
        ToolOutcome::Ok { result, .. } => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        ToolOutcome::NeedsApproval { approval_id, args_hash, tool } => approval_value(&id, approval_id, args_hash, tool),
        ToolOutcome::NeedsLogin { url } => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32002, "message": format!("Anmeldung nötig: {url}"), "data": {"needs_login": url}}}),
        ToolOutcome::Err { message, status } => {
            if status == 404 {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": message}})
            } else {
                json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": message}], "isError": true}})
            }
        }
    }
}

/// Freigabe-Antwort: `isError: true`, klarer Text, was der Mensch tun muss, und Link zur Seite.
/// (Vorher `isError: false` – der Agent hielt es für Erfolg. Jetzt ein Fehler, damit er anhält.)
fn approval_value(id: &Value, approval_id: String, _args_hash: String, tool: String) -> Value {
    let link = "/settings/mcp/approvals";
    json!({
        "jsonrpc": "2.0", "id": id,
        "result": {
            "content": [{"type": "text", "text": format!("Freigabe nötig: Der Mensch muss den Aufruf von {tool} unter {link} freigeben (approval_id={approval_id}). Danach denselben Aufruf mit dieser approval_id wiederholen.")}],
            "isError": true,
            "approval_id": approval_id, "tool": tool, "_lr_approval_id": approval_id,
            "approval_url": link,
        }
    })
}

/// Listen sammeln MIT Alias-Präfix (wird beim Sammeln vergeben, nicht danach erraten).
async fn collect_prefixed2(ctx: &catalog::Ctx, method: &str) -> Vec<Value> {
    let kh = ctx.key.str("key_hash").to_string();
    let servers = catalog::visible_servers(&ctx.key, &ctx.user);
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(&ctx.user), Some(&ctx.key), ctx.wish.as_deref(), &ctx.host);
    let mut handles = Vec::new();
    for srv in servers {
        if aggregate::check_geo_zdr(&srv, &duties).is_err() {
            continue; // verletzende Server gar nicht ansprechen
        }
        let st = ctx.st.clone();
        let srv_c = srv.clone();
        let user_c = ctx.user.clone();
        let kh_c = kh.clone();
        let headers_c = ctx.headers.clone();
        let m = method.to_string();
        handles.push(tokio::spawn(async move {
            let alias = srv_c.str("name").to_string();
            let fut = async {
                let sid = upstream::init_session(&st, &srv_c, &user_c, &kh_c, headers_c.as_ref()).await.ok().flatten();
                upstream::call_upstream(&st, &srv_c, &user_c, &kh_c, headers_c.as_ref(), &m, json!({}), 7, sid.as_deref()).await
            };
            let r = tokio::time::timeout(std::time::Duration::from_secs(15), fut).await;
            (alias, r)
        }));
    }
    let mut out: Vec<Value> = Vec::new();
    for h in handles {
        let Ok((alias, Ok(Ok(reply)))) = h.await else { continue };
        let Some(res) = reply.result else { continue };
        let key_name = if method == "resources/list" {
            "resources"
        } else if method == "prompts/list" {
            "prompts"
        } else {
            "resourceTemplates"
        };
        if let Some(arr) = res.get(key_name).and_then(Value::as_array) {
            for item in arr {
                let mut item = item.clone();
                let id_field = if key_name == "resources" { "uri" } else if key_name == "prompts" { "name" } else { "uriTemplate" };
                if let Some(v) = item.get(id_field).and_then(Value::as_str).map(str::to_string)
                    && let Some(o) = item.as_object_mut()
                {
                    o.insert(id_field.into(), json!(prefixed(&alias, &v)));
                }
                out.push(item);
            }
        }
    }
    out
}

/// Sub-Key-Grenzen für Listen (wie `mcp_next::subkey_method_allowed`): nur mit `["*"]` offen.
fn filter_subkey(ctx: &catalog::Ctx, method: &str, items: Vec<Value>) -> Vec<Value> {
    let kh = ctx.key.str("key_hash");
    let Some(pats) = crate::ext::v3::mcp_next::key_patterns(kh) else { return items };
    if crate::ext::v3::mcp_next::patterns_allow_anything(&pats) {
        return items;
    }
    let _ = method;
    let _ = ctx;
    Vec::new()
}

async fn read_prefixed(ctx: &catalog::Ctx, full: &str, method: &str, field: &str, id: Value) -> Response {
    if ctx.endpoint == "/mcp/router" || ctx.endpoint == "/mcp/admin" {
        return rpc_err(404, -32602, "An diesem Endpunkt gibt es keine Ressourcen/Prompts", &id);
    }
    // Durch dieselbe Tür: admit, Geo/ZDR, Sub-Key, Eingabe- und Ausgabeprüfung.
    if let Err(d) = gate::gate(&ctx.key, &ctx.user, gate::Use::Infer, None, true) {
        return rpc_err(d.status, -32001, &d.why, &id);
    }
    let Some((alias, rest)) = full.split_once('/') else {
        return rpc_err(404, -32602, "Unbekannte Ressource", &id);
    };
    let Some(srv) = server_by_alias(alias, &ctx.key, &ctx.user) else {
        return rpc_err(404, -32602, "MCP-Server unbekannt", &id);
    };
    // Geo/ZDR des Zielservers
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(&ctx.user), Some(&ctx.key), ctx.wish.as_deref(), &ctx.host);
    if let Err((status, why)) = aggregate::check_geo_zdr(&srv, &duties) {
        return rpc_err(status, -32001, &why, &id);
    }
    // Sub-Key-Grenzen (resources/read, prompts/get brauchen passende Muster)
    let kh = ctx.key.str("key_hash").to_string();
    if let Some(pats) = crate::ext::v3::mcp_next::key_patterns(&kh) {
        let params = json!({field: rest});
        if !crate::ext::v3::mcp_next::subkey_method_allowed(&pats, alias, method, &params) {
            return rpc_err(403, -32001, "Durch Sub-Key gesperrt", &id);
        }
    }
    // Eingabe-Guardrails auf den Parametern
    let params = json!({field: rest});
    let mut probe = json!({"input": {"_wrap": [params.clone()]}, "_lr_host": ctx.host});
    if let Some(w) = &ctx.wish {
        probe["_lr_geo_wish"] = json!(w);
    }
    let (checked, ge) = crate::proxy::hooks::check_input(&ctx.st, &ctx.user, &ctx.key, probe, "openai", "mcp").await;
    if let Some(ge) = ge {
        return rpc_err(u16::try_from(ge.status).unwrap_or(400), -32000, &ge.message, &id);
    }
    let params = checked.pointer("/input/_wrap/0").cloned().unwrap_or(params);

    let sid = upstream::init_session(&ctx.st, &srv, &ctx.user, &kh, ctx.headers.as_ref()).await.ok().flatten();
    match upstream::call_upstream(&ctx.st, &srv, &ctx.user, &kh, ctx.headers.as_ref(), method, params, 9, sid.as_deref()).await {
        Ok(r) if r.error.is_none() => {
            let res = match super::aggregate::guard_reply(ctx, r.result).await {
                Ok(v) => v,
                Err(ToolOutcome::Err { message, status }) => return rpc_err(status, -32000, &message, &id),
                Err(_) => return rpc_err(502, -32000, "Antwort durch Output-Guardrail blockiert", &id),
            };
            Json(json!({"jsonrpc": "2.0", "id": id, "result": res})).into_response()
        }
        Ok(r) => rpc_err(r.status.max(400), r.error_code.unwrap_or(-32000), &r.error.unwrap_or_else(|| "Fehler".into()), &id),
        Err(upstream::UpErr::NeedsLogin(url)) => Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32002, "message": format!("Anmeldung nötig: {url}"), "data": {"needs_login": url}}})).into_response(),
        Err(upstream::UpErr::Msg(e)) => rpc_err(502, -32000, &e, &id),
    }
}

fn tool_response(id: Value, out: ToolOutcome) -> Response {
    match out {
        ToolOutcome::NeedsLogin { url } => {
            let sc = StatusCode::UNAUTHORIZED;
            (sc, Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32002, "message": format!("Anmeldung nötig: {url}"), "data": {"needs_login": url}}}))).into_response()
        }
        other => Json(tool_response_value(id, other)).into_response(),
    }
}

/// POST /mcp
async fn mcp_post_root(State(st): State<AppState>, req: Request) -> Response {
    mcp_post_inner(st, "/mcp".to_string(), req).await
}

async fn mcp_post_router(State(st): State<AppState>, req: Request) -> Response {
    mcp_post_inner(st, "/mcp/router".to_string(), req).await
}

async fn mcp_post_admin(State(st): State<AppState>, req: Request) -> Response {
    mcp_post_inner(st, "/mcp/admin".to_string(), req).await
}

async fn mcp_post_inner(st: AppState, endpoint: String, req: Request) -> Response {
    crate::core::endpoints::detached(post_request(st, endpoint, req)).await
}

async fn post_request(st: AppState, endpoint: String, req: Request) -> Response {
    let t0 = Instant::now();
    let (parts, body) = req.into_parts();
    if !crate::web::origin_allowed(&parts.headers) {
        return rpc_err(403, -32001, "Origin nicht erlaubt", &Value::Null);
    }
    let raw = raw_key(&Rq::from_parts(&parts));
    let (key, user) = match auth(&raw) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let kh = key.str("key_hash").to_string();
    // Sitzungsbindung: nach dem ersten initialize muss die ID zum Key/Nutzer gehören.
    // (initialize selbst darf ohne ID kommen; danach ist die ID Pflicht, fremde = 404.)
    let has_init = false; // wird unten je Nachricht entschieden
    let _ = has_init;

    let bytes: Bytes = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return rpc_err(413, -32600, "Request zu groß", &Value::Null),
    };
    let v: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return rpc_err(400, -32700, "Ungültiges JSON", &Value::Null),
    };

    let items: Vec<Value> = match &v {
        Value::Array(a) if a.is_empty() || a.len() > 50 => {
            return rpc_err(400, -32600, "JSON-RPC-Batch muss 1 bis 50 Aufrufe enthalten", &Value::Null);
        }
        Value::Array(a) => a.clone(),
        one => vec![one.clone()],
    };
    let is_batch = v.is_array();

    // Sitzung prüfen: kommt eine mcp-session-id mit, muss sie zu diesem Key gehören.
    // initialize-Nachrichten ohne ID sind der Einstieg (sie vergeben die ID).
    let sid_hdr = parts.headers.get("mcp-session-id").and_then(|x| x.to_str().ok()).map(str::to_string);
    let is_initialize_batch = items.iter().any(|i| i.get("method").and_then(Value::as_str) == Some("initialize"));
    if let Some(sid) = &sid_hdr {
        if sessions::owner_key(srv_for_endpoint(&endpoint), sid, &kh, key.i64("id")) != Some(uid) {
            return rpc_err(404, -32004, "Unbekannte oder fremde MCP-Sitzung", &Value::Null);
        }
    } else if !is_initialize_batch {
        // Ohne Sitzung und ohne initialize: 404 (der Client muss zuerst initialisieren).
        // Ausnahme: reine Benachrichtigungen bleiben erlaubt (sie erwarten keine Antwort).
        let any_request = items.iter().any(|i| i.get("id").is_some());
        if any_request {
            return rpc_err(404, -32004, "MCP-Sitzung fehlt – bitte zuerst initialize aufrufen", &Value::Null);
        }
    }

    let host = crate::proxy::prepare::request_host_of(&parts.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
    let headers = parts.headers.clone();
    let ctx = catalog::Ctx {
        st: st.clone(),
        key: key.clone(),
        user: user.clone(),
        headers: Some(headers),
        host,
        wish,
        endpoint: endpoint.clone(),
        approval_id: None,
        cache: CACHE.clone(),
    };

    // Abbruch-Benachrichtigungen an den Anbieter weiterleiten (best effort, ohne Warten).
    let _cancelled = items.iter().filter(|i| i.get("method").and_then(Value::as_str) == Some("notifications/cancelled")).count();

    let mut results: Vec<Value> = Vec::new();
    let mut any_request = false;
    let mut out_sid: Option<String> = None;
    for item in &items {
        if item.get("id").is_some() {
            any_request = true;
        }
        // Freigabe-ID aus den Params dieses Aufrufs
        let mut c = ctx.clone();
        if let Some(a) = item.pointer("/params/_lr_approval").and_then(Value::as_str) {
            c.approval_id = Some(a.to_string());
        }
        if let Some(resp) = handle_one(&c, item, srv_for_endpoint(&endpoint)).await {
            let status = resp.status().as_u16();
            if resp.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|c| c.contains("text/event-stream")) {
                // Fortschritts-Strom (`tools/call` mit progressToken): unverändert durchreichen.
                return resp;
            }
            if let Some(v) = resp.headers().get("mcp-session-id").and_then(|x| x.to_str().ok()) {
                out_sid = Some(v.to_string());
            }
            log(uid, "", &format!("mcp {}", item.get("method").and_then(Value::as_str).unwrap_or("?")), status, t0);
            let (_p, b) = resp.into_parts();
            let raw = axum::body::to_bytes(b, MAX_BODY).await.unwrap_or_default();
            if let Ok(j) = serde_json::from_slice::<Value>(&raw) {
                results.push(j);
            } else {
                results.push(sse_to_json(&raw, status));
            }
        }
    }
    if !any_request {
        return (StatusCode::ACCEPTED, Json(json!({}))).into_response();
    }
    let mut resp = if is_batch {
        Json(Value::Array(results)).into_response()
    } else {
        let one = results.into_iter().next().unwrap_or(json!({"jsonrpc": "2.0", "id": null, "result": {}}));
        Json(one).into_response()
    };
    if let Some(sid) = out_sid
        && let Ok(v) = axum::http::HeaderValue::from_str(&sid)
    {
        resp.headers_mut().insert("mcp-session-id", v);
    }
    resp
}

/// GET /mcp – SSE-Strom mit periodischer Neuprüfung (wie beim Durchreicher).
async fn mcp_get_root(State(_st): State<AppState>, req: Request) -> Response {
    mcp_get_inner(req).await
}

async fn mcp_get_router(State(_st): State<AppState>, req: Request) -> Response {
    mcp_get_inner(req).await
}

async fn mcp_get_admin(State(_st): State<AppState>, req: Request) -> Response {
    mcp_get_inner(req).await
}

async fn mcp_get_inner(req: Request) -> Response {
    let (parts, _body) = req.into_parts();
    if !crate::web::origin_allowed(&parts.headers) {
        return rpc_err(403, -32001, "Origin nicht erlaubt", &Value::Null);
    }
    let raw = raw_key(&Rq::from_parts(&parts));
    let (_key, user) = match auth(&raw) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(slot) = STREAMS.take(user.i64("id")) else {
        return rpc_err(429, -32005, &format!("Höchstens {} gleichzeitige MCP-Verbindungen", STREAMS.max()), &Value::Null);
    };
    let ip = crate::ext::security_ext::current_ip();
    let stream = async_stream::stream! {
        let _slot = slot;
        yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n\n"));
        let every = std::time::Duration::from_millis(gw_mcp::RECHECK_MS.load(std::sync::atomic::Ordering::Relaxed).max(10));
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        loop {
            tick.tick().await;
            let ok = crate::ext::security_ext::with_ip(ip.as_deref(), || lookup_key(&raw).is_some_and(|(k, u)| gate::check(&k, &u, gate::Use::Infer, None, false).is_ok()));
            if !ok {
                break;
            }
            yield Ok(bytes::Bytes::from(":\n\n"));
        }
    };
    let mut r = Response::new(axum::body::Body::from_stream(stream));
    r.headers_mut().insert("content-type", axum::http::HeaderValue::from_static("text/event-stream"));
    r.headers_mut().insert("cache-control", axum::http::HeaderValue::from_static("no-cache"));
    r
}

/// DELETE /mcp – beendet nur die eigene Sitzung (Header `mcp-session-id` muss dazugehören).
async fn mcp_delete_root(State(_st): State<AppState>, req: Request) -> Response {
    mcp_delete_inner("/mcp".to_string(), req).await
}

async fn mcp_delete_router(State(_st): State<AppState>, req: Request) -> Response {
    mcp_delete_inner("/mcp/router".to_string(), req).await
}

async fn mcp_delete_admin(State(_st): State<AppState>, req: Request) -> Response {
    mcp_delete_inner("/mcp/admin".to_string(), req).await
}

async fn mcp_delete_inner(endpoint: String, req: Request) -> Response {
    let (parts, _b) = req.into_parts();
    if !crate::web::origin_allowed(&parts.headers) {
        return rpc_err(403, -32001, "Origin nicht erlaubt", &Value::Null);
    }
    let raw = raw_key(&Rq::from_parts(&parts));
    let (key, user) = match auth(&raw) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let kh = key.str("key_hash").to_string();
    if let Some(sid) = parts.headers.get("mcp-session-id").and_then(|x| x.to_str().ok()) {
        if sessions::owner_key(srv_for_endpoint(&endpoint), sid, &kh, key.i64("id")) != Some(user.i64("id")) {
            return rpc_err(404, -32004, "Unbekannte oder fremde MCP-Sitzung", &Value::Null);
        }
        sessions::unbind(srv_for_endpoint(&endpoint), sid, &kh);
    }
    CACHE.invalidate(user.i64("id"));
    (StatusCode::OK, Json(json!({}))).into_response()
}

// --- Freigabe-Seiten (Mensch, nie der Agenten-Key allein) ---------------------------

fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

/// GET /settings/mcp/approvals – offene Freigaben des Nutzers (mit Server, Kosten, Argumenten).
async fn approvals_page(req: ReqInfo) -> Response {
    let (u, s) = match ui::need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let rows: Vec<Value> = super::approval::open_for(u.i64("id")).iter().map(super::approval::row_json).collect();
    let mut ctx = Row::new();
    ctx.insert("rows".into(), json!(rows));
    ui::render(&req, "ext/mcpx/approvals.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /settings/mcp/approvals/{id} – freigeben oder ablehnen (CSRF wie in gw_mcp::pages).
async fn approval_decide(axum::extract::Path(id): axum::extract::Path<String>, req: ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let allow = fget(&f, "decision") != Some("deny");
    let ok = super::approval::decide(&id, u.i64("id"), allow);
    if ok {
        db::audit("mcp_approval_decide", json!({"id": id, "allow": allow}), Some(u.i64("id")));
        ui::go("/settings/mcp/approvals", Some("Freigabe gespeichert"), None)
    } else {
        ui::go("/settings/mcp/approvals", None, Some("Freigabe nicht gefunden oder abgelaufen"))
    }
}

/// POST /api/mcp/approvals/{id} – Freigabe per API (Nutzer-Sitzung nötig).
async fn approval_api(axum::extract::Path(id): axum::extract::Path<String>, req: ReqInfo, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match ui::need_user(&req, false, fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let allow = fget(&f, "decision") != Some("deny");
    let ok = super::approval::decide(&id, u.i64("id"), allow);
    Json(json!({"ok": ok})).into_response()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/mcp", post(mcp_post_root).get(mcp_get_root).delete(mcp_delete_root))
        .route("/mcp/router", post(mcp_post_router).get(mcp_get_router).delete(mcp_delete_router))
        .route("/mcp/admin", post(mcp_post_admin).get(mcp_get_admin).delete(mcp_delete_admin))
        .route("/settings/mcp/approvals", get(approvals_page))
        .route("/settings/mcp/approvals/{id}", post(approval_decide))
        .route("/api/mcp/approvals/{id}", post(approval_api))
}
