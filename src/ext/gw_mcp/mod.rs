//! Port von app/ext/gw_mcp.py – MCP-Gateway: Admin registriert MCP-Server (Streamable HTTP), Nutzer greifen über
//! /mcp/<name> mit ihrem Key zu. Weitergereicht werden nur die MCP-Header; die Client-Authorization geht nie an den
//! Upstream – stattdessen der hinterlegte Auth-Header. Geloggt wird pro Aufruf nur JSON-RPC-Methode, Status, Dauer.
pub mod pages;

use std::sync::LazyLock;
use std::time::Instant;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use regex::Regex;
use serde_json::{Value, json};

use crate::core::key::{lookup_key, touch_key};
use crate::db::{self, Row, RowExt};
use crate::proxy::util::{now, raw_key};
use crate::proxy::Rq;
use crate::security::decrypt;
use crate::state::AppState;

/// Request-Header, die an den Upstream gehen (Client-Authorization nie).
const FWD_REQ: &[&str] = &["mcp-session-id", "mcp-protocol-version", "accept", "content-type", "last-event-id"];
/// Response-Header, die zum Client zurückgehen.
const FWD_RESP: &[&str] = &["content-type", "mcp-session-id", "mcp-protocol-version", "cache-control"];
/// Maximale Request-Body-Größe (Python gw_mcp.MAX_BODY).
const MAX_BODY: usize = 4_000_000;
pub const PROTOCOL_VERSION: &str = "2025-06-18";

pub(crate) static HDR_NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9-]{1,64}$").expect("static regex"));
/// Zeichen, die aus Tool-/Methodennamen im Log entfernt werden.
static LOG_NAME_STRIP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\w.:/-]").expect("static regex"));

/// JSON-RPC-Fehler mit HTTP-Status (wie Python `_rpc_err`).
pub fn rpc_err(status: u16, msg: &str) -> Response {
    rpc_err_code(status, msg, -32000)
}

fn rpc_err_code(status: u16, msg: &str, code: i64) -> Response {
    let sc = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (sc, Json(json!({"jsonrpc": "2.0", "id": null, "error": {"code": code, "message": msg}}))).into_response()
}

/// Grobe Entsprechung der Python-Ausnahmeklasse (nur für Log und Meldung).
fn err_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "TimeoutException"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "RequestError"
    }
}

/// Erlaubte Nutzer-IDs aus `allowed_user_ids` (JSON-Liste); kaputtes JSON → leer.
pub fn allowed_ids(srv: &Row) -> Vec<i64> {
    let raw = srv.str("allowed_user_ids").to_string();
    let Ok(v) = serde_json::from_str::<Value>(if raw.is_empty() { "[]" } else { &raw }) else {
        return Vec::new();
    };
    v.as_array()
        .map(|a| a.iter().filter_map(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))).collect())
        .unwrap_or_default()
}

/// Darf der Nutzer den Server nutzen? Admin, `allow_all` oder explizit freigegeben (Server muss aktiv sein).
pub fn may_use(srv: &Row, user: &Row) -> bool {
    if !srv.bool("enabled") {
        return false;
    }
    user.str("role") == "admin" || srv.bool("allow_all") || allowed_ids(srv).contains(&user.i64("id"))
}

/// Auth-Header des Servers als (Name, Wert) – nur bei Format „Name: Wert“ mit gültigem Namen und Wert.
pub(crate) fn auth_header(srv: &Row) -> Option<(String, String)> {
    let raw = decrypt(srv.opt_str("auth_header_enc"));
    let (n, v) = raw.split_once(':')?;
    let (n, v) = (n.trim(), v.trim());
    (HDR_NAME_RE.is_match(n) && !v.is_empty()).then(|| (n.to_string(), v.to_string()))
}

/// Case-insensitiv setzen (ersetzt vorhandene Einträge).
fn set_header(h: &mut Vec<(String, String)>, k: &str, v: &str) {
    h.retain(|(x, _)| !x.eq_ignore_ascii_case(k));
    h.push((k.to_owned(), v.to_owned()));
}

const SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(12 * 3600);
const MAX_SESSIONS: usize = 20_000;

type SessionMap = std::collections::HashMap<(i64, String), (i64, Instant)>;

/// `(Server-ID, Upstream-Session)` → `(Nutzer-ID, letzter Zugriff)`: eine Session gehört pro Server genau dem Nutzer, der sie eröffnet hat (R4-9).
static SESSIONS: LazyLock<std::sync::Mutex<SessionMap>> =
    LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn session_owner(srv_id: i64, sid: &str) -> Option<i64> {
    let mut m = SESSIONS.lock().ok()?;
    let key = (srv_id, sid.to_string());
    let &(uid, at) = m.get(&key)?;
    if at.elapsed() > SESSION_TTL {
        m.remove(&key);
        return None;
    }
    m.insert(key, (uid, Instant::now()));
    Some(uid)
}

const MAX_MCP_CONN_PER_USER: i64 = 8;
static MCP_CONN: LazyLock<std::sync::Mutex<std::collections::HashMap<i64, i64>>> =
    LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

struct McpConnGuard(i64);
impl Drop for McpConnGuard {
    fn drop(&mut self) {
        let mut m = MCP_CONN.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = m.get_mut(&self.0) {
            *v = (*v - 1).max(0);
            if *v == 0 {
                m.remove(&self.0);
            }
        }
    }
}

/// Bindet eine MCP-Session pro `(srv_id, sid)` an `uid`. Überschreibt NIE eine aktive Session eines anderen Nutzers.
fn bind_session(sid: &str, uid: i64, srv_id: i64) -> bool {
    let mut m = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let key = (srv_id, sid.to_string());
    if let Some(&(owner, at)) = m.get(&key)
        && now.duration_since(at) <= SESSION_TTL
        && owner != uid
    {
        return false;
    }
    if m.len() >= MAX_SESSIONS {
        m.retain(|_, v| now.duration_since(v.1) <= SESSION_TTL);
        if m.len() >= MAX_SESSIONS {
            let mut by_age: Vec<((i64, String), Instant)> = m.iter().map(|(k, v)| (k.clone(), v.1)).collect();
            by_age.sort_by_key(|(_, t)| *t);
            let drop_n = (MAX_SESSIONS / 4).max(1);
            for (k, _) in by_age.into_iter().take(drop_n) {
                m.remove(&k);
            }
        }
    }
    m.insert(key, (uid, now));
    true
}

pub(crate) fn clear_server_sessions(srv_id: i64) {
    if let Ok(mut m) = SESSIONS.lock() {
        m.retain(|(s, _), _| *s != srv_id);
    }
}

fn unbind_session(sid: &str, srv_id: i64) {
    if let Ok(mut m) = SESSIONS.lock() {
        m.remove(&(srv_id, sid.to_string()));
    }
}

/// Upstream-Header: Nur MCP-Header aus dem Request, dann der hinterlegte Auth-Header (überschreibt gleichnamige).
/// Die Session-ID kommt nur durch, wenn sie zu diesem Nutzer/Server gehört (`sid`).
pub(crate) fn upstream_headers(srv: &Row, req: Option<&HeaderMap>, sid: Option<&str>) -> Vec<(String, String)> {
    let mut h = vec![("accept-encoding".to_string(), "identity".to_string())];
    if let Some(rh) = req {
        for &k in FWD_REQ {
            if k == "mcp-session-id" {
                continue; // gezielt unten gesetzt (oder gar nicht)
            }
            if let Some(v) = rh.get(k).and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty()) {
                set_header(&mut h, k, v);
            }
        }
    }
    if let Some(sid) = sid {
        set_header(&mut h, "mcp-session-id", sid);
    }
    if let Some((n, v)) = auth_header(srv) {
        set_header(&mut h, &n, &v);
    }
    h
}

/// JSON-RPC-Methode für das Log (bei tools/call + Tool-Name, bei Batches die ersten drei) – keine Inhalte.
pub fn rpc_method(raw: &[u8]) -> String {
    let Ok(d) = serde_json::from_slice::<Value>(raw) else {
        return "invalid-json".into();
    };
    if let Value::Array(items) = &d {
        let mut s = items.iter().take(3).map(one).collect::<Vec<_>>().join(", ");
        if items.len() > 3 {
            s.push_str(" …");
        }
        return s;
    }
    one(&d)
}

fn one(x: &Value) -> String {
    let Some(o) = x.as_object() else {
        return "?".into();
    };
    let base = o
        .get("method")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(if o.contains_key("result") || o.contains_key("error") { "response" } else { "?" });
    let mut m: String = base.chars().take(60).collect();
    if matches!(m.as_str(), "tools/call" | "prompts/get")
        && let Some(name) = o.get("params").and_then(|p| p.get("name")).and_then(Value::as_str).filter(|s| !s.is_empty())
    {
        let clean: String = LOG_NAME_STRIP.replace_all(name, "").chars().take(60).collect();
        m.push(' ');
        m.push_str(&clean);
    }
    m
}

/// Log-Eintrag (Fehler beim Loggen dürfen den Request nie kippen).
fn log(uid: i64, server: &str, method: &str, status: u16, t0: Instant) {
    let ms = t0.elapsed().as_millis() as i64;
    let m: String = method.chars().take(140).collect();
    let _ = db::try_ex(
        "INSERT INTO mcp_log(ts, user_id, server, method, status, ms) VALUES(?,?,?,?,?,?)",
        &[&now(), &uid, &server, &m, &(status as i64), &ms],
    );
}

/// Authentifizierung für MCP über die zentrale Key-Prüfung (inkl. Team-/Org-Sperren und Management-Key-Verbot).
fn auth(parts: &axum::http::request::Parts) -> Result<(Row, Row), Response> {
    let rq = Rq::from_parts(parts);
    let Some((key, user)) = lookup_key(&raw_key(&rq)) else {
        return Err(rpc_err(401, "Ungültiger API-Key (Authorization: Bearer sk-lr-…)"));
    };
    if let Err(d) = crate::core::gate::gate(&key, &user, crate::core::gate::Use::Infer, None, true) {
        return Err(rpc_err(d.status, &d.why));
    }
    touch_key(key.i64("id"));
    Ok((key, user))
}

async fn mcp_proxy(State(st): State<AppState>, Path(name): Path<String>, req: Request) -> Response {
    let t0 = Instant::now();
    let (parts, body) = req.into_parts();
    let (key, user) = match auth(&parts) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let uid = user.i64("id");
    let _conn_guard = {
        let mut m = MCP_CONN.lock().unwrap_or_else(|e| e.into_inner());
        let cur = m.get(&uid).copied().unwrap_or(0);
        if cur >= MAX_MCP_CONN_PER_USER {
            return rpc_err(429, &format!("Höchstens {MAX_MCP_CONN_PER_USER} gleichzeitige MCP-Verbindungen"));
        }
        *m.entry(uid).or_insert(0) += 1;
        McpConnGuard(uid)
    };
    let method = parts.method.clone();
    let Some(srv) = db::q1("SELECT * FROM mcp_servers WHERE name=?", &[&name]) else {
        log(uid, &name, method.as_str(), 404, t0);
        return rpc_err(404, "MCP-Server unbekannt");
    };
    if !may_use(&srv, &user) {
        log(uid, &name, method.as_str(), 403, t0);
        return rpc_err(403, "MCP-Server für deinen Account nicht freigegeben");
    }
    // R4-9: Session-ID des Clients nur weiterreichen, wenn die Session diesem Nutzer/Server gehört
    let srv_id = srv.i64("id");
    let fwd_sid: Option<String> = parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .filter(|sid| session_owner(srv_id, sid) == Some(uid))
        .map(str::to_string);

    let mut called_tools: Vec<String> = Vec::new();
    // POST: Body begrenzen und JSON-RPC-Methode für das Log bestimmen
    let mut raw: Vec<u8> = Vec::new();
    let mut log_method = method.as_str().to_owned();
    // Datenresidenz- & ZDR-Prüfung analog a2a.rs für ALLE Methoden (GET SSE, POST, DELETE — Fail-Closed!).
    {
        let host = crate::proxy::prepare::request_host_of(&parts.headers);
        let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
        let duties = crate::proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
        if duties.unknown || duties.conflict {
            return rpc_err(400, "Ungültige Datenresidenz");
        }
        let srv_geo = crate::db::get_setting("mcp_default_geo");
        let mg = if srv_geo.trim().is_empty() { "global" } else { srv_geo.trim() };
        let geo_ok = match duties.canon().as_str() {
            "local" => mg == "local",
            "eu" => matches!(mg, "eu" | "local"),
            "eu+local" => mg == "local",
            "" => true,
            other => mg == other,
        };
        if duties.is_restricted() && !geo_ok {
            return rpc_err(403, "MCP-Server verletzt Datenresidenz-Pflicht");
        }
        if crate::core::endpoints::current().is_some_and(|ep| ep.zdr) && crate::db::get_setting("mcp_default_zdr") != "1" {
            return rpc_err(403, "MCP-Server verletzt ZDR-Pflicht dieses Endpoints");
        }
        if !(user.str("role") == "admin" && !crate::ext::v3::ephemeral::is_ephemeral_key_row(&key))
            && !crate::ext::v3::access_groups::allows_mcp(key.i64("id"), user.i64("id"), &name)
        {
            return rpc_err(403, "MCP-Server durch zugewiesene Access Group gesperrt");
        }
    }
    if method == Method::POST {
        raw = match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(b) => b.to_vec(),
            Err(_) => return rpc_err(413, "Request zu groß"),
        };
        log_method = rpc_method(&raw);
        if let Some(tool) = log_method.strip_prefix("tools/call ")
            && !crate::ext::v3::mcp_next::key_tool_allowed(key.str("key_hash"), &name, tool)
        {
            return rpc_err(403, "MCP-Tool durch Ephemeral-Sub-Key-Allowlist gesperrt");
        }
        let mut j = match serde_json::from_slice::<serde_json::Value>(&raw) {
            Ok(v) => v,
            Err(_) => return rpc_err(400, "Ungültiges JSON im MCP-POST-Body"),
        };
        {
            let host = crate::proxy::prepare::request_host_of(&parts.headers);
            let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
            let mut changed = false;
            match &mut j {
                serde_json::Value::Object(obj) => {
                    if obj.get("method").and_then(serde_json::Value::as_str) == Some("tools/call")
                        && let Some(tool) = obj.get("params").and_then(|p| p.get("name")).and_then(serde_json::Value::as_str)
                    {
                        if !crate::ext::v3::mcp_next::key_tool_allowed(key.str("key_hash"), &name, tool) {
                            return rpc_err(403, "MCP-Tool durch Ephemeral-Sub-Key-Allowlist gesperrt");
                        }
                        called_tools.push(tool.to_string());
                    }
                    if let Some(params) = obj.get("params").cloned() {
                        let mut probe = serde_json::json!({"input": params, "_lr_host": host});
                        if let Some(w) = &wish {
                            probe["_lr_geo_wish"] = serde_json::json!(w);
                        }
                        let (checked, ge) = crate::proxy::hooks::check_input(&st, &user, &key, probe, "openai", "mcp").await;
                        if let Some(ge) = ge {
                            return rpc_err(u16::try_from(ge.status).unwrap_or(400), &ge.message);
                        }
                        if let Some(new_p) = checked.get("input") {
                            obj.insert("params".into(), new_p.clone());
                            changed = true;
                        }
                    }
                }
                serde_json::Value::Array(items) => {
                    for item in items.iter_mut() {
                        let Some(obj) = item.as_object_mut() else {
                            return rpc_err(400, "Ungültiges JSON-RPC-Batch-Element");
                        };
                        if obj.get("method").and_then(serde_json::Value::as_str) == Some("tools/call")
                            && let Some(tool) = obj.get("params").and_then(|p| p.get("name")).and_then(serde_json::Value::as_str)
                        {
                            if !crate::ext::v3::mcp_next::key_tool_allowed(key.str("key_hash"), &name, tool) {
                                return rpc_err(403, "MCP-Tool im Batch durch Ephemeral-Sub-Key-Allowlist gesperrt");
                            }
                            called_tools.push(tool.to_string());
                        }
                        if let Some(params) = obj.get("params").cloned() {
                            let mut probe = serde_json::json!({"input": params, "_lr_host": host});
                            if let Some(w) = &wish {
                                probe["_lr_geo_wish"] = serde_json::json!(w);
                            }
                            let (checked, ge) = crate::proxy::hooks::check_input(&st, &user, &key, probe, "openai", "mcp").await;
                            if let Some(ge) = ge {
                                return rpc_err(u16::try_from(ge.status).unwrap_or(400), &ge.message);
                            }
                            if let Some(new_p) = checked.get("input") {
                                obj.insert("params".into(), new_p.clone());
                                changed = true;
                            }
                        }
                    }
                }
                _ => {}
            }
            if changed && let Ok(v) = serde_json::to_vec(&j) {
                raw = v;
            }
        }
    }

    // Client-Query-Strings niemals blind an die Admin-konfigurierte Upstream-URL anhängen (HPP-Schutz!).
    let url = srv.str("url").to_string();
    let Ok(parsed_url) = url::Url::parse(&url) else {
        log(uid, &name, &log_method, 502, t0);
        return rpc_err(502, "MCP-Server-URL ist ungültig");
    };
    if let Err(why) = crate::net::public::check_url(&parsed_url) {
        log(uid, &name, &log_method, 403, t0);
        return rpc_err(403, &format!("MCP-Server-Ziel blockiert ({why})"));
    }

    // SSRF- & DNS-Rebinding-Schutz: öffentliche Ziele über GuardResolver (blockiert Link-Local/Metadata/Private-IPs außer LR_FETCH_ALLOW_HOSTS).
    let mcp_client = crate::net::public::client();
    let mut rb = mcp_client.request(method.clone(), parsed_url.as_str()).timeout(std::time::Duration::from_secs(60));
    for (k, v) in upstream_headers(&srv, Some(&parts.headers), fwd_sid.as_deref()) {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if method == Method::POST {
        rb = rb.body(raw.clone());
    }
    let up = match rb.send().await {
        Ok(u) => u,
        Err(e) => {
            log(uid, &name, &log_method, 502, t0);
            return rpc_err(502, &format!("MCP-Server nicht erreichbar ({})", err_name(&e)));
        }
    };
    let status = up.status().as_u16();
    let resp_sid = up.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
    log(uid, &name, &log_method, status, t0);
    if matches!(status, 401 | 403 | 407) {
        // WWW-Authenticate des Upstreams nie weiterreichen (Client würde sonst OAuth beim Upstream versuchen)
        return rpc_err(502, "MCP-Server hat die Anmeldung abgelehnt – Admin muss den Auth-Header prüfen");
    }

    let mut hdrs = HeaderMap::new();
    for &k in FWD_RESP {
        if let Some(v) = up.headers().get(k) {
            hdrs.insert(HeaderName::from_static(k), v.clone());
        }
    }
    let is_sse = up
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.contains("text/event-stream"));
    if is_sse {
        hdrs.entry("cache-control").or_insert(HeaderValue::from_static("no-cache"));
        hdrs.insert(HeaderName::from_static("x-accel-buffering"), HeaderValue::from_static("no"));
    }
    let mut resp = Response::new(Body::from_stream(async_stream::stream! {
        use futures::StreamExt;
        let _guard = _conn_guard;
        let mut s = up.bytes_stream();
        while let Some(chunk) = s.next().await {
            yield chunk;
        }
    }));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    *resp.headers_mut() = hdrs;
    if !called_tools.is_empty() {
        let args_s = String::from_utf8_lossy(&raw).into_owned();
        let ms = t0.elapsed().as_millis() as i64;
        for tool in called_tools {
            crate::ext::v3::mcp_next::log_tool_call(uid, key.i64("id"), &name, &tool, &args_s, i64::from(status), ms);
        }
    }
    // Session an diesen Nutzer binden; nach erfolgreichem DELETE wieder lösen
    if method == Method::DELETE && status < 400 {
        if let Some(sid) = &fwd_sid {
            unbind_session(sid, srv_id);
        }
    } else if let Some(sid) = &resp_sid
        && !bind_session(sid, uid, srv_id)
    {
        return rpc_err(502, "MCP-Session-ID-Konflikt mit einem anderen Nutzer");
    }
    resp
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/mcp/{name}", get(mcp_proxy).post(mcp_proxy).delete(mcp_proxy))
        .merge(pages::router())
}
