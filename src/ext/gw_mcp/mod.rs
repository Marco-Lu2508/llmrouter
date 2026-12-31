//! Port von app/ext/gw_mcp.py – MCP-Gateway: Admin registriert MCP-Server (Streamable HTTP), Nutzer greifen über
//! /mcp/<name> mit ihrem Key zu. Weitergereicht werden nur die MCP-Header; die Client-Authorization geht nie an den
//! Upstream – stattdessen der hinterlegte Auth-Header. Geloggt wird pro Aufruf nur JSON-RPC-Methode, Status, Dauer.
pub mod guard;
pub mod pages;
pub mod sessions;

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use regex::Regex;
use serde_json::{Value, json};

use crate::core::gate;
use crate::core::key::{lookup_key, touch_key};
use crate::db::{self, Row, RowExt};
use crate::ext::v3::output_guard;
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
/// So viele Aufrufe darf ein JSON-RPC-Batch enthalten.
const MAX_BATCH: usize = 50;
/// So lange darf der Server bis zum Beginn seiner Antwort brauchen, ohne Stream bis zu ihrem Ende. Streams selbst haben
/// keine Grenze für die Gesamtdauer, nur die des HTTP-Clients für Stille.
const REPLY_TIMEOUT: Duration = Duration::from_secs(300);
/// So oft (ms) prüft ein offener Stream, ob Key, Nutzer und Freigabe noch gelten.
pub static RECHECK_MS: AtomicU64 = AtomicU64::new(60_000);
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

/// Authentifizierung für MCP über die zentrale Key-Prüfung (inkl. Team-/Org-Sperren und Management-Key-Verbot). Zählt noch
/// nichts – das macht `admit`, wenn der Request alle Prüfungen bestanden hat.
fn auth(raw: &str) -> Result<(Row, Row), Response> {
    let Some((key, user)) = lookup_key(raw) else {
        return Err(rpc_err(401, "Ungültiger API-Key (Authorization: Bearer sk-lr-…)"));
    };
    if let Err(d) = gate::check(&key, &user, gate::Use::Infer, None, false) {
        return Err(rpc_err(d.status, &d.why));
    }
    touch_key(key.i64("id"));
    Ok((key, user))
}

/// Zählt den Request auf Requests/Minute und das Kontingent eines Sub-Keys.
fn admit(key: &Row, user: &Row) -> Result<(), Response> {
    gate::gate(key, user, gate::Use::Infer, None, true).map_err(|d| rpc_err(d.status, &d.why))
}

/// Access Group des Keys bzw. Nutzers. Admins sind ausgenommen, ihre Sub-Keys nicht.
fn group_allows(key: &Row, user: &Row, server: &str) -> bool {
    (user.str("role") == "admin" && !crate::ext::v3::ephemeral::is_ephemeral_key_row(key)) || crate::ext::v3::access_groups::allows_mcp(key.i64("id"), user.i64("id"), server)
}

/// Gilt alles noch, was beim Öffnen des Streams galt? `ip` stammt vom Öffnen: Der Request-Kontext endet mit dem Handler,
/// ohne ihn bliebe die IP-Allowlist des Keys ungeprüft.
fn still_allowed(raw: &str, server: &str, ip: Option<&str>) -> bool {
    use crate::ext::security_ext::CLIENT_IP;
    match ip {
        Some(ip) => CLIENT_IP.sync_scope(ip.to_string(), || access_ok(raw, server)),
        None => access_ok(raw, server),
    }
}

fn access_ok(raw: &str, server: &str) -> bool {
    let Some((key, user)) = lookup_key(raw) else { return false };
    gate::check(&key, &user, gate::Use::Infer, None, false).is_ok()
        && db::q1("SELECT * FROM mcp_servers WHERE name=?", &[&server]).is_some_and(|s| may_use(&s, &user))
        && group_allows(&key, &user, server)
}

async fn mcp_proxy(State(st): State<AppState>, Path(name): Path<String>, req: Request) -> Response {
    let t0 = Instant::now();
    let (parts, body) = req.into_parts();
    let raw_key = raw_key(&Rq::from_parts(&parts));
    let (key, user) = match auth(&raw_key) {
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
    let kh = crate::db::RowExt::str(&key, "key_hash");
    // Session gehört genau diesem Schlüsselpaar: Sub-Key-Sessions sind an ihren Hash gebunden.
    let fwd_sid: Option<String> = parts
        .headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .filter(|sid| sessions::owner(srv_id, sid, kh) == Some(uid))
        .map(str::to_string);

    let mut called_tools: Vec<String> = Vec::new();
    // Muster dieses Sub-Keys (None = normaler Key, keine Beschränkung).
    let sub_patterns: Option<Vec<String>> = crate::ext::v3::mcp_next::key_patterns(kh);
    // POST: Body begrenzen und JSON-RPC-Methode für das Log bestimmen
    let mut raw: Vec<u8> = Vec::new();
    let mut log_method = method.as_str().to_owned();
    // Datenresidenz- & ZDR-Prüfung analog a2a.rs für ALLE Methoden (GET SSE, POST, DELETE — Fail-Closed!).
    {
        let host = crate::proxy::prepare::request_host_of(&parts.headers);
        let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
        let duties = crate::proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
        if let Err((status, why)) = crate::ext::v3::residency::check(crate::ext::v3::residency::Service::Mcp, &duties) {
            return rpc_err(status, why);
        }
        if !group_allows(&key, &user, &name) {
            return rpc_err(403, "MCP-Server durch zugewiesene Access Group gesperrt");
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

    if method == Method::POST {
        raw = match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(b) => b.to_vec(),
            Err(_) => return rpc_err(413, "Request zu groß"),
        };
        log_method = rpc_method(&raw);
        let mut j = match serde_json::from_slice::<serde_json::Value>(&raw) {
            Ok(v) => v,
            Err(_) => return rpc_err(400, "Ungültiges JSON im MCP-POST-Body"),
        };
        {
            let host = crate::proxy::prepare::request_host_of(&parts.headers);
            let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
            // Einzelner Aufruf und Batch laufen gleich: Tool-Freigaben je Aufruf, Guardrails einmal über alle `params` –
            // sonst löst ein Batch je Element eigene Aufrufe an Moderation und externe Guardrails aus.
            let items: &mut [serde_json::Value] = match &mut j {
                serde_json::Value::Array(a) if a.is_empty() || a.len() > MAX_BATCH => {
                    return rpc_err(400, &format!("JSON-RPC-Batch muss 1 bis {MAX_BATCH} Aufrufe enthalten"));
                }
                serde_json::Value::Array(a) => a,
                one => std::slice::from_mut(one),
            };
            let mut params: Vec<serde_json::Value> = Vec::new();
            for item in items.iter() {
                let Some(obj) = item.as_object() else {
                    return rpc_err(400, "Ungültiges JSON-RPC-Batch-Element");
                };
                let meth = obj.get("method").and_then(serde_json::Value::as_str).unwrap_or("").to_string();
                // Sub-Keys: JEDE Methode prüfen (tools/call, resources/read, prompts/get, Listen ...).
                if let Some(pats) = &sub_patterns {
                    let prm = obj.get("params").cloned().unwrap_or(serde_json::Value::Null);
                    if !crate::ext::v3::mcp_next::subkey_method_allowed(pats, &name, &meth, &prm) {
                        return rpc_err(403, "MCP-Methode durch Ephemeral-Sub-Key-Allowlist gesperrt");
                    }
                }
                if meth == "tools/call"
                    && let Some(tool) = item.pointer("/params/name").and_then(serde_json::Value::as_str)
                {
                    called_tools.push(tool.to_string());
                }
                params.extend(obj.get("params").cloned());
            }
            if let Err(e) = admit(&key, &user) {
                return e;
            }
            if !params.is_empty() {
                let mut probe = serde_json::json!({"input": {"_wrap": params}, "_lr_host": host});
                if let Some(w) = &wish {
                    probe["_lr_geo_wish"] = serde_json::json!(w);
                }
                let (mut checked, ge) = crate::proxy::hooks::check_input(&st, &user, &key, probe, "openai", "mcp").await;
                if let Some(ge) = ge {
                    return rpc_err(u16::try_from(ge.status).unwrap_or(400), &ge.message);
                }
                let Some(serde_json::Value::Array(done)) = checked.pointer_mut("/input/_wrap").map(serde_json::Value::take) else {
                    return rpc_err(500, "Guardrail-Ergebnis unvollständig");
                };
                let slots = items.iter_mut().filter_map(|i| i.get_mut("params"));
                for (slot, new) in slots.zip(done) {
                    *slot = new;
                }
                raw = j.to_string().into_bytes();
            }
        }
    } else {
        // GET (SSE-Stream) / DELETE: gehört zur eigenen Session. Ein Sub-Key ohne jede Freigabe hat hier nichts zu suchen.
        if let Some(pats) = &sub_patterns
            && !crate::ext::v3::mcp_next::grants_anything(pats)
        {
            return rpc_err(403, "MCP-Zugriff durch Ephemeral-Sub-Key-Allowlist gesperrt");
        }
        if let Err(e) = admit(&key, &user) {
            return e;
        }
    }

    // SSRF- & DNS-Rebinding-Schutz: öffentliche Ziele über GuardResolver (blockiert Link-Local/Metadata/Private-IPs außer LR_FETCH_ALLOW_HOSTS).
    let mcp_client = crate::net::public::client();
    let mut rb = mcp_client.request(method.clone(), parsed_url.as_str());
    for (k, v) in upstream_headers(&srv, Some(&parts.headers), fwd_sid.as_deref()) {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if method == Method::POST {
        rb = rb.body(raw.clone());
    }
    let up = match tokio::time::timeout(REPLY_TIMEOUT, rb.send()).await {
        Ok(Ok(u)) => u,
        other => {
            log(uid, &name, &log_method, 502, t0);
            let why = other.map_or("TimeoutException", |r| r.err().map_or("RequestError", |e| err_name(&e)));
            return rpc_err(502, &format!("MCP-Server nicht erreichbar ({why})"));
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
    let only_tools = sub_patterns.map(|p| guard::ToolFilter { patterns: p, server: name.clone() });
    let mut checker = (output_guard::enabled() || only_tools.is_some()).then(|| guard::McpGuard::new(output_guard::terms(&user, &key), only_tools));
    let body = if is_sse {
        let server = name.clone();
        let ip = crate::ext::security_ext::current_ip();
        Body::from_stream(async_stream::stream! {
            use futures::StreamExt;
            let _guard = _conn_guard;
            let mut s = up.bytes_stream();
            let every = Duration::from_millis(RECHECK_MS.load(Ordering::Relaxed).max(10));
            let mut recheck = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            loop {
                tokio::select! {
                    chunk = s.next() => match (chunk, &mut checker) {
                        (Some(Ok(c)), Some(g)) => match g.push(&c) {
                            Some(out) if out.is_empty() => {}
                            Some(out) => yield Ok(axum::body::Bytes::from(out)),
                            None => break,
                        },
                        (Some(Ok(c)), None) => yield Ok(c),
                        (Some(Err(e)), _) => {
                            yield Err(e);
                            break;
                        }
                        (None, g) => {
                            let rest = g.as_mut().map(guard::McpGuard::finish).unwrap_or_default();
                            if !rest.is_empty() {
                                yield Ok(axum::body::Bytes::from(rest));
                            }
                            break;
                        }
                    },
                    // Früher endete jeder Stream nach 60 s. Ohne diese Grenze muss eine Sperre von selbst greifen.
                    _ = recheck.tick() => if !still_allowed(&raw_key, &server, ip.as_deref()) {
                        break;
                    },
                }
            }
        })
    } else {
        let read = crate::proxy::util::read_limited(up, guard::MAX_MESSAGE);
        let Ok(Ok(raw)) = tokio::time::timeout(REPLY_TIMEOUT, read).await else {
            return rpc_err(502, "Antwort des MCP-Servers unvollständig oder zu groß");
        };
        match &mut checker {
            Some(g) => match g.whole(raw) {
                Some(b) => Body::from(b),
                None => return rpc_err(502, "Antwort durch Output-Guardrail blockiert"),
            },
            None => Body::from(raw),
        }
    };
    let mut resp = Response::new(body);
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
            sessions::unbind(srv_id, sid, kh);
        }
    } else if let Some(sid) = &resp_sid
        && !sessions::bind(srv_id, sid, uid, kh)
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
