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

/// Upstream-Header: Nur MCP-Header aus dem Request, dann die Zugangsdaten des Servers
/// (über `credentials::headers_for` im Aufrufer aufgelöst). Die Session-ID kommt nur
/// durch, wenn sie zu diesem Nutzer/Server gehört (`sid`).
#[allow(dead_code)]
pub(crate) fn upstream_headers(srv: &Row, req: Option<&HeaderMap>, sid: Option<&str>) -> Vec<(String, String)> {
    upstream_headers_with_creds(srv, req, sid, &[] as &[(String, String)])
}

/// Wie `upstream_headers`, aber mit bereits aufgelösten Zugangsdaten (OAuth/BYOT).
pub(crate) fn upstream_headers_with_creds(
    srv: &Row,
    req: Option<&HeaderMap>,
    sid: Option<&str>,
    creds: &[(String, String)],
) -> Vec<(String, String)> {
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
    // Zugangsdaten des Servers schlagen gleichnamige Request-Header.
    if creds.is_empty() {
        if let Some((n, v)) = auth_header(srv) {
            set_header(&mut h, &n, &v);
        }
    } else {
        for (n, v) in creds {
            set_header(&mut h, n, v);
        }
    }
    h
}

/// Zugangsdaten-Header asynchron auflösen (für den Durchreicher und `test_server`).
/// `Err` = (Status, Meldung) – `NeedsLogin` führt zur Anmeldeseite statt zum Upstream.
pub(crate) async fn resolve_headers(
    st: &crate::state::AppState,
    srv: &Row,
    user: &Row,
    req: Option<&HeaderMap>,
) -> Result<Vec<(String, String)>, (u16, String)> {
    crate::ext::mcpx::credentials::headers_for(st, srv, user, req)
        .await
        .map_err(|e| match e {
            crate::ext::mcpx::credentials::CredError::NeedsLogin { url } => (401, format!("Anmeldung nötig: {url}")),
            crate::ext::mcpx::credentials::CredError::Denied(m) => (403, m),
            crate::ext::mcpx::credentials::CredError::Unavailable(m) => (502, m),
        })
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

/// Endpoint-Filter und Geo/ZDR dieses Servers (mcpx) für den Durchreicher.
static MCPX_CACHE: std::sync::LazyLock<std::sync::Arc<crate::ext::mcpx::catalog::Cache>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(crate::ext::mcpx::catalog::Cache::default()));
fn mcpx_cache() -> std::sync::Arc<crate::ext::mcpx::catalog::Cache> {
    MCPX_CACHE.clone()
}

/// Ergebnis je JSON-RPC-`id` aus einem Body (Einzeln oder Batch) – für die Abrechnung
/// je Aufruf: Erfolg und `result` gehören zur Anfrage mit derselben `id`, nicht zum Batch als Ganzen.
fn result_by_id(raw: &[u8]) -> std::collections::HashMap<String, Value> {
    let mut out: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    let Ok(v) = serde_json::from_slice::<Value>(raw) else { return out };
    fn one(x: &Value, out: &mut std::collections::HashMap<String, Value>) {
        if let Some(id) = x.get("id") {
            out.insert(id_key(id), x.clone());
        }
    }
    match &v {
        Value::Array(a) => {
            for i in a {
                one(i, &mut out);
            }
        }
        one_v => one(one_v, &mut out),
    }
    out
}

fn id_key(id: &Value) -> String {
    match id {
        Value::Number(n) => format!("n:{n}"),
        Value::String(s) => format!("s:{s}"),
        _ => "null".into(),
    }
}

/// JSON-RPC-Antworten aus einem SSE-Puffer (vollständige `data:`-Zeilen) – für die
/// SSE-Abrechnung: das Ergebnis wird erkannt, sobald es im Strom steht.
fn sse_answers(buf: &[u8]) -> Vec<Value> {
    let text = String::from_utf8_lossy(buf);
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(rest.trim())
        {
            match v {
                Value::Array(a) => out.extend(a),
                one => out.push(one),
            }
        }
    }
    out
}

/// Erstes `id` aus einem rohen Body (für Fehlerantworten ohne geparste Nachrichten).
fn items_first_id(raw: &[u8]) -> Value {
    match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Array(a)) => a.first().and_then(|i| i.get("id")).cloned().unwrap_or(Value::Null),
        Ok(one) => one.get("id").cloned().unwrap_or(Value::Null),
        Err(_) => Value::Null,
    }
}

fn mcpx_ok(srv: &Row, key: &Row, user: &Row, parts: &axum::http::request::Parts) -> Result<(), Response> {
    if !crate::ext::mcpx::catalog::endpoint_allows(srv) {
        return Err(rpc_err(403, "MCP-Server durch Endpoint gesperrt"));
    }
    let host = crate::proxy::prepare::request_host_of(&parts.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish.as_deref(), &host);
    if let Err((status, why)) = crate::ext::mcpx::aggregate::check_geo_zdr(srv, &duties) {
        return Err(rpc_err(status, &why));
    }
    Ok(())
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
    if let Err(e) = mcpx_ok(&srv, &key, &user, &parts) {
        return e;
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
    // Werkzeug-Preise und Freigaben (mcpx) je Aufruf – vor dem Weiterreichen prüfen.
    // Struktur: (tool, args, rpc_id) – die id ordnet das Ergebnis später dem Preis zu.
    let mut mcpx_calls: Vec<(String, serde_json::Value, serde_json::Value)> = Vec::new();
    let mut mcpx_guards: Vec<crate::media_api::bill::ReserveGuard> = Vec::new();
    let mut mcpx_prices: std::collections::HashMap<String, crate::ext::mcpx::billing::Price> = std::collections::HashMap::new();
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
                    let args = item.pointer("/params/arguments").cloned().unwrap_or(serde_json::Value::Null);
                    let rid = item.get("id").cloned().unwrap_or(Value::Null);
                    mcpx_calls.push((tool.to_string(), args, rid));
                }
                params.extend(obj.get("params").cloned());
            }
            if let Err(e) = admit(&key, &user) {
                return e;
            }
            // mcpx: EIN Tor für beide Wege – Liste, Freigabe (mit Einstellung am Server und
            // Vorschlag aus der Definition, wenn der Cache sie kennt), Preis, Reservierung,
            // admit und Rechte/Geo/ZDR in `aggregate::gate_call`. Eine erteilte Freigabe wird
            // über params._lr_approval eingelöst (vorher: immer neue ID, nie eingelöst).
            for (tool, args, rid) in &mcpx_calls {
                let fq = format!("{name}__{tool}");
                if !crate::ext::mcpx::rules::allowed(&srv, tool, &fq) {
                    return rpc_err(403, "Werkzeug durch Server-Regeln gesperrt");
                }
                let price = crate::ext::mcpx::billing::price_for(&srv, tool);
                let Some(p) = price else {
                    return rpc_err(402, &format!("Kein Preis für Werkzeug {tool} hinterlegt"));
                };
                mcpx_prices.insert(id_key(rid), p.clone());
                let approval_id = items.iter().find(|i| i.get("id") == Some(rid)).and_then(|i| i.pointer("/params/_lr_approval").and_then(serde_json::Value::as_str)).map(str::to_string);
                // Definition für den Vorschlag: aus dem Katalog-Cache (tools/list); bei
                // Einstellung „suggested“ und Cache-Miss einmalig vom Server holen und cachen.
                let mut def = mcpx_cache()
                    .get(uid, srv_id, kh)
                    .and_then(|(defs, _)| defs.iter().find(|d| d.get("name").and_then(Value::as_str) == Some(tool.as_str())).cloned())
                    .unwrap_or_else(|| serde_json::json!({}));
                if def == serde_json::json!({}) && crate::ext::mcpx::rules::approval_mode(&srv) == "suggested" {
                    let lst = crate::ext::mcpx::aggregate::bundle(&crate::ext::mcpx::catalog::Ctx {
                        st: st.clone(),
                        key: key.clone(),
                        user: user.clone(),
                        headers: Some(parts.headers.clone()),
                        host: host.clone(),
                        wish: wish.clone(),
                        endpoint: String::new(),
                        approval_id: None,
                        cache: mcpx_cache(),
                    }).await;
                    if let Some(t) = lst.tools.iter().find(|t| t.srv_id == srv_id && t.name == *tool) {
                        def = t.def.clone();
                    }
                }
                let ctx = crate::ext::mcpx::catalog::Ctx {
                    st: st.clone(),
                    key: key.clone(),
                    user: user.clone(),
                    headers: Some(parts.headers.clone()),
                    host: host.clone(),
                    wish: wish.clone(),
                    endpoint: String::new(),
                    approval_id,
                    cache: mcpx_cache(),
                };
                match crate::ext::mcpx::aggregate::gate_call(&ctx, &srv, tool, &def, args).await {
                    Ok((p2, guard)) => {
                        if let Some(g) = guard {
                            mcpx_guards.push(g);
                        }
                        mcpx_prices.insert(id_key(rid), p2);
                    }
                    Err(crate::ext::mcpx::catalog::ToolOutcome::NeedsApproval { approval_id, .. }) => {
                        return (StatusCode::OK, Json(json!({"jsonrpc": "2.0", "id": rid.clone(), "result": {"content": [{"type": "text", "text": format!("Freigabe nötig: Der Mensch muss den Aufruf unter /settings/mcp/approvals freigeben (approval_id={approval_id}). Danach denselben Aufruf mit dieser approval_id wiederholen.")}], "isError": true, "approval_id": approval_id, "tool": fq, "approval_url": "/settings/mcp/approvals"}}))).into_response();
                    }
                    Err(crate::ext::mcpx::catalog::ToolOutcome::NeedsLogin { url }) => {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"jsonrpc": "2.0", "id": rid.clone(), "error": {"code": -32002, "message": format!("Anmeldung nötig: {url}"), "data": {"needs_login": url}}}))).into_response();
                    }
                    Err(o) => {
                        let (msg, st2) = match o {
                            crate::ext::mcpx::catalog::ToolOutcome::Err { message, status } => (message, status),
                            _ => ("abgelehnt".to_string(), 403),
                        };
                        return rpc_err(st2, &msg);
                    }
                }
            }
            // Colab: EIN Tor (Kurs/Besitz/Reservierung); Wächter lebt in mcpx_guards
            // bis nach dem Eintragen (on_success im Antwortzweig).
            if crate::ext::mcpx_builtin::colab::is_colab_server(&srv) {
                for (tool, a2, _rid) in &mcpx_calls {
                    match crate::ext::mcpx_builtin::colab::admit(&srv, &user, &key, tool, a2) {
                        Ok(Some(g)) => mcpx_guards.push(g),
                        Ok(None) => {}
                        Err((status2, why2)) => return rpc_err(status2, &why2),
                    }
                }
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
                if crate::ext::mcpx_builtin::colab::is_colab_server(&srv) {
                    for item in items.iter_mut() {
                        let (rid, tool) = (item.get("id").cloned().unwrap_or(Value::Null), item.pointer("/params/name").and_then(Value::as_str).unwrap_or("").to_string());
                        let Some(args) = item.pointer_mut("/params/arguments") else { continue };
                        crate::ext::mcpx_builtin::colab::prepare_args(&srv, &user, &tool, args);
                        if let Some(c) = mcpx_calls.iter_mut().find(|c| c.2 == rid) {
                            c.1 = args.clone();
                        }
                    }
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
    // Zugangsdaten über die echte Schnittstelle (fester Header / BYOT / OAuth) – kein eigener Pfad.
    let creds = match resolve_headers(&st, &srv, &user, Some(&parts.headers)).await {
        Ok(v) => v,
        Err((status, why)) => {
            if why.starts_with("Anmeldung nötig") {
                let url = why.trim_start_matches("Anmeldung nötig: ").to_string();
                return (StatusCode::UNAUTHORIZED, Json(json!({"jsonrpc": "2.0", "id": items_first_id(&raw), "error": {"code": -32002, "message": why, "data": {"needs_login": url}}}))).into_response();
            }
            return rpc_err(status, &why);
        }
    };
    let mut rb = mcp_client.request(method.clone(), parsed_url.as_str());
    for (k, v) in upstream_headers_with_creds(&srv, Some(&parts.headers), fwd_sid.as_deref(), &creds) {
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
            for (tool, args, _) in &mcpx_calls {
                crate::ext::mcpx_builtin::colab::on_failure(&srv, &user, &key, tool, args, why);
            }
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
    if is_sse && mcpx_calls.iter().any(|c| c.0 == "list_runtimes") && crate::ext::mcpx_builtin::colab::is_colab_server(&srv) && crate::ext::mcpx_builtin::colab::shared_mode(&srv) {
        // Im Strom lässt sich nicht zuverlässig nach Besitzer filtern, die Antwort enthält aber Tokens anderer Nutzer.
        return rpc_err(502, "list_runtimes ist beim gemeinsamen Konto nur über /mcp möglich");
    }
    if is_sse {
        hdrs.entry("cache-control").or_insert(HeaderValue::from_static("no-cache"));
        hdrs.insert(HeaderName::from_static("x-accel-buffering"), HeaderValue::from_static("no"));
    }
    // Externe Ausgabe-Regeln mit den Pflichten dieser Anfrage; jede Nachricht wird als Ganzes geprüft.
    let ext_out = crate::ext::v3::ext_output::OutCheck::new(&user, &key, &duty_probe(&parts.headers));
    let only_tools = sub_patterns.map(|p| guard::ToolFilter { patterns: p, server: name.clone() });
    let mut checker = (output_guard::enabled() || only_tools.is_some()).then(|| guard::McpGuard::new(output_guard::terms(&user, &key), only_tools));
    // SSE-Abrechnung: der Guard liest jeden Chunk schon – wir erkennen das Ergebnis im
    // Strom (je `id`) und buchen beim Eintreffen, auch wenn der Client vorher auflegt.
    type SseBookPending = Vec<(String, String, crate::ext::mcpx::billing::Price)>;
    let sse_book: Option<(crate::db::Row, crate::db::Row, String, SseBookPending)> = if is_sse && !mcpx_calls.is_empty() {
        let v: SseBookPending = mcpx_calls.iter().filter_map(|(tool, _a, rid)| mcpx_prices.get(&id_key(rid)).map(|p| (id_key(rid), tool.clone(), p.clone()))).collect();
        Some((user.clone(), key.clone(), name.clone(), v))
    } else {
        None
    };
    let body = if is_sse {
        let server = name.clone();
        let ip = crate::ext::security_ext::current_ip();
        // Bei einer Sperre bekommt der wartende Aufruf eine Fehlerantwort, sonst hinge der Client.
        let first_id = mcpx_calls.first().map_or(Value::Null, |c| c.2.clone());
        let ext_out2 = ext_out.clone();
        let local = async_stream::stream! {
            use futures::StreamExt;
            let _guard = _conn_guard;
            let mut s = up.bytes_stream();
            let mut booked: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut pending_buf: Vec<u8> = Vec::new();
            let booker = sse_book;
            let every = Duration::from_millis(RECHECK_MS.load(Ordering::Relaxed).max(10));
            let mut recheck = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            loop {
                tokio::select! {
                    chunk = s.next() => match (chunk, &mut checker) {
                        (Some(Ok(c)), checker_opt) => {
                            // Ergebnis im Chunk erkennen und buchen (Guard hat ihn schon geprüft).
                            if let Some((bu, bk, alias, pending)) = &booker {
                                pending_buf.extend_from_slice(&c);
                                if pending_buf.len() > 8 * 1024 * 1024 {
                                    pending_buf.drain(..pending_buf.len() - 1024 * 1024);
                                }
                                for ans in sse_answers(&pending_buf) {
                                    let Some(aid) = ans.get("id") else { continue };
                                    let k = id_key(aid);
                                    if booked.contains(&k) { continue; }
                                    if let Some((tool, p)) = pending.iter().find(|(idk, _, _)| *idk == k).map(|(_, t, p)| (t.clone(), p.clone())) {
                                        booked.insert(k.clone());
                                        if ans.get("error").is_none() {
                                            let res = ans.get("result");
                                            let ok = res.is_none_or(|r| r.get("isError") != Some(&Value::Bool(true)));
                                            if ok {
                                                let cost = crate::ext::mcpx::billing::final_cost(&p, res);
                                                crate::ext::mcpx::billing::book(bu, bk, alias, &tool, cost, 200);
                                                // Colab-Beobachtung (Direktweg, SSE).
                                                if let Some(srv_row) = db::q1("SELECT * FROM mcp_servers WHERE name=?", &[&alias])
                                                    && crate::ext::mcpx_builtin::colab::is_colab_server(&srv_row) {
                                                        let a2 = mcpx_calls.iter().find(|(_, _, r2)| id_key(r2) == k).map(|(_, a3, _)| a3.clone()).unwrap_or(Value::Null);
                                                        crate::ext::mcpx_builtin::colab::on_success(&srv_row, bu, bk, &tool, &a2, &res.cloned().unwrap_or(Value::Null));
                                                    }
                                            }
                                        }
                                        if ans.get("error").is_some() || ans.pointer("/result/isError") == Some(&Value::Bool(true)) {
                                            let a2 = mcpx_calls.iter().find(|(_, _, r2)| id_key(r2) == k).map(|(_, a3, _)| a3.clone()).unwrap_or(Value::Null);
                                            crate::ext::mcpx_builtin::colab::on_failure(&srv, bu, bk, &tool, &a2, &ans.to_string());
                                        }
                                    }
                                }
                            }
                            match checker_opt {
                                Some(g) => match g.push(&c) {
                                    Some(out) if out.is_empty() => {}
                                    Some(out) => yield Ok(axum::body::Bytes::from(out)),
                                    None => break,
                                },
                                None => yield Ok(c),
                            }
                        },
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
        };
        match ext_out2 {
            Some(chk) => Body::from_stream(guard_events(local, chk, first_id)),
            None => Body::from_stream(local),
        }
    } else {
        let read = crate::proxy::util::read_limited(up, guard::MAX_MESSAGE);
        let Ok(Ok(mut raw)) = tokio::time::timeout(REPLY_TIMEOUT, read).await else {
            for (tool, args, _) in &mcpx_calls {
                crate::ext::mcpx_builtin::colab::on_failure(&srv, &user, &key, tool, args, "Antwort unvollständig");
            }
            return rpc_err(502, "Antwort des MCP-Servers unvollständig oder zu groß");
        };
        // Zuerst abrechnen, dann prüfen: Der Anbieter hat gearbeitet, auch wenn die Antwort gleich gesperrt wird.
        if status < 400 {
            let by_id = result_by_id(&raw);
            // Colab-Beobachtung (Direktweg): erfolgreiche Aufrufe verfolgen.
            if crate::ext::mcpx_builtin::colab::is_colab_server(&srv) {
                for (tool, a2, rid) in &mcpx_calls {
                    let ans = by_id.get(&id_key(rid)).cloned().unwrap_or(Value::Null);
                    let res = ans.get("result").cloned().unwrap_or(Value::Null);
                    if ans.get("result").is_none() || res.get("isError") == Some(&Value::Bool(true)) {
                        crate::ext::mcpx_builtin::colab::on_failure(&srv, &user, &key, tool, a2, &ans.to_string());
                        continue;
                    }
                    crate::ext::mcpx_builtin::colab::on_success(&srv, &user, &key, tool, a2, &res);
                }
                if mcpx_calls.iter().any(|c| c.0 == "list_runtimes")
                    && let Ok(mut v) = serde_json::from_slice::<Value>(&raw)
                {
                    let answers: &mut [Value] = match &mut v {
                        Value::Array(a) => a,
                        one => std::slice::from_mut(one),
                    };
                    for a in answers {
                        let listed = mcpx_calls.iter().any(|c| c.0 == "list_runtimes" && a.get("id") == Some(&c.2));
                        if listed && let Some(r) = a.get_mut("result") {
                            crate::ext::mcpx_builtin::colab::filter_result(&srv, &user, "list_runtimes", r);
                        }
                    }
                    raw = v.to_string().into_bytes();
                }
            }
            for (tool, _args, rid) in &mcpx_calls {
                let Some(p) = mcpx_prices.get(&id_key(rid)) else { continue };
                let Some(ans) = by_id.get(&id_key(rid)).filter(|a| a.get("error").is_none()) else { continue };
                let res = ans.get("result");
                if res.is_none_or(|r| r.get("isError") != Some(&Value::Bool(true))) {
                    let cost = crate::ext::mcpx::billing::final_cost(p, res);
                    crate::ext::mcpx::billing::book(&user, &key, &name, tool, cost, i64::from(status));
                }
            }
        }
        // Externe Ausgabe-Guardrails auf die vollständige (nicht gestreamte) Antwort.
        let raw = match &ext_out {
            Some(chk) if !raw.is_empty() => {
                let Ok(mut v) = serde_json::from_slice::<Value>(&raw) else {
                    return rpc_err(502, "Antwort des MCP-Servers ist kein JSON und kann nicht geprüft werden");
                };
                if let Err(why) = chk.json(&mut v).await {
                    return rpc_err(400, &format!("Antwort durch Output-Guardrail blockiert ({why})"));
                }
                v.to_string().into_bytes()
            }
            _ => raw,
        };
        Body::from(match &mut checker {
            Some(g) => match g.whole(raw) {
                Some(b) => b,
                None => return rpc_err(502, "Antwort durch Output-Guardrail blockiert"),
            },
            None => raw,
        })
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
    // JSON-Antworten werden oben im else-Zweig je id abgerechnet (rohe Antwort);
    // SSE-Antworten beim Eintreffen im Strom. Hier bleibt nur das Freigeben der Reservierung.
    drop(mcpx_guards);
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

/// Host und Geo-Wunsch der Anfrage in der Form, die `body_duties` liest.
pub(crate) fn duty_probe(h: &HeaderMap) -> Value {
    let mut v = json!({"_lr_host": crate::proxy::prepare::request_host_of(h)});
    if let Some(w) = crate::proxy::prepare::geo_wish_of(h) {
        v["_lr_geo_wish"] = json!(w);
    }
    v
}

/// MCP-Strom durch die externen Ausgabe-Regeln. Der Strom kann lange offen und still sein, deshalb ohne eigene Kommentare.
fn guard_events<S, E>(inner: S, chk: crate::ext::v3::ext_output::OutCheck, id: Value) -> impl futures::Stream<Item = Result<axum::body::Bytes, E>> + Send
where
    S: futures::Stream<Item = Result<axum::body::Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    async_stream::stream! {
        use futures::StreamExt as _;
        futures::pin_mut!(inner);
        let mut g = crate::ext::v3::ext_output::OutStream::new(chk);
        let mut open = true;
        while open {
            let step = match inner.next().await {
                Some(Ok(b)) => g.push(&b).await,
                Some(Err(e)) => {
                    yield Err(e);
                    return;
                }
                None => {
                    open = false;
                    g.finish().await
                }
            };
            match step {
                Ok(out) if out.is_empty() => {}
                Ok(out) => yield Ok(axum::body::Bytes::from(out)),
                Err(why) => {
                    crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("mcp stream blocked (external): {why}"));
                    let m = json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": format!("Antwort durch Output-Guardrail blockiert ({why})")}});
                    yield Ok(axum::body::Bytes::from(format!("event: message\ndata: {m}\n\n")));
                    return;
                }
            }
        }
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/mcp/{name}", get(mcp_proxy).post(mcp_proxy).delete(mcp_proxy))
        .merge(pages::router())
}
