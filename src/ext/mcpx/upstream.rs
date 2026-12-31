//! Ausgehender MCP-Aufruf an einen einzelnen Upstream-Server.
//!
//! Annahmen: Antwort ist JSON oder SSE (erste `data:`-Zeile mit passender `id`); ein
//! HTTP-Fehlerstatus ≥ 400 gilt als JSON-RPC-Fehler. Bei 401 wird einmal über
//! `credentials::refresh_after_401` erneuert und wiederholt. `init_session`/`list_tools`
//! geben die Request-Header weiter (BYOT funktioniert auch beim Listenholen).
//! `NeedsLogin` kommt als eigener Fehler (`UpErr::NeedsLogin`), nicht als Text.

use std::time::Duration;

use axum::http::HeaderMap;
use serde_json::{Value, json};

use crate::db::{Row, RowExt};
use crate::ext::gw_mcp::sessions;
use crate::state::AppState;

use super::credentials;

/// Größte Antwort eines Upstreams (wie `gw_mcp::guard::MAX_MESSAGE`).
pub const MAX_REPLY: usize = 32 * 1024 * 1024;
/// Zeitgrenze für einen Aufruf (ein toter Server blockiert die anderen nicht).
pub const CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Fehler eines Upstream-Aufrufs.
#[derive(Debug, Clone)]
pub enum UpErr {
    /// Anmeldung nötig; `url` führt zur lokalen Anmeldeseite.
    NeedsLogin(String),
    /// Sonstiger Fehler mit Meldung.
    Msg(String),
}

impl std::fmt::Display for UpErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpErr::NeedsLogin(u) => write!(f, "Anmeldung nötig: {u}"),
            UpErr::Msg(m) => write!(f, "{m}"),
        }
    }
}

/// Ergebnis eines Upstream-Aufrufs.
#[derive(Debug, Clone)]
pub struct Reply {
    /// `result`-Objekt bei Erfolg.
    pub result: Option<Value>,
    /// Fehlermeldung bei JSON-RPC-/HTTP-Fehler.
    pub error: Option<String>,
    /// JSON-RPC-Fehlercode des Upstreams (z. B. -32002 für fehlende Berechtigung).
    pub error_code: Option<i64>,
    /// Werkzeug-Ergebnis mit `isError=true` (kein Protokollfehler).
    pub tool_error: bool,
    /// HTTP-Status des Upstreams.
    pub status: u16,
    /// Session-ID aus der Antwort (für Folgerequests).
    pub session_id: Option<String>,
    /// `WWW-Authenticate`-Header des Upstreams (OAuth-Erkennung bleibt im Client).
    pub www_authenticate: Option<String>,
}

fn creds_err(e: credentials::CredError) -> UpErr {
    match e {
        credentials::CredError::NeedsLogin { url } => UpErr::NeedsLogin(url),
        credentials::CredError::Denied(m) => UpErr::Msg(m),
        credentials::CredError::Unavailable(m) => UpErr::Msg(m),
    }
}

/// Ein einzelner HTTP-Versuch. `Err(UpErr::Msg)` für Netz-/Protokollfehler.
#[allow(clippy::too_many_arguments)]
async fn attempt(
    st: &AppState,
    srv: &Row,
    user: &Row,
    key_hash: &str,
    req_headers: Option<&HeaderMap>,
    method: &str,
    params: Value,
    req_id: i64,
    session_id: Option<&str>,
    creds: &[(String, String)],
) -> Result<Reply, UpErr> {
    let _ = st;
    let url = srv.str("url").to_string();
    let parsed = url::Url::parse(&url).map_err(|_| UpErr::Msg("MCP-Server-URL ist ungültig".into()))?;
    crate::net::public::check_url(&parsed).map_err(|w| UpErr::Msg(format!("MCP-Server-Ziel blockiert ({w})")))?;

    // Session gehört genau diesem Schlüsselpaar – fremde IDs werden nie weitergereicht.
    let fwd_sid = session_id.filter(|sid| sessions::owner(srv.i64("id"), sid, key_hash) == Some(user.i64("id")));

    let mut headers: Vec<(String, String)> = vec![
        ("accept".into(), "application/json, text/event-stream".into()),
        ("content-type".into(), "application/json".into()),
        ("accept-encoding".into(), "identity".into()),
    ];
    if let Some(h) = req_headers
        && let Some(v) = h.get("mcp-protocol-version").and_then(|x| x.to_str().ok()).filter(|v| !v.is_empty())
    {
        headers.push(("mcp-protocol-version".into(), v.to_string()));
    }
    if let Some(sid) = fwd_sid {
        headers.push(("mcp-session-id".into(), sid.to_string()));
    }
    for (n, v) in creds {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(n));
        headers.push((n.clone(), v.clone()));
    }

    let body = json!({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).to_string();
    let client = crate::net::public::client();
    let mut rb = client.post(parsed.as_str()).timeout(CALL_TIMEOUT).body(body);
    for (n, v) in &headers {
        rb = rb.header(n.as_str(), v.as_str());
    }
    let resp = tokio::time::timeout(CALL_TIMEOUT, rb.send())
        .await
        .map_err(|_| UpErr::Msg("TimeoutException".into()))?
        .map_err(|e| {
            if e.is_timeout() {
                UpErr::Msg("TimeoutException".into())
            } else if e.is_connect() {
                UpErr::Msg("ConnectError".into())
            } else {
                UpErr::Msg("RequestError".into())
            }
        })?;
    let status = resp.status().as_u16();
    let resp_sid = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_string);
    let www_auth = resp.headers().get("www-authenticate").and_then(|v| v.to_str().ok()).map(str::to_string);
    let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let raw = crate::proxy::util::read_limited(resp, MAX_REPLY)
        .await
        .map_err(|_| UpErr::Msg("Antwort zu groß oder fehlerhaft".into()))?;

    let text = String::from_utf8_lossy(&raw).into_owned();
    let data: Option<Value> = if ct.contains("text/event-stream") {
        text.lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .filter_map(|rest| serde_json::from_str::<Value>(rest.trim()).ok())
            .find(|d| d.get("id").and_then(Value::as_i64) == Some(req_id))
    } else {
        serde_json::from_slice::<Value>(&raw).ok()
    };

    if let Some(sid) = &resp_sid {
        let _ = sessions::bind(srv.i64("id"), sid, user.i64("id"), key_hash);
    }

    let Some(d) = data else {
        return Ok(Reply { result: None, error: Some(format!("keine gültige Antwort (HTTP {status})")), error_code: None, tool_error: false, status, session_id: resp_sid, www_authenticate: www_auth });
    };
    if let Some(err) = d.get("error") {
        let msg = err.get("message").and_then(Value::as_str).unwrap_or("Fehler beim MCP-Server").chars().take(500).collect::<String>();
        let code = err.get("code").and_then(Value::as_i64);
        return Ok(Reply { result: None, error: Some(msg), error_code: code, tool_error: false, status, session_id: resp_sid, www_authenticate: www_auth });
    }
    let result = d.get("result").cloned().unwrap_or(Value::Null);
    let tool_error = result.get("isError") == Some(&Value::Bool(true));
    Ok(Reply { result: Some(result), error: None, error_code: None, tool_error, status, session_id: resp_sid, www_authenticate: www_auth })
}

/// Führt einen JSON-RPC-Aufruf beim Server aus und gibt das Ergebnis zurück (ohne Guardrails).
/// Bei HTTP 401: einmal `refresh_after_401`, dann ein Wiederholversuch mit frischen Headern.
#[allow(clippy::too_many_arguments)]
pub async fn call_upstream(
    st: &AppState,
    srv: &Row,
    user: &Row,
    key_hash: &str,
    req_headers: Option<&HeaderMap>,
    method: &str,
    params: Value,
    req_id: i64,
    session_id: Option<&str>,
) -> Result<Reply, UpErr> {
    let creds = credentials::headers_for(st, srv, user, req_headers).await.map_err(creds_err)?;
    let r = attempt(st, srv, user, key_hash, req_headers, method, params.clone(), req_id, session_id, &creds).await?;
    if r.status == 401 {
        if credentials::refresh_after_401(st, srv, user).await {
            let creds2 = credentials::headers_for(st, srv, user, req_headers).await.map_err(creds_err)?;
            return attempt(st, srv, user, key_hash, req_headers, method, params, req_id, session_id, &creds2).await;
        }
        // Kein frisches Token: Anmeldung nötig (lokale Seite des Servers).
        return Err(UpErr::NeedsLogin(format!("/settings/connections?server={}", srv.str("name"))));
    }
    Ok(r)
}

/// `initialize` + `notifications/initialized` beim Server (für Listen und Aufrufe).
/// `req_headers` werden weitergereicht, damit BYOT-Server auch beim Listenholen erscheinen.
pub async fn init_session(
    st: &AppState,
    srv: &Row,
    user: &Row,
    key_hash: &str,
    req_headers: Option<&HeaderMap>,
) -> Result<Option<String>, UpErr> {
    let r = call_upstream(
        st,
        srv,
        user,
        key_hash,
        req_headers,
        "initialize",
        json!({
            "protocolVersion": crate::ext::gw_mcp::PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": crate::brand::PRODUCT, "version": crate::config::VERSION},
        }),
        1,
        None,
    )
    .await?;
    if r.error.is_some() {
        return Err(UpErr::Msg(r.error.unwrap_or_else(|| "initialize fehlgeschlagen".into())));
    }
    // Bestätigungs-Benachrichtigung (fire-and-forget, ohne Session-ID im Body).
    let _ = call_upstream(st, srv, user, key_hash, req_headers, "notifications/initialized", json!({}), 2, r.session_id.as_deref()).await;
    Ok(r.session_id)
}

/// Werkzeugliste eines Servers holen (mit `nextCursor`-Schleife, begrenzt).
/// Bei fehlender/abgelaufener Sitzung (404): einmal neu initialisieren und wiederholen.
pub async fn list_tools(
    st: &AppState,
    srv: &Row,
    user: &Row,
    key_hash: &str,
    req_headers: Option<&HeaderMap>,
    sid: Option<&str>,
) -> Result<(Vec<Value>, Option<String>), UpErr> {
    match list_tools_inner(st, srv, user, key_hash, req_headers, sid).await {
        Ok(v) => Ok(v),
        Err(UpErr::Msg(m)) if m.contains("HTTP 404") || m.contains("404") => {
            let sid2 = init_session(st, srv, user, key_hash, req_headers).await.ok().flatten();
            list_tools_inner(st, srv, user, key_hash, req_headers, sid2.as_deref()).await
        }
        Err(e) => Err(e),
    }
}

async fn list_tools_inner(
    st: &AppState,
    srv: &Row,
    user: &Row,
    key_hash: &str,
    req_headers: Option<&HeaderMap>,
    sid: Option<&str>,
) -> Result<(Vec<Value>, Option<String>), UpErr> {
    let mut out: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut sid = sid.map(str::to_string);
    for page in 0..20 {
        let mut params = json!({});
        if let Some(c) = &cursor {
            params["cursor"] = json!(c);
        }
        let r = call_upstream(st, srv, user, key_hash, req_headers, "tools/list", params, 10 + page, sid.as_deref()).await?;
        if let Some(s) = &r.session_id {
            sid = Some(s.clone());
        }
        if let Some(e) = r.error {
            return Err(UpErr::Msg(e));
        }
        let res = r.result.unwrap_or(Value::Null);
        if let Some(arr) = res.get("tools").and_then(Value::as_array) {
            for t in arr {
                if t.get("name").and_then(Value::as_str).is_some_and(|n| !n.is_empty()) {
                    out.push(t.clone());
                }
            }
        }
        cursor = res.get("nextCursor").and_then(Value::as_str).filter(|c| !c.is_empty()).map(str::to_string);
        if cursor.is_none() {
            break;
        }
    }
    Ok((out, sid))
}
