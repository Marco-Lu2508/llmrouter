//! Desktop-Edge-Daemon (`llmrouter edge https://router.example.org 127.0.0.1:4141`, beides auch über `LLMROUTER_UPSTREAM`
//! und `LLMROUTER_EDGE_BIND`).
//!
//! Leichtgewichtiger lokaler HTTP-Proxy für Coding-Agents (Claude Code, Codex, OpenCode, Cursor).
//! Liest den API-Key ausschließlich aus `$LLMROUTER_API_KEY` (niemals aus Dateien oder CLI-Args!)
//! und leitet alle Requests und Antworten gestreamt ans konfigurierte Gateway weiter.
//!
//! Im LAN nur mit `LLMROUTER_EDGE_ALLOW_NON_LOOPBACK=1`: Dann geht jede IP-Adresse als Host, Namen nur aus
//! `LLMROUTER_EDGE_HOSTS=pc.lan,edge`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

use crate::net::public::is_loopback_host;

/// So viel wie das Gateway selbst annimmt.
const MAX_EDGE_BODY: usize = crate::proxy::MAX_BODY;
/// Ohne Grenze für die Gesamtdauer: Ein Agent darf stundenlang streamen, solange immer wieder Daten kommen.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(900);

#[derive(Clone)]
struct EdgeState {
    upstream: String,
    api_key: String,
    client: reqwest::Client,
    lan: Option<Vec<String>>,
}

/// Darf der Host-Header hierher zeigen? Immer Loopback, mit und ohne Port. Im LAN-Betrieb (`lan`) zusätzlich jede IP-Adresse
/// und die eingetragenen Namen: DNS-Rebinding braucht einen fremden Namen, eine Adresse ist also unbedenklich.
fn host_ok(host: &str, lan: Option<&[String]>) -> bool {
    let Ok(a) = host.parse::<axum::http::uri::Authority>() else { return false };
    let h = a.host();
    let bare = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    !a.as_str().contains('@')
        && (is_loopback_host(h) || lan.is_some_and(|names| bare.parse::<std::net::IpAddr>().is_ok() || names.iter().any(|n| n.eq_ignore_ascii_case(bare.trim_end_matches('.')))))
}

/// Header, die das Gateway auswertet. Zugangsdaten, Cookies und Proxy-Angaben des Clients bleiben hier.
fn forward_request_header(k: &str) -> bool {
    const NEVER: [&str; 1] = ["x-lr-proxy"];
    const EXACT: [&str; 11] =
        ["content-type", "accept", "accept-language", "user-agent", "http-referer", "referer", "x-title", "idempotency-key", "last-event-id", "session_id", "x-session-id"];
    !NEVER.contains(&k) && !k.starts_with("x-lr-sync") && (EXACT.contains(&k) || ["anthropic-", "openai-", "mcp-", "x-lr-"].iter().any(|p| k.starts_with(p)))
}

/// Antwort-Header für den Client, u. a. MCP-Session, Wartezeit bei 429 und Request-Kennungen.
fn forward_response_header(k: &str) -> bool {
    const EXACT: [&str; 9] =
        ["content-type", "content-disposition", "cache-control", "retry-after", "location", "www-authenticate", "request-id", "x-request-id", "x-generation-id"];
    EXACT.contains(&k) || ["anthropic-", "openai-", "mcp-", "x-lr-", "x-ratelimit-"].iter().any(|p| k.starts_with(p))
}

async fn edge_proxy(State(st): State<Arc<EdgeState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    // DNS-Rebinding- & Browser-Cross-Origin-Schutz: sonst kann jede Webseite $LLMROUTER_API_KEY missbrauchen!
    let host = parts.headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !host_ok(host, st.lan.as_deref()) {
        return (StatusCode::FORBIDDEN, "edge: invalid host header").into_response();
    }
    if parts.headers.contains_key("origin") {
        return (StatusCode::FORBIDDEN, "edge: browser origin rejected").into_response();
    }
    if let Some(sfs) = parts.headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && sfs != "none"
    {
        return (StatusCode::FORBIDDEN, "edge: cross-site request rejected").into_response();
    }
    let method = parts.method.clone();
    let pq = parts.uri.path_and_query().map(|x| x.as_str()).unwrap_or("/");
    let target = format!("{}{pq}", st.upstream.trim_end_matches('/'));
    let raw = match axum::body::to_bytes(body, MAX_EDGE_BODY).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "edge body too large").into_response(),
    };
    let mut rb = st.client.request(method, &target);
    if !st.api_key.is_empty() {
        rb = rb.bearer_auth(&st.api_key);
    }
    for (k, v) in parts.headers.iter().filter(|(k, _)| forward_request_header(k.as_str())) {
        rb = rb.header(k, v);
    }
    if !raw.is_empty() {
        rb = rb.body(raw);
    }
    let Ok(resp) = rb.send().await else {
        return (StatusCode::BAD_GATEWAY, "edge upstream unreachable").into_response();
    };
    let headers: HeaderMap = resp.headers().iter().filter(|(k, _)| forward_response_header(k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    (resp.status(), headers, axum::body::Body::from_stream(resp.bytes_stream())).into_response()
}

/// Fertiger Router des Daemons. `lan` = zusätzliche Hostnamen, wenn er nicht nur an Loopback hängt.
pub fn router(upstream: String, api_key: String, lan: Option<Vec<String>>) -> Result<Router, String> {
    if upstream.parse::<Uri>().ok().is_none_or(|u| u.host().is_none() || !matches!(u.scheme_str(), Some("http" | "https"))) {
        return Err(format!("ungültige Upstream-Adresse: {upstream}"));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        .map_err(|e| format!("HTTP-Client-Fehler: {e}"))?;
    Ok(Router::new().fallback(edge_proxy).with_state(Arc::new(EdgeState { upstream, api_key, client, lan })))
}

/// CLI-Unterbefehl `llmrouter edge [upstream-url] [bind-addr]`.
pub fn cli(args: &[String]) -> i32 {
    let upstream = args
        .first()
        .cloned()
        .or_else(|| std::env::var("LLMROUTER_UPSTREAM").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8000".into());
    let bind_s = args
        .get(1)
        .cloned()
        .or_else(|| std::env::var("LLMROUTER_EDGE_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:4141".into());
    let addr: SocketAddr = match bind_s.parse() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("edge: ungültige Bind-Adresse: {bind_s}");
            return 2;
        }
    };
    if !addr.ip().is_loopback() && std::env::var("LLMROUTER_EDGE_ALLOW_NON_LOOPBACK").as_deref() != Ok("1") {
        eprintln!("edge: Verweigert Bind auf nicht-Loopback-Adresse ({addr}) ohne LLMROUTER_EDGE_ALLOW_NON_LOOPBACK=1 (würde $LLMROUTER_API_KEY unauthentifiziert exponieren)");
        return 2;
    }
    let api_key = std::env::var("LLMROUTER_API_KEY").unwrap_or_default();
    let lan = (!addr.ip().is_loopback()).then(|| {
        let names = std::env::var("LLMROUTER_EDGE_HOSTS").unwrap_or_default();
        names.split(',').map(|n| n.trim().trim_end_matches('.').to_string()).filter(|n| !n.is_empty()).collect()
    });
    let app = match router(upstream.clone(), api_key, lan) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("edge: {e}");
            return 1;
        }
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("edge: Tokio-Runtime-Fehler: {e}");
            return 1;
        }
    };
    rt.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("edge: bind {addr} fehlgeschlagen: {e}");
                return 1;
            }
        };
        eprintln!("llmrouter edge listening on http://{addr} -> {upstream}");
        let _ = axum::serve(listener, app).await;
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_hosts_only() {
        for h in ["127.0.0.1", "127.0.0.1:4141", "localhost", "localhost:4141", "[::1]", "[::1]:4141", "Localhost:4141"] {
            assert!(host_ok(h, None), "{h}");
        }
        for h in ["", "evil.example", "localhost.evil.example", "[::2]", "[::1", "::1", "localhost@evil.example", "127.0.0.1.evil.example:80"] {
            assert!(!host_ok(h, None), "{h}");
        }
        // LAN-Betrieb: Adressen und eingetragene Namen
        let names = ["pc.lan".to_string()];
        for h in ["192.168.1.10:4141", "[fd00::5]:4141", "localhost", "PC.lan:4141", "pc.lan."] {
            assert!(host_ok(h, Some(&names)), "{h}");
        }
        assert!(!host_ok("192.168.1.10:4141", None));
        for h in ["evil.example:4141", "pc.lan.evil.example", "x@192.168.1.10"] {
            assert!(!host_ok(h, Some(&names)), "{h}");
        }
    }

    #[test]
    fn headers_for_the_gateway_only() {
        for k in ["anthropic-beta", "anthropic-version", "openai-beta", "x-lr-project", "x-lr-tags", "idempotency-key", "mcp-session-id", "mcp-protocol-version", "last-event-id"] {
            assert!(forward_request_header(k), "{k}");
        }
        for k in ["authorization", "x-api-key", "cookie", "host", "x-forwarded-for", "x-real-ip", "x-lr-proxy", "x-lr-sync-sig", "content-length", "connection"] {
            assert!(!forward_request_header(k), "{k}");
        }
        assert!(forward_response_header("mcp-session-id") && forward_response_header("retry-after") && !forward_response_header("set-cookie") && !forward_response_header("transfer-encoding"));
    }
}
