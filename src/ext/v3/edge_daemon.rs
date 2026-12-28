//! Desktop-Edge-Daemon (`llmrouter edge --upstream https://... --bind 127.0.0.1:4141`).
//!
//! Leichtgewichtiger lokaler HTTP-Proxy für Coding-Agents (Claude Code, Codex, OpenCode, Cursor).
//! Liest den API-Key ausschließlich aus `$LLMROUTER_API_KEY` (niemals aus Dateien oder CLI-Args!)
//! und leitet alle Requests über `read_limited` sicher ans konfigurierte Gateway weiter.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::proxy::util::read_limited;

const MAX_EDGE_BODY: usize = 32 * 1024 * 1024;

#[derive(Clone)]
struct EdgeState {
    upstream: String,
    api_key: String,
    client: reqwest::Client,
}

async fn edge_proxy(State(st): State<Arc<EdgeState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    // DNS-Rebinding- & Browser-Cross-Origin-Schutz: sonst kann jede Webseite $LLMROUTER_API_KEY missbrauchen!
    let host = parts.headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("");
    let host_only = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host).trim_matches(|c| c == '[' || c == ']');
    if !matches!(host_only, "127.0.0.1" | "localhost" | "::1") {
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
    for (k, v) in &parts.headers {
        if matches!(k.as_str(), "content-type" | "accept" | "anthropic-version" | "x-lr-geo" | "x-lr-max-cost" | "x-lr-tags" | "x-lr-receipt")
            && let Ok(vs) = v.to_str()
        {
            rb = rb.header(k.as_str(), vs);
        }
    }
    if !raw.is_empty() {
        rb = rb.body(raw.to_vec());
    }
    let Ok(resp) = rb.send().await else {
        return (StatusCode::BAD_GATEWAY, "edge upstream unreachable").into_response();
    };
    let status = resp.status().as_u16();
    let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_string();
    // SSE-Streams direkt durchstreamen statt komplett zu puffern!
    if ct.contains("text/event-stream") {
        return (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            [("content-type", ct)],
            axum::body::Body::from_stream(resp.bytes_stream()),
        )
            .into_response();
    }
    let Ok(bytes) = read_limited(resp, MAX_EDGE_BODY).await else {
        return (StatusCode::BAD_GATEWAY, "edge response too large").into_response();
    };
    (StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), [("content-type", ct)], bytes).into_response()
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
    let client = match reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(120)).build() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("edge: HTTP-Client-Fehler: {e}");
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
        let state = Arc::new(EdgeState { upstream: upstream.clone(), api_key, client });
        let app = Router::new().fallback(edge_proxy).with_state(state);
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
