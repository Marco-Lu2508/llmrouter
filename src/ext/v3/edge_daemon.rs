//! Desktop-Edge-Daemon (`llmrouter edge https://router.example.org 127.0.0.1:4141`, beides auch über `LLMROUTER_UPSTREAM`
//! und `LLMROUTER_EDGE_BIND`).
//!
//! Leichtgewichtiger lokaler HTTP-Proxy für Coding-Agents (Claude Code, Codex, OpenCode, Cursor).
//! Liest den API-Key ausschließlich aus `$LLMROUTER_API_KEY` (niemals aus Dateien oder CLI-Args!)
//! und leitet alle Requests und Antworten gestreamt ans konfigurierte Gateway weiter.
//!
//! Im LAN nur mit `LLMROUTER_EDGE_ALLOW_NON_LOOPBACK=1` **und** `LLMROUTER_EDGE_TOKEN` (das die Clients als
//! ihren API-Key senden): Dann geht jede IP-Adresse als Host, Namen nur aus `LLMROUTER_EDGE_HOSTS=pc.lan,edge`.
//! Der hinterlegte Schlüssel wird nie an Admin-/Management-Pfade gehängt (Pfad-Allowlist, normalisiert).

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
    lan: Option<Lan>,
}

/// Betrieb im LAN statt nur auf Loopback.
#[derive(Clone)]
pub struct Lan {
    /// Zusätzliche Hostnamen, unter denen der Daemon erreichbar ist.
    pub hosts: Vec<String>,
    /// Clients müssen es als API-Key mitschicken – sonst könnte jeder im Netz den hinterlegten Schlüssel benutzen.
    pub token: String,
}

/// Bringt der Client das LAN-Token mit (`Authorization: Bearer`, `x-api-key` oder `x-goog-api-key`)?
fn token_ok(h: &HeaderMap, want: &str) -> bool {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::trim);
    let bearer = get("authorization").and_then(|v| v.split_once(' ')).filter(|(s, _)| s.eq_ignore_ascii_case("bearer")).map(|(_, t)| t.trim());
    !want.is_empty() && [bearer, get("x-api-key"), get("x-goog-api-key")].into_iter().flatten().any(|t| crate::security::compare_digest(t.as_bytes(), want.as_bytes()))
}

/// Darf der Host-Header hierher zeigen? Immer Loopback, mit und ohne Port. Im LAN-Betrieb (`lan`) zusätzlich jede IP-Adresse
/// und die eingetragenen Namen: DNS-Rebinding braucht einen fremden Namen, eine Adresse ist also unbedenklich.
fn host_ok(host: &str, lan: Option<&[String]>) -> bool {
    let Some(h) = crate::net::public::header_host(host) else { return false };
    is_loopback_host(&h) || lan.is_some_and(|names| h.parse::<std::net::IpAddr>().is_ok() || names.iter().any(|n| n.eq_ignore_ascii_case(&h)))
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

/// Darf der Pfad durch den Edge-Daemon? Nur Inferenz- und Client-Pfade, geprüft in der Form, die das Gateway daraus macht
/// (`pathfix` kürzt z. B. `/api/v1/v1/keys` zu `/api/v1/keys`). Kodierte Trenner und Punkt-Segmente lehnen wir ganz ab, statt
/// sie aufzulösen: Das Gateway dekodiert anders oft als wir und sähe sonst einen anderen Pfad als den geprüften.
pub fn edge_path_ok(raw_path: &str) -> bool {
    let mut p = raw_path.split(['?', '#']).next().unwrap_or("").to_string();
    // Bis zum festen Punkt dekodieren; jede Zwischenstufe muss sauber sein.
    for _ in 0..4 {
        if !p.starts_with('/') || p.contains(['\\', '\0']) || p.contains("//") || p.split('/').any(|s| matches!(s, "." | "..")) {
            return false;
        }
        let dec = percent_encoding::percent_decode_str(&p).decode_utf8_lossy().into_owned();
        if dec == p {
            return allowed(&crate::web::pathfix::fix_path(&p, None));
        }
        p = dec;
    }
    false
}

/// Erstes Segment hinter `/v1` bzw. `/api/v1`. Bewusst eine Positivliste: Neue Verwaltungs-Routen sind damit von selbst
/// gesperrt. Nicht dabei sind u. a. Admin, Keys, Prompts, Projekte, Berichte, Sandbox und Webhooks.
const CLIENT_PATHS: [&str; 32] = [
    "audio", "batches", "chat", "cli", "clients", "completions", "compute", "containers", "conversations", "credits", "decisions", "edge", "embeddings", "files",
    "fim", "generation", "hub", "images", "key", "live", "media", "messages", "models", "moderations", "realtime", "rerank", "responses", "search",
    "simulate", "skills", "vector_stores", "videos",
];

fn allowed(p: &str) -> bool {
    let first = |rest: &str| rest.trim_start_matches('/').split('/').next().unwrap_or("").to_string();
    let under = |base: &str| p.strip_prefix(base).filter(|r| r.is_empty() || r.starts_with('/'));
    if let Some(rest) = under("/anthropic/v1") {
        return matches!(first(rest).as_str(), "messages" | "models");
    }
    if let Some(rest) = under("/api/v1").or_else(|| under("/v1")) {
        return rest.is_empty() || CLIENT_PATHS.contains(&first(rest).as_str());
    }
    // `/a2a.v1.AgentService/{method}` ist die gRPC-Form
    let segs: Vec<&str> = p.split('/').skip(1).collect();
    // Verwaltung gehört nicht auf den Edge-Daemon, der jedem lokalen Programm denselben Key leiht.
    if let ["mcp", name] = segs[..] {
        return !name.eq_ignore_ascii_case("admin");
    }
    p == "/health" || p.starts_with("/v1beta/models/") || matches!(segs[..], ["mcp"] | ["a2a", _, "rpc"] | ["a2a.v1.AgentService", _])
}

/// Begrenzt ein gestreamtes Body-Stream auf `MAX_EDGE_BODY` (Fehler danach statt endlosem Puffer).
fn limited_stream(body: axum::body::Body) -> axum::body::Body {
    axum::body::Body::from_stream(async_stream::stream! {
        use futures::StreamExt;
        let mut total: usize = 0;
        let mut s = body.into_data_stream();
        while let Some(r) = s.next().await {
            match r {
                Ok(c) => {
                    total = total.saturating_add(c.len());
                    if total > MAX_EDGE_BODY {
                        yield Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "edge body too large"));
                        break;
                    }
                    yield Ok(c);
                }
                Err(e) => {
                    yield Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()));
                    break;
                }
            }
        }
    })
}

async fn edge_proxy(State(st): State<Arc<EdgeState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    // DNS-Rebinding- & Browser-Cross-Origin-Schutz: sonst kann jede Webseite $LLMROUTER_API_KEY missbrauchen!
    let host = parts.headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !host_ok(host, st.lan.as_ref().map(|l| l.hosts.as_slice())) {
        return (StatusCode::FORBIDDEN, "edge: invalid host header").into_response();
    }
    if st.lan.as_ref().is_some_and(|l| !token_ok(&parts.headers, &l.token)) {
        return (StatusCode::UNAUTHORIZED, "edge: missing or wrong token").into_response();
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
    // Nur Inferenz-/Client-Pfade bekommen den Schlüssel; Admin/Management wird nie weitergeleitet.
    // (Der rohe Pfad erlaubter Anfragen bleibt erhalten – Query inklusive.)
    if !edge_path_ok(parts.uri.path()) {
        return (StatusCode::FORBIDDEN, "edge: path not allowed").into_response();
    }
    let pq = parts.uri.path_and_query().map(|x| x.as_str()).unwrap_or("/");
    let target = format!("{}{pq}", st.upstream.trim_end_matches('/'));
    let mut rb = st.client.request(method, &target);
    if !st.api_key.is_empty() {
        rb = rb.bearer_auth(&st.api_key);
    }
    for (k, v) in parts.headers.iter().filter(|(k, _)| forward_request_header(k.as_str())) {
        rb = rb.header(k, v);
    }
    // Body streamen statt puffern (SSE-Antworten bleiben davon unberührt gestreamt).
    rb = rb.body(reqwest::Body::wrap_stream(limited_stream(body).into_data_stream()));
    let Ok(resp) = rb.send().await else {
        return (StatusCode::BAD_GATEWAY, "edge upstream unreachable").into_response();
    };
    let headers: HeaderMap = resp.headers().iter().filter(|(k, _)| forward_response_header(k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    (resp.status(), headers, axum::body::Body::from_stream(resp.bytes_stream())).into_response()
}

/// Fertiger Router des Daemons. `lan` = Hostnamen und Token, wenn er nicht nur an Loopback hängt.
pub fn router(upstream: String, api_key: String, lan: Option<Lan>) -> Result<Router, String> {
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
    // LAN-Modus braucht ein Token, das Clients als ihren API-Key mitbringen – sonst wäre der
    // hinterlegte Schlüssel für jede LAN-IP ohne jede Prüfung nutzbar.
    let token = std::env::var("LLMROUTER_EDGE_TOKEN").unwrap_or_default().trim().to_string();
    if !addr.ip().is_loopback() && token.is_empty() {
        eprintln!("edge: LAN-Bind ({addr}) verweigert ohne LLMROUTER_EDGE_TOKEN – Clients müssen es als API-Key senden");
        return 2;
    }
    let api_key = std::env::var("LLMROUTER_API_KEY").unwrap_or_default();
    let lan = (!addr.ip().is_loopback()).then(|| {
        let names = std::env::var("LLMROUTER_EDGE_HOSTS").unwrap_or_default();
        let hosts = names.split(',').map(|n| n.trim().trim_end_matches('.').to_string()).filter(|n| !n.is_empty()).collect();
        Lan { hosts, token }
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
        for h in ["", "evil.example", "localhost.evil.example", "[::2]", "[::1", "::1", "localhost@evil.example", "evil.example@127.0.0.1:8000", "127.0.0.1.evil.example:80", "[::1].evil.example", "[::1]x:80", "localhost:80:90", "localhost:x"] {
            assert!(!host_ok(h, None), "{h}");
        }
        // LAN-Betrieb: Adressen und eingetragene Namen
        let names = ["pc.lan".to_string()];
        for h in ["192.168.1.10:4141", "[fd00::5]:4141", "localhost", "PC.lan:4141", "pc.lan."] {
            assert!(host_ok(h, Some(&names)), "{h}");
        }
        assert!(!host_ok("192.168.1.10:4141", None));
        for h in ["evil.example:4141", "pc.lan.evil.example", "x@192.168.1.10", "[fd00::5].evil.example"] {
            assert!(!host_ok(h, Some(&names)), "{h}");
        }
    }

    #[test]
    fn edge_paths_allowlist() {
        for ok in ["/v1/chat/completions", "/v1beta/models/x:generateContent", "/api/v1/hub", "/anthropic/v1/messages", "/mcp/github", "/mcp", "/mcp/router", "/v1/media/generations", "/v1/skills", "/v1/compute/sessions", "/a2a/agent/rpc", "/a2a.v1.AgentService/Invoke", "/health", "/v1/models"] {
            assert!(edge_path_ok(ok), "{ok}");
        }
        for bad in ["/mcp/admin", "/mcp/Admin", 
            "/api/v1/admin/enterprise", "/admin", "/admin/keys", "/passthrough/openai/chat", "/internal/cluster/x", "/scim/v2/t/Users",
            "/metrics", "/v1/keys/ephemeral", "/v1/keys", "/v1/../admin", "/%61dmin", "/api/%76%31/admin/x",
            "/v1/%2e%2e/admin", "/api/v1/%2e%2e/admin", "/unknown", "/", "/v1x/chat",
        ] {
            assert!(!edge_path_ok(bad), "{bad}");
        }
        // Doppelt kodiert: Das Gateway sieht hier eine Admin-Route, aufgelöst sähe der Pfad harmlos aus.
        for bad in ["/api/v1/admin/enterprise/team-keys/1/%252e%252e/%252e%252e/%252e%252e/%252e%252e/models", "/%2561dmin", "//v1//chat", "/v1%2Fkeys", "/v1/a%5c..%5cb", "/api/v1/keys/abc", "/api/v1/auth/keys"] {
            assert!(!edge_path_ok(bad), "{bad}");
        }
        // Das Gateway kürzt doppelte Präfixe – geprüft wird, was danach übrig bleibt
        for bad in ["/api/v1/v1/admin/export/usage", "/api/v1/api/v1/admin/key-rotate", "/v1/v1/keys/ephemeral", "/v1/api/v1/keys", "/anthropic/v1/v1/admin", "/api/v1/%76%31/admin/key-rotate", "/v1/v1/v1/auth/keys/"] {
            assert!(!edge_path_ok(bad), "{bad}");
        }
        for bad in ["/api/v1/sandbox/wasm", "/api/v1/prompts", "/api/v1/prompts/x/rollback", "/api/v1/projects", "/api/v1/reports/spend", "/api/v1/webhooks/stripe", "/anthropic/v1/keys", "/v1beta/keys", "/mcp/v1/admin/x", "/a2a/api/v1/admin/x"] {
            assert!(!edge_path_ok(bad), "{bad}");
        }
        for ok in ["/v1/v1/chat/completions", "/api/v1/v1/models", "/v1", "/v1/responses/r1/cancel", "/v1/messages/batches", "/api/v1/edge/profile", "/v1/vector_stores/a/files"] {
            assert!(edge_path_ok(ok), "{ok}");
        }
        assert!(edge_path_ok("/v1/models/openai%2Fgpt-5") && edge_path_ok("/api/v1/key"));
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
