//! Port von app/main.py: Middleware (Security-Header, Origin-/Größen-Prüfung), Fehlerbehandlung, /health.
pub mod pagecache;
pub mod pathfix;
pub mod static_files;

use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::config;
use crate::db;
use crate::ui::{self, ReqInfo};

/// Kein Inline-JS mehr im Frontend → strenge CSP. Auch Inline-Styles sind aus: Klassen stehen in util.css, Werte aus Daten setzt `lrPaint` (app.js).
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; \
media-src 'self' blob: data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
frame-ancestors 'none'; manifest-src 'self'";
pub const API_PREFIXES: [&str; 13] = [
    "/v1",
    "/v1beta/",
    "/api/v1",
    "/anthropic",
    "/health",
    "/mcp",
    "/mcp/",
    "/passthrough/",
    "/a2a/",
    "/a2a.v1.",
    "/internal/cluster/",
    "/auth/saml/acs",
    "/auth/saml/slo",
];
pub const FORM_MAX: u64 = 1_000_000;
pub const MEDIA_MAX: u64 = 60_000_000;

/// Exaktes Präfix-Matching für `API_PREFIXES`: verhindert, dass `/v1-docs` oder `/health-ui`
/// versehentlich unter `/v1` oder `/health` fallen.
pub fn is_api_path(path: &str) -> bool {
    API_PREFIXES.iter().any(|p| {
        if p.ends_with('/') || p.ends_with('.') {
            path.starts_with(p)
        } else {
            path == *p || path.starts_with(&format!("{p}/"))
        }
    })
}

/// GET /health
/// GET /ca.crt – eigene CA der Instanz (`LR_CA_CERT`), sonst 404.
pub async fn ca_cert() -> axum::response::Response {
    use axum::response::IntoResponse;
    match crate::brand::ca_pem() {
        Some(pem) => {
            let raw_name = crate::brand::ca_name().unwrap_or_else(|| "ca.crt".into());
            let clean: String = raw_name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .take(64)
                .collect();
            let trimmed = clean.trim_start_matches('.');
            let name = if trimmed.is_empty() { "ca.crt".to_string() } else { trimmed.to_string() };
            (
                [
                    (axum::http::header::CONTENT_TYPE, "application/x-x509-ca-cert".to_string()),
                    (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
                    (axum::http::header::CACHE_CONTROL, "public, max-age=3600".to_string()),
                ],
                pem.to_string(),
            )
                .into_response()
        }
        None => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn health() -> Response {
    // Öffentlich nur der Status – keine Version (Fingerprinting, R6-10). Version bleibt intern (selfcheck/Log).
    if db::q1("SELECT 1", &[]).is_some() {
        (StatusCode::OK, Json(json!({"status": "ok"}))).into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"status": "error"}))).into_response()
    }
}

/// Fehlerantwort wie Pythons `http_error`-Handler: API-Präfixe → JSON `{"error":{"message","code"}}`, sonst error.html.
pub fn http_error_response(req: &ReqInfo, status: u16, detail: &str) -> Response {
    let p = &req.path;
    if is_api_path(p) {
        let body = json!({"error": {"message": detail, "code": status}});
        return (StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), Json(body)).into_response();
    }
    let text = if status == 404 { "Seite nicht gefunden.".to_string() } else { detail.to_string() };
    let mut ctx = db::Row::new();
    ctx.insert("status".into(), status.into());
    ctx.insert("title".into(), format!("Fehler {status}").into());
    ctx.insert("text".into(), text.into());
    ui::render(req, "error.html", None, None, status, ctx)
}

fn default_detail(status: StatusCode) -> &'static str {
    match status.as_u16() {
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    }
}

/// Router-eigene 404 (kein Pfad passt).
pub async fn not_found(req: ReqInfo) -> Response {
    // Starlette `redirect_slashes`: "/x" passt nirgends, "/x/" aber auf `/{author}/{name:path}` → 307 mit absoluter URL
    let p = req.path.as_str();
    // Nur harmlose Zeichen: Browser lesen "/\\evil.example" wie "//evil.example" und verließen die Seite.
    let plain = p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-._~%!$&'()*+,;=:@".contains(&b));
    if p.len() > 1 && plain && !p.ends_with('/') && p.matches('/').count() == 1 {
        let q = if req.raw_query.is_empty() { String::new() } else { format!("?{}", req.raw_query) };
        // relativ: kein Host-Header in der Location (Host-Header-Vergiftung)
        let loc = format!("{p}/{q}");
        if let Ok(v) = HeaderValue::from_str(&loc) {
            let mut r = Response::new(axum::body::Body::empty());
            *r.status_mut() = StatusCode::TEMPORARY_REDIRECT;
            r.headers_mut().insert(header::LOCATION, v);
            return r;
        }
    }
    http_error_response(&req, 404, "Not Found")
}

/// 404/405 ohne Body vom Router → wie Starlette-HTTPException behandeln (Allow-Header bleibt).
pub async fn normalize_errors(req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let resp = next.run(Request::from_parts(parts, body)).await;
    let st = resp.status();
    if (st == StatusCode::NOT_FOUND || st == StatusCode::METHOD_NOT_ALLOWED) && !resp.headers().contains_key(header::CONTENT_TYPE) {
        let allow = resp.headers().get(header::ALLOW).cloned();
        let mut r = http_error_response(&info, st.as_u16(), default_detail(st));
        *r.status_mut() = st;
        if let Some(a) = allow {
            r.headers_mut().insert(header::ALLOW, a);
        }
        return r;
    }
    resp
}

/// Listener mit `TCP_NODELAY` auf jeder Verbindung: ohne das bündelt Nagle kleine SSE-Chunks und wartet auf das ACK des
/// Clients (Delayed-ACK bis 40 ms je Chunk → Streams 40–50 ms langsamer). In `main.rs`:
/// `axum::serve(llmrouter::web::nodelay(listener), router.into_make_service_with_connect_info::<SocketAddr>())`.
pub fn nodelay(l: tokio::net::TcpListener) -> axum::serve::TapIo<tokio::net::TcpListener, fn(&mut tokio::net::TcpStream)> {
    use axum::serve::ListenerExt;
    fn tap(tcp: &mut tokio::net::TcpStream) {
        let _ = tcp.set_nodelay(true);
    }
    l.tap_io(tap as fn(&mut tokio::net::TcpStream))
}

/// Inferenz-Endpoints werden nicht komprimiert (gestreamte Tokens: Kompressions-CPU kostet
/// mehr Latenz als die kleinere Übertragung spart; Static/HTML bleibt komprimiert).
pub const NO_COMPRESS_PATHS: [&str; 3] = ["/v1/chat/completions", "/v1/messages", "/v1/responses"];

/// Marker in den Response-`Extensions`: `mark_no_compress` setzt ihn für Inferenz-Antworten,
/// die Kompressions-Predicate liest ihn. Extensions sind rein prozessintern und erreichen
/// Clients nie.
#[derive(Clone, Copy)]
pub struct NoCompress;

/// Predicate: wie bisher, zusätzlich ohne Kompression auf als Inferenz markierten Antworten
/// und nie für `text/event-stream`.
#[derive(Clone)]
pub struct NoCompressInference;

impl tower_http::compression::Predicate for NoCompressInference {
    fn should_compress<B>(&self, response: &axum::http::Response<B>) -> bool
    where
        B: axum::body::HttpBody,
    {
        if response.extensions().get::<NoCompress>().is_some() {
            return false;
        }
        if response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"))
        {
            return false;
        }
        tower_http::compression::predicate::DefaultPredicate::new().should_compress(response)
    }
}

/// Kompression (gzip/br) für HTML/JSON/Static – NIE für text/event-stream und nie für Inferenz.
pub fn compression() -> tower_http::compression::CompressionLayer<NoCompressInference> {
    tower_http::compression::CompressionLayer::new().compress_when(NoCompressInference)
}

/// Inferenz-Endpoints erhalten den No-Compress-Marker an der Response (siehe `NoCompress`).
/// Läuft als Middleware INNERHALB der Kompression (Response-Extensions sind für deren
/// Predicate sichtbar, für Clients unsichtbar).
pub async fn mark_no_compress(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut resp = next.run(req).await;
    if NO_COMPRESS_PATHS.iter().any(|p| path == *p || path.starts_with(&format!("{p}/"))) {
        resp.extensions_mut().insert(NoCompress);
    }
    resp
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error": msg}))).into_response()
}

fn set_default(h: &mut HeaderMap, name: &'static str, value: &'static str) {
    let n = HeaderName::from_static(name);
    if !h.contains_key(&n) {
        h.insert(n, HeaderValue::from_static(value));
    }
}

/// Einstellung „Nur für angemeldete Nutzer“: Seiten (Katalog, Rankings, Statistik, Doku) erst nach dem Login.
/// Offen bleiben API (Bearer-Key), Anmeldung/SSO/SCIM, statische Dateien, Health und die CA.
pub async fn login_wall(req: Request, next: Next) -> Response {
    if db::get_setting("login_required") != "1" {
        return next.run(req).await;
    }
    let path = req.uri().path().to_string();
    let open = is_api_path(&path)
        || ["/static/", "/auth/", "/scim/", "/lang/"].iter().any(|p| path.starts_with(p))
        || matches!(path.as_str(), "/login" | "/login/2fa" | "/signup" | "/logout" | "/ca.crt" | "/metrics" | "/.well-known/jwks.json" | "/favicon.ico" | "/robots.txt");
    if open || *req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let reads = matches!(*req.method(), Method::GET | Method::HEAD);
    let (parts, body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    if ui::current(&info).is_some() {
        return next.run(Request::from_parts(parts, body)).await;
    }
    if path.starts_with("/api/") {
        return json_err(StatusCode::UNAUTHORIZED, "Anmeldung erforderlich");
    }
    let next_q = if info.raw_query.is_empty() { path.clone() } else { format!("{path}?{}", info.raw_query) };
    // Ein Formular lässt sich nach dem Login nicht wiederholen, also ohne Rücksprung
    let loc = if reads { format!("/login?next={}", crate::ui::quote(&next_q)) } else { "/login".to_string() };
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = StatusCode::SEE_OTHER;
    if let Ok(v) = HeaderValue::from_str(&loc) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// Origin-/Fetch-Site-Prüfung, Größenlimit, Security-Header (security_headers aus app/main.py).
pub async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    // frühe Ablehnungen bekommen dieselben Security-Header wie normale Antworten
    let mut resp = match ui_guard(req, &path) {
        Err(early) => early,
        Ok(req) => match form_token(req, &path).await {
            Err(early) => early,
            Ok(req) => next.run(req).await,
        },
    };
    apply_headers(&mut resp, &path);
    resp
}

/// Browser-Formulare/JSON der UI: doppelte Single-Value-Header ablehnen (HTTP/2-Desync-Schutz),
/// Größe begrenzen (auch ohne Content-Length, z. B. chunked) und Origin prüfen.
fn ui_guard(req: Request, path: &str) -> Result<Request, Response> {
    const SINGLE_HEADERS: &[&str] = &[
        "host",
        "origin",
        "sec-fetch-site",
        "content-type",
        "authorization",
        "x-api-key",
        "x-lr-proxy",
        "x-forwarded-host",
        "x-real-ip",
    ];
    for &hn in SINGLE_HEADERS {
        let mut it = req.headers().get_all(hn).iter();
        if it.next().is_some() && it.next().is_some() {
            return Err(json_err(StatusCode::BAD_REQUEST, "Doppelter Header nicht erlaubt"));
        }
    }
    let m = req.method().clone();
    if matches!(m, Method::POST | Method::PUT | Method::PATCH | Method::DELETE) && !is_api_path(path) {
        // Browser-Formulare/JSON der UI: Größe begrenzen + Origin muss die eigene sein (zweite CSRF-Schicht,
        // deckt auch Login/Signup ab, die noch keinen Session-Token haben)
        let hv = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let len: u64 = hv("content-length").trim().parse().unwrap_or(0);
        let max = if path.starts_with("/api/media/") { MEDIA_MAX } else { FORM_MAX };
        if len > max {
            return Err(json_err(StatusCode::PAYLOAD_TOO_LARGE, "Request zu groß"));
        }
        let origin = hv("origin");
        let host = hv("host");
        let allow_http = !config::get().secure_cookies;
        if !origin.is_empty() && !own_origin(&origin, &host, allow_http) {
            return Err(json_err(StatusCode::FORBIDDEN, "Fremde Herkunft (Origin) – Request abgelehnt"));
        }
        if hv("sec-fetch-site") == "cross-site" {
            return Err(json_err(StatusCode::FORBIDDEN, "Cross-Site-Request abgelehnt"));
        }
        // Alle Cookie-Header prüfen (HTTP/2-Multi-Cookie-Header-Schutz) + __Host-lr_s / lr_s.
        let sess_pref = format!("{}=", config::cookie_name(ui::COOKIE));
        let sess_leg = format!("{}=", ui::COOKIE);
        let has_session = req.headers().get_all("cookie").iter().any(|h| {
            h.to_str().is_ok_and(|s| {
                s.split(';').any(|p| {
                    let t = p.trim_start();
                    t.starts_with(&sess_pref) || t.starts_with(&sess_leg)
                })
            })
        });
        let ct_raw = hv("content-type").to_ascii_lowercase();
        let ct_essence = ct_raw.split(';').next().unwrap_or("").trim();
        let is_plain_form_post = m == Method::POST && ct_essence == "application/x-www-form-urlencoded";
        if has_session && origin.is_empty() && hv("sec-fetch-site").is_empty() && !matches!(m, Method::GET | Method::HEAD | Method::OPTIONS)
            && hv("x-csrf-token").is_empty()
            && !is_plain_form_post
        {
            return Err(json_err(StatusCode::FORBIDDEN, "CSRF-Token fehlt – Seite neu laden"));
        }
        // Limit auch beim Lesen durchsetzen (chunked Bodies haben keine Content-Length)
        let (parts, body) = req.into_parts();
        let body = axum::body::Body::new(http_body_util::Limited::new(body, max as usize));
        return Ok(Request::from_parts(parts, body));
    }
    Ok(req)
}

/// Ist `origin` die eigene Adresse? Zählt der Host des Requests oder die öffentliche URL (falls der Proxy den Host-Header
/// ändert). Mit `strict_origin` zählen nur die öffentliche URL und die Hosts eigener Endpoints.
fn own_origin(origin: &str, host: &str, allow_http: bool) -> bool {
    let is_host = |h: &str| origin == format!("https://{h}") || (allow_http && origin == format!("http://{h}"));
    if let Some(p) = public_origin()
        && (origin == p || db::get_setting("strict_origin") == "1")
    {
        return origin == p || (crate::core::endpoints::by_own_host(host).is_some() && is_host(host));
    }
    is_host(host)
}

/// Schickt der Request einen `Origin`, muss er die eigene Adresse sein – mit Schema, Host und Port.
pub fn origin_allowed(h: &axum::http::HeaderMap) -> bool {
    let Some(origin) = h.get(header::ORIGIN) else { return true };
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    origin.to_str().is_ok_and(|o| own_origin(o, host, !config::get().secure_cookies))
}

/// Origin der eingestellten öffentlichen URL (ohne Pfad), falls gesetzt.
pub fn public_origin() -> Option<String> {
    let u = url::Url::parse(db::get_setting("public_url").trim()).ok()?;
    Some(u.origin().ascii_serialization()).filter(|o| o != "null")
}

/// Formular mit gültiger Session, aber ohne Herkunftsangabe des Browsers: Das Token muss im Formular stehen. So hängt der
/// Schutz nicht allein an der Prüfung im jeweiligen Handler.
async fn form_token(req: Request, path: &str) -> Result<Request, Response> {
    let marked = ["origin", "sec-fetch-site", "x-csrf-token"].iter().any(|n| req.headers().get(*n).is_some_and(|v| !v.is_empty()));
    let form = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("application/x-www-form-urlencoded"));
    let login = matches!(path, "/login" | "/login/2fa" | "/signup") || path.starts_with("/auth/");
    if *req.method() != Method::POST || is_api_path(path) || !form || login || marked {
        return Ok(req);
    }
    let (parts, body) = req.into_parts();
    let Some((_, session)) = ui::current(&ReqInfo::from_parts(&parts)) else {
        return Ok(Request::from_parts(parts, body));
    };
    let Ok(bytes) = axum::body::to_bytes(body, FORM_MAX as usize).await else {
        return Err(json_err(StatusCode::PAYLOAD_TOO_LARGE, "Request zu groß"));
    };
    let token = ui::req::parse_urlencoded(&bytes).into_iter().find(|(k, _)| k == "csrf").map(|(_, v)| v).unwrap_or_default();
    if !crate::security::compare_digest(token.as_bytes(), session.csrf.as_bytes()) {
        return Err(json_err(StatusCode::FORBIDDEN, "CSRF-Token fehlt – Seite neu laden"));
    }
    Ok(Request::from_parts(parts, axum::body::Body::from(bytes)))
}

fn apply_headers(resp: &mut Response, path: &str) {
    let h = resp.headers_mut();
    set_default(h, "x-content-type-options", "nosniff");
    set_default(h, "referrer-policy", "same-origin");
    set_default(h, "x-frame-options", "DENY");
    set_default(h, "cross-origin-opener-policy", "same-origin");
    // Mikrofon nur dort, wo Sprache aufgenommen wird (Chat und Studio).
    let mic = if matches!(path, "/chat" | "/playground") { "(self)" } else { "()" };
    if let Ok(v) = HeaderValue::from_str(&format!("camera=(), microphone={mic}, geolocation=(), payment=(), usb=()")) {
        h.entry("permissions-policy").or_insert(v);
    }
    if config::get().secure_cookies {
        set_default(h, "strict-transport-security", "max-age=31536000");
    }
    let is_html = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("text/html"));
    let ct_head = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").split(';').next().unwrap_or("").trim();
    let is_json = ct_head == "application/json" || ct_head.ends_with("+json");
    if is_html {
        set_default(h, "content-security-policy", CSP);
        set_default(h, "cache-control", "no-store");
    } else if path.starts_with("/static/") {
        set_default(h, "cache-control", "public, max-age=604800");
    } else if is_json || ct_head == "text/csv" || ct_head == "application/x-ndjson" {
        // API-JSON- und CSV-/NDJSON-Antworten nie im gemeinsamen/privaten Cache eines Proxys halten
        // (wohl aber unverändert lassen, wenn ein Handler bewusst selbst ein Cache-Control gesetzt hat).
        set_default(h, "cache-control", "no-store");
    }
}
