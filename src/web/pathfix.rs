//! Port von app/apipaths.py (nur Middleware + fix_path): doppelte Schrägstriche, doppeltes /v1-Präfix, Slash am Ende,
//! POSTs ohne Präfix landen intern auf dem richtigen Endpunkt. Antwort-Header `x-llmrouter-path` nennt den benutzten Pfad.
use axum::extract::Request;
use axum::http::{HeaderValue, Method, Uri};
use axum::middleware::Next;
use axum::response::Response;

pub const API_ROOTS: [&str; 3] = ["/v1", "/api/v1", "/anthropic/v1"];
pub const ROOT_POST: [&str; 6] = ["/chat/completions", "/completions", "/responses", "/messages", "/embeddings", "/fim/completions"];

/// Ursprünglicher Pfad, falls PathFix ihn geändert hat (Python: `scope["lr_orig_path"]`).
#[derive(Debug, Clone)]
pub struct OrigPath(pub String);

pub fn is_api(p: &str) -> bool {
    API_ROOTS.iter().any(|r| p == *r || p.strip_prefix(r).is_some_and(|rest| rest.starts_with('/')))
}

/// `re.sub(r"/{2,}", "/", path)`
fn squash_slashes(path: &str) -> String {
    let mut o = String::with_capacity(path.len());
    let mut prev = false;
    for c in path.chars() {
        if c == '/' {
            if !prev {
                o.push('/');
            }
            prev = true;
        } else {
            prev = false;
            o.push(c);
        }
    }
    o
}

/// `_DUP.sub(lambda m: "/" + m.group(1), p)` mit
/// `^/(api/v1|anthropic/v1|v1)(?:/(?:api/)?v1)+(?=/|$)` (Backtracking über die Wiederholungen wie Python).
fn dedup_prefix(p: &str) -> String {
    for root in ["api/v1", "anthropic/v1", "v1"] {
        let Some(rest) = p.strip_prefix('/').and_then(|r| r.strip_prefix(root)) else { continue };
        // mögliche Endpositionen nach 1..n Wiederholungen von "/v1" bzw. "/api/v1"
        let mut ends = Vec::new();
        let mut cur = rest;
        loop {
            let next = if let Some(r) = cur.strip_prefix("/api/v1") {
                r
            } else if let Some(r) = cur.strip_prefix("/v1") {
                r
            } else {
                break;
            };
            ends.push(next);
            cur = next;
        }
        for tail in ends.into_iter().rev() {
            if tail.is_empty() || tail.starts_with('/') {
                return format!("/{root}{tail}");
            }
        }
    }
    p.to_string()
}

/// Korrigierter API-Pfad (oder unverändert).
pub fn fix_path(path: &str, method: Option<&str>) -> String {
    let mut p = if path.contains("//") { squash_slashes(path) } else { path.to_string() };
    p = dedup_prefix(&p);
    if method == Some("POST") && ROOT_POST.contains(&p.as_str()) {
        p = format!("/v1{p}"); // Base-URL ohne /v1 eingetragen
    }
    if !is_api(&p) {
        return path.to_string();
    }
    if p.len() > 1 && p.ends_with('/') {
        p = p.trim_end_matches('/').to_string(); // sonst 307-Redirect, dem viele Clients bei POST nicht folgen
    }
    p
}

/// Hüllt einen fertigen Router in die Pfad-Korrektur. Muss AUSSEN sitzen (vor dem Routing) – `Router::layer` liefe erst
/// nach der Routenauswahl und könnte den Pfad nicht mehr ändern.
pub fn wrap(inner: axum::Router) -> axum::Router {
    use tower::Layer;
    axum::Router::new().fallback_service(axum::middleware::from_fn(path_fix).layer(inner))
}

/// Äußerste Schicht: eigene Endpoints erkennen (Präfix `/<slug>/…` oder eigener Host), dann Pfad-Korrektur.
pub async fn path_fix(mut req: Request, next: Next) -> Response {
    use crate::core::endpoints;
    // Den internen Endpoint-Header setzt nur diese Schicht – nie vom Client übernehmen.
    req.headers_mut().remove(endpoints::HEADER);
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let mut ep = None;
    let mut base = path.clone();
    if let Some((e, rest)) = endpoints::split_path(&path, &method) {
        ep = Some(e);
        base = rest;
    } else if endpoints::split_path_disabled(&path, &method).is_some() {
        return disabled(true, req.headers(), axum::http::StatusCode::NOT_FOUND);
    } else {
        let host = crate::proxy::prepare::request_host_of(req.headers());
        if let Some(e) = endpoints::by_own_host(&host) {
            if !e.enabled {
                return disabled(is_api(&fix_path(&path, Some(&method))), req.headers(), axum::http::StatusCode::FORBIDDEN);
            }
            ep = Some(e);
        }
    }
    // Pfad-Endpoints laufen über einen synthetischen Host durch die Host-Kette (`request_host_of`); eigene Hosts
    // identifizieren den Endpoint schon selbst.
    if base != path
        && let Some(e) = &ep
        && let Ok(v) = HeaderValue::from_str(&e.slug)
    {
        req.headers_mut().insert(endpoints::HEADER, v);
    }
    let new = fix_path(&base, Some(&method));
    let changed = new != path;
    if changed {
        let pq = match req.uri().query() {
            Some(q) => format!("{new}?{q}"),
            None => new.clone(),
        };
        let mut parts = req.uri().clone().into_parts();
        parts.path_and_query = pq.parse().ok();
        if let Ok(u) = Uri::from_parts(parts) {
            *req.uri_mut() = u;
        }
        req.extensions_mut().insert(OrigPath(path));
    }
    let is_ws = req.method() == Method::GET && req.headers().contains_key("sec-websocket-key");
    let slug = ep.as_ref().map(|e| e.slug.clone());
    let mut resp = endpoints::scope_response(ep, next.run(req)).await;
    if !is_ws {
        if changed && let Ok(v) = HeaderValue::from_str(&new) {
            resp.headers_mut().append("x-llmrouter-path", v);
        }
        if let Some(s) = slug
            && let Ok(v) = HeaderValue::from_str(&s)
        {
            resp.headers_mut().append("x-llmrouter-endpoint", v);
        }
    }
    resp
}

/// Antwort für Requests an einen ausgeschalteten Endpoint (fail-closed: ohne seine Regeln kein Zugang).
/// Pfad → 404 (die Adresse gibt es gerade nicht), eigener Host → 403 (der ganze Host ist gesperrt).
fn disabled(api: bool, headers: &axum::http::HeaderMap, status: axum::http::StatusCode) -> Response {
    use axum::response::IntoResponse;
    let en = headers
        .get("accept-language")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("en"));
    let msg = if en { "This endpoint is disabled" } else { "Dieser Endpoint ist ausgeschaltet" };
    if api {
        let body = serde_json::json!({"error": {"message": msg, "type": "permission_error", "code": "endpoint_disabled"}});
        (status, axum::Json(body)).into_response()
    } else {
        (status, [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], msg).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixes() {
        let f = |p: &str, m: &str| fix_path(p, Some(m));
        assert_eq!(f("/api/v1//chat/completions", "POST"), "/api/v1/chat/completions");
        assert_eq!(f("/api/v1/v1/chat/completions", "POST"), "/api/v1/chat/completions");
        assert_eq!(f("/v1/chat/completions/", "POST"), "/v1/chat/completions");
        assert_eq!(f("/chat/completions", "POST"), "/v1/chat/completions");
        assert_eq!(f("/v1/v1/messages", "POST"), "/v1/messages");
        assert_eq!(f("/anthropic/v1/v1/messages", "POST"), "/anthropic/v1/messages");
        assert_eq!(f("/v1/api/v1/models", "GET"), "/v1/models");
        assert_eq!(f("/v1/v1x/models", "GET"), "/v1/v1x/models");
        assert_eq!(f("/v1/v1/v1x", "GET"), "/v1/v1x");
        assert_eq!(f("/chat/completions", "GET"), "/chat/completions");
        assert_eq!(f("/models//evil.tld", "GET"), "/models//evil.tld");
        assert_eq!(f("/settings/keys/", "GET"), "/settings/keys/");
        assert_eq!(f("/v1/", "GET"), "/v1");
        assert_eq!(f("/v1//v1/x", "GET"), "/v1/x");
    }
}
