//! Port von app/apipaths.py (Router-Teil): unbekannte Pfade unter /v1, /api/v1, /anthropic/v1 → JSON-404/405 im
//! Client-Format (Anthropic, wenn der Pfad nach /messages aussieht oder `anthropic-version` gesetzt ist) statt HTML-Seite.
//! Die Pfad-Korrektur (PathFix) liegt in `web::pathfix`; der Originalpfad kommt aus den Request-Extensions (`OrigPath`).
//! Python liest die Routentabelle aus FastAPI; hier steht sie fest in `table` (aus allen app/*.py-Routen).
mod difflib;
mod table;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;

use crate::proxy::err;
use crate::state::AppState;
use crate::ui::{ReqInfo, public_base};
use crate::web::pathfix::{OrigPath, is_api};

pub use difflib::{close_match, ratio};
pub use table::API_ROUTES;

/// Pfad-Vorlage (`/v1/files/{fid}`) gegen konkreten Pfad: `{x}` = genau ein nichtleeres Segment (Starlette `[^/]+`).
fn tpl_match(tpl: &str, path: &str) -> bool {
    let (a, b): (Vec<&str>, Vec<&str>) = (tpl.split('/').collect(), path.split('/').collect());
    a.len() == b.len() && a.iter().zip(&b).all(|(t, p)| if t.starts_with('{') && t.ends_with('}') { !p.is_empty() } else { t == p })
}

/// Methoden aller Routen, deren Pfad passt (ohne HEAD), sortiert.
fn methods_for(path: &str) -> Vec<&'static str> {
    let mut m: Vec<&'static str> = API_ROUTES.iter().filter(|(t, _)| tpl_match(t, path)).flat_map(|(_, ms)| ms.iter().copied()).collect();
    m.sort_unstable();
    m.dedup();
    m.retain(|x| *x != "HEAD");
    m
}

/// `len(re.findall(r"/v1(?=/|$)", s))`
fn count_v1(s: &str) -> usize {
    s.match_indices("/v1").filter(|(i, m)| matches!(s.as_bytes().get(i + m.len()), None | Some(b'/'))).count()
}

/// Handler für alles unter den API-Wurzeln, was keine eigene Route hat (und für falsche Methoden bekannter Pfade).
pub async fn unknown_api(req: Request) -> Response {
    let (parts, _body) = req.into_parts();
    let info = ReqInfo::from_parts(&parts);
    let path = info.path.clone();
    let orig = parts.extensions.get::<OrigPath>().map(|o| o.0.clone()).unwrap_or_else(|| path.clone());
    let hdr = |k: &str| info.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let fmt = if path.contains("/messages") || !hdr("anthropic-version").is_empty() || path.starts_with("/anthropic/") { "anthropic" } else { "openai" };
    let method = info.method.as_str();
    // Pfad gibt es, nur nicht mit dieser Methode → 405 statt 404
    let allowed = methods_for(&path);
    let known = allowed.contains(&method) || (method == "HEAD" && allowed.contains(&"GET"));
    if !allowed.is_empty() && !known {
        let msg = format!("{method} {path} geht nicht – erlaubt: {}", allowed.join(", "));
        return err(fmt, 405, &msg, Some("method_not_allowed")).into_response();
    }
    let mut hints: Vec<String> = Vec::new();
    if count_v1(&orig) > 1 {
        hints.push(format!("Base-URL ohne /v1 eintragen: {}", public_base(&info)));
    }
    if orig.contains("//") {
        hints.push("Base-URL ohne abschließenden Schrägstrich eintragen".into());
    }
    let known_paths: Vec<&str> = API_ROUTES.iter().map(|(p, _)| *p).filter(|p| !p.contains('{') && is_api(p)).collect();
    if let Some(c) = close_match(&path, &known_paths, 0.75) {
        hints.push(format!("Meintest du {c}?"));
    }
    hints.push("Endpunkte: POST /v1/chat/completions · /v1/responses · /v1/messages · /v1/completions · GET /v1/models".into());
    let msg = format!("Unbekannter API-Pfad: {method} {orig}. {}", hints.join(" · "));
    err(fmt, 404, &msg, Some("not_found")).into_response()
}

/// Falsche Methode bei einer vorhandenen Route: unter API-Wurzeln wie `unknown_api` (JSON-405 mit Hinweis), sonst
/// der Standard-405 (Allow-Header bleibt, `normalize_errors` macht daraus die gewohnte Fehlerseite).
async fn method_not_allowed(req: Request) -> Response {
    if is_api(req.uri().path()) {
        return unknown_api(req).await;
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

/// Muss NACH allen API-Routern, aber vor `pages` angewendet werden (axum setzt den Fallback nur für bereits
/// registrierte Routen) – Gegenstück zum FastAPI-Catch-all, das auch bei bekanntem Pfad + falscher Methode greift.
pub fn finish(r: Router<AppState>) -> Router<AppState> {
    r.method_not_allowed_fallback(method_not_allowed)
}

pub fn router() -> Router<AppState> {
    let mut r = Router::new();
    for root in ["/v1", "/api/v1", "/anthropic/v1"] {
        r = r.route(&format!("{root}/{{*rest}}"), any(unknown_api));
    }
    r
}
