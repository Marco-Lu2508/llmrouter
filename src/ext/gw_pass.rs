//! Port von app/ext/gw_pass.py – Pass-through (nur Admins): /passthrough/<provider>/<pfad> → providers.base_url + pfad
//! mit dem Provider-Auth-Header. Streaming wird ungepuffert durchgereicht. Jeder Aufruf landet im Audit-Log
//! (Provider, Methode, Pfad, Status, Dauer – ohne Inhalte).
use std::sync::LazyLock;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName};
use axum::response::Response;
use axum::routing::get;
use regex::Regex;
use serde_json::json;

use crate::core;
use crate::core::key::{lookup_key, touch_key};
use crate::db::{self, RowExt};
use crate::proxy::util::raw_key;
use crate::proxy::{self, Rq};
use crate::state::AppState;

/// Request-Header, die an den Provider weitergereicht werden (alles andere verworfen).
const FWD_REQ: &[&str] = &[
    "content-type",
    "accept",
    "anthropic-beta",
    "anthropic-version",
    "openai-beta",
    "idempotency-key",
];
/// Response-Header, die an den Client zurückgehen.
const FWD_RESP: &[&str] = &[
    "content-type",
    "cache-control",
    "retry-after",
    "x-request-id",
    "request-id",
    "openai-processing-ms",
    "anthropic-ratelimit-requests-remaining",
    "x-ratelimit-remaining-requests",
    "x-ratelimit-remaining-tokens",
];
/// Maximale Request-Body-Größe (Python gw_pass.MAX_BODY).
const MAX_BODY: usize = 32_000_000;
/// Erlaubte Zeichen im Pfad (wie Python `_PATH_OK`).
static PATH_OK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$").expect("static regex"));

/// Fehler im OpenAI-Format (wie Python `_err`).
fn err(status: u16, msg: &str) -> Response {
    proxy::err("openai", status, msg, None).into_response()
}

/// Grobe Entsprechung der Python-Ausnahmeklasse (nur für Audit und Meldung).
fn err_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "TimeoutException"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "RequestError"
    }
}

/// Setzt `k` in `h` (case-insensitiv), ersetzt einen vorhandenen Eintrag.
fn set_header(h: &mut Vec<(String, String)>, k: &str, v: &str) {
    h.retain(|(x, _)| !x.eq_ignore_ascii_case(k));
    h.push((k.to_owned(), v.to_owned()));
}

/// Passthrough-Audit ohne Inhalte: Provider, Methode, Pfad-Segmente geschwärzt, Status, Dauer, ggf. Fehlerklasse.
fn audit_detail(provider: &str, method: &str, path: &str, status: Option<u16>, ms: i64, error: Option<&str>) -> String {
    // Segmente erst geschwärzt, dann token-ähnliche Segmente (≥ 12 Zeichen aus Token-Zeichen) ganz ersetzen.
    let segs: Vec<String> = path
        .split('/')
        .map(|s| {
            let r = crate::proxy::util::redact(s);
            if r.len() >= 12 && r.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
                "[…]".to_string()
            } else {
                r
            }
        })
        .collect();
    let short: String = segs.join("/").chars().take(200).collect();
    let mut d = json!({"provider": provider, "method": method, "path": format!("/{short}"), "ms": ms});
    if let Some(s) = status {
        d["status"] = json!(s);
    }
    if let Some(e) = error {
        d["error"] = json!(e);
    }
    d.to_string()
}

async fn passthrough(
    State(st): State<AppState>,
    Path((provider, path)): Path<(String, String)>,
    req: Request,
) -> Response {
    let t0 = Instant::now();
    let (parts, body) = req.into_parts();

    // Auth: gültiger Key, Admin-Rolle, Key-Zustand (Ablauf/Limit)
    let rq = Rq::from_parts(&parts);
    let Some((key, user)) = lookup_key(&raw_key(&rq)) else {
        return err(401, "Ungültiger API-Key");
    };
    let uid = user.i64("id");
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&key) {
        return err(403, "Ephemeral Keys dürfen /passthrough nicht nutzen");
    }
    if user.str("role") != "admin" {
        return err(403, "Pass-through ist nur für Admins (Nutzung wäre nicht abrechenbar)");
    }
    // Zentrale Key-Prüfung wie überall (Ablauf, Limits, Team-/Org-Sperren, Management-Key-Verbot)
    if let Err(d) = core::gate::gate(&key, &user, core::gate::Use::Pass, None, false) {
        return err(d.status, &d.why);
    }

    // Provider: aktiv und (privat → nur Besitzer); OpenRouter-Anbieter (via_id) nutzen Key/URL des Eltern-Zugangs
    let Some(mut p) = db::q1("SELECT * FROM providers WHERE name=?", &[&provider])
        .filter(|p| p.bool("enabled") && p.opt_i64("owner_user_id").is_none_or(|o| o == uid))
    else {
        return err(404, &format!("Provider '{provider}' unbekannt oder deaktiviert"));
    };
    // Datenresidenz wie bei normalen Requests (Endpoint, Nutzer, Key, X-LR-Geo). Geprüft wird auch der Eltern-Zugang: An
    // dessen Adresse geht der Request, OpenRouter entscheidet dort selbst über den Unter-Anbieter.
    let host = proxy::prepare::request_host_of(&parts.headers);
    let duties = proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), proxy::prepare::geo_wish_of(&parts.headers).as_deref(), &host);
    let ep = core::endpoints::current();
    let allowed = |p: &db::Row| ep.as_ref().is_none_or(|e| e.provider_ok(p.i64("id"), p.i64("zdr"))) && core::geo::provider_satisfies(p, &duties);
    const BLOCKED: &str = "Provider durch Datenresidenz oder Endpoint-Regeln (ZDR/Geo/Allowlist) gesperrt";
    if !allowed(&p) {
        return err(403, BLOCKED);
    }
    if let Some(via) = p.opt_i64("via_id").filter(|v| *v != 0) {
        let Some(par) = db::q1("SELECT * FROM providers WHERE id=?", &[&via]).filter(|x| x.bool("enabled")) else {
            return err(404, "Eltern-Zugang deaktiviert");
        };
        if !allowed(&par) {
            return err(403, BLOCKED);
        }
        p = par;
    }

    // Pfad: keine Traversal-Tricks, keine absoluten Pfade, nur erlaubte Zeichen
    let segs: Vec<&str> = path.split('/').collect();
    let lower = path.to_ascii_lowercase();
    if !PATH_OK.is_match(&path)
        || segs.contains(&"..")
        || segs.contains(&".")
        || path.contains("//")
        || path.starts_with('/')
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || path.contains('\\')
    {
        return err(400, "Ungültiger Pfad");
    }

    let mut base = p.str("base_url").trim_end_matches('/').to_string();
    // Vertex: kurze Pfade wie `chat/completions` meinen die OpenAI-kompatible Schnittstelle.
    if p.str("type") == "vertex" && !["publishers/", "endpoints/"].iter().any(|s| path.starts_with(s)) {
        base = crate::vertex::openapi_base(&base);
    }
    let mut url = format!("{base}/{path}");
    if let Some(q) = parts.uri.query().filter(|q| !q.is_empty()) {
        url.push('?');
        url.push_str(q);
    }

    // Body vollständig lesen (Größenlimit → 413)
    let raw = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return err(413, "Request zu groß"),
    };

    // Header: Provider-Auth + erlaubte Client-Header; Client-Authorization geht nie weiter
    let dialect = (p.str("type") == "azure" && path.starts_with("anthropic/")).then_some("anthropic");
    let mut h: Vec<(String, String)> = proxy::credentials::provider_headers(&p, dialect).await;
    if raw.is_empty() {
        h.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
    }
    for &k in FWD_REQ {
        if let Some(v) = parts.headers.get(k).and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty()) {
            set_header(&mut h, k, v);
        }
    }
    set_header(&mut h, "accept-encoding", "identity");

    let method = parts.method.clone();
    let pname = p.str("name");
    let mut rb = st.client.request(method.clone(), &url);
    for (k, v) in &h {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if !raw.is_empty() {
        rb = rb.body(raw);
    }

    let up = match rb.send().await {
        Ok(u) => u,
        Err(ex) => {
            let name = err_name(&ex);
            let ms = t0.elapsed().as_millis() as i64;
            db::audit("passthrough", audit_detail(pname, method.as_str(), &path, Some(599), ms, Some(name)).as_str(), Some(uid));
            return err(502, &format!("Provider nicht erreichbar ({name})"));
        }
    };

    let status = up.status();
    let ms = t0.elapsed().as_millis() as i64;
    db::audit("passthrough", audit_detail(pname, method.as_str(), &path, Some(status.as_u16()), ms, None).as_str(), Some(uid));
    touch_key(key.i64("id"));

    // Antwort-Header übernehmen, Body unverändert streamen (keine Pufferung)
    let mut hdrs = HeaderMap::new();
    for &k in FWD_RESP {
        if let Some(v) = up.headers().get(k) {
            hdrs.insert(HeaderName::from_static(k), v.clone());
        }
    }
    let mut resp = Response::new(Body::from_stream(up.bytes_stream()));
    *resp.status_mut() = status;
    *resp.headers_mut() = hdrs;
    resp
}

pub fn router() -> Router<AppState> {
    Router::new().route("/passthrough/{provider}/{*path}", get(passthrough).post(passthrough).put(passthrough).patch(passthrough).delete(passthrough))
}
