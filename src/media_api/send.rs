//! Upstream-Requests der Medien-API: OpenRouter-Bau (`or_body`), direkte Provider (`Req`), Failover über die Routen.
use axum::response::Response;
use bytes::Bytes;
use serde_json::{Map, Value, json};

use super::bill::{Book, book, gen_id};
use super::{err, label_of, tag_of};
use crate::core::Route;
use crate::db::{Row, RowExt};
use crate::media_direct as md;
use crate::openrouter::split_up;
use crate::proxy::credentials::{self, Credentials};
use crate::proxy::{self, OR_RETRY, PROVIDER_ACCOUNT, RETRY_STATUS};

/// Fertiger Upstream-Request: OpenRouter (Pfad + JSON) oder direkter Provider.
pub enum Made {
    Or(String, Value),
    Direct(md::Req),
}

/// Antwort des Anbieters (komplett gelesen – Abrechnung braucht den Inhalt).
pub struct Up {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Bytes,
}

impl Up {
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    pub fn header(&self, k: &str) -> Option<String> {
        self.headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_string)
    }

    /// `r.headers.get("content-type")` (leer → None).
    pub fn ctype(&self) -> Option<String> {
        self.header("content-type").filter(|s| !s.is_empty())
    }
}

/// OpenRouter-Body: erlaubte Felder des Nutzers (ohne null) + Modell + Provider-Pinning.
pub fn or_body(route: &Row, body: &Value, allowed: &[&str]) -> Value {
    let mut out = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if allowed.contains(&k.as_str()) && !v.is_null() {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    out.insert("model".into(), json!(split_up(route.str("upstream_model")).0));
    out.insert("provider".into(), json!({"order": [tag_of(route)], "allow_fallbacks": false}));
    Value::Object(out)
}

fn exc_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "ReadTimeout"
    } else if e.is_connect() {
        "ConnectError"
    } else if e.is_body() || e.is_decode() {
        "ReadError"
    } else {
        "HTTPError"
    }
}

/// Request an einen direkten Provider (nur dessen feste API-Adresse – nie an beliebige URLs mit unserem Key).
async fn send_direct(client: &reqwest::Client, route: &Row, creds: &Credentials, req: &md::Req, timeout: f64) -> Result<reqwest::Response, String> {
    let api = md::api_of(route);
    let allowed = match api.as_str() {
        "deepinfra" => format!("{}/", md::di_api()),
        "google" => format!("{}/", md::gnative(route)),
        md::dashscope::API => md::dashscope::api_prefix(route),
        _ => format!("{}/", route.str("base_url").trim_end_matches('/')),
    };
    if !req.url.starts_with(&allowed) {
        return Err("InvalidURL".into());
    }
    let mut h = proxy::upstream::route_headers_key(&Route::from_row(route), None, creds.key());
    if api == "google" {
        // native Gemini-API: Key im Header x-goog-api-key, kein Bearer
        h = vec![("content-type".into(), "application/json".into()), ("x-goog-api-key".into(), creds.key().map_or_else(|| md::route_key(route), str::to_string))];
    }
    req.send(client, &h, timeout).await.map_err(|e| exc_name(&e).to_string())
}

async fn send_or(client: &reqwest::Client, route: &Row, creds: &Credentials, path: &str, body: &Value, timeout: f64) -> Result<reqwest::Response, String> {
    let url = format!("{}{path}", route.str("base_url").trim_end_matches('/'));
    let mut rb = client.post(url).timeout(std::time::Duration::from_secs_f64(timeout));
    for (k, v) in proxy::upstream::route_headers_key(&Route::from_row(route), None, creds.key()) {
        rb = rb.header(k, v);
    }
    rb.json(body).send().await.map_err(|e| exc_name(&e).to_string())
}

async fn collect(r: reqwest::Response) -> Result<Up, String> {
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    let body = proxy::util::read_limited(r, 128 * 1024 * 1024).await.map_err(|_| "Antwort zu groß oder fehlerhaft".to_string())?.into();
    Ok(Up { status, headers, body })
}

/// Routen der Reihe nach versuchen (Failover bei 429/5xx/Konto-Fehlern). `make(route)` → Request oder Fehlertext (400).
/// → (Route, Antwort, Latenz s) oder fertige Fehlerantwort.
pub async fn run(
    client: &reqwest::Client,
    user: &Row,
    key: &Row,
    model_slug: &str,
    routes: &[Row],
    kind: &str,
    make: &(dyn Fn(&Row) -> Result<Made, String> + Sync),
) -> Result<(Row, Up, f64), Response> {
    let mut last: (u16, String) = (503, format!("Für '{model_slug}' ist gerade kein Provider verfügbar"));
    // Strikter No-Fallback (Key/Nutzer/Provider): nur die erste Route bzw. nur Routen des
    // besten Anbieters versuchen – nie auf einen fremden Anbieter wechseln.
    let strict_key = key.opt_i64("no_fallback").unwrap_or(0) != 0 || user.opt_i64("no_fallback").unwrap_or(0) != 0;
    let strict_provider = routes.first().is_some_and(|r| r.opt_i64("pno_fb").map(|v| v != 0).unwrap_or(false));
    let strict_n = if strict_key {
        1
    } else if strict_provider {
        routes.iter().take_while(|r| r.i64("provider_id") == routes[0].i64("provider_id") || r.i64("ep_tier") > routes[0].i64("ep_tier")).count().max(1)
    } else {
        routes.len()
    };
    for (i, route) in routes.iter().take(strict_n).enumerate() {
        let is_last = i + 1 >= strict_n;
        let req = match make(route) {
            Ok(r) => r,
            Err(e) => {
                last = (400, e); // Request passt nicht zu diesem Modell/Anbieter
                continue;
            }
        };
        // Videos holt später ein anderer Aufruf ab, dafür muss das Konto feststehen.
        let rt = Route::from_row(route);
        let creds = if kind == "video" { credentials::resolve_fixed(&rt).await } else { credentials::resolve(&rt, credentials::team_key(key, user, &rt), None, None).await };
        let t0 = std::time::Instant::now();
        let sent = match &req {
            Made::Direct(r) => send_direct(client, route, &creds, r, 600.0).await,
            Made::Or(path, body) => send_or(client, route, &creds, path, body, 600.0).await,
        };
        let got = match sent {
            Ok(r) => collect(r).await,
            Err(e) => Err(e),
        };
        let r = match got {
            Ok(r) => r,
            Err(name) => {
                last = (502, format!("{}: {name}", label_of(route)));
                let mut b = Book::new(user, Some(key), model_slug, route, kind, gen_id("gen-"));
                b.latency = t0.elapsed().as_secs_f64();
                b.status = 599;
                b.error = Some(last.1.clone());
                book(b);
                continue;
            }
        };
        if r.status >= 400 {
            let msg: String = proxy::redact(&crate::translate::resp::upstream_error_message(&r.body)).chars().take(400).collect();
            let mut b = Book::new(user, Some(key), model_slug, route, kind, gen_id("gen-"));
            b.latency = t0.elapsed().as_secs_f64();
            b.status = i64::from(r.status);
            b.error = Some(msg.clone());
            book(b);
            if let Some(p) = creds.picked.as_ref().filter(|p| p.id > 0 && (r.status == 429 || PROVIDER_ACCOUNT.contains(&r.status))) {
                crate::provider_keys::report_key_error(p.id, r.status, &format!("HTTP {}", r.status));
            }
            if PROVIDER_ACCOUNT.contains(&r.status) {
                last = (502, format!("{}: Provider gerade nicht nutzbar", label_of(route)));
            } else {
                last = (r.status, if msg.is_empty() { format!("Provider-Fehler {}", r.status) } else { msg });
            }
            if (RETRY_STATUS.contains(&r.status) || OR_RETRY.contains(&r.status)) && !is_last && i + 1 < strict_n {
                continue;
            }
            return Err(err(if last.0 < 500 { last.0 } else { 502 }, &last.1));
        }
        return Ok((route.clone(), r, t0.elapsed().as_secs_f64()));
    }
    Err(err(if last.0 < 500 { last.0 } else { 502 }, &last.1))
}

/// `mk`: direkte Provider über media_direct, sonst der OpenRouter-Request.
pub fn mk(rt: &Row, kind: &str, body: &Value, audio: md::build::Audio<'_>, or_req: impl FnOnce() -> (String, Value)) -> Result<Made, String> {
    if md::api_of(rt) != "openrouter" {
        return md::build(rt, kind, body, audio).map(Made::Direct);
    }
    let (p, b) = or_req();
    Ok(Made::Or(p, b))
}
