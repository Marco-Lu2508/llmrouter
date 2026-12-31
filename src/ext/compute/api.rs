//! REST-API (`/v1/compute/…`) und Sitzungs-Proxy (`/v1/compute/sessions/{id}/proxy/…`).
//!
//! Start-Reihenfolge (Brief): `authenticate_check` → Body → Rechte (`core::key_state` mit Name
//! `compute/<anbieter>/<gpu>`, Geo/ZDR über `core::geo`) → `media_api::policies` → `media_api::reserve` →
//! `admit` → Guardrails → Anbieter → Buchung. Der Proxy läuft erst nach bestandenem Health-Check,
//! leitet HTTP/SSE/WebSocket an den Dienst weiter und trägt die Aktivität der Sitzung fort.
//! Fremde Sitzungen sind immer 404 (nie 403 mit fremden Daten).

use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::ext::v3::admin_auth::is_admin_key;
use crate::media_api;
use crate::proxy::handle::{admit, authenticate_check};
use crate::proxy::util::{Rq, read_limited};
use crate::state::AppState;
use crate::{core, net, proxy};

use super::billing;
use super::reaper;
use super::sessions;
use super::store;

const MAX_PROXY_RESP: usize = 64 * 1024 * 1024;
const MAX_PROXY_BODY: usize = 32 * 1024 * 1024;

fn fail(status: u16, msg: &str) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), Json(json!({"error": {"message": msg}}))).into_response()
}

fn fail_code(status: u16, msg: &str, code: &str) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), Json(json!({"error": {"message": msg, "code": code}}))).into_response()
}

/// JSON-Body (Objekt) mit Grenze lesen.
async fn read_json_object(body: Body, limit: usize) -> Result<Value, Response> {
    let bytes = axum::body::to_bytes(body, limit).await.map_err(|_| fail(413, "Body zu groß"))?;
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| fail(400, "Body ist kein gültiges JSON"))?;
    if !v.is_object() {
        return Err(fail(400, "Body muss ein JSON-Objekt sein"));
    }
    Ok(v)
}

/// `GET /v1/compute/templates` – Vorlagen, die dieser Nutzer starten darf (nur Admin-Angaben, kein Freitext).
async fn list_templates(State(_st): State<AppState>, req: axum::extract::Request) -> Response {
    let (parts, _body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match authenticate_check(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let mut out = Vec::new();
    for t in db::q("SELECT * FROM compute_templates ORDER BY provider, name", &[]) {
        if !store::may_use_template(&user, &t) {
            continue;
        }
        out.push(json!({
            "id": t.i64("id"),
            "name": t.str("name"),
            "label": t.opt_str("label"),
            "provider": t.str("provider"),
            "gpu": t.str("gpu"),
            "image": t.str("image"),
            "max_price_per_hour": t.f64("max_price_per_hour"),
            "max_seconds": t.i64("max_seconds"),
            "geo": t.str("geo"),
            "zdr": t.i64("zdr") != 0,
            "model": t.opt_str("model"),
        }));
    }
    Json(json!({"templates": out})).into_response()
}

/// Anmeldung für alles rund um GPU-Sitzungen. Sub-Keys sind ausgeschlossen: Eine Sitzung läuft weiter und kostet, wenn der
/// Sub-Key längst abgelaufen ist, und sie gehört dem Eltern-Key.
fn session_auth(rq: &Rq) -> Result<(Row, Row), Response> {
    let (key, user) = authenticate_check(rq, "openai").map_err(|e| e.into_response())?;
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&key) {
        return Err(fail(403, "Ephemeral Keys dürfen keine GPU-Sitzungen nutzen"));
    }
    Ok((key, user))
}

/// `POST /v1/compute/sessions` – Sitzung aus einer Vorlage starten (nie freie Images/GPU-Werte).
async fn start_session(State(st): State<AppState>, req: axum::extract::Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match session_auth(&rq) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let v = match read_json_object(body, 64 * 1024).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let template_id = v.get("template_id").and_then(Value::as_i64).unwrap_or(0);
    let region = v.get("region").and_then(Value::as_str).unwrap_or("").trim().chars().take(80).collect::<String>();
    if template_id <= 0 {
        return fail(400, "template_id fehlt");
    }
    let Some(t) = db::q1("SELECT * FROM compute_templates WHERE id=?", &[&template_id]) else {
        return fail(404, "Vorlage nicht gefunden");
    };
    if !store::may_use_template(&user, &t) {
        return fail(403, "Vorlage für diesen Nutzer nicht freigegeben");
    }
    // Datenresidenz: Pflicht von Key/Nutzer/Host gegen die Zusage der Vorlage (fail-closed).
    let host = proxy::prepare::request_host_of(&parts.headers);
    let wish = proxy::prepare::geo_wish_of(&parts.headers);
    let duties = proxy::prepare::effective_with_host_duties(Some(&user), Some(&key), wish.as_deref(), &host);
    if let Err(why) = sessions::template_geo_ok(&t, &duties) {
        return fail(403, &why);
    }
    let model_name = billing::usage_model(t.str("provider"), t.str("gpu"));
    let (ok, status, why) = core::key_state(&key, Some(&model_name), false);
    if !ok {
        return fail(status, &crate::brand::msg(&why));
    }
    // Erst das Angebot mit ECHTEM Preis holen, dann Policies+Reserve mit diesem Preis
    // (nie mit dem Hoechstpreis schätzen und nie mit 0 reservieren).
    let spec = sessions::spec_of_template(&t, "", &region);
    let drv = sessions::driver_for(&t, &st);
    let (price, storage_rate, traffic_rate) = match sessions::fetch_offer(&t, &spec, drv.as_ref()).await {
        Ok(Some(p)) => p,
        Ok(None) => return fail(422, "Kein Angebot mit bekanntem Preis für diese Vorlage – Start abgelehnt"),
        Err(e) => {
            let (st2, msg) = sessions::map_driver_err(&e);
            return fail(st2, &msg);
        }
    };
    if price <= 0.0 || !price.is_finite() {
        return fail(422, "Kein Angebot mit bekanntem Preis für diese Vorlage – Start abgelehnt");
    }
    let est = billing::start_estimate(price, t.i64("max_seconds"), storage_rate, t.opt_f64("disk_gb").unwrap_or(20.0));
    if let Err(e) = media_api::policies(&parts.headers, &user, &key, &v, &model_name, est) {
        return e;
    }
    let (ok2, why2, _guard) = media_api::reserve(&user, &key, est);
    if !ok2 {
        return fail(429, &crate::brand::msg(&why2));
    }
    if let Err(e) = admit(&key, &user, "openai") {
        return e.into_response();
    }
    // Guardrails auf den Start-Wunsch (region/template_id sind harmlos; trotzdem gleiche Tür wie überall).
    let probe = json!({"input": format!("compute {} {}", t.str("provider"), t.str("gpu")), "_lr_host": host});
    let (_checked, ge) = proxy::hooks::check_input(&st, &user, &key, probe, "openai", "compute").await;
    if let Some(ge) = ge {
        let code = u16::try_from(ge.status).unwrap_or(400);
        return fail(code, &ge.message);
    }
    match sessions::start_session(&st, &user, &key, &t, &region, price, storage_rate, traffic_rate).await {
        Ok(outcome) => {
            // Start-Kontext fuer die Buchung sichern (Reaper hat keinen Request): Endpoint, Projekt, Tags.
            let ep_slug = crate::core::endpoints::current().map(|e| e.slug.clone()).unwrap_or_default();
            let proj = crate::ext::v3::finops::check_project_access(user.i64("id"), user.str("role") == "admin", parts.headers.get("x-lr-project").and_then(|v| v.to_str().ok()).unwrap_or(""), &model_name).ok().flatten().unwrap_or(0);
            let tags = crate::ext::v3::finops::extract_tags(&parts.headers, &v);
            db::ex(
                "UPDATE compute_sessions SET endpoint_slug=?, project_id=?, tags=? WHERE id=?",
                &[&ep_slug, &proj, &crate::pyjson::dumps(&json!(tags)), &outcome.session_id],
            );
            let Some(s) = store::session_by_id(&outcome.session_id) else {
                return fail(500, "Sitzung konnte nicht angelegt werden");
            };
            let mut body = store::session_json(&s);
            if let serde_json::Value::Object(o) = &mut body {
                o.insert("proxy_url_hint".into(), json!(format!("/v1/compute/sessions/{}/proxy/", outcome.session_id)));
            }
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Err((status, msg)) => fail(status, &msg),
    }
}

/// Sitzung des Aufrufers laden (fremde → 404).
fn own_session(key: &Row, user: &Row, id: &str) -> Result<Row, Response> {
    let Some(s) = store::session_by_id(id) else {
        return Err(fail(404, "Sitzung nicht gefunden"));
    };
    if s.i64("user_id") != user.i64("id") && !is_admin_key(key, user) {
        return Err(fail(404, "Sitzung nicht gefunden"));
    }
    Ok(s)
}

/// `GET /v1/compute/sessions` – eigene Sitzungen (Admin: alle mit `?all=1`).
async fn list_sessions(State(_st): State<AppState>, req: axum::extract::Request) -> Response {
    let (parts, _body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match session_auth(&rq) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let all = rq.query.iter().any(|(k, v)| k == "all" && v == "1") && is_admin_key(&key, &user);
    let rows = if all {
        db::q("SELECT * FROM compute_sessions WHERE deleted_at IS NULL ORDER BY created_at DESC LIMIT 200", &[])
    } else {
        db::q(
            "SELECT * FROM compute_sessions WHERE user_id=? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 200",
            &[&user.i64("id")],
        )
    };
    let out: Vec<Value> = rows.iter().map(store::session_json).collect();
    Json(json!({"sessions": out})).into_response()
}

/// `GET /v1/compute/sessions/{id}` – eine eigene Sitzung ansehen (Kosten live).
async fn get_session(State(_st): State<AppState>, Path(id): Path<String>, req: axum::extract::Request) -> Response {
    let (parts, _body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match session_auth(&rq) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let s = match own_session(&key, &user, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut body = store::session_json(&s);
    if let serde_json::Value::Object(o) = &mut body {
        o.insert("user_id".into(), json!(s.i64("user_id")));
        o.insert("key_id".into(), json!(s.opt_i64("key_id")));
        if let Some(u) = s.opt_str("endpoint_url").filter(|u| !u.is_empty()) {
            o.insert("endpoint_url".into(), json!(u));
        }
        o.insert("internal".into(), json!(false));
    }
    Json(body).into_response()
}

/// `POST /v1/compute/sessions/{id}/extend` – Höchstdauer verlängern (nie über die Vorlagen-Obergrenze hinaus
/// ohne Budget-Deckung: dieselbe Schätzung wie beim Start wird reserviert).
async fn extend_session(State(st): State<AppState>, Path(id): Path<String>, req: axum::extract::Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match session_auth(&rq) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let v = match read_json_object(body, 64 * 1024).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let extra_secs = v.get("seconds").and_then(Value::as_i64).unwrap_or(0);
    if extra_secs <= 0 || extra_secs > 86400 {
        return fail(400, "seconds muss zwischen 1 und 86400 liegen");
    }
    let s = match own_session(&key, &user, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !matches!(s.str("status"), "starting" | "running") {
        return fail(409, "Sitzung läuft nicht mehr");
    }
    // Gesamtdauer begrenzen: Vorlage-Obergrenze (max_total_seconds, sonst Höchstdauer) ab Start.
    let tpl = db::q1("SELECT max_total_seconds, max_seconds FROM compute_templates WHERE id=?", &[&s.opt_i64("template_id").unwrap_or(0)]);
    let cap_total = tpl.as_ref().map(|t| {
        let m = t.i64("max_total_seconds");
        if m > 0 { m } else { t.i64("max_seconds") }
    }).unwrap_or(0);
    let started = s.opt_f64("started_at").unwrap_or_else(crate::core::now_ts);
    // Gesamtdauer = bisherige Laufzeit (expires_at) + Zusatz ab jetzt – mehrfaches Verlaengern endet an der Grenze.
    let current_total = s.opt_f64("expires_at").map(|e| (e - started).max(0.0)).unwrap_or((core::now_ts() - started).max(0.0));
    if cap_total > 0 && current_total + extra_secs as f64 > cap_total as f64 {
        return fail(422, "Verlaengerung wuerde die Hoechst-Gesamtdauer der Vorlage ueberschreiten");
    }
    let rate = billing::session_rate(&s).unwrap_or(0.0);
    let storage = s.f64("storage_per_hour") * store::disk_gb_of(&s);
    let est = media_api::ceil8((rate + storage) * extra_secs as f64 / 3600.0);
    if let Err(e) = media_api::policies(&parts.headers, &user, &key, &v, s.str("gpu"), est) {
        return e;
    }
    let (ok2, why2, _guard) = media_api::reserve(&user, &key, est.max(0.00000001));
    if !ok2 {
        return fail(429, &crate::brand::msg(&why2));
    }
    if let Err(e) = admit(&key, &user, "openai") {
        return e.into_response();
    }
    let now = core::now_ts();
    let new_exp = s.opt_f64("expires_at").map(|e| e + extra_secs as f64).unwrap_or(now + extra_secs as f64);
    db::ex("UPDATE compute_sessions SET expires_at=? WHERE id=?", &[&new_exp, &s.str("id")]);
    // Runpod: stopAt per PATCH nachziehen (Doku: PATCH setzt/aendert stopAt; action start wuerde 409 geben).
    if s.str("provider") == "runpod"
        && let Some(up) = s.opt_str("upstream_id").filter(|u| !u.is_empty())
    {
        let drv = sessions::driver_for_session(&st, &s);
        if let Some(d) = drv {
            let _ = d.set_stop_at(up, new_exp).await;
        }
    }
    let fresh = store::session_by_id(s.str("id")).unwrap_or(s);
    Json(store::session_json(&fresh)).into_response()
}

/// `POST /v1/compute/sessions/{id}/stop` – Stopp auslösen (Bestätigung durch den Reaper).
async fn stop_session(State(_st): State<AppState>, Path(id): Path<String>, req: axum::extract::Request) -> Response {
    let (parts, _body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match session_auth(&rq) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let s = match own_session(&key, &user, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if s.i64("external") != 0 {
        return fail(409, "Externe Sitzung: Stopp meldet das auslösende Modul");
    }
    if !matches!(s.str("status"), "starting" | "running") {
        return Json(store::session_json(&s)).into_response();
    }
    sessions::request_stop(&s, "user");
    let fresh = store::session_by_id(s.str("id")).unwrap_or(s);
    Json(store::session_json(&fresh)).into_response()
}

/// Endpunkt-URL einer gesunden Sitzung (für den Proxy). None, solange kein Health-Check bestanden ist.
fn healthy_endpoint(s: &Row) -> Option<String> {
    if s.str("status") != "running" {
        return None;
    }
    let u = s.opt_str("endpoint_url").filter(|u| !u.is_empty())?;
    if s.i64("health_fail") > 0 {
        return None;
    }
    net::public::check_url(&url::Url::parse(u).ok()?).ok()?;
    Some(u.trim_end_matches('/').to_string())
}

/// Proxy-Ziel aus Sitzungs-Endpunkt + Restpfad. `rest` ist schon einmal dekodiert; jedes Segment wird wieder kodiert, damit
/// `?` und `#` darin nicht zu Query oder Fragment werden. Doppelt kodierte Punkte und Trenner werden abgelehnt.
fn proxy_target(endpoint: &str, rest: &str) -> Option<String> {
    let rest = rest.trim_start_matches('/');
    let low = rest.to_ascii_lowercase();
    if rest.contains('\\') || rest.chars().any(char::is_control) || ["%2e", "%2f", "%5c", "%25"].iter().any(|x| low.contains(x)) {
        return None;
    }
    let mut out = endpoint.trim_end_matches('/').to_string();
    if rest.is_empty() {
        return Some(out);
    }
    for seg in rest.split('/') {
        if matches!(seg, "." | "..") {
            return None;
        }
        out.push('/');
        for b in seg.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    Some(out)
}

/// So oft wird eine offene Verbindung zur Sitzung neu geprüft.
const RECHECK: Duration = Duration::from_secs(5);

/// Darf eine offene Verbindung weiterlaufen? Die Sitzung läuft noch, und Key und Nutzer sind nicht gesperrt oder abgelaufen.
/// `ip` stammt vom Öffnen, damit auch die IP-Allowlist des Keys weiter gilt.
fn still_allowed(sid: &str, key_id: i64, ip: Option<&str>) -> bool {
    let live = store::session_by_id(sid).is_some_and(|s| s.str("status") == "running" && s.opt_f64("expires_at").is_none_or(|e| e <= 0.0 || core::now_ts() < e));
    let Some(key) = db::q1("SELECT * FROM api_keys WHERE id=? AND active=1", &[&key_id]).filter(|_| live) else { return false };
    db::q1("SELECT * FROM users WHERE id=? AND active=1", &[&key.i64("user_id")]).is_some_and(|u| {
        crate::ext::security_ext::with_ip(ip, || core::gate::check(&key, &u, core::gate::Use::Infer, None, false).is_ok())
    })
}

/// Header für den Proxy filtern: keine Hop-by-Hop-, Router- und Anmelde-Header an den Dienst
/// (Client-Zugangsdaten duerfen nie an die Maschine weitergehen).
fn proxy_headers(h: &HeaderMap) -> Vec<(String, String)> {
    let bad = [
        "host", "connection", "content-length", "transfer-encoding", "cookie", "authorization", "x-api-key",
        "api-key", "x-goog-api-key", "proxy-authorization", "proxy-authenticate", "te", "trailer", "upgrade",
        "keep-alive",
    ];
    let mut out = Vec::new();
    for (k, v) in h.iter() {
        let name = k.as_str().to_ascii_lowercase();
        if bad.contains(&name.as_str()) || name.starts_with("x-lr-") || name.starts_with("x-mcp-") {
            continue;
        }
        if let Ok(s) = v.to_str() {
            out.push((name, s.to_string()));
        }
    }
    out
}

/// `* /v1/compute/sessions/{id}/proxy/{*rest}` – HTTP/SSE-Weiterleitung an den gesunden Dienst.
async fn proxy_http(State(_st): State<AppState>, Path((id, rest)): Path<(String, String)>, req: axum::extract::Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match session_auth(&rq) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let s = match own_session(&key, &user, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(endpoint) = healthy_endpoint(&s) else {
        return fail_code(409, "Sitzung ist noch nicht gesund erreichbar", "session_not_ready");
    };
    let Some(target) = proxy_target(&endpoint, &rest) else {
        return fail(400, "Ungültiger Proxy-Pfad");
    };
    let mut url = target;
    if let Some(q) = parts.uri.query().filter(|q| !q.is_empty()) {
        url.push('?');
        url.push_str(q);
    }
    let method = parts.method.clone();
    let bytes = if method == axum::http::Method::GET || method == axum::http::Method::HEAD || method == axum::http::Method::DELETE {
        Vec::new()
    } else {
        match axum::body::to_bytes(body, MAX_PROXY_BODY).await {
            Ok(b) => b.to_vec(),
            Err(_) => return fail(413, "Body zu groß"),
        }
    };
    reaper::touch_activity(s.str("id"));
    let client = net::public::client();
    let mut rb = client.request(method.clone(), &url).timeout(Duration::from_secs(300));
    for (k, v) in proxy_headers(&parts.headers) {
        rb = rb.header(k, v);
    }
    // Zufälliger Sitzungs-Schlüssel an den Dienst (nie der Nutzer-Key des Clients):
    // der offene Port ist damit nicht anonym nutzbar.
    let svc_key = sessions::session_svc_key(&s);
    if !svc_key.is_empty() {
        rb = rb.bearer_auth(&svc_key).header("x-lr-session-key", &svc_key);
    }
    if !bytes.is_empty() {
        rb = rb.body(bytes);
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            if e.is_timeout() {
                return fail(504, "Sitzungs-Dienst antwortet nicht rechtzeitig");
            }
            return fail(502, "Sitzungs-Dienst nicht erreichbar");
        }
    };
    let status = resp.status();
    let ctype = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();
    // SSE/Streaming: solange durchreichen, bis der Dienst schließt (begrenzt durch das Client-Timeout oben).
    if ctype.contains("text/event-stream") {
        let stream = resp.bytes_stream();
        let sid_touch = s.str("id").to_string();
        let kid = key.i64("id");
        let ip = crate::ext::security_ext::current_ip();
        let body = Body::from_stream(async_stream::stream! {
            let mut st = Box::pin(stream);
            let mut last_touch = std::time::Instant::now();
            let mut recheck = tokio::time::interval_at(tokio::time::Instant::now() + RECHECK, RECHECK);
            loop {
                // Die Prüfung läuft auch, wenn der Dienst schweigt.
                let item = tokio::select! {
                    item = st.next() => item,
                    _ = recheck.tick() => {
                        if still_allowed(&sid_touch, kid, ip.as_deref()) { continue } else { break }
                    }
                };
                let Some(item) = item else { break };
                // Lange SSE-Verbindungen zaehlen als Aktivitaet (Leerlauf-Zaehler zuruecksetzen).
                if last_touch.elapsed() >= Duration::from_secs(60) {
                    reaper::touch_activity(&sid_touch);
                    last_touch = std::time::Instant::now();
                }
                match item {
                    Ok(chunk) => yield Ok::<_, std::io::Error>(chunk),
                    Err(_) => break,
                }
            }
        });
        let mut b = Response::builder().status(status).header("content-type", &ctype);
        if let Some(h) = b.headers_mut() {
            h.insert("x-accel-buffering", axum::http::HeaderValue::from_static("no"));
        }
        return b.body(body).unwrap_or_else(|_| fail(502, "Antwortfehler"));
    }
    let raw = match read_limited(resp, MAX_PROXY_RESP).await {
        Ok(b) => b,
        Err(_) => return fail(502, "Antwort des Sitzungs-Dienstes zu groß"),
    };
    let mut b = Response::builder().status(status).header("content-type", &ctype);
    if let Some(h) = b.headers_mut() {
        h.insert("x-accel-buffering", axum::http::HeaderValue::from_static("no"));
    }
    b.body(Body::from(raw)).unwrap_or_else(|_| fail(502, "Antwortfehler"))
}

/// `WS /v1/compute/sessions/{id}/proxy/{*rest}` – WebSocket-Weiterleitung (axum-Tungstenit beidseitig).
async fn proxy_ws(State(_st): State<AppState>, Path((id, rest)): Path<(String, String)>, ws: WebSocketUpgrade, req: axum::extract::Request) -> Response {
    let (parts, _body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match session_auth(&rq) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let s = match own_session(&key, &user, &id) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(endpoint) = healthy_endpoint(&s) else {
        return fail_code(409, "Sitzung ist noch nicht gesund erreichbar", "session_not_ready");
    };
    let Some(target) = proxy_target(&endpoint, &rest) else {
        return fail(400, "Ungültiger Proxy-Pfad");
    };
    let ws_url = target.replacen("http://", "ws://", 1).replacen("https://", "wss://", 1);
    let mut url = ws_url;
    if let Some(q) = parts.uri.query().filter(|q| !q.is_empty()) {
        url.push('?');
        url.push_str(q);
    }
    use tokio_tungstenite::tungstenite::{Message as Up, client::IntoClientRequest};
    let Ok(mut out) = url.as_str().into_client_request() else {
        return fail(502, "Ungültige Sitzungs-Adresse");
    };
    // Derselbe Sitzungs-Schlüssel wie im HTTP-Weg, nie der Key des Nutzers.
    let svc_key = sessions::session_svc_key(&s);
    if !svc_key.is_empty()
        && let (Ok(bearer), Ok(plain)) = (format!("Bearer {svc_key}").parse(), svc_key.parse())
    {
        out.headers_mut().insert("authorization", bearer);
        out.headers_mut().insert("x-lr-session-key", plain);
    }
    // Erst zum Dienst verbinden, dann dem Client das Upgrade geben: So bekommt er bei Fehlern einen HTTP-Status.
    let upstream = match net::ws::connect(out, 32 << 20).await {
        Ok(x) => x,
        Err(net::ws::Failure::Timeout) => return fail(504, "Sitzungs-Dienst antwortet nicht rechtzeitig"),
        Err(_) => return fail(502, "Sitzungs-Dienst nicht erreichbar"),
    };
    let sid = s.str("id").to_string();
    reaper::touch_activity(&sid);
    let kid = key.i64("id");
    let ep = core::endpoints::current();
    let ip = crate::ext::security_ext::current_ip();
    ws.max_message_size(32 << 20).max_frame_size(32 << 20).on_upgrade(move |client_sock| {
        core::endpoints::scope(ep, async move {
            use axum::extract::ws::Message as Cl;
            let (mut up_tx, mut up_rx) = upstream.split();
            let (mut cl_tx, mut cl_rx) = client_sock.split();
            let to_service = async {
                let mut touched = std::time::Instant::now();
                while let Some(Ok(msg)) = cl_rx.next().await {
                    // Nur echte Daten zählen als Aktivität. Pings allein hielten die GPU sonst ewig am Leben.
                    if matches!(msg, Cl::Text(_) | Cl::Binary(_)) && touched.elapsed() >= Duration::from_secs(60) {
                        reaper::touch_activity(&sid);
                        touched = std::time::Instant::now();
                    }
                    let m = match msg {
                        Cl::Text(t) => Up::Text(t.as_str().into()),
                        Cl::Binary(b) => Up::Binary(b),
                        Cl::Ping(p) => Up::Ping(p),
                        Cl::Pong(p) => Up::Pong(p),
                        Cl::Close(_) => break,
                    };
                    if up_tx.send(m).await.is_err() {
                        break;
                    }
                }
            };
            let to_client = async {
                while let Some(Ok(msg)) = up_rx.next().await {
                    let m = match msg {
                        Up::Text(t) => Cl::Text(t.as_str().into()),
                        Up::Binary(b) => Cl::Binary(b),
                        Up::Ping(p) => Cl::Ping(p),
                        Up::Pong(p) => Cl::Pong(p),
                        Up::Close(_) => break,
                        Up::Frame(_) => continue,
                    };
                    if cl_tx.send(m).await.is_err() {
                        break;
                    }
                }
            };
            let revoked = async {
                loop {
                    tokio::time::sleep(RECHECK).await;
                    if !still_allowed(&sid, kid, ip.as_deref()) {
                        break;
                    }
                }
            };
            // Endet eine Seite oder die Erlaubnis, enden beide.
            tokio::select! {
                () = to_service => {}
                () = to_client => {}
                () = revoked => {}
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                let _ = up_tx.close().await;
                let _ = cl_tx.close().await;
            })
            .await;
        })
    })
}

pub fn router() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/v1/compute/templates", get(list_templates))
        .route("/v1/compute/sessions", get(list_sessions).post(start_session))
        .route("/v1/compute/sessions/{id}", get(get_session))
        .route("/v1/compute/sessions/{id}/extend", post(extend_session))
        .route("/v1/compute/sessions/{id}/stop", post(stop_session))
        .route("/v1/compute/sessions/{id}/proxy/{*rest}", get(proxy_http).post(proxy_http).put(proxy_http).patch(proxy_http).delete(proxy_http))
        .route("/v1/compute/sessions/{id}/proxy-ws/{*rest}", get(proxy_ws))
}

#[cfg(test)]
mod tests {
    use super::proxy_target;

    #[test]
    fn proxy_path_stays_below_the_endpoint() {
        let ok = |r: &str| proxy_target("https://h/base/", r);
        assert_eq!(ok("/v1/chat").as_deref(), Some("https://h/base/v1/chat"));
        assert_eq!(ok("").as_deref(), Some("https://h/base"));
        assert_eq!(ok("mein bild#1?.png").as_deref(), Some("https://h/base/mein%20bild%231%3F.png"));
        for bad in ["../x", "a/./b", "a/%2e%2E/b", "a%2Fb", "a\\b", "a%5cb", "%252e%252e/x", "a\nb"] {
            assert_eq!(ok(bad), None, "{bad}");
        }
    }
}
