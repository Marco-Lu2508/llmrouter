//! Gemeinsame Helfer: Auth (Use::Files), native OpenAI-Routenwahl mit
//! Datenresidenz, Ownership-Tabellen, Upstream-Durchreichen, Lösch-Aufräumen.
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::bounded::{PerUser, Slot};
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::proxy::util::Rq;
use crate::state::AppState;

pub const MAX_BODY: usize = 32_000_000;
/// usage_bytes → GiB (1 GB = 2^30 Byte laut Preis-Seite).
pub const GIB: f64 = 1_073_741_824.0;

/// Auth wie /v1/files (Zentrale Key-Prüfung, Management-Key-Sperre & RPM-Tracking inklusive).
pub fn auth(rq: &Rq) -> Result<(Row, Row), Response> {
    crate::proxy::handle::authenticate_with(rq, "openai", |key, user| {
        // Laufen weiter und kosten Speicher, wenn der Sub-Key längst abgelaufen ist (wie Batches und Videos). Vor dem Zählen,
        // damit die Ablehnung kein Kontingent verbraucht.
        if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
            return Err(core::gate::Deny { status: 403, why: "Ephemeral Keys dürfen keine Container oder Vector Stores nutzen".into(), kind: "forbidden" });
        }
        core::gate::gate(key, user, core::gate::Use::Files, None, true)
    })
    .map_err(|e| e.into_response())
}

pub fn err(status: u16, msg: &str) -> Response {
    crate::proxy::util::err("openai", status, msg, None).into_response()
}

/// Validiert sekundäre Upstream-Pfad-IDs (`fid`, `bid`, `iid`, `upstream_id`) gegen Path-Traversal.
pub fn valid_upstream_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn ok_json(status: u16, v: &Value) -> Response {
    crate::proxy::util::json_response(status, v, &[]).into_response()
}

/// Ist die Route eine native OpenAI-Route, die Vector Stores/Containers kann?
/// Belegt ist nur OpenAI direkt (api.openai.com oder pname "openai").
/// Azure: keine Doku-Belegung für /v1/vector_stores bzw. /v1/containers → 400.
pub fn is_oai_direct(r: &Route) -> bool {
    // Wie fees::family, aber pname-Prefix "openai-" (z. B. "openai-eu" für
    // EU-ansässige OpenAI-Zugänge) gilt ebenfalls als OpenAI direkt.
    if core::fees::family(r) == core::fees::Family::OpenAi {
        return true;
    }
    r.ptype == "openai"
        && (r.base_url.to_lowercase().contains("api.openai.com")
            || r.pname.to_lowercase() == "openai"
            || r.pname.to_lowercase().starts_with("openai-"))
}

/// Alle nativen OpenAI-Routen des Nutzers (über beliebige Modelle), nach
/// Datenresidenz-Pflicht (`duties`, inkl. `geo_also` und optional `X-LR-Geo`) gefiltert. Leere Liste = kein Zugang.
pub fn oai_routes(user: &Row, key: &Row, host: &str) -> Vec<Route> {
    oai_routes_wish(user, key, host, None)
}

pub fn oai_routes_wish(user: &Row, key: &Row, host: &str, wish: Option<&str>) -> Vec<Route> {
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish, host);
    if duties.conflict || duties.unknown {
        return Vec::new();
    }
    let mut all: Vec<Route> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for m in db::q("SELECT id FROM models", &[]) {
        for r in core::routing::routes_for(m.i64("id"), Some("openai"), Some(user)) {
            if seen.insert(r.route_id) {
                all.push(r);
            }
        }
    }
    let direct: Vec<Route> = all.into_iter().filter(is_oai_direct).collect();
    let (filtered, _) = crate::proxy::prepare::geo_filter_duties(direct, &duties, None);
    filtered
}

/// Provider-ID einer Route (für die Ownership-Tabelle: Anbieter-Route/Konto).
pub fn provider_id_of(route_id: i64) -> i64 {
    db::q1("SELECT provider_id FROM routes WHERE id=?", &[&route_id]).map(|r| r.i64("provider_id")).unwrap_or(0)
}

/// Route zu einer ID laden (kein Modell nötig). Wie batch::common::route_of,
/// aber mit pregion/pgeo (Datenresidenz-Anzeige/Tests) und owner_user_id.
pub fn route_by_id(route_id: i64) -> Option<Route> {
    use crate::core::routing::{PTYPE_SQL, BASE_SQL};
    let sql = format!(
        "SELECT r.*, r.id route_id, p.name pname, p.label plabel, {PTYPE_SQL} ptype, \
         {BASE_SQL} base_url, COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, \
         p.token_field, p.stream_usage, p.cache_key, COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, \
         p.batch_api, p.batch_factor, m.reasoning_info, p.owner_user_id powner, p.kiro_profile_arn, \
         p.tie_prefer ptie, p.pin_first ppin, p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, \
         m.slug mslug, p.data_collection pdc, p.zdr pzdr, m.supported_params msp, \
         p.region pregion, COALESCE(r.geo, p.geo) pgeo, p.type pkind \
         FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id \
         JOIN models m ON m.id=r.model_id WHERE r.id=?",
    );
    db::q(&sql, &[&route_id]).first().map(Route::from_row)
}

/// Route für einen NEUEN Store/Container wählen: erste passende native
/// OpenAI-Route (Datenresidenz erfüllt, optional mit `X-LR-Geo`). Fehlertext = fertige 400-Meldung,
/// wenn keine Route existiert oder nur Azure (ohne Beleg) vorhanden ist.
pub fn pick_route(user: &Row, key: &Row, host: &str, was: &str) -> Result<Route, String> {
    pick_route_wish(user, key, host, None, was)
}

pub fn pick_route_wish(user: &Row, key: &Row, host: &str, wish: Option<&str>, was: &str) -> Result<Route, String> {
    let routes = oai_routes_wish(user, key, host, wish);
    if let Some(r) = routes.into_iter().next() {
        return Ok(r);
    }
    // Unterscheiden, ob überhaupt eine native Route ohne Geo-Filter existiert (Azure-only).
    let mut any_native = false;
    let mut any_azure = false;
    for m in db::q("SELECT id FROM models", &[]) {
        for r in core::routing::routes_for(m.i64("id"), Some("openai"), Some(user)) {
            if crate::azure::is_azure_route(&r) {
                any_azure = true;
            } else if crate::responses::is_native(&r) {
                any_native = true;
            }
        }
    }
    Err(if any_azure && !any_native {
        format!("{was} wird von Azure nicht unterstützt (kein Doku-Beleg für diese API) – nur bei OpenAI direkt verfügbar")
    } else if any_native {
        format!("Kein Anbieter erfüllt deine Datenresidenz-Pflicht für {was}")
    } else {
        format!("Kein Zugang zu einer nativen OpenAI-Route für {was}")
    })
}

/// Eigener Vector Store (Ownership). None = fremd/unbekannt → 404 beim Aufrufer.
pub fn own_store(user_id: i64, vsid: &str) -> Option<Row> {
    db::q1("SELECT * FROM oai_vector_stores WHERE id=? AND user_id=? AND deleted_at IS NULL", &[&vsid, &user_id])
}

/// Eigener Container. None = fremd/unbekannt → 404.
pub fn own_container(user_id: i64, cid: &str) -> Option<Row> {
    db::q1("SELECT * FROM oai_containers WHERE id=? AND user_id=? AND deleted_at IS NULL", &[&cid, &user_id])
}

/// Gehört die Datei (Router-DB `files`) dem Nutzer? Nur eigene Datei-IDs
/// dürfen in Stores/Container (vorhandene Files-Ownership).
pub fn own_file(user_id: i64, fid: &str) -> bool {
    db::q1("SELECT 1 FROM files WHERE id=? AND user_id=? LIMIT 1", &[&fid, &user_id]).is_some()
}

/// Alle file_ids aus einem Body-Feld (Array von Strings) lesen.
pub fn file_ids_of(body: &Value, field: &str) -> Vec<String> {
    body.get(field)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

/// Prüft jede file_id auf Ownership. Fehlertext None oder Meldung (400).
pub fn check_files_owned(user_id: i64, ids: &[String]) -> Option<String> {
    for fid in ids {
        if !own_file(user_id, fid) {
            return Some(format!("Datei '{fid}' unbekannt oder gehört nicht zu deinem Account – bitte mit POST /v1/files hochladen"));
        }
    }
    None
}

/// JSON-Body lesen (Objekt erzwungen).
pub async fn read_json(headers: &HeaderMap, body: Body) -> Result<Value, Response> {
    let cl = headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
    if cl > MAX_BODY {
        return Err(err(413, "Request zu groß"));
    }
    let raw = axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| err(413, "Request zu groß"))?;
    if raw.is_empty() {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(&raw).map_err(|_| err(400, "Body ist kein gültiges JSON"))?;
    if !v.is_object() {
        return Err(err(400, "Body muss ein JSON-Objekt sein"));
    }
    Ok(v)
}

/// Upstream-Antwort: (Status, JSON, Rohtext für Fehler-Weitergabe).
pub struct Up {
    pub status: u16,
    pub json: Value,
}

/// Ein Request an OpenAI über die Route schicken (JSON-Body optional).
pub async fn call_json(state: &AppState, route: &Route, method: reqwest::Method, path: &str, body: Option<&Value>, query: &str) -> Result<Up, String> {
    let url = format!("{}{}{}", route.base_url.trim_end_matches('/'), path, if query.is_empty() { String::new() } else { format!("?{query}") });
    let mut rb = state.client.request(method, &url).timeout(Duration::from_secs(120));
    for (k, v) in crate::proxy::credentials::fixed_headers(route, None).await {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some(b) = body {
        rb = rb.json(b);
    }
    let resp = rb.send().await.map_err(|e| format!("Upstream nicht erreichbar: {e}"))?;
    let status = resp.status().as_u16();
    let raw = match crate::proxy::util::read_limited(resp, 32 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => return Err(format!("Antwort zu groß oder fehlerhaft: {e}")),
    };
    let text = String::from_utf8_lossy(&raw);
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok(Up { status, json: v })
}

/// Obergrenze aktiver Objekte je Nutzer. Laufende Anlagen zählen mit, sonst kämen parallele Requests darüber.
pub struct Quota {
    max: i64,
    active: fn(i64) -> i64,
    running: Mutex<HashMap<i64, i64>>,
}

pub struct QuotaSlot {
    of: &'static Quota,
    uid: i64,
}

impl Quota {
    pub fn new(max: i64, active: fn(i64) -> i64) -> Self {
        Self { max, active, running: Mutex::new(HashMap::new()) }
    }

    pub fn reserve(&'static self, uid: i64) -> Option<QuotaSlot> {
        let mut m = self.running.lock();
        let n = m.get(&uid).copied().unwrap_or(0);
        if (self.active)(uid) + n >= self.max {
            return None;
        }
        m.insert(uid, n + 1);
        Some(QuotaSlot { of: self, uid })
    }
}

impl Drop for QuotaSlot {
    fn drop(&mut self) {
        let mut m = self.of.running.lock();
        if let Some(n) = m.get_mut(&self.uid) {
            *n -= 1;
            if *n <= 0 {
                m.remove(&self.uid);
            }
        }
    }
}

pub const LIST_BUSY: &str = "Höchstens zwei Listenabfragen gleichzeitig";

/// Eine Liste fragt beim Anbieter bis zu 100 Objekte einzeln ab, deshalb nur zwei je Nutzer zur selben Zeit.
pub fn list_slot(uid: i64) -> Option<Slot> {
    static LISTS: LazyLock<PerUser> = LazyLock::new(|| PerUser::new(2));
    LISTS.acquire(uid)
}

/// Holt die Objekte zu `rows` (`id`, `route_id`) frisch vom Anbieter: acht gleichzeitig, zusammen höchstens 20 Sekunden.
/// Reihenfolge wie `rows`; `None` = keine Antwort.
pub async fn fetch_each(state: &AppState, rows: &[Row], path: &str) -> Vec<(String, Option<Up>)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut routes: HashMap<i64, Option<Route>> = HashMap::new();
    let mut jobs = Vec::with_capacity(rows.len());
    for r in rows {
        let route = routes.entry(r.i64("route_id")).or_insert_with_key(|id| route_by_id(*id)).clone();
        let (id, state) = (r.str("id").to_string(), state.clone());
        let url = format!("{path}/{id}");
        jobs.push(async move {
            let Some(route) = route else { return (id, None) };
            let up = tokio::time::timeout_at(deadline, call_json(&state, &route, reqwest::Method::GET, &url, None, "")).await;
            (id, up.ok().and_then(Result::ok))
        });
    }
    futures::stream::iter(jobs).buffered(8).collect().await
}

/// Kommentar-freie Fehlerweitergabe: Upstream-Fehlertext (geschwärzt) oder eigene Meldung.
pub fn upstream_err(up: &Up, fallback: &str) -> Response {
    let msg = crate::translate::resp::upstream_error_message(&serde_json::to_vec(&up.json).unwrap_or_default());
    let msg = if msg.is_empty() || msg == "Fehler" { fallback.to_string() } else { crate::proxy::util::redact_cut(&msg, 400) };
    err(up.status, &msg)
}

/// Host für die Geo-Filterung (wie Batch/Residenz).
pub fn host_of(req_parts: &axum::http::request::Parts) -> String {
    crate::proxy::prepare::request_host_of(&req_parts.headers)
}

/// Attachment-Spalte einer Route speichern (Store/Container an Route binden).
pub fn record_store(user_id: i64, key_id: i64, route: &Route, vsid: &str, now_s: f64) {
    db::ex(
        "INSERT INTO oai_vector_stores(id,user_id,key_id,provider_id,route_id,created_at,last_billed_at,billed_bytes) VALUES(?,?,?,?,?,?,?,0) \
         ON CONFLICT(id) DO UPDATE SET user_id=excluded.user_id,key_id=excluded.key_id,provider_id=excluded.provider_id,route_id=excluded.route_id",
        &[&vsid, &user_id, &key_id, &provider_id_of(route.route_id), &route.route_id, &now_s, &now_s],
    );
}

pub fn record_container(user_id: i64, key_id: i64, route: &Route, cid: &str, mem_gb: f64, now_s: f64) {
    db::ex(
        "INSERT INTO oai_containers(id,user_id,key_id,provider_id,route_id,mem_gb,created_at,deleted_at) VALUES(?,?,?,?,?,?,?,NULL) \
         ON CONFLICT(id) DO UPDATE SET user_id=excluded.user_id,key_id=excluded.key_id,provider_id=excluded.provider_id,route_id=excluded.route_id,mem_gb=excluded.mem_gb",
        &[&cid, &user_id, &key_id, &provider_id_of(route.route_id), &route.route_id, &mem_gb, &now_s],
    );
}

/// Speicher-Zeile nach dem Buchen fortschreiben (lückenloser Abschnitt).
pub fn advance_store_billing(vsid: &str, until: f64, bytes: i64) {
    db::ex("UPDATE oai_vector_stores SET last_billed_at=?, billed_bytes=? WHERE id=?", &[&until, &bytes, &vsid]);
}

/// Nutzer/Key gelöscht oder gesperrt: Stores zum Aufräumen markieren statt
/// verwaist weiter Speicher kosten zu lassen. Der Billing-Job räumt sie
/// upstream ab, nachdem der letzte Abschnitt gebucht ist (cleanup_pending=1).
/// Direkter Aufruf aus Test/CLI; Lösch-Pfade anderer Module dürfen ihn nutzen.
pub fn mark_user_cleanup(user_id: i64) {
    db::ex("UPDATE oai_vector_stores SET cleanup_pending=1 WHERE user_id=? AND deleted_at IS NULL", &[&user_id]);
    db::ex("UPDATE oai_containers SET deleted_at=COALESCE(deleted_at,?) WHERE user_id=?", &[&core::now_ts(), &user_id]);
    // fix-files: offene Upstream-Dateien ebenfalls zum Aufräumen vormerken
    super::filebridge::mark_user_files_cleanup(user_id);
}

/// Request in (Parts, Body) zerlegen wie in batch/files.
pub fn split(req: Request) -> (axum::http::request::Parts, Body) {
    req.into_parts()
}

pub fn rq_of(parts: &axum::http::request::Parts) -> Rq {
    Rq::from_parts(parts)
}
