//! Vector Stores API durchreichen: CRUD, files, file_batches (inkl.
//! cancel/list), search – laut offizieller Doku
//! (https://developers.openai.com/api/reference/resources/vector_stores).
use axum::extract::{Path, Query, Request, State};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use super::common::{
    auth, check_files_owned, err, file_ids_of, host_of, ok_json, own_file, own_store, pick_route_wish, read_json, record_store,
    route_by_id, call_json, upstream_err,
};
use super::filebridge;
use super::{gates, common as c};
use crate::core;
use crate::db::{self, RowExt};
use crate::state::AppState;

#[derive(Deserialize, Default)]
pub struct ListQ {
    pub limit: Option<i64>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub order: Option<String>,
}

fn not_found() -> Response {
    err(404, "Vector Store nicht gefunden")
}

/// Router-IDs im Body auf Upstream-IDs des Store-Kontos umschreiben
/// (Zweck `assistants` laut Doku für Vector Stores). Eigene Dateien sind vorher
/// geprüft; Upload-Fehler → 502 (nie lokale ID senden).
async fn bridge_store_body(st: &AppState, route: &crate::core::Route, body: &mut Value, ids: &[String]) -> Result<(), Response> {
    if ids.is_empty() {
        return Ok(());
    }
    let mut map = std::collections::HashMap::new();
    for rid in ids {
        match filebridge::ensure_upstream(st, route, rid, filebridge::PURP_ASSISTANTS).await {
            Ok(up) => {
                map.insert(rid.clone(), up);
            }
            Err(e) => return Err(err(502, &format!("Datei-Brücke: {e}"))),
        }
    }
    filebridge::rewrite_store_file_ids(body, &map);
    Ok(())
}

/// Upstream-IDs in einer Antwort auf Router-IDs zurückbilden (Konto des Stores).
fn unbridge(route: &crate::core::Route, v: &Value) -> Value {
    let mut out = v.clone();
    filebridge::rewrite_ids_back(&mut out, filebridge::provider_of(route));
    out
}

fn query_str(q: &ListQ) -> String {
    let mut parts = Vec::new();
    if let Some(l) = q.limit {
        parts.push(format!("limit={}", l.clamp(1, 100)));
    }
    if let Some(a) = &q.after {
        parts.push(format!("after={}", urlencoding(a)));
    }
    if let Some(b) = &q.before {
        parts.push(format!("before={}", urlencoding(b)));
    }
    if let Some(o) = &q.order {
        parts.push(format!("order={}", urlencoding(o)));
    }
    parts.join("&")
}

fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

const MAX_STORES_PER_USER: i64 = 50;
static VS_INFLIGHT: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<i64, i64>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

struct VsCreateGuard(i64);

impl VsCreateGuard {
    fn try_reserve(uid: i64) -> Option<Self> {
        let mut map = VS_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        let cnt = db::q1("SELECT COUNT(*) n FROM oai_vector_stores WHERE user_id=? AND deleted_at IS NULL", &[&uid])
            .map(|r| r.i64("n"))
            .unwrap_or(0);
        let inflight = map.get(&uid).copied().unwrap_or(0);
        if cnt.saturating_add(inflight) >= MAX_STORES_PER_USER {
            return None;
        }
        map.insert(uid, inflight.saturating_add(1));
        Some(Self(uid))
    }
}

impl Drop for VsCreateGuard {
    fn drop(&mut self) {
        let mut map = VS_INFLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.0) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.0);
            }
        }
    }
}

/// POST /v1/vector_stores – neue Route nach Datenresidenz wählen, nur eigene
/// file_ids anhängen, Ownership-Zeile speichern (Speicher-Abrechnung ab Erstellung).
pub async fn create(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = c::split(req);
    let rq = c::rq_of(&parts);
    let (key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let mut body_v = match read_json(&parts.headers, body).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    // Anlegen selbst ist kostenlos, der Speicher wird später gebucht – hier greifen erschöpfte Budgets und CEL-Regeln.
    if let Err((status, why)) = crate::ext::v3::enforce_media_policies(&user, &key, &parts.headers, &body_v, "vector_store", 0.0) {
        return err(status, &why);
    }
    let uid = user.i64("id");
    let Some(_vs_guard) = VsCreateGuard::try_reserve(uid) else {
        return err(429, "Vector-Store-Kontingent erreicht (max. 50 aktive Stores pro Account)");
    };
    let fids = file_ids_of(&body_v, "file_ids");
    if let Some(w) = check_files_owned(user.i64("id"), &fids) {
        return err(400, &w);
    }
    let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
    let route = match pick_route_wish(&user, &key, &host_of(&parts), wish.as_deref(), "Vector Stores") {
        Ok(r) => r,
        Err(w) => return err(400, &w),
    };
    if let Err(e) = bridge_store_body(&st, &route, &mut body_v, &fids).await {
        return e;
    }
    match call_json(&st, &route, reqwest::Method::POST, "/vector_stores", Some(&body_v), "").await {
        Ok(up) if up.status < 400 => {
            let vsid = up.json.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if vsid.is_empty() {
                return err(502, "Antwort des Anbieters ohne Store-ID");
            }
            record_store(user.i64("id"), key.i64("id"), &route, &vsid, core::now_ts());
            ok_json(up.status, &up.json)
        }
        Ok(up) => upstream_err(&up, "Vector Store konnte nicht angelegt werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// GET /v1/vector_stores – nur eigene (Ownership-Tabelle), nie fremde upstream.
pub async fn list(State(st): State<AppState>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let q: Query<ListQ> = Query::try_from_uri(&parts.uri).unwrap_or_default();
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let uid = user.i64("id");
    let created_after = q.after.as_deref().filter(|s| !s.is_empty());
    let mut rows = db::q(
        "SELECT id FROM oai_vector_stores WHERE user_id=? AND deleted_at IS NULL ORDER BY created_at DESC, rowid DESC",
        &[&uid],
    );
    if let Some(after) = created_after
        && let Some(idx) = rows.iter().position(|r| r.str("id") == after)
    {
        rows = rows.split_off(idx + 1);
    }
    let has_more = rows.len() as i64 > limit;
    let page: Vec<_> = rows.into_iter().take(limit as usize).collect();
    // Frische Objekte upstream holen (usage_bytes aktuell); Fehler → gespeicherte ID ohne Detail
    let mut data: Vec<Value> = Vec::new();
    for row in &page {
        let vsid = row.str("id").to_string();
        if let Some(route) = own_store(uid, &vsid).and_then(|r| route_by_id(r.i64("route_id"))) {
            if let Ok(up) = call_json(&st, &route, reqwest::Method::GET, &format!("/vector_stores/{vsid}"), None, "").await
                && up.status < 400
            {
                data.push(up.json);
            } else {
                data.push(json!({"id": vsid, "object": "vector_store", "status": "completed"}));
            }
        }
    }
    let first = data.first().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    let last = data.last().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    ok_json(200, &json!({"object": "list", "data": data, "first_id": first, "last_id": last, "has_more": has_more}))
}

/// GET /v1/vector_stores/{id}
pub async fn get_one(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/vector_stores/{id}"), None, "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Vector Store nicht gefunden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// POST /v1/vector_stores/{id} (Modify)
pub async fn modify(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, body) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let body_v = match read_json(&parts.headers, body).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::POST, &format!("/vector_stores/{id}"), Some(&body_v), "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Vector Store konnte nicht geändert werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// DELETE /v1/vector_stores/{id} – letzten Speicher-Abschnitt buchen, dann
/// upstream löschen und lokal als gelöscht markieren (kein verwaister Store).
pub async fn delete_store(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    // Restabschnitt buchen (falls letzte Buchung zurückliegt)
    let _ = super::billing::bill_store(&st, &row, core::now_ts()).await;
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::DELETE, &format!("/vector_stores/{id}"), None, "").await {
        Ok(up) if up.status < 400 => {
            db::ex("UPDATE oai_vector_stores SET deleted_at=? WHERE id=?", &[&core::now_ts(), &id]);
            ok_json(200, &up.json)
        }
        Ok(up) => upstream_err(&up, "Vector Store konnte nicht gelöscht werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// POST /v1/vector_stores/{id}/search – durchreichen (Doku:
/// query/filters/max_num_results/ranking_options/rewrite_query).
pub async fn search(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, body) = c::split(req);
    let rq = c::rq_of(&parts);
    let (key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let mut body_v = match read_json(&parts.headers, body).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(q) = body_v.get("query").cloned().filter(|v| !v.is_null()) {
        let host = host_of(&parts);
        let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
        let mut probe = json!({"input": q, "_lr_host": host});
        if let Some(w) = &wish {
            probe["_lr_geo_wish"] = json!(w);
        }
        let (checked, ge) = crate::proxy::hooks::check_input(&st, &user, &key, probe, "openai", "vector_stores").await;
        if let Some(ge) = ge {
            return err(u16::try_from(ge.status).unwrap_or(400), &ge.message);
        }
        if let Some(new_q) = checked.get("input")
            && let Some(o) = body_v.as_object_mut()
        {
            o.insert("query".into(), new_q.clone());
        }
    }
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::POST, &format!("/vector_stores/{id}/search"), Some(&body_v), "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Suche fehlgeschlagen"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// POST /v1/vector_stores/{id}/files – nur eigene Datei anhängen.
pub async fn file_create(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, body) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let mut body_v = match read_json(&parts.headers, body).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let fid = body_v.get("file_id").and_then(Value::as_str).unwrap_or("").to_string();
    if fid.is_empty() {
        return err(400, "Feld 'file_id' fehlt");
    }
    if !own_file(user.i64("id"), &fid) {
        return err(400, &format!("Datei '{fid}' unbekannt oder gehört nicht zu deinem Account"));
    }
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    if let Err(e) = bridge_store_body(&st, &route, &mut body_v, std::slice::from_ref(&fid)).await {
        return e;
    }
    match call_json(&st, &route, reqwest::Method::POST, &format!("/vector_stores/{id}/files"), Some(&body_v), "").await {
        Ok(up) if up.status < 400 => ok_json(200, &unbridge(&route, &up.json)),
        Ok(up) => upstream_err(&up, "Datei konnte nicht angehängt werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// GET /v1/vector_stores/{id}/files – Liste durchreichen (Store-Ownership genügt:
/// Anhänge wurden beim Einfügen auf eigene Dateien geprüft).
pub async fn files_list(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let q: Query<ListQ> = Query::try_from_uri(&parts.uri).unwrap_or_default();
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/vector_stores/{id}/files"), None, &query_str(&q)).await {
        Ok(up) if up.status < 400 => ok_json(200, &unbridge(&route, &up.json)),
        Ok(up) => upstream_err(&up, "Dateiliste nicht verfügbar"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// GET /v1/vector_stores/{id}/files/{fid} – nur wenn fid eine eigene Datei ist
/// (Anhänge fremder Dateien sind über diesen Router nie möglich).
pub async fn file_get(State(st): State<AppState>, Path((id, fid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    if !own_file(user.i64("id"), &fid) {
        return not_found();
    }
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    // Pfad-ID ist die Router-ID des Clients → upstream die zugeordnete ID (ohne
    // Zuordnung gibt es nichts zu holen; nie die lokale ID an OpenAI senden).
    let up_fid = match filebridge::mapped_upstream(&fid, filebridge::provider_of(&route), filebridge::PURP_ASSISTANTS) {
        Some(u) => u,
        None => return not_found(),
    };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/vector_stores/{id}/files/{up_fid}"), None, "").await {
        Ok(up) if up.status < 400 => ok_json(200, &unbridge(&route, &up.json)),
        Ok(up) => upstream_err(&up, "Datei nicht gefunden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// POST /v1/vector_stores/{id}/files/{fid} (Attribute aktualisieren)
pub async fn file_update(State(st): State<AppState>, Path((id, fid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, body) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    if !own_file(user.i64("id"), &fid) {
        return not_found();
    }
    let body_v = match read_json(&parts.headers, body).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    let up_fid = match filebridge::mapped_upstream(&fid, filebridge::provider_of(&route), filebridge::PURP_ASSISTANTS) {
        Some(u) => u,
        None => return not_found(),
    };
    match call_json(&st, &route, reqwest::Method::POST, &format!("/vector_stores/{id}/files/{up_fid}"), Some(&body_v), "").await {
        Ok(up) if up.status < 400 => ok_json(200, &unbridge(&route, &up.json)),
        Ok(up) => upstream_err(&up, "Datei konnte nicht geändert werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// DELETE /v1/vector_stores/{id}/files/{fid}
pub async fn file_delete(State(st): State<AppState>, Path((id, fid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    if !own_file(user.i64("id"), &fid) {
        return not_found();
    }
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    let up_fid = match filebridge::mapped_upstream(&fid, filebridge::provider_of(&route), filebridge::PURP_ASSISTANTS) {
        Some(u) => u,
        None => return not_found(),
    };
    match call_json(&st, &route, reqwest::Method::DELETE, &format!("/vector_stores/{id}/files/{up_fid}"), None, "").await {
        Ok(up) if up.status < 400 => ok_json(200, &unbridge(&route, &up.json)),
        Ok(up) => upstream_err(&up, "Datei konnte nicht entfernt werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// POST /v1/vector_stores/{id}/file_batches – nur eigene Dateien (file_ids oder files[].file_id).
pub async fn batch_create(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, body) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let mut body_v = match read_json(&parts.headers, body).await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut fids = file_ids_of(&body_v, "file_ids");
    if let Some(files) = body_v.get("files").and_then(Value::as_array) {
        for f in files {
            if let Some(fid) = f.get("file_id").and_then(Value::as_str) {
                fids.push(fid.to_string());
            }
        }
    }
    if fids.is_empty() {
        return err(400, "Feld 'file_ids' oder 'files' fehlt");
    }
    if let Some(w) = check_files_owned(user.i64("id"), &fids) {
        return err(400, &w);
    }
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    if let Err(e) = bridge_store_body(&st, &route, &mut body_v, &fids).await {
        return e;
    }
    match call_json(&st, &route, reqwest::Method::POST, &format!("/vector_stores/{id}/file_batches"), Some(&body_v), "").await {
        Ok(up) if up.status < 400 => ok_json(200, &unbridge(&route, &up.json)),
        Ok(up) => upstream_err(&up, "Batch konnte nicht angelegt werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// GET /v1/vector_stores/{id}/file_batches
pub async fn batches_list(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let q: Query<ListQ> = Query::try_from_uri(&parts.uri).unwrap_or_default();
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/vector_stores/{id}/file_batches"), None, &query_str(&q)).await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Batch-Liste nicht verfügbar"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// GET /v1/vector_stores/{id}/file_batches/{bid}
pub async fn batch_get(State(st): State<AppState>, Path((id, bid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !c::valid_upstream_id(&id) || !c::valid_upstream_id(&bid) {
        return not_found();
    }
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/vector_stores/{id}/file_batches/{bid}"), None, "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Batch nicht gefunden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// POST /v1/vector_stores/{id}/file_batches/{bid}/cancel
pub async fn batch_cancel(State(st): State<AppState>, Path((id, bid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !c::valid_upstream_id(&id) || !c::valid_upstream_id(&bid) {
        return not_found();
    }
    let Some(row) = own_store(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::POST, &format!("/vector_stores/{id}/file_batches/{bid}/cancel"), Some(&json!({})), "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Batch konnte nicht abgebrochen werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

// gates wird hier nur referenziert, damit der Compiler die Modulbindung hält
// (die eigentliche Nutzung liegt in responses/native.rs).
#[allow(dead_code)]
fn _gates_marker() {
    let _ = gates::file_search_store_ids;
}
