//! Containers API durchreichen (Doku:
//! https://developers.openai.com/api/reference/resources/containers):
//! CRUD + /files. Erstellung bucht die Container-Session-Gebühr nach
//! memory_limit (1g $0,03 / 4g $0,12 / 16g $0,48 / 64g $1,92, Preis-Seite)
//! und spiegelt die ID in `fee_containers`, damit spätere Nutzung im selben
//! Fenster nicht doppelt zählt.
use std::time::Duration;

use axum::extract::{Path, Query, Request, State};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use super::common::{auth, check_files_owned, err, file_ids_of, host_of, ok_json, own_container, pick_route_wish, read_json, record_container, route_by_id, call_json, upstream_err};
use super::common as c;
use super::filebridge;
use crate::core;
use crate::db::{self, RowExt};
use crate::media_api::ceil8;
use crate::state::AppState;

#[derive(Deserialize, Default)]
pub struct ListQ {
    pub limit: Option<i64>,
    pub after: Option<String>,
    pub name: Option<String>,
}

fn not_found() -> Response {
    err(404, "Container nicht gefunden")
}

fn query_str(q: &ListQ) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    if let Some(l) = q.limit {
        ser.append_pair("limit", &l.clamp(1, 100).to_string());
    }
    if let Some(a) = &q.after {
        ser.append_pair("after", a);
    }
    if let Some(n) = &q.name {
        ser.append_pair("name", n);
    }
    ser.finish()
}

/// Speicher-Stufe aus memory_limit (Doku: nur 1g/4g/16g/64g erlaubt).
pub fn mem_gb_of(body: &Value) -> Option<f64> {
    match body.get("memory_limit").and_then(Value::as_str) {
        None | Some("1g") => Some(1.0),
        Some("4g") => Some(4.0),
        Some("16g") => Some(16.0),
        Some("64g") => Some(64.0),
        Some(_) => None,
    }
}

/// POST /v1/containers – bucht die Session-Gebühr (konservativ volle 20-min-
/// Session, nie weniger als OpenAI), Registry `fee_containers` mitpflegen.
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
    let Some(gb) = mem_gb_of(&body_v) else {
        return err(400, "memory_limit erlaubt sind 1g, 4g, 16g oder 64g");
    };
    let fids = file_ids_of(&body_v, "file_ids");
    if let Some(w) = check_files_owned(user.i64("id"), &fids) {
        return err(400, &w);
    }
    // Budget/Limit vorab (DB-Werte VOR dem Lock laden; kein SQL unter MEDIA_INFLIGHT-Mutex).
    let price = core::fees::oai_container_price(gb);
    if let Err((status, why)) = crate::ext::v3::enforce_media_policies(&user, &key, &parts.headers, &body_v, "container", price) {
        return err(status, &why);
    }
    let uid = user.i64("id");
    let is_admin = user.str("role") == "admin";
    let mcl = user.opt_f64("monthly_cost_limit").unwrap_or(0.0);
    let mu_used = if mcl > 0.0 && !is_admin { core::month_usage(uid, None).f64("cost") } else { 0.0 };
    let klc = key.opt_f64("limit_cost").unwrap_or(0.0);
    let ku_used = if klc > 0.0 && !is_admin { core::key_usage(&key).f64("cost") } else { 0.0 };
    let tid = Some(key.i64("team_id")).filter(|t| *t > 0);
    let team_lim = tid.and_then(crate::ext::teams::check::team_limits);
    let (dept_anc, dept_lims) = if !is_admin { core::limits::load_dept_lims(user.opt_i64("department_id")) } else { (Vec::new(), Vec::new()) };
    let _reserve = match core::limits::try_media_reserve_full(uid, is_admin, price, tid, team_lim, &dept_anc, &dept_lims, |media_in, chat_in| {
        if !is_admin {
            if mcl > 0.0 && mu_used + media_in + chat_in + price > mcl {
                return Err("Monatliches Kosten-Limit würde mit dieser Gebühr überschritten – bitte Limit erhöhen oder Gebühr später erneut versuchen".into());
            }
            if klc > 0.0 && ku_used + media_in + chat_in + price > klc {
                return Err("Key-Kosten-Limit würde mit dieser Gebühr überschritten".into());
            }
        }
        Ok(())
    }) {
        Ok(g) => g,
        Err(w) => return err(402, &w),
    };
    let wish = crate::proxy::prepare::geo_wish_of(&parts.headers);
    let route = match pick_route_wish(&user, &key, &host_of(&parts), wish.as_deref(), "Containers") {
        Ok(r) => r,
        Err(w) => return err(400, &w),
    };
    // fix-files Datei-Brücke: file_ids (Container-Erstellung) auf Upstream-IDs
    // des gewählten Kontos umschreiben (Zweck user_data).
    if !fids.is_empty() {
        let mut map = std::collections::HashMap::new();
        for rid in &fids {
            match filebridge::ensure_upstream(&st, &route, rid, filebridge::PURP_USER_DATA).await {
                Ok(up) => {
                    map.insert(rid.clone(), up);
                }
                Err(e) => return err(502, &format!("Datei-Brücke: {e}")),
            }
        }
        filebridge::rewrite_store_file_ids(&mut body_v, &map);
    }
    match call_json(&st, &route, reqwest::Method::POST, "/containers", Some(&body_v), "").await {
        Ok(up) if up.status < 400 => {
            let cid = up.json.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if cid.is_empty() {
                return err(502, "Antwort des Anbieters ohne Container-ID");
            }
            let now_s = core::now_ts();
            record_container(user.i64("id"), key.i64("id"), &route, &cid, gb, now_s);
            // Session-Gebühr buchen + Registry spiegeln (container_fee erkennt
            // Wiederverwendung im Fenster und zählt dann 0)
            let fee = core::fees::container_fee(Some(&cid), gb, now_s);
            if fee > 0.0 {
                book_container_fee(&user, &key, &route, &cid, fee, now_s);
            }
            ok_json(up.status, &up.json)
        }
        Ok(up) => upstream_err(&up, "Container konnte nicht angelegt werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// Container-Session-Gebühr als usage-Zeile buchen (media_kind=container_fee,
/// damit Abrechnung/Statistiken sie sehen; Tokens 0, Gebühr als cost_fees+cost).
pub fn book_container_fee(user: &crate::db::Row, key: &crate::db::Row, route: &crate::core::Route, cid: &str, fee: f64, now_s: f64) {
    let amount = ceil8(fee);
    let mut kw = crate::db::Row::new();
    let mut put = |k: &str, v: Value| {
        kw.insert(k.to_string(), v);
    };
    put("gen_id", json!(cid));
    put("user_id", json!(user.i64("id")));
    put("key_id", json!(key.i64("id")));
    put("ts", json!(now_s));
    put("model", json!("container"));
    put("route_id", json!(route.route_id));
    put("provider", json!(route.pname.clone()));
    put("upstream_model", json!(route.upstream_model.clone()));
    put("api_format", json!("containers"));
    put("media_kind", json!("container_fee"));
    put("media_units", json!(1));
    put("media_detail", json!({"container_id": cid}));
    put("cost", json!(amount));
    put("cost_fees", json!(amount));
    put("fee_cost", json!(amount));
    put("container_sessions", json!(1));
    put("status", json!(200));
    put("cost_src", json!("provider"));
    core::record_usage(kw);
}

/// GET /v1/containers/{id}
pub async fn get_one(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_container(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/containers/{id}"), None, "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Container nicht gefunden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// GET /v1/containers – nur eigene (Ownership-Tabelle).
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
    let mut rows = db::q(
        "SELECT id FROM oai_containers WHERE user_id=? AND deleted_at IS NULL ORDER BY created_at DESC, rowid DESC",
        &[&uid],
    );
    if let Some(after) = q.after.as_deref().filter(|s| !s.is_empty())
        && let Some(idx) = rows.iter().position(|r| r.str("id") == after)
    {
        rows = rows.split_off(idx + 1);
    }
    let has_more = rows.len() as i64 > limit;
    let page: Vec<_> = rows.into_iter().take(limit as usize).collect();
    let mut data: Vec<Value> = Vec::new();
    for row in &page {
        let cid = row.str("id").to_string();
        if let Some(route) = own_container(uid, &cid).and_then(|r| route_by_id(r.i64("route_id"))) {
            if let Ok(up) = call_json(&st, &route, reqwest::Method::GET, &format!("/containers/{cid}"), None, "").await
                && up.status < 400
            {
                data.push(up.json);
            } else {
                data.push(json!({"id": cid, "object": "container", "status": "running"}));
            }
        }
    }
    let first = data.first().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    let last = data.last().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    ok_json(200, &json!({"object": "list", "data": data, "first_id": first, "last_id": last, "has_more": has_more}))
}

/// DELETE /v1/containers/{id} – upstream löschen, lokal markieren.
pub async fn delete_container(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_container(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::DELETE, &format!("/containers/{id}"), None, "").await {
        Ok(up) if up.status < 400 => {
            db::ex("UPDATE oai_containers SET deleted_at=? WHERE id=?", &[&core::now_ts(), &id]);
            ok_json(200, &up.json)
        }
        Ok(up) => upstream_err(&up, "Container konnte nicht gelöscht werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// POST /v1/containers/{id}/files – multipart (Rohdatei) oder JSON {file_id}
/// durchreichen. Bei JSON nur eigene Datei-IDs (Router-DB).
pub async fn file_create(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, body) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_container(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    let ct = parts.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let ct_low = ct.to_ascii_lowercase();
    let url = format!("{}/containers/{id}/files", route.base_url.trim_end_matches('/'));
    let mut rb = st.client.post(&url).timeout(Duration::from_secs(120));
    for (k, v) in crate::proxy::credentials::fixed_headers(&route, None).await {
        if !k.eq_ignore_ascii_case("content-type") {
            rb = rb.header(k.as_str(), v.as_str());
        }
    }
    // Body komplett lesen (Container-Dateien sind klein; Limit 32 MB wie JSON)
    let raw = match axum::body::to_bytes(body, c::MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return err(413, "Request zu groß"),
    };
    let media_type = ct_low.split(';').next().unwrap_or("").trim();
    if media_type == "application/json" {
        // Ownership-Prüfung + Datei-Brücke der JSON-Form {file_id} / {file_ids}:
        // invalides JSON oder nicht-String file_id werden fail-closed mit 400 abgelehnt.
        let mut v: Value = match serde_json::from_slice::<Value>(&raw) {
            Ok(x) if x.is_object() => x,
            _ => return err(400, "Body ist kein gültiges JSON-Objekt"),
        };
        let mut fids: Vec<String> = Vec::new();
        if let Some(fv) = v.get("file_id") {
            match fv.as_str() {
                Some(s) if !s.is_empty() => fids.push(s.to_string()),
                _ => return err(400, "Feld 'file_id' muss ein nicht-leerer String sein"),
            }
        }
        if let Some(arr) = v.get("file_ids") {
            let Some(list) = arr.as_array() else {
                return err(400, "Feld 'file_ids' muss ein Array von Strings sein");
            };
            for item in list {
                match item.as_str() {
                    Some(s) if !s.is_empty() => fids.push(s.to_string()),
                    _ => return err(400, "Jeder Eintrag in 'file_ids' muss ein nicht-leerer String sein"),
                }
            }
        }
        let mut send_raw = raw;
        if !fids.is_empty() {
            let mut map = std::collections::HashMap::new();
            for fid in fids {
                if !c::own_file(user.i64("id"), &fid) {
                    return err(400, &format!("Datei '{fid}' unbekannt oder gehört nicht zu deinem Account"));
                }
                if let std::collections::hash_map::Entry::Vacant(en) = map.entry(fid) {
                    match filebridge::ensure_upstream(&st, &route, en.key(), filebridge::PURP_USER_DATA).await {
                        Ok(up) => {
                            en.insert(up);
                        }
                        Err(e) => return err(502, &format!("Datei-Brücke: {e}")),
                    }
                }
            }
            filebridge::rewrite_store_file_ids(&mut v, &map);
            send_raw = serde_json::to_vec(&v).unwrap_or_default().into();
        }
        rb = rb.header("content-type", &ct).body(send_raw);
    } else if media_type == "multipart/form-data" {
        // Sauberes Multipart-Parsing ohne 2-MB-Default-Limit (fail-closed bei jedem Parse-Fehler).
        // DefaultBodyLimit::disable() muss als Tower-Layer wirken (wie in media_api/form.rs),
        // weil Multipart intern nach dem privaten DefaultBodyLimitKind sucht.
        use axum::extract::FromRequest;
        let mp_req = Request::from_parts(parts, axum::body::Body::from(raw.clone()));
        let mk = tower::service_fn(|r: Request| async move { axum::extract::Multipart::from_request(r, &()).await });
        let mut mp = match tower::ServiceExt::oneshot(tower::Layer::layer(&axum::extract::DefaultBodyLimit::disable(), mk), mp_req).await {
            Ok(m) => m,
            Err(_) => return err(400, "Ungültiger multipart/form-data-Request"),
        };
        loop {
            match mp.next_field().await {
                Ok(Some(field)) => {
                    if field.name().is_some_and(|n| n.trim().eq_ignore_ascii_case("file_id") || n.trim().eq_ignore_ascii_case("file_ids")) {
                        return err(400, "file_id per Multipart wird nicht unterstützt – bitte JSON {file_id} verwenden");
                    }
                }
                Ok(None) => break,
                Err(_) => return err(400, "Fehler beim Parsen des multipart/form-data-Bodies"),
            }
        }
        rb = rb.header("content-type", &ct).body(raw);
    } else {
        return err(415, "Nur application/json und multipart/form-data werden unterstützt");
    }
    match rb.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let bytes = match crate::proxy::util::read_limited(resp, 16 * 1024 * 1024).await {
                Ok(b) => b,
                Err(e) => return err(502, &format!("Antwort zu groß oder fehlerhaft: {e}")),
            };
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            if status < 400 {
                ok_json(status, &v)
            } else {
                let up = c::Up { status, json: v };
                upstream_err(&up, "Datei konnte nicht in den Container geladen werden")
            }
        }
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w.to_string(), 200)),
    }
}

/// GET /v1/containers/{id}/files
pub async fn files_list(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(row) = own_container(user.i64("id"), &id) else { return not_found() };
    let q: Query<ListQ> = Query::try_from_uri(&parts.uri).unwrap_or_default();
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/containers/{id}/files"), None, &query_str(&q)).await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Dateiliste nicht verfügbar"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// GET /v1/containers/{id}/files/{fid}
pub async fn file_get(State(st): State<AppState>, Path((id, fid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !c::valid_upstream_id(&id) || !c::valid_upstream_id(&fid) {
        return not_found();
    }
    let Some(row) = own_container(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::GET, &format!("/containers/{id}/files/{fid}"), None, "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Datei nicht gefunden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

/// DELETE /v1/containers/{id}/files/{fid}
pub async fn file_delete(State(st): State<AppState>, Path((id, fid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = c::split(req);
    let rq = c::rq_of(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !c::valid_upstream_id(&id) || !c::valid_upstream_id(&fid) {
        return not_found();
    }
    let Some(row) = own_container(user.i64("id"), &id) else { return not_found() };
    let Some(route) = route_by_id(row.i64("route_id")) else { return not_found() };
    match call_json(&st, &route, reqwest::Method::DELETE, &format!("/containers/{id}/files/{fid}"), None, "").await {
        Ok(up) if up.status < 400 => ok_json(200, &up.json),
        Ok(up) => upstream_err(&up, "Datei konnte nicht entfernt werden"),
        Err(w) => err(502, &crate::proxy::util::redact_cut(&w, 200)),
    }
}

