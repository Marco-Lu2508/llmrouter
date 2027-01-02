//! OpenAI-Conversations-API durchreichen (developers.openai.com Conversations/Items):
//! POST/GET/POST/DELETE `/v1/conversations[/{id}]`, POST/GET `/v1/conversations/{id}/items`,
//! GET/DELETE `/v1/conversations/{id}/items/{item}` – nur zum nativen OpenAI-Konto.
//! Ownership über `conv_owners`: fremde/unbekannte IDs → 404, nie upstream. Listen nur eigene.
//! Gebühren: gespeicherte Items kosten laut Doku nichts extra (keine Speicher-Gebühr belegt);
//! Tokens buchen Responses ohnehin – hier wird nichts berechnet.

pub mod owner;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::proxy::util::{Rsp, err, forward_query, now, pystr, truthy};
use crate::proxy::MAX_BODY;
use crate::state::AppState;

fn bad(status: u16, msg: &str) -> Rsp {
    err("openai", status, msg, Some("invalid_request_error"))
}

/// Höchstzahl Items je Aufruf (Doku: maxItems 20).
const MAX_ITEMS: usize = 20;
/// Höchstzahl Items in einer List-Anfrage (Doku): 1–100, Standard 20.
const MAX_LIMIT: i64 = 100;

/// JSON-Body lesen (Größe wie Responses) – muss ein Objekt sein.
async fn read_json(body: Body) -> Result<Value, Rsp> {
    let raw = axum::body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| err("openai", 413, &format!("Request zu groß (max. {} MB)", MAX_BODY / 1_000_000), None))?;
    let b: Value = serde_json::from_slice(&raw).map_err(|_| err("openai", 400, "Body ist kein gültiges JSON", None))?;
    if !b.is_object() {
        return Err(err("openai", 400, "Body muss ein JSON-Objekt sein", None));
    }
    Ok(b)
}

/// Items-Array eines Bodies prüfen (Array von Objekten, höchstens 20 – Doku).
fn check_items(b: &Value) -> Result<(), String> {
    match b.get("items") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(a)) => {
            if a.len() > MAX_ITEMS {
                return Err(format!("Höchstens {MAX_ITEMS} Items pro Aufruf"));
            }
            if a.iter().any(|i| !i.is_object()) {
                return Err("`items` müssen JSON-Objekte sein".into());
            }
            Ok(())
        }
        Some(_) => Err("`items` muss eine Liste sein".into()),
    }
}

/// Natives OpenAI-Konto (Provider-Zeile): `type=openai`, kein Azure-Endpunkt, gefiltert nach Eigentümer,
/// Datenresidenz (Geo-Pflicht) und aktivem Endpoint.
fn native_provider_for(user: &Row, key: &Row, host: &str, wish: Option<&str>) -> Option<Row> {
    let uid = user.i64("id");
    let ep = crate::core::endpoints::current();
    let rows = db::q(
        "SELECT * FROM providers WHERE type='openai' AND enabled=1 \
         AND base_url NOT LIKE '%openai.azure.com%' AND base_url NOT LIKE '%azure.com%' \
         AND (owner_user_id IS NULL OR owner_user_id=?) \
         ORDER BY (CASE WHEN base_url LIKE '%api.openai.com%' OR name='openai' THEN 0 ELSE 1 END), id",
        &[&uid],
    );
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(user), Some(key), wish, host);
    rows.into_iter().find(|p| {
        if let Some(e) = &ep
            && !e.provider_ok(p.i64("id"), p.opt_i64("zdr").unwrap_or(0))
        {
            return false;
        }
        if duties.conflict || duties.unknown {
            return false;
        }
        if !duties.is_restricted() {
            return true;
        }
        let prim = p.opt_str("geo").filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| p.opt_str("region").filter(|s| !s.trim().is_empty()).map(|r| crate::core::geo::geo_of_region(r).to_string()));
        crate::core::geo::admit_provider(&duties, p.i64("id"), p.i64("zdr"), None, prim.as_deref(), p.opt_str("geo_also"))
    })
}

fn base_of(p: &Row) -> String {
    p.str("base_url").trim_end_matches('/').to_string()
}

/// Authentifizierung wie bei Responses (Inferenz-Klasse).
fn auth(rq: &crate::proxy::util::Rq) -> Result<(Row, Row), Response> {
    crate::proxy::handle::authenticate_with(rq, "openai", |key, user| {
        // Conversations gehören dem Nutzer und überdauern den Sub-Key: dessen Verläufe gehen ihn nichts an.
        if crate::ext::v3::ephemeral::is_ephemeral_key_row(key) {
            return Err(crate::core::gate::Deny { status: 403, why: "Ephemeral Keys dürfen keine Conversations nutzen".into(), kind: "forbidden" });
        }
        crate::core::gate::gate(key, user, crate::core::gate::Use::Infer, None, true)
    })
    .map_err(|e| e.into_response())
}

async fn upstream(
    st: &AppState,
    method: reqwest::Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<&Value>,
) -> Result<(u16, Value), Response> {
    let mut rb = st.client.request(method, url).timeout(std::time::Duration::from_secs(120));
    for (k, v) in headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some(b) = body {
        rb = rb.body(serde_json::to_vec(b).unwrap_or_default());
    }
    let r = match rb.send().await {
        Ok(r) => r,
        Err(_) => return Err(err("openai", 502, "Upstream nicht erreichbar", None).into_response()),
    };
    let status = r.status().as_u16();
    let raw = match crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return Err(err("openai", 502, "Upstream lieferte keine gültige Antwort", None).into_response()),
    };
    Ok((status, serde_json::from_slice(&raw).unwrap_or(Value::Null)))
}

fn json_resp(status: u16, v: &Value) -> Response {
    crate::proxy::util::json_response(status, v, &[])
}

/// POST /v1/conversations – Conversation beim nativen OpenAI-Konto anlegen, Ownership eintragen.
async fn create_handler(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let b = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if let Err(w) = check_items(&b) {
        return bad(400, &w).into_response();
    }
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let Some(p) = native_provider_for(&user, &key, &host, wish.as_deref()) else {
        return bad(400, "Conversations gehen nur über ein passendes natives OpenAI-Konto – keins verfügbar").into_response();
    };
    // Guardrails auf mitgelieferte items anwenden (wie bei /v1/responses).
    let mut b_send = b;
    if let Some(items) = b_send.get("items").cloned() {
        let mut probe = json!({"input": items, "_lr_host": host});
        if let Some(w) = &wish {
            probe["_lr_geo_wish"] = json!(w);
        }
        let (checked, ge) = crate::proxy::hooks::check_input(&st, &user, &key, probe, "openai", "conversations").await;
        if let Some(ge) = ge {
            let st_code = u16::try_from(ge.status).unwrap_or(400);
            return err("openai", st_code, &ge.message, ge.kind.as_deref()).into_response();
        }
        if let Some(new_items) = checked.get("input") {
            b_send["items"] = new_items.clone();
        }
    }
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations", base_of(&p));
    let (status, v) = match upstream(&st, reqwest::Method::POST, &url, &hdr, Some(&b_send)).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    if status >= 400 {
        return json_resp(status, &v);
    }
    let cid = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    if !crate::oai_store::common::valid_upstream_id(&cid) {
        return err("openai", 502, "Upstream lieferte keine gültige Conversation-ID", None).into_response();
    }
    owner::register(&cid, user.i64("id"), key.i64("id"), p.i64("id"), now());
    json_resp(status, &v)
}

/// GET /v1/conversations – nur eigene Conversations (Listenform mit first_id/last_id/has_more).
async fn list_handler(State(_st): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let qv = |k: &str| rq.query.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
    let limit = qv("limit").and_then(|s| s.parse::<i64>().ok()).unwrap_or(20).clamp(1, MAX_LIMIT);
    let after = qv("after");
    let rows = owner::list_for_user(user.i64("id"), limit + 1, after.as_deref());
    let has_more = rows.len() as i64 > limit;
    let data: Vec<Value> = rows
        .iter()
        .take(limit as usize)
        .map(|r| json!({"id": owner::row_id(r), "object": "conversation", "created_at": r.f64("created_at") as i64, "metadata": {}}))
        .collect();
    let first = data.first().and_then(|d| d.get("id")).cloned().unwrap_or(Value::Null);
    let last = data.last().and_then(|d| d.get("id")).cloned().unwrap_or(Value::Null);
    json_resp(200, &json!({"object": "list", "data": data, "first_id": first, "last_id": last, "has_more": has_more}))
}

/// Eigene Conversation laden oder 404 (nie upstream für fremde/unbekannte IDs).
fn own(cid: &str, user: &Row) -> Result<Row, Response> {
    owner::owned_by(cid, user.i64("id")).ok_or_else(|| bad(404, "Conversation nicht gefunden").into_response())
}

/// GET /v1/conversations/{id}
async fn get_handler(State(st): State<AppState>, Path(cid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let o = match own(&cid, &user) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return bad(404, "Conversation nicht gefunden").into_response();
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations/{cid}", base_of(&p));
    match upstream(&st, reqwest::Method::GET, &url, &hdr, None).await {
        Ok((status, v)) => json_resp(status, &v),
        Err(e) => e,
    }
}

/// POST /v1/conversations/{id} – Metadaten ändern (Doku: POST mit `metadata`).
async fn update_handler(State(st): State<AppState>, Path(cid): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let o = match own(&cid, &user) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let b = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return bad(404, "Conversation nicht gefunden").into_response();
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations/{cid}", base_of(&p));
    match upstream(&st, reqwest::Method::POST, &url, &hdr, Some(&b)).await {
        Ok((status, v)) => {
            if status < 400 {
                owner::touch(&cid, now());
            }
            json_resp(status, &v)
        }
        Err(e) => e,
    }
}

/// DELETE /v1/conversations/{id}
async fn delete_handler(State(st): State<AppState>, Path(cid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let o = match own(&cid, &user) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return bad(404, "Conversation nicht gefunden").into_response();
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations/{cid}", base_of(&p));
    match upstream(&st, reqwest::Method::DELETE, &url, &hdr, None).await {
        Ok((status, v)) => {
            if status < 400 {
                owner::remove(&cid);
            }
            json_resp(status, &v)
        }
        Err(e) => e,
    }
}

/// POST /v1/conversations/{id}/items
async fn items_create_handler(State(st): State<AppState>, Path(cid): Path<String>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let o = match own(&cid, &user) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let b = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if let Err(w) = check_items(&b) {
        return bad(400, &w).into_response();
    }
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return bad(404, "Conversation nicht gefunden").into_response();
    };
    // Guardrails auf nachgereichte items anwenden (wie in create_handler).
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let mut b_send = b;
    if let Some(items) = b_send.get("items").cloned() {
        let mut probe = json!({"input": items, "_lr_host": host});
        if let Some(w) = &wish {
            probe["_lr_geo_wish"] = json!(w);
        }
        let (checked, ge) = crate::proxy::hooks::check_input(&st, &user, &key, probe, "openai", "conversations").await;
        if let Some(ge) = ge {
            let st_code = u16::try_from(ge.status).unwrap_or(400);
            return err("openai", st_code, &ge.message, ge.kind.as_deref()).into_response();
        }
        if let Some(new_items) = checked.get("input") {
            b_send["items"] = new_items.clone();
        }
    }
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations/{cid}/items", base_of(&p));
    match upstream(&st, reqwest::Method::POST, &url, &hdr, Some(&b_send)).await {
        Ok((status, v)) => {
            if status < 400 {
                owner::touch(&cid, now());
            }
            json_resp(status, &v)
        }
        Err(e) => e,
    }
}

/// Gespeicherte Nachrichten mit Output-Guardrails, wie beim Abruf einer gespeicherten Response.
fn checked_resp(status: u16, mut v: Value, user: &Row, key: &Row) -> Response {
    use crate::ext::v3::{alerts, output_guard};
    if let Err(reason) = output_guard::check_json(&mut v, &output_guard::terms(user, key)) {
        alerts::emit("guardrail_block".into(), "high".into(), format!("conversation items blocked: {reason}"));
        return err("openai", 400, &format!("Antwort durch Output-Guardrail blockiert ({reason})"), Some("content_filter")).into_response();
    }
    json_resp(status, &v)
}

/// GET /v1/conversations/{id}/items (Query: limit/after/order/include).
async fn items_list_handler(State(st): State<AppState>, Path(cid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let o = match own(&cid, &user) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return bad(404, "Conversation nicht gefunden").into_response();
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations/{cid}/items{}", base_of(&p), forward_query(&rq, &["limit", "after", "order", "include"]));
    match upstream(&st, reqwest::Method::GET, &url, &hdr, None).await {
        Ok((status, v)) => checked_resp(status, v, &user, &key),
        Err(e) => e,
    }
}

/// GET /v1/conversations/{id}/items/{item}
async fn item_get_handler(State(st): State<AppState>, Path((cid, iid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !crate::oai_store::common::valid_upstream_id(&cid) || !crate::oai_store::common::valid_upstream_id(&iid) {
        return bad(404, "Conversation-Item nicht gefunden").into_response();
    }
    let o = match own(&cid, &user) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return bad(404, "Conversation nicht gefunden").into_response();
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations/{cid}/items/{iid}{}", base_of(&p), forward_query(&rq, &["include"]));
    match upstream(&st, reqwest::Method::GET, &url, &hdr, None).await {
        Ok((status, v)) => checked_resp(status, v, &user, &key),
        Err(e) => e,
    }
}

/// DELETE /v1/conversations/{id}/items/{item}
async fn item_delete_handler(State(st): State<AppState>, Path((cid, iid)): Path<(String, String)>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = crate::proxy::util::Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if !crate::oai_store::common::valid_upstream_id(&cid) || !crate::oai_store::common::valid_upstream_id(&iid) {
        return bad(404, "Conversation-Item nicht gefunden").into_response();
    }
    let o = match own(&cid, &user) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=? AND enabled=1", &[&o.i64("provider_id")]) else {
        return bad(404, "Conversation nicht gefunden").into_response();
    };
    let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
    let url = format!("{}/conversations/{cid}/items/{iid}", base_of(&p));
    match upstream(&st, reqwest::Method::DELETE, &url, &hdr, None).await {
        Ok((status, v)) => {
            if status < 400 {
                owner::touch(&cid, now());
            }
            json_resp(status, &v)
        }
        Err(e) => e,
    }
}

/// Routen der Conversations-API (`/v1` und `/api/v1`).
pub fn router() -> Router<AppState> {
    let mut r = Router::new();
    for root in ["/v1", "/api/v1"] {
        r = r
            .route(&format!("{root}/conversations"), post(create_handler).get(list_handler))
            .route(&format!("{root}/conversations/{{cid}}"), get(get_handler).post(update_handler).delete(delete_handler))
            .route(&format!("{root}/conversations/{{cid}}/items"), post(items_create_handler).get(items_list_handler))
            .route(&format!("{root}/conversations/{{cid}}/items/{{iid}}"), get(item_get_handler).delete(item_delete_handler));
    }
    r
}

/// `conversation`-Zweig in POST /v1/responses: ID gehört dem Nutzer?
/// Ok(provider_id) → der native Call darf laufen. Err(404) fremd/unbekannt (nie upstream),
/// Err(400) wenn die gewählte Route zu einem anderen Anbieter-Konto führt.
pub fn conversation_check(
    user_id: i64,
    conv_id: &str,
    routes: &[crate::core::Route],
) -> Result<i64, (u16, String)> {
    // 1) Kein natives OpenAI-Konto in den Routen → 400 (Operator-Regel, wie native_only_field).
    let has_direct = routes.iter().any(|r| crate::responses::is_native(r) && !crate::responses::is_azure(r));
    if !has_direct {
        return Err((400, "`conversation` geht nur bei Anbietern mit nativer Responses-Unterstützung (OpenAI direkt)".to_string()));
    }
    // 2) Besitz: fremd/unbekannt → 404 (nie upstream).
    let o = owner::owned_by(conv_id, user_id)
        .ok_or_else(|| (404u16, "conversation unbekannt (oder gehört nicht zu deinem Account)".to_string()))?;
    // 3) Gleiches Anbieter-Konto wie die Route → sonst 400.
    let pid = o.i64("provider_id");
    if routes.iter().any(|r| r.provider_id == pid) {
        Ok(pid)
    } else {
        Err((400, "conversation liegt bei einem anderen Anbieter-Konto als die gewählte Route – bitte Modell/Route desselben Kontos nutzen".to_string()))
    }
}

/// Hilfs-Wahrheit für `truthy` (Import-Treue, wird intern genutzt).
#[allow(dead_code)]
fn _t(v: &Value) -> bool {
    truthy(Some(v))
}

#[allow(dead_code)]
fn _p(v: &Value) -> String {
    pystr(v)
}
