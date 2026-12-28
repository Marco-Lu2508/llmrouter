//! HTTP-Routen der Batch-API: OpenAI `/v1/batches` und Anthropic `/v1/messages/batches` (Python `oa_*`/`an_*`).
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::header;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use super::common::{auth, err_resp, ok_json, read_json};
use super::objs::{an_obj, oa_obj, request_cancel};
use crate::db::{self, Row, RowExt};
use crate::proxy::util::Rq;
use crate::ui::req::ReqInfo;

#[derive(Deserialize, Default)]
pub struct ListQ {
    pub limit: Option<i64>,
    pub after: Option<String>,
}

/// Python `_base`: öffentliche Basis-URL für results_url.
fn base(req: &ReqInfo) -> String {
    crate::ui::session::public_base(req)
}

/// Batch-Zeile für den Nutzer laden (ID + Nutzer + API).
fn own(bid: &str, uid: i64, api: &str) -> Option<Row> {
    db::q1("SELECT * FROM batches WHERE id=? AND user_id=? AND api=?", &[&bid, &uid, &api])
}

/// Python `_finished`: Status ist End-Zustand.
pub fn finished(st: &str) -> bool {
    matches!(st, "completed" | "failed" | "cancelled" | "expired")
}

// ---------------------------------------------------------------- OpenAI

/// POST /v1/batches – Datei (JSONL) aus `input_file_id` einlesen, Zeilen validieren, Batch anlegen.
pub async fn oa_create(State(st): State<crate::state::AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match auth(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e,
    };
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&key) {
        return err_resp("openai", 403, "Ephemeral Keys dürfen keine 24h-Batches einreichen");
    }
    let body_v = match read_json(&parts.headers, body, "openai").await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let ep_name = body_v.get("endpoint").and_then(Value::as_str).unwrap_or("");
    let ep = match ep_name {
        "/v1/chat/completions" => "chat",
        "/v1/embeddings" => "embeddings",
        "/v1/responses" => "responses",
        _ => return err_resp("openai", 400, "endpoint muss /v1/chat/completions, /v1/embeddings oder /v1/responses sein"),
    };
    let window = body_v.get("completion_window").map(crate::translate::util::pystr).unwrap_or_else(|| "24h".into());
    if window != "24h" {
        return err_resp("openai", 400, "completion_window muss 24h sein");
    }
    let fid = body_v.get("input_file_id").map(crate::translate::util::pystr).unwrap_or_default();
    let Some(f) = db::q1("SELECT content FROM files WHERE id=? AND user_id=?", &[&fid, &user.i64("id")]) else {
        return err_resp("openai", 404, "input_file_id nicht gefunden");
    };
    let raw = match f.get("content") {
        Some(Value::String(b64)) => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.decode(b64).unwrap_or_default()
        }
        _ => Vec::new(),
    };
    let text = String::from_utf8_lossy(&raw).into_owned();
    let mut items: Vec<(Value, Value)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if items.len() >= super::common::MAX_ITEMS {
            return err_resp("openai", 400, &format!("Max. {} Requests pro Batch", super::common::MAX_ITEMS));
        }
        let o: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return err_resp("openai", 400, &format!("Zeile {}: kein gültiges JSON", i + 1)),
        };
        if !o.is_object() {
            return err_resp("openai", 400, &format!("Zeile {}: muss ein JSON-Objekt sein", i + 1));
        }
        let url = o.get("url").map(crate::translate::util::pystr).unwrap_or_default().replace("/api", "");
        let url_ep = match url.as_str() {
            "/v1/chat/completions" => "chat",
            "/v1/embeddings" => "embeddings",
            "/v1/responses" => "responses",
            _ => "",
        };
        if url_ep != ep {
            return err_resp("openai", 400, &format!("Zeile {}: url muss {ep_name} sein", i + 1));
        }
        items.push((o.get("custom_id").cloned().unwrap_or(Value::Null), o.get("body").cloned().unwrap_or(Value::Null)));
    }
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let mut rows = match super::create::validate_host_wish(&user, &key, "openai", &items, ep, &host, wish.as_deref()) {
        Ok(r) => r,
        Err(why) => return err_resp("openai", 400, &why),
    };
    // Nach Item-Parsing einmal pro eindeutigem kanonischem Modell-Slug gegen alle v3-Policies prüfen;
    // loop_breaker nur 1× pro Batch zählen, echte geschätzte Kosten & Item-prompt_chars übergeben!
    let (est_by_model, chars_by_model) = super::create::estimate_by_model(&rows);
    let mut seen_models: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut first_model = true;
    for r in &rows {
        let mslug = r.slug.as_str();
        if seen_models.insert(mslug.to_string()) {
            let est_c = est_by_model.get(mslug).copied().unwrap_or(0.0);
            let pchars = chars_by_model.get(mslug).copied().unwrap_or(0);
            if let Err((sc, msg)) = crate::ext::v3::enforce_request_policies_opts(
                &user, &key, &rq.headers, &body_v, mslug, est_c, first_model, Some(pchars),
            ) {
                return err_resp("openai", sc, &msg);
            }
            first_model = false;
        }
    }
    if let Err(why) = super::create::check_guardrails_geo(&st, &user, &key, "openai", ep, &mut rows, &host, wish.as_deref()).await {
        return err_resp("openai", 400, &why);
    }
    let meta = body_v.get("metadata").cloned().unwrap_or(Value::Null);
    let bid = match super::create::try_insert_host_wish(&user, &key, "openai", &rows, ep, Some(&fid), &meta, &host, wish.as_deref()) {
        Ok(b) => b,
        Err(why) => return err_resp("openai", 400, &why),
    };
    super::worker::kick();
    match db::q1("SELECT * FROM batches WHERE id=?", &[&bid]) {
        Some(b) => ok_json(oa_obj(&b)),
        None => err_resp("openai", 500, "Batch konnte nicht gelesen werden"),
    }
}

/// GET /v1/batches – Liste (Cursor `after` über created_at).
pub async fn oa_list(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e,
    };
    let q: Query<ListQ> = Query::try_from_uri(&parts.uri).unwrap_or_default();
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let uid = user.i64("id");
    let rows = match q.after.as_deref().filter(|s| !s.is_empty()) {
        Some(after) => match db::q1("SELECT created_at FROM batches WHERE id=? AND user_id=?", &[&after, &uid]) {
            Some(r) => db::q(
                "SELECT * FROM batches WHERE user_id=? AND api='openai' AND created_at<? ORDER BY created_at DESC LIMIT ?",
                &[&uid, &r.f64("created_at"), &(limit + 1)],
            ),
            None => db::q(
                "SELECT * FROM batches WHERE user_id=? AND api='openai' ORDER BY created_at DESC LIMIT ?",
                &[&uid, &(limit + 1)],
            ),
        },
        None => db::q(
            "SELECT * FROM batches WHERE user_id=? AND api='openai' ORDER BY created_at DESC LIMIT ?",
            &[&uid, &(limit + 1)],
        ),
    };
    let has_more = rows.len() as i64 > limit;
    let data: Vec<Value> = rows.iter().take(limit as usize).map(oa_obj).collect();
    let first = data.first().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    let last = data.last().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    ok_json(json!({"object": "list", "data": data, "first_id": first, "last_id": last, "has_more": has_more}))
}

/// GET /v1/batches/{bid}
pub async fn oa_get(Path(bid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e,
    };
    match own(&bid, user.i64("id"), "openai") {
        Some(b) => ok_json(oa_obj(&b)),
        None => err_resp("openai", 404, "Batch nicht gefunden"),
    }
}

/// POST /v1/batches/{bid}/cancel
pub async fn oa_cancel(Path(bid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq, "openai") {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(b) = own(&bid, user.i64("id"), "openai") else {
        return err_resp("openai", 404, "Batch nicht gefunden");
    };
    request_cancel(&b);
    match db::q1("SELECT * FROM batches WHERE id=?", &[&bid]) {
        Some(nb) => ok_json(oa_obj(&nb)),
        None => err_resp("openai", 404, "Batch nicht gefunden"),
    }
}

// ---------------------------------------------------------------- Anthropic

/// POST /v1/messages/batches – `requests`-Liste; Items nutzen `params` als Body.
pub async fn an_create(State(st): State<crate::state::AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match auth(&rq, "anthropic") {
        Ok(a) => a,
        Err(e) => return e,
    };
    if crate::ext::v3::ephemeral::is_ephemeral_key_row(&key) {
        return err_resp("anthropic", 403, "Ephemeral Keys dürfen keine 24h-Batches einreichen");
    }
    let b = match read_json(&parts.headers, body, "anthropic").await {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(reqs) = b.get("requests").and_then(Value::as_array) else {
        return err_resp("anthropic", 400, "Feld 'requests' fehlt");
    };
    if reqs.len() > super::common::MAX_ITEMS {
        return err_resp("anthropic", 400, &format!("Max. {} Requests pro Batch", super::common::MAX_ITEMS));
    }
    let items: Vec<(Value, Value)> = reqs
        .iter()
        .filter(|r| r.is_object())
        .map(|r| (r.get("custom_id").cloned().unwrap_or(Value::Null), r.get("params").cloned().unwrap_or(Value::Null)))
        .collect();
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let mut rows = match super::create::validate_host_wish(&user, &key, "anthropic", &items, "chat", &host, wish.as_deref()) {
        Ok(r) => r,
        Err(why) => return err_resp("anthropic", 400, &why),
    };
    // Nach Item-Parsing einmal pro eindeutigem kanonischem Modell-Slug gegen alle v3-Policies prüfen;
    // loop_breaker nur 1× pro Batch zählen, echte geschätzte Kosten & Item-prompt_chars übergeben!
    let (est_by_model, chars_by_model) = super::create::estimate_by_model(&rows);
    let mut seen_models: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut first_model = true;
    for r in &rows {
        let mslug = r.slug.as_str();
        if seen_models.insert(mslug.to_string()) {
            let est_c = est_by_model.get(mslug).copied().unwrap_or(0.0);
            let pchars = chars_by_model.get(mslug).copied().unwrap_or(0);
            if let Err((sc, msg)) = crate::ext::v3::enforce_request_policies_opts(
                &user, &key, &rq.headers, &b, mslug, est_c, first_model, Some(pchars),
            ) {
                return err_resp("anthropic", sc, &msg);
            }
            first_model = false;
        }
    }
    if let Err(why) = super::create::check_guardrails_geo(&st, &user, &key, "anthropic", "chat", &mut rows, &host, wish.as_deref()).await {
        return err_resp("anthropic", 400, &why);
    }
    let bid = match super::create::try_insert_host_wish(&user, &key, "anthropic", &rows, "chat", None, &Value::Null, &host, wish.as_deref()) {
        Ok(b) => b,
        Err(why) => return err_resp("anthropic", 400, &why),
    };
    super::worker::kick();
    match db::q1("SELECT * FROM batches WHERE id=?", &[&bid]) {
        Some(nb) => ok_json(an_obj(&nb, &base(&ReqInfo::from_parts(&parts)))),
        None => err_resp("anthropic", 500, "Batch konnte nicht gelesen werden"),
    }
}

/// GET /v1/messages/batches – letzte 20 (limit ≤ 100), has_more immer false.
pub async fn an_list(req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq, "anthropic") {
        Ok(a) => a,
        Err(e) => return e,
    };
    let q: Query<ListQ> = Query::try_from_uri(&parts.uri).unwrap_or_default();
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let rows = db::q("SELECT * FROM batches WHERE user_id=? AND api='anthropic' ORDER BY created_at DESC LIMIT ?", &[&user.i64("id"), &limit]);
    let b = base(&ReqInfo::from_parts(&parts));
    let data: Vec<Value> = rows.iter().map(|r| an_obj(r, &b)).collect();
    let first = data.first().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    let last = data.last().and_then(|d| d.get("id").cloned()).unwrap_or(Value::Null);
    ok_json(json!({"data": data, "has_more": false, "first_id": first, "last_id": last}))
}

/// GET /v1/messages/batches/{bid}
pub async fn an_get(Path(bid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq, "anthropic") {
        Ok(a) => a,
        Err(e) => return e,
    };
    match own(&bid, user.i64("id"), "anthropic") {
        Some(b) => ok_json(an_obj(&b, &base(&ReqInfo::from_parts(&parts)))),
        None => err_resp("anthropic", 404, "Batch nicht gefunden"),
    }
}

/// GET /v1/messages/batches/{bid}/results – JSONL, erst wenn Batch fertig ist.
pub async fn an_results(Path(bid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq, "anthropic") {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(b) = own(&bid, user.i64("id"), "anthropic") else {
        return err_resp("anthropic", 404, "Batch nicht gefunden");
    };
    if !finished(b.str("status")) {
        return err_resp("anthropic", 400, "Batch ist noch nicht fertig");
    }
    let mut lines: Vec<String> = Vec::new();
    for it in db::q("SELECT custom_id, status, result FROM batch_items WHERE batch_id=? ORDER BY id", &[&bid]) {
        let res: Option<Value> = it.opt_str("result").filter(|s| !s.is_empty()).and_then(|s| serde_json::from_str(s).ok());
        let st = it.str("status");
        let result = match st {
            "succeeded" => json!({"type": "succeeded", "message": res}),
            "canceled" | "expired" => json!({"type": st}),
            _ => json!({"type": "errored", "error": {"type": "error",
                "error": res.unwrap_or_else(|| json!({"type": "api_error", "message": "Fehler"}))}}),
        };
        lines.push(crate::pyjson::dumps(&json!({"custom_id": it.str("custom_id"), "result": result})));
    }
    let body = lines.join("\n") + "\n";
    Response::builder()
        .header(header::CONTENT_TYPE, "application/x-jsonl")
        .body(Body::from(body))
        .unwrap_or_else(|_| err_resp("anthropic", 500, "Antwort fehlgeschlagen"))
}

/// POST /v1/messages/batches/{bid}/cancel
pub async fn an_cancel(Path(bid): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (_key, user) = match auth(&rq, "anthropic") {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(b) = own(&bid, user.i64("id"), "anthropic") else {
        return err_resp("anthropic", 404, "Batch nicht gefunden");
    };
    request_cancel(&b);
    match db::q1("SELECT * FROM batches WHERE id=?", &[&bid]) {
        Some(nb) => ok_json(an_obj(&nb, &base(&ReqInfo::from_parts(&parts)))),
        None => err_resp("anthropic", 404, "Batch nicht gefunden"),
    }
}
