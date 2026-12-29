//! /v1/rerank: Dokumente nach Relevanz sortieren.
use axum::body::Body;
use axum::extract::{Request, State};
use bytes::Bytes;
use axum::response::Response;
use serde_json::{Value, json};

use super::bill::{Book, book, charge, gen_id};
use super::estimate::est_rerank;
use super::images::iv;
use super::send::{mk, or_body, run};
use super::*;
use crate::media_direct as md;

const RERANK_FIELDS: &[&str] = &["query", "documents", "top_n", "return_documents", "max_chunks_per_doc", "rank_fields", "user"];

pub async fn rerank_h(State(st): State<AppState>, req: Request) -> Response {
    let (rq, body) = split(req);
    match authed(&rq) {
        Ok(a) => rerank_body(&st, &rq, a, body).await,
        Err(e) => e,
    }
}

pub async fn rerank(st: AppState, rq: Rq, auth: Auth, body: Bytes) -> Response {
    rerank_body(&st, &rq, auth, Body::from(body)).await
}

pub async fn rerank_body(st: &AppState, rq: &Rq, (key, user): Auth, body: Body) -> Response {
    let app = app_of(&rq.headers);
    let body = match read_json(&rq.headers, body).await {
        Ok(b) => b,
        Err(e) => return e,
    };
    let ndocs = match bget(&body, "documents") {
        Value::Array(a) => a.len(),
        _ => 0,
    };
    if !truthy(bget(&body, "query")) || ndocs == 0 {
        return err(400, "Felder 'query' und 'documents' (Liste) nötig");
    }
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let mut probe = serde_json::json!({"input": body.get("query").cloned().unwrap_or(Value::Null), "prompt": body.get("documents").cloned().unwrap_or(Value::Null), "_lr_host": host});
    if let Some(w) = &wish {
        probe["_lr_geo_wish"] = serde_json::json!(w);
    }
    let (checked, ge) = crate::proxy::hooks::check_input(st, &user, &key, probe, "openai", "rerank").await;
    if let Some(ge) = ge {
        return err_code(u16::try_from(ge.status).unwrap_or(400), &ge.message, ge.kind.as_deref().unwrap_or("invalid_request_error"));
    }
    let mut body = body;
    if let Some(o) = body.as_object_mut() {
        if let Some(q) = checked.get("input") {
            o.insert("query".into(), q.clone());
        }
        if let Some(d) = checked.get("prompt") {
            o.insert("documents".into(), d.clone());
        }
    }
    let (model, routes) = match model_routes_host_wish(&key, &user, bget(&body, "model"), "rerank", Some(&host), wish.as_deref()) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let mslug = model.str("slug").to_string();
    let rs = order(routes, &|r| est_rerank(r, &body), bget(&body, "provider"));
    if rs.is_empty() {
        return err(400, "Kein Provider passt zu deinen provider-Vorgaben");
    }
    let est_max = rs.iter().map(|r| est_rerank(r, &body)).fold(0.0f64, f64::max);
    if let Err(e) = super::policies(&rq.headers, &user, &key, &body, &mslug, est_max) {
        return e;
    }
    let (ok, why, _guard) = reserve(&user, &key, est_max);
    if !ok {
        return err_code(429, &crate::brand::msg(&why), "limit_exceeded");
    }
    let make = |rt: &Row| mk(rt, "rerank", &body, None, || ("/rerank".to_string(), or_body(rt, &body, RERANK_FIELDS)));
    let (route, r, lat) = match run(&st.client, &user, &key, &mslug, &rs, "rerank", &make).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut data = match r.json() {
        Some(d) if d.is_object() => d,
        _ => return err(502, "Provider lieferte kein JSON"),
    };
    if md::api_of(&route) == "deepinfra" {
        data = json!({"results": md::parse_rerank(&data, &body), "id": bget(&data, "request_id").clone(),
                      "usage": {"total_tokens": iv(bget(&data, "input_tokens")), "cost": md::cost_of(&data)}});
    }
    let usage = data.get("usage").filter(|u| u.is_object()).cloned().unwrap_or_else(|| json!({}));
    let (amount, up, exact) = charge(&route, Some(&usage), est_rerank(&route, &body));
    let genid = gen_id("gen-rerank-");
    let mut b = Book::new(&user, Some(&key), &mslug, &route, "rerank", genid.clone());
    b.units = ndocs as f64;
    b.amount = amount;
    b.upstream = up;
    b.latency = lat;
    b.detail = json!({"documents": ndocs, "top_n": bget(&body, "top_n").clone()});
    b.upstream_gen = r.header("x-generation-id").filter(|s| !s.is_empty()).or_else(|| Some(bget(&data, "id")).filter(|v| truthy(v)).map(md::py::py_str));
    b.exact = exact;
    b.app_name = app;
    b.prompt_tokens = iv(bget(&usage, "total_tokens"));
    book(b);
    let results = if truthy(bget(&data, "results")) { data["results"].clone() } else { json!([]) };
    json_resp(
        200,
        &json!({"id": genid, "model": mslug, "provider": label_of(&route), "results": results,
                "usage": {"total_tokens": iv(bget(&usage, "total_tokens")), "cost": amount}}),
    )
}
