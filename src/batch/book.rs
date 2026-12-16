//! Ergebnisse buchen (Python `_book_item`) und Antworten umwandeln + kalkulieren (Python `_convert_and_cost`).
use serde_json::{Value, json};

use super::common::{native, oid, now, route_of};
use crate::core::Route;
use crate::core::cost::{cost_breakdown_r, floor_upstream, upstream_cost};
use crate::db::{self, Row, RowExt};
use crate::proxy::billing::{cost_cols, cost_details};
use crate::translate::resp::{an_to_oa_response, an_usage, cache_counts, oa_to_an_response, oa_usage};
use crate::translate::util::as_int;

fn round8(x: f64) -> f64 {
    (x * 1e8).round() / 1e8
}

fn truthy(v: &Value) -> bool {
    crate::proxy::util::truthy(Some(v))
}

/// Antwort in das Format des Batch-Auftrags bringen und Kosten (Batch-Preis, Upstream-Untergrenze) berechnen.
/// Rückgabe: (Antwort-Objekt, Kostenspalten, prompt_tokens, completion_tokens).
/// `req_body`: gespeicherter Item-Request (nur für Gebühren-Zählung bei Responses-Zeilen).
#[allow(clippy::too_many_arguments)]
pub fn convert_and_cost(
    b: &Row,
    route: &Route,
    data: &Value,
    kind: &str,
    slug: &str,
    batch: bool,
    ts: Option<f64>,
    req_body: &Value,
) -> (Value, Row, i64, i64) {
    let api = b.str("api");
    let gen_id = format!("{}{}", if api == "anthropic" { "msg_" } else { "gen-" }, &oid("x")[2..]);
    let usage = data.get("usage").cloned().unwrap_or(Value::Null);
    let (pt, ct, mut out) = if b.str("endpoint") == "embeddings" {
        let mut o = data.clone();
        o["model"] = json!(slug);
        (as_int(usage.get("prompt_tokens")), 0, o)
    } else if kind == "anthropic" {
        let (pt, ct) = an_usage(&usage);
        let o = if api == "anthropic" {
            let mut o = data.clone();
            o["id"] = json!(gen_id);
            o["model"] = json!(slug);
            o
        } else {
            an_to_oa_response(data, slug, &gen_id, None)
        };
        (pt, ct, o)
    } else {
        let (pt, ct) = oa_usage(&usage);
        let o = if api == "anthropic" {
            oa_to_an_response(data, slug, &gen_id, None)
        } else {
            let mut o = data.clone();
            o["id"] = json!(gen_id);
            o["model"] = json!(slug);
            o
        };
        (pt, ct, o)
    };
    let (rd, w5, w1) = cache_counts(data.get("usage"));
    // Service-Tier dieses Items (H3): angefragtes Tier aus dem Body, Antwort-Meldung gewinnt
    // (wie reply.rs) – ohne Meldung gilt das angefragte Tier (nie billiger rechnen).
    // Fuer native Batches gilt der Tier-Faktor NICHT (siehe effective_prices_r: batch=true
    // schaltet Tier-Faktoren ab) – nur lokal (batch=false, Normalpreis) greift er.
    let req_tier = if b.str("endpoint") == "embeddings" {
        None
    } else {
        crate::tiers::parse(req_body, if b.str("endpoint") == "responses" { "openai" } else { api })
    };
    let resp_tier = data
        .get("service_tier")
        .filter(|v| truthy(v))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| usage.get("speed").filter(|v| truthy(v)).and_then(Value::as_str).map(str::to_string));
    let served_tier = match req_tier.as_deref() {
        Some(t) if t != "standard" && t != "invalid" => crate::tiers::served(resp_tier.as_deref(), Some(t)),
        _ => "standard".to_string(),
    };
    let mut bk = cost_breakdown_r(route, pt, ct, rd, w5, w1, ts, batch && native(route), Some(&served_tier));
    // Gebuehren je Route-Familie (H3, wie reply.rs): Anthropic server_tool_use/iterations,
    // OpenAI-Responses-Zeilen aus dem Output. Batch-Rabatt gilt nur auf Token-Preise.
    let mut fees = crate::core::fees::Fees::default();
    if b.str("endpoint") == "responses" {
        fees = super::responses::row_fees(data, req_body);
        bk = crate::core::cost::apply_fees(bk, &fees);
    } else if route.ptype == "anthropic" {
        let geo_f = crate::core::fees::geo_us_factor_of(req_body).unwrap_or(1.0);
        fees = crate::proxy::billing::an_fees(route, Some(&usage), Some(req_body), ts, geo_f);
        bk = crate::core::cost::apply_fees(bk, &fees);
        bk = crate::core::cost::apply_geo_us(bk, geo_f);
    }
    let bk = floor_upstream(bk, upstream_cost(route, &usage));
    let mut cols = cost_cols(&bk);
    cols.insert("service_tier".into(), json!(served_tier));
    if b.str("endpoint") == "responses" || route.ptype == "anthropic" {
        cols.extend(fees.cols());
    }
    if api == "openai"
        && let Some(u) = out.get_mut("usage").and_then(Value::as_object_mut)
    {
        u.insert("cost".into(), json!(round8(bk.total)));
        if route.ptype == "openrouter" {
            // OpenRouters Einkaufspreis nicht durchreichen
            u.insert("cost_details".into(), cost_details(&bk));
            u.remove("is_byok");
        }
    }
    (out, cols, pt, ct)
}

/// Ein Item-Ergebnis aus dem Upstream buchen (Python `_book_item`). Rueckgabe: Generation-ID bei Erfolg.
/// Atomar (K3): Claim (offen -> succeeded, usage_id noch NULL) + usage-Zeile + Ergebnis
/// in EINER Transaktion. Der Claim-UPDATE gewinnt genau einmal; wer Rowcount 0 sieht,
/// bucht NICHT. Ein Absturz kann daher nie usage ohne Status (Doppelbuchung beim
/// Wieder-Pollen) oder Status ohne usage (Gratisleistung) hinterlassen.
#[allow(clippy::too_many_arguments)]
pub fn book_item(
    b: &Row,
    j: &Row,
    custom_id: &str,
    typ: &str,
    message: Option<&Value>,
    error: Option<&Value>,
    kind: &str,
) -> Option<String> {
    let it = db::q1(
        "SELECT * FROM batch_items WHERE batch_id=? AND custom_id=? AND job_id=?",
        &[&b.str("id"), &custom_id, &j.i64("id")],
    )?;
    let st = it.str("status");
    if !matches!(st, "submitted" | "running" | "expired" | "canceled") {
        return None;
    }
    if matches!(st, "expired" | "canceled") && typ != "succeeded" {
        return None;
    }
    // Schon gebucht (usage_id gesetzt, Status aber noch offen – Alt-Crash-Stand):
    // kein zweiter Claim, keine zweite Buchung; nur den Status nachziehen.
    if it.opt_i64("usage_id").is_some() {
        db::ex(
            "UPDATE batch_items SET status='succeeded', updated_at=? WHERE id=? AND usage_id IS NOT NULL AND status IN ('submitted','running','pending','expired','canceled')",
            &[&now(), &it.i64("id")],
        );
        return None;
    }
    let route = route_of(it.i64("route_id"));
    let msg = message.filter(|m| truthy(m));
    let (Some(route), Some(msg), "succeeded") = (route.as_ref(), msg, typ) else {
        let s = match typ {
            "canceled" => "canceled",
            "expired" => "expired",
            _ => "errored",
        };
        let err = error.filter(|e| truthy(e)).cloned().unwrap_or_else(|| json!({"type": "api_error", "message": "Fehler"}));
        let res: String = crate::pyjson::dumps(&err).chars().take(4000).collect();
        db::ex(
            "UPDATE batch_items SET status=?, result=?, updated_at=? WHERE id=? AND status IN ('submitted','running','expired','canceled')",
            &[&s, &res, &now(), &it.i64("id")],
        );
        return None;
    };
    let req_v: Value = serde_json::from_str(it.str("request")).unwrap_or(Value::Null);
    let (out, cols, pt, ct) = convert_and_cost(b, route, msg, kind, it.str("model"), true, j.opt_f64("created_at"), &req_v);
    let gid = out
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| oid("gen"));
    let mut kw = cols.clone();
    let fields: [(&str, Value); 14] = [
        ("gen_id", json!(gid)),
        ("user_id", json!(b.i64("user_id"))),
        ("key_id", json!(b.i64("key_id"))),
        ("model", json!(it.str("model"))),
        ("route_id", json!(route.route_id)),
        ("provider", json!(route.pname)),
        ("upstream_model", json!(route.upstream_model)),
        ("api_format", json!(format!("{}>{}:batch", b.str("api"), route.ptype))),
        ("stream", json!(0)),
        ("prompt_tokens", json!(pt)),
        ("completion_tokens", json!(ct)),
        ("status", json!(200)),
        ("batch_id", json!(b.str("id"))),
        ("app_name", json!("Batch")),
    ];
    for (k2, v) in fields {
        kw.insert(k2.into(), v);
    }
    let it_id = it.i64("id");
    let out_res = crate::pyjson::dumps(&out);
    let cost = cols.f64("cost");
    let ts_now = now();
    // Atomar (K3): Claim zuerst, dann usage + Ergebnis – alles in einer Transaktion.
    let booked: Result<Option<Row>, rusqlite::Error> = db::tx(|c| {
        let n = db::ex_count_on(
            c,
            "UPDATE batch_items SET status='succeeded', claimed_at=?, updated_at=? WHERE id=? AND usage_id IS NULL AND status IN ('submitted','running','pending','expired','canceled')",
            &[&ts_now, &ts_now, &it_id],
        )?;
        if n == 0 {
            return Ok(None);
        }
        let uid = super::booktx::record_usage_on(c, &mut kw)?;
        db::ex_count_on(
            c,
            "UPDATE batch_items SET result=?, cost=?, usage_id=? WHERE id=?",
            &[&out_res, &cost, &uid, &it_id],
        )?;
        Ok(Some(kw.clone()))
    });
    match booked {
        Ok(Some(kw2)) => {
            super::booktx::after_usage_on_tx(&kw2);
            Some(gid)
        }
        _ => None,
    }
}
