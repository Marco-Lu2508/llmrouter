//! Deterministischer Routing-, Kosten- & Policy-Simulator (`POST /v1/simulate`).
//!
//! Führt die echte Kandidaten-, Geo-Duties-, ZDR-, Modell- und SLA-Prüfung ohne
//! Upstream-Call aus und zeigt Schritt für Schritt, welche Route gewinnt oder rausfliegt.

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::autorouter::glob_match;
use crate::core::gate::Use;
use crate::core::models;
use crate::db::{self, RowExt};
use crate::proxy::handle::authenticate_use;
use crate::proxy::prepare::{effective_with_host_duties, geo_filter_duties, geo_wish_of, request_host_of};
use crate::proxy::util::Rq;

use super::cel;

/// POST /v1/simulate
pub async fn simulate_handler(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let rq = Rq::from_parts(&parts);
    let (key, user) = match authenticate_use(&rq, "openai", Use::Manage, false) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let bytes = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": {"message": "Body zu groß"}}))).into_response(),
    };
    let v: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Ungültiges JSON"}}))).into_response(),
    };

    let model_in = v.get("model").and_then(Value::as_str).unwrap_or("").trim();
    if model_in.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "Feld 'model' fehlt"}}))).into_response();
    }
    let Some((mrow, _)) = models::resolve_model(model_in) else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": {"message": format!("Modell '{model_in}' nicht gefunden")}}))).into_response();
    };
    let slug = mrow.str("slug").to_string();
    let mut trace = Vec::new();

    if let Err(d) = models::model_rule(Some(&user), &slug) {
        trace.push(json!({"step": "model_rule", "ok": false, "reason": d.message}));
        return (StatusCode::OK, Json(json!({"model": slug, "allowed": false, "trace": trace}))).into_response();
    }
    trace.push(json!({"step": "model_rule", "ok": true}));

    if let Some(km) = super::ephemeral::key_models_of(&key)
        && !km.iter().any(|p| glob_match(p, &slug))
    {
        trace.push(json!({"step": "key_allowed_models", "ok": false, "reason": "Key darf dieses Modell nicht nutzen"}));
        return (StatusCode::OK, Json(json!({"model": slug, "allowed": false, "trace": trace}))).into_response();
    }
    trace.push(json!({"step": "key_allowed_models", "ok": true}));
    if !super::access_groups::key_allows_model(&key, &slug) {
        trace.push(json!({"step": "access_group", "ok": false, "reason": "Modell durch zugewiesene Access Group gesperrt"}));
        return (StatusCode::OK, Json(json!({"model": slug, "allowed": false, "trace": trace}))).into_response();
    }
    trace.push(json!({"step": "access_group", "ok": true}));

    let host = request_host_of(&parts.headers);
    let wish_hdr = geo_wish_of(&parts.headers);
    let wish_body = v.get("geo").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::trim);
    // Body- und Header-Wunsch gelten beide (wie im echten Pfad): kombinieren statt überschreiben.
    let combined: Option<String> = match (wish_body, wish_hdr.as_deref()) {
        (Some(b), Some(h)) => Some(format!("{b},{h}")),
        (Some(b), None) => Some(b.to_string()),
        (None, Some(h)) => Some(h.to_string()),
        (None, None) => None,
    };
    let duties = effective_with_host_duties(Some(&user), Some(&key), combined.as_deref(), &host);
    trace.push(json!({"step": "geo_duties", "ok": !duties.unknown && !duties.conflict, "canon": duties.policy(), "unknown": duties.unknown, "conflict": duties.conflict}));
    if duties.unknown || duties.conflict {
        return (StatusCode::OK, Json(json!({"model": slug, "allowed": false, "trace": trace}))).into_response();
    }

    let raw_routes = crate::core::routing::routes_for(mrow.i64("id"), None, Some(&user));
    let raw_count = raw_routes.len();
    let (routes, why) = geo_filter_duties(raw_routes, &duties, None);
    trace.push(json!({"step": "geo_filter", "ok": !routes.is_empty(), "before": raw_count, "after": routes.len(), "reason": why}));

    let sla = match super::sla::parse(&parts.headers) {
        Ok(s) => s,
        Err(msg) => {
            trace.push(json!({"step": "sla", "ok": false, "reason": msg}));
            return (StatusCode::BAD_REQUEST, Json(json!({"model": slug, "allowed": false, "trace": trace}))).into_response();
        }
    };

    // Aktive CEL-Routing-Regeln auswerten (nur lesend).
    let prompt_chars = v.get("messages").map(|m| m.to_string().len() as f64).unwrap_or(0.0);
    let in_tok = v.get("input_tokens").and_then(Value::as_f64).filter(|x| x.is_finite() && *x >= 0.0).unwrap_or((prompt_chars / 4.0).max(1.0)).min(100_000_000.0);
    let out_tok = v.get("output_tokens").and_then(Value::as_f64).filter(|x| x.is_finite() && *x >= 0.0).unwrap_or(256.0).min(100_000_000.0);
    let est_cost = routes.iter().map(|r| (in_tok * r.price_in + out_tok * r.price_out) / 1_000_000.0).fold(0.0, f64::max);
    let geo = duties.policy();
    let ctx = cel::RequestVars {
        model: &slug,
        user_id: user.i64("id"),
        key_id: key.i64("id"),
        est_cost,
        role: user.str("role"),
        geo: &geo,
        tag: v.get("tag").and_then(Value::as_str).unwrap_or(""),
        prompt_chars: prompt_chars as usize,
    }
    .ctx();
    // Gleiche Semantik wie `check_cel_rules`: block/deny sperren (auch bei Fehlern), allow beendet die Kette.
    let mut cel_blocked = false;
    let mut cel_hits = Vec::new();
    for rule in db::q("SELECT id, name, expr, action, action_value FROM cel_rules WHERE enabled=1 ORDER BY priority ASC, id ASC", &[]) {
        match cel::eval_bool(rule.str("expr"), &ctx) {
            Ok(true) => {
                cel_hits.push(json!({"id": rule.i64("id"), "name": rule.str("name"), "action": rule.str("action"), "value": rule.str("action_value")}));
                match rule.str("action") {
                    "block" | "deny" => {
                        cel_blocked = true;
                        break;
                    }
                    "allow" => break,
                    _ => {}
                }
            }
            Ok(false) => {}
            Err(e) => {
                cel_hits.push(json!({"id": rule.i64("id"), "name": rule.str("name"), "action": rule.str("action"), "error": e}));
                if matches!(rule.str("action"), "block" | "deny") {
                    cel_blocked = true;
                    break;
                }
            }
        }
    }
    trace.push(json!({"step": "cel_rules", "ok": !cel_blocked, "matches": cel_hits}));

    // Interne Details (Routen-ID, Anbieter, Region, Preise) nur für Admins bzw. wenn Kosten-Datenschutz aus ist.
    let is_admin_key = super::admin_auth::is_admin_key(&key, &user);
    let hide = crate::core::features::hide_user_costs() && !is_admin_key;
    let candidates: Vec<Value> = routes
        .iter()
        .map(|r| {
            let pin = r.price_in;
            let pout = r.price_out;
            let est = (in_tok * pin + out_tok * pout) / 1_000_000.0;
            if hide {
                // Auch keine geschätzten Kosten: Bei 1 Mio. Tokens stünde dort genau der Preis.
                json!({})
            } else {
                json!({
                    "route_id": r.route_id,
                    "provider": r.pname,
                    "region": r.pregion.as_deref().unwrap_or(""),
                    "price_in": pin,
                    "price_out": pout,
                    "est_cost_usd": est,
                    "within_max_cost": sla.max_cost.is_none_or(|m| est <= m),
                })
            }
        })
        .collect();

    // SLA-Kostenlimit zählt zum Erlaubt-Sein: keine Route innerhalb von `sla.max_cost` = nicht erlaubt.
    let within_sla = sla.max_cost.is_none_or(|m| routes.iter().any(|r| (in_tok * r.price_in + out_tok * r.price_out) / 1_000_000.0 <= m));
    let allowed = !candidates.is_empty() && !cel_blocked && within_sla;
    (
        StatusCode::OK,
        Json(json!({
            "model": slug,
            "allowed": allowed,
            "dry_run": true,
            "estimated_tokens": {"input": in_tok, "output": out_tok},
            "candidates": candidates,
            "trace": trace,
        })),
    )
        .into_response()
}
