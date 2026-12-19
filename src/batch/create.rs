//! Batch anlegen (Python `_create`): Items validieren, Routen wählen, Budget gegen Limits prüfen, speichern.
use serde_json::Value;

use super::common::{MAX_ITEMS, batch_factor, check_item_host, pick_route_host, validate_item_pricing};
use crate::core::key::key_usage;
use crate::core::limits::est_request;
use crate::core::{Route, limit_state, month_usage};
use crate::db::{self, Row, RowExt};
use crate::proxy;

/// Eingereichtes Item nach Validierung: (custom_id, Modell-Slug, Route, Body ohne `stream`).
pub struct Item {
    pub cid: String,
    pub slug: String,
    pub route: Route,
    pub body: Value,
}

/// Python `str(x or "")` für custom_id.
fn cid_of(v: &Value) -> String {
    match v {
        Value::Null | Value::Bool(false) => String::new(),
        Value::String(s) => s.clone(),
        other => crate::translate::util::pystr(other),
    }
}

/// Items prüfen: custom_id eindeutig, `model` vorhanden, Freigabe, Route, Audio-Verbot, Upstream baubar.
pub fn validate(user: &Row, key: &Row, api: &str, items: &[(Value, Value)], endpoint: &str) -> Result<Vec<Item>, String> {
    validate_host(user, key, api, items, endpoint, "")
}

/// Wie `validate`, mit Geo-Host des Requests (Stufe 2).
pub fn validate_host(user: &Row, key: &Row, api: &str, items: &[(Value, Value)], endpoint: &str, host: &str) -> Result<Vec<Item>, String> {
    if items.is_empty() {
        return Err("Batch ist leer".into());
    }
    if items.len() > MAX_ITEMS {
        return Err(format!("Max. {MAX_ITEMS} Requests pro Batch"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut rows = Vec::with_capacity(items.len());
    for (cid_v, body_v) in items {
        let cid: String = cid_of(cid_v).chars().take(64).collect();
        if cid.is_empty() || !seen.insert(cid.clone()) {
            return Err(format!("custom_id fehlt oder doppelt: '{cid}'"));
        }
        let model_v = body_v.as_object().and_then(|o| o.get("model")).filter(|m| crate::proxy::util::truthy(Some(m)));
        let Some(model_v) = model_v else {
            return Err(format!("{cid}: Feld 'model' fehlt"));
        };
        let mut body = body_v.clone();
        if let Some(o) = body.as_object_mut() {
            o.remove("stream");
        }
        let slug_in = crate::translate::util::pystr(model_v);
        let model = check_item_host(user, key, &slug_in, host).map_err(|why| format!("{cid}: {why}"))?;
        let slug = model.str("slug").to_string();
        let Some(route) = pick_route_host(&model, endpoint, Some(&body), Some(user), Some(key), host) else {
            return Err(format!("{cid}: kein Provider für '{slug}'"));
        };
        if proxy::has_audio_input(&body) {
            return Err(format!("{cid}: Audio-Eingaben werden nicht unterstützt"));
        }
        if endpoint == "responses" {
            // Responses-Zeilen (ent-conv): eigene Form-/Tool-Prüfung, dann Payload wie Live bauen.
            if let Err(w) = super::responses::check_responses_body(&body) {
                return Err(format!("{cid}: {w}"));
            }
            if let Err(w) = super::responses::check_responses_ownership(user.i64("id"), &body) {
                return Err(format!("{cid}: {w}"));
            }
            if let Err(w) = super::responses::route_ok(&route, &body) {
                return Err(format!("{cid}: {w}"));
            }
            if super::responses::responses_upstream_body(&body, &route).is_err() {
                return Err(format!("{cid}: ungültiger Request (ValueError)"));
            }
            if let Err(w) = validate_item_pricing(api, endpoint, &body, &route) {
                return Err(format!("{cid}: {w}"));
            }
            rows.push(Item { cid, slug, route, body });
            continue;
        }
        // Gebuehren/Tier/Geo zuerst pruefen (klare 400-Meldung statt generischem ValueError)
        if let Err(w) = validate_item_pricing(api, endpoint, &body, &route) {
            return Err(format!("{cid}: {w}"));
        }
        // Request jetzt schon so bauen, wie er upstream geht – kaputte Items fallen hier mit 400 raus
        let built = proxy::build_upstream(api, &body, &route, endpoint, None);
        let messages_ok = endpoint == "embeddings" || body.get("messages").is_some_and(Value::is_array);
        if built.is_err() || !messages_ok {
            return Err(format!("{cid}: ungültiger Request (ValueError)"));
        }
        rows.push(Item { cid, slug, route, body });
    }
    budget(user, key, &rows)?;
    Ok(rows)
}

/// Budget: Obergrenze aller Items gegen den Rest von Account- und Key-Limit (kein Aufschlag).
fn budget(user: &Row, key: &Row, rows: &[Item]) -> Result<(), String> {
    let (mut est_cost, mut est_tok) = (0.0f64, 0.0f64);
    for it in rows {
        let (c1, t1) = est_request(&it.body, Some(&it.route));
        est_cost += c1 * batch_factor(&it.route);
        est_tok += t1 as f64;
    }
    let (ok, why) = limit_state(user);
    if !ok {
        return Err(why);
    }
    if user.str("role") != "admin" {
        let mu = month_usage(user.i64("id"), None);
        let cl = user.f64("monthly_cost_limit");
        if cl != 0.0 && mu.f64("cost") + est_cost > cl {
            return Err(format!(
                "Batch würde dein Kosten-Limit überschreiten (geschätzt bis {est_cost:.2} $, max_tokens senken hilft)"
            ));
        }
        let tl = user.f64("monthly_token_limit");
        if tl != 0.0 && mu.f64("tokens") + est_tok > tl {
            return Err("Batch würde dein Token-Limit überschreiten".into());
        }
    }
    if key.f64("limit_cost") != 0.0 || key.f64("limit_tokens") != 0.0 {
        let ku = key_usage(key);
        let kc = key.f64("limit_cost");
        if kc != 0.0 && ku.f64("cost") + est_cost > kc {
            return Err(format!(
                "Batch würde das Limit dieses Keys überschreiten (geschätzt bis {est_cost:.2} $)"
            ));
        }
        let kt = key.f64("limit_tokens");
        if kt != 0.0 && ku.f64("tokens") + est_tok > kt {
            return Err("Batch würde das Token-Limit dieses Keys überschreiten".into());
        }
    }
    Ok(())
}

/// Batch-Zeile anlegen (Python `_create` ab Insert). Gibt die neue Batch-ID zurück.
pub fn insert(user: &Row, key: &Row, api: &str, rows: &[Item], endpoint: &str, input_file_id: Option<&str>, metadata: &Value) -> String {
    insert_host(user, key, api, rows, endpoint, input_file_id, metadata, "")
}

/// Wie `insert`, mit Host des Requests (Stufe 2): Host + wirksame Geo-Pflicht werden
/// je Batch festgehalten – der Worker prueft spaeter gegen genau diese Werte (M3).
#[allow(clippy::too_many_arguments)]
pub fn insert_host(user: &Row, key: &Row, api: &str, rows: &[Item], endpoint: &str, input_file_id: Option<&str>, metadata: &Value, host: &str) -> String {
    let prefix = if api == "anthropic" { "msgbatch_" } else { "batch_" };
    let hex = uuid::Uuid::new_v4().simple().to_string();
    let bid = format!("{prefix}{}", &hex[..24]);
    let now = super::common::now();
    let status = if api == "openai" { "validating" } else { "in_progress" };
    let empty = Value::Object(Default::default());
    let meta = crate::pyjson::dumps(if metadata.is_null() { &empty } else { metadata });
    let meta: String = meta.chars().take(4000).collect();
    let (eff_geo, eff_conflict) = super::common::effective_geo(Some(user), Some(key), host);
    let geo_saved = if eff_conflict { "conflict" } else { eff_geo.unwrap_or("") };
    // Strikter No-Fallback je Batch festhalten (Key/Nutzer; Header setzt ihn der Aufrufer über die
    // serverseitig gestempelten Felder – hier nur DB-Wahrheit).
    let strict_fb = key.opt_i64("no_fallback").unwrap_or(0) != 0 || user.opt_i64("no_fallback").unwrap_or(0) != 0;
    db::ex(
        "INSERT INTO batches(id, user_id, key_id, api, endpoint, status, input_file_id, metadata, total, created_at, expires_at, lr_host, lr_geo, lr_no_fallback) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            &bid,
            &user.i64("id"),
            &key.i64("id"),
            &api,
            &endpoint,
            &status,
            &input_file_id,
            &meta,
            &(rows.len() as i64),
            &now,
            &(now + super::common::WINDOW),
            &host,
            &geo_saved,
            &(strict_fb as i64),
        ],
    );
    for it in rows {
        let req = crate::pyjson::dumps(&it.body);
        db::ex(
            "INSERT INTO batch_items(batch_id, custom_id, model, route_id, request, status, updated_at) VALUES(?,?,?,?,?,?,?)",
            &[&bid, &it.cid, &it.slug, &it.route.route_id, &req, &"pending", &now],
        );
    }
    db::audit("batch_create", serde_json::json!({"id": bid, "n": rows.len()}).to_string(), Some(user.i64("id")));
    bid
}
