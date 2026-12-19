//! OpenRouter-Batch einreichen (Python `_submit_openrouter`): ein Batch pro Route, Basismodell + gepinnter Anbieter,
//! Preise = `:batch`-Endpoint. Fehler (z. B. 402/404) → Items lokal abarbeiten (Normalpreis).
use serde_json::{Value, json};

use super::common::{batch_host, batch_no_fallback, effective_geo, now, route_geo_ok, route_of, upstream_body, upstream_err_text, with_headers};
use super::worker::kick;
use crate::db::{self, Row, RowExt};
use crate::proxy;
use crate::state::AppState;

/// `model@provider/…` → (Basismodell, Anbieter-Tag). Python `_or_split`.
fn or_split(upstream_model: &str) -> (String, String) {
    match upstream_model.split_once('@') {
        Some((mid, tag)) => (mid.to_string(), tag.to_string()),
        None => (upstream_model.to_string(), String::new()),
    }
}

/// Python `_submit_openrouter`.
pub async fn submit_openrouter(app: &AppState, b: &Row, rid: i64, items: &[Row]) {
    let bid = b.str("id").to_string();
    let Some(route) = route_of(rid) else { return };
    // Re-Check (M3): gespeicherte Route gegen die ANNAHME-Pflicht (Host+Geo) und gegen
    // die aktuelle Pflicht mit demselben Host pruefen; sonst errored statt eingereicht.
    {
        let bu = db::q1("SELECT * FROM users WHERE id=?", &[&b.i64("user_id")]);
        let bk = db::q1("SELECT * FROM api_keys WHERE id=?", &[&b.i64("key_id")]);
        let (eff_geo, eff_conflict) = effective_geo(bu.as_ref(), bk.as_ref(), &batch_host(b));
        let strict_mismatch = batch_no_fallback(b) && route.route_id != rid;
        if eff_conflict || strict_mismatch || !route_geo_ok(b, &route) || !crate::core::geo::satisfies(eff_geo, crate::core::geo::route_geo(&route).as_deref()) {
            let res = json!({"type": "api_error", "message": "kein Provider erfüllt die Datenresidenz"}).to_string();
            for it in items {
                db::ex("UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE id=?", &[&res, &now(), &it.i64("id")]);
            }
            return;
        }
    }
    let (mid, tag) = or_split(&route.upstream_model);
    let emb = b.str("endpoint") == "embeddings";
    let api = b.str("api").to_string();
    let endpoint = b.str("endpoint").to_string();
    let token = super::common::oid("subtok");
    let jid = db::ex(
        "INSERT INTO batch_jobs(batch_id, provider_id, kind, status, created_at, route_id, submit_token) VALUES(?,?,?,?,?,?,?)",
        &[&bid, &route.provider_id, &"openrouter", &"submitting", &now(), &route.route_id, &token],
    );
    db::ex("UPDATE batches SET submit_token=? WHERE id=? AND (submit_token IS NULL OR submit_token='')", &[&token, &bid]);
    let res: Result<String, String> = async {
        let mut reqs = Vec::with_capacity(items.len());
        for it in items {
            let Some((_, mut payload)) = upstream_body(&api, &endpoint, it, &route) else {
                return Err("Request nicht baubar".to_string());
            };
            if let Some(o) = payload.as_object_mut() {
                o.remove("provider"); // Pinning gilt nur auf Batch-Ebene
                o.insert("model".into(), json!(mid));
            }
            reqs.push(json!({"custom_id": it.str("custom_id"), "body": payload}));
        }
        // Reihenfolge ist Pflicht: endpoint, model, provider, completion_window VOR requests
        let mut body = serde_json::Map::new();
        body.insert("endpoint".into(), json!(if emb { "/v1/embeddings" } else { "/v1/chat/completions" }));
        body.insert("model".into(), json!(mid));
        if !emb {
            body.insert("provider".into(), json!({"only": [tag.split('/').next().unwrap_or("")], "allow_fallbacks": false}));
        }
        body.insert("completion_window".into(), json!("24h"));
        body.insert("requests".into(), Value::Array(reqs));
        let base = route.base_url.trim_end_matches('/').to_string();
        let mut hdr = proxy::upstream::route_headers(&route, None);
        hdr.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        hdr.push(("Content-Type".into(), "application/json".into()));
        let raw_body = crate::pyjson::dumps(&Value::Object(body));
        let r = with_headers(app.client.post(format!("{base}/batches")), &hdr)
            .timeout(std::time::Duration::from_secs(300))
            .body(raw_body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let st = r.status().as_u16();
        let raw = crate::proxy::util::err_body_bytes(r).await;
        if st >= 400 {
            return Err(format!("sicher:{st}: {}", upstream_err_text(&raw)));
        }
        serde_json::from_slice::<Value>(&raw)
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
            .ok_or_else(|| "Antwort ohne id".to_string())
    }
    .await;
    match res {
        Ok(up) => {
            // K3: Upstream-ID ZUERST persistieren, Items-UPDATE danach.
            let n = db::ex_count(
                "UPDATE batch_jobs SET upstream_id=?, status='submitted', checked_at=? WHERE id=? AND status='submitting'",
                &[&up, &now(), &jid],
            );
            if n == 0 {
                return;
            }
            for it in items {
                db::ex(
                    "UPDATE batch_items SET status='submitted', job_id=?, updated_at=? WHERE id=? AND status='pending' AND usage_id IS NULL",
                    &[&jid, &now(), &it.i64("id")],
                );
            }
        }
        Err(ex) => {
            // Nur sicher NICHT angenommene Einreichungen (HTTP-Fehlerantwort) fallen lokal.
            // Unklarer Ausgang (Netzfehler/Timeout): Job bleibt `submitting` – Wiederanlauf
            // entscheidet (finder/failed), nie blind lokal (Doppelzahlung, K3/E1).
            if let Some(code) = ex.strip_prefix("sicher:") {
                db::ex("UPDATE batch_jobs SET status='failed', error=? WHERE id=?", &[&code.chars().take(500).collect::<String>(), &jid]);
                if batch_no_fallback(b) {
                    // Strikt: kein lokaler Ausweg auf eine andere Route.
                    let res = json!({"type": "api_error", "message": "kein Fallback erlaubt (No-Fallback) und OpenRouter-Einreichung fehlgeschlagen"}).to_string();
                    for it in items {
                        db::ex("UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE id=? AND status='pending' AND usage_id IS NULL", &[&res, &now(), &it.i64("id")]);
                    }
                } else {
                    for it in items {
                        db::ex("UPDATE batch_items SET job_id=-1, updated_at=? WHERE id=? AND status='pending' AND usage_id IS NULL", &[&now(), &it.i64("id")]);
                    }
                }
                db::audit(
                    "batch_native_fallback",
                    json!({"batch": bid, "provider": route.pname, "error": code.chars().take(200).collect::<String>()}).to_string(),
                    None,
                );
                kick();
                return;
            }
            db::ex("UPDATE batch_jobs SET checked_at=? WHERE id=? AND status='submitting'", &[&now(), &jid]);
            db::audit(
                "batch_submit_unklar",
                json!({"batch": bid, "provider": route.pname, "error": ex.chars().take(200).collect::<String>()}).to_string(),
                None,
            );
        }
    }
}
