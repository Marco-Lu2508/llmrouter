//! OpenRouter-Batch pollen (Python `_poll_openrouter`, `_or_floor`): Ergebnisse buchen, Untergrenze nachziehen.
use serde_json::Value;

use super::book::book_item;
use super::common::{now, route_of};
use crate::core::cost::upstream_cost;
use crate::db::{self, Row, RowExt};
use crate::proxy;
use crate::state::AppState;

/// Python `_poll_openrouter`. Sichtbarkeits-Schonfrist: 404 innerhalb OR_NOT_VISIBLE ist „noch nicht da“.
pub async fn poll_openrouter(app: &AppState, b: &Row, j: &Row) {
    let it0 = db::q1("SELECT route_id FROM batch_items WHERE job_id=? LIMIT 1", &[&j.i64("id")]);
    let route = it0.and_then(|r| route_of(r.i64("route_id")));
    let upstream = j.str("upstream_id").to_string();
    let Some(route) = route else { return };
    if upstream.is_empty() {
        return;
    }
    let base = route.base_url.trim_end_matches('/').to_string();
    let hdr = crate::proxy::credentials::fixed_headers(&route, None).await;
    db::ex("UPDATE batch_jobs SET checked_at=? WHERE id=?", &[&now(), &j.i64("id")]);
    let Ok(r) = super::common::with_headers(app.client.get(format!("{base}/batches/{upstream}")), &hdr)
        .timeout(std::time::Duration::from_secs(120))
        .send()
        .await
    else {
        return;
    };
    let code = r.status().as_u16();
    if code == 404 && now() - j.f64("created_at") < super::common::OR_NOT_VISIBLE {
        return;
    }
    if code >= 400 {
        return;
    }
    let Ok(raw) = crate::proxy::util::read_limited(r, 64 * 1024 * 1024).await else { return };
    let Ok(d) = serde_json::from_slice::<Value>(&raw) else { return };
    let st = d.get("status").and_then(Value::as_str).unwrap_or("").to_string();
    if !matches!(st.as_str(), "completed" | "failed" | "expired" | "cancelled") {
        let s = if j.str("status") == "canceling" { "canceling" } else { "in_progress" };
        db::ex("UPDATE batch_jobs SET status=? WHERE id=?", &[&s, &j.i64("id")]);
        return;
    }
    if st == "completed" && !d.get("results").is_some_and(Value::is_array) {
        return; // Ergebnisse noch nicht da → später erneut
    }
    let mut gens: Vec<String> = Vec::new();
    for o in d.get("results").and_then(Value::as_array).cloned().unwrap_or_default() {
        if !o.is_object() {
            continue;
        }
        let resp = o.get("response").filter(|v| v.is_object()).cloned().unwrap_or(Value::Null);
        let body = resp.get("body").filter(|v| v.is_object()).cloned();
        let ok = resp.get("status_code").and_then(Value::as_u64) == Some(200) && o.get("error").is_none_or(Value::is_null) && body.is_some();
        let err = o.get("error").cloned().or_else(|| body.as_ref().and_then(|b| b.get("error").cloned()));
        let cid = o.get("custom_id").and_then(Value::as_str).unwrap_or("").to_string();
        let typ = if ok { "succeeded" } else { "errored" };
        if let Some(g) = book_item(b, j, &cid, typ, if ok { body.as_ref() } else { None }, err.as_ref(), "openai") {
            gens.push(g);
        }
    }
    or_floor(b, j, &route, &d, &gens);
    if matches!(st.as_str(), "expired" | "cancelled" | "failed") {
        let msg = d
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("OpenRouter-Batch {st}"));
        let res = serde_json::json!({"type": "api_error", "message": proxy::util::redact(&msg).chars().take(300).collect::<String>()}).to_string();
        let s = if st == "expired" { "expired" } else { "errored" };
        db::ex(
            "UPDATE batch_items SET status=?, result=?, updated_at=? WHERE job_id=? AND status='submitted'",
            &[&s, &res, &now(), &j.i64("id")],
        );
    }
    db::ex("UPDATE batch_jobs SET status='done' WHERE id=?", &[&j.i64("id")]);
    db::ex(
        "UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE job_id=? AND status='submitted'",
        &[
            &serde_json::json!({"type": "api_error", "message": "Kein Ergebnis vom Provider"}).to_string(),
            &now(),
            &j.i64("id"),
        ],
    );
    // Daten bei OpenRouter löschen – Ergebnisse liegen jetzt bei uns
    let _ = super::common::with_headers(app.client.delete(format!("{base}/batches/{upstream}")), &hdr)
        .timeout(std::time::Duration::from_secs(60))
        .send()
        .await;
}

/// Python `_or_floor`: nie weniger berechnen als OpenRouter für den Batch bucht (usage.cost × Gebühr).
fn or_floor(b: &Row, j: &Row, route: &crate::core::Route, d: &Value, gens: &[String]) {
    let or_cost = d.get("usage").and_then(|u| u.get("cost")).and_then(Value::as_f64).unwrap_or(0.0);
    if or_cost <= 0.0 {
        return;
    }
    let floor = upstream_cost(route, &serde_json::json!({"cost": or_cost})).unwrap_or(or_cost);
    let ours = db::q1(
        "SELECT COALESCE(SUM(cost),0) c FROM batch_items WHERE job_id=? AND status='succeeded'",
        &[&j.i64("id")],
    )
    .map(|r| r.f64("c"))
    .unwrap_or(0.0);
    if ours + 1e-12 >= floor {
        return;
    }
    if ours > 0.0 && !gens.is_empty() {
        let k = floor / ours;
        db::ex("UPDATE batch_items SET cost=cost*? WHERE job_id=? AND status='succeeded'", &[&k, &j.i64("id")]);
        let ph = vec!["?"; gens.len()].join(",");
        let sql = format!(
            "UPDATE usage SET cost=cost*?, cost_input=cost_input*?, cost_output=cost_output*?, cost_cache_read=cost_cache_read*?, \
             cost_cache_write=cost_cache_write*?, price_factor=COALESCE(price_factor,1)*? WHERE batch_id=? AND gen_id IN ({ph})"
        );
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        for _ in 0..5 {
            args.push(Box::new(k));
        }
        args.push(Box::new(k));
        args.push(Box::new(b.str("id").to_string()));
        for g in gens {
            args.push(Box::new(g.clone()));
        }
        let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a.as_ref()).collect();
        db::ex(&sql, &refs);
    } else {
        let model = db::q1("SELECT model FROM batch_items WHERE job_id=? LIMIT 1", &[&j.i64("id")])
            .map(|r| r.str("model").to_string())
            .unwrap_or_default();
        let floor_row = [
                ("gen_id", Value::from(super::common::oid("gen"))),
                ("user_id", Value::from(b.i64("user_id"))),
                ("key_id", Value::from(b.i64("key_id"))),
                ("model", Value::from(model)),
                ("route_id", Value::from(route.route_id)),
                ("provider", Value::from(route.pname.clone())),
                ("upstream_model", Value::from(route.upstream_model.clone())),
                ("api_format", Value::from(format!("{}>openrouter:batch", b.str("api")))),
                ("stream", Value::from(0)),
                ("prompt_tokens", Value::from(0)),
                ("completion_tokens", Value::from(0)),
                ("status", Value::from(200)),
                ("batch_id", Value::from(b.str("id"))),
                ("app_name", Value::from("Batch")),
                ("cost", Value::from(floor - ours.max(0.0))),
                ("cost_input", Value::from(floor - ours.max(0.0))),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        super::booktx::in_batch_ctx(b.str("id"), || crate::core::cost::record_usage(floor_row));
    }
    crate::db::audit("batch_or_floor", serde_json::json!({"batch": b.str("id"), "or_cost": or_cost, "ours": ours, "floor": floor}).to_string(), None);
}
