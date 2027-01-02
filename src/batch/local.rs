//! Lokale Abarbeitung ohne native Batch-API (Python `_run_local`, `_run_local_inner`): Request normal an die Route
//! schicken, mit Fallback über andere Routen. Normalpreis, Ergebnis wie beim Live-Endpunkt.
use std::time::Instant;

use serde_json::{Value, json};

use super::book::convert_and_cost;
use super::common::{batch_host, batch_no_fallback, now, oid, route_geo_ok, upstream_body_hdrs, upstream_err_text, with_headers};
use crate::core::Route;
use crate::core::models::resolve_model;
use crate::core::order::{OrderOpts, order_routes};
use crate::core::routing::routes_for;
use crate::db::{self, Row, RowExt};
use crate::proxy;
use crate::state::AppState;
use crate::tiers;

/// Bis zu `n` offene lokale Items mit `LOCAL_PARALLEL` gleichzeitig abarbeiten. Stoppt bei `cancelling`.
pub async fn run_chunk(app: &AppState, b: &Row, u: &Row, k: &Row, n: usize) {
    let bid = b.str("id").to_string();
    let local = db::q(
        "SELECT * FROM batch_items WHERE batch_id=? AND status='pending' AND (job_id IS NULL OR job_id=-1) ORDER BY id LIMIT ?",
        &[&bid, &(n as i64)],
    );
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(super::common::LOCAL_PARALLEL));
    let mut handles = Vec::new();
    for it in local {
        let u = u.clone();
        let k = k.clone();
        let app = app.clone();
        let b = b.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire().await else { return };
            let st = db::q1("SELECT status FROM batches WHERE id=?", &[&b.str("id")]).map(|r| r.str("status").to_string());
            if st.as_deref() == Some("cancelling") {
                return;
            }
            run_local(&app, &b, &it, &u, &k).await;
        }));
    }
    for h in handles {
        let _ = h.await;
    }
}

/// Ein Item lokal (Python `_run_local`): Status `running` claimen; Fehler → `errored`.
/// K3: Schon gebuchte Items (usage_id gesetzt) laufen NIE ein zweites Mal upstream –
/// der Status wird nur nachgezogen. Der Claim geht nur aus `pending` (sonst Return).
pub async fn run_local(app: &AppState, b: &Row, it: &Row, u: &Row, k: &Row) {
    let fresh = db::q1("SELECT * FROM batch_items WHERE id=?", &[&it.i64("id")]).unwrap_or_else(|| it.clone());
    if fresh.opt_i64("usage_id").is_some() {
        db::ex(
            "UPDATE batch_items SET status='succeeded', updated_at=? WHERE id=? AND usage_id IS NOT NULL AND status IN ('pending','running')",
            &[&now(), &it.i64("id")],
        );
        return;
    }
    let n = db::ex_count(
        "UPDATE batch_items SET status='running', updated_at=? WHERE id=? AND status='pending' AND usage_id IS NULL",
        &[&now(), &it.i64("id")],
    );
    if n == 0 {
        return;
    }
    // Über einen eigenen Endpoint angelegt (gespeicherter Host)? Dann gelten seine Regeln auch im Worker.
    let ep = crate::core::endpoints::by_host(&batch_host(b));
    crate::core::endpoints::scope(ep, run_local_inner(app, b, it, u, k)).await;
}

/// Routen in Preisreihenfolge probieren; erste erfolgreiche Antwort gewinnt, Fehler mit Fallback.
async fn run_local_inner(app: &AppState, b: &Row, it: &Row, u: &Row, k: &Row) {
    let slug = it.str("model").to_string();
    let endpoint = b.str("endpoint").to_string();
    let api = b.str("api").to_string();
    let Some((model, _)) = resolve_model(&slug) else {
        return finish_err(it, json!({"type": "api_error", "message": "kein Provider erreichbar"}));
    };
    // Strikter No-Fallback (Batch/Key/Nutzer): nur die gespeicherte Route – order_routes kürzt,
    // zusätzlich unten hart (allow_fallbacks:false des Anbieters bzw. providers.no_fallback).
    let strict_fb = batch_no_fallback(b)
        || k.opt_i64("no_fallback").unwrap_or(0) != 0
        || u.opt_i64("no_fallback").unwrap_or(0) != 0;
    let opts = OrderOpts { sort: Some("price"), prefs: None, prof: None, tier: None, warm_route: None, probe: false, ctx: None, no_fallback: strict_fb };
    let ptype = if endpoint == "embeddings" { Some("openai") } else { None };
    let duties = crate::proxy::prepare::effective_with_host_duties(Some(u), Some(k), None, &batch_host(b));
    let (geo_rs, _why) = crate::proxy::prepare::geo_filter_duties(routes_for(model.i64("id"), ptype, Some(u)), &duties, None);
    let (routes, _) = order_routes(geo_rs, &opts);
    let routes: Vec<Route> = routes
        .into_iter()
        .filter(|r| {
            let ba = if r.batch_api.is_empty() { "local" } else { r.batch_api.as_str() };
            // M3: Annahme-Pflicht (Host+Geo) gilt auch im Worker – EU-Batch nie ueber US-Route.
            ba != "off" && tiers::factors(r, "standard", None).is_some() && route_geo_ok(b, r)
        })
        .collect();
    // Hart kürzen: strikt → nur die gespeicherte/erste Route; Anbieter mit no_fallback → nur seine Routen.
    let routes: Vec<Route> = if strict_fb {
        // Gespeicherte Route des Items zuerst, dann Schluss (kein Wechsel).
        let saved = it.i64("route_id");
        let mut top: Vec<Route> = routes.into_iter().filter(|r| r.route_id == saved).collect();
        if top.is_empty() {
            Vec::new()
        } else {
            top.truncate(1);
            top
        }
    } else if routes.first().is_some_and(|r| r.pno_fb) {
        let (pid, tier) = (routes[0].provider_id, routes[0].ep_tier);
        routes.into_iter().filter(|r| r.provider_id == pid || r.ep_tier > tier).collect()
    } else {
        routes
    };
    let mut last = json!({"type": "api_error", "message": "kein Provider erreichbar"});
    // Reserviert ist der Preis der bei der Annahme gewählten Route.
    let item_body = req_body_of(it);
    let price = |r: &Route| crate::core::limits::est_request(&item_body, Some(r)).0;
    let held = routes.iter().find(|r| r.route_id == it.i64("route_id")).or(routes.first()).map_or(0.0, price);
    for route in routes {
        // Teurere Ausweichroute: Der Aufschlag muss noch ins Budget passen und bleibt bis zur Buchung reserviert.
        let extra = price(&route) - held;
        let _extra = if extra > 0.0 {
            let (ok, why, guard) = crate::media_api::bill::reserve(u, k, extra);
            if !ok {
                last = json!({"type": "rate_limit_error", "message": crate::brand::msg(&why)});
                continue;
            }
            guard
        } else {
            None
        };
        let Some((url, mut payload, extra_hdrs)) = upstream_body_hdrs(&api, &endpoint, it, &route) else { continue };
        let mut hdr = crate::proxy::credentials::fixed_headers(&route, None).await;
        hdr.extend(extra_hdrs);
        // Service-Tier lokal wie live anwenden (Normalpreis): Body-Feld fuer Fast/Flex setzen.
        if endpoint != "embeddings"
            && let Some(t) = crate::tiers::parse(&req_body_of(it), if endpoint == "responses" { "openai" } else { &api })
            && t != "standard" && t != "invalid"
            && let Some(o) = payload.as_object_mut()
        {
            crate::tiers::apply(o, &route, Some(&t));
        }
        let t0 = Instant::now();
        let sent = with_headers(app.client.post(&url), &hdr)
            .timeout(std::time::Duration::from_secs(900))
            .json(&payload)
            .send()
            .await;
        let r = match sent {
            Ok(r) => r,
            Err(_) => {
                last = json!({"type": "api_error", "message": format!("{}: Verbindungsfehler", route.pname)});
                continue;
            }
        };
        let st = r.status().as_u16();
        let raw = crate::proxy::util::err_body_bytes(r).await;
        if st >= 400 {
            last = json!({"type": proxy::util::an_err_type(st),
                "message": format!("{} ({st}): {}", route.pname, upstream_err_text(&raw))});
            if proxy::attempt::RETRY_STATUS.contains(&st) {
                continue;
            }
            break;
        }
        let Ok(data) = serde_json::from_slice::<Value>(&raw) else {
            last = json!({"type": "api_error", "message": "Provider lieferte kein JSON"});
            continue;
        };
        let elapsed = t0.elapsed().as_secs_f64();
        let req_v: Value = serde_json::from_str(it.str("request")).unwrap_or(Value::Null);
        let (out, cols, pt, ct) = convert_and_cost(b, &route, &data, &route.ptype, &slug, false, Some(now() - elapsed), &req_v);
        let lat_ms = (elapsed * 1000.0) as i64;
        let tps = if ct > 0 && elapsed > 0.1 { Some((ct as f64 / elapsed * 100.0).round() / 100.0) } else { None };
        let gen_id = out.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| oid("gen"));
        let mut kw = cols.clone();
        for (k, v) in [
            ("gen_id", json!(gen_id)),
            ("user_id", json!(b.i64("user_id"))),
            ("key_id", json!(b.i64("key_id"))),
            ("model", json!(slug)),
            ("route_id", json!(route.route_id)),
            ("provider", json!(route.pname)),
            ("upstream_model", json!(route.upstream_model)),
            ("api_format", json!(format!("{api}>{}:batch", route.ptype))),
            ("stream", json!(0)),
            ("prompt_tokens", json!(pt)),
            ("completion_tokens", json!(ct)),
            ("status", json!(200)),
            ("latency_ms", json!(lat_ms)),
            ("gen_ms", json!(lat_ms)),
            ("tps", json!(tps)),
            ("batch_id", json!(b.str("id"))),
            ("app_name", json!("Batch")),
        ] {
            kw.insert(k.into(), v);
        }
        // Atomar (K3): Claim + usage + Ergebnis in einer Transaktion – kein zweiter
        // Upstream-Call und keine Doppelbuchung nach einem Absturz dazwischen.
        let it_id = it.i64("id");
        let out_res = crate::pyjson::dumps(&out);
        let cost = cols.f64("cost");
        let ts_now = now();
        let booked: Result<Option<Row>, rusqlite::Error> = db::tx(|c| {
            let n = db::ex_count_on(
                c,
                "UPDATE batch_items SET status='succeeded', claimed_at=?, updated_at=? WHERE id=? AND usage_id IS NULL AND status IN ('running','pending','submitted')",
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
        if let Ok(Some(kw2)) = booked {
            super::booktx::after_usage_on_tx(&kw2);
        }
        return;
    }
    finish_err(it, last);
}

fn finish_err(it: &Row, last: Value) {
    db::ex(
        "UPDATE batch_items SET status='errored', result=?, updated_at=? WHERE id=? AND usage_id IS NULL AND status IN ('pending','running','submitted')",
        &[&crate::pyjson::dumps(&last), &now(), &it.i64("id")],
    );
}

/// Gespeicherter Request-Body eines Items (fuer die Tier-Anwendung im Lokal-Pfad).
fn req_body_of(it: &Row) -> Value {
    serde_json::from_str(it.str("request")).unwrap_or(Value::Null)
}
