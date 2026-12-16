//! Modellseite (Python: model_routes_table, uptime_bars, perf_series).
use serde_json::{Value, json};

use super::{fmt_local, pct, pct_q};
use crate::core::order::{OrderOpts, order_routes};
use crate::core::routing::{PUBLIC_USAGE, routes_for};
use crate::core::stats::{Profile, RouteStats, est_cost, request_profile, route_stats};
use crate::core::now_ts;
use crate::db::{self, Row, RowExt};

/// Status als Zahl, wenn gesetzt und ungleich 0 (Python-Wahrheitswert von `r["status"]`).
pub(crate) fn status_of(r: &Row) -> Option<i64> {
    r.opt_i64("status").filter(|s| *s != 0)
}

/// Zählt für Uptime: Erfolg, Client-Fehler mit Anbieter-Schuld (401/402/403/429) oder 5xx.
pub(crate) fn is_counted(s: i64) -> bool {
    s < 400 || matches!(s, 401 | 402 | 403 | 429) || s >= 500
}

/// RouteStats als JSON mit Python-Feldnamen.
pub(crate) fn st_json(s: &RouteStats) -> Value {
    json!({
        "requests": s.requests, "tps": s.tps, "tps_now": s.tps_now, "latency_ms": s.latency_json(),
        "uptime": s.uptime, "counted": s.counted, "ok": s.ok, "fail_streak": s.fail_streak,
        "last_fail_ts": s.last_fail_ts, "last_ok": s.last_ok, "fail_lat": s.fail_lat,
    })
}

/// Prompt-Profil als JSON mit Python-Feldnamen.
pub(crate) fn prof_json(p: &Profile) -> Value {
    json!({"prompt": p.prompt, "prefix": p.prefix, "out": p.out, "cc": p.cc, "rate": p.rate, "rate_src": p.rate_src, "raw": p.raw})
}

/// Routen-Tabelle eines Modells: Reihenfolge wie Routing (`order_routes`), mit Statistik je Route (3 Tage).
/// `pct_name`: p50|p75|p90|p95|p99; `sort`: price|throughput|latency (sonst price).
pub fn model_routes_table(model_id: i64, pct_name: &str, sort: &str, user: Option<&Row>) -> Vec<Value> {
    let q = pct_q(pct_name);
    let rts = routes_for(model_id, None, user);
    let uid = user.map(|u| u.i64("id"));
    // Profil vom ersten Routing-Kandidaten (vor dem Sortieren, wie Python)
    let prof = rts.first().map(|r| request_profile(Some(r.mslug.as_str()), None, "chat", uid));
    let sort = if matches!(sort, "price" | "throughput" | "latency") { sort } else { "price" };
    let opts = OrderOpts { sort: Some(sort), ..Default::default() };
    let (ordered, _meta) = order_routes(rts, &opts);
    let now = now_ts();
    let mut out = Vec::with_capacity(ordered.len());
    for r in ordered {
        let rows = db::q(
            "SELECT status, tps, ttft_ms, latency_ms, completion_tokens, stream FROM usage WHERE route_id=? AND ts>=?",
            &[&r.route_id, &(now - 3.0 * 86400.0)],
        );
        let ok: Vec<&Row> = rows.iter().filter(|x| status_of(x).is_some_and(|s| s < 400)).collect();
        let counted: Vec<&Row> = rows.iter().filter(|x| status_of(x).is_some_and(is_counted)).collect();
        // Latenz: TTFT (falls vorhanden), sonst Gesamtlatenz – nur Werte ungleich 0
        let ttft: Vec<f64> = ok.iter().filter_map(|x| x.opt_f64("ttft_ms").filter(|v| *v != 0.0)).collect();
        let lat_src: Vec<f64> = if ttft.is_empty() {
            ok.iter().filter_map(|x| x.opt_f64("latency_ms").filter(|v| *v != 0.0)).collect()
        } else {
            ttft
        };
        let tps: Vec<f64> = ok
            .iter()
            .filter(|x| x.i64("completion_tokens") >= 10)
            .filter_map(|x| x.opt_f64("tps").filter(|v| *v != 0.0))
            .collect();
        let uptime = if counted.is_empty() {
            Value::Null
        } else {
            let n_ok = counted.iter().filter(|x| status_of(x).is_some_and(|s| s < 400)).count();
            json!(n_ok as f64 / counted.len() as f64)
        };
        // Kaum eigene Requests → Uptime laut OpenRouter (alle Kunden), statt Zufallswert aus wenigen Requests
        let or_up = if r.ptype == "openrouter" { r.or_uptime.map(|u| u / 100.0) } else { None };
        let st = route_stats(r.route_id);
        let toks = prof.as_ref().map(|p| p.prompt + p.out).unwrap_or(0);
        let eff = match prof.as_ref() {
            Some(p) if !r.batch_only() && toks != 0 => json!(est_cost(&r, p, None, true, false) / toks as f64 * 1e6),
            _ => Value::Null,
        };
        out.push(json!({
            "r": r,
            "st": st_json(&st),
            "eff": eff,
            "prof": prof.as_ref().map(prof_json),
            "lat": pct(&lat_src, q),
            "tps": pct(&tps, q),
            "uptime": uptime,
            "upbars": uptime_bars(Some(r.route_id), 3, 3, None),
            "n": rows.len(),
            "nc": counted.len(),
            "or_up": or_up,
        }));
    }
    out
}

/// `n` Balken über `days` Tage: Anteil erfolgreicher Requests je Abschnitt (Route oder Modell).
pub fn uptime_bars(route_id: Option<i64>, days: i64, n: usize, model: Option<&str>) -> Vec<Value> {
    let now = now_ts();
    let d = days as f64;
    let span = d * 86400.0 / n as f64;
    let since = now - d * 86400.0;
    let rows: Vec<Row> = match route_id {
        Some(rid) => db::q("SELECT ts, status FROM usage WHERE route_id=? AND ts>=?", &[&rid, &since]),
        None => db::q(
            &format!("SELECT ts, status FROM usage WHERE model=? AND ts>=?{PUBLIC_USAGE}"),
            &[&model, &since],
        ),
    };
    (0..n)
        .map(|i| {
            let a = since + i as f64 * span;
            let b = a + span;
            let seg: Vec<&Row> = rows
                .iter()
                .filter(|r| {
                    let ts = r.f64("ts");
                    a <= ts && ts < b && status_of(r).is_some_and(is_counted)
                })
                .collect();
            let ok = seg.iter().filter(|r| status_of(r).is_some_and(|s| s < 400)).count();
            let v = if seg.is_empty() { None } else { Some(ok as f64 / seg.len() as f64) };
            let cls = match v {
                None => "no",
                Some(x) if x >= 0.98 => "",
                Some(x) if x >= 0.9 => "mid",
                Some(_) => "low",
            };
            json!({"t": fmt_local(a, "%d.%m. %H:%M"), "v": v, "n": seg.len(), "cls": cls})
        })
        .collect()
}
