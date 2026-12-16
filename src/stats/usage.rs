//! Nutzungsauswertungen (Python: fastest, perf_series, model_activity, model_effective_prices, credits_overview).
use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::{fmt_local, palette, pct, pct_q};
use crate::core::routing::{PUBLIC_USAGE, routes_for};
use crate::core::{access_state, local_day, month_usage, now_local, now_ts};
use crate::db::{self, Row, RowExt};

/// Durchschnitt wie `statistics.mean` (leer → None).
fn mean(xs: &[f64]) -> Option<f64> {
    if xs.is_empty() { None } else { Some(xs.iter().sum::<f64>() / xs.len() as f64) }
}

/// Schnellste Modell/Provider-Paare nach Median-Durchsatz (Python `fastest`).
pub fn fastest(days: i64, limit: usize) -> Vec<Value> {
    let rows = db::q(
        &format!("SELECT model, provider, tps, ttft_ms FROM usage WHERE ts>=? AND status<400{PUBLIC_USAGE} AND tps IS NOT NULL AND completion_tokens>=10"),
        &[&(now_ts() - days as f64 * 86400.0)],
    );
    // Gruppen in Einfügereihenfolge (wie Python-dict), Schlüssel (Modell, Provider)
    let mut keys: Vec<(String, String)> = Vec::new();
    let mut groups: Vec<Vec<Row>> = Vec::new();
    for r in rows {
        let k = (r.str("model").to_string(), r.str("provider").to_string());
        match keys.iter().position(|x| *x == k) {
            Some(i) => groups[i].push(r),
            None => {
                keys.push(k);
                groups.push(vec![r]);
            }
        }
    }
    let meta = super::rank::models_by_slug();
    let mut out: Vec<(Option<f64>, Value)> = keys
        .into_iter()
        .zip(groups)
        .map(|((mdl, prov), rs)| {
            let m = meta.get(&mdl);
            let tps_v: Vec<f64> = rs.iter().filter_map(|r| r.opt_f64("tps")).collect();
            let ttft_v: Vec<f64> = rs.iter().filter_map(|r| r.opt_f64("ttft_ms")).collect();
            let tps = pct(&tps_v, 0.5);
            let name = super::name_or(m.and_then(|x| x.opt_str("name")), &mdl);
            let author = super::author_of(&mdl);
            let v = json!({"slug": mdl, "name": name, "author": author, "provider": prov,
                "tps": tps, "ttft": pct(&ttft_v, 0.5), "n": rs.len()});
            (tps, v)
        })
        .collect();
    // sorted(key=-(tps or 0)): stabil, None zählt als 0
    out.sort_by(|a, b| {
        let (x, y) = (a.0.unwrap_or(0.0), b.0.unwrap_or(0.0));
        y.partial_cmp(&x).unwrap_or(std::cmp::Ordering::Equal)
    });
    out.into_iter().take(limit).map(|x| x.1).collect()
}

/// Durchsatz/Latenz/E2E pro Provider über die Zeit (Linien wie bei OpenRouter).
pub fn perf_series(model_slug: &str, days: i64, pct_name: &str, buckets: usize) -> Value {
    perf_series_at(now_ts(), model_slug, days, pct_name, buckets)
}

/// Wie `perf_series`, aber mit festem Referenzzeitpunkt `now` (Tests/Vektoren: Bucket-Grenzen zeitunabhängig).
pub fn perf_series_at(now: f64, model_slug: &str, days: i64, pct_name: &str, buckets: usize) -> Value {
    let q = pct_q(pct_name);
    let span = days as f64 * 86400.0 / buckets as f64;
    let since = now - days as f64 * 86400.0;
    let rows = db::q(
        &format!("SELECT ts, provider, tps, ttft_ms, latency_ms, completion_tokens FROM usage WHERE model=? AND ts>=? AND status<400{PUBLIC_USAGE}"),
        &[&model_slug, &since],
    );
    let provs: Vec<String> = rows
        .iter()
        .filter_map(|r| r.opt_str("provider").filter(|p| !p.is_empty()).map(String::from))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let labels: Vec<String> = (0..buckets)
        .map(|i| {
            let t = now - days as f64 * 86400.0 + (i + 1) as f64 * span;
            fmt_local(t, if days <= 2 { "%d.%m. %H:%M" } else { "%d.%m." })
        })
        .collect();
    let series = |field: &str, cond: &dyn Fn(&Row) -> bool| -> Vec<Value> {
        provs
            .iter()
            .enumerate()
            .map(|(j, p)| {
                let pr: Vec<&Row> = rows.iter().filter(|r| r.str("provider") == p && cond(r)).collect();
                let pts: Vec<Value> = (0..buckets)
                    .map(|i| {
                        let a = since + i as f64 * span;
                        let seg: Vec<f64> = pr
                            .iter()
                            .filter(|r| a <= r.f64("ts") && r.f64("ts") < a + span)
                            .filter_map(|r| r.opt_f64(field).filter(|v| *v != 0.0))
                            .collect();
                        pct(&seg, q).map(Value::from).unwrap_or(Value::Null)
                    })
                    .collect();
                let vals: Vec<f64> = pr.iter().filter_map(|r| r.opt_f64(field).filter(|v| *v != 0.0)).collect();
                // Python `statistics.mean`: nur Ganzzahlen und exakt teilbar → int, sonst float
                let all_int = pr.iter().filter(|r| r.opt_f64(field).is_some_and(|v| v != 0.0)).all(|r| r.get(field).is_some_and(|v| v.is_i64() || v.is_u64()));
                let avg = match mean(&vals) {
                    Some(m) if all_int && m.fract() == 0.0 && m.abs() < 9e15 && vals.iter().sum::<f64>() == m * vals.len() as f64 => json!(m as i64),
                    Some(m) => json!(m),
                    None => Value::Null,
                };
                json!({"name": p, "color": palette(j), "points": pts, "avg": avg})
            })
            .collect()
    };
    json!({
        "labels": labels,
        "throughput": series("tps", &|r| r.i64("completion_tokens") >= 10),
        "latency": series("ttft_ms", &|_| true),
        "e2e": series("latency_ms", &|_| true),
    })
}

/// Tokens pro Tag, gestapelt nach Provider (Python `model_activity`).
pub fn model_activity(model_slug: &str, days: i64) -> Value {
    let now = now_local();
    let days_l: Vec<String> = (0..days)
        .rev()
        .map(|i| (now - chrono::Duration::days(i)).format("%Y-%m-%d").to_string())
        .collect();
    let rows = db::q(
        &format!("SELECT ts, provider, prompt_tokens pt, completion_tokens ct FROM usage WHERE model=? AND ts>=? AND status<400{PUBLIC_USAGE}"),
        &[&model_slug, &(now_ts() - days as f64 * 86400.0)],
    );
    let provs: Vec<String> = rows
        .iter()
        .filter_map(|r| r.opt_str("provider").filter(|p| !p.is_empty()).map(String::from))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let series: Vec<Value> = provs
        .iter()
        .enumerate()
        .map(|(j, p)| {
            let mut vals = vec![0i64; days_l.len()];
            for r in rows.iter().filter(|r| r.str("provider") == p) {
                let d = local_day(r.f64("ts"));
                if let Some(i) = days_l.iter().position(|x| *x == d) {
                    vals[i] += r.i64("pt") + r.i64("ct");
                }
            }
            json!({"name": p, "color": palette(j), "values": vals})
        })
        .collect();
    let tot_pt: i64 = rows.iter().map(|r| r.i64("pt")).sum();
    let tot_ct: i64 = rows.iter().map(|r| r.i64("ct")).sum();
    let labels: Vec<String> = days_l
        .iter()
        .map(|d| format!("{}.{}.", &d[8..10], &d[5..7]))
        .collect();
    json!({"labels": labels, "series": series, "prompt": tot_pt, "completion": tot_ct, "requests": rows.len()})
}

/// Tatsächlich gezahlter Preis je Provider (Cache-Treffer senken ihn) – wie OpenRouters „Effective“.
pub fn model_effective_prices(model_id: i64, model_slug: &str, days: i64, user: Option<&Row>) -> Vec<Value> {
    let now = now_ts();
    let tot_tokens = db::q1(
        &format!("SELECT COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage WHERE model=? AND ts>=? AND status<400{PUBLIC_USAGE}"),
        &[&model_slug, &(now - 86400.0)],
    )
    .map(|r| r.i64("t"))
    .unwrap_or(0);
    routes_for(model_id, None, user)
        .into_iter()
        .map(|r| {
            let a = db::q1(
                "SELECT COALESCE(SUM(prompt_tokens),0) pt, COALESCE(SUM(completion_tokens),0) ct, COALESCE(SUM(cached_tokens),0) cached, \
                 COALESCE(SUM(cost),0) c FROM usage WHERE route_id=? AND ts>=? AND status<400",
                &[&r.route_id, &(now - days as f64 * 86400.0)],
            )
            .unwrap_or_default();
            let d1 = db::q1(
                "SELECT COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage WHERE route_id=? AND ts>=? AND status<400",
                &[&r.route_id, &(now - 86400.0)],
            )
            .map(|x| x.i64("t"))
            .unwrap_or(0);
            let (pt, ct, cached, c) = (a.i64("pt"), a.i64("ct"), a.i64("cached"), a.f64("c"));
            let in_cost = c - ct as f64 * r.price_out / 1e6;
            let eff_in = if pt != 0 { json!(in_cost / pt as f64 * 1e6) } else { Value::Null };
            let eff_out = if ct != 0 { json!(r.price_out) } else { Value::Null };
            let cache_hit = if pt != 0 { json!(cached as f64 / pt as f64) } else { Value::Null };
            let share = if tot_tokens != 0 { json!(d1 as f64 / tot_tokens as f64) } else { Value::Null };
            json!({"r": r, "eff_in": eff_in, "eff_out": eff_out, "cache_hit": cache_hit, "share": share})
        })
        .collect()
}

/// Für Menü/Credits-Seite: Monat, Verbrauch, Limit-Ausschöpfung (`ok` = [erlaubt, Meldung] wie Python-Tupel).
pub fn credits_overview(user_id: i64) -> Value {
    let u = db::q1("SELECT * FROM users WHERE id=?", &[&user_id]).unwrap_or_default();
    let use_ = month_usage(user_id, None);
    let lim = u.opt_f64("monthly_cost_limit").filter(|v| *v != 0.0);
    let pct = lim.map(|l| use_.f64("cost") / l);
    let (allowed, msg) = access_state(&u);
    json!({"usage": use_, "limit": lim, "pct": pct, "ok": [allowed, msg]})
}
