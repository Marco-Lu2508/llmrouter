//! Übersicht `/admin`: Zeitraum-Auswahl (`?range=24h|7d|30d`), 5er-KPI-Streifen,
//! Performance-Health-Banner, Modell-Serien für die Diagramme, plus die bestehenden
//! Blöcke (Offene Rechnungen, Top-Nutzer, Provider-Gesundheit, Konto-Warnungen).

use std::collections::HashMap;

use axum::response::Response;
use serde_json::{Value, json};

use super::helpers::admin;
use crate::core;
use crate::db::{self, RowExt};
use crate::ui::req::ReqInfo;
use crate::ui;

/// Farbpalette der Modell-Diagramme (New-API 6-Farben-Skala: Emerald, Royal Blue, Vivid Orange, Cyan, Amber, Violet).
const MODEL_COLORS: [&str; 6] = ["#22c55e", "#2563eb", "#f97316", "#06b6d4", "#facc15", "#7c3aed"];

/// Zeitraum-Sekunden + Bucket-Anzahl je `range`-Wert (Default 30d).
fn range_conf(range: &str) -> (f64, i64, &'static str) {
    match range {
        "24h" => (86400.0, 24, "24h"),
        "7d" => (7.0 * 86400.0, 7, "7d"),
        _ => (30.0 * 86400.0, 30, "30d"),
    }
}

/// Ausgang der Anfragen seit `since`: `n` gesamt, `e` Fehler, `aborted` vom Client abgebrochen (kein Fehler, wie in den Logs).
/// Zählt je Client-Request (gen_id), nicht je Versuch: Ein Fallback, der am Ende klappt, ist kein Fehler.
fn outcomes(since: f64) -> db::Row {
    db::q1(
        "SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN status>=400 AND status!=499 THEN 1 ELSE 0 END),0) e, \
         COALESCE(SUM(CASE WHEN status=499 THEN 1 ELSE 0 END),0) aborted FROM usage \
         WHERE id IN (SELECT MAX(id) FROM usage WHERE ts>=? AND model!='manual' GROUP BY COALESCE(gen_id, 'id' || id))",
        &[&since],
    )
    .unwrap_or_default()
}

/// GET /admin?range=24h|7d|30d
pub async fn page(req: ReqInfo) -> Response {
    let (u, s) = match admin(&req, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let m = core::month_of(None);
    let r = db::q1(
        "SELECT COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage WHERE month=? AND status<400",
        &[&m],
    )
    .unwrap_or_default();
    let t24 = db::now() - 86400.0;
    let d = outcomes(t24);
    let d_try_all = db::q1(
        "SELECT COUNT(*) n FROM usage WHERE ts>=? AND model!='manual' AND status>=400 AND status!=499",
        &[&t24],
    )
    .map(|x| x.i64("n"))
    .unwrap_or(0);
    let d_try = d_try_all - d.i64("e");

    let users = db::q("SELECT * FROM users WHERE active=1 AND role!='admin'", &[]);
    let mut unpaid: Vec<Value> = Vec::new();
    for x in &users {
        if x.i64("exempt") != 0 {
            continue;
        }
        if core::billing_mode() == "postpaid" {
            for om in core::open_months(x) {
                let bill = core::month_bill(x, &om);
                unpaid.push(json!({"u": x, "month": om, "bill": bill}));
            }
        } else if !core::is_paid(x.i64("id"), &m) {
            let bill = core::month_bill(x, &m);
            unpaid.push(json!({"u": x, "month": m, "bill": bill}));
        }
    }
    let pm = if core::billing_mode() == "postpaid" { core::prev_month(&m) } else { m.clone() };
    let expected: f64 = users
        .iter()
        .filter(|x| x.i64("exempt") == 0)
        .map(|x| core::month_bill(x, &pm).get("total").and_then(Value::as_f64).unwrap_or(0.0))
        .sum();
    let received = db::q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE month=?", &[&pm])
        .map(|x| x.f64("s"))
        .unwrap_or(0.0);
    let strict = crate::ext::org::strict_cost_privacy();
    let top = if strict {
        Vec::new()
    } else {
        db::q(
            "SELECT u.id, u.email, u.name, COUNT(x.id) n, COALESCE(SUM(x.cost),0) c, COALESCE(SUM(x.prompt_tokens+completion_tokens),0) t \
             FROM usage x JOIN users u ON u.id=x.user_id WHERE x.month=? AND x.status<400 GROUP BY u.id ORDER BY c DESC, t DESC LIMIT 8",
            &[&m],
        )
    };
    let dept_costs = if strict {
        db::q(
            "SELECT COALESCE(d.id,0) id, COALESCE(d.name,'Ohne Abteilung') name, COALESCE(d.cost_center,'') cc, \
             COUNT(x.id) n, COALESCE(SUM(x.cost),0) c, COALESCE(SUM(x.prompt_tokens+completion_tokens),0) t \
             FROM usage x LEFT JOIN departments d ON d.id=x.department_id WHERE x.month=? AND x.status<400 \
             GROUP BY COALESCE(d.id,0) ORDER BY c DESC, t DESC LIMIT 12",
            &[&m],
        )
    } else {
        Vec::new()
    };
    let tmodels = db::q(
        "SELECT model, COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t \
         FROM usage WHERE month=? AND status<400 AND model!='manual' GROUP BY model ORDER BY t DESC LIMIT 8",
        &[&m],
    );
    let health = provider_health();
    let acct = account_problems();
    let gaps = crate::direct_sync::open_gaps();

    // --- Zeitraum-Kennzahlen, Health-Banner und Modell-Serien -------------------------------
    let range_raw = req.query_param("range").unwrap_or("30d").to_string();
    let (span_s, n_buckets, range) = range_conf(&range_raw);
    let now = db::now();
    let since = now - span_s;
    let minutes = (span_s / 60.0).max(1.0);
    let kpi = db::q1(
        "SELECT COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage WHERE ts>=? AND status<400 AND model!='manual'",
        &[&since],
    )
    .unwrap_or_default();
    let req_n = kpi.i64("n");
    let tok_n = kpi.i64("t");
    let perf = db::q1(
        "SELECT AVG(latency_ms) lat, AVG(tps) tps FROM usage WHERE ts>=? AND status<400 AND model!='manual' AND latency_ms IS NOT NULL AND tps IS NOT NULL AND tps!=0",
        &[&since],
    )
    .unwrap_or_default();
    // Erfolge und Fehler aus demselben Zeitraum
    let o = outcomes(since);
    let done = o.i64("n") - o.i64("aborted");
    let success = (done > 0).then(|| (done - o.i64("e")) as f64 / done as f64);
    let model_series = build_model_series(since, span_s, n_buckets, now);
    let model_health = model_health_pills();

    let span = json!({
        "range": range,
        "requests": req_n,
        "cost": kpi.f64("c"),
        "tokens": tok_n,
        "rpm": req_n as f64 / minutes,
        "tpm": tok_n as f64 / minutes,
        "success": success,
        "latency_s": perf.opt_f64("lat").map(|x| x / 1000.0),
        "tps": perf.opt_f64("tps"),
        "err24": d.i64("e"),
        "retry24": d_try.max(0),
    });

    let st = json!({
        "month": m, "bill_month": pm, "requests": r.i64("n"), "cost": r.f64("c"), "tokens": r.i64("t"),
        "req24": d.i64("n"), "err24": d.i64("e"), "retry24": d_try.max(0),
        "expected": expected, "received": received,
        "users": db::q1("SELECT COUNT(*) n FROM users", &[]).map(|x| x.i64("n")).unwrap_or(0),
        "providers": db::q1("SELECT COUNT(*) n FROM providers WHERE enabled=1", &[]).map(|x| x.i64("n")).unwrap_or(0),
        "models": db::q1("SELECT COUNT(*) n FROM models WHERE enabled=1", &[]).map(|x| x.i64("n")).unwrap_or(0),
    });
    let ctx = super::helpers::ctx(vec![
        ("acct", Value::Array(acct)),
        ("gaps", gaps),
        ("st", st),
        ("unpaid", Value::Array(if strict { Vec::new() } else { unpaid })),
        ("top", Value::Array(top.into_iter().map(Value::Object).collect())),
        ("dept_costs", Value::Array(dept_costs.into_iter().map(Value::Object).collect())),
        ("tmodels", Value::Array(tmodels.into_iter().map(Value::Object).collect())),
        ("series", Value::Array(core::live::daily_series(30, None).into_iter().map(Value::Object).collect())),
        ("health", Value::Array(health)),
        ("version", Value::from(crate::config::VERSION)),
        ("secret_weak", json!(crate::config::secret_weak(&crate::config::get().secret))),
        ("span", span),
        ("model_series", model_series),
        ("model_health", Value::Array(model_health)),
        ("range", Value::from(range)),
    ]);
    ui::render(&req, "admin/overview.html", Some(&u), Some(&s), 200, ctx)
}

/// Gesundheit je aktivem Provider der letzten 24 h. Uptime wie OpenRouter: nur Provider-Ausfälle zählen
/// (5xx, 429, 401–403, Verbindungsfehler); andere 4xx sind falsche Requests. `tps` = Median.
fn provider_health() -> Vec<Value> {
    let since = db::now() - 86400.0;
    // eine Abfrage für alle Provider statt einer je Provider; Gruppierung nach Name wie `WHERE provider=?`
    type Samples = Vec<(Option<i64>, Option<f64>)>; // (status, tps)
    let mut by: std::collections::HashMap<String, Samples> = std::collections::HashMap::new();
    for (p, st, tps) in db::scan(
        "SELECT provider, status, tps FROM usage WHERE ts>=? AND provider IS NOT NULL",
        &[&since],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<f64>>(2)?)),
    ) {
        by.entry(p).or_default().push((st, tps));
    }
    let mut out = Vec::new();
    for p in db::q("SELECT * FROM providers WHERE enabled=1 ORDER BY name", &[]) {
        let rows = by.get(p.str("name")).map(Vec::as_slice).unwrap_or(&[]);
        let counted: Vec<i64> = rows
            .iter()
            .filter_map(|x| x.0)
            .filter(|s| *s < 400 || matches!(*s, 401 | 402 | 403 | 429) || *s >= 500)
            .collect();
        let okn = counted.iter().filter(|s| **s < 400).count();
        let mut tps: Vec<f64> = rows.iter().filter_map(|x| x.1).filter(|t| *t != 0.0).collect();
        tps.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median = if tps.is_empty() { Value::Null } else { json!(tps[tps.len() / 2]) };
        let uptime = if counted.is_empty() { Value::Null } else { json!(okn as f64 / counted.len() as f64) };
        out.push(json!({"p": p, "n": rows.len(), "ok": okn, "uptime": uptime, "tps": median}));
    }
    out
}

/// Konto-Probleme beim Provider (401/402/403 der letzten Stunde), die aktuell nicht durch einen Erfolg
/// überholt sind und nicht schon als leeres Konto im Banner stehen.
fn account_problems() -> Vec<Value> {
    let mut out = Vec::new();
    let rows = db::q(
        "SELECT x.provider, x.status, COUNT(*) n, MAX(x.ts) last, \
         (SELECT error FROM usage y WHERE y.provider=x.provider AND y.status=x.status ORDER BY y.id DESC LIMIT 1) err \
         FROM usage x WHERE x.ts>=? AND x.status IN (401,402,403) GROUP BY x.provider, x.status ORDER BY last DESC",
        &[&(db::now() - 3600.0)],
    );
    for x in rows {
        let prov = x.opt_str("provider").unwrap_or("").to_string();
        let pr = db::q1(
            "SELECT p.label, p.via_id, pv.label vlabel FROM providers p LEFT JOIN providers pv ON pv.id=p.via_id WHERE p.name=?",
            &[&prov],
        );
        let low = x.opt_str("err").unwrap_or("").to_lowercase();
        let status = x.i64("status");
        let why = if status == 402 || low.contains("balance") || low.contains("billing") || low.contains("credit") {
            "Guthaben leer / Billing"
        } else if status == 401 {
            "Key ungültig"
        } else {
            "kein Zugriff"
        };
        let ok_after = db::q1(
            "SELECT 1 FROM usage WHERE provider=? AND status<400 AND ts>?",
            &[&prov, &x.f64("last")],
        )
        .is_some();
        let broke = db::q1(
            "SELECT 1 FROM providers p LEFT JOIN providers pv ON pv.id=p.via_id WHERE p.name=? AND NOT \
             (COALESCE(p.funds_ok, 1)=1 AND (p.via_id IS NULL OR COALESCE(pv.funds_ok, 1)=1))",
            &[&prov],
        )
        .is_some();
        if !ok_after && !broke {
            let label = pr.as_ref().and_then(|p| p.opt_str("label").map(str::to_string)).filter(|s| !s.is_empty());
            let via = pr.as_ref().filter(|p| p.opt_i64("via_id").is_some()).and_then(|p| p.opt_str("vlabel").map(str::to_string));
            out.push(json!({"provider": label.unwrap_or_else(|| prov.clone()), "via": via, "status": status,
                            "n": x.i64("n"), "last": x.f64("last"), "why": why}));
        }
    }
    out
}

/// Buckets für `model_series`: `24h` = Stunden, `7d`/`30d` = Tage (App-Zeitzone).
fn bucket_label(ts: f64, span_s: f64) -> String {
    if span_s <= 86400.0 {
        core::local_hm(ts)
    } else {
        core::local_day(ts)
    }
}

/// Zeitreihe je Top-6-Modell (+ „Sonstige“) über echte `usage`-Daten: Kosten und Requests
/// je Bucket. Fehlende Buckets werden mit 0 aufgefüllt; ohne Daten bleibt die Serie leer
/// (das Frontend zeigt dann einen Empty-State statt leerer Achsen).
fn build_model_series(since: f64, span_s: f64, n_buckets: i64, now: f64) -> Value {
    let width = span_s / n_buckets.max(1) as f64;
    let mut labels: Vec<String> = Vec::new();
    for i in (0..n_buckets).rev() {
        labels.push(bucket_label(now - i as f64 * width - width / 2.0, span_s));
    }

    let totals = db::q(
        "SELECT model, COALESCE(SUM(cost),0) c, COUNT(*) n FROM usage WHERE ts>=? AND status<400 AND model!='manual' GROUP BY model ORDER BY c DESC, n DESC LIMIT 6",
        &[&since],
    );
    let top: Vec<String> = totals.iter().map(|r| r.str("model").to_string()).collect();
    let top_set: std::collections::HashSet<&str> = top.iter().map(String::as_str).collect();

    let mut cost_by: HashMap<(String, usize), f64> = HashMap::new();
    let mut req_by: HashMap<(String, usize), i64> = HashMap::new();
    let mut other_cost = vec![0.0f64; labels.len()];
    let mut other_req = vec![0i64; labels.len()];
    for r in db::q(
        "SELECT model, ts, COALESCE(SUM(cost),0) c, COUNT(*) n FROM usage WHERE ts>=? AND status<400 AND model!='manual' GROUP BY model, CAST((ts-?)/? AS INTEGER)",
        &[&since, &since, &width],
    ) {
        let idx = (((r.f64("ts") - since) / width).floor() as i64).clamp(0, n_buckets - 1) as usize;
        let model = r.str("model").to_string();
        if top_set.contains(model.as_str()) {
            *cost_by.entry((model.clone(), idx)).or_default() += r.f64("c");
            *req_by.entry((model.clone(), idx)).or_default() += r.i64("n");
        } else {
            other_cost[idx] += r.f64("c");
            other_req[idx] += r.i64("n");
        }
    }

    let mk = |name: &str, color: &str, is_req: bool| -> Value {
        let vals: Vec<Value> = (0..labels.len())
            .map(|i| {
                if name == "Sonstige" {
                    if is_req { json!(other_req[i]) } else { json!(other_cost[i]) }
                } else if is_req {
                    json!(req_by.get(&(name.to_string(), i)).copied().unwrap_or(0))
                } else {
                    json!(cost_by.get(&(name.to_string(), i)).copied().unwrap_or(0.0))
                }
            })
            .collect();
        json!({"name": name, "color": color, "values": vals})
    };
    let mut cost_series: Vec<Value> = Vec::new();
    let mut req_series: Vec<Value> = Vec::new();
    for (i, name) in top.iter().enumerate() {
        cost_series.push(mk(name, MODEL_COLORS[i % MODEL_COLORS.len()], false));
        req_series.push(mk(name, MODEL_COLORS[i % MODEL_COLORS.len()], true));
    }
    let has_other = other_cost.iter().any(|v| *v != 0.0) || other_req.iter().any(|v| *v != 0);
    if has_other {
        cost_series.push(mk("Sonstige", "#8a95a5", false));
        req_series.push(mk("Sonstige", "#8a95a5", true));
    }
    let ranking: Vec<Value> = cost_series
        .iter()
        .map(|s| {
            let total: f64 = s["values"].as_array().map(|a| a.iter().filter_map(Value::as_f64).sum()).unwrap_or(0.0);
            json!({"name": s["name"], "color": s["color"], "cost": total})
        })
        .collect();
    json!({
        "labels": labels,
        "cost": cost_series,
        "requests": req_series,
        "ranking": ranking,
        "range": if span_s <= 86400.0 { "24h" } else if span_s <= 7.0 * 86400.0 { "7d" } else { "30d" },
    })
}

/// Per-Model Health Pills: Uptime je Top-Modell (24 h, echte Requests).
fn model_health_pills() -> Vec<Value> {
    let since = db::now() - 86400.0;
    let mut out = Vec::new();
    for r in db::q(
        "SELECT model, COUNT(*) n, COALESCE(SUM(CASE WHEN status<400 THEN 1 ELSE 0 END),0) ok \
         FROM usage WHERE ts>=? AND model!='manual' AND status!=499 GROUP BY model ORDER BY n DESC LIMIT 8",
        &[&since],
    ) {
        let n = r.i64("n");
        let ok = r.i64("ok");
        let uptime = if n > 0 { Some(ok as f64 / n as f64) } else { None };
        out.push(json!({"model": r.str("model"), "n": n, "ok": ok, "uptime": uptime}));
    }
    out
}


