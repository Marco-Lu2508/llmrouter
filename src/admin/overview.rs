//! Übersicht `/admin`: Kennzahlen (req24/err24/retry24), Guthaben-Banner, Konto-Probleme, Gesundheit je Provider.

use axum::response::Response;
use serde_json::{Value, json};

use super::helpers::admin;
use crate::core;
use crate::db::{self, RowExt};
use crate::ui::req::ReqInfo;
use crate::ui;

/// GET /admin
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
    // pro Client-Request zählen (gen_id), nicht pro Versuch: ein Fallback, der am Ende klappt, ist kein Fehler
    let t24 = db::now() - 86400.0;
    let d = db::q1(
        "SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END),0) e FROM usage \
         WHERE id IN (SELECT MAX(id) FROM usage WHERE ts>=? AND model!='manual' GROUP BY COALESCE(gen_id, 'id' || id))",
        &[&t24],
    )
    .unwrap_or_default();
    let d_try_all = db::q1(
        "SELECT COUNT(*) n FROM usage WHERE ts>=? AND model!='manual' AND status>=400",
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
    let top = db::q(
        "SELECT u.id, u.email, u.name, COUNT(x.id) n, COALESCE(SUM(x.cost),0) c, COALESCE(SUM(x.prompt_tokens+x.completion_tokens),0) t \
         FROM usage x JOIN users u ON u.id=x.user_id WHERE x.month=? AND x.status<400 GROUP BY u.id ORDER BY c DESC, t DESC LIMIT 8",
        &[&m],
    );
    let tmodels = db::q(
        "SELECT model, COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t \
         FROM usage WHERE month=? AND status<400 AND model!='manual' GROUP BY model ORDER BY t DESC LIMIT 8",
        &[&m],
    );
    let health = provider_health();
    let acct = account_problems();
    let gaps = crate::direct_sync::open_gaps();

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
        ("unpaid", Value::Array(unpaid)),
        ("top", Value::Array(top.into_iter().map(Value::Object).collect())),
        ("tmodels", Value::Array(tmodels.into_iter().map(Value::Object).collect())),
        ("series", Value::Array(core::live::daily_series(30, None).into_iter().map(Value::Object).collect())),
        ("health", Value::Array(health)),
        ("version", Value::from(crate::config::VERSION)),
        ("secret_weak", json!(crate::config::secret_weak(&crate::config::get().secret))),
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


