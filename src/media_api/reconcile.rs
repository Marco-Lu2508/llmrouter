//! Nachprüfung der echten Kosten: cost_checks → OpenRouter /generation?id=… → total_cost × Gebühr.
use serde_json::{Value, json};

use super::bill::ceil8;
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::media_direct::py::{py_float, truthy};
use crate::ui::pyfmt::round_py;

/// Route samt Provider-/Zugangsdaten (Python-SQL aus `reconcile_once`).
fn route_of(rid: i64) -> Option<Row> {
    db::q1(
        &format!(
            "SELECT r.*, r.id route_id, {} ptype, {} base_url, COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, \
             p.extra_headers, COALESCE(pv.fee_pct, p.fee_pct) or_fee FROM routes r JOIN providers p ON p.id=r.provider_id \
             LEFT JOIN providers pv ON pv.id=p.via_id WHERE r.id=?",
            core::routing::PTYPE_SQL,
            core::routing::BASE_SQL
        ),
        &[&rid],
    )
}

const BUMP: &str = "UPDATE cost_checks SET tries=tries+1, done=CASE WHEN tries>=11 THEN 2 ELSE 0 END WHERE gen_id=?";

/// cost_checks abarbeiten. Mehr als berechnet → nachberechnen. → Anzahl erledigter Prüfungen.
pub async fn reconcile_once(client: &reqwest::Client, limit: i64) -> i64 {
    let mut n = 0;
    let now = db::now();
    let checks = db::q("SELECT * FROM cost_checks WHERE done=0 AND created_at<? ORDER BY created_at LIMIT ?", &[&(now - 30.0), &limit]);
    for c in checks {
        let gid = c.str("gen_id").to_string();
        let Some(route) = route_of(c.i64("route_id")) else {
            db::ex("UPDATE cost_checks SET done=2 WHERE gen_id=?", &[&gid]);
            continue;
        };
        let rt = Route::from_row(&route);
        let enc: String = url::form_urlencoded::byte_serialize(c.str("upstream_gen").as_bytes()).collect();
        let url = format!("{}/generation?id={enc}", route.str("base_url").trim_end_matches('/'));
        let mut rb = client.get(url).timeout(std::time::Duration::from_secs(30));
        for (k, v) in crate::proxy::credentials::fixed_headers(&rt, None).await {
            rb = rb.header(k, v);
        }
        let Ok(resp) = rb.send().await else { continue };
        let status = resp.status().as_u16();
        let body = Some(crate::proxy::util::err_body_bytes(resp).await);
        if status != 200 {
            db::ex(BUMP, &[&gid]);
            continue;
        }
        let (gd, tc) = parse_gen(body.as_deref().unwrap_or(&[]));
        let mut up = if tc > 0.0 { core::upstream_cost(&rt, &json!({"cost": tc})) } else { None };
        if tc > 0.0 && up.is_none_or(|u| u == 0.0) {
            up = Some(tc); // nie 0 berechnen, wenn der Upstream etwas berechnet hat
        }
        let up = up.filter(|u| *u != 0.0);
        let u = db::q1(
            "SELECT media_kind, cost, cost_input, cost_cache_read, cost_cache_write, cost_output FROM usage WHERE gen_id=? ORDER BY id DESC LIMIT 1",
            &[&gid],
        );
        if let Some(u) = u.filter(|u| !truthy(u.get("media_kind").unwrap_or(&Value::Null))) {
            // Text-Request ohne usage (Abbruch/Fehler) wurde geschätzt abgerechnet → auf die echten Kosten setzen, in BEIDE
            // Richtungen. 0 $ laut OpenRouter erst nach dem 2. Abruf glauben – /generation ist anfangs manchmal noch leer.
            if gd && (tc > 0.0 || c.i64("tries") >= 1) {
                let amt = up.map(ceil8).unwrap_or(0.0);
                let old = u.f64("cost");
                let k = if old > 0.0 { amt / old } else { 0.0 };
                let part = |x: &str| round_py(u.f64(x) * k, 10);
                db::ex(
                    "UPDATE usage SET cost=?, upstream_cost=?, cost_input=?, cost_cache_read=?, cost_cache_write=?, cost_output=? WHERE gen_id=?",
                    &[&amt, &up.unwrap_or(0.0), &part("cost_input"), &part("cost_cache_read"), &part("cost_cache_write"), &part("cost_output"), &gid],
                );
                if (amt - old).abs() > 1e-9 {
                    db::audit("text_cost_fix", json!({"gen": gid, "charged": old, "real": amt}), None);
                }
                db::ex("UPDATE cost_checks SET done=1 WHERE gen_id=?", &[&gid]);
                n += 1;
            } else {
                db::ex(BUMP, &[&gid]);
            }
            continue;
        }
        let charged = c.f64("charged");
        match up {
            Some(upv) if ceil8(upv) > charged + 1e-12 => {
                let amt = ceil8(upv);
                db::ex("UPDATE usage SET cost=?, cost_output=?, upstream_cost=? WHERE gen_id=?", &[&amt, &amt, &upv, &gid]);
                db::audit("media_cost_fix", json!({"gen": gid, "charged": charged, "real": amt}), None);
            }
            Some(upv) => {
                db::ex("UPDATE usage SET upstream_cost=? WHERE gen_id=?", &[&upv, &gid]);
            }
            None => {}
        }
        db::ex("UPDATE cost_checks SET done=1 WHERE gen_id=?", &[&gid]);
        n += 1;
    }
    n
}

/// `g.json().get("data") or {}` + `float(gd.get("total_cost") or 0)`; Fehler → ({}, 0).
fn parse_gen(raw: &[u8]) -> (bool, f64) {
    let Ok(v) = serde_json::from_slice::<Value>(raw) else { return (false, 0.0) };
    let Some(d) = v.as_object() else { return (false, 0.0) };
    let gd = d.get("data").filter(|x| truthy(x)).cloned().unwrap_or_else(|| json!({}));
    let tc_v = gd.get("total_cost").filter(|x| truthy(x));
    let tc = match tc_v {
        None => 0.0,
        Some(x) => match py_float(x) {
            Some(f) => f,
            None => return (false, 0.0),
        },
    };
    (truthy(&gd), tc)
}
