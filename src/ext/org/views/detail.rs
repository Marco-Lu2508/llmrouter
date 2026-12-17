//! /org/d/{id}: Kennzahlen, 12 Monate, Top-Modelle, Unterabteilungen, Mitglieder, Budget-Formular.

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value, json};

use super::helpers;
use crate::core;
use crate::db::{self, RowExt};
use crate::ext::org::{budget, model, scope, scope::sql_in};
use crate::pages::ctx_of;
use crate::ui::{ReqInfo, go, need_user, render};

/// GET /org/d/{id}?m=YYYY-MM – 404, wenn der Nutzer die Abteilung nicht sehen darf.
pub async fn dept_page(req: ReqInfo, Path(id): Path<i64>) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !crate::ext::org::org_mode_enabled() {
        return helpers::not_found(&req, &u, &s);
    }
    let sc = scope(&u);
    let Some(dept) = model::get(id) else {
        return helpers::not_found(&req, &u, &s);
    };
    if !sc.can_view(id) {
        return helpers::not_found(&req, &u, &s);
    }
    let month = helpers::month_param(&req);
    let detail_ok = helpers::detail_allowed(&sc);
    let sub = model::subtree(id);
    let sub_in = sql_in(&sub);
    let usage = budget::usage_of(&sub, &month);
    let prev = budget::usage_of(&sub, &core::prev_month(&month));
    let members_n = db::q1(&format!("SELECT COUNT(*) n FROM users WHERE department_id IN {sub_in}"), &[])
        .map(|r| r.i64("n"))
        .unwrap_or(0);
    // Datenschutz-Modus: zu kleine Abteilungen ohne Zahlen (Summe wäre = Kosten einzelner Personen)
    let min = helpers::min_group(&sc);
    let masked = min > 0 && members_n < min;
    let (usage, prev) = if masked { (budget::DeptUsage::default(), budget::DeptUsage::default()) } else { (usage, prev) };

    let months12: Vec<Value> = helpers::months_back(&month, if masked { 0 } else { 12 })
        .iter()
        .map(|m| {
            let x = budget::usage_of(&sub, m);
            json!({"m": m, "cost": x.cost, "tokens": x.tokens, "requests": x.requests})
        })
        .collect();

    let top_models = if masked { Value::Array(vec![]) } else { helpers::arr(db::q(
        &format!(
            "SELECT model, COUNT(*) n, COALESCE(SUM(prompt_tokens),0) pt, COALESCE(SUM(completion_tokens),0) ct, \
             COALESCE(SUM(cost),0) c FROM usage WHERE department_id IN {sub_in} AND month=? AND {} \
             GROUP BY model ORDER BY c DESC, n DESC LIMIT 10",
            budget::OK_ROWS
        ),
        &[&month],
    )) };

    let children: Vec<Value> = db::q("SELECT * FROM departments WHERE parent_id=? ORDER BY name COLLATE NOCASE", &[&id])
        .into_iter()
        .filter(|c| sc.can_view(c.i64("id")))
        .map(|c| {
            let csub = model::subtree(c.i64("id"));
            if min > 0 && helpers::members_in(&csub) < min {
                return json!({"d": c, "masked": true});
            }
            let cu = budget::usage_of(&csub, &month);
            json!({"d": c, "cost": cu.cost, "tokens": cu.tokens, "requests": cu.requests})
        })
        .collect();

    let members: Vec<Value> = if detail_ok {
        db::q(&format!("SELECT * FROM users WHERE department_id IN {sub_in} ORDER BY name COLLATE NOCASE, email"), &[])
            .into_iter()
            .map(|m| {
                let uid = m.i64("id");
                let cost = db::q1(
                    &format!(
                        "SELECT COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND month=? \
                         AND department_id IN {sub_in} AND {}",
                        budget::OK_ROWS
                    ),
                    &[&uid, &month],
                )
                .map(|r| r.f64("c"))
                .unwrap_or(0.0);
                let nkeys = db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND active=1", &[&uid])
                    .map(|r| r.i64("n"))
                    .unwrap_or(0);
                let last = db::q1(
                    &format!("SELECT MAX(ts) t FROM usage WHERE user_id=? AND department_id IN {sub_in}",),
                    &[&uid],
                )
                .and_then(|r| r.opt_f64("t"));
                json!({"u": helpers::public_user(&m), "cost": cost, "nkeys": nkeys, "last": last})
            })
            .collect()
    } else {
        Vec::new()
    };

    let ancestors: Vec<Value> = model::ancestors(id)
        .iter()
        .rev()
        .filter(|a| sc.can_view(**a))
        .filter_map(|a| model::get(*a))
        .map(Value::Object)
        .collect();

    // Modell-Regeln dieser Abteilung inkl. geerbter (nur Anzeige; Bearbeiten nur unter /admin/org).
    let parse_pats = |raw: Option<&str>| -> Vec<Value> {
        raw.and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
    };
    let mut model_rules: Vec<Value> = Vec::new();
    for aid in model::ancestors(id).iter().rev() {
        if let Some(ad) = model::get(*aid) {
            model_rules.push(json!({
                "id": ad.i64("id"),
                "name": ad.str("name"),
                "allowed": parse_pats(ad.opt_str("allowed_models").filter(|s| !s.is_empty())),
                "blocked": parse_pats(ad.opt_str("blocked_models").filter(|s| !s.is_empty())),
                "tiers": parse_pats(ad.opt_str("allowed_tiers").filter(|s| !s.is_empty())),
                "required_geo": ad.opt_str("required_geo").filter(|s| !s.trim().is_empty()).unwrap_or(""),
                "keys_self_service": ad.opt_str("keys_self_service").filter(|s| !s.trim().is_empty()).unwrap_or(""),
                "max_keys": ad.opt_i64("max_keys_per_user"),
            }));
        }
    }

    let ctx = ctx_of(vec![
        ("d", Value::Object(dept.clone())),
        ("month", json!(month)),
        ("prev_m", json!(core::prev_month(&month))),
        ("next_m", json!(core::next_month(&month))),
        ("cost", json!(usage.cost)),
        ("tokens", json!(usage.tokens)),
        ("requests", json!(usage.requests)),
        ("prev_cost", json!(prev.cost)),
        ("delta_pct", json!(helpers::delta_pct(usage.cost, prev.cost))),
        ("budget", helpers::budget_view(&dept, usage.cost, usage.tokens)),
        ("months12", Value::Array(months12)),
        ("top_models", top_models),
        ("children", Value::Array(children)),
        ("members", Value::Array(members)),
        ("members_n", json!(members_n)),
        ("detail_allowed", json!(detail_ok)),
        ("masked", json!(masked)),
        ("min_group", json!(min)),
        ("can_budget", json!(sc.can_set_budget())),
        ("ancestors", Value::Array(ancestors)),
        ("model_rules", Value::Array(model_rules)),
    ]);
    render(&req, "ext/org/dept.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /org/d/{id}/budget – nur Admin/Finanzen (`can_set_budget`), sonst 404 (fremd) bzw. 403.
pub async fn budget_save(req: ReqInfo, Path(id): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, _s) = match need_user(&req, false, helpers::fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let sc = scope(&u);
    let Some(dept) = model::get(id) else {
        return helpers::not_found(&req, &u, &_s);
    };
    let month = helpers::fget(&f, "month").filter(|m| helpers::valid_month(m)).unwrap_or("").to_string();
    let month = if month.is_empty() { core::month_of(None) } else { month };
    let here = format!("/org/d/{id}?m={month}");
    if !sc.can_view(id) {
        return helpers::not_found(&req, &u, &_s);
    }
    if !sc.can_set_budget() {
        return helpers::forbidden();
    }
    let cost = match helpers::opt_cost(&helpers::fstr(&f, "monthly_cost_limit"), 1.0e7) {
        Ok(v) => v,
        Err(e) => return go(&here, None, Some(&e)),
    };
    let tokens = match helpers::opt_tokens(&helpers::fstr(&f, "monthly_token_limit"), 1_000_000_000_000) {
        Ok(v) => v,
        Err(e) => return go(&here, None, Some(&e)),
    };
    let warn = match helpers::warn_pct(&helpers::fstr(&f, "budget_warn_pct"), dept.i64("budget_warn_pct")) {
        Ok(v) => v,
        Err(e) => return go(&here, None, Some(&e)),
    };
    let cc_raw: String = helpers::fstr(&f, "cost_center").chars().filter(|c| !c.is_control()).take(40).collect();
    let cc = cc_raw.trim();
    let cc_v: Option<String> = if cc.is_empty() { None } else { Some(cc.to_string()) };
    db::ex(
        "UPDATE departments SET monthly_cost_limit=?, monthly_token_limit=?, budget_warn_pct=?, cost_center=? WHERE id=?",
        &[&cost, &tokens, &warn, &cc_v, &id],
    );
    budget::invalidate();
    db::audit(
        "org_budget",
        json!({"dept": id, "cost_limit": cost, "token_limit": tokens, "warn_pct": warn, "cost_center": cc_v}),
        Some(u.i64("id")),
    );
    go(&here, Some("Budget gespeichert"), None)
}
