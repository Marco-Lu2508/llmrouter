//! /org/u/{uid}: Monatsverlauf, Modelle, letzte Requests, Keys; Limits + Key-Sperre für Führungskräfte.

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use serde_json::{Value, json};
use std::collections::HashMap;

use super::helpers;
use crate::core;
use crate::db::{self, RowExt};
use crate::ext::org::{budget, model, scope};
use crate::pages::ctx_of;
use crate::ui::{ReqInfo, go, need_user, render};

fn form_month(f: &[(String, String)]) -> String {
    helpers::fget(f, "month").filter(|m| helpers::valid_month(m)).unwrap_or("").to_string()
}

/// GET /org/u/{uid}?m=YYYY-MM – 404 außerhalb des Bereichs oder bei ausgeschalteter Einzelauswertung.
pub async fn user_page(req: ReqInfo, Path(uid): Path<i64>) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !crate::ext::org::departments_on() {
        return helpers::not_found(&req, &u, &s);
    }
    let sc = scope(&u);
    let Some(target) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return helpers::not_found(&req, &u, &s);
    };
    if !sc.can_view_user(&target) || !helpers::detail_allowed(&sc) {
        return helpers::not_found(&req, &u, &s);
    }
    let month = helpers::month_param(&req);
    let view = sc.sql_view("department_id");
    let billed = budget::OK_ROWS;

    // Monatsverlauf (nur gestempelte Zeilen im eigenen Bereich), auf die letzten 12 Monate aufgefüllt
    let mut by_month: HashMap<String, (f64, i64, i64)> = HashMap::new();
    for r in db::q(
        &format!(
            "SELECT month m, COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n \
             FROM usage WHERE user_id=? AND {view} AND {billed} GROUP BY month"
        ),
        &[&uid],
    ) {
        by_month.insert(r.str("m").to_string(), (r.f64("c"), r.i64("t"), r.i64("n")));
    }
    let series: Vec<Value> = helpers::months_back(&month, 12)
        .iter()
        .map(|m| {
            let (c, t, n) = by_month.get(m).copied().unwrap_or((0.0, 0, 0));
            json!({"m": m, "cost": c, "tokens": t, "requests": n})
        })
        .collect();

    let agg = db::q1(
        &format!(
            "SELECT COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n \
             FROM usage WHERE user_id=? AND {view} AND month=? AND {billed}"
        ),
        &[&uid, &month],
    )
    .unwrap_or_default();

    let models = helpers::arr(db::q(
        &format!(
            "SELECT model, COUNT(*) n, COALESCE(SUM(prompt_tokens),0) pt, COALESCE(SUM(completion_tokens),0) ct, \
             COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND {view} AND month=? AND {billed} \
             GROUP BY model ORDER BY c DESC, n DESC LIMIT 10"
        ),
        &[&uid, &month],
    ));
    // Keine Inhalte – nur Zeit, Modell, Kosten, Status der letzten 50 Requests.
    let recent = helpers::arr(db::q(
        &format!("SELECT id, ts, model, cost, status FROM usage WHERE user_id=? AND {view} ORDER BY id DESC LIMIT 50"),
        &[&uid],
    ));
    let keys = helpers::arr(db::q(
        "SELECT id, name, prefix, active, org_disabled, last_used_at, created_at FROM api_keys WHERE user_id=? ORDER BY id DESC",
        &[&uid],
    ));
    let dept = target.opt_i64("department_id").and_then(model::get);

    let ctx = ctx_of(vec![
        ("x", helpers::public_user(&target)),
        ("dept", dept.map(Value::Object).unwrap_or(Value::Null)),
        ("month", json!(month)),
        ("prev_m", json!(core::prev_month(&month))),
        ("next_m", json!(core::next_month(&month))),
        ("cost", json!(agg.f64("c"))),
        ("tokens", json!(agg.i64("t"))),
        ("requests", json!(agg.i64("n"))),
        ("series", Value::Array(series)),
        ("models", models),
        ("recent", recent),
        ("keys", keys),
        ("can_manage", json!(sc.can_manage_user(&target))),
    ]);
    render(&req, "ext/org/user.html", Some(&u), Some(&s), 200, ctx)
}

/// POST /org/u/{uid}/limits – nur `can_manage_user`; leer = kein Limit.
pub async fn limits_save(req: ReqInfo, Path(uid): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, s) = match need_user(&req, false, helpers::fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let sc = scope(&u);
    let Some(target) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return helpers::not_found(&req, &u, &s);
    };
    let m = form_month(&f);
    let here = format!("/org/u/{uid}?m={}", if m.is_empty() { core::month_of(None) } else { m });
    // Datenschutz-Modus: ohne Personen-Einsicht auch keine Personen-Aktionen (wie GET → 404)
    if !sc.can_view_user(&target) || !helpers::detail_allowed(&sc) {
        return helpers::not_found(&req, &u, &s);
    }
    if !sc.can_manage_user(&target) {
        return helpers::forbidden();
    }
    let cost = match helpers::opt_cost(&helpers::fstr(&f, "monthly_cost_limit"), 1.0e6) {
        Ok(v) => v,
        Err(e) => return go(&here, None, Some(&e)),
    };
    let tokens = match helpers::opt_tokens(&helpers::fstr(&f, "monthly_token_limit"), 1_000_000_000_000) {
        Ok(v) => v,
        Err(e) => return go(&here, None, Some(&e)),
    };
    // Nicht-Admins (dept_manager) dürfen bestehende engere Limits nicht lockern oder entfernen.
    if u.str("role") != "admin" {
        if let Some(cur_c) = target.opt_f64("monthly_cost_limit").filter(|x| *x > 0.0)
            && cost.is_none_or(|w| w > cur_c)
        {
            return go(&here, None, Some("Kosten-Limit darf nicht über das gesetzte Limit erhöht oder entfernt werden"));
        }
        if let Some(cur_t) = target.opt_i64("monthly_token_limit").filter(|x| *x > 0)
            && tokens.is_none_or(|w| w > cur_t)
        {
            return go(&here, None, Some("Token-Limit darf nicht über das gesetzte Limit erhöht oder entfernt werden"));
        }
    }
    db::ex("UPDATE users SET monthly_cost_limit=?, monthly_token_limit=? WHERE id=?", &[&cost, &tokens, &uid]);
    db::audit(
        "org_user_limits",
        json!({"user": uid, "cost_limit": cost, "token_limit": tokens}),
        Some(u.i64("id")),
    );
    go(&here, Some("Limits gespeichert"), None)
}

/// POST /org/keys/{kid}/toggle – Key sperren/entsperren (`org_disabled`); Besitzer muss verwaltbar sein.
pub async fn key_toggle(req: ReqInfo, Path(kid): Path<i64>, body: Bytes) -> Response {
    let f = crate::ui::req::parse_urlencoded(&body);
    let (u, s) = match need_user(&req, false, helpers::fget(&f, "csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let sc = scope(&u);
    let Some(key) = db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]) else {
        return helpers::not_found(&req, &u, &s);
    };
    let owner_id = key.i64("user_id");
    let Some(owner) = db::q1("SELECT * FROM users WHERE id=?", &[&owner_id]) else {
        return helpers::not_found(&req, &u, &s);
    };
    let m = form_month(&f);
    let here = format!("/org/u/{owner_id}?m={}", if m.is_empty() { core::month_of(None) } else { m });
    if !sc.can_view_user(&owner) || !helpers::detail_allowed(&sc) {
        return helpers::not_found(&req, &u, &s);
    }
    if !sc.can_manage_user(&owner) {
        return helpers::forbidden();
    }
    db::ex("UPDATE api_keys SET org_disabled=1-org_disabled WHERE id=?", &[&kid]);
    let now_disabled = db::q1("SELECT org_disabled FROM api_keys WHERE id=?", &[&kid]).is_some_and(|r| r.bool("org_disabled"));
    db::audit("org_key_toggle", json!({"key": kid, "user": owner_id, "org_disabled": now_disabled}), Some(u.i64("id")));
    go(&here, Some(if now_disabled { "Key gesperrt" } else { "Key entsperrt" }), None)
}
