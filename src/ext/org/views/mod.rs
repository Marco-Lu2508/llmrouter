//! /org – Übersicht über den eigenen Bereich (Kopfzahlen, Karten je Abteilung, 6-Monats-Balken).
//! Jede Abfrage läuft über `Scope::sql_view(..)`, Karten über Teilbäume sichtbarer Abteilungen.

use axum::Router;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::core;
use crate::db::{self, RowExt};
use crate::ext::org::{budget, model, scope};
use crate::ui::{ReqInfo, need_user, render};

mod detail;
mod export;
mod helpers;
mod user;

pub use detail::{budget_save, dept_page};
pub use export::export_csv;
pub use user::{key_toggle, limits_save, user_page};
pub fn router() -> Router<crate::state::AppState> {
    Router::new()
        .route("/org", get(overview))
        .route("/org/d/{id}", get(dept_page))
        .route("/org/d/{id}/budget", post(budget_save))
        .route("/org/u/{uid}", get(user_page))
        .route("/org/u/{uid}/limits", post(limits_save))
        .route("/org/keys/{kid}/toggle", post(key_toggle))
        .route("/org/export.csv", get(export_csv))
}

/// Karte einer Abteilung (oder „ohne Abteilung“ mit `dept_id=0`): Verbrauch, Budget, 6 Monate.
fn dept_card(dept_id: i64, month: &str, min: i64) -> Value {
    if dept_id > 0 && min > 0 {
        let n = helpers::members_in(&model::subtree(dept_id));
        if n < min {
            let dj = model::get(dept_id).map(Value::Object).unwrap_or_else(|| json!({"id": dept_id, "name": "Abteilung"}));
            return json!({"d": dj, "masked": true, "members": n, "min": min});
        }
    }
    let prev = core::prev_month(month);
    let (d_json, usage, prev_cost, members, series) = if dept_id > 0 {
        let dept = model::get(dept_id);
        let sub = model::subtree(dept_id);
        let u = budget::usage_of(&sub, month);
        let pc = budget::usage_of(&sub, &prev).cost;
        let n = db::q1(
            &format!("SELECT COUNT(*) n FROM users WHERE department_id IN {}", scope::sql_in(&sub)),
            &[],
        )
        .map(|r| r.i64("n"))
        .unwrap_or(0);
        let ser: Vec<Value> = helpers::months_back(month, 6)
            .iter()
            .map(|m| {
                let x = budget::usage_of(&sub, m);
                json!({"m": m, "cost": x.cost, "tokens": x.tokens, "requests": x.requests})
            })
            .collect();
        let dj = dept.map(Value::Object).unwrap_or_else(|| json!({"id": dept_id, "name": "Abteilung"}));
        (dj, u, pc, n, ser)
    } else {
        let agg = |m: &str| {
            db::q1(
                &format!(
                    "SELECT COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n \
                     FROM usage WHERE department_id IS NULL AND month=? AND {}",
                    budget::OK_ROWS
                ),
                &[&m],
            )
            .unwrap_or_default()
        };
        let r = agg(month);
        let u = budget::DeptUsage { cost: r.f64("c"), tokens: r.i64("t"), requests: r.i64("n") };
        let pc = agg(&prev).f64("c");
        let n = db::q1("SELECT COUNT(*) n FROM users WHERE department_id IS NULL", &[]).map(|r| r.i64("n")).unwrap_or(0);
        let ser: Vec<Value> = helpers::months_back(month, 6)
            .iter()
            .map(|m| {
                let x = agg(m);
                json!({"m": m, "cost": x.f64("c"), "tokens": x.i64("t"), "requests": x.i64("n")})
            })
            .collect();
        (json!({"id": 0, "name": "Ohne Abteilung"}), u, pc, n, ser)
    };
    let max = series.iter().filter_map(|s| s.get("cost").and_then(Value::as_f64)).fold(0.0f64, f64::max);
    let bv = if dept_id > 0 {
        let dept = model::get(dept_id).unwrap_or_default();
        helpers::budget_view(&dept, usage.cost, usage.tokens)
    } else {
        json!({"pct": null, "bar": null, "warn": false})
    };
    json!({
        "d": d_json, "cost": usage.cost, "tokens": usage.tokens, "requests": usage.requests,
        "members": members, "prev_cost": prev_cost,
        "delta_pct": helpers::delta_pct(usage.cost, prev_cost),
        "budget_pct": bv.get("pct").cloned().unwrap_or(Value::Null),
        "budget_bar": bv.get("bar").cloned().unwrap_or(Value::Null),
        "budget_warn": bv.get("warn").cloned().unwrap_or(json!(false)),
        "limit_cost": bv.get("limit_cost").cloned().unwrap_or(Value::Null),
        "limit_tokens": bv.get("limit_tokens").cloned().unwrap_or(Value::Null),
        "series": series, "series_max": max,
    })
}

/// GET /org?m=YYYY-MM
pub async fn overview(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if !crate::ext::org::org_mode_enabled() {
        return helpers::not_found(&req, &u, &s);
    }
    let sc = scope(&u);
    if !sc.any() {
        return helpers::not_found(&req, &u, &s);
    }
    let month = helpers::month_param(&req);
    let view = sc.sql_view("department_id");
    let tot = db::q1(
        &format!(
            "SELECT COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n \
             FROM usage WHERE {view} AND month=? AND {}",
            budget::OK_ROWS
        ),
        &[&month],
    )
    .unwrap_or_default();
    let members = db::q1(&format!("SELECT COUNT(*) n FROM users WHERE {view}"), &[])
        .map(|r| r.i64("n"))
        .unwrap_or(0);
    let min = helpers::min_group(&sc);
    let cards: Vec<Value> = sc.dept_ids().iter().map(|id| dept_card(*id, &month, min)).collect();
    let no_dept = if sc.all { Some(dept_card(0, &month, 0)) } else { None };
    // eine verdeckte Abteilung → keine Gesamtsummen (Differenz würde sie verraten)
    let tot_masked = cards.iter().any(|c| c.get("masked").and_then(Value::as_bool) == Some(true));
    let ctx = crate::pages::ctx_of(vec![
        ("month", json!(month)),
        ("prev_m", json!(core::prev_month(&month))),
        ("next_m", json!(core::next_month(&month))),
        ("tot_cost", json!(tot.f64("c"))),
        ("tot_tokens", json!(tot.i64("t"))),
        ("tot_requests", json!(tot.i64("n"))),
        ("tot_members", json!(members)),
        ("tot_masked", json!(tot_masked)),
        ("min_group", json!(min)),
        ("cards", Value::Array(cards)),
        ("no_dept", no_dept.unwrap_or(Value::Null)),
        ("detail_allowed", json!(helpers::detail_allowed(&sc))),
        ("can_budget", json!(sc.can_set_budget())),
    ]);
    render(&req, "ext/org/overview.html", Some(&u), Some(&s), 200, ctx)
}
