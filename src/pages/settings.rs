//! Nutzerbereich: Credits, Aktivität, Batches, Konto, Passwort, Legacy-Redirects.
use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::Path;
use axum::response::Response;
use minijinja::Value;
use serde_json::{Value as J, json};

use super::{Form, json_resp, redirect_code, set_session, unprocessable};
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::security::{hash_password_async, verify_password_async};
use crate::ui::{self, ReqInfo, go, hit, json_value, need_user, throttled};

pub async fn activity_legacy(req: ReqInfo) -> Response {
    let qs = req.query_string();
    redirect_code(&format!("/settings/activity{}", if qs.is_empty() { String::new() } else { format!("?{qs}") }), 301)
}

pub async fn settings_root() -> Response {
    redirect_code("/settings/credits", 302)
}

fn int_map(items: Vec<(String, J)>) -> Value {
    Value::from(items.into_iter().map(|(k, v)| (Value::from(k), json_value(v))).collect::<std::collections::BTreeMap<Value, Value>>())
}

/// GET /settings/credits
pub async fn credits_page(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    let (ok, why) = core::access_state(&u);
    let post = core::billing_mode() == "postpaid";
    let internal = core::billing_mode() == "internal";
    let dept = u.opt_i64("department_id").and_then(crate::ext::org::model::get);
    let dept_budget = dept.as_ref().and_then(|d| {
        let cur = core::month_of(None);
        for did in crate::ext::org::model::ancestors(d.i64("id")) {
            let a = crate::ext::org::model::get(did)?;
            let lc = a.opt_f64("monthly_cost_limit").filter(|x| *x > 0.0);
            let lt = a.opt_i64("monthly_token_limit").filter(|x| *x > 0);
            if lc.is_none() && lt.is_none() {
                continue;
            }
            let usg = crate::ext::org::budget::subtree_usage(did, &cur);
            let pct = match (lc, lt) {
                (Some(l), _) if l > 0.0 => usg.cost / l * 100.0,
                (_, Some(l)) if l > 0 => usg.tokens as f64 / l as f64 * 100.0,
                _ => 0.0,
            };
            return Some(json!({"dept": a, "cost": usg.cost, "tokens": usg.tokens, "requests": usg.requests,
                                "limit_cost": lc, "limit_tokens": lt, "warn_pct": a.i64("budget_warn_pct"), "pct": pct}));
        }
        None
    });
    let months = core::month_range(&core::month_of(None), 9, if post { 0 } else { 2 });
    let paid: Vec<(String, J)> = db::q("SELECT * FROM payments WHERE user_id=?", &[&uid]).into_iter().map(|p| (p.str("month").to_string(), J::Object(p))).collect();
    let bills: Vec<(String, J)> = months.iter().map(|m| (m.clone(), J::Object(core::month_bill(&u, m)))).collect();
    let hist = db::q(
        "SELECT month, COUNT(*) n, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COALESCE(SUM(cost),0) c FROM usage \
         WHERE user_id=? AND status<400 GROUP BY month ORDER BY month DESC LIMIT 12",
        &[&uid],
    );
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    c.insert("ok".into(), Value::from(ok));
    c.insert("why".into(), Value::from(why));
    c.insert("usage".into(), json_value(J::Object(core::month_usage(uid, None))));
    c.insert("months".into(), json_value(json!(months)));
    c.insert("paid".into(), int_map(paid));
    c.insert("hist".into(), json_value(J::Array(hist.into_iter().map(J::Object).collect())));
    c.insert("bills".into(), int_map(bills));
    c.insert("post".into(), Value::from(post));
    c.insert("internal".into(), Value::from(internal));
    c.insert("dept".into(), dept.map(J::Object).map(json_value).unwrap_or(Value::from(())));
    c.insert("dept_budget".into(), dept_budget.map(json_value).unwrap_or(Value::from(())));
    c.insert("open_months".into(), json_value(json!(core::open_months(&u))));
    c.insert("rate".into(), Value::from(core::eur_rate()));
    ui::render_v(&req, "settings/credits.html", Some(&u), Some(&s), 200, c)
}

fn qint(req: &ReqInfo, k: &str, default: i64) -> Result<i64, Response> {
    match req.query_param(k) {
        None => Ok(default),
        Some(v) => v.trim().parse::<i64>().map_err(|_| {
            json_resp(422, &json!({"detail": [{"type": "int_parsing", "loc": ["query", k], "msg": "Input should be a valid integer, unable to parse string as an integer", "input": v}]}))
        }),
    }
}

/// GET /settings/activity
pub async fn activity(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (key, page, days) = match (qint(&req, "key", 0), qint(&req, "page", 1), qint(&req, "days", 30)) {
        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    let model = req.query_param("model").unwrap_or("").to_string();
    let days = if matches!(days, 1 | 7 | 30 | 90) { days } else { 30 };
    let uid = u.i64("id");
    let since = db::now() - days as f64 * 86400.0;
    let mut where_: Vec<&str> = vec!["user_id=?", "ts>=?"];
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(uid), Box::new(since)];
    if !model.is_empty() {
        where_.push("model=?");
        args.push(Box::new(model.clone()));
    }
    if key != 0 {
        where_.push("key_id=?");
        args.push(Box::new(key));
    }
    let w = where_.join(" AND ");
    let per = 50i64;
    let a = |extra: Vec<Box<dyn rusqlite::ToSql>>| -> Vec<Box<dyn rusqlite::ToSql>> {
        let mut v: Vec<Box<dyn rusqlite::ToSql>> = args.iter().map(|b| clone_arg(b.as_ref())).collect();
        v.extend(extra);
        v
    };
    let refs = |v: &Vec<Box<dyn rusqlite::ToSql>>| -> Vec<*const dyn rusqlite::ToSql> { v.iter().map(|b| b.as_ref() as *const dyn rusqlite::ToSql).collect() };
    let _ = refs;
    let q = |sql: &str, extra: Vec<Box<dyn rusqlite::ToSql>>| -> Vec<Row> {
        let v = a(extra);
        let r: Vec<&dyn rusqlite::ToSql> = v.iter().map(|b| b.as_ref()).collect();
        db::q(sql, &r)
    };
    let off = (page.max(1) - 1) * per;
    // `+ts`: zwingt SQLite auf den Index (user_id, id) – sonst sortiert es 25 k Zeilen (60 ms); Ergebnis identisch
    let w_page = w.replacen("ts>=?", "+ts>=?", 1);
    let rows = q(
        &format!(
            "SELECT x.*, CASE WHEN x.status>=400 THEN {} END rescued_by FROM usage x WHERE {w_page} ORDER BY x.id DESC LIMIT ? OFFSET ?",
            crate::core::RESCUED_BY_SQL
        ),
        vec![Box::new(per), Box::new(off)],
    );
    let total = q(&format!("SELECT COUNT(*) n FROM usage WHERE {w}"), vec![]).first().map(|r| r.i64("n")).unwrap_or(0);
    let billed = "(status<400 OR completion_tokens>0)";
    let sums = "COUNT(*) n, COALESCE(SUM(prompt_tokens),0) pt, COALESCE(SUM(completion_tokens),0) ct, COALESCE(SUM(cost),0) c, \
                COALESCE(SUM(cached_tokens),0) cr, COALESCE(SUM(cache_write_tokens),0) cw, \
                COALESCE(SUM(cost_input),0) ci, COALESCE(SUM(cost_cache_read),0) ccr, COALESCE(SUM(cost_cache_write),0) ccw, \
                COALESCE(SUM(cost_output),0) co";
    let mut agg = q(&format!("SELECT {sums} FROM usage WHERE {w} AND {billed}"), vec![]).into_iter().next().unwrap_or_default();
    let (pt, cr, cw) = (agg.i64("pt"), agg.i64("cr"), agg.i64("cw"));
    agg.insert("hit".into(), if pt != 0 { json!(cr as f64 / pt as f64) } else { J::Null });
    agg.insert("plain".into(), json!((pt - cr - cw).max(0)));
    let wu: Vec<String> = where_.iter().map(|x| format!("u.{x}")).collect();
    let sv = q(
        &format!(
            "SELECT COALESCE(SUM((u.cached_tokens + u.cache_write_tokens) * r.price_in / 1e6 - u.cost_cache_read - u.cost_cache_write),0) s FROM usage u \
             LEFT JOIN routes r ON r.id=u.route_id WHERE {} AND (u.status<400 OR u.completion_tokens>0)",
            wu.join(" AND ")
        ),
        vec![],
    );
    let saved = sv.first().map(|r| r.f64("s")).unwrap_or(0.0);
    agg.insert("saved".into(), json!(saved.max(0.0)));
    let routing = q(
        &format!(
            "SELECT route_why why, COUNT(*) n, COALESCE(SUM(MAX(COALESCE(est_route,0) - COALESCE(est_best,0), 0)),0) extra, MAX(route_note) note \
             FROM usage WHERE {w} AND {billed} AND route_why IS NOT NULL GROUP BY route_why ORDER BY n DESC"
        ),
        vec![],
    );
    let custom = |r: &Row| matches!(r.str("why"), "sort" | "order");
    agg.insert("route_extra".into(), json!(routing.iter().filter(|r| custom(r)).map(|r| r.f64("extra")).sum::<f64>()));
    agg.insert("route_n".into(), json!(routing.iter().map(|r| r.i64("n")).sum::<i64>()));
    agg.insert("route_custom".into(), json!(routing.iter().filter(|r| custom(r)).map(|r| r.i64("n")).sum::<i64>()));
    agg.insert("route_note".into(), routing.iter().find(|r| custom(r)).and_then(|r| r.get("note").cloned()).unwrap_or(J::Null));
    agg.insert("routing".into(), J::Array(routing.into_iter().map(J::Object).collect()));
    let mut bymodel = q(&format!("SELECT model, {sums}, AVG(tps) tps FROM usage WHERE {w} AND {billed} GROUP BY model ORDER BY c DESC, n DESC"), vec![]);
    for r in bymodel.iter_mut() {
        let (p, c) = (r.i64("pt"), r.i64("cr"));
        r.insert("hit".into(), if p != 0 { json!(c as f64 / p as f64) } else { J::Null });
    }
    // Tagesreihe gestapelt nach Modell (Spend, Tokens, Requests)
    let now_l = core::now_local();
    let labels: Vec<String> = (0..days).rev().map(|i| (now_l - chrono::Duration::days(i)).format("%Y-%m-%d").to_string()).collect();
    // direkt typisiert scannen statt Row-Map je Zeile (bis zu 25 k Zeilen)
    let drows: Vec<(f64, String, f64, f64)> = {
        let v = a(vec![]);
        let r: Vec<&dyn rusqlite::ToSql> = v.iter().map(|b| b.as_ref()).collect();
        db::scan(
            &format!("SELECT ts, model, cost, prompt_tokens+completion_tokens t FROM usage WHERE {w} AND status<400"),
            &r,
            |x| Ok((x.get(0)?, x.get::<_, Option<String>>(1)?.unwrap_or_default(), x.get(2)?, x.get::<_, i64>(3)? as f64)),
        )
    };
    let top: Vec<String> = bymodel.iter().take(6).map(|r| r.str("model").to_string()).collect();
    let mut ser: BTreeMap<&str, BTreeMap<String, Vec<f64>>> = ["cost", "tokens", "requests"].iter().map(|k| (*k, BTreeMap::new())).collect();
    let mut fl: BTreeMap<String, std::collections::BTreeSet<usize>> = BTreeMap::new();
    let mut day_cache: Option<(i64, usize)> = None; // (Sekunde, Index) – aufeinanderfolgende Zeilen liegen meist am selben Tag
    for (ts, model, cost, t) in &drows {
        let sec = ts.floor() as i64;
        let ix = match day_cache {
            Some((s0, ix)) if s0 / 60 == sec / 60 => ix, // Tagesgrenzen liegen auf ganzen Minuten
            _ => {
                let d = crate::stats::fmt_local(*ts, "%Y-%m-%d");
                let Some(ix) = labels.iter().position(|l| *l == d) else { continue };
                day_cache = Some((sec, ix));
                ix
            }
        };
        let mk = if top.iter().any(|x| x == model) { model.clone() } else { "Andere".to_string() };
        for (k, v) in [("cost", *cost), ("tokens", *t), ("requests", 1.0)] {
            if let Some(m) = ser.get_mut(k) {
                m.entry(mk.clone()).or_insert_with(|| vec![0.0; labels.len()])[ix] += v;
                // Python: `cost or 0` → 0.0 wird zur Ganzzahl 0; nur Eimer mit Kosten ≠ 0 werden float
                if k == "cost" && v != 0.0 {
                    fl.entry(mk.clone()).or_default().insert(ix);
                }
            }
        }
    }
    let mut names = top.clone();
    if ser.values().any(|m| m.contains_key("Andere")) {
        names.push("Andere".into());
    }
    let mut charts = serde_json::Map::new();
    for (k, m) in &ser {
        let items: Vec<J> = names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let vals = m.get(n).cloned().unwrap_or_else(|| vec![0.0; labels.len()]);
                // Ganzzahlige Reihen (Tokens/Requests) bleiben Ganzzahlen wie in Python
                let fset = fl.get(n);
                let vj: Vec<J> = vals
                    .iter()
                    .enumerate()
                    .map(|(ix, v)| if *k == "cost" && fset.is_some_and(|f| f.contains(&ix)) { json!(v) } else { json!(*v as i64) })
                    .collect();
                json!({"name": n, "color": if n != "Andere" { crate::stats::palette(i) } else { "#94a3b8" }, "values": vj})
            })
            .collect();
        charts.insert(k.to_string(), J::Array(items));
    }
    let (ok, why) = core::access_state(&u);
    let models = db::q("SELECT DISTINCT model FROM usage WHERE user_id=? ORDER BY model", &[&uid]);
    let keys = db::q("SELECT id, name FROM api_keys WHERE user_id=? ORDER BY name", &[&uid]);
    let ctx = super::ctx_of(vec![
        ("ok", json!(ok)),
        ("why", json!(why)),
        ("rows", J::Array(rows.into_iter().map(J::Object).collect())),
        ("total", json!(total)),
        ("page", json!(page)),
        ("per", json!(per)),
        ("f_model", json!(model)),
        ("f_key", json!(key)),
        ("days", json!(days)),
        ("agg", J::Object(agg)),
        ("bymodel", J::Array(bymodel.into_iter().map(J::Object).collect())),
        ("labels", json!(labels.iter().map(|d| format!("{}.{}.", &d[8..10], &d[5..7])).collect::<Vec<_>>())),
        ("charts", J::Object(charts)),
        ("models", J::Array(models.into_iter().map(J::Object).collect())),
        ("keys", J::Array(keys.into_iter().map(J::Object).collect())),
    ]);
    ui::render(&req, "settings/activity.html", Some(&u), Some(&s), 200, ctx)
}

fn clone_arg(a: &dyn rusqlite::ToSql) -> Box<dyn rusqlite::ToSql> {
    use rusqlite::types::{ToSqlOutput, Value as SV, ValueRef};
    match a.to_sql() {
        Ok(ToSqlOutput::Borrowed(ValueRef::Integer(i))) | Ok(ToSqlOutput::Owned(SV::Integer(i))) => Box::new(i),
        Ok(ToSqlOutput::Borrowed(ValueRef::Real(f))) | Ok(ToSqlOutput::Owned(SV::Real(f))) => Box::new(f),
        Ok(ToSqlOutput::Borrowed(ValueRef::Text(t))) => Box::new(String::from_utf8_lossy(t).into_owned()),
        Ok(ToSqlOutput::Owned(SV::Text(t))) => Box::new(t),
        _ => Box::new(rusqlite::types::Null),
    }
}

/// GET /settings/batches
pub async fn batches_page(req: ReqInfo) -> Response {
    let (u, s) = match need_user(&req, false, None) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut rows: Vec<J> = Vec::new();
    for b in db::q("SELECT * FROM batches WHERE user_id=? ORDER BY created_at DESC LIMIT 100", &[&u.i64("id")]) {
        let c = crate::batch::objs::counts(b.str("id"));
        rows.push(json!({"b": b, "c": {"total": c.total, "ok": c.ok, "bad": c.bad, "canc": c.canc, "exp": c.exp, "err": c.err, "open": c.open}}));
    }
    ui::render(&req, "settings/batches.html", Some(&u), Some(&s), 200, super::ctx_of(vec![("rows", J::Array(rows))]))
}

/// POST /settings/batches/{bid}/cancel
pub async fn batch_cancel_ui(req: ReqInfo, Path(bid): Path<String>, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(b) = db::q1("SELECT * FROM batches WHERE id=? AND user_id=?", &[&bid, &u.i64("id")]) {
        crate::batch::objs::request_cancel(&b);
    }
    go("/settings/batches", Some("Abbruch angefordert"), None)
}

/// GET /settings/account
pub async fn account_page(req: ReqInfo) -> Response {
    match need_user(&req, false, None) {
        Err(e) => e,
        Ok((u, s)) => {
            let uid = u.i64("id");
            let has_pw = crate::security::has_password_hash(u.str("pw_hash"));
            let from_idp = u.str("auth_source").starts_with("idp:");
            let n_ids = db::q1("SELECT COUNT(*) n FROM user_identities WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
            let mut identities: Vec<J> = vec![];
            for r in db::q(
                "SELECT ui.idp_id, ui.email, ui.last_login_at, i.label FROM user_identities ui LEFT JOIN idps i ON i.id=ui.idp_id WHERE ui.user_id=? ORDER BY i.label COLLATE NOCASE",
                &[&uid],
            ) {
                // Trennen nur, wenn danach noch ein Login-Weg bleibt und der Account nicht vom IdP angelegt wurde.
                let can_unlink = !from_idp && (has_pw || n_ids > 1);
                identities.push(json!({
                    "idp_id": r.i64("idp_id"),
                    "label": r.opt_str("label").unwrap_or("Anbieter"),
                    "email": r.opt_str("email"),
                    "last_login_at": r.opt_f64("last_login_at"),
                    "can_unlink": can_unlink,
                }));
            }
            let linked: std::collections::HashSet<i64> = identities.iter().filter_map(|j| j.get("idp_id").and_then(|v| v.as_i64())).collect();
            let linkable: Vec<J> = crate::ext::idp::list(true)
                .iter()
                .filter(|i| !linked.contains(&i.id))
                .map(|i| json!({"slug": i.slug, "label": i.label, "kind": i.kind}))
                .collect();
            let mut ctx = Row::new();
            ctx.insert("identities".into(), J::Array(identities));
            ctx.insert("linkable".into(), J::Array(linkable));
            // Hinweis: welche Modelle sind für diesen Nutzer gesperrt (Nutzer- + Abteilungs-Regeln)?
            let mut blocked_hint: Vec<String> = Vec::new();
            if let Some(rules) = crate::core::models::user_rules(Some(&u)) {
                blocked_hint.extend(rules.user_block.iter().cloned());
                for (_id, _name, _allow, block) in &rules.depts {
                    for b in block {
                        if !blocked_hint.contains(b) { blocked_hint.push(b.clone()); }
                    }
                }
            }
            ctx.insert("blocked_hint".into(), J::Array(blocked_hint.into_iter().map(J::from).collect()));
            with_oidc_form_action(ui::render(&req, "settings/account.html", Some(&u), Some(&s), 200, ctx))
        }
    }
}

/// CSP-Erweiterung auf `/settings/account`: erlaubt OIDC-`form-action`-Redirects nach `POST /auth/oidc/{slug}/link`.
fn with_oidc_form_action(mut resp: Response) -> Response {
    let mut origins: Vec<String> = Vec::new();
    for r in db::q("SELECT config FROM idps WHERE kind='oidc' AND enabled=1", &[]) {
        if let Ok(cfg) = serde_json::from_str::<serde_json::Value>(r.str("config")) {
            for k in ["authorization_endpoint", "issuer"] {
                if let Some(raw) = cfg.get(k).and_then(serde_json::Value::as_str)
                    && let Ok(u) = url::Url::parse(raw.trim())
                {
                    let orig = u.origin().ascii_serialization();
                    if (orig.starts_with("https://") || orig.starts_with("http://")) && !origins.contains(&orig) {
                        origins.push(orig);
                    }
                }
            }
        }
    }
    if !origins.is_empty() {
        let extra = origins.join(" ");
        let csp = crate::web::CSP.replace("form-action 'self'", &format!("form-action 'self' {extra}"));
        if let Ok(v) = axum::http::HeaderValue::from_str(&csp) {
            resp.headers_mut().insert(axum::http::header::CONTENT_SECURITY_POLICY, v);
        }
    }
    resp
}
/// Die Basis-Route in `pages::router` zeigt auf `account_page`; diese erweiterte Variante lädt
/// zusätzlich 2FA-Status und Session-Liste und wird in `security_ext::router` vorgezogen verdrahtet
/// (dort steht dieselbe Route — Axum nimmt die erste registrierte, daher hier nur die Erweiterung
/// über den Kontext; die Route in `pages` bleibt für den POST-Save zuständig).
/// Baut den vollständigen Kontext für `settings/account.html` (auch nach 2FA-Start/-Confirm wiederverwendet).
pub fn account_ctx(req: &ReqInfo, u: &Row, s: &crate::security::Session) -> Row {
    let uid = u.i64("id");
    let has_pw = crate::security::has_password_hash(u.str("pw_hash"));
    let from_idp = u.str("auth_source").starts_with("idp:");
    let n_ids = db::q1("SELECT COUNT(*) n FROM user_identities WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
    let mut identities: Vec<J> = vec![];
    for r in db::q(
        "SELECT ui.idp_id, ui.email, ui.last_login_at, i.label FROM user_identities ui LEFT JOIN idps i ON i.id=ui.idp_id WHERE ui.user_id=? ORDER BY i.label COLLATE NOCASE",
        &[&uid],
    ) {
        let can_unlink = !from_idp && (has_pw || n_ids > 1);
        identities.push(json!({
            "idp_id": r.i64("idp_id"),
            "label": r.opt_str("label").unwrap_or("Anbieter"),
            "email": r.opt_str("email"),
            "last_login_at": r.opt_f64("last_login_at"),
            "can_unlink": can_unlink,
        }));
    }
    let linked: std::collections::HashSet<i64> = identities.iter().filter_map(|j| j.get("idp_id").and_then(|v| v.as_i64())).collect();
    let linkable: Vec<J> = crate::ext::idp::list(true)
        .iter()
        .filter(|i| !linked.contains(&i.id))
        .map(|i| json!({"slug": i.slug, "label": i.label, "kind": i.kind}))
        .collect();
    let mut ctx = Row::new();
    ctx.insert("identities".into(), J::Array(identities));
    ctx.insert("linkable".into(), J::Array(linkable));
    let mut blocked_hint: Vec<String> = Vec::new();
    if let Some(rules) = crate::core::models::user_rules(Some(u)) {
        blocked_hint.extend(rules.user_block.iter().cloned());
        for (_id, _name, _allow, block) in &rules.depts {
            for b in block {
                if !blocked_hint.contains(b) { blocked_hint.push(b.clone()); }
            }
        }
    }
    ctx.insert("blocked_hint".into(), J::Array(blocked_hint.into_iter().map(J::from).collect()));
    // feat-security: 2FA-Status + aktive Sessions
    let totp_row = db::q1("SELECT enabled, backup_hashes FROM user_totp WHERE user_id=?", &[&uid]);
    let totp_enabled = totp_row.as_ref().is_some_and(|r| r.bool("enabled"));
    let backup_count: i64 = totp_row
        .as_ref()
        .and_then(|r| serde_json::from_str::<Vec<String>>(r.str("backup_hashes")).ok())
        .map(|v| v.len() as i64)
        .unwrap_or(0);
    ctx.insert("totp_enabled".into(), J::Bool(totp_enabled));
    ctx.insert("totp_backup_count".into(), J::Number(backup_count.into()));
    ctx.insert("has_password".into(), J::Bool(has_pw));
    let sess = crate::ext::security_ext::sessions::ctx_sessions(req, uid, s);
    ctx.insert("active_sessions".into(), J::Array(sess));
    ctx
}

/// Wie `account_page`, nur ergänzt um `totp_enabled`, `totp_backup_count` und `active_sessions`.
pub async fn account_page_with_security(req: ReqInfo) -> Response {
    match need_user(&req, false, None) {
        Err(e) => e,
        Ok((u, s)) => {
            let ctx = account_ctx(&req, &u, &s);
            with_oidc_form_action(ui::render(&req, "settings/account.html", Some(&u), Some(&s), 200, ctx))
        }
    }
}

/// POST /settings/identities/{idp_id}/unlink – nur mit verbleibendem Login-Weg und nicht bei IdP-Accounts.
pub async fn identity_unlink(req: ReqInfo, Path(idp_id): Path<i64>, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let uid = u.i64("id");
    if u.str("auth_source").starts_with("idp:") {
        return go("/settings/account", None, Some("Dieser Account wurde vom Identitätsanbieter angelegt und kann nicht getrennt werden"));
    }
    let has_pw = crate::security::has_password_hash(u.str("pw_hash"));
    let n_ids = db::q1("SELECT COUNT(*) n FROM user_identities WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
    if !has_pw && n_ids <= 1 {
        return go("/settings/account", None, Some("Kein anderer Login-Weg – erst ein Passwort setzen oder einen weiteren Anbieter verknüpfen"));
    }
    let n = db::ex_count("DELETE FROM user_identities WHERE user_id=? AND idp_id=?", &[&uid, &idp_id]);
    if n == 0 {
        return go("/settings/account", None, Some("Verknüpfung nicht gefunden"));
    }
    db::audit("idp_unlink", json!({"idp": idp_id}), Some(uid));
    go("/settings/account", Some("Verknüpfung getrennt"), None)
}

/// POST /settings, /settings/account
pub async fn settings_save(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let name: String = f.s("name").trim().chars().take(80).collect();
    let name = if name.is_empty() { u.str("email").split('@').next().unwrap_or("").to_string() } else { name };
    let old_name = u.str("name").to_string();
    db::ex("UPDATE users SET name=? WHERE id=?", &[&name, &u.i64("id")]);
    if name != old_name {
        db::audit("profile_name_change", json!({"old": old_name, "new": name}), Some(u.i64("id")));
    }
    go("/settings/account", Some("Gespeichert"), None)
}

/// POST /settings/password
pub async fn settings_password(req: ReqInfo, body: Bytes) -> Response {
    let f = Form::parse(&body);
    let (u, _s) = match need_user(&req, false, f.get("csrf")) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let (Some(old), Some(new), Some(new2)) = (f.get("old"), f.get("new"), f.get("new2")) else {
        return unprocessable(["old", "new", "new2"].into_iter().find(|k| f.get(k).is_none()).unwrap_or("old"));
    };
    let uid = u.i64("id");
    let b = format!("pwchange:{uid}");
    if throttled(&b, 10, 900.0) {
        return go("/settings/account", None, Some("Zu viele Versuche – später nochmal"));
    }
    if old.chars().count() > 256 || !verify_password_async(old.to_string(), Some(u.str("pw_hash").to_string())).await {
        hit(&b);
        return go("/settings/account", None, Some("Aktuelles Passwort falsch"));
    }
    // Ist TOTP aktiv, beim Passwortwechsel ebenfalls 2FA-Code prüfen (Fail-Closed).
    if crate::ext::security_ext::totp_handlers::is_enabled(uid) {
        let code = f.get("totp_code").unwrap_or("").trim();
        let ok_2fa = db::q1("SELECT * FROM user_totp WHERE user_id=?", &[&uid]).is_some_and(|row| {
            let hashes: Vec<String> = serde_json::from_str(row.str("backup_hashes")).unwrap_or_default();
            if crate::ext::security_ext::totp::consume_backup(code, &hashes).is_some() {
                return true;
            }
            let sb32 = crate::security::decrypt(Some(row.str("secret_enc")));
            let secret = crate::ext::security_ext::totp::base32_decode(&sb32).unwrap_or_default();
            crate::ext::security_ext::totp::verify(&secret, code, db::now() as i64, row.i64("last_step"))
        });
        if code.is_empty() || !ok_2fa {
            hit(&b);
            return go("/settings/account", None, Some("2FA-Code fehlt oder ist ungültig"));
        }
    }
    if new != new2 {
        return go("/settings/account", None, Some("Neue Passwörter stimmen nicht überein"));
    }
    if let Some(why) = crate::ui::session::password_problem(new, u.str("email")) {
        return go("/settings/account", None, Some(&why));
    }
    let h = hash_password_async(new.to_string()).await;
    db::ex("UPDATE users SET pw_hash=? WHERE id=?", &[&h, &uid]);
    db::ex("UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", &[&db::now(), &uid]);
    db::audit("password_change", json!({}), Some(uid));
    let Some(nu) = db::q1("SELECT * FROM users WHERE id=?", &[&uid]) else {
        return go("/settings/account", None, None);
    };
    let resp = set_session(go("/settings/account", Some("Passwort geändert – andere Sitzungen sind abgemeldet"), None), &nu);
    let sess = crate::security::read_session(
        resp.headers()
            .get(axum::http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|c| c.split(';').next())
            .and_then(|kv| kv.split_once('=').map(|(_, v)| v.to_string()))
            .as_deref(),
    );
    if let Some(s) = sess {
        let ua: String = req.header("user-agent").unwrap_or("").chars().take(120).collect();
        crate::ext::security_ext::sessions::register(
            uid,
            &crate::ext::security_ext::sessions::jti_of(&s),
            &crate::ui::client_ip(&req),
            &ua,
        );
    }
    resp
}
