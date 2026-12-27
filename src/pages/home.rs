//! Startseite `/` (pages.py: home). Teure Teile (Statistiken, Live-Tafel) liegen 30 s im Cache (`cache::home_for`);
//! nur das Konto-Panel `mine` wird je Request frisch berechnet.
use std::collections::BTreeMap;

use axum::response::Response;
use minijinja::Value;
use serde_json::{Value as J, json};

use super::bulk::{self, Profiles};
use super::catalog::Catalog;
use super::models::KIND_TABS;
use super::{cache, go_signup};
use crate::core::now_ts;
use crate::core::routing::PUBLIC_PROVIDER;
use crate::core;
use crate::db::{self, Row, RowExt};
use crate::ui::{self, ReqInfo, current, json_value};
use crate::stats;

fn s<'a>(r: &'a Row, k: &str) -> &'a str {
    r.get(k).and_then(J::as_str).unwrap_or("")
}
fn tok7(r: &Row) -> f64 {
    r.get("tokens7").and_then(J::as_f64).unwrap_or(0.0)
}
fn after_colon(n: &str) -> &str {
    n.rsplit(": ").next().unwrap_or(n)
}
fn cmp(a: f64, b: f64) -> std::cmp::Ordering {
    a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal)
}

/// Live-Tafel: beliebteste Chat-Modelle mit dem Anbieter, der gerade am günstigsten ist (so routet der Router).
fn board(cat: &Catalog) -> Vec<J> {
    let mut chat: Vec<&Row> = cat.rows.iter().filter(|r| s(r, "kind") == "chat" || r.get("kind").is_none()).collect();
    chat.sort_by(|a, b| cmp(-tok7(a), -tok7(b)).then(cmp(-a.get("created").and_then(J::as_f64).unwrap_or(0.0), -b.get("created").and_then(J::as_f64).unwrap_or(0.0))));
    let profiles = Profiles::load();
    let dflt = core::stats::RouteStats::default();
    let mut out = Vec::new();
    for r in chat.into_iter().take(8) {
        let id = r.get("id").and_then(J::as_i64).unwrap_or(0);
        let rs: Vec<core::Route> = cat.routes.get(&id).map(|v| v.iter().filter(|x| !x.batch_only()).cloned().collect()).unwrap_or_default();
        let prof = profiles.profile(r.str("slug"), None);
        let best = bulk::preferred(&rs, &cat.stats, &prof).map(|i| &rs[i]);
        let bst = best.map(|b| cat.stats.get(&b.route_id).unwrap_or(&dflt));
        let (pin, pout) = match best {
            Some(b) => {
                let ep = core::prices::effective_prices_r(b, 0, None, false, None);
                (json!(ep.in_), json!(ep.out))
            }
            None => (r.get("price_in").cloned().unwrap_or(J::Null), r.get("price_out").cloned().unwrap_or(J::Null)),
        };
        let nprov: std::collections::BTreeSet<&str> = rs.iter().map(|x| x.pname.as_str()).collect();
        out.push(json!({"slug": r.get("slug"), "name": after_colon(s(r, "name")), "author": r.get("author"), "pin": pin, "pout": pout,
                        "tps": r.get("tps"), "ctx": r.get("ctx"), "tokens7": r.get("tokens7"), "nprov": nprov.len(),
                        "best": best.map(|b| b.plabel.clone().filter(|l| !l.is_empty()).unwrap_or_else(|| b.pname.clone())),
                        "bkey": best.map(|b| b.pname.clone()), "uptime": bst.and_then(|b| b.uptime), "reasoning": r.get("reasoning")}));
    }
    out
}

fn build(u: Option<&Row>, cat: &Catalog) -> BTreeMap<String, Value> {
    let rows = &cat.rows;
    let lb = stats::leaderboard("week", 6);
    let since7 = now_ts() - 7.0 * 86400.0;
    let since30 = now_ts() - 30.0 * 86400.0;
    let pu = core::routing::PUBLIC_USAGE;
    let week = db::q1(&format!("SELECT COUNT(*) n, COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage WHERE ts>=? AND status<400{pu} AND model!='manual'"), &[&since7]).unwrap_or_default();
    let month = db::q1(&format!("SELECT COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage WHERE ts>=? AND status<400{pu}"), &[&since30]).map(|r| r.i64("t")).unwrap_or(0);
    let trending: Vec<J> = if !lb.is_empty() {
        lb.clone()
    } else {
        let mut v: Vec<&Row> = rows.iter().collect();
        v.sort_by(|a, b| cmp(-b_created(a), -b_created(b)));
        v.into_iter().take(6).map(|r| json!({"slug": r.get("slug"), "name": r.get("name"), "author": r.get("author"), "tokens": 0, "change": J::Null})).collect()
    };
    let nusers = db::q1("SELECT COUNT(*) n FROM users", &[]).map(|r| r.i64("n")).unwrap_or(0);
    let provs = db::q(
        &format!("SELECT label, name, type FROM providers WHERE enabled=1 AND owner_user_id IS NULL AND {PUBLIC_PROVIDER} AND EXISTS(SELECT 1 FROM routes r WHERE r.provider_id=providers.id AND r.enabled=1) ORDER BY name"),
        &[],
    );
    let counts: serde_json::Map<String, J> = ["text", "image", "file", "audio", "video"]
        .iter()
        .map(|k| (k.to_string(), json!(rows.iter().filter(|r| r.get("modalities").and_then(J::as_array).is_some_and(|a| a.iter().any(|x| x.as_str() == Some(k)))).count())))
        .collect();
    let top_slug = lb.first().and_then(|x| x.get("slug").and_then(J::as_str).map(String::from)).or_else(|| rows.first().map(|r| r.str("slug").to_string()));
    let route_demo = top_slug.map(|slug| {
        let r = db::q(&format!("SELECT provider, COUNT(*) n FROM usage WHERE model=? AND ts>=? AND status<400{pu} GROUP BY provider ORDER BY n DESC LIMIT 4"), &[&slug, &since30]);
        let tot = r.iter().map(|x| x.i64("n")).sum::<i64>().max(1);
        json!({"slug": slug, "rows": r.iter().map(|x| json!({"p": x.get("provider"), "pct": x.i64("n") as f64 / tot as f64})).collect::<Vec<_>>()})
    });
    let saved = db::q1("SELECT COALESCE(SUM(cost),0) c FROM usage WHERE month=? AND status<400 AND model!='manual'", &[&core::month_of(None)]).map(|r| r.get("c").cloned().unwrap_or(json!(0))).unwrap_or(json!(0));
    let daily = core::live::daily_series(14, None);
    let fails = db::q1("SELECT COUNT(*) n FROM usage WHERE ts>=? AND (status>=500 OR status IN (401,402,403,429))", &[&(now_ts() - 14.0 * 86400.0)]).map(|r| r.i64("n")).unwrap_or(0);
    // App-Namen (X-Title) frei wählbar → nur für angemeldete Nutzer
    let apps = if u.is_some() { stats::top_apps(30, 6, None) } else { vec![] };
    let plabel: serde_json::Map<String, J> = provs.iter().map(|p| (p.str("name").to_string(), json!(p.opt_str("label").filter(|l| !l.is_empty()).unwrap_or(p.str("name"))))).collect();
    let board = board(cat);
    let kinds: serde_json::Map<String, J> = KIND_TABS.iter().filter(|(k, _)| *k != "all").map(|(k, _)| (k.to_string(), json!(rows.iter().filter(|r| s(r, "kind") == *k || (r.get("kind").is_none() && *k == "chat")).count()))).collect();
    let meta: serde_json::Map<String, J> = rows.iter().map(|r| (r.str("slug").to_string(), J::Object(r.clone()))).collect();
    let mut by_tok: Vec<&Row> = rows.iter().collect();
    by_tok.sort_by(|a, b| cmp(-tok7(a), -tok7(b)));
    let top: Vec<&Row> = by_tok.into_iter().take(3).collect();
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    let mut put = |k: &str, v: J| {
        c.insert(k.to_string(), json_value(v));
    };
    put("nmodels", json!(rows.len()));
    put("provs", J::Array(provs.iter().cloned().map(J::Object).collect()));
    put("plabel", J::Object(plabel));
    put("week", J::Object(week));
    put("month", json!(month));
    put("trending", J::Array(trending));
    put("meta", J::Object(meta));
    put("board", J::Array(board));
    put("kinds", J::Object(kinds));
    put("nusers", json!(nusers));
    put("counts", J::Object(counts));
    put("route_demo", route_demo.unwrap_or(J::Null));
    put("saved", saved);
    put("daily", J::Array(daily.into_iter().map(J::Object).collect()));
    put("fails", json!(fails));
    put("apps", J::Array(apps));
    put("top_models", J::Array(top.iter().map(|r| J::Object((*r).clone())).collect()));
    put("top_names", J::Array(top.iter().map(|r| json!(after_colon(s(r, "name")))).collect()));
    c
}

fn b_created(r: &Row) -> f64 {
    r.get("created").and_then(J::as_f64).unwrap_or(0.0)
}

/// GET /
pub async fn home(req: ReqInfo) -> Response {
    if !super::has_admin() {
        return go_signup();
    }
    let cur = current(&req);
    let (u, sess) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    let uu = u.cloned();
    let data = db::blocking(move || {
        let cat = cache::catalog_for(uu.as_ref());
        cache::home_for(uu.as_ref(), || build(uu.as_ref(), &cat))
    })
    .await;
    let mut c: BTreeMap<String, Value> = (*data).clone();
    let mine = u.map(|u| {
        let (ok, why) = core::access_state(u);
        json!({"bill": core::month_bill(u, &core::month_of(None)), "use": core::month_usage(u.i64("id"), None), "ok": ok, "why": why,
               "nkeys": db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND active=1", &[&u.i64("id")]).map(|r| r.i64("n")).unwrap_or(0)})
    });
    c.insert("mine".into(), json_value(mine.unwrap_or(J::Null)));
    c.insert("internal".into(), Value::from(core::billing_mode() == "internal"));
    ui::render_v(&req, "home.html", u, sess, 200, c)
}
