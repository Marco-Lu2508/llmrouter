//! Modellseite `/<autor>/<modell>` (pages.py: model_page, _media_model_page) – muss als letzte Route stehen.
use std::collections::BTreeMap;

use axum::extract::Path;
use axum::response::Response;
use minijinja::Value;
use serde_json::{Value as J, json};

use super::{error_page, num_f};
use crate::core::now_ts;
use crate::db::{self, Row, RowExt};
use crate::ui::{self, ReqInfo, current, json_value};
use crate::{aa, core, media, reasoning, stats};

const SECTIONS: &[(&str, &str, &str)] = &[
    ("providers", "Provider", "server"), ("reasoning", "Reasoning", "brain"), ("pricing", "Preise", "dollar"),
    ("performance", "Performance", "zap"), ("uptime", "Uptime", "activity"), ("apps", "Apps", "blocks"),
    ("activity", "Aktivität", "trend"), ("api", "API", "terminal"), ("faq", "FAQ", "help"),
];
const RESERVED: &[&str] = &[
    "docs", "admin", "api", "v1", "static", "settings", "models", "keys", "activity", "chat", "playground", "rankings", "compare",
    "login", "logout", "signup", "health",
];

pub fn model_by_slug(slug: &str) -> Option<Row> {
    db::q1("SELECT * FROM models WHERE slug=? COLLATE NOCASE AND enabled=1", &[&slug])
}

fn week_of(slug: &str, media: bool) -> Row {
    let sql = if media {
        "SELECT COUNT(*) n FROM usage WHERE model=? AND ts>=? AND status<400"
    } else {
        "SELECT COUNT(*) n, COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM usage WHERE model=? AND ts>=? AND status<400"
    };
    db::q1(sql, &[&slug, &(now_ts() - 7.0 * 86400.0)]).unwrap_or_default()
}

fn media_page(req: &ReqInfo, u: Option<&Row>, s: Option<&crate::security::Session>, m: &Row, permitted: &dyn Fn(&str) -> bool) -> Response {
    let kind = m.str("output_modalities").to_string();
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let mut rs: Vec<core::Route> = super::chat::media_models_host(&kind, u, &host).into_iter().find(|(mm, _)| mm.i64("id") == m.i64("id")).map(|x| x.1).unwrap_or_default();
    let head_of = |r: &core::Route| {
        let mut row = Row::new();
        if let Some(mp) = &r.media_pricing {
            row.insert("media_pricing".into(), json!(mp));
        }
        media::headline(&media::pricing(&row).unwrap_or_default())
    };
    if !rs.is_empty() {
        // wie media_api.order(rs, est, {}): kranke (or_status<0) zuletzt, Abo (pin_first) zuerst, sonst günstigste Schätzung
        rs.sort_by(|a, b| {
            let ka = (a.or_status.unwrap_or(0.0) < 0.0, -a.ppin.min(1), (head_of(a).0.unwrap_or(1e9) * 1e8).round());
            let kb = (b.or_status.unwrap_or(0.0) < 0.0, -b.ppin.min(1), (head_of(b).0.unwrap_or(1e9) * 1e8).round());
            ka.0.cmp(&kb.0).then(ka.1.cmp(&kb.1)).then(ka.2.partial_cmp(&kb.2).unwrap_or(std::cmp::Ordering::Equal))
        });
    }
    let heads: Vec<(Option<f64>, String)> = rs.iter().map(head_of).collect();
    let mut head: (Option<f64>, String) = (None, String::new());
    for (i, h) in heads.iter().enumerate() {
        let k = |x: &(Option<f64>, String)| (x.0.is_none(), x.0.unwrap_or(0.0));
        if i == 0 || (k(h).0, k(h).1) < (k(&head).0, k(&head).1) {
            head = h.clone();
        }
    }
    let mut voice = String::new();
    for r in &rs {
        let mut row = Row::new();
        if let Some(mp) = &r.media_pricing {
            row.insert("media_pricing".into(), json!(mp));
        }
        let v = media::pricing(&row).and_then(|p| p.get("params").cloned()).and_then(|p| p.get("voice").cloned()).unwrap_or(J::Null);
        let vals = match &v {
            J::Object(o) => o.get("values").cloned().unwrap_or(J::Null),
            other => other.clone(),
        };
        if let Some(a) = vals.as_array().filter(|a| !a.is_empty()) {
            voice = match &a[0] { J::String(x) => x.clone(), o => o.to_string() };
            break;
        }
    }
    let blocked = !permitted(m.str("slug"));
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    c.insert("m".into(), json_value(J::Object(m.clone())));
    c.insert("kind".into(), Value::from(kind));
    c.insert("routes".into(), json_value(serde_json::to_value(&rs).unwrap_or(J::Null)));
    c.insert("head".into(), json_value(json!([head.0, head.1])));
    c.insert("voice".into(), Value::from(if voice.is_empty() { "alloy".to_string() } else { voice }));
    c.insert("week".into(), json_value(J::Object(week_of(m.str("slug"), true))));
    c.insert("blocked".into(), Value::from(blocked));
    ui::render_v(req, "model_media.html", u, s, 200, c)
}

/// GET /{author}/ (leerer Rest, Starlette `{name:path}`)
pub async fn model_page_empty(req: ReqInfo, Path(author): Path<String>) -> Response {
    model_page(req, Path((author, String::new()))).await
}

/// GET /{author}/{name:path}
pub async fn model_page(req: ReqInfo, Path((author, name)): Path<(String, String)>) -> Response {
    let cur = current(&req);
    let (u, s) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    if RESERVED.contains(&author.as_str()) || (author == "anthropic" && name.starts_with("v1")) {
        return error_page(&req, u, s, 404, "Seite nicht gefunden", "Diese Seite gibt es nicht.");
    }
    let mut slug = format!("{author}/{name}");
    for (t, _, _) in SECTIONS {
        let suf = format!("/{t}");
        if slug.ends_with(&suf) {
            slug.truncate(slug.len() - suf.len());
        }
    }
    let m = model_by_slug(&slug).filter(|m| !core::routing::hidden_for(m.i64("id"), u));
    if m.is_none() {
        // zusammengeführtes Modell: alter Slug ist Alias → dauerhaft auf die neue Seite (LIKE-Wildcards escapen)
        let esc = slug.to_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
        let al = db::q1(
            "SELECT slug FROM models WHERE enabled=1 AND ','||REPLACE(COALESCE(aliases,''),' ','')||',' LIKE ? ESCAPE '\\'",
            &[&format!("%,{esc},%")],
        );
        if let Some(a) = al.filter(|a| a.str("slug") != slug) {
            let tail = req.path.strip_prefix(&format!("/{slug}")).unwrap_or("");
            return super::redirect_code(&format!("/{}{tail}", a.str("slug")), 301);
        }
    }
    let Some(m) = m else {
        return error_page(&req, u, s, 404, "Seite nicht gefunden", &format!("„{slug}“ gibt's hier nicht – weder als Modell noch als Seite."));
    };
    let permitted = core::models::permitted_filter(u);
    let om = m.opt_str("output_modalities").filter(|x| !x.is_empty()).unwrap_or("text");
    if matches!(om, "image" | "video" | "speech" | "transcription" | "rerank") {
        return media_page(&req, u, s, &m, &permitted);
    }
    let qp = |k: &str| req.query.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let pct = qp("pct").unwrap_or("p50").to_string();
    let route = qp("route").unwrap_or("");
    let dsort = db::get_setting("default_sort");
    let dsort = if dsort.is_empty() { "price".to_string() } else { dsort };
    let ok = |x: &str| matches!(x, "price" | "throughput" | "latency");
    let rsort = if ok(route) { route.to_string() } else if ok(&dsort) { dsort } else { "price".to_string() };
    let pct_ok = if matches!(pct.as_str(), "p50" | "p75" | "p90" | "p95" | "p99") { pct.as_str() } else { "p50" };
    let mid = m.i64("id");
    let slug = m.str("slug").to_string();
    let host = crate::proxy::prepare::request_host_of(&req.headers);
    let duties = crate::proxy::prepare::effective_with_host_duties(u, None, None, &host);
    let table_raw = stats::model_routes_table(mid, pct_ok, &rsort, u);
    let table: Vec<J> = table_raw
        .into_iter()
        .filter(|t| {
            let Some(rv) = t.get("r") else { return false };
            let r = route_of(rv);
            !crate::proxy::prepare::geo_filter_duties(vec![r], &duties, None).0.is_empty()
        })
        .collect();
    let routes: Vec<core::Route> = table.iter().filter_map(|t| t.get("r").cloned()).map(|r| route_of(&r)).collect();
    let cheapest = core::routing::preferred_route(&routes);
    let act = stats::model_activity(&slug, 30);
    let up3 = stats::uptime_bars(None, 3, 72, Some(&slug));
    let up24 = stats::uptime_bars(None, 1, 48, Some(&slug));
    let vals: Vec<f64> = up3.iter().filter_map(|b| b.get("v").and_then(J::as_f64)).collect();
    let upmodel = if vals.is_empty() { J::Null } else { json!(vals.iter().sum::<f64>() / vals.len() as f64) };
    let tps: Vec<f64> = table.iter().filter_map(|t| t.get("tps").and_then(J::as_f64)).filter(|x| *x != 0.0).collect();
    let lat: Vec<f64> = table.iter().filter_map(|t| t.get("lat").and_then(J::as_f64)).filter(|x| *x != 0.0).collect();
    let best_tps = tps.iter().cloned().fold(None, |a: Option<f64>, x| Some(a.map_or(x, |y| y.max(x))));
    let best_lat = lat.iter().cloned().fold(None, |a: Option<f64>, x| Some(a.map_or(x, |y| y.min(x))));
    let rs_all = crate::proxy::prepare::geo_filter_duties(core::routing::routes_for(mid, None, u), &duties, None).0;
    let rlv = reasoning::levels(rs_all.first());
    let mut eol: Vec<J> = Vec::new();
    for r in &routes {
        if r.deprecated_at.is_some_and(|d| d != 0.0 && d > now_ts()) {
            let nx = r.replaced_by.as_ref().filter(|x| !x.is_empty()).and_then(|rb| {
                db::q1("SELECT m.slug, m.name FROM routes rr JOIN models m ON m.id=rr.model_id WHERE rr.provider_id=? AND rr.upstream_model=? AND rr.enabled=1", &[&r.provider_id, rb])
            });
            eol.push(json!({"prov": r.plabel.clone().filter(|l| !l.is_empty()).unwrap_or_else(|| r.pname.clone()), "ts": r.deprecated_at.unwrap_or(0.0) as i64,
                            "next": nx, "next_up": r.replaced_by}));
        }
    }
    let eol_all = !eol.is_empty() && eol.len() == routes.len();
    let secs: Vec<J> = SECTIONS.iter().filter(|x| x.0 != "reasoning" || rlv.as_ref().is_some_and(|v| !v.is_null())).map(|x| json!([x.0, crate::ui::msgs::msg(x.1), x.2])).collect();
    let crate_ = core::stats::measured_cache_rate(Some(&slug), None);
    let favs = u.map(|u| db::q1("SELECT 1 FROM favorites WHERE user_id=? AND model_id=?", &[&u.i64("id"), &mid]).is_some()).unwrap_or(false);
    let mx = |f: fn(&core::Route) -> Option<i64>| routes.iter().map(|r| f(r).unwrap_or(0)).max().unwrap_or(0);
    let blocked = !permitted(&slug);
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    let mut put = |k: &str, v: J| {
        c.insert(k.to_string(), json_value(v));
    };
    put("m", J::Object(m.clone()));
    put("table", J::Array(table));
    put("cheapest", cheapest.map(|r| serde_json::to_value(&r).unwrap_or(J::Null)).unwrap_or(J::Null));
    put("pct", json!(pct));
    put("sections", J::Array(secs));
    put("rsort", json!(rsort));
    put("rlv", rlv.unwrap_or(J::Null));
    put("crate", json!({"pct": format!("{:.0}", crate_.0 * 100.0), "src": crate_.1}));
    put("eol", J::Array(eol));
    put("eol_all", json!(eol_all));
    put("aa_has_key", json!(aa::has_key()));
    put("ctx", json!(mx(|r| r.context_length)));
    put("max_out", json!(mx(|r| r.max_output)));
    put("act", act);
    put("up3", J::Array(up3));
    put("up24", J::Array(up24));
    put("upmodel", upmodel);
    put("eff", J::Array(stats::model_effective_prices(mid, &slug, 7, u)));
    put("apps", J::Array(if u.is_some() { stats::top_apps(30, 15, Some(&slug)) } else { vec![] }));
    put("best_tps", json!(best_tps));
    put("best_lat", json!(best_lat));
    put("fav", json!(favs));
    put("blocked", json!(blocked));
    put("week", J::Object(week_of(&slug, false)));
    let _ = num_f;
    ui::render_v(&req, "model.html", u, s, 200, c)
}

/// Route aus der Tabellen-JSON (Serialize-Form von `Route`) zurück in die typisierte Route.
fn route_of(v: &J) -> core::Route {
    let mut row = v.as_object().cloned().unwrap_or_default();
    // `Route::from_row` liest `msp` für supported_params und `id`/`route_id`
    if let Some(sp) = row.get("supported_params").cloned() {
        row.insert("msp".into(), sp);
    }
    core::Route::from_row(&row)
}
