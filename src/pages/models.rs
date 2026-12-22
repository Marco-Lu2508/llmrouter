//! /models (Filter, Sortierung, Chips), /rankings, /models/<alt>, /compare.
use std::collections::{BTreeMap, BTreeSet};

use axum::response::Response;
use minijinja::Value;
use serde_json::{Value as J, json};

use super::catalog::Catalog;
use super::{cache, num_f, num_i, redirect_code};
use crate::core::now_ts;
use crate::db::{self, Row};
use crate::ui::fmt::short_f;
use crate::ui::{self, ReqInfo, current, json_value, quote_plus};
use crate::{core, stats};

pub const KIND_TABS: &[(&str, &str)] = &[
    ("chat", "Chat"), ("image", "Bild"), ("video", "Video"), ("speech", "Sprachausgabe"), ("transcription", "Transkription"),
    ("embed", "Embeddings"), ("rerank", "Rerank"), ("all", "Alle"),
];
pub const SORTS: &[(&str, &str)] = &[
    ("popular", "Beliebtheit"), ("newest", "Neueste"), ("eff_low", "Effektivpreis: niedrig → hoch"),
    ("price_low", "Listenpreis: niedrig → hoch"), ("price_high", "Listenpreis: hoch → niedrig"), ("out_low", "Output-Preis: niedrig → hoch"),
    ("intel", "Intelligenz (AA-Index)"), ("value", "Effizienz: AA-Punkte pro $ je Task"),
    ("value_eff", "Effizienz: AA-Punkte pro $ Effektivpreis"), ("task_cost", "Kosten pro Task (AA)"),
    ("context", "Kontext: hoch → niedrig"), ("max_out", "Max. Output: hoch → niedrig"),
    ("throughput", "Durchsatz: hoch → niedrig"), ("latency", "Latenz: niedrig → hoch"),
];
pub const SORTS_EN: &[(&str, &str)] = &[
    ("popular", "Popularity"), ("newest", "Newest"), ("eff_low", "Effective price: low → high"),
    ("price_low", "List price: low → high"), ("price_high", "List price: high → low"), ("out_low", "Output price: low → high"),
    ("intel", "Intelligence (AA index)"), ("value", "Efficiency: AA points per $ / task"),
    ("value_eff", "Efficiency: AA points per $ effective"), ("task_cost", "Cost per task (AA)"),
    ("context", "Context: high → low"), ("max_out", "Max output: high → low"),
    ("throughput", "Throughput: high → low"), ("latency", "Latency: low → high"),
];
pub const PARAM_OPTS_EN: &[(&str, &str)] = &[
    ("tools", "Tool calls"), ("reasoning", "Reasoning"), ("reasoning_effort", "Reasoning effort"), ("structured_outputs", "Structured outputs"),
    ("response_format", "JSON mode"), ("web_search_options", "Web search"), ("logprobs", "Logprobs"), ("seed", "Seed"),
];
pub const PARAM_OPTS: &[(&str, &str)] = &[
    ("tools", "Tool-Calls"), ("reasoning", "Reasoning"), ("reasoning_effort", "Reasoning-Stufen"), ("structured_outputs", "Structured Outputs"),
    ("response_format", "JSON-Modus"), ("web_search_options", "Websuche"), ("logprobs", "Logprobs"), ("seed", "Seed"),
];
const CTX_STEPS: &[i64] = &[0, 4000, 16000, 32000, 64000, 128000, 256000, 1000000];

fn s<'a>(r: &'a Row, k: &str) -> &'a str {
    r.get(k).and_then(J::as_str).unwrap_or("")
}
fn f(r: &Row, k: &str) -> Option<f64> {
    r.get(k).and_then(J::as_f64)
}
fn fz(r: &Row, k: &str) -> f64 {
    f(r, k).unwrap_or(0.0)
}
fn list<'a>(r: &'a Row, k: &str) -> Vec<&'a str> {
    r.get(k).and_then(J::as_array).map(|a| a.iter().filter_map(J::as_str).collect()).unwrap_or_default()
}
fn nm(r: &Row) -> String {
    s(r, "name").to_lowercase()
}

/// Slugs der Modelle, die kein anderes schlägt: niemand ist klüger UND pro Task günstiger (`pareto_front`).
pub fn pareto_front(rows: &[Row]) -> BTreeSet<String> {
    let mut pts: Vec<(&str, f64, f64)> = rows.iter().filter_map(|r| Some((s(r, "slug"), f(r, "aa")?, f(r, "aa_cost").filter(|c| *c != 0.0)?))).collect();
    pts.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal).then(b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal)));
    let mut front = BTreeSet::new();
    let mut best = -1.0;
    for (slug, a, _) in pts {
        if a > best {
            front.insert(slug.to_string());
            best = a;
        }
    }
    front
}

fn cmp(a: f64, b: f64) -> std::cmp::Ordering {
    a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal)
}

/// Sortierung wie `SORT_KEYS` (stabil; unbekannter Schlüssel → popular).
fn sort_rows(rows: &mut [Row], sort: &str) {
    let none_last = |a: Option<f64>, b: Option<f64>, desc: bool| -> std::cmp::Ordering {
        a.is_none().cmp(&b.is_none()).then_with(|| {
            let (x, y) = (a.unwrap_or(0.0), b.unwrap_or(0.0));
            if desc { cmp(-x, -y) } else { cmp(x, y) }
        })
    };
    let w = |r: &Row| fz(r, "price_in") * 0.75 + fz(r, "price_out") * 0.25;
    match sort {
        "intel" => rows.sort_by(|a, b| none_last(f(a, "aa"), f(b, "aa"), true).then_with(|| nm(a).cmp(&nm(b)))),
        "task_cost" => rows.sort_by(|a, b| none_last(f(a, "aa_cost"), f(b, "aa_cost"), false).then_with(|| nm(a).cmp(&nm(b)))),
        "value" => rows.sort_by(|a, b| none_last(f(a, "value"), f(b, "value"), true).then_with(|| nm(a).cmp(&nm(b)))),
        "value_eff" => rows.sort_by(|a, b| none_last(f(a, "value_eff"), f(b, "value_eff"), true).then_with(|| nm(a).cmp(&nm(b)))),
        "newest" => rows.sort_by(|a, b| cmp(-fz(a, "created"), -fz(b, "created"))),
        "eff_low" => rows.sort_by(|a, b| none_last(f(a, "eff"), f(b, "eff"), false).then_with(|| nm(a).cmp(&nm(b)))),
        "price_low" => rows.sort_by(|a, b| cmp(w(a), w(b)).then_with(|| nm(a).cmp(&nm(b)))),
        "price_high" => rows.sort_by(|a, b| cmp(-w(a), -w(b))),
        "out_low" => rows.sort_by(|a, b| {
            let nc = |r: &Row| !matches!(s(r, "kind"), "chat" | "embed");
            nc(a).cmp(&nc(b)).then(cmp(fz(a, "price_out"), fz(b, "price_out"))).then_with(|| nm(a).cmp(&nm(b)))
        }),
        "context" => rows.sort_by(|a, b| cmp(-fz(a, "ctx"), -fz(b, "ctx"))),
        "max_out" => rows.sort_by(|a, b| cmp(-fz(a, "max_out"), -fz(b, "max_out"))),
        "throughput" => rows.sort_by(|a, b| cmp(-fz(a, "tps"), -fz(b, "tps"))),
        "latency" => rows.sort_by(|a, b| cmp(f(a, "latency").unwrap_or(1e12), f(b, "latency").unwrap_or(1e12))),
        _ => rows.sort_by(|a, b| cmp(-fz(a, "tokens7"), -fz(b, "tokens7")).then_with(|| nm(a).cmp(&nm(b)))),
    }
}

/// Letzter Wert eines Query-Parameters (Starlette `query_params.get`).
fn last<'a>(req: &'a ReqInfo, k: &str) -> Option<&'a str> {
    req.query.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}
fn all<'a>(req: &'a ReqInfo, k: &str) -> Vec<&'a str> {
    req.query.iter().filter(|(n, _)| n == k).map(|(_, v)| v.as_str()).collect()
}

/// `qstr(rest, q=q, sort=sort, view=view)`
fn qstr_chip(rest: &[(String, String)], q: &str, sort: &str, view: &str) -> String {
    let kw = [("q", q), ("sort", sort), ("view", view)];
    let mut items: Vec<(&str, &str)> = rest.iter().filter(|(k, _)| !kw.iter().any(|(n, _)| n == k)).map(|(k, v)| (k.as_str(), v.as_str())).collect();
    items.extend(kw.iter().copied());
    let parts: Vec<String> = items.into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v))).collect();
    format!("?{}", parts.join("&"))
}

fn chip_label(k: &str, v: &str) -> Option<String> {
    let tok = |v: &str| num_i(Some(v)).map(|n| short_f(n as f64));
    Some(match k {
        "input" => format!("Eingabe: {}", match v { "text" => "Text", "image" => "Bild", "file" => "Datei", "audio" => "Audio", "video" => "Video", o => o }),
        "author" => format!("Autor: {v}"),
        "provider" => format!("Provider: {v}"),
        "ctx" => format!("Kontext ≥ {}", tok(v)?),
        "pmax" => format!("Input ≤ ${v}"),
        "emax" => format!("Effektiv ≤ ${v}"),
        "omax" => format!("Output ≤ ${v}"),
        "aa" => format!("AA-Index ≥ {v}"),
        "tcmax" => format!("≤ ${v} pro Task"),
        "pareto" => "Nur effizienteste".into(),
        "free" => "Nur kostenlose".into(),
        "tps" => format!("≥ {v} tok/s"),
        "latmax" => format!("Latenz ≤ {v} s"),
        "outmin" => format!("Max. Output ≥ {}", tok(v)?),
        "age" => format!("Neu, letzte {v} Tage"),
        "param" => PARAM_OPTS.iter().find(|(a, _)| *a == v).map(|(_, l)| l.to_string()).unwrap_or_else(|| v.to_string()),
        "tier" => match v { "fast" => "Fast-Mode".into(), "flex" => "Flex".into(), "batch" => "Batch-API".into(), o => o.to_string() },
        _ => return None,
    })
}

/// Modelle-Liste filtern (Reihenfolge der Filter wie in Python).
#[allow(clippy::too_many_arguments)]
struct Filters {
    q: String,
    tab: String,
    f_mod: Vec<String>,
    f_auth: Vec<String>,
    f_prov: Vec<String>,
    ctx_min: i64,
    pmax: Option<String>,
    tps_min: f64,
    pinned: bool,
    params: Vec<String>,
    emax: Option<f64>,
    omax: Option<f64>,
    aa_min: Option<f64>,
    tcmax: Option<f64>,
    pareto: bool,
    f_tier: Vec<String>,
    outmin: i64,
    latmax: f64,
    age: i64,
    free: bool,
}

fn apply_filters(mut rows: Vec<Row>, all_rows: &[Row], fl: &Filters) -> Vec<Row> {
    if !fl.q.trim().is_empty() {
        let terms: Vec<String> = fl.q.to_lowercase().split_whitespace().map(String::from).collect();
        rows.retain(|r| {
            let desc: String = s(r, "desc").chars().take(400).collect();
            let hay = format!("{} {} {}", s(r, "slug"), s(r, "name"), desc).to_lowercase();
            terms.iter().all(|t| hay.contains(t.as_str()))
        });
    }
    if fl.tab != "all" {
        rows.retain(|r| list(r, "modalities").contains(&fl.tab.as_str()));
    }
    if !fl.f_mod.is_empty() {
        rows.retain(|r| fl.f_mod.iter().all(|m| list(r, "modalities").contains(&m.as_str())));
    }
    if !fl.f_auth.is_empty() {
        rows.retain(|r| fl.f_auth.iter().any(|a| a == s(r, "author")));
    }
    if !fl.f_prov.is_empty() {
        rows.retain(|r| fl.f_prov.iter().any(|p| list(r, "providers").contains(&p.as_str())));
    }
    if fl.ctx_min != 0 {
        rows.retain(|r| fz(r, "ctx") >= fl.ctx_min as f64);
    }
    if let Some(pm) = fl.pmax.as_deref().and_then(|p| num_f(Some(p))) {
        rows.retain(|r| fz(r, "price_in") <= pm);
    }
    if fl.tps_min != 0.0 {
        rows.retain(|r| fz(r, "tps") >= fl.tps_min);
    }
    if fl.pinned {
        rows.retain(|r| r.get("fav").and_then(J::as_bool).unwrap_or(false));
    }
    for prm in &fl.params {
        match prm.as_str() {
            "tools" | "reasoning" => rows.retain(|r| r.get(prm.as_str()).and_then(J::as_bool).unwrap_or(false)),
            p => rows.retain(|r| list(r, "params").contains(&p)),
        }
    }
    if let Some(e) = fl.emax {
        rows.retain(|r| f(r, "eff").is_some_and(|x| x <= e));
    }
    if let Some(o) = fl.omax {
        rows.retain(|r| matches!(s(r, "kind"), "chat" | "embed") && fz(r, "price_out") <= o);
    }
    if let Some(a) = fl.aa_min {
        rows.retain(|r| f(r, "aa").is_some_and(|x| x >= a));
    }
    if let Some(t) = fl.tcmax {
        rows.retain(|r| f(r, "aa_cost").is_some_and(|x| x != 0.0 && x <= t));
    }
    if fl.pareto {
        let front = pareto_front(all_rows);
        rows.retain(|r| front.contains(s(r, "slug")));
    }
    for t in &fl.f_tier {
        if t == "batch" {
            rows.retain(|r| r.get("batch").and_then(J::as_bool).unwrap_or(false));
        } else {
            rows.retain(|r| list(r, "tiers").contains(&t.as_str()));
        }
    }
    if fl.outmin != 0 {
        rows.retain(|r| fz(r, "max_out") >= fl.outmin as f64);
    }
    if fl.latmax != 0.0 {
        rows.retain(|r| f(r, "latency").is_some_and(|x| x <= fl.latmax * 1000.0));
    }
    if fl.age != 0 {
        let lim = now_ts() - fl.age as f64 * 86400.0;
        rows.retain(|r| fz(r, "created") != 0.0 && fz(r, "created") >= lim);
    }
    if fl.free {
        rows.retain(|r| fz(r, "price_in") == 0.0 && fz(r, "price_out") == 0.0 && matches!(s(r, "kind"), "chat" | "embed"));
    }
    rows
}

/// GET /models
pub async fn models_page(req: ReqInfo) -> Response {
    let cur = current(&req);
    let (u, sess) = (cur.as_ref().map(|c| &c.0), cur.as_ref().map(|c| &c.1));
    let q = last(&req, "q").unwrap_or("").to_string();
    let sort = last(&req, "sort").unwrap_or("popular").to_string();
    let view = last(&req, "view").filter(|v| matches!(*v, "grid" | "list" | "table")).unwrap_or("grid").to_string();
    let tab = last(&req, "tab").unwrap_or("all").to_string();
    let kind = last(&req, "kind").filter(|k| KIND_TABS.iter().any(|(a, _)| a == k)).unwrap_or("chat").to_string();
    let cat: std::sync::Arc<Catalog> = cache::catalog_for(u);
    let every = &cat.rows;
    let kinds: Vec<J> = KIND_TABS
        .iter()
        .map(|(k, lab)| (*k, *lab, if *k == "all" { every.len() } else { every.iter().filter(|r| s(r, "kind") == *k).count() }))
        .filter(|x| x.2 > 0 || x.0 == "chat" || x.0 == "all")
        .map(|(k, l, n)| json!([k, crate::ui::msgs::msg(l), n]))
        .collect();
    let rows: Vec<Row> = if kind == "all" { every.clone() } else { every.iter().filter(|r| s(r, "kind") == kind).cloned().collect() };
    let all_rows = rows.clone();
    let strs = |k: &str| all(&req, k).into_iter().map(String::from).collect::<Vec<_>>();
    let pmax = last(&req, "pmax").filter(|p| !p.is_empty()).map(String::from);
    let fl = Filters {
        q: q.clone(),
        tab: tab.clone(),
        f_mod: strs("input"),
        f_auth: strs("author"),
        f_prov: strs("provider"),
        ctx_min: num_i(last(&req, "ctx")).unwrap_or(0),
        pmax: pmax.clone(),
        tps_min: num_f(last(&req, "tps")).unwrap_or(0.0),
        pinned: last(&req, "pinned") == Some("1"),
        params: strs("param"),
        emax: num_f(last(&req, "emax")),
        omax: num_f(last(&req, "omax")),
        aa_min: num_f(last(&req, "aa")),
        tcmax: num_f(last(&req, "tcmax")),
        pareto: last(&req, "pareto") == Some("1"),
        f_tier: strs("tier").into_iter().filter(|t| matches!(t.as_str(), "fast" | "flex" | "ultrafast" | "batch")).collect(),
        outmin: num_i(last(&req, "outmin")).unwrap_or(0),
        latmax: num_f(last(&req, "latmax")).unwrap_or(0.0),
        age: num_i(last(&req, "age")).unwrap_or(0),
        free: last(&req, "free") == Some("1"),
    };
    let mut rows = apply_filters(rows, &all_rows, &fl);
    sort_rows(&mut rows, &sort);
    // Zähler je Wert einmal vorab (statt je Autor/Provider alle Zeilen zu durchlaufen)
    let mut counts: std::collections::HashMap<(&str, String), usize> = std::collections::HashMap::new();
    for r in &all_rows {
        for key in ["author", "providers"] {
            match r.get(key) {
                Some(J::Array(a)) => {
                    // je Zeile höchstens einmal zählen (wie `any`)
                    let uniq: BTreeSet<&str> = a.iter().filter_map(J::as_str).collect();
                    for x in uniq {
                        *counts.entry((key, x.to_string())).or_default() += 1;
                    }
                }
                Some(J::String(x)) => *counts.entry((key, x.clone())).or_default() += 1,
                _ => {}
            }
        }
    }
    let cnt = |key: &str, val: &str| -> usize { counts.get(&(key, val.to_string())).copied().unwrap_or(0) };
    let mut authors: Vec<String> = all_rows.iter().map(|r| s(r, "author").to_string()).collect::<BTreeSet<_>>().into_iter().collect();
    authors.sort_by_cached_key(|a| std::cmp::Reverse(cnt("author", a)));
    let providers: Vec<String> = all_rows.iter().flat_map(|r| list(r, "providers").into_iter().map(String::from)).collect::<BTreeSet<_>>().into_iter().collect();
    let mut tabs: Vec<J> = vec![json!(["all", crate::ui::msgs::msg("Alle"), all_rows.len()])];
    for (k, l) in [("text", "Text"), ("image", "Bild"), ("file", "Datei"), ("audio", "Audio"), ("video", "Video")] {
        tabs.push(json!([k, crate::ui::msgs::msg(l), all_rows.iter().filter(|r| list(r, "modalities").contains(&k)).count()]));
    }
    let active = [
        !fl.f_mod.is_empty(), !fl.f_auth.is_empty(), !fl.f_prov.is_empty(), fl.ctx_min != 0, fl.pmax.is_some(), fl.tps_min != 0.0,
        !fl.params.is_empty(), last(&req, "free").is_some_and(|v| !v.is_empty()), fl.emax.is_some(), fl.omax.is_some(), fl.aa_min.is_some(),
        fl.tcmax.is_some(), fl.pareto, !fl.f_tier.is_empty(), fl.outmin != 0, fl.latmax != 0.0, fl.age != 0,
    ]
    .iter()
    .filter(|b| **b)
    .count();
    let keep: Vec<(String, String)> = req.query.iter().filter(|(k, v)| !matches!(k.as_str(), "q" | "sort" | "view" | "pinned") && !v.is_empty()).cloned().collect();
    let mut chips: Vec<J> = Vec::new();
    for (k, v) in &keep {
        if let Some(t) = chip_label(k, v) {
            let rest: Vec<(String, String)> = keep.iter().filter(|x| !(x.0 == *k && x.1 == *v)).cloned().collect();
            chips.push(json!([t, qstr_chip(&rest, &q, &sort, &view)]));
        }
    }
    let front = pareto_front(&all_rows);
    for r in rows.iter_mut() {
        let p = front.contains(s(r, "slug"));
        r.insert("pareto".into(), json!(p));
    }
    let n_aa = all_rows.iter().filter(|r| !r.get("aa").is_none_or(J::is_null)).count();
    let mut c: BTreeMap<String, Value> = BTreeMap::new();
    let mut put = |k: &str, v: Value| {
        c.insert(k.to_string(), v);
    };
    put("rows", json_value(J::Array(rows.clone().into_iter().map(J::Object).collect())));
    put("q", Value::from(q));
    put("sort", Value::from(sort));
    put("view", Value::from(view));
    put("tab", Value::from(tab));
    put("f_mod", json_value(json!(fl.f_mod)));
    put("f_auth", json_value(json!(fl.f_auth)));
    put("f_prov", json_value(json!(fl.f_prov)));
    put("ctx_min", Value::from(fl.ctx_min));
    put("pmax", Value::from(pmax.unwrap_or_default()));
    put("tps_min", if num_f(last(&req, "tps")).is_some() { Value::from(fl.tps_min) } else { Value::from(0) });
    put("pinned", Value::from(fl.pinned));
    put("params", json_value(json!(fl.params)));
    put("free", Value::from(fl.free));
    put("authors", json_value(J::Array(authors.iter().map(|a| json!([a, cnt("author", a)])).collect())));
    put("providers", json_value(J::Array(providers.iter().map(|p| json!([p, cnt("providers", p)])).collect())));
    let en = crate::ui::i18n::detect_lang(&req.headers) == "en";
    let kinds_loc: Vec<J> = if en {
        kinds.into_iter().map(|v| {
            if let Some(a) = v.as_array() && a.len() == 3 {
                let k = a[0].as_str().unwrap_or("");
                let lbl = match k {
                    "image" => "Image", "speech" => "Speech", "transcription" => "Transcription", "all" => "All",
                    _ => a[1].as_str().unwrap_or(""),
                };
                json!([k, lbl, a[2]])
            } else { v }
        }).collect()
    } else { kinds };
    put("tabs", json_value(J::Array(tabs)));
    put("sorts", json_value(if en { json!(SORTS_EN) } else { json!(SORTS) }));
    put("ctx_steps", json_value(json!(CTX_STEPS)));
    put("active", Value::from(active as i64));
    put("total", Value::from(all_rows.len() as i64));
    put("visible_total", Value::from(rows.len() as i64));
    put("kind", Value::from(kind));
    put("kinds", json_value(J::Array(kinds_loc)));
    put("emax", json_value(json!(fl.emax)));
    put("omax", json_value(json!(fl.omax)));
    put("aa_min", json_value(json!(fl.aa_min)));
    put("tcmax", json_value(json!(fl.tcmax)));
    put("pareto", Value::from(fl.pareto));
    put("f_tier", json_value(json!(fl.f_tier)));
    put("outmin", Value::from(fl.outmin));
    put("latmax", if num_f(last(&req, "latmax")).is_some() { Value::from(fl.latmax) } else { Value::from(0) });
    put("age", Value::from(fl.age));
    put("keep", json_value(J::Array(keep.iter().map(|(k, v)| json!([k, v])).collect())));
    put("chips", json_value(J::Array(chips)));
    put("presets", json_value(if en {
        json!([["eff_low", "Cheapest", {}], ["intel", "Smartest", {}], ["value", "Most efficient", {"pareto": "1"}], ["throughput", "Fastest", {}], ["newest", "Newest", {}]])
    } else {
        json!([["eff_low", "Günstigste", {}], ["intel", "Klügste", {}], ["value", "Effizienteste", {"pareto": "1"}], ["throughput", "Schnellste", {}], ["newest", "Neueste", {}]])
    }));
    put("param_opts", json_value(if en { json!(PARAM_OPTS_EN) } else { json!(PARAM_OPTS) }));
    put("front", json_value(json!(front)));
    put("n_aa", Value::from(n_aa as i64));
    ui::render_v(&req, "models.html", u, sess, 200, c)
}

#[allow(dead_code)]
fn _keep(_: &dyn Fn() -> (i64, i64)) {
    let _ = (db::now(), core::month_of(None), stats::PALETTE.len());
    let _ = redirect_code;
}
