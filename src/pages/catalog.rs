//! `catalog_rows(user)`: eine Zeile je sichtbarem Modell (Preise, Kennzahlen, Hinweise) – Port aus pages.py.
//! Alle Daten kommen aus Sammel-Abfragen (`bulk`), keine Abfrage pro Modell.
use std::collections::{BTreeSet, HashMap};

use minijinja::Value;
use serde_json::{Value as J, json};

use super::bulk::{self, Profiles};
use crate::core::now_ts;
use crate::core::prices::{effective_prices_r, or_batch_prices};
use crate::core::routing::route_price;
use crate::core::stats::{RouteStats, est_cost};
use crate::core::timepricing::{parse_time_pricing, price_factor_r};
use crate::core::{self, Route};
use crate::db::{self, Row, RowExt};
use crate::tiers;
use crate::ui::fmt::{round_half_even, short_f};
use crate::ui::pyfmt;

/// Ausgabeart → Katalog-Art (`KIND_OF`).
pub fn kind_of(om: &str) -> &'static str {
    match om {
        "embeddings" => "embed",
        "image" => "image",
        "video" => "video",
        "speech" => "speech",
        "transcription" => "transcription",
        "rerank" => "rerank",
        _ => "chat",
    }
}

pub fn is_media(kind: &str) -> bool {
    matches!(kind, "image" | "video" | "speech" | "transcription" | "rerank")
}

/// Fertiger Katalog: Zeilen als JSON (für Filter/Sortierung) und als Template-Wert (einmal konvertiert).
pub struct Catalog {
    pub rows: Vec<Row>,
    pub value: Value,
    /// Aktive Routen je Modell-ID (für Startseite/Chat ohne weitere Abfragen).
    pub routes: HashMap<i64, Vec<Route>>,
    /// Statistik aller Routen (24 h).
    pub stats: HashMap<i64, RouteStats>,
}

impl Catalog {
    pub fn by_slug(&self, slug: &str) -> Option<&Row> {
        self.rows.iter().find(|r| r.str("slug") == slug)
    }
}

fn mods_of(m: &Row) -> Vec<String> {
    let s = m.opt_str("input_modalities").filter(|s| !s.is_empty()).unwrap_or("text");
    s.split(',').filter(|x| !x.is_empty()).map(String::from).collect()
}

fn pnote(k: &str, t: String, h: &str) -> Row {
    let mut n = Row::new();
    n.insert("k".into(), json!(k));
    n.insert("t".into(), json!(t));
    n.insert("h".into(), json!(h));
    n
}

fn batch_native(r: &Route) -> bool {
    matches!(r.batch_api.as_str(), "openai" | "anthropic") && r.batch_api == r.ptype && (if r.batch_factor == 0.0 { 1.0 } else { r.batch_factor }) < 1.0
}

fn max_i(rs: &[Route], f: impl Fn(&Route) -> Option<i64>) -> i64 {
    rs.iter().map(|r| f(r).unwrap_or(0)).max().unwrap_or(0)
}

fn media_row(m: &Row, rs: &[Route], kind: &str, st: &[RouteStats], t7: i64, req7: i64, fav: bool) -> Row {
    let heads: Vec<(Option<f64>, String)> = rs
        .iter()
        .map(|r| {
            let mut row = Row::new();
            if let Some(mp) = &r.media_pricing {
                row.insert("media_pricing".into(), json!(mp));
            }
            crate::media::headline(&crate::media::pricing(&row).unwrap_or_default())
        })
        .collect();
    let mut hl = heads[0].clone();
    for h in &heads[1..] {
        let k = |x: &(Option<f64>, String)| (x.0.is_none(), x.0.unwrap_or(0.0));
        if (k(h).0, k(h).1) < (k(&hl).0, k(&hl).1) {
            hl = h.clone();
        }
    }
    let slug = m.str("slug");
    let provs: BTreeSet<String> = rs.iter().map(|r| r.plabel.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| r.pname.clone())).collect();
    let lat = st.iter().filter_map(|s| s.latency_ms).fold(None, |a: Option<f64>, x| Some(a.map_or(x, |y| y.min(x))));
    let mut o = Row::new();
    let mut put = |k: &str, v: J| {
        o.insert(k.to_string(), v);
    };
    put("m", J::Object(m.clone()));
    put("id", json!(m.i64("id")));
    put("slug", json!(slug));
    put("name", json!(m.opt_str("name").filter(|s| !s.is_empty()).unwrap_or(slug)));
    put("author", json!(m.opt_str("author").filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| slug.split('/').next().unwrap_or("").to_string())));
    put("desc", json!(m.opt_str("description").unwrap_or("")));
    put("providers", json!(provs));
    put("ctx", json!(0));
    put("max_out", json!(0));
    put("price_in", json!(hl.0.unwrap_or(0.0)));
    put("price_out", json!(0.0));
    put("price_cache_read", json!(0.0));
    put("price_cache_write", json!(0.0));
    put("uptime", J::Null);
    put("tpsNow", J::Null);
    put("media_price", json!(hl.0));
    put("media_unit", json!(hl.1));
    put("price_notes", json!([]));
    for k in ["aa", "aa_coding", "aa_agentic", "aa_cost", "tps"] {
        put(k, J::Null);
    }
    put("latency", json!(lat));
    put("tokens7", json!(t7));
    put("req7", json!(req7));
    put("modalities", json!(mods_of(m)));
    put("created", json!(m.opt_f64("created_at").unwrap_or(0.0)));
    put("fav", json!(fav));
    put("tools", json!(false));
    put("reasoning", json!(false));
    put("kind", json!(kind));
    for k in ["eff", "value", "value_eff"] {
        put(k, J::Null);
    }
    put("params", json!([]));
    put("tiers", json!([]));
    put("batch", json!(false));
    o
}

fn notes_of(m: &Row, rs: &[Route], cheapest: &Route) -> Vec<Row> {
    let now = now_ts();
    let mut notes: Vec<Row> = Vec::new();
    let lt: Vec<&Route> = rs.iter().filter(|r| r.long_threshold.is_some_and(|t| t != 0) && r.price_in_long.is_some()).collect();
    if !lt.is_empty() {
        let thr = lt.iter().filter_map(|r| r.long_threshold).min().unwrap_or(0);
        notes.push(pnote("long", format!("ab {} teurer", short_f(thr as f64)), "Über dieser Prompt-Länge gilt für den ganzen Request ein höherer Preis"));
    }
    if let Some(r0) = rs.iter().find(|r| r.time_pricing.as_deref().is_some_and(|s| parse_time_pricing(&J::String(s.to_string())).is_some())) {
        let (_, lab) = price_factor_r(r0, None);
        let tpi = parse_time_pricing(&J::String(r0.time_pricing.clone().unwrap_or_default())).unwrap_or_default();
        let label = tpi.str("label").to_string();
        let t = match &lab {
            Some(l) => format!("jetzt {l}"),
            None => format!("{label}-Zeiten"),
        };
        let h = format!("Zeittarif: in den {label}-Zeiten × {} – Zeiten auf der Modellseite", pyfmt::g(tpi.f64("factor")));
        notes.push(pnote(if lab.is_some() { "peak" } else { "tp" }, t, &h));
    }
    let ch: Vec<f64> = rs.iter().filter(|r| r.price_in_next.is_some()).filter_map(|r| r.price_change_at).filter(|t| *t != 0.0 && *t > now).collect();
    if !ch.is_empty() {
        let mut n = pnote("change", "Preis ändert sich".into(), "Angekündigte Preisänderung des Providers");
        n.insert("ts".into(), json!(ch.iter().cloned().fold(f64::INFINITY, f64::min) as i64));
        notes.push(n);
    }
    if rs.iter().any(batch_native) {
        notes.push(pnote("batch", "Batch −50\u{202f}%".into(), "Über die Batch-API günstiger (Ergebnis in 24 h)"));
    }
    let eol: Vec<f64> = rs.iter().filter_map(|r| r.deprecated_at).filter(|t| *t != 0.0).collect();
    if !eol.is_empty() && eol.len() == rs.len() {
        let mut n = pnote("change", "wird abgeschaltet".into(), "Der Provider schaltet das Modell ab – Nachfolger auf der Modellseite");
        n.insert("ts".into(), json!(eol.iter().cloned().fold(f64::INFINITY, f64::min) as i64));
        notes.insert(0, n);
    }
    if m.str("slug").contains("contributor") {
        notes.insert(0, pnote("data", "Daten → Meta-Training".into(), "Contributor-Modus: Meta verwendet Prompts, Dateien und Antworten zum Training. Dafür stark vergünstigt."));
    }
    let ep = effective_prices_r(cheapest, 0, None, false, None);
    if ep.deal != 0.0 {
        notes.insert(0, pnote("deal", format!("−{} % Aktion", round_half_even(ep.deal * 100.0)), "Aktionspreis des Providers – endet die Aktion, gilt automatisch wieder der Listenpreis"));
    }
    notes
}

/// Baut den Katalog für `user` (None = öffentlich). `host` = Geo-Host der Seite (leer = kein Host-Zwang).
pub fn build(user: Option<&Row>) -> Catalog {
    build_host(user, "")
}

/// Wie `build`, mit explizitem Geo-Host (für Seiten hinter eu./global.-Hosts).
pub fn build_host(user: Option<&Row>, host: &str) -> Catalog {
    let permitted = core::models::permitted_filter(user);
    // Datenresidenz: wirksame Pflicht (Nutzer/Key-los + Host) einmalig – dieselbe Logik wie /v1/models.
    let (eff_geo, eff_conflict) = crate::proxy::prepare::effective_with_host(user, None, None, host);
    let tokens7: HashMap<String, i64> = core::live::model_tokens(7).into_iter().collect();
    let req7: HashMap<String, i64> = db::q(
        "SELECT model, COUNT(*) n FROM usage WHERE ts>=? AND status<400 AND media_kind IS NOT NULL GROUP BY model",
        &[&(now_ts() - 7.0 * 86400.0)],
    )
    .iter()
    .map(|r| (r.str("model").to_string(), r.i64("n")))
    .collect();
    let favs: std::collections::HashSet<i64> = match user {
        Some(u) => db::q("SELECT model_id FROM favorites WHERE user_id=?", &[&u.i64("id")]).iter().map(|r| r.i64("model_id")).collect(),
        None => Default::default(),
    };
    let uid = user.map(|u| u.i64("id"));
    let mut routes = bulk::routes_by_model(user);
    let stats = bulk::stats_all();
    let profiles = Profiles::load();
    let dflt = RouteStats::default();
    let mut out: Vec<Row> = Vec::new();
    for m in db::q("SELECT * FROM models WHERE enabled=1", &[]) {
        let slug = m.str("slug").to_string();
        if !permitted(&slug) {
            continue;
        }
        let mut rs: Vec<Route> = routes.remove(&m.i64("id")).unwrap_or_default();
        // Datenresidenz: nur Routen, die die Pflicht erfüllen, zeigen (zentral ueber geo_filter).
        let (filtered, _why) = crate::proxy::prepare::geo_filter(rs.clone(), eff_geo, eff_conflict, None);
        rs = filtered;
        // Gefilterte Routen fuer den Rueckgabewert festhalten (Startseite/Chat ohne weitere Abfragen).
        routes.insert(m.i64("id"), rs.clone());
        let kind = kind_of(m.opt_str("output_modalities").filter(|s| !s.is_empty()).unwrap_or("text"));
        if is_media(kind) {
            rs.retain(|r| r.media_pricing.as_deref().is_some_and(|s| !s.is_empty()));
        }
        if rs.is_empty() {
            continue;
        }
        let st: Vec<RouteStats> = rs.iter().map(|r| stats.get(&r.route_id).cloned().unwrap_or_else(|| dflt.clone())).collect();
        let t7 = tokens7.get(&slug).copied().unwrap_or(0);
        let fav = favs.contains(&m.i64("id"));
        if is_media(kind) {
            out.push(media_row(&m, &rs, kind, &st, t7, req7.get(&slug).copied().unwrap_or(0), fav));
            continue;
        }
        let prof_pref = profiles.profile(&slug, None);
        let cheapest = match bulk::preferred(&rs, &stats, &prof_pref) {
            Some(i) => rs[i].clone(),
            None => rs.iter().fold(None::<&Route>, |a, r| match a {
                Some(b) if route_price(r) >= route_price(b) => Some(b),
                _ => Some(r),
            }).cloned().unwrap_or_else(|| rs[0].clone()),
        };
        let notes = notes_of(&m, &rs, &cheapest);
        let ep = effective_prices_r(&cheapest, 0, None, false, None);
        let tps: Vec<f64> = st.iter().filter_map(|s| s.tps).filter(|x| *x != 0.0).collect();
        let lat: Vec<f64> = st.iter().filter_map(|s| s.latency_ms).collect();
        let prof = profiles.profile(&slug, uid);
        let toks = prof.prompt + prof.out;
        let eff = if toks != 0 && !cheapest.batch_only() { Some(est_cost(&cheapest, &prof, None, true, false) / toks as f64 * 1e6) } else { None };
        let aa = m.opt_f64("aa_intel");
        let aac = m.opt_f64("aa_cost_task");
        let spr = m.opt_str("supported_params").unwrap_or("");
        let sp: Vec<String> = spr.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
        let mut trs: BTreeSet<&str> = BTreeSet::new();
        for r in &rs {
            for t in tiers::TIERS {
                if *t != "standard" && tiers::factors(r, t, None).is_some() {
                    trs.insert(t);
                }
            }
        }
        let has_batch = rs.iter().any(batch_native) || rs.iter().any(|r| r.ptype == "openrouter" && or_batch_prices(r).is_some());
        let provs: BTreeSet<String> = rs.iter().map(|r| r.plabel.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| r.pname.clone())).collect();
        let min_f = |v: &[f64]| v.iter().cloned().fold(None, |a: Option<f64>, x| Some(a.map_or(x, |y| y.min(x))));
        let max_f = |v: &[f64]| v.iter().cloned().fold(None, |a: Option<f64>, x| Some(a.map_or(x, |y| y.max(x))));
        let mut o = Row::new();
        let mut put = |k: &str, v: J| {
            o.insert(k.to_string(), v);
        };
        put("m", J::Object(m.clone()));
        put("id", json!(m.i64("id")));
        put("slug", json!(slug));
        put("name", json!(m.opt_str("name").filter(|s| !s.is_empty()).unwrap_or(&slug)));
        put("author", json!(m.opt_str("author").filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| slug.split('/').next().unwrap_or("").to_string())));
        put("desc", json!(m.opt_str("description").unwrap_or("")));
        put("providers", json!(provs));
        put("ctx", json!(max_i(&rs, |r| r.context_length)));
        put("max_out", json!(max_i(&rs, |r| r.max_output)));
        put("price_in", json!(ep.in_));
        put("price_out", json!(ep.out));
        put("price_cache_read", json!(ep.cache_read));
        put("price_cache_write", json!(ep.cache_write));
        // Uptime/TPS der besten Route (Median-Logik wie RouteStats) für die Grid-Telemetrie
        let best_up = rs
            .iter()
            .filter_map(|r| stats.get(&r.route_id).and_then(|s| s.uptime))
            .fold(None::<f64>, |a, x| Some(a.map_or(x, |y| y.max(x))));
        put("uptime", json!(best_up));
        let best_tps_now = rs
            .iter()
            .filter_map(|r| stats.get(&r.route_id).and_then(|s| s.tps_now))
            .fold(None::<f64>, |a, x| Some(a.map_or(x, |y| y.max(x))));
        put("tpsNow", json!(best_tps_now));
        put("price_notes", J::Array(notes.into_iter().map(J::Object).collect()));
        put("aa", json!(aa));
        put("aa_coding", json!(m.opt_f64("aa_coding")));
        put("aa_agentic", json!(m.opt_f64("aa_agentic")));
        put("aa_cost", json!(aac));
        put("tps", json!(max_f(&tps)));
        put("latency", json!(min_f(&lat)));
        put("tokens7", json!(t7));
        put("modalities", json!(mods_of(&m)));
        put("created", json!(m.opt_f64("created_at").unwrap_or(0.0)));
        put("fav", json!(fav));
        put("eff", json!(eff));
        put("value", json!(match (aa, aac) { (Some(a), Some(c)) if c != 0.0 => Some(a / c), _ => None }));
        put("value_eff", json!(match (aa, eff) { (Some(a), Some(e)) if e != 0.0 => Some(a / e), _ => None }));
        put("params", json!(sp));
        put("tiers", json!(trs));
        put("batch", json!(has_batch));
        put("tools", json!(if spr.is_empty() { true } else { spr.contains("tools") }));
        put("reasoning", json!(spr.contains("reasoning")));
        put("kind", json!(kind));
        out.push(o);
    }
    // Nur Routen, die im Katalog bleiben (Pflicht-gefiltert) – sonst zeigt die Startseite
    // Modelle, deren einzige passende Route fuer diesen Nutzer/Host gar nicht ausgewaehlt wurde.
    let keep: std::collections::HashSet<i64> = out.iter().map(|r| r.i64("id")).collect();
    routes.retain(|mid, _| keep.contains(mid));
    let value = crate::ui::json_value(J::Array(out.iter().cloned().map(J::Object).collect()));
    Catalog { rows: out, value, routes, stats }
}
