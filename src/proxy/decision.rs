//! Routing-Begründung für Logs/Aktivität/`/generation`: route_decision, conv_note, conv_log, route_log.
use std::collections::HashMap;

use serde_json::Value;

use super::util::{ago, group, plabel};
use crate::core::conv::{ConvCosts, Ctx};
use crate::core::order::OrderMeta;
use crate::core::routing::pin_first;
use crate::core::{Route, models::VARIANTS};
use crate::db::Row;

/// `{why, note, best, est}` – warum steht routes[0] vorne?
#[derive(Clone, Debug, Default)]
pub struct Decision {
    pub why: String,
    pub note: String,
    pub best: Option<(String, f64)>,
    pub est: HashMap<i64, Option<f64>>,
}

/// Zusätze zur Begründung, die `prepare` aus dem Request kennt.
#[derive(Default)]
pub struct DecisionIn<'a> {
    pub variant: Option<&'a str>,
    pub meta: Option<&'a OrderMeta>,
    pub ctx: Option<&'a Ctx>,
    pub signer: Option<i64>,
}

fn names(rs: &[&Route]) -> String {
    let head: Vec<String> = rs.iter().take(3).map(|r| plabel(r)).collect();
    let more = if rs.len() > 3 { format!(" +{}", rs.len() - 3) } else { String::new() };
    format!("{}{}", head.join(", "), more)
}

fn join4(v: &[String]) -> String {
    v.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
}

/// Python `min(..., key=(round(rank*1e6, 6), route_id))`.
fn key(rank: f64, id: i64) -> (i128, i64) {
    ((rank * 1e12).round() as i128, id)
}

pub fn route_decision(din: &DecisionIn, base: &[Route], routes: &[Route], why_out: &HashMap<i64, String>) -> Decision {
    let empty = OrderMeta::default();
    let meta = din.meta.unwrap_or(&empty);
    let cost = &meta.cost;
    let rank: &HashMap<i64, f64> = if meta.total.is_empty() { &meta.cost } else { &meta.total };
    let est: HashMap<i64, Option<f64>> = routes.iter().map(|r| (r.route_id, cost.get(&r.route_id).copied())).collect();
    let best = routes
        .iter()
        .filter(|r| rank.contains_key(&r.route_id))
        .min_by_key(|r| key(rank[&r.route_id], r.route_id));
    let mut out = Decision {
        why: "price".into(),
        note: String::new(),
        best: best.map(|b| (plabel(b), cost.get(&b.route_id).copied().unwrap_or(0.0))),
        est,
    };
    let Some(first) = routes.first() else { return out };
    let sort = if meta.sort.is_empty() { "price" } else { meta.sort.as_str() };
    let src = match din.variant {
        Some(v) => format!(":{}", VARIANTS.iter().find(|(_, s)| *s == v).map(|(k, _)| *k).unwrap_or("")),
        None => "provider.sort".to_string(),
    };
    let is_best = best.is_some_and(|b| b.route_id == first.route_id);
    let set = |out: &mut Decision, why: &str, note: String| {
        out.why = why.to_string();
        out.note = note;
    };
    if pin_first(first) != 0 && meta.pin_override {
        let tail = if is_best {
            String::new()
        } else {
            best.map(|b| format!(" – günstigster wäre {}", plabel(b))).unwrap_or_default()
        };
        set(
            &mut out,
            "pin",
            format!(
                "Abo zuerst: {} kommt immer vor den anderen (Admin-Einstellung „immer zuerst“){tail} – Client-Vorgabe (only/ignore/order) überstimmt, gilt nur als Fallback",
                plabel(first)
            ),
        );
    } else if !meta.order.is_empty() {
        set(&mut out, "order", format!("Eigene Reihenfolge (provider.order: {})", join4(&meta.order)));
    } else if sort == "throughput" {
        set(&mut out, "sort", format!("Schnellster Durchsatz statt günstigster Preis ({src})"));
    } else if sort == "latency" {
        set(&mut out, "sort", format!("Niedrigste Latenz statt günstigster Preis ({src})"));
    } else if sort == "priority" {
        set(&mut out, "sort", "Feste Provider-Priorität (Admin-Einstellung)".into());
    } else if pin_first(first) != 0 && !is_best {
        let tail = best.map(|b| format!(" – günstigster wäre {}", plabel(b))).unwrap_or_default();
        set(
            &mut out,
            "pin",
            format!("Abo zuerst: {} kommt immer vor den anderen (Admin-Einstellung „immer zuerst“){tail}", plabel(first)),
        );
    } else if meta.probe == Some(first.route_id) {
        set(
            &mut out,
            "probe",
            format!(
                "Test: {} ist am günstigsten, war zuletzt gestört – geht es wieder? Falls nicht, übernimmt sofort der nächste Provider",
                plabel(first)
            ),
        );
    } else if din.signer == Some(first.route_id) {
        set(
            &mut out,
            "cache",
            format!(
                "Bleibt bei {p}: der Verlauf enthält eine von {p} signierte Denkspur – die gilt nur dort (andere Anbieter lehnen sie mit 400 ab)",
                p = plabel(first)
            ),
        );
    } else if !meta.conv.is_empty() && sort == "price" && is_best {
        let (why, note) = conv_note(first, meta, din.ctx, routes);
        set(&mut out, &why, note);
    } else if !is_best && best.is_some() {
        let fc = cost.get(&first.route_id).copied().unwrap_or(0.0);
        let cheaper: Vec<&Route> = routes.iter().filter(|r| cost.get(&r.route_id).is_some_and(|c| *c < fc)).collect();
        let why: Vec<String> = cheaper
            .iter()
            .take(3)
            .map(|r| {
                let w = why_out.get(&r.route_id).cloned().unwrap_or_else(|| {
                    if r.priority > first.priority { "Admin-Priorität".into() } else { "gerade gestört".into() }
                });
                format!("{}: {}", plabel(r), w)
            })
            .collect();
        out.note = format!("Günstigster erreichbarer Provider{}", if why.is_empty() { String::new() } else { format!(" ({})", why.join("; ")) });
    } else {
        out.note = "Günstigster Provider für diesen Request".into();
    }
    // günstigere Provider, die für DIESEN Request gar nicht in Frage kamen
    if let Some(b) = best {
        let bc = cost.get(&b.route_id).copied().unwrap_or(0.0);
        let skipped: Vec<&Route> =
            base.iter().filter(|r| !out.est.contains_key(&r.route_id) && cost.get(&r.route_id).is_some_and(|c| *c < bc)).collect();
        if !skipped.is_empty() && (out.why == "price" || out.why == "cache") {
            let mut reasons: Vec<(String, Vec<&Route>)> = Vec::new();
            for r in skipped {
                let k = why_out.get(&r.route_id).cloned().unwrap_or_else(|| "passt nicht zum Request".into());
                match reasons.iter_mut().find(|(n, _)| *n == k) {
                    Some((_, v)) => v.push(r),
                    None => reasons.push((k, vec![r])),
                }
            }
            let parts: Vec<String> = reasons.iter().take(3).map(|(k, rs)| format!("{} ({k})", names(rs))).collect();
            out.note.push_str(&format!(". Günstiger, aber ungeeignet: {}", parts.join("; ")));
        }
    }
    if !meta.only.is_empty() {
        out.note.push_str(&format!(" · nur {}", join4(&meta.only)));
    }
    if !meta.ignore.is_empty() {
        out.note.push_str(&format!(" · ohne {}", join4(&meta.ignore)));
    }
    out
}

/// Begründung, wenn die Gesamtrechnung entschieden hat: bleibt beim warmen Anbieter / wechselt / günstigster.
fn conv_note(first: &Route, meta: &OrderMeta, ctx: Option<&Ctx>, routes: &[Route]) -> (String, String) {
    let conv: &HashMap<i64, ConvCosts> = &meta.conv;
    let gap = ctx.and_then(|c| c.gap);
    let warm = ctx.and_then(|c| c.warm);
    let Some(f) = conv.get(&first.route_id) else { return ("price".into(), "Günstigster Provider für dieses Gespräch".into()) };
    let mut cheaper: Vec<&Route> = routes
        .iter()
        .filter(|r| r.route_id != first.route_id && conv.get(&r.route_id).is_some_and(|c| c.steady < f.steady * 0.999))
        .collect();
    cheaper.sort_by(|a, b| conv[&a.route_id].steady.partial_cmp(&conv[&b.route_id].steady).unwrap_or(std::cmp::Ordering::Equal));
    if warm == Some(first.route_id) && !cheaper.is_empty() {
        let o = cheaper[0];
        let c2 = &conv[&o.route_id];
        let save = f.steady - c2.steady;
        let extra = c2.now - f.now;
        let note = if save > 0.0 {
            let k = extra / save;
            format!(
                "Bleibt bei {p}: Gespräch dort warm (~{fr:.0} % aus Cache, letzter Request vor {a}). {o} wäre pro Folge-Request ≈{save:.5} $ günstiger, der Wechsel kostet jetzt aber ≈{extra:.5} $ mehr – lohnt erst nach ~{k:.0} Requests, erwartet sind noch ~{rest:.0}",
                p = plabel(first),
                fr = f.frac * 100.0,
                a = ago(gap),
                o = plabel(o),
                rest = f.rest
            )
        } else {
            format!("Bleibt bei {}: Gespräch dort warm", plabel(first))
        };
        return ("cache".into(), note);
    }
    if let Some(w) = warm.filter(|w| *w != first.route_id)
        && let Some(wr) = routes.iter().find(|r| r.route_id == w)
        && let Some(cw) = conv.get(&w)
    {
        let why = if cw.frac < 0.05 {
            format!("Cache bei {} nach {} Pause vermutlich kalt", plabel(wr), ago(gap))
        } else {
            format!("{} auf Dauer günstiger", plabel(first))
        };
        return (
            "price".into(),
            format!(
                "Wechsel von {} zu {}: {why} – Gespräch gesamt ≈{:.5} $ statt ≈{:.5} $ (noch ~{:.0} Requests erwartet)",
                plabel(wr),
                plabel(first),
                f.total,
                cw.total,
                f.rest
            ),
        );
    }
    let tail = if f.frac > 0.05 { format!(" ({}, ~{:.0} % aus Cache)", f.src, f.frac * 100.0) } else { String::new() };
    ("price".into(), format!("Günstigster Provider für dieses Gespräch{tail}"))
}

/// Spalten conv_* – exakte Messdaten für die Cache-Kurven.
pub fn conv_log(ck: Option<&str>, ctx: Option<&Ctx>, route: &Route) -> Row {
    let mut m = Row::new();
    let Some(ck) = ck.filter(|c| !c.is_empty()) else { return m };
    let r1 = |x: f64| (x * 10.0).round() / 10.0;
    m.insert("conv_key".into(), Value::from(ck));
    m.insert("conv_turn".into(), ctx.map(|c| Value::from(c.turn)).unwrap_or(Value::Null));
    m.insert("conv_gap".into(), ctx.and_then(|c| c.gap).map(|g| Value::from(r1(g))).unwrap_or(Value::Null));
    m.insert("ur_gap".into(), ctx.and_then(|c| c.ur.get(&route.route_id)).map(|g| Value::from(r1(*g))).unwrap_or(Value::Null));
    m
}

/// Spalten route_why/route_note/est_* für diesen Versuch (Versuch > 0 = Fallback nach Fehler).
pub fn route_log(dec: Option<&Decision>, route: &Route, i: usize, prev: Option<&Route>, last_err_status: u16) -> Row {
    let mut m = Row::new();
    let Some(dec) = dec else { return m };
    let cut = |s: &str| -> String { s.chars().take(400).collect() };
    m.insert("route_why".into(), Value::from(dec.why.clone()));
    m.insert("route_note".into(), Value::from(cut(&dec.note)));
    m.insert("est_route".into(), dec.est.get(&route.route_id).copied().flatten().map(Value::from).unwrap_or(Value::Null));
    m.insert("est_best".into(), dec.best.as_ref().map(|b| Value::from(b.1)).unwrap_or(Value::Null));
    m.insert("best_provider".into(), dec.best.as_ref().map(|b| Value::from(b.0.chars().take(60).collect::<String>())).unwrap_or(Value::Null));
    if i > 0
        && let Some(prev) = prev
    {
        m.insert("route_why".into(), Value::from("fallback"));
        let orig = if dec.note.is_empty() { String::new() } else { format!(" · ursprünglich: {}", dec.note) };
        m.insert("route_note".into(), Value::from(cut(&format!("Fallback: {} antwortete {}{}", plabel(prev), last_err_status, orig))));
    }
    m
}

/// Tausenderpunkt-Schreibweise für „Prompt zu lang“.
pub fn dots(n: i64) -> String {
    group(n)
}
