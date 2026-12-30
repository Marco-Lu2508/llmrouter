//! Port von core.py: order_routes – Reihenfolge der Routen (provider.order/only/ignore/sort, kranke nach hinten, Probe,
//! Sticky, Gesamtrechnung je Gespräch). Hilfen (pkeys, sick_reason, probe_due …) in `routing.rs`.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::core::conv::{self, ConvCosts, Ctx};
use crate::core::prices::effective_prices_r;
use crate::core::route::Route;
use crate::core::routing::{pin_first, pkeys, probe_due, sick_reason, tie_prefer, PROBE, STICKY_MARGIN};
use crate::core::stats::{self, Profile, RouteStats};
use crate::core::now_ts;
use crate::db;

/// Optionen für order_routes (Python-Keyword-Argumente).
#[derive(Default)]
pub struct OrderOpts<'a> {
    pub sort: Option<&'a str>,
    pub prefs: Option<&'a Value>,
    pub prof: Option<&'a Profile>,
    pub tier: Option<&'a str>,
    pub warm_route: Option<i64>,
    pub probe: bool,
    pub ctx: Option<&'a Ctx>,
    /// Strikter No-Fallback (Header/Key/Nutzer): nur die erste Route bleibt übrig –
    /// kein Wechsel auf andere Anbieter/Routen, auch nicht auf den teuersten Fallback.
    pub no_fallback: bool,
}

/// Meta-Ausgabe von order_routes (Python meta-Dict).
#[derive(Default, Debug)]
pub struct OrderMeta {
    pub probe: Option<i64>,
    pub sick_why: HashMap<i64, String>,
    pub conv: HashMap<i64, ConvCosts>,
    pub total: HashMap<i64, f64>,
    pub sort: String,
    pub cost: HashMap<i64, f64>,
    pub sticky: bool,
    pub order: Vec<String>,
    pub only: Vec<String>,
    pub ignore: Vec<String>,
    pub sick: HashSet<i64>,
    /// Abo-Route (pin_first) hat eine Client-Vorgabe (only/ignore/order/sort) überstimmt.
    pub pin_override: bool,
}

fn strs(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_lowercase())).collect())
        .unwrap_or_default()
}

/// OpenRouter-ähnlich: provider.order/only/ignore, sort=price|throughput|latency|priority, kranke Provider nach hinten.
#[allow(clippy::neg_cmp_op_on_partial_ord)] // `not (tps >= m)` wie Python (NaN-sicher)
pub fn order_routes(routes: Vec<Route>, o: &OrderOpts) -> (Vec<Route>, OrderMeta) {
    let empty = Value::Null;
    let prefs = o.prefs.unwrap_or(&empty);
    let mut meta = OrderMeta::default();
    let mut rs = routes;
    let only: HashSet<String> = strs(prefs.get("only")).into_iter().collect();
    let ignore: HashSet<String> = strs(prefs.get("ignore")).into_iter().collect();
    // Abo (pin_first) überstimmt die Client-Sperren only/ignore: Die Admin-Einstellung
    // „immer zuerst" gilt auch gegen provider.only/ignore des Clients (15.12.: ein Client,
    // der nur einen einzelnen Anbieter erlaubte, umging den Token Plan komplett und
    // erzeugte echte OpenRouter-Kosten) – erlaubte Provider bleiben Fallbacks.
    let mut pin_override = rs.iter().any(|r| {
        pin_first(r) != 0
            && ((!only.is_empty() && pkeys(r).is_disjoint(&only))
                || (!ignore.is_empty() && !pkeys(r).is_disjoint(&ignore)))
    });
    if !only.is_empty() {
        rs.retain(|r| pin_first(r) != 0 || !pkeys(r).is_disjoint(&only));
    }
    if !ignore.is_empty() {
        rs.retain(|r| pin_first(r) != 0 || pkeys(r).is_disjoint(&ignore));
    }
    let qs: HashSet<String> = strs(prefs.get("quantizations")).into_iter().collect();
    if !qs.is_empty() {
        rs.retain(|r| {
            let q = r.quant.clone().unwrap_or_else(|| "unknown".into()).to_lowercase();
            qs.contains(&q) || (q == "mxfp8" && qs.contains("fp8"))
        });
    }
    if let Some(mp) = prefs.get("max_price").filter(|v| v.is_object()) {
        let lim_in = mp.get("prompt").and_then(num);
        let lim_out = mp.get("completion").and_then(num);
        rs.retain(|r| {
            let p = effective_prices_r(r, 0, None, false, None);
            lim_in.is_none_or(|l| p.in_ <= l + 1e-12) && lim_out.is_none_or(|l| p.out <= l + 1e-12)
        });
    }
    let srt = prefs.get("sort").map(|v| if v.is_object() { v.get("by").cloned().unwrap_or(Value::Null) } else { v.clone() });
    let wished: Option<String> = srt
        .as_ref()
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| o.sort.filter(|s| !s.is_empty()).map(str::to_string));
    let has_wish = wished.is_some();
    let sort_s: String = wished
        .or_else(|| crate::core::endpoints::current().map(|e| e.sort.clone()).filter(|s| !s.is_empty()))
        .or_else(|| {
            let d = db::get_setting("default_sort");
            (!d.is_empty()).then_some(d)
        })
        .unwrap_or_else(|| "price".into());
    let sort = if ["price", "throughput", "latency", "priority"].contains(&sort_s.as_str()) { sort_s } else { "price".into() };
    // Key mit fester Endpoint-Reihenfolge: Innerhalb eines Endpoints gilt dessen eigene Routing-Vorgabe.
    let sort_of = |r: &Route| -> &str {
        match &r.ep {
            Some(e) if !has_wish => crate::core::endpoints::SORTS.iter().copied().find(|s| *s == e.sort).unwrap_or(&sort),
            _ => &sort,
        }
    };

    let mut stats_map: HashMap<i64, RouteStats> = HashMap::new();
    for r in &rs {
        stats_map.insert(r.route_id, stats::route_stats(r.route_id));
    }
    let mut sick_why: HashMap<i64, String> = HashMap::new();
    for r in &rs {
        if let Some(w) = sick_reason(r, &stats_map[&r.route_id]) {
            sick_why.insert(r.route_id, w);
        }
    }
    let mut sick_of: HashMap<i64, i64> = rs.iter().map(|r| (r.route_id, sick_why.contains_key(&r.route_id) as i64)).collect();

    let prof_owned;
    let prof: &Profile = match o.prof {
        Some(p) => p,
        None => {
            prof_owned = stats::request_profile(rs.first().map(|r| r.mslug.as_str()), None, "chat", None);
            &prof_owned
        }
    };
    // Gratis-Endpoints (OpenRouter `:free`): unsere Kosten 0 → vor allen bezahlten (Preisspalten = Abrechnung)
    let mut cost: HashMap<i64, f64> = rs
        .iter()
        .map(|r| (r.route_id, if r.is_free() { 0.0 } else { stats::est_cost(r, prof, o.tier, true, false) }))
        .collect();
    let conv_map: HashMap<i64, ConvCosts> = match o.ctx {
        Some(ctx) if !rs.is_empty() => rs.iter().map(|r| (r.route_id, conv::conv_costs(r, prof, ctx, o.tier))).collect(),
        _ => HashMap::new(),
    };
    if !conv_map.is_empty() {
        cost = conv_map.iter().map(|(k, c)| (*k, c.now)).collect();
    }
    let mut rank: HashMap<i64, f64> = if !conv_map.is_empty() {
        conv_map.iter().map(|(k, c)| (*k, c.total)).collect()
    } else {
        cost.clone()
    };
    for r in rs.iter().filter(|r| r.is_free()) {
        cost.insert(r.route_id, 0.0);
        rank.insert(r.route_id, 0.0);
    }

    let mut probed: Option<i64> = None;
    if o.probe && !sick_why.is_empty() && sort == "price" && prefs.get("order").is_none() {
        // Günstiger als der beste gesunde Anbieter – oder in der Reihenfolge des Keys vor ihm
        let first_tier = rs.iter().filter(|r| sick_of[&r.route_id] == 0).map(|r| r.ep_tier).min();
        let healthy: Vec<f64> = rs
            .iter()
            .filter(|r| sick_of[&r.route_id] == 0 && Some(r.ep_tier) == first_tier)
            .filter_map(|r| rank.get(&r.route_id).copied())
            .collect();
        let min_h = healthy.iter().copied().fold(f64::INFINITY, f64::min);
        let mut cand: Vec<&Route> = rs
            .iter()
            .filter(|r| sick_of[&r.route_id] == 1 && rank.contains_key(&r.route_id))
            .filter(|r| first_tier.is_none_or(|t| r.ep_tier < t || (r.ep_tier == t && rank[&r.route_id] < min_h)))
            .filter(|r| probe_due(r, &stats_map[&r.route_id]))
            .collect();
        cand.sort_by(|a, b| a.ep_tier.cmp(&b.ep_tier).then(rank[&a.route_id].partial_cmp(&rank[&b.route_id]).unwrap_or(std::cmp::Ordering::Equal)));
        if let Some(c) = cand.first() {
            probed = Some(c.route_id);
            sick_of.insert(c.route_id, 0);
        }
    }

    let std_tier = matches!(o.tier, None | Some("standard"));
    // Schlüssel: (only, sick, Platz des Endpoints, -pin, k, priority, -tie_prefer, route_id); k = round(rank*1e6, 6) bzw. Durchsatz/Latenz
    let mut keyed: Vec<(Vec<f64>, Route)> = rs
        .into_iter()
        .map(|r| {
            let s = &stats_map[&r.route_id];
            let only_fl = if std_tier && r.has_only() { 1.0 } else { 0.0 };
            let k = match sort_of(&r) {
                "throughput" => -s.tps.unwrap_or(0.0),
                "latency" => s.latency_ms.unwrap_or(1e9),
                "priority" => 0.0,
                _ => crate::ui::pyfmt::round_py(rank.get(&r.route_id).copied().unwrap_or(0.0) * 1e6, 6),
            };
            let pin = if sort_of(&r) == "price" { pin_first(&r) } else { 0 };
            let key = vec![
                only_fl,
                sick_of[&r.route_id] as f64,
                r.ep_tier as f64,
                -(pin as f64),
                k,
                r.priority as f64,
                -(tie_prefer(&r) as f64),
                r.route_id as f64,
            ];
            (key, r)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut rs: Vec<Route> = keyed.into_iter().map(|(_, r)| r).collect();

    // Gewichtetes Load Balancing (feat-routing): Laufen mehrere gesunde Routen auf demselben Rang
    // (gleiche Priorität und Preis-nahe – bzw. bei sort=priority gleiche Priorität) und hat mind.
    // eine davon weight > 1, rotiert ein gewichteter Zähler fair nach weight statt starr route_id
    // aufsteigend. Bei allen weight <= 1 bleibt die Reihenfolge 100 % deterministisch wie bisher.
    {
        let mut i = 0usize;
        while i < rs.len() {
            let mut j = i + 1;
            while j < rs.len() && same_rank(&rs[i], &rs[j], &rank, sort_of(&rs[i])) {
                j += 1;
            }
            if j - i > 1 && rs[i..j].iter().any(|r| r.weight.max(1) > 1) && sick_of[&rs[i].route_id] == 0 {
                let weights: Vec<i64> = rs[i..j].iter().map(|r| r.weight.max(1)).collect();
                let ids: Vec<i64> = rs[i..j].iter().map(|r| r.route_id).collect();
                let gkey = crate::provider_keys::route_group_key(&ids, sort.as_str());
                let pick = crate::provider_keys::next_weighted_index(&weights, gkey);
                if pick > 0 {
                    let chosen = rs[i + pick].clone();
                    rs[i..j].rotate_left(pick);
                    let _ = chosen;
                }
            }
            i = j;
        }
    }

    // OpenRouter: preferred_min_throughput / preferred_max_latency
    let mt = thr(prefs.get("preferred_min_throughput"));
    let ml = thr(prefs.get("preferred_max_latency"));
    if mt.is_some() || ml.is_some() {
        let meets = |r: &Route| -> bool {
            let s = &stats_map[&r.route_id];
            if let Some(m) = mt
                && !(s.tps.unwrap_or(0.0) >= m) {
                    return false;
                }
            if let Some(l) = ml
                && !s.latency_ms.is_some_and(|x| x / 1000.0 <= l) {
                    return false;
                }
            true
        };
        rs.sort_by_key(|r| if meets(r) { 0 } else { 1 });
    }

    // Cache-Treue: warmer Provider des Gesprächs bleibt vorn, solange kein anderer ≥ STICKY_MARGIN günstiger ist
    let mut sticky = false;
    if let Some(wr) = o.warm_route
        && conv_map.is_empty() && sort == "price" && !rs.is_empty() && prefs.get("order").is_none()
            && let Some(pos) = rs.iter().position(|r| r.route_id == wr) {
                let first_id = rs[0].route_id;
                if pos != 0
                    && sick_of[&wr] == 0
                    && pin_first(&rs[pos]) >= pin_first(&rs[0])
                    && cost[&wr] <= cost[&first_id] * (1.0 + STICKY_MARGIN)
                {
                    let w = rs.remove(pos);
                    rs.insert(0, w);
                    sticky = true;
                }
            }
    let order: Vec<String> = strs(prefs.get("order"));
    if !order.is_empty() {
        let pos: HashMap<&str, usize> = order.iter().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
        rs.sort_by_key(|r| {
            pkeys(r)
                .iter()
                .filter_map(|k| pos.get(k.as_str()).copied())
                .min()
                .unwrap_or(order.len())
        });
    }
    // Abo zuerst – auch gegen provider.order und sort=throughput/latency: Eine gesunde
    // Standard-Route eines pin_first-Providers immer an Position 0 (Fallbacks unverändert).
    // Tier-only-Routen (nur Batch/Fast) bleiben bei Standard-Tier hinten, gestörte Abos
    // ebenfalls (sick_of). Die signierte Denkspur stellt prepare danach wieder voran.
    if let Some(pos) = rs
        .iter()
        .position(|r| pin_first(r) != 0 && sick_of[&r.route_id] == 0 && !(std_tier && r.has_only()))
        && pos != 0
    {
        let w = rs.remove(pos);
        rs.insert(0, w);
        pin_override = true;
    }
    // Die Reihenfolge der Endpoints am Key steht über Abo, Client-Wunsch und Cache-Treue; gestörte Anbieter bleiben hinten.
    if rs.iter().any(|r| r.ep_tier != rs[0].ep_tier) {
        rs.sort_by_key(|r| (std_tier && r.has_only(), sick_of[&r.route_id], r.ep_tier));
    }
    // Strikter No-Fallback: Client `allow_fallbacks:false`, explizites `no_fallback`
    // (Header X-LR-No-Fallback / Key / Nutzer) oder Anbieter-Flag am Spitzenreiter
    // (`pno_fb` = providers.no_fallback) – der Router darf dann nach dem ersten
    // Versuch (bzw. nach den Routen DES Anbieters) nie auf einen fremden Anbieter wechseln.
    let fb_off = o.no_fallback || prefs.get("allow_fallbacks").and_then(Value::as_bool) == Some(false);
    if fb_off {
        rs.truncate(1);
    } else if rs.first().is_some_and(|r| r.pno_fb) {
        // Anbieter-Striktheit: alle Routen dieses einen Anbieters bleiben (gleicher Account),
        // fremde Anbieter fliegen raus – kein stiller Wechsel auf einen anderen Anbieter.
        // Spätere Endpoints eines festgelegten Keys bleiben: Diesen Wechsel hat der Nutzer ausdrücklich gewählt.
        let (pid, tier) = (rs[0].provider_id, rs[0].ep_tier);
        rs.retain(|r| r.provider_id == pid || r.ep_tier > tier);
    }
    if prefs.get("allow_fallbacks").and_then(Value::as_bool) == Some(false) {
        rs.truncate(1);
    }
    if let Some(p) = probed {
        if rs.first().is_some_and(|r| r.route_id == p) {
            PROBE.lock().insert(p, now_ts());
        } else {
            probed = None;
        }
    }
    meta.probe = probed;
    meta.sick_why = sick_why.into_iter().filter(|(k, _)| Some(*k) != probed).collect();
    meta.conv = conv_map;
    meta.total = if meta.conv.is_empty() { HashMap::new() } else { rank.clone() };
    meta.sort = sort;
    meta.cost = cost;
    meta.sticky = sticky;
    meta.order = order;
    let mut only_v: Vec<String> = only.into_iter().collect();
    only_v.sort();
    let mut ign_v: Vec<String> = ignore.into_iter().collect();
    ign_v.sort();
    meta.only = only_v;
    meta.ignore = ign_v;
    meta.sick = sick_of.into_iter().filter(|(_, v)| *v != 0).map(|(k, _)| k).collect();
    meta.pin_override = pin_override;
    (rs, meta)
}

/// Liegen zwei Routen auf demselben Rang? Gleiche Priorität und (bei Preis-Sortierung) Preis
/// innerhalb von 0,1 %; bei sort=priority genügt gleiche Priorität. Kranke Routen/Abos/Ties
/// bleiben außen vor (die Gewichtung gilt nur für gesunde Standard-Routen).
fn same_rank(a: &Route, b: &Route, rank: &HashMap<i64, f64>, sort: &str) -> bool {
    if a.ep_tier != b.ep_tier || a.priority != b.priority || pin_first(a) != pin_first(b) || tie_prefer(a) != tie_prefer(b) {
        return false;
    }
    if sort == "priority" {
        return true;
    }
    let ra = rank.get(&a.route_id).copied().unwrap_or(0.0);
    let rb = rank.get(&b.route_id).copied().unwrap_or(0.0);
    if ra == 0.0 && rb == 0.0 {
        return true; // beide kostenlos
    }
    let hi = ra.max(rb);
    hi > 0.0 && (hi - ra.min(rb)) / hi <= 0.001
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

/// preferred_min_throughput / preferred_max_latency: Zahl oder {"p50": …}.
fn thr(v: Option<&Value>) -> Option<f64> {
    let v = v?;
    let v = if let Some(o) = v.as_object() { o.get("p50").or_else(|| o.values().next())? } else { v };
    num(v)
}
