//! Port von core.py: Cache-bewusstes Routing – Gesamtrechnung je Gespräch (Cache-Zustand, Pausen, Folge-Requests),
//! gemessene kurven (cache_curves), Sticky-Anbieter je Gespräch, Pausen je Nutzer+Modell.

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::Value;

use crate::core::prices::effective_prices_r;
use crate::core::route::Route;
use crate::core::stats::{self, Profile, CACHE_MIN_TOKENS};
use crate::core::now_ts;
use crate::db::{self, Row, RowExt};

pub use crate::core::sticky::{conv_context, conv_key, note_use, sticky_get, sticky_info, sticky_set, user_route_gaps};

pub const CURVE_BUCKETS: &[i64] = &[60, 300, 900, 1800, 3600, 10800, 86400];
pub const CURVE_SAME_SEED: &[(i64, f64)] = &[(60, 0.99), (300, 0.94), (900, 0.94)];
pub const CURVE_SHARED_SEED: &[(i64, f64)] = &[(60, 0.94), (300, 0.72), (900, 0.28), (3600, 0.27)];
pub const REST_SEED: &[(i64, f64)] = &[(1, 2.4), (2, 2.9), (3, 4.8), (5, 16.4), (10, 41.6), (20, 64.9), (40, 101.0)];
pub const REST_MAX: f64 = 100.0;
pub const CURVE_MIN_N: usize = 30;
pub const EXPLICIT_TTL: f64 = 300.0;
pub const CONV_KEEP: f64 = 86400.0;
pub const STICKY_TTL: f64 = 300.0;

/// Gemessene Kurven: „gleiches Gespräch“, „anderer Anbieter“ (shared), Rest-Requests nach t.
#[derive(Clone, Debug, Default)]
pub struct Curves {
    pub same: Vec<(i64, f64)>,
    pub shared: Vec<(i64, f64)>,
    pub same_p: HashMap<String, Vec<(i64, f64)>>,
    pub rest: Vec<(i64, f64)>,
    pub n: i64,
}

/// Zustand eines Gesprächs für die Gesamtrechnung.
#[derive(Clone, Debug)]
pub struct Ctx {
    pub warm: Option<i64>,
    pub gap: Option<f64>,
    /// route_id → Sekunden seit letztem Request dieses Nutzers mit diesem Modell bei der Route
    pub ur: HashMap<i64, f64>,
    pub turn: i64,
    pub cc_ttl: f64,
}

impl Default for Ctx {
    /// Wie ein leeres Python-ctx-Dict: `cc_ttl` fehlt → EXPLICIT_TTL, `turn` fehlt → 1.
    fn default() -> Self {
        Ctx { warm: None, gap: None, ur: HashMap::new(), turn: 1, cc_ttl: EXPLICIT_TTL }
    }
}

/// Ergebnis von conv_costs für eine Route.
#[derive(Clone, Debug, Default)]
pub struct ConvCosts {
    pub now: f64,
    pub steady: f64,
    pub total: f64,
    pub frac: f64,
    pub src: String,
    pub rest: f64,
}

static CURVES: LazyLock<Mutex<Option<(f64, Curves)>>> = LazyLock::new(|| Mutex::new(None));

/// Cache-Kurven (1 h gecacht): Messung aus usage.conv_* der letzten 30 Tage, sonst Startwerte.
pub fn cache_curves() -> Curves {
    let now = now_ts();
    if let Some((t, c)) = CURVES.lock().as_ref()
        && now - t < 3600.0 {
            return c.clone();
        }
    let rows = db::q(
        "SELECT conv_key, conv_turn, conv_gap, ur_gap, route_id, provider, ts, prompt_tokens p, \
         COALESCE(cached_tokens,0) c, upstream_model um FROM usage WHERE conv_key IS NOT NULL AND ts>=? \
         AND status<400 AND prompt_tokens>=? ORDER BY conv_key, ts",
        &[&(now - 30.0 * 86400.0), &2048i64],
    );
    let mut same: HashMap<i64, Vec<f64>> = HashMap::new();
    let mut same_p: HashMap<String, HashMap<i64, Vec<f64>>> = HashMap::new();
    let mut shared: HashMap<i64, Vec<f64>> = HashMap::new();
    let mut convs: HashMap<String, Vec<f64>> = HashMap::new();
    let mut prev: Option<&Row> = None;
    for r in &rows {
        let ck = r.str("conv_key").to_string();
        convs.entry(ck.clone()).or_default().push(r.f64("ts"));
        let claude = r.str("um").to_lowercase().contains("claude");
        if !claude {
            let cont = prev.is_some_and(|p| p.str("conv_key") == r.str("conv_key") && p.i64("route_id") == r.i64("route_id"));
            if let (true, Some(g)) = (cont, r.opt_f64("conv_gap")) {
                if let Some(b) = bucket(g) {
                    let pmin = prev.map(|p| p.i64("p")).unwrap_or(0).min(r.i64("p")).max(1);
                    let f = (r.i64("c") as f64 / pmin as f64).min(1.0);
                    same.entry(b).or_default().push(f);
                    same_p.entry(r.str("provider").to_string()).or_default().entry(b).or_default().push(f);
                }
            } else if !cont
                && let Some(g) = r.opt_f64("ur_gap")
                    && let Some(b) = bucket(g) {
                        let f = (r.i64("c") as f64 / r.i64("p").max(1) as f64).min(1.0);
                        shared.entry(b).or_default().push(f);
                    }
        }
        prev = Some(r);
    }
    let merge = |seed: &[(i64, f64)], meas: &HashMap<i64, Vec<f64>>| -> Vec<(i64, f64)> {
        let mut cur: HashMap<i64, f64> = seed.iter().copied().collect();
        for (b, v) in meas {
            if v.len() >= CURVE_MIN_N {
                cur.insert(*b, v.iter().sum::<f64>() / v.len() as f64);
            }
        }
        mono(&cur)
    };
    let mut res = Curves {
        same: merge(CURVE_SAME_SEED, &same),
        shared: merge(CURVE_SHARED_SEED, &shared),
        same_p: HashMap::new(),
        rest: vec![],
        n: rows.len() as i64,
    };
    for (pv, d) in &same_p {
        let cur: HashMap<i64, f64> = d
            .iter()
            .filter(|(_, v)| v.len() >= CURVE_MIN_N)
            .map(|(b, v)| (*b, v.iter().sum::<f64>() / v.len() as f64))
            .collect();
        let m = mono(&cur);
        if !m.is_empty() {
            res.same_p.insert(pv.clone(), m);
        }
    }
    // Rest-Requests: abgeschlossene Gespräche (letzter Request > 1 h her), mittlere Restlänge nach t Requests
    let done: Vec<i64> = convs
        .values()
        .filter(|v| now - v.last().copied().unwrap_or(0.0) > 3600.0)
        .map(|v| v.len() as i64)
        .collect();
    let mut rest = Vec::new();
    if done.len() >= 300 {
        for (t, seed) in REST_SEED {
            let rs_: Vec<i64> = done.iter().filter(|n| **n >= *t).map(|n| n - t).collect();
            let v = if rs_.len() >= 20 { rs_.iter().sum::<i64>() as f64 / rs_.len() as f64 } else { *seed };
            rest.push((*t, v));
        }
    }
    res.rest = if rest.is_empty() { REST_SEED.to_vec() } else { rest };
    *CURVES.lock() = Some((now, res.clone()));
    res
}

/// Kurven, Sticky und Nutzer-Pausen im Speicher leeren (Tests: Python `_curves/_ulast/_sticky.clear()`).
pub fn clear_all() {
    *CURVES.lock() = None;
    crate::core::sticky::ULAST.lock().clear();
    crate::core::sticky::STICKY.lock().clear();
}

/// Kurz-Bucket der Pause (Sekunden), None wenn jenseits der letzten Kurve.
fn bucket(g: f64) -> Option<i64> {
    CURVE_BUCKETS.iter().copied().find(|b| g < *b as f64)
}

/// Kurve monoton nicht steigend (Messrauschen glätten).
fn mono(cur: &HashMap<i64, f64>) -> Vec<(i64, f64)> {
    let mut out = Vec::new();
    let mut lo = 1.0f64;
    for b in CURVE_BUCKETS {
        if let Some(v) = cur.get(b) {
            lo = lo.min(*v);
            out.push((*b, lo));
        }
    }
    out
}

/// Anteil auf der Kurve bei Pause `gap` (0 wenn keine Pause/jenseits der Messung).
pub fn curve_at(curve: &[(i64, f64)], gap: Option<f64>) -> f64 {
    let Some(g) = gap else { return 0.0 };
    let Some(b) = bucket(g) else { return 0.0 };
    curve.iter().find(|(k, _)| *k == b).map(|(_, v)| *v).unwrap_or(0.0)
}

/// Erwartete weitere Requests eines Gesprächs mit `turn` bisherigen Requests (interpoliert, ≤ REST_MAX).
pub fn rest_requests(turn: i64) -> f64 {
    let pts = cache_curves().rest;
    let t = turn.max(1);
    let Some(&(t0, v0)) = pts.first() else { return 0.0 };
    if t <= t0 {
        return v0;
    }
    for w in pts.windows(2) {
        let (t0, v0) = w[0];
        let (t1, v1) = w[1];
        if t <= t1 {
            return (v0 + (v1 - v0) * (t - t0) as f64 / (t1 - t0) as f64).min(REST_MAX);
        }
    }
    let (tl, vl) = *pts.last().unwrap_or(&(1, 1.0));
    (vl * t as f64 / tl as f64).min(REST_MAX)
}

/// Wievielter Request des Gesprächs: Antworten des Modells im Verlauf + 1.
pub fn conv_turn(body: Option<&Value>, endpoint: &str) -> i64 {
    let Some(body) = body.filter(|b| b.is_object()) else { return 1 };
    let n = if endpoint == "responses" {
        body.get("input")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|i| {
                        i.get("role").and_then(Value::as_str) == Some("assistant")
                            || i.get("type").and_then(Value::as_str) == Some("function_call")
                    })
                    .count() as i64
            })
            .unwrap_or(0)
    } else {
        body.get("messages")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant")).count() as i64)
            .unwrap_or(0)
    };
    n + 1
}

/// Gesamtrechnung je Route: dieser Request je nach Cache-Zustand + erwartete Folge-Requests.
pub fn conv_costs(r: &Route, prof: &Profile, ctx: &Ctx, tier: Option<&str>) -> ConvCosts {
    let pt = prof.prompt.max(0);
    let pre = prof.prefix.max(0);
    let out = prof.out.max(0) as f64;
    let p = effective_prices_r(r, pt, None, false, tier);
    let ex = stats::explicit_cache(r);
    let warm = ctx.warm == Some(r.route_id);
    let gap = ctx.gap;
    let ug = ctx.ur.get(&r.route_id).copied();
    let (hit, frac, src, w) = if ex {
        if !prof.cc {
            (0i64, 0.0, "kein Cache (ohne cache_control)".to_string(), p.in_)
        } else {
            let last = if warm { gap } else { ug };
            let ok = last.is_some_and(|l| l < ctx.cc_ttl);
            let (h, f, s) = if ok { (pre, 1.0, "Cache warm") } else { (0, 0.0, "Cache kalt") };
            (h, f, s.to_string(), p.cache_write)
        }
    } else {
        let cv = cache_curves();
        let own: Option<&Vec<(i64, f64)>> = cv.same_p.get(&r.pname);
        // Eigene Kurve des Anbieters nur, wenn ihr Bucket gemessen ist – sonst die gemeinsame Kurve
        let f_same = if warm {
            match (gap, own) {
                (Some(g), Some(o)) if bucket(g).is_some_and(|b| o.iter().any(|(k, _)| *k == b)) => curve_at(o, Some(g)),
                (g, _) => curve_at(&cv.same, g),
            }
        } else {
            0.0
        };
        let f_sh = curve_at(&cv.shared, ug);
        let hit = if pre >= CACHE_MIN_TOKENS {
            (pre as f64).min((f_same * pre as f64).max(f_sh * pt as f64)) as i64
        } else {
            0
        };
        let frac = if pt != 0 { hit as f64 / pt as f64 } else { 0.0 };
        let src = if warm && f_same * pre as f64 >= f_sh * pt as f64 {
            "Gespräch dort warm"
        } else if f_sh > 0.0 {
            "Präfix dort warm (andere Gespräche)"
        } else {
            "Cache kalt"
        };
        (hit, frac, src.to_string(), p.in_)
    };
    let now = ((pt - hit) as f64 * w + hit as f64 * p.cache_read + out * p.out) / 1e6;
    let steady = stats::est_cost(r, prof, tier, true, false);
    let n = rest_requests(ctx.turn.max(1));
    ConvCosts { now, steady, total: now + n * steady, frac, src, rest: n }
}
