//! Sammel-Abfragen statt N+1: Routen aller Modelle, Route-Statistiken, Prompt-Profile (Historie, Cache-Quote) und die
//! Routenwahl „preferred_route“ für den Katalog – Ergebnis identisch zu den Einzelaufrufen in `core` (routes_for,
//! route_stats, request_profile, order_routes(sort=price)), aber mit je EINER Abfrage für alle Modelle.
use std::collections::{HashMap, HashSet};

use crate::core::conv::{self};
use crate::core::now_ts;
use crate::core::routing::{BASE_SQL, FUNDS_OK, PTYPE_SQL, VIA_OK, pin_first, sick_reason, tie_prefer};
use crate::core::stats::{CACHE_MIN_TOKENS, CRATE_MIN, OUT_DEFAULT, PROMPT_DEFAULT, Profile, RouteStats, STATS_WINDOW, est_cost, median};
use crate::core::{Route, cache_rate};
use crate::db::{self, Row, RowExt};

/// Alle aktiven Routen (wie `routes_for`, aber für alle Modelle) gruppiert nach Modell, Reihenfolge `priority, id`.
pub fn routes_by_model(user: Option<&Row>) -> HashMap<i64, Vec<Route>> {
    let uid = user.map(|u| u.i64("id")).unwrap_or(-1);
    let sql = format!(
        "SELECT r.*, r.id route_id, p.name pname, p.label plabel, {PTYPE_SQL} ptype, {BASE_SQL} base_url, \
         COALESCE(pv.api_key_enc, p.api_key_enc) api_key_enc, p.extra_headers, \
         p.token_field, p.stream_usage, p.cache_key, COALESCE(r.time_pricing_route, p.time_pricing) time_pricing, p.batch_api, p.batch_factor, m.reasoning_info, \
         p.owner_user_id powner, p.kiro_profile_arn, p.tie_prefer ptie, p.pin_first ppin, p.via_id, COALESCE(pv.fee_pct, p.fee_pct) or_fee, m.slug mslug, \
         p.data_collection pdc, p.zdr pzdr, m.supported_params msp, p.region pregion, COALESCE(r.geo, p.geo) pgeo \
         FROM routes r JOIN providers p ON p.id=r.provider_id LEFT JOIN providers pv ON pv.id=p.via_id JOIN models m ON m.id=r.model_id \
         WHERE r.enabled=1 AND p.enabled=1 AND {VIA_OK} AND {FUNDS_OK} \
         AND (p.owner_user_id IS NULL OR p.owner_user_id=?) ORDER BY r.priority, r.id"
    );
    let mut out: HashMap<i64, Vec<Route>> = HashMap::new();
    for r in db::q(&sql, &[&uid]) {
        let rt = Route::from_row(&r);
        out.entry(rt.model_id).or_default().push(rt);
    }
    out
}

fn st_of(r: &Row) -> Option<i64> {
    r.opt_i64("status").filter(|s| *s != 0)
}

/// Rechenkern von `core::stats::route_stats` (ohne Fehler-Latenz, die nur die Probe braucht) auf Zeilen einer Route,
/// neueste zuerst.
fn stats_of(rows: &[&Row]) -> RouteStats {
    let now = now_ts();
    let ok: Vec<&Row> = rows.iter().copied().filter(|r| st_of(r).is_some_and(|s| s < 400)).collect();
    let counted: Vec<&Row> = rows
        .iter()
        .copied()
        .filter(|r| st_of(r).is_some_and(|s| s < 400 || matches!(s, 401 | 402 | 403 | 429) || s >= 500))
        .collect();
    let tps_rows: Vec<&Row> = ok.iter().copied().filter(|r| r.opt_f64("tps").is_some_and(|x| x != 0.0) && r.i64("completion_tokens") >= 10).collect();
    let tps_stream: Vec<f64> = tps_rows.iter().filter(|r| r.bool("stream")).filter_map(|r| r.opt_f64("tps")).collect();
    let tps_all: Vec<f64> = if !tps_stream.is_empty() { tps_stream.clone() } else { tps_rows.iter().filter_map(|r| r.opt_f64("tps")).collect() };
    let recent: Vec<f64> = tps_rows
        .iter()
        .filter(|r| r.f64("ts") >= now - crate::core::stats::RECENT_WINDOW && (r.bool("stream") || tps_stream.is_empty()))
        .filter_map(|r| r.opt_f64("tps"))
        .collect();
    let ttft: Vec<f64> = ok.iter().filter_map(|r| r.opt_f64("ttft_ms").filter(|x| *x != 0.0)).collect();
    let lat: Vec<f64> = if !ttft.is_empty() { ttft } else { ok.iter().filter_map(|r| r.opt_f64("latency_ms").filter(|x| *x != 0.0)).collect() };
    let mut streak = 0i64;
    for r in rows {
        match st_of(r) {
            Some(s) if s >= 500 || matches!(s, 401..=403 | 429) => streak += 1,
            Some(s) if s < 400 => break,
            _ => {}
        }
    }
    let n_counted = counted.len() as i64;
    let n_ok = counted.iter().filter(|r| st_of(r).is_some_and(|s| s < 400)).count() as i64;
    RouteStats {
        requests: rows.len() as i64,
        tps: median(&tps_all),
        tps_now: median(&recent),
        latency_ms: median(&lat),
        lat_odd: lat.len() % 2 == 1,
        uptime: if n_counted > 0 { Some(n_ok as f64 / n_counted as f64) } else { None },
        counted: n_counted,
        ok: n_ok,
        fail_streak: streak,
        last_fail_ts: if streak > 0 { rows.first().map(|r| r.f64("ts")) } else { None },
        last_ok: ok.first().map(|r| r.f64("ts")),
        fail_lat: None,
    }
}

/// Statistik ALLER Routen mit Requests in den letzten 24 h (je Route die neuesten 2000) in einer Abfrage.
pub fn stats_all() -> HashMap<i64, RouteStats> {
    let now = now_ts();
    let rows = db::q(
        "SELECT route_id, ts, status, tps, ttft_ms, latency_ms, completion_tokens, stream FROM (\
         SELECT route_id, ts, status, tps, ttft_ms, latency_ms, completion_tokens, stream, id, \
         ROW_NUMBER() OVER (PARTITION BY route_id ORDER BY id DESC) rn FROM usage WHERE ts>=? AND route_id IS NOT NULL) \
         WHERE rn<=2000 ORDER BY route_id, id DESC",
        &[&(now - STATS_WINDOW)],
    );
    let mut by: HashMap<i64, Vec<&Row>> = HashMap::new();
    for r in &rows {
        by.entry(r.i64("route_id")).or_default().push(r);
    }
    by.into_iter().map(|(k, v)| (k, stats_of(&v))).collect()
}

/// Gruppe der Cache-Quoten-Abfrage: (provider, user_id, n, prompt_sum, cached_sum).
/// (Anzahl, Median Prompt, Median Output)
type Hist = (usize, Option<f64>, Option<f64>);
type CrateRow = (String, Option<i64>, i64, i64, i64);

/// Historie + Cache-Quoten aller Modelle (Grundlage von `request_profile` ohne Body).
pub struct Profiles {
    /// slug → (Anzahl, Median Prompt, Median Output) – Median nur ab 20 Requests
    hist: HashMap<String, Hist>,
    /// slug → Gruppen (provider, user_id, n, prompt_sum, cached_sum)
    crate_rows: HashMap<String, Vec<CrateRow>>,
}

impl Profiles {
    pub fn load() -> Profiles {
        let now = now_ts();
        // je Modell die letzten 300 passenden Requests – eine Abfrage, index-getrieben über idx_usage_model_ts
        let rows = db::q(
            "SELECT m.slug model, u.prompt_tokens p, u.completion_tokens c FROM models m CROSS JOIN usage u \
             ON u.id IN (SELECT id FROM usage WHERE model=m.slug AND status<400 AND completion_tokens>0 ORDER BY ts DESC LIMIT 300) \
             WHERE m.enabled=1",
            &[],
        );
        let mut ps: HashMap<String, (Vec<f64>, Vec<f64>)> = HashMap::new();
        for r in &rows {
            let e = ps.entry(r.str("model").to_string()).or_default();
            e.0.push(r.f64("p"));
            e.1.push(r.f64("c"));
        }
        let hist = ps
            .into_iter()
            .map(|(k, (p, c))| {
                let n = p.len();
                if n >= 20 { (k, (n, median(&p), median(&c))) } else { (k, (n, None, None)) }
            })
            .collect();
        let cr = db::q(
            "SELECT model, provider, user_id, COUNT(*) n, SUM(prompt_tokens) p, SUM(COALESCE(cached_tokens,0)) c FROM usage \
             WHERE ts>=? AND status<400 AND prompt_tokens>=? GROUP BY model, provider, user_id",
            &[&(now - 7.0 * 86400.0), &CACHE_MIN_TOKENS],
        );
        let mut crate_rows: HashMap<String, Vec<CrateRow>> = HashMap::new();
        for r in &cr {
            crate_rows.entry(r.str("model").to_string()).or_default().push((
                r.str("provider").to_string(),
                r.opt_i64("user_id"),
                r.i64("n"),
                r.i64("p"),
                r.i64("c"),
            ));
        }
        Profiles { hist, crate_rows }
    }

    /// `measured_cache_rate(slug, user_id)`
    fn rate(&self, slug: &str, uid: Option<i64>) -> (f64, &'static str) {
        let mut res = (cache_rate(), "annahme");
        if let Some(rows) = self.crate_rows.get(slug) {
            let caching: HashSet<&str> = rows.iter().filter(|r| r.4 != 0).map(|r| r.0.as_str()).collect();
            let agg = |sel: &dyn Fn(&CrateRow) -> bool| -> Option<f64> {
                let rs: Vec<_> = rows.iter().filter(|r| sel(r) && caching.contains(r.0.as_str())).collect();
                let n: i64 = rs.iter().map(|r| r.2).sum();
                let pt: i64 = rs.iter().map(|r| r.3).sum();
                let ct: i64 = rs.iter().map(|r| r.4).sum();
                if pt != 0 && n >= CRATE_MIN { Some((ct as f64 / pt as f64).min(1.0)) } else { None }
            };
            if let Some(v) = uid.and_then(|u| agg(&|r| r.1 == Some(u))) {
                res = (v, "nutzer");
            } else if let Some(v) = agg(&|_| true) {
                res = (v, "modell");
            }
        }
        res
    }

    /// `request_profile(slug, None, "chat", uid)`
    pub fn profile(&self, slug: &str, uid: Option<i64>) -> Profile {
        let (_, hp, ho) = self.hist.get(slug).cloned().unwrap_or((0, None, None));
        let out = ho.map(|x| x as i64).unwrap_or(OUT_DEFAULT);
        let (rate, src) = self.rate(slug, uid);
        let pt = hp.map(|x| x as i64).unwrap_or(PROMPT_DEFAULT);
        Profile { prompt: pt, prefix: pt, out, cc: true, rate, rate_src: src, raw: 0 }
    }
}

fn cmp_f(a: f64, b: f64) -> std::cmp::Ordering {
    a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal)
}

/// `core.preferred_route(routes)` mit vorab geladenen Statistiken/Profil: bevorzugte Route (Index) ohne Nur-Tier-Routen.
pub fn preferred(routes: &[Route], stats: &HashMap<i64, RouteStats>, prof: &Profile) -> Option<usize> {
    let dflt = RouteStats::default();
    let mut best: Option<(usize, [f64; 7])> = None;
    for (i, r) in routes.iter().enumerate() {
        if r.has_only() {
            continue;
        }
        let s = stats.get(&r.route_id).unwrap_or(&dflt);
        let cost = est_cost(r, prof, None, true, false);
        let sick = sick_reason(r, s).is_some() as i64 as f64;
        let k = crate::ui::pyfmt::round_py(cost * 1e6, 6);
        let key = [0.0, sick, -(pin_first(r) as f64), k, r.priority as f64, -(tie_prefer(r) as f64), r.route_id as f64];
        let better = match &best {
            None => true,
            Some((_, bk)) => key.iter().zip(bk.iter()).map(|(a, b)| cmp_f(*a, *b)).find(|o| o.is_ne()) == Some(std::cmp::Ordering::Less),
        };
        if better {
            best = Some((i, key));
        }
    }
    best.map(|(i, _)| i)
}

#[allow(dead_code)]
fn _keep(_: &conv::Ctx) {}
