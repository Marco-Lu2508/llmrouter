//! Aggregation für /metrics: Zähler aus der usage-Tabelle, inkrementell eingefroren (Port von `_agg_sql`,
//! `_add_rows`, `_merge`, `_aggregate`). Zeilen älter als SETTLE_S werden einmal fest summiert; jüngere neu.
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use parking_lot::Mutex;

use crate::db::{self, RowExt};

pub const LAT_BUCKETS: &[f64] = &[0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 7.5, 10.0, 15.0, 20.0, 30.0, 45.0, 60.0, 90.0, 120.0];
pub const TTFT_BUCKETS: &[f64] = &[0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 7.5, 10.0, 15.0, 20.0, 30.0, 60.0];
pub const SETTLE_S: f64 = 48.0 * 3600.0;

/// Histogramm je Modell: (Anzahl, Summe in Sekunden, kumulative Bucket-Zähler).
#[derive(Clone, Default, Debug)]
pub struct Hist {
    pub cnt: i64,
    pub sum: f64,
    pub buckets: Vec<i64>,
}

#[derive(Clone, Default, Debug)]
pub struct Agg {
    /// (Modell, Provider, Status, Routing-Grund) → Anzahl Versuche
    pub req: BTreeMap<(String, String, i64, String), i64>,
    /// Modell → [prompt, cached, cache_write, completion, reasoning]
    pub tok: BTreeMap<String, [i64; 5]>,
    /// (Modell, Provider) → Kosten USD
    pub cost: BTreeMap<(String, String), f64>,
    pub lat: BTreeMap<String, Hist>,
    pub ttft: BTreeMap<String, Hist>,
    pub models: BTreeMap<String, i64>,
    pub providers: BTreeMap<String, i64>,
}

struct Frozen {
    upto: i64,
    agg: Agg,
}

static FROZEN: LazyLock<Mutex<Frozen>> = LazyLock::new(|| Mutex::new(Frozen { upto: 0, agg: Agg::default() }));
static AGG_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// SQL für eine ID-Spanne (lo, hi]: Gruppen je Modell/Provider/Status/Routing-Grund mit Histogramm-Spalten.
pub fn agg_sql() -> String {
    let lat: Vec<String> = LAT_BUCKETS
        .iter()
        .map(|b| format!("SUM(CASE WHEN ok=1 AND latency_ms<={} THEN 1 ELSE 0 END)", (b * 1000.0) as i64))
        .collect();
    let ttft: Vec<String> = TTFT_BUCKETS
        .iter()
        .map(|b| format!("SUM(CASE WHEN ok=1 AND ttft_ms<={} THEN 1 ELSE 0 END)", (b * 1000.0) as i64))
        .collect();
    format!(
        "SELECT m, p, s, w, COUNT(*) n, SUM(pt), SUM(ct), SUM(cw), SUM(co), SUM(rt), SUM(cost), \
         SUM(CASE WHEN ok=1 AND latency_ms IS NOT NULL THEN 1 ELSE 0 END), SUM(CASE WHEN ok=1 THEN latency_ms END), {}, \
         SUM(CASE WHEN ok=1 AND ttft_ms IS NOT NULL THEN 1 ELSE 0 END), SUM(CASE WHEN ok=1 THEN ttft_ms END), {} \
         FROM (SELECT COALESCE(model,'') m, COALESCE(provider,'') p, COALESCE(status,0) s, COALESCE(route_why,'') w, \
         COALESCE(prompt_tokens,0) pt, COALESCE(cached_tokens,0) ct, COALESCE(cache_write_tokens,0) cw, \
         COALESCE(completion_tokens,0) co, COALESCE(reasoning_tokens,0) rt, COALESCE(cost,0) cost, \
         latency_ms, ttft_ms, CASE WHEN status IS NOT NULL AND status<400 THEN 1 ELSE 0 END ok \
         FROM usage WHERE id>? AND id<=? AND COALESCE(model,'')!='manual') \
         GROUP BY m, p, s, w",
        lat.join(", "),
        ttft.join(", ")
    )
}

/// Zeile → Aggregat addieren. Spalten per Position (wie Python `r[i]`).
pub fn add_rows(agg: &mut Agg, rows: &[Vec<rusqlite::types::Value>]) {
    use rusqlite::types::Value as V;
    let num = |v: &V| -> f64 {
        match v {
            V::Integer(i) => *i as f64,
            V::Real(f) => *f,
            _ => 0.0,
        }
    };
    let int = |v: &V| num(v) as i64;
    let nl = LAT_BUCKETS.len();
    let nt = TTFT_BUCKETS.len();
    for r in rows {
        let m = match &r[0] { V::Text(s) => s.clone(), _ => String::new() };
        let p = match &r[1] { V::Text(s) => s.clone(), _ => String::new() };
        let s = int(&r[2]);
        let w = match &r[3] { V::Text(s) => s.clone(), _ => String::new() };
        let n = int(&r[4]);
        *agg.req.entry((m.clone(), p.clone(), s, w)).or_insert(0) += n;
        *agg.models.entry(m.clone()).or_insert(0) += n;
        *agg.providers.entry(p.clone()).or_insert(0) += n;
        let tk = agg.tok.entry(m.clone()).or_insert([0; 5]);
        for i in 0..5 {
            tk[i] += int(&r[5 + i]);
        }
        *agg.cost.entry((m.clone(), p.clone())).or_insert(0.0) += num(&r[10]);
        let mut i = 11;
        for (is_lat, nb) in [(true, nl), (false, nt)] {
            let cnt = int(&r[i]);
            let sm = num(&r[i + 1]) / 1000.0;
            let bk: Vec<i64> = (0..nb).map(|j| int(&r[i + 2 + j])).collect();
            i += 2 + nb;
            if cnt == 0 {
                continue;
            }
            let map = if is_lat { &mut agg.lat } else { &mut agg.ttft };
            let h = map.entry(m.clone()).or_insert_with(|| Hist { cnt: 0, sum: 0.0, buckets: vec![0; nb] });
            h.cnt += cnt;
            h.sum += sm;
            for (dst, src) in h.buckets.iter_mut().zip(bk.iter()) {
                *dst += src;
            }
        }
    }
}

/// Aggregate zusammenführen (Summen; Histogramme komponentenweise).
pub fn merge(a: &Agg, b: &Agg) -> Agg {
    let mut out = a.clone();
    for (k, v) in &b.req {
        *out.req.entry(k.clone()).or_insert(0) += v;
    }
    for (k, v) in &b.cost {
        *out.cost.entry(k.clone()).or_insert(0.0) += v;
    }
    for (k, v) in &b.models {
        *out.models.entry(k.clone()).or_insert(0) += v;
    }
    for (k, v) in &b.providers {
        *out.providers.entry(k.clone()).or_insert(0) += v;
    }
    for (m, v) in &b.tok {
        let t = out.tok.entry(m.clone()).or_insert([0; 5]);
        for i in 0..5 {
            t[i] += v[i];
        }
    }
    for (src, dst) in [(&b.lat, &mut out.lat), (&b.ttft, &mut out.ttft)] {
        for (m, h) in src {
            let e = dst.entry(m.clone()).or_insert_with(|| Hist { cnt: 0, sum: 0.0, buckets: vec![0; h.buckets.len()] });
            e.cnt += h.cnt;
            e.sum += h.sum;
            for (x, y) in e.buckets.iter_mut().zip(h.buckets.iter()) {
                *x += y;
            }
        }
    }
    out
}

fn query_span(lo: i64, hi: i64) -> Agg {
    let mut agg = Agg::default();
    let rows = db::with_conn(|c| {
        let mut st = c.prepare_cached(&agg_sql())?;
        let mut out = Vec::new();
        let mut it = st.query(rusqlite::params![lo, hi])?;
        while let Some(row) = it.next()? {
            let cols = row.as_ref().column_count();
            let mut v = Vec::with_capacity(cols);
            for i in 0..cols {
                v.push(row.get::<_, rusqlite::types::Value>(i)?);
            }
            out.push(v);
        }
        Ok(out)
    })
    .unwrap_or_default();
    add_rows(&mut agg, &rows);
    agg
}

/// Gesamtaggregat: eingefrorener Teil plus die jüngsten Zeilen (Fenster SETTLE_S, nachträgliche Korrekturen fließen ein).
pub fn aggregate() -> Agg {
    let _guard = AGG_LOCK.lock();
    let hi = db::q1("SELECT MAX(id) mx FROM usage", &[]).map(|r| r.i64("mx")).unwrap_or(0);
    let since = crate::db::now() - SETTLE_S;
    let mn = db::q1("SELECT MIN(id) mn FROM usage WHERE ts>=?", &[&since]).map(|r| r.i64("mn")).unwrap_or(0);
    let mut settle = if mn != 0 { (mn - 1).min(hi) } else { hi };
    let mut fr = FROZEN.lock();
    settle = settle.max(fr.upto);
    if settle > fr.upto {
        let add = query_span(fr.upto, settle);
        fr.agg = merge(&fr.agg, &add);
        fr.upto = settle;
    }
    let recent = if hi > fr.upto { query_span(fr.upto, hi) } else { Agg::default() };
    merge(&fr.agg, &recent)
}

/// Eingefrorenen Teil zurücksetzen (Tests, die Zeilen nachträglich verändern).
pub fn reset_frozen() {
    let mut fr = FROZEN.lock();
    fr.upto = 0;
    fr.agg = Agg::default();
}

/// Konvertierung für Tests/Diagnose: Zähler je Modell als Map.
pub fn req_by_model(agg: &Agg) -> HashMap<String, i64> {
    let mut out = HashMap::new();
    for ((m, _, _, _), v) in &agg.req {
        *out.entry(m.clone()).or_insert(0) += v;
    }
    out
}
