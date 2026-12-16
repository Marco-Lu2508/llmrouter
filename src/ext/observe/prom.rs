//! Prometheus-Text (0.0.4) für /metrics: Render, Token-Prüfung, 12-s-Cache. Port von `render_metrics`,
//! `_route_metrics`, `metrics_text`, `token_ok`, `_token_hash`, `_num`, `_lbl` aus observe.py.
use std::collections::BTreeMap;
use std::fmt::Write as _;

use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use super::agg::{self, Agg, Hist};
use super::queue::{self, TARGET_NAMES};
use crate::db::{self, RowExt};

pub const METRICS_TTL_SECS: f64 = 12.0;
pub const PROVIDER_TOP_N: usize = 30;
pub const DEFAULT_TOP_N: usize = 15;
pub const ROUTE_WINDOW: f64 = 24.0 * 3600.0;
pub const ROUTE_MAX: i64 = 100;

static MCACHE: Mutex<Option<(std::time::Instant, String)>> = Mutex::new(None);

/// Escaping für Label-Werte (Python `_esc`).
fn esc(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// `{k="v",…}` oder leer.
fn lbl(pairs: &[(&str, String)]) -> String {
    if pairs.is_empty() {
        return String::new();
    }
    let body: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}=\"{}\"", esc(v))).collect();
    format!("{{{}}}", body.join(","))
}

/// Zahl wie Python: Float mit `repr` (gerundet auf 10 Stellen), NaN als „NaN“.
fn num_f(v: f64) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    let r = (v * 1e10).round() / 1e10;
    if r == r.trunc() && r.abs() < 1e15 { format!("{r:.1}") } else { format!("{r}") }
}

/// Anzahl Top-N-Modelle aus den Einstellungen (1..=200, sonst Standard).
pub fn top_n() -> usize {
    db::get_setting("metrics_top_n").trim().parse::<i64>().map(|n| n.clamp(1, 200) as usize).unwrap_or(DEFAULT_TOP_N)
}

fn head(out: &mut String, name: &str, typ: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {typ}");
}

/// Die `n` häufigsten Schlüssel (Anzahl absteigend, dann Name).
fn top(map: &BTreeMap<String, i64>, n: usize) -> std::collections::HashSet<String> {
    let mut v: Vec<(&String, &i64)> = map.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v.into_iter().take(n).map(|(k, _)| k.clone()).collect()
}

fn hist_block(out: &mut String, name: &str, buckets: &[f64], hs: &BTreeMap<String, Hist>, help: &str) {
    head(out, name, "histogram", help);
    let mut grouped: BTreeMap<String, Hist> = BTreeMap::new();
    for (m, h) in hs {
        let e = grouped.entry(m.clone()).or_insert_with(|| Hist { cnt: 0, sum: 0.0, buckets: vec![0; buckets.len()] });
        e.cnt += h.cnt;
        e.sum += h.sum;
        for (x, y) in e.buckets.iter_mut().zip(h.buckets.iter()) {
            *x += y;
        }
    }
    for (m, h) in &grouped {
        for (b, v) in buckets.iter().zip(h.buckets.iter()) {
            let _ = writeln!(out, "{name}_bucket{} {v}", lbl(&[("model", m.clone()), ("le", num_f(*b))]));
        }
        let _ = writeln!(out, "{name}_bucket{} {}", lbl(&[("model", m.clone()), ("le", "+Inf".into())]), h.cnt);
        let _ = writeln!(out, "{name}_sum{} {}", lbl(&[("model", m.clone())]), num_f((h.sum * 1000.0).round() / 1000.0));
        let _ = writeln!(out, "{name}_count{} {}", lbl(&[("model", m.clone())]), h.cnt);
    }
}

/// Vollständiger /metrics-Text aus einem Aggregat.
pub fn render(agg: &Agg) -> String {
    let n = top_n();
    let top_m = top(&agg.models, n);
    let top_p = top(&agg.providers, PROVIDER_TOP_N);
    let mm = |m: &str| if top_m.contains(m) { if m.is_empty() { "unknown".to_string() } else { m.to_string() } } else { "other".to_string() };
    let pp = |p: &str| if top_p.contains(p) { if p.is_empty() { "unknown".to_string() } else { p.to_string() } } else { "other".to_string() };
    let mut out = String::new();

    let mut req: BTreeMap<(String, String, String, String), i64> = BTreeMap::new();
    for ((m, p, s, w), v) in &agg.req {
        let w = if w.is_empty() { "none".to_string() } else { w.clone() };
        *req.entry((mm(m), pp(p), s.to_string(), w)).or_insert(0) += v;
    }
    head(&mut out, "llmrouter_requests_total", "counter", "Requests (usage-Zeilen, je Versuch) nach Modell, Provider, HTTP-Status, Routing-Grund.");
    for ((m, p, s, w), v) in &req {
        let _ = writeln!(out, "llmrouter_requests_total{} {v}", lbl(&[("model", m.clone()), ("provider", p.clone()), ("status", s.clone()), ("route_why", w.clone())]));
    }

    let mut tok: BTreeMap<String, [i64; 5]> = BTreeMap::new();
    for (m, v) in &agg.tok {
        let t = tok.entry(mm(m)).or_insert([0; 5]);
        for i in 0..5 {
            t[i] += v[i];
        }
    }
    head(&mut out, "llmrouter_tokens_total", "counter", "Tokens nach Modell und Art (prompt inkl. Cache-Anteile; reasoning ist Teil von completion).");
    for (m, t) in &tok {
        for (i, typ) in ["prompt", "cached", "cache_write", "completion", "reasoning"].iter().enumerate() {
            let _ = writeln!(out, "llmrouter_tokens_total{} {}", lbl(&[("model", m.clone()), ("type", typ.to_string())]), t[i]);
        }
    }

    let mut cost: BTreeMap<(String, String), f64> = BTreeMap::new();
    for ((m, p), v) in &agg.cost {
        *cost.entry((mm(m), pp(p))).or_insert(0.0) += v;
    }
    head(&mut out, "llmrouter_cost_usd_total", "counter", "Abgerechnete Kosten in USD (API-Preise) nach Modell und Provider.");
    for ((m, p), v) in &cost {
        let _ = writeln!(out, "llmrouter_cost_usd_total{} {}", lbl(&[("model", m.clone()), ("provider", p.clone())]), num_f(*v));
    }

    hist_block(&mut out, "llmrouter_request_latency_seconds", agg::LAT_BUCKETS, &mapk(&agg.lat, &mm), "Gesamtdauer erfolgreicher Requests (Status < 400), alle Daten seit Beginn.");
    hist_block(&mut out, "llmrouter_ttft_seconds", agg::TTFT_BUCKETS, &mapk(&agg.ttft, &mm), "Zeit bis zum ersten Token erfolgreicher Stream-Requests, alle Daten seit Beginn.");

    head(&mut out, "llmrouter_inflight_requests", "gauge", "Gerade laufende Requests je Nutzer-ID.");
    let infl: Vec<(i64, i64)> = {
        let g = crate::core::limits::INFLIGHT.lock();
        let mut v: Vec<(i64, i64)> = g.iter().map(|(k, x)| (*k, x.n)).collect();
        v.sort();
        v
    };
    for (uid, n) in infl {
        if n != 0 {
            let _ = writeln!(out, "llmrouter_inflight_requests{} {n}", lbl(&[("user", uid.to_string())]));
        }
    }

    route_metrics(&mut out);

    head(&mut out, "llmrouter_users_total", "gauge", "Anzahl Nutzer-Accounts.");
    let _ = writeln!(out, "llmrouter_users_total {}", db::q1("SELECT COUNT(*) n FROM users", &[]).map(|r| r.i64("n")).unwrap_or(0));
    head(&mut out, "llmrouter_keys_active", "gauge", "Aktive, nicht abgelaufene API-Keys.");
    let now = crate::db::now();
    let keys = db::q1("SELECT COUNT(*) n FROM api_keys WHERE active=1 AND (expires_at IS NULL OR expires_at>?)", &[&now]).map(|r| r.i64("n")).unwrap_or(0);
    let _ = writeln!(out, "llmrouter_keys_active {keys}");
    head(&mut out, "llmrouter_build_info", "gauge", "Version (Wert immer 1).");
    let _ = writeln!(out, "llmrouter_build_info{} 1", lbl(&[("version", crate::config::VERSION.to_string())]));

    head(&mut out, "llmrouter_export_events_total", "counter", "Export je Ziel: zugestellt, fehlgeschlagen, verworfen (seit Prozessstart).");
    for name in TARGET_NAMES {
        let t = queue::target(name).st.lock();
        for (res, v) in [("sent", t.sent), ("failed", t.failed), ("dropped", t.dropped)] {
            let _ = writeln!(out, "llmrouter_export_events_total{} {v}", lbl(&[("target", name.to_string()), ("result", res.to_string())]));
        }
    }
    head(&mut out, "llmrouter_export_queue_length", "gauge", "Wartende Export-Ereignisse je Ziel.");
    for name in TARGET_NAMES {
        let t = queue::target(name).st.lock();
        let _ = writeln!(out, "llmrouter_export_queue_length{} {}", lbl(&[("target", name.to_string())]), t.q.len() + t.inflight);
    }
    out
}

/// Histogramm-Schlüssel mit der Top-N-Zuordnung zusammenführen.
fn mapk(src: &BTreeMap<String, Hist>, f: &dyn Fn(&str) -> String) -> BTreeMap<String, Hist> {
    let mut out: BTreeMap<String, Hist> = BTreeMap::new();
    for (m, h) in src {
        let e = out.entry(f(m)).or_insert_with(|| Hist { cnt: 0, sum: 0.0, buckets: vec![0; h.buckets.len()] });
        e.cnt += h.cnt;
        e.sum += h.sum;
        for (x, y) in e.buckets.iter_mut().zip(h.buckets.iter()) {
            *x += y;
        }
    }
    out
}

/// Route-Kennzahlen der letzten 24 h (Uptime, tok/s, Latenz, Anzahl) – Port von `_route_metrics`.
fn route_metrics(out: &mut String) {
    let since = crate::db::now() - ROUTE_WINDOW;
    let rows = db::q(
        "SELECT route_id, COUNT(*) n FROM usage WHERE ts>=? AND route_id IS NOT NULL GROUP BY route_id ORDER BY n DESC LIMIT ?",
        &[&since, &ROUTE_MAX],
    );
    let mut info: BTreeMap<i64, (String, String)> = BTreeMap::new();
    if !rows.is_empty() {
        let ids: Vec<i64> = rows.iter().map(|r| r.i64("route_id")).collect();
        let ph = vec!["?"; ids.len()].join(",");
        let args: Vec<&dyn rusqlite::ToSql> = ids.iter().map(|i| i as &dyn rusqlite::ToSql).collect();
        for r in db::q(
            &format!("SELECT r.id, m.slug, p.name FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id WHERE r.id IN ({ph})"),
            &args,
        ) {
            info.insert(r.i64("id"), (r.str("slug").to_string(), r.str("name").to_string()));
        }
    }
    let (mut up, mut tps, mut lat, mut cnt) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for r in &rows {
        let rid = r.i64("route_id");
        let Some((slug, prov)) = info.get(&rid) else { continue };
        let st = crate::core::stats::route_stats(rid);
        let lb = lbl(&[("model", slug.clone()), ("provider", prov.clone()), ("route_id", rid.to_string())]);
        cnt.push(format!("llmrouter_route_requests_24h{lb} {}", r.i64("n")));
        if let Some(u) = st.uptime {
            up.push(format!("llmrouter_route_uptime_ratio{lb} {}", num_f((u * 10000.0).round() / 10000.0)));
        }
        if let Some(t) = st.tps {
            tps.push(format!("llmrouter_route_tps{lb} {}", num_f((t * 100.0).round() / 100.0)));
        }
        if let Some(l) = st.latency_ms {
            lat.push(format!("llmrouter_route_latency_seconds{lb} {}", num_f((l / 1000.0 * 1000.0).round() / 1000.0)));
        }
    }
    for (name, typ, help, lines) in [
        ("llmrouter_route_uptime_ratio", "gauge", "Uptime je Route (24 h, wie Modellseite; nur Routen mit Traffic).", up),
        ("llmrouter_route_tps", "gauge", "Median-Durchsatz tok/s je Route (24 h, Streams).", tps),
        ("llmrouter_route_latency_seconds", "gauge", "Median-TTFT (sonst Gesamtlatenz) je Route (24 h).", lat),
        ("llmrouter_route_requests_24h", "gauge", "Requests je Route in den letzten 24 h.", cnt),
    ] {
        head(out, name, typ, help);
        for l in lines {
            out.push_str(&l);
            out.push('\n');
        }
    }
}

/// Text mit 12-s-Cache (Scrapes innerhalb des Fensters bekommen denselben Text).
pub fn metrics_text() -> String {
    if let Some((ts, t)) = MCACHE.lock().as_ref()
        && ts.elapsed().as_secs_f64() < METRICS_TTL_SECS
    {
        return t.clone();
    }
    let txt = render(&agg::aggregate());
    *MCACHE.lock() = Some((std::time::Instant::now(), txt.clone()));
    txt
}

/// Cache leeren (Tests, Token-Wechsel).
pub fn clear_cache() {
    *MCACHE.lock() = None;
}

/// `sha256:<hex>` – gespeichert wird nur der Hash des Tokens.
pub fn token_hash(tok: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(tok.as_bytes())))
}

/// Token prüfen: Hash-Vergleich, bei von Hand gesetztem Klartext konstant-zeitig im Klartext.
pub fn token_ok(presented: &str) -> bool {
    let stored = db::get_setting("metrics_token");
    if stored.is_empty() || presented.is_empty() {
        return false;
    }
    if stored.starts_with("sha256:") {
        return crate::security::compare_digest(token_hash(presented).as_bytes(), stored.as_bytes());
    }
    crate::security::compare_digest(presented.as_bytes(), stored.as_bytes())
}
