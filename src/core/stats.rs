//! Port von core.py: Route-Statistiken (Durchsatz, Latenz, Uptime, Fehlerserien), Prompt-Profile und
//! Kosten-Schätzung. Caches wie Python (10 s / 10 min / 1 h), in-memory, Schlüssel = Route bzw. Modell.

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::Value;

use crate::core::prices::effective_prices_r;
use crate::core::route::Route;
use crate::core::now_ts;
use crate::core::prices::cache_rate;
use crate::db::{self, Row, RowExt};

pub const STATS_WINDOW: f64 = 24.0 * 3600.0;
pub const RECENT_WINDOW: f64 = 15.0 * 60.0;

/// Statistik einer Route (Ergebnis von route_stats).
#[derive(Clone, Debug, Default)]
pub struct RouteStats {
    pub requests: i64,
    pub tps: Option<f64>,
    pub tps_now: Option<f64>,
    pub latency_ms: Option<f64>,
    pub uptime: Option<f64>,
    pub counted: i64,
    pub ok: i64,
    pub fail_streak: i64,
    pub last_fail_ts: Option<f64>,
    pub last_ok: Option<f64>,
    pub fail_lat: Option<f64>,
    /// Anzahl der Werte hinter `latency_ms` war ungerade → Python-`median` liefert das (ganzzahlige) Element selbst
    pub lat_odd: bool,
}

impl RouteStats {
    /// `latency_ms` wie Python im JSON: ungerade Anzahl → int (852), gerade → float ((a+b)/2 → 852.0).
    pub fn latency_json(&self) -> serde_json::Value {
        match self.latency_ms {
            Some(v) if self.lat_odd && v.fract() == 0.0 && v.abs() < 9e15 => serde_json::json!(v as i64),
            Some(v) => serde_json::json!(v),
            None => serde_json::Value::Null,
        }
    }
}

/// Python `statistics.median` (None für leere Eingabe).
pub fn median(xs: &[f64]) -> Option<f64> {
    if xs.is_empty() {
        return None;
    }
    let mut v = xs.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    Some(if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 })
}

static STATS_CACHE: LazyLock<Mutex<HashMap<i64, (f64, RouteStats)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Cache leeren. Der 10-s-TTL in `route_stats` steuert die Frische – `record_usage` ruft das hier
/// NICHT mehr komplett auf, sondern nur `invalidate_route` für die geschriebene Route (vorher
/// entwertete jede Buchung den Cache aller Routen und machte die TTL wirkungslos).
pub fn clear_cache() {
    STATS_CACHE.lock().clear();
}

/// Nur den Eintrag einer Route verwerfen (nach einer Buchung auf dieser Route).
pub fn invalidate_route(route_id: Option<i64>) {
    if let Some(id) = route_id.filter(|r| *r != 0) {
        STATS_CACHE.lock().remove(&id);
    }
}

/// Throughput, Latenz (TTFT), Uptime, Fehlerserie aus den letzten 24 h echter Requests (10 s gecacht).
pub fn route_stats(route_id: i64) -> RouteStats {
    let now = now_ts();
    if let Some((t, s)) = STATS_CACHE.lock().get(&route_id)
        && now - t < 10.0 {
            return s.clone();
        }
    let rows = db::q(
        "SELECT ts, status, tps, ttft_ms, latency_ms, completion_tokens, stream FROM usage \
         WHERE route_id=? AND ts>=? ORDER BY id DESC LIMIT 2000",
        &[&route_id, &(now - STATS_WINDOW)],
    );
    let st_of = |r: &Row| r.opt_i64("status").filter(|s| *s != 0);
    let ok: Vec<&Row> = rows.iter().filter(|r| st_of(r).is_some_and(|s| s < 400)).collect();
    let counted: Vec<&Row> = rows
        .iter()
        .filter(|r| st_of(r).is_some_and(|s| s < 400 || matches!(s, 401 | 402 | 403 | 429) || s >= 500))
        .collect();
    let tps_rows: Vec<&Row> = ok.iter().copied().filter(|r| r.opt_f64("tps").is_some_and(|x| x != 0.0) && r.i64("completion_tokens") >= 10).collect();
    let tps_stream: Vec<f64> = tps_rows.iter().filter(|r| r.bool("stream")).filter_map(|r| r.opt_f64("tps")).collect();
    let tps_all: Vec<f64> = if !tps_stream.is_empty() {
        tps_stream.clone()
    } else {
        tps_rows.iter().filter_map(|r| r.opt_f64("tps")).collect()
    };
    let recent: Vec<f64> = tps_rows
        .iter()
        .filter(|r| r.f64("ts") >= now - RECENT_WINDOW && (r.bool("stream") || tps_stream.is_empty()))
        .filter_map(|r| r.opt_f64("tps"))
        .collect();
    let ttft: Vec<f64> = ok.iter().filter_map(|r| r.opt_f64("ttft_ms").filter(|x| *x != 0.0)).collect();
    let lat: Vec<f64> = if !ttft.is_empty() {
        ttft
    } else {
        ok.iter().filter_map(|r| r.opt_f64("latency_ms").filter(|x| *x != 0.0)).collect()
    };
    let last_ok = ok.first().map(|r| r.f64("ts"));
    // aufeinanderfolgende Fehler von vorne (neueste zuerst) → Gesundheitsstrafe fürs Routing
    let mut streak = 0i64;
    for r in &rows {
        match st_of(r) {
            Some(s) if s >= 500 || matches!(s, 401..=403 | 429) => streak += 1,
            Some(s) if s < 400 => break,
            _ => {}
        }
    }
    let n_counted = counted.len() as i64;
    let n_ok_counted = counted.iter().filter(|r| st_of(r).is_some_and(|s| s < 400)).count() as i64;
    let mut st = RouteStats {
        requests: rows.len() as i64,
        tps: median(&tps_all),
        tps_now: median(&recent),
        latency_ms: median(&lat),
        lat_odd: lat.len() % 2 == 1,
        uptime: if n_counted > 0 { Some(n_ok_counted as f64 / n_counted as f64) } else { None },
        counted: n_counted,
        ok: n_ok_counted,
        fail_streak: streak,
        last_fail_ts: if streak > 0 { rows.first().map(|r| r.f64("ts")) } else { None },
        last_ok,
        fail_lat: None,
    };
    st.fail_lat = fail_latency(route_id, now);
    STATS_CACHE.lock().insert(route_id, (now, st.clone()));
    st
}

/// Median der Fehler-Latenz der letzten 7 Tage (20 Stück), auch ohne frische Requests.
fn fail_latency(route_id: i64, now: f64) -> Option<f64> {
    let fl = db::q(
        "SELECT latency_ms FROM usage WHERE route_id=? AND ts>=? AND latency_ms>0 AND (status>=500 OR status IN (401,402,403,429)) \
         ORDER BY id DESC LIMIT 20",
        &[&route_id, &(now - 7.0 * 86400.0)],
    );
    let xs: Vec<f64> = fl.iter().filter_map(|r| r.opt_f64("latency_ms")).collect();
    median(&xs)
}

/// Erwartete Output-Tokens (`OUT_DEFAULT`), Prompt-Typ (`PROMPT_DEFAULT`) und Cache-Konstanten (Python-Werte).
pub const OUT_DEFAULT: i64 = 600;
pub const PROMPT_DEFAULT: i64 = 4000;
pub const CACHE_MIN_TOKENS: i64 = 1024;
pub const CRATE_MIN: i64 = 20;
pub const IMG_TOK_MAX: i64 = 1600;

/// Historie eines Modells: Median Prompt-/Output-Tokens der letzten 300 Requests (ab 20 Stück), 10 min gecacht.
#[derive(Clone, Debug, Default)]
pub struct History {
    pub n: i64,
    pub prompt: Option<f64>,
    pub out: Option<f64>,
}

type CrateKey = (String, Option<i64>);
type CrateVal = (f64, (f64, &'static str));
static CR: LazyLock<Mutex<HashMap<CrateKey, CrateVal>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static TF: LazyLock<Mutex<HashMap<String, (f64, f64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Alle Statistik-Caches leeren (Tests: Python `_stats_cache/_crate/_hist/_tokf.clear()`).
pub fn clear_all() {
    STATS_CACHE.lock().clear();
    HIST.lock().clear();
    CR.lock().clear();
    TF.lock().clear();
}

static HIST: LazyLock<Mutex<HashMap<String, (f64, History)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn model_history(slug: Option<&str>) -> History {
    let Some(slug) = slug.filter(|s| !s.is_empty()) else { return History::default() };
    let now = now_ts();
    if let Some((t, h)) = HIST.lock().get(slug)
        && now - t < 600.0 {
            return h.clone();
        }
    let rows = db::q(
        "SELECT prompt_tokens p, completion_tokens c FROM usage WHERE model=? AND status<400 AND completion_tokens>0 \
         ORDER BY ts DESC LIMIT 300",
        &[&slug],
    );
    let mut h = History { n: rows.len() as i64, prompt: None, out: None };
    if rows.len() >= 20 {
        let ps: Vec<f64> = rows.iter().map(|r| r.f64("p")).collect();
        let cs: Vec<f64> = rows.iter().map(|r| r.f64("c")).collect();
        h.prompt = median(&ps);
        h.out = median(&cs);
    }
    HIST.lock().insert(slug.to_string(), (now, h.clone()));
    h
}

/// Gemessene Cache-Quote Nutzer+Modell → Modell → Admin-Annahme. → (Quote 0–1, Quelle), 10 min gecacht.
pub fn measured_cache_rate(slug: Option<&str>, user_id: Option<i64>) -> (f64, &'static str) {
    let now = now_ts();
    let key = (slug.unwrap_or("").to_string(), user_id);
    if let Some((t, v)) = CR.lock().get(&key)
        && now - t < 600.0 {
            return *v;
        }
    let mut res = (cache_rate(), "annahme");
    if let Some(slug) = slug {
        let rows = db::q(
            "SELECT provider, user_id, COUNT(*) n, SUM(prompt_tokens) p, SUM(COALESCE(cached_tokens,0)) c FROM usage \
             WHERE model=? AND ts>=? AND status<400 AND prompt_tokens>=? GROUP BY provider, user_id",
            &[&slug, &(now - 7.0 * 86400.0), &CACHE_MIN_TOKENS],
        );
        let caching: std::collections::HashSet<String> =
            rows.iter().filter(|r| r.i64("c") != 0).map(|r| r.str("provider").to_string()).collect();
        let agg = |sel: &dyn Fn(&Row) -> bool| -> Option<f64> {
            let rs: Vec<&Row> = rows.iter().filter(|r| sel(r) && caching.contains(r.str("provider"))).collect();
            let n: i64 = rs.iter().map(|r| r.i64("n")).sum();
            let pt: i64 = rs.iter().map(|r| r.i64("p")).sum();
            let ct: i64 = rs.iter().map(|r| r.i64("c")).sum();
            if pt != 0 && n >= CRATE_MIN { Some((ct as f64 / pt as f64).min(1.0)) } else { None }
        };
        let v = user_id.and_then(|uid| agg(&|r: &Row| r.opt_i64("user_id") == Some(uid)));
        if let Some(v) = v {
            res = (v, "nutzer");
        } else if let Some(v) = agg(&|_| true) {
            res = (v, "modell");
        }
    }
    CR.lock().insert(key, (now, res));
    res
}

/// Kalibrierung Zeichen÷4 → echte Tokens pro Modell (Median ab 20 Requests, begrenzt 0,5–2), 10 min gecacht.
pub fn tok_factor(slug: Option<&str>) -> f64 {
    let Some(slug) = slug.filter(|s| !s.is_empty()) else { return 1.0 };
    let now = now_ts();
    if let Some((t, f)) = TF.lock().get(slug)
        && now - t < 600.0 {
            return *f;
        }
    let rows = db::q(
        "SELECT prompt_tokens p, prompt_est e FROM usage WHERE model=? AND status<400 AND prompt_est>0 AND prompt_tokens>0 \
         ORDER BY ts DESC LIMIT 300",
        &[&slug],
    );
    let mut f = 1.0;
    if rows.len() >= 20 {
        let rs: Vec<f64> = rows.iter().map(|r| r.f64("p") / r.f64("e")).collect();
        if let Some(m) = median(&rs) {
            f = m.clamp(0.5, 2.0);
        }
    }
    TF.lock().insert(slug.to_string(), (now, f));
    f
}

// Base64-Felder (Bilder/Dateien): der Inhalt zählt pauschal `img` Tokens statt seiner Länge.
// Die Grenze (400 Zeichen) entspricht dem bisherigen Regex-Verhalten – kurze Base64-Werte bleiben Text.
const IMG_INLINE_MIN: usize = 400;
const IMG_INLINE_KEYS: [&str; 3] = ["data", "file_data", "b64_json"];

fn is_data_url(s: &str) -> bool {
    s.starts_with("data:") && s.len() > IMG_INLINE_MIN
}

/// Zeichenzahl des Baums ohne Serialisierung: Strings zählen ihre Zeichen, Bild-/Base64-Felder
/// (`image_url.url` als data-URL, `data`/`file_data`/`b64_json` mit ≥400 Zeichen) je `img*4`
/// statt ihrer Base64-Länge; Schlüssel und Strukturzeichen wie in der JSON-Darstellung.
fn tree_char_len(v: &Value, img_chars: i64) -> i64 {
    match v {
        Value::Null => 4,
        Value::Bool(b) => if *b { 4 } else { 5 },
        Value::Number(n) => n.to_string().len() as i64,
        Value::String(s) => {
            if is_data_url(s) {
                2 + img_chars
            } else {
                2 + s.chars().map(|c| if matches!(c, '"' | '\\' | '\n' | '\r' | '\t') { 2 } else { 1 }).sum::<i64>()
            }
        }
        Value::Array(a) => {
            let inner: i64 = a.iter().map(|x| tree_char_len(x, img_chars)).sum();
            2 + inner + (a.len().saturating_sub(1) as i64) * 2
        }
        Value::Object(o) => {
            let mut sum: i64 = 2;
            let mut first = true;
            for (k, val) in o {
                if !first {
                    sum += 2;
                }
                first = false;
                if IMG_INLINE_KEYS.contains(&k.as_str())
                    && matches!(val, Value::String(s) if s.len() > IMG_INLINE_MIN)
                {
                    sum += 6 + img_chars;
                } else {
                    sum += 2 + k.chars().count() as i64 + 2 + tree_char_len(val, img_chars);
                }
            }
            sum
        }
    }
}

/// Enthält der JSON-Baum den Schlüssel `key` (reiner Baum-Lauf, keine Serialisierung).
fn json_has(v: &Value, key: &str) -> bool {
    match v {
        Value::Object(o) => o.contains_key(key) || o.values().any(|x| json_has(x, key)),
        Value::Array(a) => a.iter().any(|x| json_has(x, key)),
        _ => false,
    }
}

/// Python-Wahrheitswert eines JSON-Werts (None/0/\"\"/[]/{} → false).
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Grobe Token-Schätzung (4 Zeichen ≈ 1 Token). Bilder zählen pauschal `img` Tokens statt ihrer Base64-Länge.
/// Reiner Baum-Lauf ohne Serialisierung/Regex (vorher wurde der ganze Wert zu einem String gemacht).
pub fn tok_estimate(obj: &Value, img: i64) -> i64 {
    if !truthy(obj) {
        return 0;
    }
    let img_chars = (img * 4).max(0);
    let chars = match obj {
        Value::String(s) => s.chars().count() as i64,
        other => tree_char_len(other, img_chars),
    };
    (chars / 4).max(1)
}

/// Token-Profil für die Routenwahl. Ohne body: typischer Request des Modells.
#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub prompt: i64,
    pub prefix: i64,
    pub out: i64,
    pub cc: bool,
    pub rate: f64,
    pub rate_src: &'static str,
    pub raw: i64,
}

pub fn request_profile(slug: Option<&str>, body: Option<&Value>, endpoint: &str, user_id: Option<i64>) -> Profile {
    let h = model_history(slug);
    let out_hist = h.out.map(|x| x as i64).unwrap_or(OUT_DEFAULT);
    let (rate, src) = measured_cache_rate(slug, user_id);
    let Some(body) = body else {
        let pt = h.prompt.map(|x| x as i64).unwrap_or(PROMPT_DEFAULT);
        return Profile { prompt: pt, prefix: pt, out: out_hist, cc: true, rate, rate_src: src, raw: 0 };
    };
    if endpoint == "embeddings" {
        let inp = body.get("input").cloned().unwrap_or(Value::Null);
        return Profile { prompt: tok_estimate(&inp, 750), prefix: 0, out: 0, cc: false, rate: 0.0, rate_src: src, raw: 0 };
    }
    let (msgs, head): (Vec<Value>, Vec<Value>) = if endpoint == "responses" {
        let inp = body.get("input").cloned().unwrap_or(Value::Null);
        let msgs = match &inp {
            Value::Array(a) => a.clone(),
            other if !truthy(other) => vec![],
            other => vec![serde_json::json!({"content": other})],
        };
        (msgs, vec![body.get("instructions").cloned().unwrap_or(Value::Null), body.get("tools").cloned().unwrap_or(Value::Null)])
    } else {
        let msgs = body.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
        (msgs, vec![body.get("system").cloned().unwrap_or(Value::Null), body.get("tools").cloned().unwrap_or(Value::Null)])
    };
    let mt: Vec<i64> = msgs.iter().map(|m| tok_estimate(m, 750)).collect();
    let raw: i64 = head.iter().filter(|x| truthy(x)).map(|x| tok_estimate(x, 750)).sum::<i64>() + mt.iter().sum::<i64>();
    let f = tok_factor(slug);
    let pt = (raw as f64 * f) as i64;
    let last = mt.last().copied().unwrap_or(0);
    let prefix = ((raw - last) as f64 * f) as i64;
    let mut out = out_hist;
    let cap = ["max_tokens", "max_completion_tokens", "max_output_tokens"]
        .iter()
        .find_map(|k| body.get(*k).filter(|v| truthy(v)).cloned());
    let cap_n = cap.as_ref().and_then(|c| match c {
        Value::String(s) => s.trim().parse::<i64>().ok(),
        other => other.as_i64().or_else(|| other.as_f64().map(|f| f as i64)),
    });
    if let Some(c) = cap_n.filter(|c| *c > 0) {
        out = out.min(c);
    }
    let cc = json_has(&serde_json::json!([head, msgs]), "cache_control");
    Profile { prompt: pt, prefix: prefix.max(0), out, cc, rate, rate_src: src, raw }
}

/// Erwartete Kosten in $ für ein Profil bei Route r (Zeittarif, Aktion, Tier, Langkontext, Batch).
pub fn est_cost(r: &Route, prof: &Profile, tier: Option<&str>, warm: bool, batch: bool) -> f64 {
    let pt = prof.prompt.max(0);
    let pre = prof.prefix.max(0);
    let out = prof.out.max(0) as f64;
    let p = effective_prices_r(r, pt, None, batch, tier);
    let ex = explicit_cache(r);
    let rate = prof.rate;
    let hit = if warm && pre >= CACHE_MIN_TOKENS && (prof.cc || !ex) {
        (pre as f64).min(rate * pt as f64) as i64
    } else {
        0
    };
    let w = if ex && prof.cc { p.cache_write } else { p.in_ };
    ((pt - hit) as f64 * w + hit as f64 * p.cache_read + out * p.out) / 1e6
}

/// Claude cacht nur mit cache_control-Markern (explizit), OpenRouter kann es ausschalten.
pub fn explicit_cache(r: &Route) -> bool {
    if r.implicit_cache == Some(0) {
        return true;
    }
    r.ptype == "anthropic" || (r.ptype != "kiro" && r.upstream_model.to_lowercase().contains("claude"))
}
