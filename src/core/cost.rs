//! Port von core.py: Kostenaufteilung (cost_breakdown, cost_for), Provider-Kosten-Untergrenze, upstream_cost, record_usage.

use serde_json::Value;

use crate::core::prices::effective_prices_r;
use crate::core::route::Route;
use crate::core::{month_of, now_ts};
use crate::db::{self, Row};

/// Kosten in $ aufgeteilt wie OpenRouter (Input, Cache-Read, Cache-Write, Output). prompt_tokens = ALLE Input-Tokens.
/// `fees` = Gebühren für Hosted-/Server-Tools (eigener Posten, s. `core::fees`); `total` enthält sie.
/// `geo_factor` = 1,1 bei `inference_geo: "us"` (Anthropic, belegt), sonst 1,0.
#[derive(Clone, Debug, Default)]
pub struct Breakdown {
    pub input: f64,
    pub cache_read: f64,
    pub cache_write: f64,
    pub output: f64,
    /// Gebühren für Anbieter-Tools (Web-Suche, Container, Advisor/Compaction-Iterationen, Bild-Output).
    pub fees: f64,
    pub total: f64,
    pub factor: f64,
    pub long: bool,
    pub tokens_input: i64,
    pub tokens_cache_read: i64,
    pub tokens_cache_write: i64,
    pub tokens_output: i64,
    pub discount: f64,
    pub floored: bool,
    /// 1,1× `inference_geo: "us"` (Anthropic, auf alle Token-Raten), sonst 1,0.
    pub geo_factor: f64,
}

#[allow(clippy::too_many_arguments)]
pub fn cost_breakdown_r(
    route: &Route,
    prompt_tokens: i64,
    completion_tokens: i64,
    cached_tokens: i64,
    cache_write_tokens: i64,
    cache_write_1h_tokens: i64,
    ts: Option<f64>,
    batch: bool,
    tier: Option<&str>,
) -> Breakdown {
    let p = effective_prices_r(route, prompt_tokens, ts, batch, tier);
    let rd = cached_tokens.max(0).min(prompt_tokens);
    let w5 = cache_write_tokens.max(0).min(prompt_tokens - rd);
    let w1 = cache_write_1h_tokens.max(0).min(prompt_tokens - rd - w5);
    let plain = prompt_tokens - rd - w5 - w1;
    let input = plain as f64 * p.in_ / 1e6;
    let cache_read = rd as f64 * p.cache_read / 1e6;
    let cache_write = (w5 as f64 * p.cache_write + w1 as f64 * p.cache_write_1h) / 1e6;
    let output = completion_tokens as f64 * p.out / 1e6;
    let total = input + cache_read + cache_write + output;
    Breakdown {
        input,
        cache_read,
        cache_write,
        output,
        fees: 0.0,
        total,
        factor: p.factor * p.batch_factor * p.tier_factor,
        long: p.long,
        tokens_input: plain,
        tokens_cache_read: rd,
        tokens_cache_write: w5 + w1,
        tokens_output: completion_tokens,
        discount: p.discount,
        floored: false,
        geo_factor: 1.0,
    }
}

/// Nie unter den echten Provider-Kosten abrechnen: meldet der Provider mehr, wird nur nach OBEN skaliert.
#[allow(clippy::neg_cmp_op_on_partial_ord)] // NaN verhält sich wie in Python (`not (uc > 0)`)
pub fn floor_upstream(mut b: Breakdown, upstream_cost: Option<f64>) -> Breakdown {
    let Some(uc) = upstream_cost else { return b };
    if !(uc > 0.0) || uc <= b.total + 1e-12 || b.total <= 0.0 {
        if uc > 0.0 && b.total <= 0.0 {
            b.output += uc;
            b.total = uc;
        }
        return b;
    }
    let f = uc / b.total;
    b.input *= f;
    b.cache_read *= f;
    b.cache_write *= f;
    b.output *= f;
    b.fees *= f;
    b.total = uc;
    b.floored = true;
    b
}

/// Erwartete Cache-Trefferquote auf den wiederverwendbaren Prompt-Teil (0–1). Admin-Einstellung `route_cache_rate`.
pub fn cache_rate() -> f64 {
    let v = db::get_setting("route_cache_rate").parse::<f64>().unwrap_or(95.0);
    v.clamp(0.0, 100.0) / 100.0
}

/// Gesamtkosten in $ (Kurzform von cost_breakdown).
pub fn cost_for_r(route: &Route, prompt_tokens: i64, completion_tokens: i64, cached: i64, cw: i64, cw1h: i64) -> f64 {
    cost_breakdown_r(route, prompt_tokens, completion_tokens, cached, cw, cw1h, None, false, None).total
}

/// Usage-Zeile schreiben (record_usage). `kw` = Spalten → Werte. Ergänzt ts/cost_src/month, Hooks.
/// Der Statistik-Cache wird nur für die geschriebene Route entwertet (10-s-TTL steuert den Rest) –
/// vorher leerte jede Buchung den Cache aller Routen.
pub fn record_usage(mut kw: Row) -> i64 {
    use crate::db::RowExt as _;
    prepare_usage_row(&mut kw);
    let rid = kw.opt_i64("route_id");
    let (sql, vals) = usage_insert(&kw);
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    let id = db::ex(&sql, &refs);
    kw.insert("id".into(), Value::from(id));
    crate::core::stats::invalidate_route(rid);
    crate::ext::on_usage(&Value::Object(kw));
    id
}

/// INSERT-Statement + Werte für eine vorbereitete usage-Zeile (gemeinsam für `record_usage` und Buchungen in
/// Transaktionen, z. B. Batch – eine Quelle, damit beide Wege nie auseinanderlaufen).
/// Schreibt nur tatsächlich vorhandene Schlüssel (sortiert → stabile SQL-Form für `prepare_cached`,
/// keine `NULL`-Überschreibung von `DEFAULT`-/`NOT NULL`-Spalten und kein `no such column`).
pub fn usage_insert(kw: &Row) -> (String, Vec<rusqlite::types::Value>) {
    let mut cols: Vec<&str> = kw.keys().map(String::as_str).collect();
    cols.sort_unstable();
    let vals: Vec<rusqlite::types::Value> = cols.iter().map(|c| to_sql(kw.get(*c).unwrap_or(&Value::Null))).collect();
    let sql = format!("INSERT INTO usage({}) VALUES({})", cols.join(","), vec!["?"; cols.len()].join(","));
    (sql, vals)
}

/// Gemeinsame Vorbereitung jeder usage-Zeile: Fehlertexte schwärzen, Zeitstempel, Kostenquelle, Monat,
/// Kostenstelle (Abteilung zum Zeitpunkt des Requests).
pub fn prepare_usage_row(kw: &mut Row) {
    // Zentrale Grenze (R6-2): Fehlertexte geschwärzt + auf 500 Zeichen begrenzt, bevor sie in DB/Exporte gehen.
    for k in ["error", "route_note"] {
        if let Some(Value::String(s)) = kw.get(k).cloned() {
            kw.insert(k.to_string(), Value::from(crate::proxy::util::redact_cut(&s, 500)));
        }
    }
    kw.entry("ts".to_string()).or_insert_with(|| Value::from(now_ts()));
    if !kw.get("cost_src").is_some_and(|v| v.is_string() && !v.as_str().unwrap_or("").is_empty()) {
        let media = kw.get("media_kind").is_some_and(|v| !v.is_null() && v.as_str().map(|s| !s.is_empty()).unwrap_or(true));
        let status = kw.get("status").and_then(Value::as_i64).filter(|s| *s != 0).unwrap_or(200);
        let cost_zero = kw.get("cost").and_then(Value::as_f64).unwrap_or(0.0) == 0.0;
        let src = if media {
            "media"
        } else if status >= 400 && cost_zero {
            "none"
        } else {
            "provider"
        };
        kw.insert("cost_src".into(), Value::from(src));
    }
    let ts = kw.get("ts").and_then(Value::as_f64).unwrap_or_else(now_ts);
    kw.insert("month".into(), Value::from(month_of(Some(ts))));
    // Kostenstelle: Abteilung des Nutzers zum Zeitpunkt des Requests (Historie bleibt bei Wechseln richtig)
    if !kw.contains_key("department_id")
        && let Some(uid) = kw.get("user_id").and_then(Value::as_i64)
        && let Some(d) = crate::ext::org::model::user_dept_cached(uid)
    {
        kw.insert("department_id".into(), Value::from(d));
    }
    if !kw.contains_key("sub_key_id")
        && let Some(c) = crate::ext::v3::current_ctx_arc()
        && let Some(h) = c.lock().ephemeral_key_hash.clone()
        && let Some(id) = crate::ext::v3::ephemeral::id_of(&h)
    {
        kw.insert("sub_key_id".into(), Value::from(id));
    }
    // Eigener Endpoint des Requests (Streams setzen ihn schon beim Anlegen des Log-Eintrags)
    if !kw.contains_key("endpoint")
        && let Some(e) = crate::core::endpoints::current()
    {
        kw.insert("endpoint".into(), Value::from(e.slug.clone()));
    }
}

fn to_sql(v: &Value) -> rusqlite::types::Value {
    use rusqlite::types::Value as S;
    match v {
        Value::Null => S::Null,
        Value::Bool(b) => S::Integer(*b as i64),
        Value::Number(n) => n.as_i64().map(S::Integer).unwrap_or_else(|| S::Real(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => S::Text(s.clone()),
        other => S::Text(other.to_string()),
    }
}


/// `_rv`: Spalte der Route oder None (fehlende Spalte).
pub fn rv<'a>(route: &'a Row, k: &str) -> Option<&'a Value> {
    route.get(k)
}

/// OpenRouter-Gebühr in % (0–50), sonst Standard 5,5. EINZIGE Definition – `billing_sync` und
/// `openrouter` nutzen dieselben Regeln über `crate::core::cost::fee_pct` (vorher gab es drei
/// leicht abweichende Varianten: 0-default in billing_sync, 5,5-default hier und in openrouter).
pub fn fee_pct(v: Option<f64>) -> f64 {
    match v {
        Some(f) if (0.0..=50.0).contains(&f) => f,
        _ => 5.5,
    }
}

/// openrouter.factor: 1 + Gebühr/100 exakt dezimal gerechnet (wie Python `Decimal`), dann nach f64 gerundet.
pub fn or_factor(fee: Option<f64>) -> f64 {
    let s = format!("{}", fee_pct(fee));
    let (ip, fp) = s.split_once('.').unwrap_or((&s, ""));
    let k = fp.len() as u32;
    let int: u128 = ip.parse().unwrap_or(0);
    let frac: u128 = if fp.is_empty() { 0 } else { fp.parse().unwrap_or(0) };
    let scale = 10u128.pow(k);
    let num = 100 * scale + int * scale + frac;
    format!("{num}e-{}", k + 2).parse().unwrap_or(1.055)
}

fn json_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(*b as i64 as f64),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Echte Kosten laut Provider (Untergrenze der Abrechnung): DeepInfra/Kiro `estimated_cost`,
/// OpenRouter `usage.cost` × (1 + Gebühr beim Credits-Kauf). `Some(x)` nur, wenn sich der Wert als Zahl lesen lässt.
pub fn upstream_cost(route: &Route, usage: &Value) -> Option<f64> {
    let u = usage.as_object()?;
    if let Some(e) = u.get("estimated_cost").filter(|v| !v.is_null()) {
        return json_f64(e);
    }
    if route.ptype == "openrouter"
        && let Some(c) = u.get("cost").filter(|v| !v.is_null()) {
            return json_f64(c).map(|c| c * or_factor(route.or_fee));
        }
    None
}

/// Row-Variante von cost_breakdown (Templates/Tests), `route` = Zeile wie aus routes_for.
#[allow(clippy::too_many_arguments)]
pub fn cost_breakdown(
    route: &Row,
    prompt_tokens: i64,
    completion_tokens: i64,
    cached_tokens: i64,
    cache_write_tokens: i64,
    cache_write_1h_tokens: i64,
    ts: Option<f64>,
    batch: bool,
    tier: Option<&str>,
) -> Breakdown {
    cost_breakdown_r(&Route::from_row(route), prompt_tokens, completion_tokens, cached_tokens, cache_write_tokens, cache_write_1h_tokens, ts, batch, tier)
}

/// Row-Variante von cost_for.
pub fn cost_for(route: &Row, prompt_tokens: i64, completion_tokens: i64, cached: i64, cw: i64, cw1h: i64) -> f64 {
    cost_for_r(&Route::from_row(route), prompt_tokens, completion_tokens, cached, cw, cw1h)
}

/// Gebühren als eigenen Posten in eine Breakdown einbuchen (total wächst um die Gebühr).
/// `fees.total` muss aus der Anbieter-Antwort stammen (s. `core::fees`).
pub fn apply_fees(mut b: Breakdown, fees: &crate::core::fees::Fees) -> Breakdown {
    if fees.total > 0.0 {
        b.fees += fees.total;
        b.total += fees.total;
    }
    b
}

/// `inference_geo: "us"`: 1,1× auf alle Token-Kategorien (und Gebühren, die Token-basiert sind:
/// Advisor/Compaction-Iterationen und Bild-Output werden vom Aufrufer bereits mit dem Geo-Faktor
/// geratet; pauschale USD-Gebühren wie Web-Suche $10/1k bleiben unverändert – die Preis-Doc nennt
/// den Multiplikator für Token-Preise, nicht für die Suche-Pauschale). Hier: nur Token-Posten ×1,1.
pub fn apply_geo_us(mut b: Breakdown, factor: f64) -> Breakdown {
    if factor > 1.0 {
        b.input *= factor;
        b.cache_read *= factor;
        b.cache_write *= factor;
        b.output *= factor;
        b.total = b.input + b.cache_read + b.cache_write + b.output + b.fees;
        b.geo_factor = factor;
    }
    b
}
