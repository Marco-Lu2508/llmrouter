//! Port von core.py: effektive Preise (Kontextstufe × Zeittarif × Batch × Tier). Zeittarife in `timepricing`,
//! Kosten/record_usage in `cost`. Geldbeträge in derselben Float-Reihenfolge wie Python.

use serde_json::Value;

use crate::core::route::Route;
use crate::core::now_ts;
use crate::core::timepricing::ones;
use crate::db::Row;
use crate::tiers;

pub use crate::core::cost::*;
pub use crate::core::timepricing::{parse_time_pricing, parse_tp, price_factor, price_factor_r, tp_windows_utc, TimePricing};

/// Preise + Aufschläge für einen konkreten Request (Ergebnis von effective_prices).
#[derive(Clone, Debug, Default)]
pub struct Prices {
    pub in_: f64,
    pub out: f64,
    pub cache_read: f64,
    pub cache_write: f64,
    pub cache_write_1h: f64,
    pub factor: f64,
    pub label: Option<String>,
    pub long: bool,
    pub batch_factor: f64,
    pub discount: f64,
    pub tier: String,
    pub deal: f64,
    pub tier_factor: f64,
    pub or_batch: bool,
}

impl Prices {
    /// Als Row (für die Oberfläche und Tests), Feldnamen wie Python.
    pub fn to_row(&self) -> Row {
        let mut m = Row::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.to_string(), v);
        };
        put("in", Value::from(self.in_));
        put("out", Value::from(self.out));
        put("cache_read", Value::from(self.cache_read));
        put("cache_write", Value::from(self.cache_write));
        put("cache_write_1h", Value::from(self.cache_write_1h));
        put("factor", Value::from(self.factor));
        put("label", self.label.clone().map(Value::from).unwrap_or(Value::Null));
        put("long", Value::from(self.long));
        put("batch_factor", Value::from(self.batch_factor));
        put("discount", Value::from(self.discount));
        put("tier", Value::from(self.tier.clone()));
        put("deal", Value::from(self.deal));
        put("tier_factor", Value::from(self.tier_factor));
        if self.or_batch {
            put("or_batch", Value::from(true));
        }
        m
    }
}

/// Geplante Preisänderung: ab `price_change_at` gelten `price_*_next`. Langkontext-Preise ziehen mit.
/// Gibt eine geliehene Referenz zurück, solange keine Änderung fällig ist (kein Clone im Hot Path);
/// nur bei fälliger Änderung wird eine eigene Route gebaut.
pub fn apply_scheduled_cow<'a>(route: &'a Route, ts: Option<f64>) -> std::borrow::Cow<'a, Route> {
    let Some(at_) = route.price_change_at else { return std::borrow::Cow::Borrowed(route) };
    let Some(next_in) = route.price_in_next else { return std::borrow::Cow::Borrowed(route) };
    if ts.filter(|t| *t != 0.0).unwrap_or_else(now_ts) < at_ {
        return std::borrow::Cow::Borrowed(route);
    }
    let mut r = route.clone();
    let old_in = route.price_in;
    let old_out = route.price_out;
    let f = if old_in != 0.0 { next_in / old_in } else { 1.0 };
    let fo = match route.price_out_next {
        Some(_) if old_out != 0.0 => route.price_out_next.unwrap_or(0.0) / old_out,
        _ => f,
    };
    r.price_in = next_in;
    if let Some(po) = route.price_out_next {
        r.price_out = po;
    }
    if let Some(cr) = route.price_cache_read_next {
        r.price_cache_read = Some(cr);
    } else if let Some(cr) = route.price_cache_read {
        r.price_cache_read = Some(cr * f);
    }
    if let Some(cw) = route.price_cache_write_next {
        r.price_cache_write = Some(cw);
    } else if let Some(cw) = route.price_cache_write {
        r.price_cache_write = Some(cw * f);
    }
    if let Some(x) = route.price_in_long {
        r.price_in_long = Some(x * f);
    }
    if let Some(x) = route.price_cache_read_long {
        r.price_cache_read_long = Some(x * f);
    }
    if let Some(x) = route.price_cache_write_long {
        r.price_cache_write_long = Some(x * f);
    }
    if let Some(x) = route.price_out_long {
        r.price_out_long = Some(x * fo);
    }
    std::borrow::Cow::Owned(r)
}

/// Bestehender Aufruf-Vertrag: gibt immer eine eigene Route zurück (Cow in Owned aufgelöst).
pub fn apply_scheduled(route: &Route, ts: Option<f64>) -> Route {
    apply_scheduled_cow(route, ts).into_owned()
}

/// OpenRouter-Batch-Preise der Route ($/1M inkl. Gebühr). Fehlt Input/Output → None.
pub fn or_batch_prices(route: &Route) -> Option<(f64, f64, f64, f64)> {
    let v: Value = serde_json::from_str(route.or_batch.as_deref().unwrap_or("null")).ok()?;
    let obj = v.as_object()?;
    let num = |x: &Value| x.as_f64().or_else(|| x.as_str().and_then(|s| s.parse().ok()));
    let pin = obj.get("in").and_then(num)?;
    let pout = obj.get("out").and_then(num)?;
    if pin <= 0.0 || pout <= 0.0 {
        return None;
    }
    let cr = obj.get("cache_read").and_then(num).filter(|x| *x != 0.0).unwrap_or(pin);
    let cw = obj.get("cache_write").and_then(num).filter(|x| *x != 0.0).unwrap_or(pin * 1.25);
    Some((pin, pout, cr, cw))
}

/// $/1M für einen konkreten Request (Kontextstufe, Zeittarif, Aktion, Batch, Tier). Python: core.effective_prices.
pub fn effective_prices_r(route: &Route, prompt_tokens: i64, ts: Option<f64>, batch: bool, tier: Option<&str>) -> Prices {
    let route_cow = apply_scheduled_cow(route, ts);
    let route: &Route = &route_cow;
    let thr = route.long_threshold;
    let long = thr.is_some_and(|t| t != 0 && prompt_tokens > t) && route.price_in_long.is_some();
    let pin = if long { route.price_in_long } else { Some(route.price_in) }.unwrap_or(0.0);
    let pout = if long && route.price_out_long.is_some() { route.price_out_long.unwrap_or(0.0) } else { route.price_out };
    let an = route.ptype == "anthropic";
    let mut pcr = if long { route.price_cache_read_long } else { None };
    if pcr.is_none() {
        pcr = route.price_cache_read;
        if let (Some(c), true) = (pcr, long && route.price_in != 0.0) {
            pcr = Some(c * pin / route.price_in);
        }
    }
    let mut pcw = if long { route.price_cache_write_long } else { None };
    if pcw.is_none() {
        pcw = route.price_cache_write;
        if let (Some(c), true) = (pcw, long && route.price_in != 0.0) {
            pcw = Some(c * pin / route.price_in);
        }
    }
    let pcr = pcr.unwrap_or(if an { pin * 0.1 } else { pin });
    let pcw = match pcw {
        None => pin * 1.25, // Cache-Writes kosten 1.25× – nie billiger abrechnen
        Some(w) if pin != 0.0 && w < pin => pin + w, // Speicherpreis-Fall (Google): Write = Input + Speicher
        Some(w) => w,
    };
    let pcw1h = if an { pcw * 1.6 } else { pcw * 2.0 };

    if batch && route.ptype == "openrouter" && route.or_batch.is_some()
        && let Some((ib, ob, crb, cwb)) = or_batch_prices(route) {
            return Prices {
                in_: ib,
                out: ob,
                cache_read: crb,
                cache_write: cwb,
                cache_write_1h: cwb * 2.0,
                factor: 1.0,
                label: None,
                long,
                batch_factor: 1.0,
                discount: 0.0,
                tier: "standard".into(),
                deal: 0.0,
                tier_factor: 1.0,
                or_batch: true,
            };
        }
    let (mut f, label) = price_factor_r(route, ts);
    // Aktionsrabatt (DeepInfra „x % off“): nur wenn frisch abgeglichen (≤ 3 h), sonst Listenpreis
    let mut disc = route.discount.unwrap_or(0.0);
    let chk = route.discount_checked.unwrap_or(0.0);
    if !(0.0 < disc && disc < 1.0) || ts.filter(|t| *t != 0.0).unwrap_or_else(now_ts) - chk > 3.0 * 3600.0 {
        disc = 0.0;
    }
    f *= 1.0 - disc;
    let mut bf = 1.0;
    if batch && matches!(route.batch_api.as_str(), "openai" | "anthropic") && route.batch_api == route.ptype {
        bf = route.batch_factor;
        if bf == 0.0 {
            bf = 1.0;
        }
    }
    let m = f * bf;
    let mut tf = ones();
    let mut tier_factor_out = 1.0;
    let tier_s = tier.unwrap_or("standard");
    if tier_s != "standard" && !batch
        && let Some(x) = tiers::factors(route, tier_s, ts) {
            tf = (x.in_, x.out, x.cache_read, x.cache_write);
            tier_factor_out = x.out;
        }
    let deal = if disc != 0.0 {
        disc
    } else if route.ptype == "openrouter" {
        route.or_discount.unwrap_or(0.0)
    } else {
        0.0
    };
    Prices {
        in_: pin * m * tf.0,
        out: pout * m * tf.1,
        cache_read: pcr * m * tf.2,
        cache_write: pcw * m * tf.3,
        cache_write_1h: pcw1h * m * tf.3,
        factor: f,
        label,
        long,
        batch_factor: bf,
        discount: disc,
        tier: tier_s.to_string(),
        deal,
        tier_factor: tier_factor_out,
        or_batch: false,
    }
}

/// Oberflächen-Variante mit Row (wie Python-Aufruf aus Templates).
pub fn effective_prices(route: &Row, prompt_tokens: i64, ts: Option<f64>, batch: bool, tier: Option<&str>) -> Row {
    effective_prices_r(&Route::from_row(route), prompt_tokens, ts, batch, tier).to_row()
}

/// Ob ein OpenRouter-Anbieter nur im Batch läuft (tier_rates = {"_only": "batch"}).
pub fn batch_only(route: &Row) -> bool {
    Route::from_row(route).batch_only()
}

