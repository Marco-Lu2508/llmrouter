//! Port von app/core.py – Geschäftslogik: Monate/Freigaben, Limits, Modell-Auflösung, Routing, Statistiken, Live.
//!
//! Teildateien: `route` (typisierte Route), `timepricing` (Zeittarife), `prices` (effektive Preise), `cost`
//! (Kostenaufteilung, upstream_cost, record_usage), `routing` (routes_for, Gesundheit/Probe), `order` (order_routes),
//! `conv` (Kurven, Gesamtrechnung), `sticky` (conv_key, Sticky, Pausen), `stats` (Route-Statistiken, Profile, Schätzung),
//! `key`/`limits` (Key-Limits, Reservierung), `models` (Auflösung, Merge), `live` (Live-Generierungen, Serien).

pub mod adaptive;
pub mod conv;
pub mod cost;
pub mod endpoints;
pub mod features;
pub mod fees;
pub mod gate;
pub mod geo;
pub mod key;
pub mod limits;
pub mod live;
pub mod models;
pub mod order;
pub mod prices;
pub mod route;
pub mod routing;
pub mod slots;
pub mod sticky;
pub mod stats;
pub mod timepricing;

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use parking_lot::Mutex;
use serde_json::Value;

use crate::db::{self, Row, RowExt};
use crate::security::hash_key;

pub use route::Route;

/// Unix-Sekunden jetzt (wie `time.time()`).
pub fn now_ts() -> f64 {
    let o = f64::from_bits(NOW_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed));
    if o != 0.0 {
        return o;
    }
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Feste Uhrzeit für Tests (Python: `mock.patch("app.core.time.time", return_value=…)`); 0 = echte Uhr.
static NOW_OVERRIDE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Test-Hilfe: `now_ts()` liefert `ts` (None → wieder die echte Uhr).
pub fn set_now_override(ts: Option<f64>) {
    NOW_OVERRIDE.store(ts.unwrap_or(0.0).to_bits(), std::sync::atomic::Ordering::Relaxed);
    db::bump(true);
}

/// Aktuelle Zeit in der App-Zeitzone.
pub fn now_local() -> DateTime<chrono_tz::Tz> {
    // gleiche Uhr wie `now_ts()` (Test-Override greift auch für Tages-/Wochengrenzen)
    local_at(now_ts()).unwrap_or_else(|| Utc::now().with_timezone(&crate::config::tz()))
}

fn local_at(ts: f64) -> Option<DateTime<chrono_tz::Tz>> {
    let tz = crate::config::tz();
    DateTime::from_timestamp(ts.floor() as i64, 0).map(|d| d.with_timezone(&tz))
}

/// Stundenbeschriftung „HH:00“ in der App-Zeitzone (Modellseite, tps_series).
pub fn local_hm(ts: f64) -> String {
    local_at(ts).map(|d| d.format("%H:00").to_string()).unwrap_or_default()
}

/// Kalendertag „YYYY-MM-DD“ in der App-Zeitzone (daily_series).
pub fn local_day(ts: f64) -> String {
    local_at(ts).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// Monat „YYYY-MM“ in der App-Zeitzone (`ts` = None oder 0 → jetzt).
pub fn month_of(ts: Option<f64>) -> String {
    let d = match ts.filter(|t| *t != 0.0).and_then(local_at) {
        Some(d) => d,
        None => now_local(),
    };
    d.format("%Y-%m").to_string()
}

pub fn prev_month(m: &str) -> String {
    let (y, mo) = split_month(m);
    if mo == 1 { format!("{}-12", y - 1) } else { format!("{}-{:02}", y, mo - 1) }
}

pub fn next_month(m: &str) -> String {
    let (y, mo) = split_month(m);
    if mo == 12 { format!("{}-01", y + 1) } else { format!("{}-{:02}", y, mo + 1) }
}

fn split_month(m: &str) -> (i64, i64) {
    let mut it = m.split('-').map(|x| x.parse::<i64>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// Monate um `center` herum: `back` davor, `fwd` danach.
pub fn month_range(center: &str, back: usize, fwd: usize) -> Vec<String> {
    let mut ms = vec![center.to_string()];
    for _ in 0..back {
        let p = prev_month(&ms[0]);
        ms.insert(0, p);
    }
    for _ in 0..fwd {
        let n = next_month(ms.last().map(String::as_str).unwrap_or(center));
        ms.push(n);
    }
    ms
}

/// Freigabe-Monate (prepaid): Monat bezahlt?
pub fn is_paid(user_id: i64, month: &str) -> bool {
    db::q1("SELECT 1 FROM payments WHERE user_id=? AND month=?", &[&user_id, &month]).is_some()
}

/// Monatsname sprachabhängig (DE: „Mär 2026“, EN: „Mar 2026“).
fn mname_lang(m: &str, en: bool) -> String {
    let (y, mo) = split_month(m);
    let names: &[&str] = if en { &crate::ui::fmt::MONTHS_EN } else { &crate::ui::fmt::MONTHS_DE };
    let name = names.get((mo - 1).clamp(0, 11) as usize).copied().unwrap_or("");
    format!("{name} {y}")
}

pub use cost::{cost_breakdown, cost_for, floor_upstream, or_factor, record_usage, upstream_cost};
pub use prices::{batch_only, cache_rate, effective_prices, parse_time_pricing, price_factor, tp_windows_utc};

/// postpaid (Standard): Monat wird NACH seinem Ende bezahlt. prepaid: Monat muss vorher freigegeben sein.
/// internal: Kostenstellen – keine Rechnungen/Zahlungssperren, nur Limits und Abteilungsbudgets.
pub fn billing_mode() -> &'static str {
    features::billing_mode()
}

/// USD pro 1 EUR (EZB-Referenzkurs). Fallback 1.0989, wenn nie geladen oder unplausibel.
pub fn eur_rate() -> f64 {
    let r = db::get_setting("eur_usd").parse::<f64>().unwrap_or(0.0);
    if 0.5 < r && r < 2.0 { r } else { 1.0989 }
}

/// Aufgerundet auf volle Cent – nie weniger verlangen, als die Provider kosten.
pub fn usd_to_eur(usd: f64) -> f64 {
    ((usd.max(0.0) / eur_rate() * 100.0 - 1e-9).ceil()) / 100.0
}

/// MwSt-Satz (%) für einen Monat: Einstellung `vat_pct`, gilt ab `vat_from`.
pub fn vat_rate(month: &str) -> f64 {
    let p = db::get_setting("vat_pct").replace(',', ".").parse::<f64>().unwrap_or(0.0);
    let from = db::get_setting("vat_from");
    if p > 0.0 && p < 100.0 && month >= from.as_str() { p } else { 0.0 }
}

/// Python-`round(x, 2)` (Half-even auf der exakten Binärdarstellung).
pub fn round2(x: f64) -> f64 {
    format!("{:.2}", x).parse().unwrap_or(x)
}

/// Verbrauch + Monatsbeitrag eines Nutzers für einen Monat (siehe core.py month_bill).
pub fn month_bill(user: &Row, month: &str) -> Row {
    let uid = user.i64("id");
    let usd_live = db::q1(
        "SELECT COALESCE(SUM(cost),0) c FROM usage WHERE user_id=? AND month=? AND (status<400 OR completion_tokens>0 OR cost>0)",
        &[&uid, &month],
    )
    .map(|r| r.f64("c"))
    .unwrap_or(0.0);
    let usd_arch = db::q1(
        "SELECT COALESCE(SUM(cost),0) c FROM usage_archive_monthly WHERE user_id=? AND month=?",
        &[&uid, &month],
    )
    .map(|r| r.f64("c"))
    .unwrap_or(0.0);
    let usd = usd_live + usd_arch;
    let created = user.opt_f64("created_at").map(|t| month_of(Some(t))).unwrap_or_else(|| month.to_string());
    let fee = if month >= created.as_str() { user.f64("monthly_fee") } else { 0.0 };
    let eur = usd_to_eur(usd);
    let vp = vat_rate(month);
    let vat = if vp > 0.0 && eur > 0.0 { ((eur * vp - 1e-9).ceil()) / 100.0 } else { 0.0 };
    let mut m = Row::new();
    m.insert("month".into(), Value::from(month));
    m.insert("usd".into(), Value::from(usd));
    m.insert("eur".into(), Value::from(eur));
    m.insert("net".into(), Value::from(eur));
    m.insert("vat".into(), Value::from(vat));
    m.insert("vat_pct".into(), Value::from(vp));
    m.insert("fee".into(), Value::from(fee));
    m.insert("total".into(), Value::from(round2(eur + vat + fee)));
    m
}

/// Zahlt dieser Nutzer selbst? Admins und ausgenommene Nutzer nicht.
pub fn pays(user: &Row) -> bool {
    user.str("role") != "admin" && !user.bool("exempt")
}

/// Abgeschlossene Monate (vor dem aktuellen), die etwas kosten und noch nicht bezahlt sind – älteste zuerst.
pub fn open_months(user: &Row) -> Vec<String> {
    if !pays(user) {
        return Vec::new();
    }
    let uid = user.i64("id");
    let cur = month_of(None);
    let mut months: std::collections::BTreeSet<String> = db::q(
        "SELECT month FROM usage WHERE user_id=? AND month<? AND cost>0 GROUP BY month \
         UNION SELECT month FROM usage_archive_monthly WHERE user_id=? AND month<? AND cost>0 GROUP BY month",
        &[&uid, &cur, &uid, &cur],
    )
    .iter()
    .map(|r| r.str("month").to_string())
    .collect();
    if user.f64("monthly_fee") > 0.0
        && let Some(ca) = user.opt_f64("created_at") {
            let mut m = month_of(Some(ca));
            while m < cur {
                months.insert(m.clone());
                m = next_month(&m);
            }
        }
    let paid: std::collections::HashSet<String> = db::q("SELECT month FROM payments WHERE user_id=?", &[&uid])
        .iter()
        .map(|r| r.str("month").to_string())
        .collect();
    months.into_iter().filter(|x| !paid.contains(x)).collect()
}

/// Freigabe-Zustand → (erlaubt, Meldung), Deutsch (Standard, wie core.access_state).
pub fn access_state(user: &Row) -> (bool, String) { access_state_lang(user, false) }
/// Freigabe-Zustand sprachabhängig: EN-Modus zeigt englische Status-Texte statt deutscher.
pub fn access_state_lang(user: &Row, en: bool) -> (bool, String) {
    if !user.bool("active") {
        return (false, if en { "Account blocked or not yet activated".into() } else { "Account gesperrt oder noch nicht freigeschaltet".into() });
    }
    if !pays(user) {
        return (true, if en { "unlimited access".into() } else { "unbegrenzt freigeschaltet".into() });
    }
    if billing_mode() == "internal" {
        return (true, if en { "Billed via cost center".into() } else { "Abrechnung über Kostenstelle".into() });
    }
    let grace = db::get_setting("grace_days").parse::<i64>().unwrap_or(0);
    if billing_mode() == "postpaid" {
        let om = open_months(user);
        if om.is_empty() {
            return (true, if en { "all paid — billing at month end".into() } else { "alles bezahlt – Abrechnung am Monatsende".into() });
        }
        let prev = prev_month(&month_of(None));
        let day = now_local().day() as i64;
        if om.len() == 1 && om[0] == prev && day <= grace {
            let mn = mname_lang(&prev, en);
            return (true, if en { format!("Invoice {mn} open — payable until day {grace}.") } else { format!("Rechnung {mn} offen – zahlbar bis zum {grace}.") });
        }
        let mn = mname_lang(&om[0], en);
        return (false, if en { format!("Invoice {mn} not yet paid") } else { format!("Rechnung {mn} noch nicht bezahlt") });
    }
    let uid = user.i64("id");
    let m = month_of(None);
    if is_paid(uid, &m) {
        return (true, if en { format!("{m} paid") } else { format!("{m} bezahlt") });
    }
    if grace > 0 && now_local().day() as i64 <= grace && is_paid(uid, &prev_month(&m)) {
        return (true, if en { format!("Grace until day {grace} – {m} still open") } else { format!("Kulanz bis zum {grace}. – {m} noch offen") });
    }
    (false, if en { format!("{m} not yet approved") } else { format!("{m} noch nicht freigegeben") })
}

/// Verbrauchs-Zeile eines Nutzers für einen Monat (pt, ct, cr, cw, ci, ccr, ccw, co, cost, n → Python-Feldnamen).
pub fn month_usage(user_id: i64, month: Option<&str>) -> Row {
    let m = month.map(str::to_string).unwrap_or_else(|| month_of(None));
    let r = db::q1(
        "SELECT COALESCE(SUM(prompt_tokens),0) pt, COALESCE(SUM(completion_tokens),0) ct, \
         COALESCE(SUM(cached_tokens),0) cr, COALESCE(SUM(cache_write_tokens),0) cw, \
         COALESCE(SUM(cost_input),0) ci, COALESCE(SUM(cost_cache_read),0) ccr, COALESCE(SUM(cost_cache_write),0) ccw, \
         COALESCE(SUM(cost_output),0) co, COALESCE(SUM(cost),0) cost, COUNT(*) n \
         FROM usage WHERE user_id=? AND month=? AND (status<400 OR completion_tokens>0 OR cost>0)",
        &[&user_id, &m],
    )
    .unwrap_or_default();
    let (pt, ct, cr, cw) = (r.i64("pt"), r.i64("ct"), r.i64("cr"), r.i64("cw"));
    let mut o = Row::new();
    o.insert("prompt".into(), Value::from(pt));
    o.insert("completion".into(), Value::from(ct));
    o.insert("tokens".into(), Value::from(pt + ct));
    o.insert("cost".into(), Value::from(r.f64("cost")));
    o.insert("requests".into(), Value::from(r.i64("n")));
    o.insert("cache_read".into(), Value::from(cr));
    o.insert("cache_write".into(), Value::from(cw));
    o.insert("input_plain".into(), Value::from((pt - cr - cw).max(0)));
    o.insert("cache_hit".into(), if pt != 0 { Value::from(cr as f64 / pt as f64) } else { Value::Null });
    o.insert("cost_input".into(), Value::from(r.f64("ci")));
    o.insert("cost_cache_read".into(), Value::from(r.f64("ccr")));
    o.insert("cost_cache_write".into(), Value::from(r.f64("ccw")));
    o.insert("cost_output".into(), Value::from(r.f64("co")));
    o
}

/// Monatslimit-Prüfung (Token / Kosten) → (ok, Grund).
pub fn limit_state(user: &Row) -> (bool, String) {
    if user.str("role") == "admin" {
        return (true, String::new());
    }
    let u = month_usage(user.i64("id"), None);
    let tl = user.opt_i64("monthly_token_limit").unwrap_or(0);
    if tl != 0 && u.i64("tokens") >= tl {
        return (false, "Monatliches Token-Limit erreicht".into());
    }
    let cl = user.opt_f64("monthly_cost_limit").unwrap_or(0.0);
    if cl != 0.0 && u.f64("cost") >= cl {
        return (false, "Monatliches Kosten-Limit erreicht".into());
    }
    (true, String::new())
}

/// Ändert sich, sobald sich an Verbrauch/Abrechnung des Nutzers etwas tut (Cache-Schlüssel für die Oberfläche).
pub fn live_rev(uid: i64) -> String {
    let u = db::q1("SELECT COALESCE(MAX(id),0) i, COUNT(*) n FROM usage WHERE user_id=?", &[&uid]).unwrap_or_default();
    let p = db::q1("SELECT COUNT(*) n, COALESCE(MAX(id),0) i FROM payments WHERE user_id=?", &[&uid]).unwrap_or_default();
    let k = db::q1(
        "SELECT COUNT(*) n, COALESCE(MAX(last_used_at),0) t FROM api_keys WHERE user_id=?",
        &[&uid],
    )
    .unwrap_or_default();
    let b = db::q1(
        "SELECT COUNT(*) n, COALESCE(SUM(cost),0) c, COALESCE(MAX(COALESCE(ended_at, in_progress_at, created_at)),0) t, \
         (SELECT COUNT(*) FROM batch_items i JOIN batches x ON x.id=i.batch_id WHERE x.user_id=? AND i.status!='pending') d \
         FROM batches WHERE user_id=?",
        &[&uid, &uid],
    )
    .unwrap_or_default();
    format!(
        "{}.{}.{}.{}.{}.{}.{}.{}.{}.{}.{}.{}",
        b.i64("n"),
        b.i64("d"),
        round6(b.f64("c")),
        b.f64("t") as i64,
        u.i64("i"),
        u.i64("n"),
        p.i64("n"),
        p.i64("i"),
        k.i64("n"),
        k.f64("t") as i64,
        db::get_setting("vat_pct"),
        db::get_setting("vat_from"),
    )
}

fn round6(x: f64) -> String {
    format!("{:.6}", x).trim_end_matches('0').trim_end_matches('.').to_string()
}

pub use key::{key_period_start, key_state, key_usage, KEY_RESETS};
pub use limits::{max_parallel, release, reserve, reserve_candidates, wait_slot, SLOT_WAIT_S};

/// Alle In-Memory-Caches des Routings leeren (Python-Tests: `_stats_cache, _crate, _probe, _curves, _ulast, _sticky`).
pub fn reset_caches() {
    adaptive::clear_all();
    stats::clear_all();
    routing::clear_probe();
    conv::clear_all();
}

/// SQL (Tabellen-Alias `x` = usage): Anbieter, der dieselbe Anfrage (gen_id) nach einem Fehlversuch erfolgreich beantwortet
/// hat – NULL, wenn es keinen gab. Fehlversuche mit Rettung sind für den Client kein Fehler (Fallback hat gegriffen).
pub const RESCUED_BY_SQL: &str = "(SELECT y.provider FROM usage y WHERE y.gen_id=x.gen_id AND y.id<>x.id AND y.status<400 LIMIT 1)";
