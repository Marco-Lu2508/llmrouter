//! Port von core.py: Zeittarife (Peak/Off-Peak) – parse_time_pricing, tp_windows_utc, price_factor.

use std::collections::HashSet;

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use serde_json::Value;

use crate::core::now_ts;
use crate::core::route::Route;
use crate::db::Row;

pub(crate) type Tz = chrono_tz::Tz;

/// Zeittarif (geparst). Entspricht dem Dict aus core.parse_time_pricing.
#[derive(Clone, Debug)]
pub struct TimePricing {
    pub tz: Tz,
    pub tzname: String,
    pub factor: f64,
    pub label: String,
    /// (Wochentage 0=Mo..6=So, from-Minute, to-Minute)
    pub windows: Vec<(Vec<u32>, i64, i64)>,
    pub holidays: HashSet<String>,
    pub holiday_mode: String,
}


pub(crate) fn ones() -> (f64, f64, f64, f64) {
    (1.0, 1.0, 1.0, 1.0)
}

/// Zeitpunkt in der Zeitzone `tz` (`ts` = None oder 0 → jetzt).
pub(crate) fn at(ts: Option<f64>, tz: Tz) -> DateTime<Tz> {
    let t = ts.filter(|t| *t != 0.0).unwrap_or_else(now_ts);
    DateTime::from_timestamp(t.floor() as i64, 0).unwrap_or_else(Utc::now).with_timezone(&tz)
}

/// Naive Zeit → Zeitpunkt in `tz` (Fold 0 wie Python).
pub(crate) fn localize(n: NaiveDateTime, tz: Tz) -> Option<i64> {
    tz.from_local_datetime(&n).earliest().map(|d| d.timestamp())
}

/// `_hm`: "HH:MM" → Minuten seit Mitternacht (0..=1440).
fn hm(v: &Value) -> Option<i64> {
    let s = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
    let (h, m) = s.split_once(':')?;
    let (h, m): (i64, i64) = (h.trim().parse().ok()?, m.trim().parse().ok()?);
    if !((0..=24).contains(&h) && (0..60).contains(&m)) || h * 60 + m > 1440 {
        return None;
    }
    Some(h * 60 + m)
}

fn is_date(s: &str) -> bool {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok() && s.len() == 10
}

/// JSON-Text oder Objekt → geparster Zeittarif. Fehler überall → None (wie Python-try/except).
pub fn parse_tp(raw: &Value) -> Option<TimePricing> {
    let tp: Value = match raw {
        Value::Null => return None,
        Value::String(s) if s.is_empty() => return None,
        Value::String(s) => serde_json::from_str(s).ok()?,
        other => other.clone(),
    };
    let obj = tp.as_object()?;
    let f = obj.get("factor").map(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or(1.0)).unwrap_or(1.0);
    let mut windows = Vec::new();
    if let Some(ws) = obj.get("windows").and_then(Value::as_array) {
        for w in ws {
            let days: Vec<u32> = match w.get("days") {
                None | Some(Value::Null) => (0..7).collect(),
                Some(Value::Array(a)) => a.iter().map(|x| x.as_i64().unwrap_or(-1)).map(|x| x as u32).collect(),
                _ => return None,
            };
            if days.is_empty() || days.iter().any(|x| *x > 6) {
                return None;
            }
            let fr = hm(w.get("from")?)?;
            let to = hm(w.get("to")?)?;
            if fr == to {
                return None;
            }
            let mut d = days;
            d.sort_unstable();
            d.dedup();
            windows.push((d, fr, to));
        }
    }
    let hol_v = obj.get("holidays").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut holidays = HashSet::new();
    for h in &hol_v {
        let s = h.as_str().map(str::to_string).unwrap_or_else(|| h.to_string());
        if !is_date(&s) {
            return None;
        }
        holidays.insert(s);
    }
    if hol_v.len() > 400 {
        return None;
    }
    let mode = obj.get("holiday_mode").and_then(Value::as_str).unwrap_or("off").to_string();
    if mode != "off" && mode != "on" {
        return None;
    }
    let tzname = obj.get("tz").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("UTC").to_string();
    let tz: Tz = tzname.parse().ok()?;
    if windows.is_empty() || !(f > 0.0 && f <= 10.0) {
        return None;
    }
    let default_label = if f > 1.0 { "Peak" } else { "Off-Peak" };
    let label: String = obj
        .get("label")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_label)
        .chars()
        .take(20)
        .collect();
    Some(TimePricing { tz, tzname, factor: f, label, windows, holidays, holiday_mode: mode })
}

/// Oberflächen-Variante: Row wie das Python-Dict (tz als Name).
pub fn parse_time_pricing(raw: &Value) -> Option<Row> {
    let tp = parse_tp(raw)?;
    let mut m = Row::new();
    m.insert("tz".into(), Value::from(tp.tzname.clone()));
    m.insert("tzname".into(), Value::from(tp.tzname.clone()));
    m.insert("factor".into(), Value::from(tp.factor));
    m.insert("label".into(), Value::from(tp.label.clone()));
    m.insert(
        "windows".into(),
        Value::Array(
            tp.windows
                .iter()
                .map(|(d, a, b)| serde_json::json!({"days": d, "from": a, "to": b}))
                .collect(),
        ),
    );
    let mut hol: Vec<String> = tp.holidays.iter().cloned().collect();
    hol.sort();
    m.insert("holidays".into(), Value::from(hol.clone()));
    m.insert("holiday_mode".into(), Value::from(tp.holiday_mode.clone()));
    m.insert("holiday_count".into(), Value::from(hol.len() as i64));
    Some(m)
}

/// Fenster für die Browser-Anzeige (UTC-Unix-Zeit, nächste 7 Tage). Siehe core.tp_windows_utc.
pub fn tp_windows_utc(raw: &Value) -> Vec<Row> {
    let Some(tp) = parse_tp(raw) else { return vec![] };
    let now = now_ts();
    let today = at(None, tp.tz).date_naive();
    let mut out: Vec<(i64, i64)> = Vec::new();
    for i in -1..8i64 {
        let day = today + Duration::days(i);
        let ds = day.format("%Y-%m-%d").to_string();
        if tp.holidays.contains(&ds) && tp.holiday_mode == "off" {
            continue;
        }
        for (days, a, b) in &tp.windows {
            if !days.contains(&day.weekday().num_days_from_monday()) {
                continue;
            }
            let base = day.and_hms_opt(0, 0, 0).unwrap_or_default();
            let st = localize(base + Duration::minutes(*a), tp.tz);
            let en_min = if *b > *a { *b } else { *b + 1440 };
            let en = localize(base + Duration::minutes(en_min), tp.tz);
            if let (Some(st), Some(en)) = (st, en)
                && en as f64 > now {
                    out.push((st, en));
                }
        }
    }
    if tp.holiday_mode == "on" {
        let mut hs: Vec<&String> = tp.holidays.iter().collect();
        hs.sort();
        for h in hs {
            let Ok(d) = NaiveDate::parse_from_str(h, "%Y-%m-%d") else { continue };
            let base = d.and_hms_opt(0, 0, 0).unwrap_or_default();
            if let Some(st) = localize(base, tp.tz) {
                let st_f = st as f64;
                if now - 86400.0 < st_f && st_f < now + 8.0 * 86400.0
                    && let Some(en) = localize(base + Duration::days(1), tp.tz) {
                        out.push((st, en));
                    }
            }
        }
    }
    out.sort_by_key(|x| x.0);
    out.into_iter()
        .map(|(s, e)| {
            let mut m = Row::new();
            m.insert("start".into(), Value::from(s));
            m.insert("end".into(), Value::from(e));
            m
        })
        .collect()
}

/// (Faktor, Label) zum Zeitpunkt `ts`; (1.0, None) außerhalb der Fenster.
pub fn price_factor_r(route: &Route, ts: Option<f64>) -> (f64, Option<String>) {
    let Some(tp) = route.time_pricing.as_ref().and_then(|s| parse_tp(&Value::from(s.clone()))) else {
        return (1.0, None);
    };
    let d = at(ts, tp.tz);
    let today = d.format("%Y-%m-%d").to_string();
    let yday = (d - Duration::days(1)).format("%Y-%m-%d").to_string();
    if tp.holiday_mode == "on" && tp.holidays.contains(&today) {
        return (tp.factor, Some(format!("{} (Feiertag)", tp.label)));
    }
    let off = tp.holiday_mode == "off";
    let mins = d.hour() as i64 * 60 + d.minute() as i64;
    let wd = d.weekday().num_days_from_monday();
    for (days, a, b) in &tp.windows {
        if *a < *b {
            if days.contains(&wd) && *a <= mins && mins < *b && !(off && tp.holidays.contains(&today)) {
                return (tp.factor, Some(tp.label.clone()));
            }
        } else {
            // über Mitternacht: gehört zum Starttag (Feiertag des Starttags zählt)
            if days.contains(&wd) && mins >= *a && !(off && tp.holidays.contains(&today)) {
                return (tp.factor, Some(tp.label.clone()));
            }
            let pwd = (wd + 6) % 7;
            if days.contains(&pwd) && mins < *b && !(off && tp.holidays.contains(&yday)) {
                return (tp.factor, Some(tp.label.clone()));
            }
        }
    }
    (1.0, None)
}

/// Oberflächen-Variante für `price_factor(route, ts)` mit Row.
pub fn price_factor(route: &Row, ts: Option<f64>) -> (f64, Option<String>) {
    price_factor_r(&Route::from_row(route), ts)
}

