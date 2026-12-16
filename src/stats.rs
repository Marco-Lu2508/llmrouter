//! Port von app/stats.py: Auswertungen wie bei OpenRouter – Rankings, Modell-Performance/Uptime/Aktivität,
//! Marktanteile, effektive Preise, Credits. Alles aus echten Requests in `usage`, nichts geschätzt.
//!
//! Gemeinsame Helfer stehen hier; die Funktionen selbst liegen in `stats/rank.rs`, `stats/model.rs`, `stats/usage.rs`.

pub mod model;
pub mod rank;
pub mod usage;

pub use model::*;
pub use rank::*;
pub use usage::*;

use std::cmp::Ordering;

use chrono::{DateTime, NaiveDate, NaiveTime, TimeZone};
use chrono_tz::Tz;
use serde_json::Value;

/// Farbpalette für Serien (Python `PALETTE`).
pub const PALETTE: [&str; 11] = [
    "#0b7a84", "#e0a100", "#5b5bd6", "#d9485f", "#4f9a3a", "#2f86c9", "#c46a2b", "#9a57c4", "#1e9e8f", "#b8457f", "#6b7a8f",
];

/// Feste Autorenfarben (Python `AUTHOR_COLORS`).
pub fn author_color(a: &str) -> Option<&'static str> {
    Some(match a {
        "openai" => "#10a37f",
        "anthropic" => "#d4a27f",
        "google" => "#4285f4",
        "deepseek" => "#4d6bfe",
        "meta-llama" => "#0866ff",
        "mistralai" => "#fa520f",
        "qwen" => "#615ced",
        "x-ai" => "#111111",
        "moonshotai" => "#16191e",
        "z-ai" => "#3859ff",
        "minimax" => "#e2167e",
        "cohere" => "#39594d",
        "amazon" => "#ff9900",
        "microsoft" => "#00a4ef",
        "perplexity" => "#20808d",
        "xiaomi" => "#ff6900",
        "nvidia" => "#76b900",
        "tencent" => "#2d7cff",
        "bytedance" => "#325ab4",
        "stepfun" => "#111111",
        "liquid" => "#5b2cff",
        "ai21" => "#ec4899",
        "inception" => "#111111",
        "baidu" => "#2932e1",
        _ => return None,
    })
}

/// Palettenfarbe für Index i (zyklisch).
pub fn palette(i: usize) -> &'static str {
    PALETTE[i % PALETTE.len()]
}

/// Perzentil mit linearer Interpolation (Python `_p`). Leer → None.
pub fn pct(xs: &[f64], q: f64) -> Option<f64> {
    if xs.is_empty() {
        return None;
    }
    let mut v = xs.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let k = (v.len() - 1) as f64 * q;
    let f = k.floor() as usize;
    let c = (f + 1).min(v.len() - 1);
    Some(v[f] + (v[c] - v[f]) * (k - f as f64))
}

/// `PCT.get(name, .5)`.
pub fn pct_q(name: &str) -> f64 {
    match name {
        "p50" => 0.5,
        "p75" => 0.75,
        "p90" => 0.9,
        "p95" => 0.95,
        "p99" => 0.99,
        _ => 0.5,
    }
}

/// Zeitraum-Tage für `leaderboard` (`RANGES`, Standard 7).
pub fn range_days(range: &str) -> i64 {
    match range {
        "today" => 1,
        "week" => 7,
        "month" => 30,
        "all" => 3650,
        _ => 7,
    }
}

/// Unix-Sekunden → lokale Zeit (App-Zeitzone).
pub fn local(ts: f64) -> Option<DateTime<Tz>> {
    DateTime::from_timestamp(ts.floor() as i64, 0).map(|d| d.with_timezone(&crate::config::tz()))
}

/// `datetime.fromtimestamp(ts, TZ).strftime(fmt)`.
pub fn fmt_local(ts: f64, fmt: &str) -> String {
    local(ts).map(|d| d.format(fmt).to_string()).unwrap_or_default()
}

/// Lokaler Mitternacht eines Datums als Unix-Sekunden.
pub fn midnight_ts(date: NaiveDate) -> f64 {
    let tz = crate::config::tz();
    tz.from_local_datetime(&date.and_time(NaiveTime::MIN))
        .earliest()
        .map(|d| d.timestamp() as f64)
        .unwrap_or(0.0)
}

/// Zahlenspalte wie Python `r[k] or 0`: NULL → 0, sonst Originalwert (Ganzzahl bleibt Ganzzahl).
pub fn num_or_zero(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Null) => Value::from(0),
        Some(x) => x.clone(),
    }
}

/// Modellname oder Fallback (Python `(m["name"] if m else None) or fallback`).
pub fn name_or(name: Option<&str>, fallback: &str) -> String {
    match name {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => fallback.to_string(),
    }
}

/// Autor = Teil vor dem ersten „/“ im Slug.
pub fn author_of(slug: &str) -> String {
    slug.split('/').next().unwrap_or("").to_string()
}
