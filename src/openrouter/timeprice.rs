//! OpenRouter-Zeitpreise (Python `time_pricing`, `DAYN`, `TP_COMPS`): z. B. Alibaba nachts −50 %, DeepSeek Wochenende.
//! Basis = höchster Preis je Komponente (nie zu billig), Rabattfenster = Overrides darunter.

use std::cmp::Ordering;

use serde_json::{json, Value};

use super::dec::Dec;
use super::values::dec_of;
use crate::core::timepricing::parse_time_pricing;

pub const DAYN: &[&str] = &["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
/// Komponenten in Python-Reihenfolge: prompt, completion, input_cache_read.
pub const TP_COMPS: [&str; 3] = ["prompt", "completion", "input_cache_read"];

/// Basispreise $/Token je Komponente (None = leeres Dict in Python, `Some` = Overrides vorhanden).
pub type Base = Option<[Option<Dec>; 3]>;

/// Python-Wahrheitswert eines JSON-Felds.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `int(x or 0)` für utc_start/utc_end.
fn int_or0(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().map(|f| f as i64).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<f64>().map(|f| f as i64).unwrap_or(0),
        _ => 0,
    }
}

/// Python `_dec` für JSON-Werte (null/leer/ungültig → None).
pub fn dec(v: Option<&Value>) -> Option<Dec> {
    match v {
        Some(Value::String(s)) if s.is_empty() => None,
        _ => dec_of(v),
    }
}

/// (unser Zeittarif, Basispreise). Nicht darstellbar → (None, Basis); ohne Zeit-Overrides → (None, None).
pub fn time_pricing(pr: &Value) -> (Option<Value>, Base) {
    let ovs: Vec<&Value> = pr
        .get("overrides")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|o| {
                    o.is_object()
                        && !truthy(o.get("min_prompt_tokens"))
                        && (o.get("utc_start").is_some() || o.get("utc_end").is_some() || o.get("utc_days").is_some())
                })
                .collect()
        })
        .unwrap_or_default();
    if ovs.is_empty() {
        return (None, None);
    }
    let mut base: [Option<Dec>; 3] = [None; 3];
    for (i, c) in TP_COMPS.iter().enumerate() {
        let vals = std::iter::once(dec(pr.get(*c))).chain(ovs.iter().map(|o| dec(o.get(*c)))).flatten();
        base[i] = vals.fold(None, |m: Option<Dec>, v| match m {
            Some(x) if x.cmp_val(&v) != Ordering::Less => Some(x),
            _ => Some(v),
        });
    }
    // Rabattfenster je Faktor (auf 4 Stellen aufgerundet); Einfügereihenfolge der Faktoren bleibt erhalten
    let mut wins: Vec<(Dec, Vec<Value>)> = Vec::new();
    for o in &ovs {
        let mut best: Option<(Dec, Dec)> = None; // größtes Verhältnis Override/Basis
        for (i, c) in TP_COMPS.iter().enumerate() {
            let (Some(b), Some(x)) = (base[i].filter(|b| !b.is_zero()), dec(o.get(*c))) else { continue };
            let better = match best {
                None => true,
                Some((n, d)) => Dec::ratio_cmp(x, b, n, d) == Some(Ordering::Greater),
            };
            if better {
                best = Some((x, b));
            }
        }
        let Some((n, d)) = best else { continue };
        if Dec::ratio_cmp(n, d, Dec::new(9999, 4), Dec::new(1, 0)) != Some(Ordering::Less) {
            continue; // kein echter Rabatt
        }
        let Some(fac) = Dec::ceil_quot(n, d, 4) else { continue };
        let mut days: Vec<i64> = match o.get("utc_days").filter(|v| truthy(Some(v))).and_then(Value::as_array) {
            Some(a) => a.iter().filter_map(Value::as_str).filter_map(|d| DAYN.iter().position(|x| *x == d)).map(|i| i as i64).collect(),
            None => (0..7).collect(),
        };
        days.sort_unstable();
        days.dedup();
        let (a, b) = (int_or0(o.get("utc_start")), int_or0(o.get("utc_end")));
        let (fr, to) = if a != b {
            (format!("{:02}:{:02}", a / 100, a % 100), format!("{:02}:{:02}", b / 100, b % 100))
        } else {
            ("00:00".to_string(), "24:00".to_string())
        };
        let w = json!({"days": days, "from": fr, "to": to});
        match wins.iter_mut().find(|(k, _)| k.cmp_val(&fac) == Ordering::Equal) {
            Some((_, ws)) => ws.push(w),
            None => wins.push((fac, vec![w])),
        }
    }
    let Some(fac) = wins.iter().map(|(k, _)| *k).fold(None, |m: Option<Dec>, v| match m {
        Some(x) if x.cmp_val(&v) != Ordering::Less => Some(x),
        _ => Some(v),
    }) else {
        return (None, Some(base));
    };
    let windows: Vec<Value> = wins.into_iter().flat_map(|(_, ws)| ws).collect();
    let tp = json!({"tz": "UTC", "factor": fac.to_f64(), "label": "Off-Peak", "windows": windows});
    let ok = parse_time_pricing(&tp).is_some();
    (ok.then_some(tp), Some(base))
}
