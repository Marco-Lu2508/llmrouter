//! Rankings und Marktanteile (Python: leaderboard, weekly_stack, market_share, top_apps, tool_usage).
use std::collections::{HashMap, HashSet};

use chrono::{Datelike, Duration};
use serde_json::{Value, json};

use super::{PALETTE, author_color, author_of, midnight_ts, name_or, palette, range_days};
use crate::core::routing::PUBLIC_USAGE;
use crate::core::{now_local, now_ts};
use crate::db::{self, Row, RowExt};

/// Modell-Zeilen nach Slug (Python `{m["slug"]: m for m in db.q("SELECT * FROM models")}`).
pub(crate) fn models_by_slug() -> HashMap<String, Row> {
    db::q("SELECT * FROM models", &[]).into_iter().map(|m| (m.str("slug").to_string(), m)).collect()
}

/// Slug → Name (Python `{m["slug"]: m["name"]}`); NULL-Name → None.
pub(crate) fn model_names() -> HashMap<String, Option<String>> {
    db::q("SELECT slug, name FROM models", &[])
        .into_iter()
        .map(|m| (m.str("slug").to_string(), m.opt_str("name").map(String::from)))
        .collect()
}

/// `None`/leer → "?" (Python `x or "?"`).
fn or_q(s: Option<&str>) -> String {
    match s {
        Some(x) if !x.is_empty() => x.to_string(),
        _ => "?".to_string(),
    }
}

/// Geordnete Summen je Schlüssel: Einfügereihenfolge bleibt für Gleichstand erhalten (wie Python-dict).
#[derive(Default)]
pub(crate) struct Acc {
    keys: Vec<String>,
    vals: Vec<i64>,
    idx: HashMap<String, usize>,
}

impl Acc {
    pub fn add(&mut self, k: &str, v: i64) {
        match self.idx.get(k) {
            Some(&i) => self.vals[i] += v,
            None => {
                self.idx.insert(k.to_string(), self.keys.len());
                self.keys.push(k.to_string());
                self.vals.push(v);
            }
        }
    }

    /// (Schlüssel, Summe) absteigend nach Summe, stabil.
    pub fn sorted_desc(&self) -> Vec<(String, i64)> {
        let mut v: Vec<(String, i64)> = self.keys.iter().cloned().zip(self.vals.iter().copied()).collect();
        v.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
        v
    }
}

/// Farbe einer Serie: Autorenfarbe (nur bei by=author), sonst Palette; Dubletten → nächste freie Palettenfarbe.
fn colour(by: &str, i: usize, n: &str, used: &mut HashSet<String>) -> String {
    let base = (if by == "author" { author_color(n) } else { None })
        .map(str::to_string)
        .unwrap_or_else(|| palette(i).to_string());
    let c = if used.contains(&base) {
        PALETTE.iter().find(|p| !used.contains(**p)).map(|p| p.to_string()).unwrap_or(base)
    } else {
        base
    };
    used.insert(c.clone());
    c
}

/// Rangliste nach Tokens (ohne `manual`-Modell, ohne private Provider). Änderung gegen die Vorperiode.
pub fn leaderboard(range: &str, limit: usize) -> Vec<Value> {
    let days = range_days(range);
    let d = days as f64;
    let now = now_ts();
    let cur = db::q(
        &format!("SELECT model, SUM(prompt_tokens+completion_tokens) t, COUNT(*) n FROM usage WHERE ts>=? AND status<400{PUBLIC_USAGE} AND model!='manual' GROUP BY model"),
        &[&(now - d * 86400.0)],
    );
    let prev: HashMap<String, Option<i64>> = if days < 3650 {
        db::q(
            &format!("SELECT model, SUM(prompt_tokens+completion_tokens) t FROM usage WHERE ts>=? AND ts<? AND status<400{PUBLIC_USAGE} AND model!='manual' GROUP BY model"),
            &[&(now - 2.0 * d * 86400.0), &(now - d * 86400.0)],
        )
        .into_iter()
        .map(|r| (r.str("model").to_string(), r.opt_i64("t")))
        .collect()
    } else {
        HashMap::new()
    };
    let meta = models_by_slug();
    let mut rows = cur;
    rows.sort_by_key(|r| std::cmp::Reverse(r.i64("t")));
    rows.iter()
        .take(limit)
        .map(|r| {
            let slug = r.str("model").to_string();
            let t = r.i64("t");
            let m = meta.get(&slug);
            let p = prev.get(&slug).copied().flatten();
            let change = if days >= 3650 {
                Value::Null
            } else {
                match p {
                    Some(p) if p != 0 => json!((t - p) as f64 / p as f64),
                    _ => json!("new"),
                }
            };
            let name = name_or(m.and_then(|x| x.opt_str("name")), &slug);
            let author = m
                .and_then(|x| x.opt_str("author"))
                .filter(|a| !a.is_empty())
                .map(String::from)
                .unwrap_or_else(|| author_of(&slug));
            json!({"slug": slug, "name": name, "author": author, "tokens": t, "requests": r.i64("n"), "change": change})
        })
        .collect()
}

/// Gestapelte Token-Balken pro Woche (Top-N + „Andere“) – wie das große Rankings-Chart.
/// `by`: model | author | provider | app. Leere Wochen vorne werden abgeschnitten, mindestens 4 bleiben.
pub fn weekly_stack(weeks: usize, by: &str, top: usize) -> Value {
    let now = now_local();
    let back = now.weekday().num_days_from_monday() as i64 + 7 * (weeks as i64 - 1);
    let start = now.date_naive() - Duration::days(back);
    // direkt typisiert scannen (27 k Zeilen → keine Row-Map je Zeile)
    struct U {
        ts: f64,
        model: Option<String>,
        provider: Option<String>,
        app: Option<String>,
        t: i64,
    }
    let rows: Vec<U> = db::scan(
        &format!("SELECT ts, model, provider, app_name, prompt_tokens+completion_tokens t FROM usage WHERE ts>=? AND status<400{PUBLIC_USAGE} AND model!='manual'"),
        &[&midnight_ts(start)],
        |r| Ok(U { ts: r.get(0)?, model: r.get(1)?, provider: r.get(2)?, app: r.get(3)?, t: r.get(4)? }),
    );
    let key_of = |r: &U| -> String {
        match by {
            "author" => author_of(&or_q(r.model.as_deref())),
            "provider" => or_q(r.provider.as_deref()),
            "app" => name_or(r.app.as_deref(), "Unbekannt"),
            _ => or_q(r.model.as_deref()),
        }
    };
    let mut tot = Acc::default();
    for r in &rows {
        tot.add(&key_of(r), r.t);
    }
    let names: Vec<String> = tot.sorted_desc().into_iter().take(top).map(|(k, _)| k).collect();
    let mut series: HashMap<String, Vec<i64>> = names.iter().map(|n| (n.clone(), vec![0; weeks])).collect();
    let mut other = vec![0i64; weeks];
    let buckets: Vec<(f64, f64)> = (0..weeks)
        .map(|w| {
            let s = start + Duration::days(7 * w as i64);
            (midnight_ts(s), midnight_ts(s + Duration::days(7)))
        })
        .collect();
    for r in &rows {
        let ts = r.ts;
        let Some(i) = buckets.iter().position(|(a, b)| *a <= ts && ts < *b) else {
            continue;
        };
        let k = key_of(r);
        let t = r.t;
        match series.get_mut(&k) {
            Some(v) => v[i] += t,
            None => other[i] += t,
        }
    }
    let mut labels: Vec<String> = (0..weeks)
        .map(|w| {
            let s = start + Duration::days(7 * w as i64);
            let suffix = if w + 1 == weeks { " (lfd.)" } else { "" };
            format!("{}{suffix}", s.format("%d.%m."))
        })
        .collect();
    let meta = model_names();
    let mut used: HashSet<String> = HashSet::new();
    // (name, key, color, values)
    let mut ser: Vec<(Value, String, String, Vec<i64>)> = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let color = colour(by, i, n, &mut used);
        let name = if by == "model" {
            match meta.get(n) {
                Some(v) => v.clone().map(Value::from).unwrap_or(Value::Null),
                None => Value::from(n.clone()),
            }
        } else {
            Value::from(n.clone())
        };
        let values = series.remove(n).unwrap_or_default();
        ser.push((name, n.clone(), color, values));
    }
    if other.iter().any(|x| *x != 0) {
        ser.push((Value::from("Andere"), "other".into(), "#94a3b8".into(), other));
    }
    let first = (0..weeks).find(|&w| ser.iter().any(|x| x.3[w] != 0)).unwrap_or(weeks);
    let cut = first.min(weeks.saturating_sub(4));
    if cut > 0 {
        labels.drain(..cut);
        for x in ser.iter_mut() {
            x.3.drain(..cut);
        }
    }
    let series_json: Vec<Value> = ser
        .into_iter()
        .map(|(name, key, color, values)| json!({"name": name, "key": key, "color": color, "values": values}))
        .collect();
    json!({"labels": labels, "series": series_json})
}

/// Marktanteil je Autor (Tokens, Anteil, Farbe) über `days` Tage.
pub fn market_share(days: i64) -> Vec<Value> {
    let rows = db::q(
        &format!("SELECT model, SUM(prompt_tokens+completion_tokens) t FROM usage WHERE ts>=? AND status<400{PUBLIC_USAGE} AND model!='manual' GROUP BY model"),
        &[&(now_ts() - days as f64 * 86400.0)],
    );
    let mut agg = Acc::default();
    for r in &rows {
        agg.add(&author_of(&or_q(r.opt_str("model"))), r.i64("t"));
    }
    let sorted = agg.sorted_desc();
    let total: i64 = sorted.iter().map(|x| x.1).sum();
    let total = if total == 0 { 1 } else { total };
    sorted
        .iter()
        .enumerate()
        .map(|(i, (a, t))| {
            let color = author_color(a).map(str::to_string).unwrap_or_else(|| palette(i).to_string());
            json!({"author": a, "tokens": t, "share": *t as f64 / total as f64, "color": color})
        })
        .collect()
}

/// Apps nach Tokens; optional nur für ein Modell.
pub fn top_apps(days: i64, limit: i64, model: Option<&str>) -> Vec<Value> {
    let ts = now_ts() - days as f64 * 86400.0;
    let base = format!(
        "SELECT app_name, MAX(app_url) url, SUM(prompt_tokens+completion_tokens) t, COUNT(*) n FROM usage WHERE ts>=? AND status<400{PUBLIC_USAGE} AND app_name IS NOT NULL"
    );
    let rows = match model.filter(|m| !m.is_empty()) {
        Some(m) => db::q(&format!("{base} AND model=? GROUP BY app_name ORDER BY t DESC LIMIT ?"), &[&ts, &m, &limit]),
        None => db::q(&format!("{base} GROUP BY app_name ORDER BY t DESC LIMIT ?"), &[&ts, &limit]),
    };
    rows.into_iter().map(Value::Object).collect()
}

/// Modelle mit Tool-Aufrufen, absteigend nach Anzahl.
pub fn tool_usage(days: i64, limit: i64) -> Vec<Value> {
    let rows = db::q(
        &format!("SELECT model, SUM(tool_calls) tc, COUNT(*) n FROM usage WHERE ts>=? AND status<400{PUBLIC_USAGE} GROUP BY model HAVING tc>0 ORDER BY tc DESC LIMIT ?"),
        &[&(now_ts() - days as f64 * 86400.0), &limit],
    );
    let meta = model_names();
    rows.iter()
        .map(|r| {
            let slug = r.str("model").to_string();
            let name = match meta.get(&slug) {
                Some(v) => v.clone().map(Value::from).unwrap_or(Value::Null),
                None => Value::from(slug.clone()),
            };
            json!({"slug": slug, "name": name, "author": author_of(&slug), "tool_calls": r.i64("tc"), "requests": r.i64("n")})
        })
        .collect()
}
