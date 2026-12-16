//! Port von app/tiers.py – Service-Tiers (Flex / Fast / Ultrafast) pro Provider und Modell, mit offiziellen Faktoren.
//!
//! Faktoren gelten auf den Standardpreis (in/out/cache_read/cache_write). Abgerechnet wird immer nach dem Tier, das der
//! Provider in der ANTWORT meldet; ohne Meldung nach dem angefragten Tier (nie günstiger als möglich).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::core::route::Route;
use crate::db::Row;

pub const TIERS: &[&str] = &["standard", "flex", "fast", "ultrafast"];
pub const LABEL: &[(&str, &str)] = &[("standard", "Standard"), ("flex", "Flex"), ("fast", "Fast"), ("ultrafast", "Ultrafast")];

/// Client-Wunsch (OpenAI- und Google-Schreibweisen) → interner Name.
const ALIASES: &[(&str, &str)] = &[
    ("default", "standard"),
    ("standard", "standard"),
    ("auto", "standard"),
    ("standard_only", "standard"),
    ("flex", "flex"),
    ("priority", "fast"),
    ("fast", "fast"),
    ("ultrafast", "ultrafast"),
];

/// Faktoren (in, out, cache_read, cache_write) auf den Standardpreis.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Factors {
    pub in_: f64,
    pub out: f64,
    pub cache_read: f64,
    pub cache_write: f64,
}

/// Tabelleneintrag: aktueller Faktor; optional angekündigte Änderung (`until` ISO-8601, danach `next`).
#[derive(Clone, Copy)]
struct Entry {
    cur: Factors,
    until: Option<&'static str>,
    next: Option<Factors>,
}

const fn u(x: f64) -> Factors {
    Factors { in_: x, out: x, cache_read: x, cache_write: x }
}
const fn fc(i: f64, o: f64, cr: f64, cw: f64) -> Factors {
    Factors { in_: i, out: o, cache_read: cr, cache_write: cw }
}
const fn e(x: f64) -> Entry {
    Entry { cur: u(x), until: None, next: None }
}
const fn ef(f: Factors) -> Entry {
    Entry { cur: f, until: None, next: None }
}

const FLEX: f64 = 0.5;

/// OpenAI: Modell → (Tier → Eintrag). Quelle: developers.openai.com/api/docs/pricing (Stand 20.11.2026).
const OPENAI: &[(&str, &[(&str, Entry)])] = &[
    ("gpt-4.1", &[("fast", e(1.75))]),
    ("gpt-4.1-mini", &[("fast", e(1.75))]),
    ("gpt-4o", &[("fast", e(1.7))]),
    ("gpt-4o-mini", &[("fast", e(1.6667))]),
    ("gpt-5", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-5-mini", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    ("gpt-5-nano", &[("flex", e(FLEX))]),
    ("gpt-5.1", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-5.2", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-5.4", &[("flex", ef(fc(0.5, 0.5, 0.52, 0.5))), ("fast", e(2.0))]),
    ("gpt-5.4-mini", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-5.4-nano", &[("flex", e(FLEX))]),
    ("gpt-5.4-pro", &[("flex", e(FLEX))]),
    ("gpt-5.5", &[("flex", e(FLEX)), ("fast", e(2.5))]),
    ("gpt-5.5-pro", &[("flex", e(FLEX))]),
    ("gpt-5.6-luna", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-5.6-sol", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-5.6-terra", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-6-astra", &[("flex", e(FLEX)), ("fast", e(2.0)), ("ultrafast", e(6.0))]),
    ("gpt-6-luna", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-6-sol", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    ("gpt-6.1-sol", &[("flex", e(FLEX)), ("fast", e(2.0)), ("ultrafast", e(6.0))]),
    ("gpt-6.1-terra", &[("flex", e(FLEX)), ("fast", e(2.0))]),
    (
        "gpt-6.2-astra",
        &[
            ("fast", e(2.0)),
            ("ultrafast", Entry { cur: u(3.0), until: Some("2027-03-01T08:00:00+00:00"), next: Some(u(6.0)) }),
        ],
    ),
    // GPT-6.3 Astra (11.12.2026): Fast = 2× Standard, kein Flex, kein Ultrafast (Modellseite + Preisliste)
    ("gpt-6.3-astra", &[("fast", e(2.0))]),
    (
        "gpt-6.2-sol",
        &[
            ("fast", e(2.0)),
            ("ultrafast", Entry { cur: u(3.0), until: Some("2027-03-01T08:00:00+00:00"), next: Some(u(6.0)) }),
        ],
    ),
    ("o3", &[("flex", e(FLEX)), ("fast", e(1.75))]),
    ("gpt-5.3-codex", &[("fast", e(2.0))]),
];
/// Alias-Schreibweisen → kanonischer Modellname.
const OPENAI_ALIAS: &[(&str, &str)] = &[("gpt-4o-2024-11-20", "gpt-4o")];

/// Google Gemini: Modell → (Tier → Eintrag).
const GOOGLE: &[(&str, &[(&str, Entry)])] = &[
    ("gemini-4-carbon", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    ("gemini-4-argon", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    ("gemini-4-neon", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    ("gemini-4-hydrogen", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    ("gemini-3.8-flash", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    ("gemini-3.6-flash", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    (
        "gemini-3.5-flash-lite",
        &[("flex", ef(fc(0.5, 0.5, 0.6667, 0.5))), ("fast", ef(fc(1.8, 1.8, 1.6667, 1.8)))],
    ),
    ("gemini-3.1-flash-lite", &[("flex", e(FLEX)), ("fast", e(1.8))]),
    ("gemini-3.1-pro-preview", &[("flex", ef(fc(0.5, 0.5, 1.0, 0.5))), ("fast", e(1.8))]),
    ("gemini-3-flash-preview", &[("flex", ef(fc(0.5, 0.5, 1.0, 0.5))), ("fast", e(1.8))]),
];

/// Anthropic Fast: feste $/1M (Input, Output); Cache-Preise = gleiche Multiplikatoren wie Input.
const ANTHROPIC_FAST: &[(&str, (f64, f64))] = &[
    ("claude-fable-5-2", (16.0, 80.0)),
    ("claude-mythos-5-2", (16.0, 80.0)),
    ("claude-opus-5-5", (8.0, 40.0)),
];

/// Nur Werte ≠ 0 gelten als Preis (wie Python `x and …`).
fn nz(v: Option<f64>) -> Option<f64> {
    v.filter(|x| *x != 0.0)
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

/// Aktiver Eintrag: ab `until` (Unix-Sekunden, `ts` oder jetzt) den `next`-Faktor, sonst den aktuellen.
fn active(entry: Option<Entry>, ts: Option<f64>) -> Option<Factors> {
    let en = entry?;
    if let (Some(until), Some(next)) = (en.until, en.next) {
        let t = DateTime::parse_from_rfc3339(until).ok()?.with_timezone(&Utc).timestamp() as f64;
        let now = ts.unwrap_or_else(|| Utc::now().timestamp() as f64);
        if now >= t {
            return Some(next);
        }
    }
    Some(en.cur)
}

fn lookup(table: &[(&str, &[(&str, Entry)])], model: &str, tier: &str) -> Option<Entry> {
    table.iter().find(|(m, _)| *m == model)?.1.iter().find(|(t, _)| *t == tier).map(|(_, en)| *en)
}

/// OpenRouter: tier_rates = {flex|fast|ultrafast: {tag, in, out, cache_read, cache_write} ($/1M inkl. Gebühr)}
/// bzw. {"_only": tier} für Varianten ohne Standard-Endpoint. Faktor = Tier-Preis / Standard-Preis der Route.
fn or_factors(route: &Route, tier: &str) -> Option<Factors> {
    let rates = route.tier_rates_json().unwrap_or(Value::Null);
    let only = rates.get("_only").and_then(Value::as_str);
    if tier == "standard" {
        return if only.is_some() { None } else { Some(u(1.0)) };
    }
    if let Some(o) = only {
        return if tier == o { Some(u(1.0)) } else { None };
    }
    let entry = rates.get(tier)?;
    // Tier-Preis / Standard-Preis; fehlt ein Wert oder ist der Standardpreis 0 → Fallback (Python-Semantik)
    let fx = |k: &str, base: Option<f64>, fallback: Option<f64>| -> Option<f64> {
        match (entry.get(k).and_then(num), nz(base)) {
            (Some(v), Some(b)) => Some(v / b),
            _ => fallback,
        }
    };
    let fin = fx("in", Some(route.price_in), None)?;
    let fout = fx("out", Some(route.price_out), None)?;
    let cr = fx("cache_read", route.price_cache_read, Some(fin))?;
    let cw = fx("cache_write", route.price_cache_write, Some(fin))?;
    Some(fc(fin, fout, cr, cw))
}

/// Faktoren für Route und Tier zum Zeitpunkt `ts` (Unix-Sekunden), oder None wenn die Route das Tier nicht kann.
pub fn factors(route: &Route, tier: &str, ts: Option<f64>) -> Option<Factors> {
    if route.ptype == "openrouter" {
        return or_factors(route, tier);
    }
    if tier == "standard" {
        return Some(u(1.0));
    }
    let up = route.upstream_model.to_lowercase();
    let base = route.base_url.as_str();
    if base.contains("api.openai.com") {
        let key = OPENAI_ALIAS.iter().find(|(a, _)| *a == up).map(|(_, c)| *c).unwrap_or(up.as_str());
        return active(lookup(OPENAI, key, tier), ts);
    }
    if base.contains("generativelanguage.googleapis.com") {
        return active(lookup(GOOGLE, &up, tier), ts);
    }
    if base.contains("deepinfra.com") {
        // Modellspezifische Raten stehen in tier_rates (Python: (_rv(route, "tier_rates") or {}).get(tier))
        let rate = route.tier_rates_json().as_ref().and_then(|v| v.get(tier)).and_then(num)?;
        return if rate != 0.0 { Some(u(rate)) } else { None };
    }
    if route.ptype == "anthropic" && base.contains("api.anthropic.com") && tier == "fast" {
        let (fi, fo) = ANTHROPIC_FAST.iter().find(|(m, _)| *m == up).map(|(_, p)| *p)?;
        let pin = nz(Some(route.price_in))?;
        let pout = nz(Some(route.price_out))?;
        return Some(fc(fi / pin, fo / pout, fi / pin, fi / pin));
    }
    None
}

/// Verfügbare Tiers der Route (Reihenfolge wie TIERS).
pub fn available(route: &Row, ts: Option<f64>) -> Vec<String> {
    let r = Route::from_row(route);
    TIERS.iter().filter(|t| factors(&r, t, ts).is_some()).map(|t| t.to_string()).collect()
}

fn alias(s: &str) -> Option<&'static str> {
    ALIASES.iter().find(|(a, _)| *a == s).map(|(_, c)| *c)
}

/// Client-Wunsch → interner Tier-Name; None = keiner angegeben; unbekannt → "invalid".
pub fn parse(body: &Value, in_fmt: &str) -> Option<String> {
    let mut v = body.get("service_tier").filter(|x| !x.is_null()).cloned();
    if v.is_none() && in_fmt == "anthropic" && body.get("speed").and_then(Value::as_str) == Some("fast") {
        v = Some(Value::from("fast"));
    }
    let v = v?;
    let s = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()).to_lowercase();
    Some(alias(&s).unwrap_or("invalid").to_string())
}

/// Upstream-Payload um das Tier-Feld ergänzen (nur wenn ≠ Standard).
pub fn apply(p: &mut serde_json::Map<String, Value>, route: &Route, tier: Option<&str>) {
    let tier = match tier {
        Some(t) if t != "standard" && !t.is_empty() => t,
        _ => return,
    };
    if route.ptype == "openrouter" {
        // Tier = eigener Endpoint bei OpenRouter → genau den festnageln
        let tag = route
            .tier_rates_json()
            .as_ref()
            .and_then(|v| v.get(tier))
            .and_then(|e| e.get("tag"))
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(tag) = tag {
            p.insert("provider".into(), serde_json::json!({"order": [tag], "allow_fallbacks": false}));
        }
        p.remove("service_tier");
        return;
    }
    if route.ptype == "anthropic" {
        p.insert("speed".into(), Value::from("fast"));
    } else if route.base_url.contains("generativelanguage.googleapis.com") || route.base_url.contains("deepinfra.com") {
        let v = if tier == "fast" { "priority" } else { tier };
        p.insert("service_tier".into(), Value::from(v));
    } else {
        p.insert("service_tier".into(), Value::from(tier));
    }
}

/// Was der Provider meldet → interner Name. Ohne Meldung gilt das angefragte Tier (nie billiger rechnen).
pub fn served(resp_tier: Option<&str>, requested: Option<&str>) -> String {
    let fallback = requested.unwrap_or("standard").to_string();
    match resp_tier {
        None => fallback,
        Some(t) => alias(&t.to_lowercase()).map(str::to_string).unwrap_or(fallback),
    }
}

/// Erlaubte Tiers: Standard immer, Flex Standard-mäßig, Fast/Ultrafast nur wenn freigeschaltet (Nutzer-Setting).
/// `user` = None → Standard + Flex. Admin → alle.
pub fn allowed_for(user: Option<&Row>) -> BTreeSet<String> {
    let raw = user.and_then(|u| u.get("allowed_tiers")).and_then(Value::as_str).filter(|s| !s.is_empty());
    let mut s: BTreeSet<String> = match raw.and_then(|r| serde_json::from_str::<Value>(r).ok()) {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        _ => ["standard", "flex"].iter().map(|x| x.to_string()).collect(),
    };
    if user.is_some_and(|u| u.get("role").and_then(Value::as_str) == Some("admin")) {
        s = TIERS.iter().map(|t| t.to_string()).collect();
    }
    s.insert("standard".into());
    s.into_iter().filter(|t| TIERS.contains(&t.as_str())).collect()
}
