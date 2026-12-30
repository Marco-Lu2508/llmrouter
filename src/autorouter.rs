//! Port von app/autorouter.py: Auto-Router wie `openrouter/auto` – wählt pro Request ein passendes Modell.
//!
//! Modelle: `router/auto`, `<slug>/auto` (z. B. `llmrouter/auto`), `openrouter/auto`, `auto`. Optional `plugins: [{"id": "auto-router",
//! "allowed_models": ["anthropic/*"]}]`. Vorgehen: Schwierigkeit aus dem Request schätzen → Stufe leicht/mittel/schwer →
//! unter den Modellen, die der Request braucht und der Nutzer darf, nach AA-Index und Kosten dieses Requests wählen.
//! Die zwei nächstbesten kommen als Fallback-Modelle dazu.

use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::bounded::Bounded;
use crate::core::models::permitted_filter;
use crate::core::prices::effective_prices_r;
use crate::core::route::Route;
use crate::core::routing::routes_for;
use crate::core::now_ts;
use crate::db::{self, Row, RowExt};
use crate::pyjson::dumps_opts;
use crate::transforms::{get, py_str, truthy};

/// Modell-IDs für den Auto-Router; dazu `<slug der Instanz>/auto` (siehe `is_auto_model`).
pub const AUTO: [&str; 3] = ["router/auto", "openrouter/auto", "auto"];
/// „schwer“: höchstens so weit hinter dem besten verfügbaren Modell.
const TOP_BAND: f64 = 8.0;
/// Modell-Kandidaten werden 120 s gecacht (pro Nutzer).
const CACHE_TTL: f64 = 120.0;

static HARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(beweis\w*|prove|proof|theorem|lemma|optimi[sz]\w*|algorithm\w*|architekt\w*|architecture|refactor\w*|debug\w*|race condition|deadlock|komplex\w*|complex\w*|schritt für schritt|step by step|analysier\w*|analy[sz]e|integral|ableitung|derivative|matri[xz]\w*|statisti\w*|wahrscheinlichkeit|probability|sicherheitsl\w*|vulnerab\w*|exploit|migration|concurren\w*|nebenläufig\w*|compiler|kernel)\b",
    )
    .expect("regex")
});
static CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)```|^\s*(def |class |function |import |#include|SELECT |fn |pub |const |let )|[;{}]\s*$").expect("regex")
});

/// Kandidat (Python-Dict aus `_candidates`). `cost` setzt `choose` für den aktuellen Request.
#[derive(Clone, Debug)]
pub struct Cand {
    pub slug: String,
    pub aa: f64,
    pub pin: f64,
    pub pout: f64,
    pub ctx: i64,
    pub img: bool,
    pub tools: bool,
    pub cost: f64,
}

/// Python `_cache` ((Nutzer-ID, Host) → (Zeitpunkt, Kandidaten)); `0` = ohne Nutzer.
/// Kandidat 2: Schlüssel ist der volle Host (keine Bytesumme) – keine Kollisionen zwischen Geo-Hosts.
/// Host und Geo-Wunsch kommen vom Client, deshalb gedeckelt.
static CACHE: LazyLock<Bounded<(i64, String), Vec<Cand>>> = LazyLock::new(|| Bounded::new(1024));

/// Wie Python `_cache.clear()`.
pub fn clear_cache() {
    CACHE.clear();
}

/// Python-Wahrheitswert eines Feldes (fehlend → falsch).
fn tr(body: &Value, key: &str) -> bool {
    get(body, key).is_some_and(truthy)
}

/// Python `len()` für Listen, Objekte, Strings (sonst 0).
fn py_len(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.len(),
        Value::Object(o) => o.len(),
        Value::String(s) => s.chars().count(),
        _ => 0,
    }
}

/// Python `int(x or y or …)` für Zahlenfelder; falsy oder nicht umwandelbar → None.
fn num_of(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_f64().filter(|f| *f != 0.0).map(|f| f as i64),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Wahr, wenn `wants`: Modellname (getrimmt, klein) ist ein Auto-Modell.
pub fn wants(body: &Value) -> bool {
    get(body, "model").and_then(Value::as_str).is_some_and(is_auto_model)
}

/// Text der letzten vier Nachrichten (bzw. `input`), höchstens die letzten 60 000 Zeichen.
fn text(body: &Value, endpoint: &str) -> String {
    let msgs = if endpoint == "responses" { get(body, "input") } else { get(body, "messages") };
    if let Some(s) = msgs.and_then(Value::as_str) {
        return s.to_string();
    }
    let arr: &[Value] = msgs.and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let mut parts: Vec<String> = Vec::new();
    for m in &arr[arr.len().saturating_sub(4)..] {
        match get(m, "content") {
            Some(Value::String(s)) => parts.push(s.clone()),
            Some(Value::Array(bs)) => {
                for b in bs {
                    if let Some(t) = get(b, "text").and_then(Value::as_str) {
                        parts.push(t.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let joined = parts.join("\n");
    let n = joined.chars().count();
    if n > 60_000 { joined.chars().skip(n - 60_000).collect() } else { joined }
}

/// Schwierigkeit: → (Stufe „leicht“|„mittel“|„schwer“, Gründe).
pub fn difficulty(body: &Value, endpoint: &str, prompt_tokens: i64) -> (&'static str, Vec<String>) {
    let t = text(body, endpoint);
    let mut score: i64 = 0;
    let mut why: Vec<String> = Vec::new();
    if CODE.is_match(&t) {
        score += 1;
        why.push("Code".into());
    }
    let hard: BTreeSet<String> = HARD.find_iter(&t).map(|m| m.as_str().to_lowercase()).collect();
    if !hard.is_empty() {
        score += (hard.len() as i64).min(2);
        let top: Vec<&str> = hard.iter().take(3).map(String::as_str).collect();
        why.push(format!("Fachbegriffe: {}", top.join(", ")));
    }
    let has_tools = tr(body, "tools");
    if has_tools {
        score += 1;
        why.push(format!("{} Tools", py_len(get(body, "tools").unwrap_or(&Value::Null))));
    }
    let reasoning = get(body, "reasoning").filter(|v| v.is_object());
    let effort = reasoning.and_then(|r| get(r, "effort")).and_then(Value::as_str);
    let effort_top = get(body, "reasoning_effort").and_then(Value::as_str);
    let think = get(body, "thinking").filter(|v| v.is_object()).and_then(|t| get(t, "type")).and_then(Value::as_str);
    if matches!(effort, Some("high") | Some("xhigh"))
        || matches!(effort_top, Some("high") | Some("xhigh"))
        || matches!(think, Some("enabled") | Some("adaptive"))
    {
        score += 1;
        why.push("Reasoning gewünscht".into());
    }
    if prompt_tokens > 20_000 {
        score += 1;
        why.push(format!("langer Kontext ({}k)", prompt_tokens / 1000));
    }
    if t.chars().count() < 300 && !CODE.is_match(&t) && !has_tools {
        score -= 1;
        why.push("kurze Frage".into());
    }
    let tier = if score <= 0 {
        "leicht"
    } else if score <= 2 {
        "mittel"
    } else {
        "schwer"
    };
    (tier, why)
}

/// Muster wie bei Python `fnmatch` (Groß-/Kleinschreibung zählt): `*`, `?`, `[…]` mit Bereichen, `[!…]` bzw. `[^…]`.
/// Läuft in jeder Rechte-Prüfung, deshalb ohne Regex und ohne Speicher zu belegen.
pub fn glob_match(pat: &str, s: &str) -> bool {
    let (mut p, mut t) = (pat, s);
    // Stand am letzten `*`: Rest des Musters und Text ab dem Zeichen, das er als Nächstes noch schlucken kann
    let mut star: Option<(&str, &str)> = None;
    loop {
        if let Some(rest) = p.strip_prefix('*') {
            star = Some((rest, t));
            p = rest;
            continue;
        }
        let Some(c) = t.chars().next() else { return p.is_empty() };
        if let Some(rest) = glob_step(p, c) {
            (p, t) = (rest, &t[c.len_utf8()..]);
            continue;
        }
        let Some((after, from)) = star else { return false };
        let next = &from[from.chars().next().map_or(0, char::len_utf8)..];
        star = Some((after, next));
        (p, t) = (after, next);
    }
}

/// Passt das erste Element des Musters auf `c`? Dann der Rest des Musters.
fn glob_step(p: &str, c: char) -> Option<&str> {
    let first = p.chars().next()?;
    let rest = &p[first.len_utf8()..];
    if first == '?' {
        return Some(rest);
    }
    if first == '[' {
        let neg = rest.starts_with(['!', '^']);
        let set = &rest[usize::from(neg)..];
        // Eine `]` ganz vorn gehört zur Menge; ohne schließende Klammer ist `[` ein gewöhnliches Zeichen.
        let skip = usize::from(set.starts_with(']'));
        if let Some(end) = set[skip..].find(']').map(|e| e + skip) {
            return (glob_set(&set[..end], c) != neg).then(|| &set[end + 1..]);
        }
    }
    (first == c).then_some(rest)
}

fn glob_set(set: &str, c: char) -> bool {
    let mut it = set.chars();
    while let Some(lo) = it.next() {
        let mut ahead = it.clone();
        if ahead.next() == Some('-')
            && let Some(hi) = ahead.next()
        {
            if (lo..=hi).contains(&c) {
                return true;
            }
            it = ahead;
        } else if lo == c {
            return true;
        }
    }
    false
}

/// Kandidaten (Modelle mit AA-Index, die der Nutzer darf und die mindestens eine nicht-Batch-Route haben).
/// 120 s pro Nutzer gecacht (Python `_candidates`).
#[allow(dead_code)]
fn candidates(user: Option<&Row>) -> Vec<Cand> {
    candidates_host(user, "")
}

/// Wie `candidates`, mit Geo-Host-Filter (Stufe 2). Cache-Schlüssel enthält den vollen Host (Kandidat 2).
#[allow(dead_code)]
fn candidates_host(user: Option<&Row>, host: &str) -> Vec<Cand> {
    candidates_host_key(user, None, host, None)
}

fn parse_allowed_models(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    if let Ok(list) = serde_json::from_str::<Vec<String>>(s) {
        return list.into_iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    }
    if s.starts_with('[') {
        return serde_json::from_str::<Value>(s)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|x| x.as_str().map(|t| t.trim().to_string()))
            .filter(|x| !x.is_empty())
            .collect();
    }
    s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

/// Wie `candidates_host`, mit Key (P2-9): Key-Pflicht & `allowed_models` + `X-LR-Geo` filtern wie der Live-Pfad.
fn candidates_host_key(user: Option<&Row>, api_key: Option<&Row>, host: &str, wish: Option<&str>) -> Vec<Cand> {
    let key = user.map(|u| u.i64("id")).unwrap_or(0);
    let kid = api_key.map(|k| k.i64("id")).unwrap_or(0);
    let wish_k = wish.unwrap_or("");
    let cache_key = (key, format!("{}|{kid}|{wish_k}", host.trim().to_lowercase()));
    if let Some(v) = CACHE.fresh(&cache_key, CACHE_TTL, now_ts()) {
        return v;
    }
    let permitted = permitted_filter(user);
    let key_allowed = parse_allowed_models(api_key.and_then(|k| k.opt_str("allowed_models")));
    let eff_duties = crate::proxy::prepare::effective_with_host_duties(user, api_key, wish, host);
    let mut out: Vec<Cand> = Vec::new();
    for m in db::q("SELECT * FROM models WHERE enabled=1 AND aa_intel IS NOT NULL AND aa_intel>0", &[]) {
        let slug = m.str("slug").to_string();
        if !permitted(&slug) {
            continue;
        }
        if !key_allowed.is_empty() && !key_allowed.iter().any(|p| glob_match(p, &slug)) {
            continue;
        }
        if !m.opt_str("output_modalities").unwrap_or("None").contains("text") {
            continue;
        }
        let (geo_rs, _why) = crate::proxy::prepare::geo_filter_duties(routes_for(m.i64("id"), None, user), &eff_duties, None);
        let rs: Vec<Route> = geo_rs
            .into_iter()
            .filter(|r| !r.tier_rates.as_deref().unwrap_or("").contains("\"_only\": \"batch\""))
            .collect();
        if rs.is_empty() {
            continue;
        }
        // günstigste Route nach Eingabe + 0,3 × Ausgabe (wie Python `min(rs, key=…)`, erste bei Gleichstand)
        let prices: Vec<_> = rs.iter().map(|r| effective_prices_r(r, 0, None, false, None)).collect();
        let bi = (0..rs.len())
            .min_by(|&a, &b| {
                let ka = prices[a].in_ + prices[a].out * 0.3;
                let kb = prices[b].in_ + prices[b].out * 0.3;
                ka.partial_cmp(&kb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap_or(0);
        let mut prm: HashSet<String> = HashSet::new();
        for r in &rs {
            if let Some(Ok(Value::Array(items))) = r.params.as_deref().filter(|s| !s.is_empty()).map(serde_json::from_str::<Value>) {
                prm.extend(items.iter().map(py_str));
            }
        }
        prm.extend(
            m.opt_str("supported_params")
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string),
        );
        out.push(Cand {
            slug,
            aa: m.f64("aa_intel"),
            pin: prices[bi].in_,
            pout: prices[bi].out,
            ctx: rs.iter().map(|r| r.context_length.unwrap_or(0)).max().unwrap_or(0),
            img: m.opt_str("input_modalities").unwrap_or("").contains("image"),
            tools: prm.contains("tools") || prm.is_empty(),
            cost: 0.0,
        });
    }
    CACHE.put(cache_key, out.clone(), now_ts());
    out
}

/// Wahl für einen Request → (Slug | None, Begründung, Fallback-Slugs). Python `choose`.
pub fn choose(body: &Value, user: Option<&Row>, endpoint: &str, prompt_tokens: i64) -> (Option<String>, String, Vec<String>) {
    choose_key(body, user, None, endpoint, prompt_tokens)
}

/// Wie `choose`, mit Key (P2-9): Key-Pflicht gehört in die Kandidaten-Geo.
pub fn choose_key(body: &Value, user: Option<&Row>, api_key: Option<&Row>, endpoint: &str, prompt_tokens: i64) -> (Option<String>, String, Vec<String>) {
    let (tier, why) = difficulty(body, endpoint, prompt_tokens);
    let mut pats: Vec<String> = Vec::new();
    for pl in get(body, "plugins").and_then(Value::as_array).into_iter().flatten() {
        if let (Some("auto-router"), Some(list)) = (
            get(pl, "id").and_then(Value::as_str),
            get(pl, "allowed_models").and_then(Value::as_array),
        ) {
            pats = list.iter().map(py_str).collect();
        }
    }
    // Bildinhalt im Verlauf (Python: `json.dumps(messages or input)` / `messages or ""`)
    let msgs = get(body, "messages").filter(|v| truthy(v)).or(get(body, "input").filter(|v| truthy(v)));
    let blob = dumps_opts(msgs.unwrap_or(&Value::String(String::new())), true, false);
    let blob_msgs = dumps_opts(get(body, "messages").filter(|v| truthy(v)).unwrap_or(&Value::String(String::new())), true, false);
    let need_img = blob.contains("\"image_url\"") || blob_msgs.contains("\"type\": \"image\"");
    let tools = get(body, "tools").is_some_and(truthy);
    let host_in = body.get("_lr_host").and_then(Value::as_str).unwrap_or("");
    let wish_in = body.get("_lr_geo_wish").and_then(Value::as_str);
    let cands: Vec<Cand> = candidates_host_key(user, api_key, host_in, wish_in)
        .into_iter()
        .filter(|c| pats.is_empty() || pats.iter().any(|p| glob_match(p, &c.slug)))
        .filter(|c| !tools || c.tools)
        .filter(|c| !need_img || c.img)
        .filter(|c| c.ctx == 0 || (c.ctx as f64) >= prompt_tokens as f64 * 1.1 + 1000.0)
        .collect();
    if cands.is_empty() {
        let suffix = if pats.is_empty() { "" } else { " (allowed_models)" };
        return (None, format!("kein Modell erfüllt die Anforderungen{suffix}"), Vec::new());
    }
    let default_out = if tier == "schwer" { 4000 } else { 1500 };
    let out_est = num_of(get(body, "max_tokens"))
        .or(num_of(get(body, "max_output_tokens")))
        .unwrap_or(default_out);
    let out_est = out_est.min(8000) as f64;
    let mut cands = cands;
    for c in cands.iter_mut() {
        c.cost = (prompt_tokens as f64 * c.pin + out_est * c.pout) / 1e6;
    }
    let best = cands.iter().map(|c| c.aa).fold(f64::NEG_INFINITY, f64::max);
    let near_top: Vec<Cand> = cands.iter().filter(|c| c.aa >= best - TOP_BAND).cloned().collect();
    let mut pick: Vec<Cand> = if tier == "schwer" {
        near_top
    } else {
        let floor = match tier {
            "leicht" => 30.0,
            _ => 45.0,
        };
        let ok: Vec<Cand> = cands.iter().filter(|c| c.aa >= floor).cloned().collect();
        if ok.is_empty() { near_top } else { ok }
    };
    pick.sort_by(|a, b| {
        a.cost
            .partial_cmp(&b.cost)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.aa.partial_cmp(&a.aa).unwrap_or(std::cmp::Ordering::Equal))
    });
    let Some(ch) = pick.first().cloned() else {
        return (None, "kein Modell erfüllt die Anforderungen".into(), Vec::new());
    };
    let mut reason = format!("Auto-Router: Stufe {tier}");
    if !why.is_empty() {
        reason.push_str(&format!(" ({})", why.join(", ")));
    }
    reason.push_str(&format!(" → {} (AA {:.0}, ca. ${:.4})", ch.slug, ch.aa, ch.cost));
    let fallback: Vec<String> = pick.iter().skip(1).take(2).map(|c| c.slug.clone()).collect();
    (Some(ch.slug), reason, fallback)
}

/// `router/auto`, `openrouter/auto`, `auto` oder `<slug der Instanz>/auto` (z. B. `llmrouter/auto`).
pub fn is_auto_model(m: &str) -> bool {
    let m = m.trim().to_lowercase();
    AUTO.contains(&m.as_str()) || m.strip_suffix("/auto").is_some_and(|p| p == crate::brand::slug() || p == crate::brand::PRODUCT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_models_json_and_csv() {
        assert_eq!(parse_allowed_models(None), Vec::<String>::new());
        assert_eq!(parse_allowed_models(Some("")), Vec::<String>::new());
        assert_eq!(
            parse_allowed_models(Some(r#"["openai/gpt-5","anthropic/claude-4"]"#)),
            vec!["openai/gpt-5", "anthropic/claude-4"]
        );
        assert_eq!(parse_allowed_models(Some(r#"["openai/*"]"#)), vec!["openai/*"]);
        assert_eq!(parse_allowed_models(Some("openai/gpt-5, anthropic/claude-4")), vec!["openai/gpt-5", "anthropic/claude-4"]);
        assert_eq!(parse_allowed_models(Some("[]")), Vec::<String>::new());
    }
}
