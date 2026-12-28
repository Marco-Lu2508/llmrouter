//! Port von app/catalog.py – öffentlicher OpenRouter-Katalog als Datenquelle für Namen, Beschreibungen, Kontext
//! und Listenpreise. Wird nur beim Import im Admin gelesen (GET ohne Key, kostenlos) und 6 h gecacht.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use regex::Regex;
use serde_json::{Map, Value};

use crate::core::models::norm;
use crate::db::{self, Row, RowExt};
use crate::pyjson;
use crate::state::AppState;

/// Katalog-URL (in Tests überschreibbar; Python: `catalog.CATALOG_URL`).
pub static CATALOG_URL: LazyLock<RwLock<String>> =
    LazyLock::new(|| RwLock::new("https://openrouter.ai/api/v1/models".to_string()));

const TTL_S: f64 = 6.0 * 3600.0;
const TIMEOUT: Duration = Duration::from_secs(20);

/// Ein Katalog-Snapshot (Python: `_cache`). Erster Treffer je Schlüssel gewinnt (wie `setdefault`).
#[derive(Clone, Default)]
pub struct Cat {
    pub ts: f64,
    pub by_norm: HashMap<String, Row>,
    pub by_slug: HashMap<String, Row>,
}

static CACHE: LazyLock<RwLock<Arc<Cat>>> = LazyLock::new(|| RwLock::new(Arc::new(Cat::default())));
static LATEST_1_0: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-1[.-]0$").expect("regex"));

/// Aktueller Cache-Stand (Arc-Klon, billig).
pub fn cache_get() -> Arc<Cat> {
    CACHE.read().clone()
}

/// Cache ersetzen (Tests: Python `catalog._cache.update(…)`).
pub fn cache_set(c: Cat) {
    *CACHE.write() = Arc::new(c);
}

fn now_ts() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Python-Wahrheitswert: null, false, 0, "" sowie leere Listen/Objekte gelten als leer.
fn truthy(v: Option<&Value>) -> Option<&Value> {
    let v = v?;
    let t = match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    };
    t.then_some(v)
}

/// Vorhanden = nicht null und nicht "" (Python `x not in (None, "")`); 0 zählt als vorhanden.
fn present(v: Option<&Value>) -> Option<&Value> {
    match v? {
        Value::Null => None,
        Value::String(s) if s.is_empty() => None,
        other => Some(other),
    }
}

/// Zahl aus JSON (Zahl oder numerischer String, wie OpenRouter-Preise). Sonst None.
pub(crate) fn num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// Liste aus JSON → kommagetrennt (nur Strings). Python `",".join(…)`.
fn join_strs(v: Option<&Value>) -> String {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
        .unwrap_or_default()
}

/// `(m.get("architecture") or {}).get(key) or ["text"]` → kommagetrennt.
fn modalities(m: &Value, key: &str) -> String {
    let s = join_strs(truthy(m.get("architecture").and_then(|a| a.get(key))));
    if s.is_empty() { "text".to_string() } else { s }
}

/// Preisstufe für lange Prompts (pricing.overrides[].min_prompt_tokens) → long_* Felder in $/1M.
/// Fehler beim Parsen → alle Felder None (wie Python: TypeError/ValueError wird geschluckt).
pub fn long_tier(pr: &Value) -> Row {
    let none = || -> Row {
        ["long_threshold", "price_in_long", "price_out_long", "price_cache_read_long", "price_cache_write_long"]
            .iter()
            .map(|k| (k.to_string(), Value::Null))
            .collect()
    };
    let ov: Vec<&Value> = pr
        .get("overrides")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|o| o.is_object() && truthy(o.get("min_prompt_tokens")).is_some() && truthy(o.get("prompt")).is_some())
                .collect()
        })
        .unwrap_or_default();
    // erste Stufe = kleinstes min_prompt_tokens
    let Some(o) = ov.iter().copied().min_by_key(|x| num(x.get("min_prompt_tokens")).unwrap_or(0.0) as i64) else {
        return none();
    };
    let scaled = |k: &str| -> Result<Option<f64>, ()> {
        match present(o.get(k)) {
            None => Ok(None),
            Some(_) => num(o.get(k)).map(|x| Some(x * 1e6)).ok_or(()),
        }
    };
    let (Ok(pin), Ok(pout), Ok(pcr), Ok(pcw)) =
        (scaled("prompt"), scaled("completion"), scaled("input_cache_read"), scaled("input_cache_write"))
    else {
        return none();
    };
    let thr = num(o.get("min_prompt_tokens")).map(|x| Value::from(x as i64)).unwrap_or(Value::Null);
    let mut out = Row::new();
    out.insert("long_threshold".into(), thr);
    out.insert("price_in_long".into(), opt(pin));
    out.insert("price_out_long".into(), opt(pout));
    out.insert("price_cache_read_long".into(), opt(pcr));
    out.insert("price_cache_write_long".into(), opt(pcw));
    out
}

fn opt(v: Option<f64>) -> Value {
    v.and_then(serde_json::Number::from_f64).map(Value::Number).unwrap_or(Value::Null)
}

/// OpenRouter-Katalog → {supported, mandatory, supported_efforts, default_effort, default_enabled} als JSON-String.
pub fn reasoning_json(m: &Value) -> String {
    let sp: Vec<&str> = m
        .get("supported_parameters")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let r = m.get("reasoning").filter(|x| x.is_object());
    if r.is_none() && !sp.contains(&"reasoning") && !sp.contains(&"reasoning_effort") {
        return pyjson::dumps(&serde_json::json!({"supported": false}));
    }
    let mut d = Map::new();
    d.insert("supported".into(), Value::Bool(true));
    for k in ["mandatory", "default_enabled", "supported_efforts", "default_effort"] {
        if let Some(v) = r.and_then(|r| r.get(k)) {
            d.insert(k.into(), v.clone());
        }
    }
    pyjson::dumps(&Value::Object(d))
}

/// Autor eines Modells: Präfix vor '/', sonst Namens-Heuristik, sonst Anbieter.
const AUTHOR_HINTS: &[(&str, &str)] = &[
    ("claude", "anthropic"), ("gpt", "openai"), ("o1", "openai"), ("o3", "openai"), ("o4", "openai"), ("chatgpt", "openai"),
    ("text-embedding", "openai"), ("dall", "openai"), ("deepseek", "deepseek"), ("gemini", "google"), ("gemma", "google"),
    ("llama", "meta-llama"), ("mistral", "mistralai"), ("mixtral", "mistralai"), ("codestral", "mistralai"),
    ("devstral", "mistralai"), ("magistral", "mistralai"), ("qwen", "qwen"), ("qwq", "qwen"), ("grok", "x-ai"),
    ("kimi", "moonshotai"), ("glm", "z-ai"), ("minimax", "minimax"), ("command", "cohere"), ("nova", "amazon"),
    ("phi", "microsoft"), ("sonar", "perplexity"), ("mimo", "xiaomi"), ("muse", "meta"),
    ("hunyuan", "tencent"), ("hy3", "tencent"), ("hy4", "tencent"), ("ling", "inclusionai"), ("ring", "inclusionai"),
    ("ming", "inclusionai"), ("abab", "minimax"), ("moonshot", "moonshotai"), ("gpt-oss", "openai"),
];

pub fn guess_author(model_id: &str, provider_type: &str, provider_name: &str) -> String {
    if let Some((a, _)) = model_id.split_once('/') {
        return a.to_lowercase();
    }
    let m = model_id.to_lowercase();
    for (pre, a) in AUTHOR_HINTS {
        if m.starts_with(pre) {
            return a.to_string();
        }
    }
    if provider_type == "anthropic" { "anthropic".to_string() } else { provider_name.to_lowercase() }
}

/// Provider-Aliase, die laut offizieller Doku auf ein bestimmtes, datiertes Modell zeigen (Stand Nov. 2026).
const PROVIDER_ALIASES: &[(&str, &str)] = &[
    ("deepseek-flash", "deepseek/deepseek-v4.1-flash-1017"),
    ("deepseek-v4-flash", "deepseek/deepseek-v4.1-flash-1017"),
    ("deepseek-v4-flash-vision-exp", "deepseek/deepseek-v4.1-flash-1017"),
    ("deepseek-v4-pro", "deepseek/deepseek-v4-pro-0813"),
];

/// Katalog-Eintrag zu einem Modell: Slug → Provider-Alias → normalisierter Schlüssel.
pub fn match_in(cat: &Cat, model_id: &str) -> Option<Row> {
    if let Some(e) = cat.by_slug.get(model_id) {
        return Some(e.clone());
    }
    if !model_id.contains('/') {
        let last = model_id.to_lowercase();
        if let Some((_, alias)) = PROVIDER_ALIASES.iter().find(|(k, _)| *k == last)
            && let Some(e) = cat.by_slug.get(*alias)
        {
            return Some(e.clone());
        }
    }
    cat.by_norm.get(&norm(model_id)).cloned()
}

/// Katalog laden (6 h Cache). Netzfehler → leerer Katalog ohne Cache-Update (wie Python).
pub async fn load(state: &AppState) -> Arc<Cat> {
    let cached = cache_get();
    if now_ts() - cached.ts < TTL_S && !cached.by_slug.is_empty() {
        return cached;
    }
    let url = CATALOG_URL.read().clone();
    let data: Vec<Value> = match state.client.get(&url).timeout(TIMEOUT).send().await {
        Ok(r) if r.status().as_u16() < 400 => match crate::proxy::util::read_limited(r, 32 * 1024 * 1024).await.and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())) {
            Ok(v) => v.get("data").and_then(Value::as_array).cloned().unwrap_or_default(),
            Err(_) => Vec::new(),
        },
        _ => Vec::new(),
    };
    let mut by_norm: HashMap<String, Row> = HashMap::new();
    let mut by_slug: HashMap<String, Row> = HashMap::new();
    let mut canon: Vec<(String, Row)> = Vec::new();
    for m in &data {
        let slug = m.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        if slug.is_empty() || slug.contains(':') {
            continue;
        }
        let e = entry(m, &slug);
        by_slug.insert(slug.clone(), e.clone());
        by_norm.entry(norm(&slug)).or_insert_with(|| e.clone());
        if let Some(c) = truthy(m.get("canonical_slug")).and_then(Value::as_str) {
            canon.push((norm(c), e));
        }
    }
    // erst nach allen echten Slugs: canonical_slug darf keinen Slug-Treffer verdrängen
    for (k, e) in canon {
        by_norm.entry(k).or_insert(e);
    }
    if by_slug.is_empty() {
        return cached;
    }
    let new = Arc::new(Cat { ts: now_ts(), by_norm, by_slug });
    *CACHE.write() = new.clone();
    new
}

/// Einen Katalog-Eintrag (Python-Dict) aus einem OpenRouter-Modell bauen.
fn entry(m: &Value, slug: &str) -> Row {
    let pr = m.get("pricing").filter(|x| x.is_object()).cloned().unwrap_or(Value::Object(Map::new()));
    let p = |k: &str| num(pr.get(k)).unwrap_or(0.0);
    let pc = |k: &str| -> Value {
        if truthy(pr.get(k)).is_some() { opt(num(pr.get(k)).map(|x| x * 1e6)) } else { Value::Null }
    };
    let mut e = Row::new();
    e.insert("slug".into(), Value::from(slug));
    let name = truthy(m.get("name")).and_then(Value::as_str).unwrap_or(slug);
    e.insert("name".into(), Value::from(name));
    let desc = truthy(m.get("description")).and_then(Value::as_str).unwrap_or("");
    e.insert("description".into(), Value::from(desc.chars().take(2000).collect::<String>()));
    e.insert("context_length".into(), m.get("context_length").cloned().unwrap_or(Value::Null));
    let mo = m.get("top_provider").and_then(|t| t.get("max_completion_tokens")).cloned().unwrap_or(Value::Null);
    e.insert("max_output".into(), mo);
    e.insert("price_in".into(), opt(Some(p("prompt") * 1e6)));
    e.insert("price_out".into(), opt(Some(p("completion") * 1e6)));
    e.insert("price_cache_read".into(), pc("input_cache_read"));
    e.insert("price_cache_write".into(), pc("input_cache_write"));
    for (k, v) in long_tier(&pr) {
        e.insert(k, v);
    }
    e.insert("modalities".into(), Value::from(modalities(m, "input_modalities")));
    e.insert("out_modalities".into(), Value::from(modalities(m, "output_modalities")));
    e.insert("created".into(), m.get("created").cloned().unwrap_or(Value::Null));
    let params = join_strs(m.get("supported_parameters"));
    e.insert("params".into(), Value::from(params));
    e.insert("reasoning".into(), Value::from(reasoning_json(m)));
    e
}

/// Reasoning-Fähigkeiten + Parameter aller Modelle aus dem (kostenlosen) Katalog aktualisieren. → Anzahl.
pub async fn sync_models(state: &AppState) -> Result<i64, String> {
    let cat = load(state).await;
    if cat.by_slug.is_empty() {
        return Ok(0);
    }
    let rows = db::try_q("SELECT id, slug, aliases FROM models", &[]).map_err(|e| format!("DB: {e}"))?;
    let mut n = 0i64;
    for m in rows {
        let slug = m.str("slug").to_string();
        let aliases = m.opt_str("aliases").filter(|a| !a.is_empty()).map(str::to_string);
        let mut c = cat.by_slug.get(&slug).cloned().or_else(|| match_in(&cat, &slug));
        if c.is_none() {
            c = aliases.as_deref().and_then(|a| match_in(&cat, a));
        }
        if c.is_none() && LATEST_1_0.is_match(&slug) {          // meta/muse-wonder-1.0 ≙ meta/muse-wonder
            let base = LATEST_1_0.replace(&slug, "").into_owned();
            c = cat.by_slug.get(&base).cloned();
        }
        let Some(c) = c else { continue };
        let mut new: Map<String, Value> = serde_json::from_str(c.str("reasoning")).unwrap_or_default();
        let old_raw = db::try_q1("SELECT reasoning_info FROM models WHERE id=?", &[&m.i64("id")])
            .map_err(|e| format!("DB: {e}"))?
            .and_then(|r| r.opt_str("reasoning_info").map(str::to_string))
            .unwrap_or_else(|| "{}".to_string());
        let old: Map<String, Value> = serde_json::from_str(&old_raw).unwrap_or_default();
        if let Some(Value::Array(ae)) = old.get("api_efforts") {         // Live-Abgleich behalten
            let ok = !ae.is_empty();
            new.insert("api_efforts".into(), Value::Array(ae.clone()));
            new.insert("supported".into(), Value::Bool(ok));
        }
        let params = c.opt_str("params").filter(|s| !s.is_empty()).map(str::to_string);
        db::try_ex(
            "UPDATE models SET reasoning_info=?, supported_params=? WHERE id=?",
            &[&pyjson::dumps(&Value::Object(new)), &params, &m.i64("id")],
        )
        .map_err(|e| format!("DB: {e}"))?;
        n += 1;
    }
    Ok(n)
}

/// Provider-Aliase, Matching-Test-Hilfe: Python `catalog.match(cat, id)`.
pub fn match_entry(cat: &Cat, model_id: &str) -> Option<Row> {
    match_in(cat, model_id)
}
