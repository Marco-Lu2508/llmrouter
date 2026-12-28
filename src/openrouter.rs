//! Port von app/openrouter.py – OpenRouter als Zugang zu den echten Anbietern dahinter (Baidu, Novita, Together …).
//!
//! Aufbau: Ein Eltern-Provider (type 'openrouter', via_id NULL) hält Key, Gebühr und Auswahl. Für jeden Anbieter
//! dahinter legt der Sync einen Kind-Provider an (via_id → Eltern, or_slug = OpenRouter-Slug). Pro Endpoint eine
//! Route: upstream_model = '<openrouter-modell>@<endpoint-tag>'.
//! Preise: Listenpreis × (1 + Gebühr), auf 4 Stellen ($/1M) AUFgerundet (ROUND_CEILING).

pub mod account;
pub mod batch;
pub mod dec;
pub mod free;
pub mod lookup;
pub mod sync;
pub mod text;
pub mod timeprice;
pub mod util;
pub mod values;
pub mod webnames;

pub use account::{check_key, credits};
pub use lookup::{child, model};
pub use sync::direct_slugs_for;
pub use values::{dec_of, per_m, per_m_dec, route_values};

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::Value;

use self::dec::{factor_of, Dec};
use crate::db::RowExt;
use crate::state::AppState;

pub const SITE_DEFAULT: &str = "https://openrouter.ai";
pub const BASE_DEFAULT: &str = "https://openrouter.ai/api/v1";

/// Website-Basis (Python `SITE`). Tests setzen `LR_OR_SITE` auf einen Fake-Server.
pub fn site() -> String {
    std::env::var("LR_OR_SITE").unwrap_or_else(|_| SITE_DEFAULT.to_string())
}

/// API-Basis (Python `BASE`). Tests setzen `LR_OR_BASE` auf einen Fake-Server.
pub fn base() -> String {
    std::env::var("LR_OR_BASE").unwrap_or_else(|_| BASE_DEFAULT.to_string())
}

/// Mindestzahl Modelle für einen gültigen Abgleich (Python `MIN_MODELS`). Tests setzen `LR_OR_MIN_MODELS`.
pub fn min_models() -> usize {
    std::env::var("LR_OR_MIN_MODELS").ok().and_then(|s| s.parse().ok()).unwrap_or(MIN_MODELS)
}
pub const DEFAULT_FEE: f64 = 5.5;
pub const EVERY: f64 = 3600.0;
pub const CONCURRENCY: usize = 6;
pub const MIN_MODELS: usize = 50;
pub const FOUR_BIT: &[&str] = &["fp4", "nvfp4", "mxfp4", "int4"];

/// Direkt angebundene Anbieter (Host im base_url → OpenRouter-Slug).
pub const DIRECT_HOSTS: &[(&str, &str)] = &[
    ("api.openai.com", "openai"), ("api.anthropic.com", "anthropic"), ("generativelanguage.googleapis.com", "google-ai-studio"),
    ("api.deepseek.com", "deepseek"), ("deepinfra.com", "deepinfra"), ("xiaomimimo", "xiaomi"), ("llama.com", "meta"),
    ("meta.ai", "meta"), ("bedrock-runtime", "amazon-bedrock"), ("api.z.ai", "z-ai"), ("moonshot", "moonshotai"),
    ("minimax", "minimax"), ("api.x.ai", "xai"), ("mistral.ai", "mistral"), ("groq.com", "groq"), ("cohere", "cohere"),
    ("tencentcloudmaas", "tencent"), ("together.xyz", "together"), ("fireworks.ai", "fireworks"), ("cerebras.ai", "cerebras"),
    ("novita.ai", "novita"),
];

/// Anzeigenamen, wo OpenRouters Name allein mehrdeutig ist.
pub const LABELS: &[(&str, &str)] = &[
    ("google-vertex", "Google Vertex"), ("google-ai-studio", "Google AI Studio"), ("amazon-bedrock", "Amazon Bedrock"),
    ("claude-on-aws", "Claude Platform on AWS"),
];

/// `'<modell>@<tag>'` → (modell, tag). Ohne '@' → (modell, None); leerer Tag → None.
pub fn split_up(upstream_model: &str) -> (String, Option<String>) {
    match upstream_model.split_once('@') {
        Some((m, tag)) => (m.to_string(), if tag.is_empty() { None } else { Some(tag.to_string()) }),
        None => (upstream_model.to_string(), None),
    }
}

/// `'wafer/us'` → `Some("us")`, `'deepinfra/fp8'` → `Some("fp8")`. Ohne '/' oder ohne Tag → None.
pub fn variant(tag: Option<&str>) -> Option<String> {
    let tag = tag?;
    let (_, rest) = tag.split_once('/')?;
    Some(rest.to_string())
}

/// Gebühr in Prozent: ungültig oder außerhalb 0..=50 → DEFAULT_FEE.
pub fn fee_pct(v: Option<f64>) -> f64 {
    match v {
        Some(f) if (0.0..=50.0).contains(&f) => f,
        _ => DEFAULT_FEE,
    }
}

/// Faktor 1 + Gebühr/100 (exakt dezimal).
pub fn factor(v: Option<f64>) -> Dec {
    factor_of(fee_pct(v))
}

/// Eltern-Zugänge (type 'openrouter', via_id NULL), optional nur aktive – Liste der Zeilen.
pub fn parents_sql(enabled_only: bool) -> String {
    let mut s = "SELECT * FROM providers WHERE type='openrouter' AND via_id IS NULL".to_string();
    if enabled_only {
        s.push_str(" AND enabled=1");
    }
    s.push_str(" ORDER BY id");
    s
}

/// Modell ist ein echtes Chat-Modell: nur Slashes, kein `:`/`@`, kein `openrouter/*`, Ausgabe Text bzw. Audio+Text.
pub fn model_ok(m: &Value) -> bool {
    let mid = m.get("id").and_then(Value::as_str).unwrap_or("");
    let out: Vec<&str> = m
        .get("architecture")
        .and_then(|a| a.get("output_modalities"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_else(|| vec!["text"]);
    let mut sorted = out.clone();
    sorted.sort();
    !mid.is_empty()
        && mid.contains('/')
        && !mid.contains(':')
        && !mid.contains('@')
        && !mid.starts_with("openrouter/")
        && (sorted == ["text"] || sorted == ["audio", "text"])
}

/// Endpoint mit echtem Preis. tiered=false: nur Standard; tiered=true: nur Flex/Priority/Ultrafast-Varianten.
pub fn endpoint_ok(e: &Value, tiered: bool) -> bool {
    let tag_ok = e.get("tag").and_then(Value::as_str).is_some_and(|t| !t.is_empty());
    let has_tier = e.get("service_tier").is_some_and(|t| !matches!(t, Value::Null | Value::Bool(false)) && t != "");
    if !e.is_object() || !tag_ok || has_tier != tiered {
        return false;
    }
    if tiered && !matches!(e.get("service_tier").and_then(Value::as_str), Some("flex" | "priority" | "ultrafast")) {
        return false;
    }
    let pr = e.get("pricing").cloned().unwrap_or(Value::Null);
    let one = Dec::new(1, 0); // Python: per_m(…, Decimal(1)) – nur Gültigkeit prüfen, ohne Gebühr
    per_m(pr.get("prompt"), one).is_some() && per_m(pr.get("completion"), one).is_some()
}

/// OpenRouter-Tier → eigener Tier (Tier-Endpoints heißen `<basis-tag>/<flex|priority|…>`).
pub fn or_tier(service_tier: &str) -> Option<&'static str> {
    match service_tier {
        "flex" => Some("flex"),
        "priority" => Some("fast"),
        "ultrafast" => Some("ultrafast"),
        _ => None,
    }
}

/// Untergrenze der Zeilen: Kind-Provider-Helfer, Optionen und Ausschluss-Liste aus dem Eltern-Provider.
pub fn opts(par: &crate::db::Row) -> serde_json::Map<String, Value> {
    par.get("or_opts")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// Letzte Abgleich-Statistik (`or_stats`) als Objekt; ungültig/leer → leeres Objekt (Python `stats`).
pub fn stats(par: &crate::db::Row) -> serde_json::Map<String, Value> {
    par.get("or_stats")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// Gesetzte Ausschlüsse (`or_exclude`), sonst die Standardliste direkt angebundener Anbieter.
pub fn excluded(par: &crate::db::Row) -> BTreeSet<String> {
    if let Some(raw) = par.get("or_exclude").and_then(Value::as_str)
        && let Ok(Value::Array(a)) = serde_json::from_str::<Value>(raw)
    {
        return a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect();
    }
    default_exclude()
}

/// Slugs der direkt angebundenen Anbieter (aktive Provider ohne Besitzer, Host aus base_url).
pub fn default_exclude() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in crate::db::q(
        "SELECT base_url FROM providers WHERE type!='openrouter' AND enabled=1 AND owner_user_id IS NULL",
        &[],
    ) {
        let where_ = host_path(p.str("base_url"));
        for (key, slug) in DIRECT_HOSTS {
            if where_.contains(key) {
                out.insert(slug.to_string());
            }
        }
    }
    out
}

/// Hostname + Pfad (klein) – Python `(u.hostname or "") + (u.path or "")` lowercase.
pub fn host_path(base_url: &str) -> String {
    let rest = base_url.split_once("://").map(|(_, r)| r).unwrap_or(base_url);
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = host.split('@').next_back().unwrap_or("").split(':').next().unwrap_or("");
    format!("{host}{path}").to_lowercase()
}

/// Ist die Basis-URL OpenRouter (Host openrouter.ai)?
pub fn is_openrouter(base_url: Option<&str>) -> bool {
    let rest = base_url.unwrap_or("").split_once("://").map(|(_, r)| r).unwrap_or("");
    let host = rest.split('/').next().unwrap_or("").split('@').next_back().unwrap_or("").split(':').next().unwrap_or("");
    host.eq_ignore_ascii_case("openrouter.ai")
}

/// GET mit Wiederholung (Python `_get_json`): 3 Versuche; Netzfehler/429/5xx → Pause und erneut; sonst None.
pub async fn get_json(client: &reqwest::Client, url: &str) -> Option<Value> {
    for attempt in 0..3u64 {
        let r = match client.get(url).timeout(Duration::from_secs(30)).send().await {
            Ok(r) => r,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(1 + attempt)).await;
                continue;
            }
        };
        let st = r.status().as_u16();
        if st == 200 {
            return crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        }
        if st == 429 || st >= 500 {
            tokio::time::sleep(Duration::from_secs(2 + attempt * 3)).await;
            continue;
        }
        return None;
    }
    None
}
/// Hintergrund-Schleife (openrouter.loop) – Vertrag aus lifespan.rs.
pub async fn run_loop(state: AppState) {
    sync::loop_(state).await;
}
