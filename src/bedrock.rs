//! Port von app/bedrock.py: AWS Bedrock als Provider (Bedrock-API-Key, eine Quellregion – Standard eu-central-1).
//!
//! Claude → Anthropic Messages (`…/anthropic/v1/messages`), Open-Modelle → OpenAI Chat Completions
//! (`…/openai/v1/chat/completions`); der Provider-Typ wird pro Route aufgelöst (core, nicht hier).
//! Modellliste: Bedrock-Control-Plane (kostenlos). Preise: öffentliche AWS-Preisliste je Region;
//! Geo- und Global-Meter werden als **getrennte Tabellen** geführt (`…_standard` vs. `…_global_standard`)
//! und nie vermischt – eine Global-Route bekommt nie den (teureren) Geo-Preis als „Standard“ und
//! umgekehrt nie den billigeren Global-Preis für eine Geo-Route. Fehlt der Global-Preis, fällt die
//! Global-Route auf den Geo-Preis zurück (sicherer Fall: wir berechnen nie weniger als der Anbieter).
//! Batch/Flex/Priority-Tarife werden ignoriert. Kein Preis gefunden → Modell wird nicht importiert (nie 0 $).
//! Import-Filter: Standard importiert nur die Geo-Profile der Provider-Region (`eu.…` bei eu-central-1).
//! Die Provider-Option **`import_global`** (in `extra_headers` als `x-lr-import-global: 1`, Default AUS)
//! schaltet zusätzlich `global.…`-Profile und In-Region-Profile (ohne Präfix) frei; fremde Geo-Präfixe
//! (z. B. `us.…` bei EU-Provider) werden nie importiert. Jede Route bekommt `routes.geo` aus dem
//! Profil-Präfix (ohne Präfix: Geo der Provider-Region) und einen geo-eindeutigen `price_key`.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Value, json};

use crate::db::{self, RowExt};

pub const PRICING: &str = "https://pricing.us-east-1.amazonaws.com";
const OFFERS: [&str; 2] = ["AmazonBedrockFoundationModels", "AmazonBedrock"];
const PRICE_TTL: Duration = Duration::from_secs(12 * 3600);
/// Spalten, die ohne `long_threshold` auf NULL gesetzt werden.
const LONG_COLS: [&str; 4] = ["price_in_long", "price_out_long", "price_cache_read_long", "price_cache_write_long"];

/// Open-Modelle, die auf bedrock-runtime Chat Completions können (AWS „API compatibility“, Stand Nov. 2026).
pub const CHAT_COMPLETIONS_PREFIXES: [&str; 12] = [
    "openai.gpt-oss",
    "qwen.",
    "minimax.",
    "zai.",
    "mistral.devstral",
    "mistral.ministral",
    "mistral.magistral",
    "mistral.mistral-large-3",
    "nvidia.",
    "deepseek.",
    "moonshotai.",
    "google.gemma",
];
const SLUG_AUTHORS: [(&str, &str); 9] = [
    ("openai", "openai"),
    ("qwen", "qwen"),
    ("minimax", "minimax"),
    ("zai", "z-ai"),
    ("mistral", "mistralai"),
    ("nvidia", "nvidia"),
    ("deepseek", "deepseek"),
    ("moonshotai", "moonshotai"),
    ("google", "google"),
];

/// Ein Preiseintrag: Preise in $/1M (Schlüssel wie Python: input, output, cache_read, cache_write, *_long, *_1h …)
/// plus die Usage-Type-IDs (`_ids`, nur für Open-Modelle).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub prices: BTreeMap<String, f64>,
    pub ids: BTreeSet<String>,
}

impl Entry {
    /// Preis zu einem Schlüssel (Python `entry.get(key)`).
    pub fn get(&self, key: &str) -> Option<f64> {
        self.prices.get(key).copied()
    }
}

/// Modellname → Entry, Einfügungsreihenfolge wie Python-dict.
pub type Table = IndexMap<String, Entry>;

/// Preistabelle pro Region (Cache, TTL 12 h): Geo- und Global-Tabelle getrennt.
type PriceCache = Mutex<HashMap<String, (Instant, Arc<PriceTables>)>>;
static PRICE_CACHE: LazyLock<PriceCache> = LazyLock::new(|| Mutex::new(HashMap::new()));

static AN_UT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"_(input|output|cache_read|cache_write)_tokens(?:_30m)?(_1h)?(_long_ctx)?(_global)?_standard-Units$").expect("regex")
});
static AN_OLD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"_(InputTokenCount|OutputTokenCount|CacheReadInputTokenCount|CacheWriteInputTokenCount|CacheWrite1hInputTokenCount)-Units$")
        .expect("regex")
});
static OS_UT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Z0-9]+-(.+?)-(input-tokens|output-tokens|cache-read-input-token-count|cache-write-input-token-count)$")
        .expect("regex")
});
static TOKEN_COUNT_RES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"TokenCount_|Reserved_").expect("regex"));
static OS_EXCL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-(batch|flex|priority|cross-region|mantle)").expect("regex"));
static VERSION_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(-v\d+)?(:\d+)?$").expect("regex"));
static VERSION_SUFFIX_CONV: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(-v?\d+)?(:\d+)$").expect("regex"));
static PAREN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(.*?\)").expect("regex"));
static INSTRUCT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\binstruct\b").expect("regex"));
static HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^bedrock-runtime(?:-fips)?\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$").expect("regex"));
/// Privater Endpunkt im eigenen AWS-Netz, z. B. `vpce-0ab-1cd.bedrock-runtime.eu-west-1.vpce.amazonaws.com`.
static VPCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[a-z0-9-]+\.)?vpce-[0-9a-z-]+\.bedrock-runtime(?:-fips)?\.([a-z0-9-]+)\.vpce\.amazonaws\.com(?:\.cn)?$").expect("regex"));
static SPACES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").expect("regex"));

/// Host aus einer Base-URL holen (auch ohne Schema: dann wird `https://` vorangestellt).
fn host_of(base_url: &str) -> String {
    let raw = base_url.trim();
    let parsed = url::Url::parse(raw).ok().or_else(|| url::Url::parse(&format!("https://{raw}")).ok());
    parsed.and_then(|u| u.host_str().map(|h| h.to_lowercase())).unwrap_or_default()
}

/// Region aus der Base-URL (`bedrock-runtime(-fips)?.<region>.amazonaws.com`, optional `.cn`),
/// Standard eu-central-1.
pub fn region_of(base_url: &str) -> String {
    bedrock_region(&host_of(base_url)).unwrap_or_else(|| "eu-central-1".to_string())
}

/// Region eines echten Bedrock-Runtime-Hosts (exakt, über `vpce`/FIPS/`.cn`).
fn bedrock_region(host: &str) -> Option<String> {
    let h = host.trim_end_matches('.');
    HOST_RE.captures(h).map(|c| c[1].to_string()).or_else(|| VPCE_RE.captures(h).map(|c| c[1].to_string()))
}

/// Ist die URL ein Bedrock-Runtime-Endpunkt? (Exakter Host, kein Substring im Pfad.)
pub fn is_bedrock(base_url: &str) -> bool {
    bedrock_region(&host_of(base_url)).is_some()
}

/// Region aus einer Base-URL ableiten, ohne Default (None = unbekannt, für Backfill fail-closed).
pub fn region_of_base(base_url: &str) -> Option<String> {
    bedrock_region(&host_of(base_url))
}

/// `providers.region`/`geo` eines Bedrock-Anbieters setzen (Quellregion aus der `base_url`).
/// Bereits gesetzte Werte werden nicht überschrieben; unbekannt → NULL bleibt.
pub fn stamp_geo(id: i64, base_url: &str, current: Option<&str>) {
    if current.is_some_and(|s| !s.trim().is_empty()) {
        return;
    }
    let Some(region) = region_of_base(base_url) else { return };
    db::ex("UPDATE providers SET region=?, geo=? WHERE id=?", &[&region, &crate::core::geo::geo_of_region(&region), &id]);
}

/// Provider-Option „globale Profile importieren“: in `extra_headers` als
/// `x-lr-import-global: 1|true` (Standard AUS, damit bestehende Installationen EU-only bleiben).
/// Hinweis: Der Eintrag steht in `extra_headers` und wird beim Proxy als (harmloser, AWS-seitig
/// ignorierter) Header mitgesendet — er enthält kein Geheimnis; der Admin pflegt ihn in der
/// Provider-Bearbeitung wie andere extra_headers.
pub fn import_global(extra_headers: Option<&str>) -> bool {
    let Some(s) = extra_headers.filter(|s| !s.trim().is_empty()) else { return false };
    let Ok(Value::Object(o)) = serde_json::from_str::<Value>(s) else { return false };
    o.iter().any(|(k, v)| {
        if !k.eq_ignore_ascii_case("x-lr-import-global") {
            return false;
        }
        match v {
            Value::Bool(true) => true,
            Value::String(s) => s.eq_ignore_ascii_case("1") || s.eq_ignore_ascii_case("true"),
            _ => false,
        }
    })
}

/// Geo eines Inference-Profil-Präfixes (`eu.`→`eu`, `global.`→`global`, `us.`→`us`, `apac.`→`apac`);
/// ohne Präfix (In-Region, `anthropic.…`, `eu.amazon.…` ist ein Geo-Profil mit anderem Autor!)
/// → None (Aufrufer setzt die Provider-Geo). Achtung Autor-Fallen: `eu.amazon…` ist Geo `eu`,
/// `amazon.nova…` ohne Präfix ist In-Region.
pub fn geo_of_profile(pid: &str) -> Option<&'static str> {
    let first = pid.split('.').next().unwrap_or("");
    // In-Region-Autoren (Modell-IDs ohne Geo-Präfix): kein Präfix → None
    if IN_REGION_AUTHORS.contains(&first) {
        return None;
    }
    crate::core::geo::norm(first)
}

/// Autoren, die als erste ID-Komponente ein In-Region-Modell (ohne Geo-Präfix) kennzeichnen.
const IN_REGION_AUTHORS: &[&str] = &["anthropic", "amazon", "openai", "meta", "mistral", "cohere", "ai21", "stability", "titan"]; 

/// Soll ein Profil mit Geo `g` einer Provider-Region (Geo `home`) importiert werden?
/// Immer: die Heimat-Geo. Nur mit Option: zusätzlich `global` **und** In-Region-Profile
/// (ohne Präfix). Fremde Geo-Präfixe (`us.…`/`apac.…` bei einem EU-Provider) nie.
/// Ohne Option bleibt das Bestand-Verhalten exakt (nur `<home>.anthropic.*`, s. Vektoren).
pub fn profile_allowed(g: Option<&str>, home: &str, with_global: bool) -> bool {
    match g {
        None => with_global,
        Some(x) if x == home => true,
        Some("global") => with_global,
        _ => false,
    }
}

/// `price_key` je Geo eindeutig: Geo-Tabellen behalten den reinen Modellnamen (Bestand),
/// die Global-Tabelle bekommt den Suffix `@global`. Reprice liest das Suffix zum Umschalten.
pub const GLOBAL_PRICE_SUFFIX: &str = "@global";

/// Preis-Eintrag zu einem `price_key`: `@global`-Suffix → Global-Tabelle, sonst Geo-Tabelle.
pub fn entry_for_key<'a>(key: &str, geo: &'a Table, global: &'a Table) -> Option<&'a Entry> {
    if let Some(base) = key.strip_suffix(GLOBAL_PRICE_SUFFIX) {
        global.get(base).or_else(|| geo.get(base))
    } else {
        geo.get(key)
    }
}

/// Vergleichsname: klein, ohne Klammern/„instruct“, nur a–z0-9.
pub fn norm_name(s: &str) -> String {
    let lower = s.to_lowercase();
    let s = PAREN.replace_all(&lower, "");
    let s = INSTRUCT.replace_all(&s, "");
    s.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect()
}

/// `_AN_OLD`-Gruppe → Preisschlüssel.
fn an_old_kind(s: &str) -> &'static str {
    match s {
        "InputTokenCount" => "input",
        "OutputTokenCount" => "output",
        "CacheReadInputTokenCount" => "cache_read",
        "CacheWriteInputTokenCount" => "cache_write",
        _ => "cache_write_1h",
    }
}

/// `_OS_UT`-Gruppe 2 → Preisschlüssel.
fn os_kind(s: &str) -> &'static str {
    match s {
        "input-tokens" => "input",
        "output-tokens" => "output",
        "cache-read-input-token-count" => "cache_read",
        _ => "cache_write",
    }
}

/// Python `float(x or 0)` für `pricePerUnit.USD`; Zahl oder numerischer String, sonst 0.
fn usd_of(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

/// Preis-Einträge eines Angebots (ein SKU) in die Tabelle einsortieren.
/// `global`: Global-Meter (`…_global_standard`) aufnehmen statt überspringen – sie landen
/// in der eigenen Global-Tabelle (s. `parse_price_file_global`), nie in der Geo-Tabelle.
fn add_sku(out: &mut Table, name: &str, ut: &str, terms: &Value, global: bool) {
    let Some(term_map) = terms.as_object() else { return };
    for t in term_map.values() {
        let Some(dims) = t.get("priceDimensions").and_then(|v| v.as_object()) else { continue };
        for pd in dims.values() {
            let usd = usd_of(pd.get("pricePerUnit").and_then(|p| p.get("USD")));
            let unit = pd.get("unit").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            let per_m = usd * if unit.starts_with("1k") { 1000.0 } else if unit.starts_with("1m") { 1.0 } else { 0.0 };
            if per_m <= 0.0 {
                continue;
            }
            let e = out.entry(name.to_string()).or_default();
            if let Some(m) = AN_OLD.captures(ut) {
                // ältere Claude (≤4.6): …_InputTokenCount-Units, ohne _Global/_Batch
                e.prices.insert(an_old_kind(&m[1]).to_string(), per_m);
                continue;
            }
            if TOKEN_COUNT_RES.is_match(ut) {
                continue;
            }
            if let Some(m) = AN_UT.captures(ut) {
                // Anthropic (Marketplace): …_standard; _global nur in der Global-Tabelle
                let is_global = m.get(4).is_some();
                if is_global != global {
                    continue;
                }
                let key = format!(
                    "{}{}{}",
                    &m[1],
                    if m.get(2).is_some() { "_1h" } else { "" },
                    if m.get(3).is_some() { "_long" } else { "" }
                );
                e.prices.insert(key, per_m);
                continue;
            }
            if let Some(m) = OS_UT.captures(ut)
                && !OS_EXCL.is_match(ut)
            {
                e.prices.entry(os_kind(&m[2]).to_string()).or_insert(per_m);
                e.ids.insert(m[1].to_lowercase());
            }
        }
    }
}

/// AWS-Preisliste (JSON) → Tabelle `{Modellname: Entry}` mit Preisen in $/1M Tokens.
/// Geo-Tabelle (ohne Global-Meter, Bestand unverändert).
pub fn parse_price_file(doc: &Value) -> Table {
    parse_price_file_mode(doc, false)
}

/// Global-Tabelle derselben Preisliste (`…_global_standard`-Meter als eigene Tabelle,
/// nie mit der Geo-Tabelle mischen; für `global.…`-Profile).
pub fn parse_price_file_global(doc: &Value) -> Table {
    parse_price_file_mode(doc, true)
}

fn parse_price_file_mode(doc: &Value, global: bool) -> Table {
    let mut out: Table = IndexMap::new();
    let Some(ondemand) = doc.get("terms").and_then(|t| t.get("OnDemand")).and_then(|v| v.as_object()) else {
        return out;
    };
    let prods = doc.get("products").cloned().unwrap_or(json!({}));
    for (sku, terms) in ondemand {
        let attrs = prods.get(sku).and_then(|p| p.get("attributes")).cloned().unwrap_or(json!({}));
        let name = attrs.get("model").and_then(|v| v.as_str()).unwrap_or("");
        let ut = attrs.get("usagetype").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        add_sku(&mut out, name, ut, terms, global);
    }
    out.retain(|_, v| v.get("input").is_some() && v.get("output").is_some());
    out
}

/// Preis zu einem Bedrock-Modell: erst über den Anzeigenamen, sonst über die ID im Usage-Type.
pub fn price_for<'a>(table: &'a Table, display_name: &str, model_id: &str) -> Option<(String, &'a Entry)> {
    let want = norm_name(display_name);
    for (k, v) in table {
        if norm_name(k) == want {
            return Some((k.clone(), v));
        }
    }
    let rest = model_id.split_once('.').map(|(_, r)| r).unwrap_or(model_id);
    let base = VERSION_SUFFIX.replace(rest, "").to_lowercase();
    let full = VERSION_SUFFIX.replace(model_id, "").to_lowercase();
    for (k, v) in table {
        if v.ids.contains(&full) || v.ids.contains(&base) {
            return Some((k.clone(), v));
        }
    }
    None
}

/// Preis-Eintrag → Routen-Spalten (Reihenfolge wie Python `route_prices`). Long-Context-Schwelle kommt vom Import.
pub fn route_cols(p: &Entry) -> Vec<(&'static str, Option<f64>)> {
    vec![
        ("price_in", p.get("input")),
        ("price_out", p.get("output")),
        ("price_cache_read", p.get("cache_read")),
        ("price_cache_write", p.get("cache_write")),
        ("price_in_long", p.get("input_long")),
        ("price_out_long", p.get("output_long")),
        ("price_cache_read_long", p.get("cache_read_long")),
        ("price_cache_write_long", p.get("cache_write_long")),
    ]
}

/// Beide Preistabellen einer Region: (Geo, Global). Global ist die eigene Tabelle der
/// `…_global_standard`-Meter; fehlt ein Global-Preis, greift der Aufrufer auf die Geo
/// zurück (sicherer Fall), nie umgekehrt.
pub struct PriceTables {
    pub geo: Arc<Table>,
    pub global: Arc<Table>,
}

/// Preis-Eintrag als JSON-Objekt mit Routen-Spaltennamen.
pub fn route_prices(p: &Entry) -> Value {
    let mut m = serde_json::Map::new();
    for (k, v) in route_cols(p) {
        m.insert(k.to_string(), json!(v));
    }
    Value::Object(m)
}

/// URL-Umschreiber (Tests leiten die festen AWS-Hosts auf einen Fake-Upstream um; Produktion: Identität).
pub type UrlMap<'a> = &'a (dyn Fn(&str) -> String + Send + Sync);

fn same(u: &str) -> String {
    u.to_string()
}

/// Preis-Cache leeren (Python: `_price_cache.clear()`), für Tests.
pub fn clear_price_cache() {
    PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// Preistabelle einer Region (AWS-Preisliste, zwei Angebote, gecacht). Leer, wenn nichts geladen werden kann.
pub async fn price_table(client: &reqwest::Client, region: &str) -> Arc<Table> {
    price_tables(client, region).await.geo.clone()
}

/// Beide Tabellen (Geo + Global) einer Region, gecacht.
pub async fn price_tables(client: &reqwest::Client, region: &str) -> Arc<PriceTables> {
    price_tables_via(client, region, &same).await
}

/// Wie `price_tables`, mit URL-Umschreiber.
pub async fn price_tables_via(client: &reqwest::Client, region: &str, map: UrlMap<'_>) -> Arc<PriceTables> {
    let hit = PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(region).cloned();
    if let Some((ts, t)) = &hit
        && ts.elapsed() < PRICE_TTL
    {
        return t.clone();
    }
    let mut table: Table = IndexMap::new();
    let mut global: Table = IndexMap::new();
    for offer in OFFERS {
        let ri_url = format!("{PRICING}/offers/v1.0/aws/{offer}/current/region_index.json");
        let Ok(resp) = client.get(map(&ri_url)).timeout(Duration::from_secs(30)).send().await else { continue };
        let Ok(raw) = crate::proxy::util::read_limited(resp, 16 * 1024 * 1024).await else { continue };
        let Ok(ri) = serde_json::from_slice::<Value>(&raw) else { continue };
        let Some(url) = ri
            .get("regions")
            .and_then(|r| r.get(region))
            .and_then(|r| r.get("currentVersionUrl"))
            .and_then(|u| u.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Ok(resp) = client.get(map(&format!("{PRICING}{url}"))).timeout(Duration::from_secs(120)).send().await else {
            continue;
        };
        let Ok(raw) = crate::proxy::util::read_limited(resp, 16 * 1024 * 1024).await else { continue };
        let Ok(doc) = serde_json::from_slice::<Value>(&raw) else { continue };
        for (k, v) in parse_price_file(&doc) {
            table.entry(k).or_insert(v);
        }
        for (k, v) in parse_price_file_global(&doc) {
            global.entry(k).or_insert(v);
        }
    }
    if !table.is_empty() {
        let arc = Arc::new(PriceTables { geo: Arc::new(table), global: Arc::new(global) });
        PRICE_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(region.to_string(), (Instant::now(), arc.clone()));
        return arc;
    }
    match hit {
        Some((_, old)) => old,
        None => Arc::new(PriceTables { geo: Arc::new(IndexMap::new()), global: Arc::new(IndexMap::new()) }),
    }
}

/// Wie `price_table`, mit URL-Umschreiber.
pub async fn price_table_via(client: &reqwest::Client, region: &str, map: UrlMap<'_>) -> Arc<Table> {
    price_tables_via(client, region, map).await.geo.clone()
}

/// Gültig = Lifecycle ACTIVE und TEXT als Ausgabe (Python-Prüfung in `list_models`).
fn usable(fm: &Value) -> bool {
    fm.get("modelLifecycle").and_then(|l| l.get("status")).and_then(|s| s.as_str()) == Some("ACTIVE")
        && fm
            .get("outputModalities")
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|t| t.as_str() == Some("TEXT")))
}

/// Ein Modell-Item (Python `_item`): Preise aus der Tabelle, `match_id` als Vorschlag für den Katalog.
/// `geo` = wirksame Geo der Route (Profil-Präfix oder Provider-Geo); `price_key` je Geo eindeutig
/// (Global: `<Name>@global`). Fehlt der Global-Preis, wird der Geo-Preis genommen (sicherer Fall).
fn item(mid: &str, name: &str, fm: &Value, tables: &PriceTables, guess: &str, geo: &str) -> Value {
    let is_global = geo == "global";
    let hit = (if is_global { price_for(&tables.global, name, mid) } else { None }).or_else(|| price_for(&tables.geo, name, mid));
    let pr = hit.as_ref().map(|(_, e)| *e);
    let price_key = hit.as_ref().map(|(k, _)| if is_global && !k.ends_with(GLOBAL_PRICE_SUFFIX) { format!("{k}{GLOBAL_PRICE_SUFFIX}") } else { k.clone() });
    let conv = fm.get("converse").cloned().unwrap_or(json!({}));
    let mut mods: Vec<String> = fm
        .get("inputModalities")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_lowercase())).collect())
        .unwrap_or_default();
    if mods.is_empty() {
        mods.push("text".into());
    }
    json!({
        "id": mid,
        "name": name,
        "ctx": null,
        "caps": null,
        "desc": null,
        "tags": null,
        "discount": null,
        "kind": "chat",
        "match_id": guess,
        "max_out": conv.get("maxTokensMaximum").cloned().unwrap_or(Value::Null),
        "modalities": mods.join(","),
        "pin": pr.and_then(|e| e.get("input")),
        "pout": pr.and_then(|e| e.get("output")),
        "pcr": pr.and_then(|e| e.get("cache_read")),
        "own": pr.map(route_prices),
        "price_key": price_key,
        "geo": geo,
    })
}

/// Modellliste (Control-Plane, kostenlos). → (items, error). Fehlertexte wie Python.
/// Import-Filter wie Bestand (nur Heimat-Geo), `routes.geo`/`price_key` je Profil gesetzt.
pub async fn list_models(client: &reqwest::Client, key: &str, base_url: &str) -> (Vec<Value>, Option<String>) {
    list_models_via(client, key, base_url, &same).await
}

/// Option „globale Profile importieren“ (aus `extra_headers`, Default AUS — s. `import_global`).
pub async fn list_models_opts(client: &reqwest::Client, key: &str, base_url: &str, import_global: bool) -> (Vec<Value>, Option<String>) {
    list_models_via_opts(client, key, base_url, &same, import_global).await
}

/// Wie `list_models`, mit URL-Umschreiber.
pub async fn list_models_via(client: &reqwest::Client, key: &str, base_url: &str, map: UrlMap<'_>) -> (Vec<Value>, Option<String>) {
    list_models_via_opts(client, key, base_url, map, false).await
}

/// Profilname ohne Geo und Hersteller: „EU Anthropic Claude X“ → „Claude X“. Groß-/Kleinschreibung egal.
fn strip_geo(name: &str) -> &str {
    fn after<'a>(s: &'a str, word: &str) -> Option<&'a str> {
        let rest = s.get(..word.len()).filter(|p| p.eq_ignore_ascii_case(word)).map(|_| &s[word.len()..])?;
        rest.starts_with(char::is_whitespace).then(|| rest.trim_start())
    }
    // Das Wort im Namen ist nicht der Anfang der Region: `ap-northeast-1` heißt dort „APAC“ oder „JP“.
    match ["EU", "US", "APAC", "JP", "AU", "CA", "US-GOV", "Global"].iter().find_map(|g| after(name, g)) {
        Some(rest) => after(rest, "anthropic").unwrap_or(rest),
        None => name,
    }
}

/// Wie `list_models_via`, mit expliziter Global-Option (Tests/Admin mit Provider-Option).
pub async fn list_models_via_opts(client: &reqwest::Client, key: &str, base_url: &str, map: UrlMap<'_>, with_global: bool) -> (Vec<Value>, Option<String>) {
    let region = region_of(base_url);
    let home_geo = crate::core::geo::geo_of_region(&region);
    let ctl = format!("https://bedrock.{region}.amazonaws.com");
    let auth = format!("Bearer {key}");
    let rp = client
        .get(map(&format!("{ctl}/inference-profiles?maxResults=1000&typeEquals=SYSTEM_DEFINED")))
        .header("authorization", &auth)
        .timeout(Duration::from_secs(30))
        .send()
        .await;
    let rf = client
        .get(map(&format!("{ctl}/foundation-models")))
        .header("authorization", &auth)
        .timeout(Duration::from_secs(30))
        .send()
        .await;
    let (rp, rf) = match (rp, rf) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return (vec![], Some(format!("RequestError: {e}"))),
    };
    let (sp, tp) = (rp.status().as_u16(), String::from_utf8_lossy(&crate::proxy::util::read_limited(rp, 16 * 1024 * 1024).await.unwrap_or_default()).into_owned());
    let (sf, tf) = (rf.status().as_u16(), String::from_utf8_lossy(&crate::proxy::util::read_limited(rf, 16 * 1024 * 1024).await.unwrap_or_default()).into_owned());
    if sp >= 400 || sf >= 400 {
        let (s, t) = if sp >= 400 { (sp, tp) } else { (sf, tf) };
        return (vec![], Some(format!("HTTP {s}: {}", t.chars().take(300).collect::<String>())));
    }
    let pd: Value = serde_json::from_str(&tp).unwrap_or(json!({}));
    let fd: Value = serde_json::from_str(&tf).unwrap_or(json!({}));
    // Reihenfolge wie Python-dict (modelSummaries); spätere Duplikate überschreiben den Wert
    let mut fms: IndexMap<String, Value> = IndexMap::new();
    for m in fd.get("modelSummaries").and_then(|v| v.as_array()).into_iter().flatten() {
        if let Some(id) = m.get("modelId").and_then(|v| v.as_str()) {
            fms.insert(id.to_string(), m.clone());
        }
    }
    let tables = price_tables_via(client, &region, map).await;
    let mut items = Vec::new();
    // Anthropic über Inference-Profile (Geo-Präfix, z. B. eu.anthropic.* / global.anthropic.*).
    // Import-Filter: Heimat-Geo (+ In-Region) immer; global nur mit Option; fremde Geo nie.
    for pr in pd.get("inferenceProfileSummaries").and_then(|v| v.as_array()).into_iter().flatten() {
        let pid = pr.get("inferenceProfileId").and_then(|v| v.as_str()).unwrap_or("");
        let pgeo = geo_of_profile(pid);
        // Bestands-Filter (Python `starts_with("{geo}.anthropic.")`, hier auf `home_geo`):
        // nur Anthropic-Profile der Heimat-Geo – plus mit Option global./In-Region-Anthropic.
        let anthropic = pid.contains(".anthropic.") || pid.starts_with("anthropic.");
        if pr.get("status").and_then(|v| v.as_str()) != Some("ACTIVE") || !anthropic || !profile_allowed(pgeo, home_geo, with_global) {
            continue;
        }
        let arn = pr
            .get("models")
            .and_then(|m| m.get(0))
            .and_then(|m| m.get("modelArn"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(fm) = fms.get(arn.rsplit('/').next().unwrap_or("")) else { continue };
        if !usable(fm) {
            continue;
        }
        let raw = pr.get("inferenceProfileName").and_then(|v| v.as_str()).unwrap_or("");
        let name = strip_geo(raw).trim().to_string();
        let guess = format!("anthropic/{}", SPACES.replace_all(&name.to_lowercase(), "-"));
        items.push(item(pid, &name, fm, &tables, &guess, pgeo.unwrap_or(home_geo)));
    }
    // Open-Modelle über Chat Completions
    for (mid, fm) in &fms {
        let on_demand = fm
            .get("inferenceTypesSupported")
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|t| t.as_str() == Some("ON_DEMAND")));
        if !on_demand || !CHAT_COMPLETIONS_PREFIXES.iter().any(|p| mid.starts_with(p)) || !usable(fm) {
            continue;
        }
        let (prov, rest) = mid.split_once('.').unwrap_or((mid.as_str(), ""));
        let author = SLUG_AUTHORS.iter().find(|(k, _)| *k == prov).map(|(_, v)| *v).unwrap_or(prov);
        let guess = format!("{author}/{}", VERSION_SUFFIX_CONV.replace(rest, ""));
        let name = fm.get("modelName").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(mid);
        items.push(item(mid, name, fm, &tables, &guess, home_geo));
    }
    (items, None)
}

/// Laufender Abgleich (Preisänderungen bei AWS) für alle aktiven Bedrock-Provider. → Zähler wie Python.
/// Je Geo getrennt: `@global`-`price_key` liest die Global-Tabelle (Fallback Geo-Preis), alle
/// anderen die Geo-Tabelle. Setzt zugleich `providers.region`/`geo` (Backfill aus `base_url`).
pub async fn sync_prices(client: &reqwest::Client) -> Value {
    sync_prices_via(client, &same).await
}

/// Wie `sync_prices`, mit URL-Umschreiber.
pub async fn sync_prices_via(client: &reqwest::Client, map: UrlMap<'_>) -> Value {
    let (mut providers, mut routes_n, mut changes) = (0i64, 0i64, 0i64);
    for p in db::q("SELECT * FROM providers WHERE enabled=1 AND type='bedrock'", &[]) {
        stamp_geo(p.i64("id"), p.str("base_url"), p.opt_str("region"));
        let tables = price_tables_via(client, &region_of(p.str("base_url")), map).await;
        if tables.geo.is_empty() {
            continue;
        }
        providers += 1;
        let pid = p.i64("id");
        for rt in db::q("SELECT * FROM routes WHERE provider_id=?", &[&pid]) {
            let Some(k) = rt.opt_str("price_key").filter(|s| !s.is_empty()) else { continue };
            let Some(pr) = entry_for_key(k, &tables.geo, &tables.global) else { continue };
            let mut cols = route_cols(pr);
            // Fehlt ein Grundpreis in der Liste, gilt der bisherige weiter – nie 0 übernehmen.
            if cols.iter().any(|(c, v)| matches!(*c, "price_in" | "price_out") && v.unwrap_or(0.0) <= 0.0) {
                continue;
            }
            if !rt.bool("long_threshold") {
                for c in cols.iter_mut().filter(|c| LONG_COLS.contains(&c.0)) {
                    c.1 = None;
                }
            }
            let changed = cols
                .iter()
                .any(|(c, v)| (rt.opt_f64(c).unwrap_or(0.0) - v.unwrap_or(0.0)).abs() > 1e-9);
            if changed {
                let sets = cols.iter().map(|(c, _)| format!("{c}=?")).collect::<Vec<_>>().join(", ");
                let mut args: Vec<Box<dyn rusqlite::ToSql>> = cols.iter().map(|(_, v)| Box::new(*v) as Box<dyn rusqlite::ToSql>).collect();
                args.push(Box::new(rt.i64("id")));
                let params: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
                db::ex(&format!("UPDATE routes SET {sets} WHERE id=?"), &params);
                changes += 1;
            }
            routes_n += 1;
        }
    }
    let res = json!({"providers": providers, "routes": routes_n, "price_changes": changes});
    if changes > 0 {
        db::audit("provider_price_sync", json!({"bedrock": res}), None);
    }
    res
}

pub mod sigv4;

#[cfg(test)]
mod tests {
    use super::strip_geo;

    #[test]
    fn profile_names_lose_geo_and_vendor() {
        for (raw, want) in [
            ("EU Anthropic Claude X 1", "Claude X 1"),
            ("Global  anthropic  Claude X", "Claude X"),
            ("US Claude X", "Claude X"),
            ("APAC Anthropic Claude X", "Claude X"),
            ("JP Anthropic Claude X", "Claude X"),
            ("Europa Claude", "Europa Claude"),
            ("Anthropic Claude X", "Anthropic Claude X"),
            ("ü", "ü"),
        ] {
            assert_eq!(strip_geo(raw), want);
        }
    }
}
