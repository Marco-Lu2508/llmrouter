//! Azure-Preise aus der öffentlichen Retail Prices API (kostenlos, ohne Anmeldung, USD).
//!
//! - Microsoft nennt dort keine Modell-IDs, sondern Kürzel wie „6.2-sol ShCo Cd Inp Std Gl“ oder „gpt 4o 1120 Outp regnl“.
//!   Bekannte Wörter bestimmen Richtung, Gebiet, Batch und Langkontext; was übrig bleibt, ist der Modellname. Zusätze wie
//!   PP (Priority), Fl (Flex) oder 12hr bleiben damit im Namen stehen und passen zu keinem Modell.
//! - Im Zweifel der höhere Preis: bei mehreren Einträgen und bei fehlendem Modelldatum.
//! - Nur eine vollständig gelesene Liste zählt. Bricht der Abruf ab, gilt der letzte Stand.
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::token::UrlMap;
use crate::db::{self, RowExt};

pub const RETAIL: &str = "https://prices.azure.com/api/retail/prices";
const PRICE_TTL: Duration = Duration::from_secs(12 * 3600);
/// Region für Listenpreise, wenn am Anbieter keine steht (Global-Preise sind überall gleich).
pub const DEFAULT_REGION: &str = "germanywestcentral";
/// Regionale Deployments kosten laut Preisliste 10 % mehr als Data Zone (1,21 statt 1,1 mal Global).
const REGIONAL_OVER_ZONE: f64 = 1.1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MeterScope {
    Global,
    DataZone,
    Regional,
}

/// Ein Eintrag der Preisliste.
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedMeter {
    /// Modell wie `model_key`, bei datierten Modellen mit `@MMDD`
    pub key: String,
    /// `input`, `output`, `cache_read` oder `cache_write`
    pub kind: &'static str,
    pub scope: MeterScope,
    pub batch: bool,
    pub long: bool,
    /// $/1M Tokens
    pub per_m: f64,
}

fn is_mmdd(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()) && matches!(&s[..2], "01" | "02" | "03" | "04" | "05" | "06" | "07" | "08" | "09" | "10" | "11" | "12") && (1..=31).contains(&s[2..].parse::<u32>().unwrap_or(0))
}

fn words(s: &str) -> Vec<String> {
    let low = s.to_lowercase().replace("data zone", "dz");
    low.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')).filter(|w| !w.is_empty()).map(str::to_string).collect()
}

/// Übrige Wörter → (Schlüssel, Modelldatum MMDD). „V4.1 Flash1017“ und „V4.1Flash 1017“ ergeben dasselbe.
fn join_key(ws: &[String]) -> (String, Option<String>) {
    let (mut key, mut date) = (String::new(), None);
    for w in ws {
        let split = w.len().checked_sub(4).filter(|i| w.is_char_boundary(*i) && is_mmdd(&w[*i..]) && !key.is_empty() && !w[..*i].ends_with(|c: char| c.is_ascii_digit() || c == '.'));
        let w = match split {
            Some(i) => {
                date = Some(w[i..].to_string());
                &w[..i]
            }
            None => w.as_str(),
        };
        key.extend(w.chars().filter(char::is_ascii_alphanumeric));
    }
    (key, date)
}

/// Preislisten-Eintrag lesen. None = kein Tokenpreis oder Produkt, das der Router nicht anbietet.
pub fn parse_meter(product: &str, sku: &str, unit: &str, price: f64) -> Option<ParsedMeter> {
    let per_m = match unit {
        "1K" => price * 1000.0,
        "1M" => price,
        _ => return None,
    };
    let prod = product.to_lowercase();
    if per_m <= 0.0 || !per_m.is_finite() || ["media", "ft models", "fal", "flux"].iter().any(|p| prod.contains(p)) {
        return None;
    }
    let (mut inp, mut out, mut cache, mut write, mut batch, mut long) = (false, false, false, false, false, false);
    let mut scope = MeterScope::Regional; // ältere Einträge ohne Gebiet
    let mut rest = Vec::new();
    let ws = words(sku);
    for (i, w) in ws.iter().enumerate() {
        match w.as_str() {
            "inp" | "input" | "inpt" | "in" => inp = true,
            "outp" | "output" | "outpt" | "opt" | "out" => out = true,
            "cached" | "cchd" | "cache" | "cd" | "ch" => cache = true,
            "wr" | "write" => write = true,
            "batch" => batch = true,
            "glbl" | "global" | "gl" | "glb" => scope = MeterScope::Global,
            "dz" | "dzone" | "datazone" => scope = MeterScope::DataZone,
            "regnl" | "rgnl" | "regional" | "rg" => scope = MeterScope::Regional,
            "longco" | "loco" => long = true,
            "l" if i + 1 == ws.len() => long = true, // Grok: „4.7 Inp glbl L“
            "shortco" | "shco" | "std" | "token" | "tokens" | "thinking" => {}
            _ => rest.push(w.clone()),
        }
    }
    let (mut key, date) = join_key(&rest);
    let embed = key.contains("embedding");
    let kind = match (inp, out, cache, write) {
        (_, false, true, true) => "cache_write",
        (_, false, true, false) => "cache_read",
        (false, true, false, false) => "output",
        (true, false, false, false) => "input",
        (false, false, false, false) if embed => "input",
        _ => return None,
    };
    // Der Hersteller steht oft nur im Produktnamen.
    let maker = if prod.contains("openai") {
        if key.starts_with(|c: char| c.is_ascii_digit()) { "gpt" } else { "" }
    } else if prod.contains("baseten") {
        "baseten"
    } else if prod.starts_with("mai ") {
        "mai"
    } else {
        ["grok", "deepseek", "kimi", "mistral", "llama"].into_iter().find(|m| prod.contains(m)).unwrap_or("")
    };
    if !key.starts_with(maker) && !key.starts_with("mai") && !key.starts_with("codestral") {
        key.insert_str(0, maker);
    }
    if key.is_empty() {
        return None;
    }
    if let Some(d) = date {
        key = format!("{key}@{d}");
    }
    Some(ParsedMeter { key, kind, scope, batch, long, per_m })
}

/// Modellname aus Azure (oder Slug-Ende) → (Schlüssel, Datum) wie in der Preisliste.
pub fn model_key(name: &str, version: &str) -> (String, Option<String>) {
    static DATE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:^|[^0-9])20\d\d-?(\d\d)-?(\d\d)$").expect("Regex"));
    let mmdd = |s: &str| DATE.captures(s.trim()).map(|c| format!("{}{}", &c[1], &c[2])).filter(|d| is_mmdd(d));
    let name = name.trim();
    let bare = DATE.replace(name, "");
    let ws: Vec<String> = words(&bare).into_iter().filter(|w| !matches!(w.as_str(), "instruct" | "thinking" | "cohere" | "128e" | "fp8")).collect();
    let (key, date) = join_key(&ws);
    let key = match key.as_str() {
        k if k.starts_with("grok") => match k.trim_end_matches("reasoning").trim_end_matches("non") {
            "grok41fast" => "grok41".into(),
            "grok420" => "grok42".into(),
            k => k.to_string(),
        },
        "textembeddingada002" => "embeddingada".into(),
        "mistralmedium35" => "mistralmm35".into(),
        "deepseekv32speciale" => "deepseekv32sp".into(),
        "kimik31pro" => "kimi31pro".into(),
        _ => key,
    };
    (key, date.or_else(|| mmdd(name)).or_else(|| mmdd(version)))
}

/// Preise je (Modell, Gebiet): Standard und Batch getrennt, Langkontext mit Endung `_long`.
#[derive(Clone, Default, Debug)]
pub struct Entry {
    pub prices: HashMap<String, f64>,
    pub batch: HashMap<String, f64>,
    /// meterId des Input-Preises, normal und Batch
    pub id: Option<String>,
    pub batch_id: Option<String>,
}

pub type PriceTable = HashMap<String, HashMap<MeterScope, Entry>>;

type Cache = StdMutex<HashMap<String, (Instant, Arc<PriceTable>)>>;
static PRICE_CACHE: LazyLock<Cache> = LazyLock::new(|| StdMutex::new(HashMap::new()));
/// Nur ein Abruf gleichzeitig: Microsoft drosselt schnell.
static FETCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn clear() {
    PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn same(u: &str) -> String {
    u.to_string()
}

/// Einträge einer Seite einsortieren.
pub fn ingest(table: &mut PriceTable, items: &[Value]) {
    for it in items {
        let s = |k: &str| it.get(k).and_then(Value::as_str).unwrap_or("");
        let sku = if s("skuName").is_empty() { s("meterName") } else { s("skuName") };
        let price = it.get("retailPrice").or_else(|| it.get("unitPrice")).and_then(Value::as_f64).unwrap_or(0.0);
        let Some(m) = parse_meter(s("productName"), sku, s("unitOfMeasure"), price) else { continue };
        let e = table.entry(m.key).or_default().entry(m.scope).or_default();
        let col = if m.long { format!("{}_long", m.kind) } else { m.kind.to_string() };
        if m.kind == "input" && !m.long {
            let id = if m.batch { &mut e.batch_id } else { &mut e.id };
            if id.is_none() && !s("meterId").is_empty() {
                *id = Some(s("meterId").to_string());
            }
        }
        let slot = if m.batch { &mut e.batch } else { &mut e.prices }.entry(col).or_insert(0.0);
        *slot = slot.max(m.per_m);
    }
}

async fn fetch(client: &reqwest::Client, region: &str, map: UrlMap<'_>) -> Result<PriceTable, String> {
    let filter = format!("serviceName eq 'Foundry Models' and armRegionName eq '{region}' and priceType eq 'Consumption'");
    let mut first = url::Url::parse(RETAIL).map_err(|e| e.to_string())?;
    first.query_pairs_mut().extend_pairs([("api-version", "2023-01-01-preview"), ("currencyCode", "USD"), ("$filter", &filter)]);
    let mut url = first.to_string();
    let mut table = PriceTable::new();
    let mut retries = 5;
    for _ in 0..300 {
        let r = client.get(map(&url)).timeout(Duration::from_secs(60)).send().await;
        let st = r.as_ref().map_or(0, |r| r.status().as_u16());
        if (st == 0 || st == 429 || st >= 500) && retries > 0 {
            retries -= 1;
            let wait = r.ok().and_then(|r| r.headers().get("retry-after")?.to_str().ok()?.parse::<u64>().ok()).unwrap_or(5);
            tokio::time::sleep(Duration::from_secs(wait.clamp(1, 30))).await;
            continue;
        }
        let r = r.map_err(|e| e.without_url().to_string())?;
        if st != 200 {
            return Err(format!("HTTP {st}"));
        }
        let raw = crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await.map_err(|_| "Antwort zu groß oder abgebrochen".to_string())?;
        let doc: Value = serde_json::from_slice(&raw).map_err(|_| "ungültige Antwort".to_string())?;
        ingest(&mut table, doc.get("Items").and_then(Value::as_array).ok_or("Antwort ohne Items")?);
        match doc.get("NextPageLink").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            // Nur auf demselben Dienst weiterblättern
            Some(next) if next.starts_with("https://prices.azure.com") => url = next.to_string(),
            Some(_) => return Err("fremder Folgelink".into()),
            None => return Ok(table),
        }
    }
    Err("zu viele Seiten".into())
}

/// Preistabelle einer Region, 12 h gecacht. Leer, wenn es noch nie eine vollständige gab.
pub async fn price_table_via(client: &reqwest::Client, region: &str, map: UrlMap<'_>) -> Arc<PriceTable> {
    let region = region.trim().to_ascii_lowercase();
    let region = if !region.is_empty() && region.bytes().all(|b| b.is_ascii_alphanumeric()) { region } else { DEFAULT_REGION.to_string() };
    let cached = || PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&region).cloned();
    let fresh = || cached().filter(|(ts, _)| ts.elapsed() < PRICE_TTL).map(|(_, t)| t);
    if let Some(t) = fresh() {
        return t;
    }
    let _one = FETCH.lock().await;
    if let Some(t) = fresh() {
        return t;
    }
    match fetch(client, &region, map).await {
        Ok(t) if !t.is_empty() => {
            let t = Arc::new(t);
            PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).insert(region.clone(), (Instant::now(), t.clone()));
            t
        }
        r => {
            tracing::warn!("Azure-Preise für {region} nicht geladen: {}", r.err().unwrap_or_else(|| "leere Liste".into()));
            cached().map(|(_, t)| t).unwrap_or_default()
        }
    }
}

/// Gewählte Preise für eine Route.
#[derive(Clone, Debug, Default)]
pub struct PriceChoice {
    pub prices: HashMap<String, f64>,
    pub batch: HashMap<String, f64>,
    /// `routes.price_key`: meterId, mit `reg:` davor, wenn der Preis aus dem Data-Zone-Preis hochgerechnet ist
    pub price_key: Option<String>,
    pub long_threshold: Option<i64>,
}

impl PriceChoice {
    pub fn get(&self, k: &str) -> Option<f64> {
        self.prices.get(k).copied()
    }

    /// Spalten der Route (`own` beim Import).
    pub fn route_json(&self) -> Value {
        json!({
            "price_in": self.get("input"), "price_out": self.get("output"),
            "price_cache_read": self.get("cache_read"), "price_cache_write": self.get("cache_write"),
            "long_threshold": self.long_threshold, "price_in_long": self.get("input_long"), "price_out_long": self.get("output_long"),
            "price_cache_read_long": self.get("cache_read_long"), "price_cache_write_long": self.get("cache_write_long"),
            "batch_in": self.batch.get("input"), "batch_out": self.batch.get("output"),
        })
    }
}

/// Ab so vielen Prompt-Tokens gilt der Langkontext-Preis: GPT 272K (Azure-Preisseite), sonst 200K (Grok).
fn long_from(key: &str) -> i64 {
    if key.starts_with("gpt") { 272_000 } else { 200_000 }
}

fn choose(key: &str, e: &Entry, batch: bool, factor: f64) -> Option<PriceChoice> {
    let (src, id) = if batch { (&e.batch, &e.batch_id) } else { (&e.prices, &e.id) };
    let mut prices: HashMap<String, f64> = src.iter().map(|(k, v)| (k.clone(), v * factor)).collect();
    if key.contains("embedding") {
        prices.entry("output".into()).or_insert(0.0);
    }
    if !prices.contains_key("input") || !prices.contains_key("output") {
        return None;
    }
    // Nur halb bekannte Langkontext-Preise: fehlende Seite mindestens wie der Grundpreis.
    let long = prices.contains_key("input_long") || prices.contains_key("output_long");
    if long {
        for k in ["input", "output"] {
            let base = prices[k];
            prices.entry(format!("{k}_long")).or_insert(base);
        }
    }
    Some(PriceChoice {
        prices,
        batch: if batch { HashMap::new() } else { e.batch.iter().map(|(k, v)| (k.clone(), v * factor)).collect() },
        price_key: id.as_ref().map(|i| if factor > 1.0 { format!("reg:{i}") } else { i.clone() }),
        long_threshold: long.then(|| long_from(key)),
    })
}

/// Preise zu Modell, Modellversion und Deployment-Typ. None = nicht sicher bekannt.
pub fn prices_for(table: &PriceTable, name: &str, version: &str, scope: MeterScope, batch: bool) -> Option<PriceChoice> {
    let (key, date) = model_key(name, version);
    let scopes: &[(MeterScope, f64)] = match scope {
        MeterScope::Global => &[(MeterScope::Global, 1.0), (MeterScope::Regional, 1.0)],
        MeterScope::DataZone => &[(MeterScope::DataZone, 1.0), (MeterScope::Regional, 1.0)],
        MeterScope::Regional => &[(MeterScope::Regional, 1.0), (MeterScope::DataZone, REGIONAL_OVER_ZONE)],
    };
    let at = |k: &str| {
        let by = table.get(k)?;
        scopes.iter().find_map(|(s, f)| choose(&key, by.get(s)?, batch, *f))
    };
    date.and_then(|d| at(&format!("{key}@{d}"))).or_else(|| at(&key)).or_else(|| {
        // Anderes oder unbekanntes Datum: das teuerste
        let pre = format!("{key}@");
        table.keys().filter(|k| k.starts_with(&pre)).filter_map(|k| at(k)).max_by(|a, b| a.get("input").unwrap_or(0.0).total_cmp(&b.get("input").unwrap_or(0.0)))
    })
}

/// Preise zu einem gespeicherten `price_key`.
fn prices_by_id(table: &PriceTable, pk: &str) -> Option<PriceChoice> {
    let (id, factor) = match pk.strip_prefix("reg:") {
        Some(id) => (id, REGIONAL_OVER_ZONE),
        None => (pk, 1.0),
    };
    table.iter().find_map(|(key, by)| {
        by.values().find_map(|e| {
            let batch = e.batch_id.as_deref() == Some(id);
            (batch || e.id.as_deref() == Some(id)).then(|| choose(key, e, batch, factor))?
        })
    })
}

/// Laufender Abgleich aller aktiven Azure-Anbieter.
pub async fn sync_prices(client: &reqwest::Client) -> Value {
    sync_prices_via(client, &same).await
}

pub async fn sync_prices_via(client: &reqwest::Client, map: UrlMap<'_>) -> Value {
    let (mut providers, mut routes_n, mut changes) = (0i64, 0i64, 0i64);
    for p in db::q("SELECT * FROM providers WHERE enabled=1 AND type='azure'", &[]) {
        let table = price_table_via(client, p.opt_str("region").unwrap_or(""), map).await;
        if table.is_empty() {
            continue;
        }
        providers += 1;
        for rt in db::q("SELECT r.*, m.slug mslug FROM routes r JOIN models m ON m.id=r.model_id WHERE r.provider_id=? AND r.price_lock=0", &[&p.i64("id")]) {
            let by_id = rt.opt_str("price_key").filter(|s| !s.is_empty()).and_then(|pk| prices_by_id(&table, pk));
            // Ohne gemerkten Eintrag: Modell aus dem Slug, NIE aus dem Deployment-Namen
            let Some(c) = by_id.or_else(|| {
                let scope = match rt.opt_str("geo").or_else(|| p.opt_str("geo")).unwrap_or("global") {
                    "global" => MeterScope::Global,
                    _ if rt.opt_str("geo").is_some() => MeterScope::DataZone,
                    _ => MeterScope::Regional,
                };
                prices_for(&table, rt.str("mslug").rsplit('/').next().unwrap_or(""), "", scope, false)
            }) else {
                continue;
            };
            routes_n += 1;
            let thr = c.long_threshold.map(|t| rt.opt_i64("long_threshold").filter(|x| *x > 0).unwrap_or(t));
            let cols = [
                ("price_in", "input"), ("price_out", "output"), ("price_cache_read", "cache_read"), ("price_cache_write", "cache_write"),
                ("price_in_long", "input_long"), ("price_out_long", "output_long"), ("price_cache_read_long", "cache_read_long"),
                ("price_cache_write_long", "cache_write_long"),
            ];
            let diff = |a: Option<f64>, b: Option<f64>| a.is_some() != b.is_some() || (a.unwrap_or(0.0) - b.unwrap_or(0.0)).abs() > 1e-9;
            if cols.iter().any(|(col, k)| diff(rt.opt_f64(col), c.get(k))) || rt.opt_i64("long_threshold") != thr {
                let v: Vec<Option<f64>> = cols.iter().map(|(_, k)| c.get(k)).collect();
                db::ex(
                    "UPDATE routes SET price_in=?, price_out=?, price_cache_read=?, price_cache_write=?, price_in_long=?, price_out_long=?, \
                     price_cache_read_long=?, price_cache_write_long=?, long_threshold=? WHERE id=?",
                    &[&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &thr, &rt.i64("id")],
                );
                changes += 1;
            }
        }
    }
    let res = json!({"providers": providers, "routes": routes_n, "price_changes": changes});
    if changes > 0 {
        db::audit("provider_price_sync", json!({"azure": res}), None);
    }
    res
}
