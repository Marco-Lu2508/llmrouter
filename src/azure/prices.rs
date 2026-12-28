//! Automatische Preise über die öffentliche Azure Retail Prices API
//! (`serviceName='Foundry Models'`, USD, Paginierung `NextPageLink`, 12-h-Cache).
//! Meter → (Modell, Richtung, Typ global/datazone/regional, Batch, Langkontext).
//! PTU-/PP-Meter werden ignoriert; Batch getrennt; Langkontext nur mit Schwelle aus dem Katalog.
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use serde_json::{Value, json};

use super::token::UrlMap;
use crate::db::{self, RowExt};

pub const RETAIL: &str = "https://prices.azure.com/api/retail/prices";
const PRICE_TTL: Duration = Duration::from_secs(12 * 3600);

#[derive(Clone, Debug, PartialEq)]
pub enum MeterKind {
    Input,
    Output,
    Cached,
    CacheWrite,
    Ignore,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MeterScope {
    Global,
    DataZone,
    Regional,
}

#[derive(Clone, Debug)]
pub struct ParsedMeter {
    pub kind: MeterKind,
    pub scope: MeterScope,
    pub batch: bool,
    pub long: bool,
    price: f64,
    unit: String,
}

impl ParsedMeter {
    /// Preis in $/1M Tokens (1K → ×1000, 1M → ×1; sonst 0 → ignorieren).
    pub fn per_m(&self) -> f64 {
        match self.unit.as_str() {
            "1K" => self.price * 1000.0,
            "1M" => self.price,
            _ => 0.0,
        }
    }
}

/// Meter-Name analysieren (skuName maßgeblich, meterName als Rückfall-String inklusive „Tokens“).
pub fn parse_meter(sku: &str, meter_name: &str, unit: &str, price: f64) -> ParsedMeter {
    let text = if sku.is_empty() { meter_name } else { sku };
    let lower = text.to_ascii_lowercase();
    let ignored = lower.contains("pp ")
        || lower.contains(" pp")
        || lower.ends_with(" pp")
        || lower.contains("provisioned")
        || !matches!(unit, "1K" | "1M");
    // Richtung
    let kind = if ignored {
        MeterKind::Ignore
    } else if lower.contains("cached") || lower.contains("cd inp") || lower.contains("cache read") {
        MeterKind::Cached
    } else if lower.contains("cd wr") || lower.contains("cache write") {
        MeterKind::CacheWrite
    } else if lower.contains("outp") || lower.contains(" output") || lower.starts_with("opt") || lower.contains(" opt ") || lower.contains("completion") {
        MeterKind::Output
    } else if lower.contains("inp") || lower.contains(" input") || lower.contains("prompt") {
        MeterKind::Input
    } else {
        MeterKind::Ignore
    };
    let scope = if lower.contains("data zone") || lower.contains(" dz") || lower.ends_with(" dz") || lower.contains(" datazone") {
        MeterScope::DataZone
    } else if lower.contains("glbl") || lower.contains("global") {
        MeterScope::Global
    } else {
        MeterScope::Regional
    };
    ParsedMeter {
        kind,
        scope,
        batch: lower.contains("batch"),
        long: lower.contains("longco") || lower.contains("long context") || lower.contains("langkontext"),
        price,
        unit: unit.to_string(),
    }
}

/// Modellschlüssel aus einem Meter: Datum entfernt, nur a–z0–9 (wie `core::models::norm`).
pub fn meter_model_key(sku_or_model: &str) -> String {
    let mut s = sku_or_model.to_lowercase();
    // Datums-Suffixe (1120 → 2024-11-20 nur Anzeige) und Versions-Tokens entfernen
    for pat in [" 1120", " 2024-11-20", " 2025-01-01", "-2024-11-20", "-20250929"] {
        s = s.replace(pat, "");
    }
    // „gpt 4o“ (ARM) und „gpt 4o 1120“ (Meter) → beide „gpt4o“
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

/// Modellschlüssel eines ARM-Modellnamens für die Meter-Suche: Datums-/Versionszusätze weg,
/// danach nur a–z0–9. „gpt 4o“→„gpt4o“, „gpt-4o-2024-11-20“→„gpt4o“, „gpt 5 mini“→„gpt5mini“.
pub fn arm_model_key(model_name: &str) -> String {
    let mut s = model_name.trim().to_lowercase();
    // Versions-Datum am Ende abschneiden (2024-11-20 / 20250929 / -2024…)
    for re_pat in ["-2024-11-20", "-20250929", " 2024-11-20"] {
        if let Some(i) = s.rfind(re_pat) {
            s.truncate(i);
        }
    }
    // Trailing Versionsnummern wie "-1" abschneiden („assistant-x1“ bleibt, „gpt-5-1“ → „gpt5“ wäre falsch;
    // Meter heißen „5.6 luna“ – Zahl-Versionen ohne Buchstabe nur bei Datum-artigen Suffixen entfernen.)
    meter_model_key(&s)
}

/// Richtungs-Schlüssel wie Bedrock-Entry (`input|output|cache_read|cache_write`).
fn kind_key(k: &MeterKind) -> Option<&'static str> {
    match k {
        MeterKind::Input => Some("input"),
        MeterKind::Output => Some("output"),
        MeterKind::Cached => Some("cache_read"),
        MeterKind::CacheWrite => Some("cache_write"),
        MeterKind::Ignore => None,
    }
}

/// Ein Preiseintrag je (Modellschlüssel, Scope): Standard + Batch + Langkontext getrennt.
#[derive(Clone, Default)]
pub struct Entry {
    pub prices: HashMap<String, f64>, // input/output/cache_read/cache_write (+ _long)
    pub batch: HashMap<String, f64>,
    pub price_keys: HashMap<String, String>, // richtung → meterId
}

impl Entry {
    pub fn get(&self, k: &str) -> Option<f64> {
        self.prices.get(k).copied()
    }
}

/// Tabelle: region → (Modellschlüssel → Scope → Entry)
pub type PriceTable = HashMap<String, HashMap<MeterScope, Entry>>;

type Cache = StdMutex<HashMap<String, (Instant, Arc<PriceTable>)>>;
static PRICE_CACHE: LazyLock<Cache> = LazyLock::new(|| StdMutex::new(HashMap::new()));

pub fn clear() {
    PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn same(u: &str) -> String {
    u.to_string()
}

/// Retail-Seite parsen → Einträge einsortieren.
fn ingest(table: &mut PriceTable, items: &[Value]) {
    for it in items {
        let sku = it.get("skuName").and_then(Value::as_str).unwrap_or("");
        let mname = it.get("meterName").and_then(Value::as_str).unwrap_or("");
        let unit = it.get("unitOfMeasure").and_then(Value::as_str).unwrap_or("");
        let price = it
            .get("retailPrice")
            .and_then(Value::as_f64)
            .or_else(|| it.get("unitPrice").and_then(Value::as_f64))
            .unwrap_or(0.0);
        if price <= 0.0 {
            continue;
        }
        let pm = parse_meter(sku, mname, unit, price);
        let per_m = pm.per_m();
        if per_m <= 0.0 || pm.kind == MeterKind::Ignore {
            continue;
        }
        // Modellschlüssel: aus skuName alles vor dem Richtungs-/Typ-Teil abschneiden.
        let key = model_key_of(sku, mname);
        if key.is_empty() {
            continue;
        }
        let Some(kk) = kind_key(&pm.kind) else { continue };
        let entry = table.entry(key).or_default().entry(pm.scope.clone()).or_default();
        let slot = if pm.batch { &mut entry.batch } else { &mut entry.prices };
        let col = if pm.long { format!("{kk}_long") } else { kk.to_string() };
        slot.entry(col.clone()).or_insert(per_m);
        if !pm.batch && !pm.long
            && let Some(mid) = it.get("meterId").and_then(Value::as_str)
        {
            entry.price_keys.entry(col).or_insert_with(|| mid.to_string());
        }
    }
}

/// Modellschlüssel aus `gpt 4o 1120 Inp glbl` → `gpt4o` (Richtungs-/Typ-Tokens abschneiden).
fn model_key_of(sku: &str, meter_name: &str) -> String {
    let text = if sku.is_empty() { meter_name } else { sku };
    let lower = text.to_lowercase();
    let mut cut = lower.len();
    for tok in [
        " batch ", " cached ", " cd inp", " cd wr", " inp ", " outp ", " input", " output",
        " glbl", " global", " data zone", " dz", " longco", " pp ", " provisioned",
    ] {
        if let Some(i) = lower.find(tok) {
            cut = cut.min(i);
        }
    }
    if lower.ends_with(" tokens") {
        cut = cut.min(lower.len().saturating_sub(" tokens".len()));
    }
    meter_model_key(&lower[..cut])
}

/// Preistabelle einer Region (Retail-API, alle Seiten, gecacht 12 h).
pub async fn price_table_via(client: &reqwest::Client, region: &str, map: UrlMap<'_>) -> Arc<PriceTable> {
    let hit = PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(region).cloned();
    if let Some((ts, t)) = &hit
        && ts.elapsed() < PRICE_TTL
    {
        return t.clone();
    }
    let filter = format!("serviceName eq 'Foundry Models' and armRegionName eq '{region}' and priceType eq 'Consumption'");
    let mut url = format!(
        "{RETAIL}?api-version=2023-01-01-preview&currencyCode=USD&$filter={}",
        urlenc_filter(&filter)
    );
    let mut table: PriceTable = HashMap::new();
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 25 {
            break;
        }
        let Ok(resp) = client.get(map(&url)).timeout(Duration::from_secs(60)).send().await else { break };
        if resp.status().as_u16() >= 400 {
            break;
        }
        let Ok(raw) = crate::proxy::util::read_limited(resp, 16 * 1024 * 1024).await else { break };
        let Ok(doc) = serde_json::from_slice::<Value>(&raw) else { break };
        if let Some(items) = doc.get("Items").and_then(Value::as_array) {
            ingest(&mut table, items);
        }
        match doc.get("NextPageLink").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(next) => url = next.to_string(),
            None => break,
        }
    }
    if !table.is_empty() {
        let arc = Arc::new(table);
        PRICE_CACHE.lock().unwrap_or_else(|e| e.into_inner()).insert(region.to_string(), (Instant::now(), arc.clone()));
        return arc;
    }
    match hit {
        Some((_, old)) => old,
        None => Arc::new(HashMap::new()),
    }
}

pub async fn price_table(client: &reqwest::Client, region: &str) -> Arc<PriceTable> {
    price_table_via(client, region, &same).await
}

fn urlenc_filter(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'\'' => out.push(b as char),
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Gewählte Preise + price_key für einen Import (Standard oder Batch).
#[derive(Clone)]
pub struct PriceChoice {
    pub entry: Entry,
    pub price_key: Option<String>,
}

impl PriceChoice {
    pub fn entry(&self) -> &Entry {
        &self.entry
    }
    pub fn route_json(&self) -> Value {
        let base = self.entry.get("input").unwrap_or(0.0);
        let _ = base;
        let mut m = serde_json::Map::new();
        for (k, v) in [
            ("price_in", self.entry.get("input")),
            ("price_out", self.entry.get("output")),
            ("price_cache_read", self.entry.get("cache_read")),
            ("price_cache_write", self.entry.get("cache_write")),
            ("price_in_long", self.entry.get("input_long")),
            ("price_out_long", self.entry.get("output_long")),
            ("price_cache_read_long", self.entry.get("cache_read_long")),
            ("price_cache_write_long", self.entry.get("cache_write_long")),
        ] {
            m.insert(k.into(), json!(v));
        }
        if let Some(v) = self.entry.batch.get("input") {
            m.insert("batch_in".into(), json!(v));
        }
        if let Some(v) = self.entry.batch.get("output") {
            m.insert("batch_out".into(), json!(v));
        }
        Value::Object(m)
    }
}

/// Preise zu (Modellname, Scope): exakt Scope, sonst Regional→Global-Auffang nur als
/// Obergrenze (nie zu niedrig – der Import verlangt input+output, sonst None).
pub fn prices_for_model(table: &PriceTable, model_name: &str, scope: MeterScope) -> Option<(PriceChoice, Option<String>)> {
    let key = arm_model_key(model_name);
    // Regional: kein stiller Global-Fallback (wäre zu billig) – nur exakter Regional-Meter,
    // sonst DataZone des Gebiets als Obergrenze. Global: Global, sonst Regional (teurer = sicher).
    // DataZone: DataZone, sonst Global (billiger – aber DataZone-Meter existieren parallel; wenn
    // nur Global da ist, ist Global der echte Preis der Global-Engine, kein Unterpreis-Risiko für
    // eine DataZone-Route nur, wenn der Meter fehlt – dann lieber None).
    let scopes: Vec<MeterScope> = match scope {
        MeterScope::Global => vec![MeterScope::Global, MeterScope::Regional],
        MeterScope::DataZone => vec![MeterScope::DataZone],
        MeterScope::Regional => vec![MeterScope::Regional, MeterScope::DataZone],
    };
    let by_scope = table.get(&key)?;
    for sc in &scopes {
        if let Some(e) = by_scope.get(sc)
            && e.get("input").is_some()
            && e.get("output").is_some()
        {
            let pk = e.price_keys.get("input").cloned();
            return Some((PriceChoice { entry: e.clone(), price_key: pk }, None));
        }
    }
    // Claude in Foundry hat (Stand heute) keine Retail-Meter.
    if model_name.to_ascii_lowercase().contains("claude") {
        return Some((PriceChoice::default_choice(), Some("Claude ohne Retail-Meter".into())));
    }
    None
}

impl PriceChoice {
    fn default_choice() -> PriceChoice {
        PriceChoice { entry: Entry::default(), price_key: None }
    }
}

/// Wie `prices_for_model`, aber Batch-Meter als Basis (Batch-Deployments −50 %).
pub fn prices_for_batch(table: &PriceTable, model_name: &str, scope: MeterScope, batch_deployment: bool) -> Option<PriceChoice> {
    if !batch_deployment {
        return prices_for_model(table, model_name, scope).and_then(|(c, _)| {
            if c.entry.get("input").is_some() && c.entry.get("output").is_some() { Some(c) } else { None }
        });
    }
    let key = arm_model_key(model_name);
    let by_scope = table.get(&key)?;
    let scopes: Vec<MeterScope> = match scope {
        MeterScope::Global => vec![MeterScope::Global, MeterScope::Regional],
        MeterScope::DataZone => vec![MeterScope::DataZone],
        MeterScope::Regional => vec![MeterScope::Regional, MeterScope::DataZone],
    };
    for sc in &scopes {
        if let Some(e) = by_scope.get(sc)
            && e.batch.contains_key("input")
            && e.batch.contains_key("output")
        {
            let mut ent = e.clone();
            ent.prices = e.batch.clone();
            return Some(PriceChoice { entry: ent, price_key: None });
        }
    }
    None
}

/// Laufender Abgleich aller aktiven Azure-Provider (Reprice-Zweig): je Region einmal laden,
/// über `price_key` (meterId) aktualisieren, Long-Spalten nur mit Schwelle setzen.
pub async fn sync_prices(client: &reqwest::Client) -> Value {
    sync_prices_via(client, &same).await
}

pub async fn sync_prices_via(client: &reqwest::Client, map: UrlMap<'_>) -> Value {
    let (mut providers, mut routes_n, mut changes) = (0i64, 0i64, 0i64);
    let empty_table = Arc::new(PriceTable::new());
    for p in db::q("SELECT * FROM providers WHERE enabled=1 AND type='azure'", &[]) {
        let region = p.opt_str("region").filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| "germanywestcentral".into());
        let table = price_table_via(client, &region, map).await;
        if table.is_empty() {
            continue;
        }
        providers += 1;
        let pid = p.i64("id");
        for rt in db::q(
            "SELECT r.*, m.slug mslug FROM routes r JOIN models m ON m.id=r.model_id WHERE r.provider_id=?",
            &[&pid],
        ) {
            let pk = rt.opt_str("price_key").filter(|s| !s.is_empty());
            let slug = rt.opt_str("mslug").unwrap_or("");
            // Route-Preise über Modellschlüssel + Geo-Scope neu wählen (price_key dient der Stabilität der Anzeige).
            let geo = rt.opt_str("geo").or_else(|| p.opt_str("geo")).unwrap_or("global");
            let scope = match geo {
                "global" => MeterScope::Global,
                _ if rt.opt_str("geo").is_some() => MeterScope::DataZone,
                _ => MeterScope::Regional,
            };
            let _ = (pk, slug);
            // Preisschlüssel aus dem Slug (openai/gpt-4o → gpt4o), NIE aus dem Deployment-Namen.
            let model_key_name = if slug.is_empty() { rt.str("upstream_model").to_string() } else { slug.rsplit('/').next().unwrap_or(slug).replace('-', " ").to_string() };
            let Some(choice) = prices_for_batch(&table, &model_key_name, scope.clone(), false) else { continue };
            let e = &choice.entry;
            let has_thr = rt.bool("long_threshold");
            let upd = |col: &str, v: Option<f64>| -> (String, Option<f64>) { (col.to_string(), v) };
            let mut cols: Vec<(String, Option<f64>)> = vec![
                upd("price_in", e.get("input")),
                upd("price_out", e.get("output")),
                upd("price_cache_read", e.get("cache_read")),
                upd("price_cache_write", e.get("cache_write")),
            ];
            if has_thr {
                cols.extend([
                    upd("price_in_long", e.get("input_long")),
                    upd("price_out_long", e.get("output_long")),
                    upd("price_cache_read_long", e.get("cache_read_long")),
                    upd("price_cache_write_long", e.get("cache_write_long")),
                ]);
            } else {
                cols.extend([
                    upd("price_in_long", None),
                    upd("price_out_long", None),
                    upd("price_cache_read_long", None),
                    upd("price_cache_write_long", None),
                ]);
            }
            let changed = cols.iter().any(|(c, v)| (rt.opt_f64(c).unwrap_or(0.0) - v.unwrap_or(0.0)).abs() > 1e-9);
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
    let _ = &empty_table;
    let res = json!({"providers": providers, "routes": routes_n, "price_changes": changes});
    if changes > 0 {
        db::audit("provider_price_sync", json!({"azure": res}), None);
    }
    res
}

/// IndexMap-Typalias wie Bedrock-`Table` (Kompatibilität der Import-Items).
pub type Table = IndexMap<String, Entry>;
