//! In-Memory-Cache für teure Seitendaten (Katalog je Nutzer, Startseiten-Statistiken): kurze TTL + Fingerprint der
//! Katalog-Tabellen (Preise, Anbieter, Modelle ändern sich → sofort neu) + `invalidate()` für Schreibzugriffe.
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock};

use minijinja::Value;
use parking_lot::Mutex;

use super::catalog::Catalog;
use crate::core::now_ts;
use crate::db::{self, Row, RowExt};

/// Lebensdauer der Seitendaten (Nutzungszahlen, Statistiken).
pub const TTL_S: f64 = 30.0;
/// Höchstzahl gecachter Nutzer-Kataloge (älteste fliegen raus).
const MAX_ENTRIES: usize = 128;

struct Entry<T> {
    at: f64,
    fp: String,
    gen_: u64,
    val: T,
}

static GEN: LazyLock<Mutex<u64>> = LazyLock::new(|| Mutex::new(0));
static CAT: LazyLock<Mutex<HashMap<String, Entry<Arc<Catalog>>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
type HomeCtx = Arc<BTreeMap<String, Value>>;
static HOME: LazyLock<Mutex<HashMap<String, Entry<HomeCtx>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn gen_now() -> u64 {
    *GEN.lock()
}

/// Alle gecachten Seitendaten verwerfen (nach Schreibzugriffen, in Tests).
pub fn invalidate() {
    *GEN.lock() += 1;
    CAT.lock().clear();
    HOME.lock().clear();
}

/// Fingerprint = Schreib-Zähler der Katalog-Tabellen (models, routes, providers, settings, users, favorites …):
/// jede Änderung über die DB-Helfer zählt hoch → Cache gilt neu, ohne bei jedem Abruf 4 Summen-Abfragen zu fahren.
pub fn fingerprint() -> String {
    db::gen_catalog().to_string()
}

/// Cache-Schlüssel des Nutzers: Konto + Modell-Freigaben (ändern sich die Freigaben, gilt ein neuer Katalog)
/// + Datenresidenz-Pflicht (Nutzer/Abteilung/Setting) + Host (ändert sich die Pflicht, gilt ein neuer Katalog).
pub fn user_key(user: Option<&Row>) -> String {
    user_key_host(user, "")
}

pub fn user_key_host(user: Option<&Row>, host: &str) -> String {
    match user {
        None => format!("anon:{host}"),
        Some(u) => {
            let (eff_geo, eff_conflict) = crate::proxy::prepare::effective_with_host(Some(u), None, None, host);
            let geo_key = if eff_conflict {
                "konflikt".to_string()
            } else {
                eff_geo.unwrap_or("").to_string()
            };
            format!(
                "{}:{}:{}:{}:{}:{}",
                u.i64("id"),
                u.opt_str("allowed_models").unwrap_or(""),
                u.opt_str("blocked_models").unwrap_or(""),
                u.opt_i64("department_id").map(|d| d.to_string()).unwrap_or_default(),
                geo_key,
                host
            )
        }
    }
}

fn evict<T>(m: &mut HashMap<String, Entry<T>>) {
    if m.len() >= MAX_ENTRIES
        && let Some(k) = m.iter().min_by(|a, b| a.1.at.partial_cmp(&b.1.at).unwrap_or(std::cmp::Ordering::Equal)).map(|(k, _)| k.clone())
    {
        m.remove(&k);
    }
}

/// Katalog (alle sichtbaren Modelle samt Kennzahlen) für den Nutzer – gecacht.
pub fn catalog_for(user: Option<&Row>) -> Arc<Catalog> {
    catalog_for_host(user, "")
}

/// Wie `catalog_for`, mit Geo-Host der Seite (Host-Pflicht wird Teil des Filters + Schlüssels).
pub fn catalog_for_host(user: Option<&Row>, host: &str) -> Arc<Catalog> {
    let key = user_key_host(user, host);
    let fp = fingerprint();
    let now = now_ts();
    let g = gen_now();
    if let Some(e) = CAT.lock().get(&key)
        && e.gen_ == g && now - e.at < TTL_S && e.fp == fp
    {
        return e.val.clone();
    }
    let cat = Arc::new(super::catalog::build_host(user, host));
    let mut m = CAT.lock();
    evict(&mut m);
    m.insert(key, Entry { at: now_ts(), fp, gen_: g, val: cat.clone() });
    cat
}

/// Startseiten-Kontext (nur die teuren, nutzerunabhängig berechenbaren Teile) – gecacht je Nutzer.
pub fn home_for(user: Option<&Row>, build: impl FnOnce() -> BTreeMap<String, Value>) -> Arc<BTreeMap<String, Value>> {
    home_for_key(user_key(user), build)
}

fn home_for_key(key: String, build: impl FnOnce() -> BTreeMap<String, Value>) -> Arc<BTreeMap<String, Value>> {
    let fp = fingerprint();
    let now = now_ts();
    let g = gen_now();
    if let Some(e) = HOME.lock().get(&key)
        && e.gen_ == g && now - e.at < TTL_S && e.fp == fp
    {
        return e.val.clone();
    }
    let v = Arc::new(build());
    let mut m = HOME.lock();
    evict(&mut m);
    m.insert(key, Entry { at: now_ts(), fp, gen_: g, val: v.clone() });
    v
}
