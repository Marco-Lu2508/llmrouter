//! OpenRouter-Gratis-Endpoints (`<modell>:free`) als zusätzliche Route unter dem normalen Modell.
//! Wir zahlen 0 $, abgerechnet wird der reguläre Preis der günstigsten bezahlten Route desselben Modells (nie 0 $).
//! Routing nimmt sie vor allen bezahlten (echte Kosten 0, nur Qwen-Token-Plan-Pin bleibt davor); bei OpenRouters
//! Gratis-Limit (≈20/min, 50–1000/Tag fürs Konto) pausiert nur die Gratis-Route, der Request läuft bezahlt weiter.
//! Modelle, die es nur gratis gibt (kein bezahltes Gegenstück → kein regulärer Preis), kommen nicht rein.

use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value};

use super::dec::Dec;
use super::text::write_route;
use super::util::{bump, first_nonempty, slug_of, tag_of};
use super::{child, route_values, LABELS};
use crate::db::{self, Row, RowExt};

pub const FREE_SUFFIX: &str = ":free";

/// Route läuft über einen OpenRouter-Gratis-Endpoint (`…:free@tag`)?
pub fn is_free_up(upstream_model: &str) -> bool {
    super::split_up(upstream_model).0.ends_with(FREE_SUFFIX)
}

/// Nur Text-Ausgabe, echte Modell-ID mit `:free`.
pub fn free_model_ok(m: &Value) -> bool {
    let id = m.get("id").and_then(Value::as_str).unwrap_or("");
    let Some(base) = id.strip_suffix(FREE_SUFFIX) else { return false };
    let mut b = m.clone();
    b["id"] = Value::from(base);
    super::model_ok(&b)
}

/// Regulärer Preis = günstigste aktive bezahlte Text-Route des Modells (gewichtet wie üblicher Chat-Verkehr 3:1).
pub fn reference_route(model_id: i64) -> Option<Row> {
    db::q(
        "SELECT r.* FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.model_id=? AND r.enabled=1 AND p.enabled=1 \
         AND r.upstream_model NOT LIKE '%:free@%' AND (r.media_pricing IS NULL OR r.media_pricing='') \
         AND (r.tier_rates IS NULL OR r.tier_rates NOT LIKE '%\"_only\"%') AND r.price_in IS NOT NULL AND r.price_out IS NOT NULL \
         AND (r.price_in > 0 OR r.price_out > 0) ORDER BY r.price_in*3 + r.price_out, r.id LIMIT 1",
        &[&model_id],
    )
    .into_iter()
    .next()
}

const PRICE_COLS: &[&str] = &[
    "price_in", "price_out", "price_cache_read", "price_cache_write", "long_threshold", "price_in_long", "price_out_long",
    "price_cache_read_long", "price_cache_write_long",
];

/// Gratis-Routen eines Zugangs anlegen/aktualisieren. → IDs der gesehenen Routen (Rest schaltet der Aufrufer ab).
#[allow(clippy::too_many_arguments)]
pub fn free_routes(
    par: &Row,
    f: Dec,
    results: &[(Value, Option<Vec<Value>>)],
    wn: &Map<String, Value>,
    pnames: &HashMap<String, String>,
    hard: &BTreeSet<String>,
    children: &mut HashMap<String, Row>,
    res: &mut Map<String, Value>,
) -> BTreeSet<i64> {
    let mut seen = BTreeSet::new();
    for (m, eps) in results {
        let id = m.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        let Some(base) = id.strip_suffix(FREE_SUFFIX) else { continue };
        let Some(eps) = eps else { continue };
        let Some(model_id) = db::q1("SELECT id FROM models WHERE slug=?", &[&base]).map(|r| r.i64("id")) else {
            bump(res, "free_skipped_no_model", 1);
            continue;
        };
        let Some(reference) = reference_route(model_id) else {
            bump(res, "free_skipped_no_price", 1);
            continue;
        };
        for e in eps {
            // nur echte Gratis-Endpoints (Preis 0) – nie einen bezahlten Endpoint zum Gratis-Pfad zählen
            let zero = |k: &str| e.get("pricing").and_then(|p| p.get(k)).and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_f64().map(|f| f.to_string())))
                .is_some_and(|s| s.parse::<f64>().is_ok_and(|x| x == 0.0));
            if !(zero("prompt") && zero("completion")) {
                bump(res, "free_skipped_paid_endpoint", 1);
                continue;
            }
            let std_tier = e.get("service_tier").is_none_or(|t| matches!(t, Value::Null | Value::Bool(false)) || t == "");
            let Some(tag) = tag_of(e).filter(|t| !t.is_empty() && std_tier) else { continue };
            let slug = slug_of(e);
            if hard.contains(&slug) {
                continue;
            }
            let name = first_nonempty(&[
                wn.get(&slug).and_then(Value::as_str),
                LABELS.iter().find(|(k, _)| *k == slug).map(|(_, v)| *v),
                pnames.get(&slug).map(String::as_str),
                e.get("provider_name").and_then(Value::as_str),
                Some(slug.as_str()),
            ]);
            let ch = child(par, &slug, &name, children);
            let mut v = route_values(e, f);
            for c in PRICE_COLS {
                v.insert((*c).into(), reference.get(*c).cloned().unwrap_or(Value::Null));
            }
            v.insert("tier_rates".into(), Value::Null);
            v.insert("or_discount".into(), Value::Null);
            v.insert("time_pricing_route".into(), Value::Null);
            let up = format!("{id}@{tag}");
            seen.insert(write_route(model_id, ch.i64("id"), &up, &v, res));
            bump(res, "free_routes", 1);
        }
    }
    seen
}
