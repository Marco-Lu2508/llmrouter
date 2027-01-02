//! Text-Routen eines OpenRouter-Zugangs (Python `_sync_one`, Schleife über die Modelle): Standard-Endpoints,
//! Tier-Varianten (Flex/Priority/Ultrafast), Ausschlüsse, Anbieter-Statistik mit Website-Namen.

use std::collections::{BTreeSet, HashMap};

use rusqlite::ToSql;
use serde_json::{json, Map, Value};

use super::dec::Dec;
use super::util::{bump, first_nonempty, quant_of, slug_of, sqlv, tag_base, tag_of};
use super::{child, direct_slugs_for, endpoint_ok, model, or_tier, route_values, FOUR_BIT, LABELS};
use crate::db::{self, Row, RowExt};
use crate::pyjson;

/// Eingaben des Textabgleichs (Zugang, Gebühr, Ausschlüsse, Umfang).
pub struct Ctx<'a> {
    pub par: &'a Row,
    pub f: Dec,
    pub soft: &'a BTreeSet<String>,
    pub hard: &'a BTreeSet<String>,
    pub scope: &'a str,
    pub no4: bool,
}

/// Ergebnis: gesehene Routen, vollständig geladene und gelistete Modelle, Anbieter-Statistik.
#[derive(Default)]
pub struct TextOut {
    pub seen: BTreeSet<i64>,
    pub loaded: BTreeSet<String>,
    pub listed: BTreeSet<String>,
    pub pst: Map<String, Value>,
}

/// Spalten, die ein Routen-Upsert setzt (Python `cols` in `_sync_one`).
const ROUTE_COLS: &[&str] = &[
    "price_in", "price_out", "price_cache_read", "price_cache_write", "long_threshold", "price_in_long", "price_out_long",
    "price_cache_read_long", "price_cache_write_long", "quant", "context_length", "max_output", "params", "tier_rates",
    "or_status", "or_uptime", "implicit_cache", "max_prompt", "time_pricing_route", "or_discount",
];

/// Tier-Eintrag `{tag, in, out, cache_read, cache_write}` für `tier_rates` (Python `tier_entry`).
pub fn tier_entry(e: &Value, f: Dec) -> Value {
    let v = route_values(e, f);
    let g = |k: &str| v.get(k).cloned().unwrap_or(Value::Null);
    json!({"tag": e.get("tag").cloned().unwrap_or(Value::Null), "in": g("price_in"), "out": g("price_out"),
           "cache_read": g("price_cache_read"), "cache_write": g("price_cache_write")})
}

/// Preis angegeben und nicht negativ?
fn known_price(v: Option<&Value>) -> bool {
    super::values::dec_of(v).is_some_and(|d| d.is_pos() || d.is_zero())
}

/// Route anlegen oder aktualisieren; ein vom Sync abgeschalteter Eintrag kommt wieder an. → Route-ID.
pub fn write_route(model_id: i64, child_id: i64, up: &str, v: &Map<String, Value>, res: &mut Map<String, Value>) -> i64 {
    let vals: Vec<Box<dyn ToSql>> = ROUTE_COLS.iter().map(|c| sqlv(v.get(*c).unwrap_or(&Value::Null))).collect();
    let refs: Vec<&dyn ToSql> = vals.iter().map(|b| b.as_ref()).collect();
    let row = db::q1("SELECT * FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?", &[&model_id, &child_id, &up]);
    if let Some(r) = row {
        let rid = r.i64("id");
        let (ni, no) = (v.get("price_in").and_then(Value::as_f64), v.get("price_out").and_then(Value::as_f64));
        if (r.opt_f64("price_in"), r.opt_f64("price_out")) != (ni, no) {
            bump(res, "price_changes", 1);
        }
        let set: Vec<String> = ROUTE_COLS.iter().map(|c| format!("{c}=?")).collect();
        let sql = format!(
            "UPDATE routes SET {}, enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL WHERE id=?",
            set.join(", ")
        );
        let mut args = refs.clone();
        args.push(&rid);
        db::ex(&sql, &args);
        return rid;
    }
    let marks: Vec<&str> = ROUTE_COLS.iter().map(|_| "?").collect();
    let sql = format!(
        "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, {}) VALUES(?,?,?,0,1,{})",
        ROUTE_COLS.join(", "),
        marks.join(",")
    );
    let mut args: Vec<&dyn ToSql> = vec![&model_id, &child_id, &up];
    args.extend(refs);
    let rid = db::ex(&sql, &args);
    bump(res, "new_routes", 1);
    rid
}

/// Läuft das Modell bei uns schon normal (aktive Route, nicht nur-Tier/-Batch)?
fn runs_normally(model_id: Option<i64>) -> bool {
    let Some(id) = model_id else { return false };
    db::q1(
        "SELECT 1 FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.model_id=? AND r.enabled=1 \
         AND p.enabled=1 AND COALESCE(r.tier_rates,'') NOT LIKE '%\"_only\"%'",
        &[&id],
    )
    .is_some()
}

/// Alle Modelle mit vollständig geladener Endpoint-Liste abgleichen.
pub fn text_routes(
    cx: &Ctx,
    results: &[(Value, Option<Vec<Value>>)],
    pnames: &HashMap<String, String>,
    wn: &Map<String, Value>,
    children: &mut HashMap<String, Row>,
    res: &mut Map<String, Value>,
) -> TextOut {
    let mut out = TextOut {
        listed: results.iter().filter_map(|(m, _)| m.get("id").and_then(Value::as_str).map(str::to_string)).collect(),
        ..Default::default()
    };
    let (f, soft, hard, no4) = (cx.f, cx.soft, cx.hard, cx.no4);
    let four = |e: &Value| no4 && FOUR_BIT.contains(&quant_of(e).as_str());
    for (m, eps) in results {
        let mid = m.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        let Some(eps) = eps else {
            bump(res, "models_failed", 1);
            continue;
        };
        bump(res, "models", 1);
        out.loaded.insert(mid.clone());
        let good: Vec<&Value> = eps.iter().filter(|e| endpoint_ok(e, false) && !four(e)).collect();
        // Flex/Priority/Ultrafast an den Standard-Endpoint desselben Anbieters hängen; ohne Standard: eigene Route
        let base_tags: BTreeSet<String> = good.iter().filter_map(|e| tag_of(e)).collect();
        let mut tier_of: HashMap<String, Map<String, Value>> = HashMap::new();
        let mut only: Vec<(&'static str, &Value)> = Vec::new();
        for e in eps {
            if !endpoint_ok(e, true) || four(e) {
                continue;
            }
            let Some(lt) = e.get("service_tier").and_then(Value::as_str).and_then(or_tier) else { continue };
            let base = tag_base(&tag_of(e).unwrap_or_default());
            if base_tags.contains(&base) {
                tier_of.entry(base).or_default().entry(lt.to_string()).or_insert_with(|| tier_entry(e, f));
            } else {
                only.push((lt, e));
            }
        }
        let mut all: Vec<(&Value, Option<&'static str>)> = good.iter().map(|e| (*e, None)).collect();
        all.extend(only.iter().map(|(lt, e)| (*e, Some(*lt))));
        for (e, _) in &all {
            let slug = slug_of(e);
            let name = first_nonempty(&[
                wn.get(&slug).and_then(Value::as_str),
                LABELS.iter().find(|(k, _)| *k == slug).map(|(_, v)| *v),
                pnames.get(&slug).map(String::as_str),
                e.get("provider_name").and_then(Value::as_str),
                Some(slug.as_str()),
            ]);
            let st = out.pst.entry(slug.clone()).or_insert_with(|| {
                json!({"name": name, "endpoints": 0, "models": 0, "excluded": hard.contains(&slug), "direct": soft.contains(&slug)})
            });
            if let Some(o) = st.as_object_mut() {
                let n = o.get("endpoints").and_then(Value::as_i64).unwrap_or(0);
                o.insert("endpoints".into(), Value::from(n + 1));
            }
        }
        let have = if soft.is_empty() { BTreeSet::new() } else { direct_slugs_for(model(m, "existing").0) };
        let mut use_eps = all;
        use_eps.retain(|(e, _)| {
            let sl = slug_of(e);
            !hard.contains(&sl) && !(soft.contains(&sl) && have.contains(&sl))
        });
        if use_eps.is_empty() {
            continue;
        }
        // nur Fast/Flex-Varianten übrig → nur an Modelle hängen, die schon normal laufen
        if use_eps.iter().all(|(e, _)| e.get("service_tier").is_some_and(super::util::truthy)) && !runs_normally(model(m, "existing").0) {
            continue;
        }
        let (model_id, created) = model(m, cx.scope);
        let Some(model_id) = model_id else { continue };
        if created {
            bump(res, "new_models", 1);
        }
        let mut counted: BTreeSet<String> = BTreeSet::new();
        for (e, only_lt) in use_eps {
            let slug = slug_of(e);
            let name = out.pst.get(&slug).and_then(|s| s.get("name")).and_then(Value::as_str).unwrap_or(&slug).to_string();
            let ch = child(cx.par, &slug, &name, children);
            if counted.insert(slug.clone())
                && let Some(o) = out.pst.get_mut(&slug).and_then(Value::as_object_mut)
            {
                let n = o.get("models").and_then(Value::as_i64).unwrap_or(0);
                o.insert("models".into(), Value::from(n + 1));
            }
            // Preis fehlt oder ist negativ („variabel“): nie als kostenlos übernehmen. 0 heißt dagegen wirklich gratis.
            if only_lt.is_none() && !["prompt", "completion"].iter().all(|k| known_price(e.get("pricing").and_then(|p| p.get(*k)))) {
                bump(res, "no_price", 1);
                continue;
            }
            let up = format!("{mid}@{}", tag_of(e).unwrap_or_default());
            let mut v = route_values(e, f);
            match only_lt {
                Some(lt) => {
                    let tr = json!({"_only": lt, lt: tier_entry(e, f)});
                    v.insert("tier_rates".into(), Value::from(pyjson::dumps_opts(&tr, true, false)));
                    bump(res, "tier_variants", 1);
                }
                None => {
                    let tv = tier_of.get(&tag_of(e).unwrap_or_default()).cloned().unwrap_or_default();
                    let n = tv.len() as i64;
                    let tr = if tv.is_empty() { Value::Null } else { Value::from(pyjson::dumps_opts(&Value::Object(tv), true, false)) };
                    v.insert("tier_rates".into(), tr);
                    bump(res, "tier_variants", n);
                }
            }
            out.seen.insert(write_route(model_id, ch.i64("id"), &up, &v, res));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_prices_are_not_free() {
        for (v, ok) in [(json!("0"), true), (json!("0.000003"), true), (json!("-1"), false), (json!(null), false), (json!("x"), false)] {
            assert_eq!(known_price(Some(&v)), ok, "{v}");
        }
        assert!(!known_price(None));
    }
}
