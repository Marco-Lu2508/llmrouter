//! `:batch`-Routen und Aliase (Python `_sync_batch`, `_sync_aliases`).

use std::collections::{BTreeSet, HashMap};

use rusqlite::ToSql;
use serde_json::{json, Map, Value};

use super::dec::Dec;
use super::util::{first_nonempty, now, quant_of, sqlv, tag_of};
use super::{base, child, get_json, model, per_m, route_values, CONCURRENCY, FOUR_BIT, LABELS};
use crate::db::{self, Row, RowExt};
use crate::pyjson;

const ONLY_BATCH: &str = "\"_only\": \"batch\"";

/// Endpoint mit Tag und Standard-Tier (Python: `tag` gesetzt, `service_tier` in (None, "standard")).
fn batch_ep_ok(e: &Value) -> bool {
    e.is_object()
        && tag_of(e).is_some()
        && matches!(e.get("service_tier"), None | Some(Value::Null) | Some(Value::String(_)))
        && e.get("service_tier").and_then(Value::as_str).is_none_or(|t| t == "standard")
}

/// Batch-Preise je `<modell>@<tag>`: Endpoint aus `/models/<id>:batch/endpoints`.
struct Found {
    up: String,
    base: String,
    ep: Value,
    price: Value,
}

/// `:batch`-Varianten: Batch-Preise je Anbieter an unsere Route (gleicher Tag) hängen; Batch-Anbieter ohne normale
/// Route → eigene nur-Batch-Route (nur an Modellen, die es bei uns schon gibt). → Anzahl batch-fähiger Routen.
#[allow(clippy::too_many_arguments)] // Signatur 1:1 wie Python `_sync_batch`
pub async fn sync_batch(
    client: &reqwest::Client,
    all_models: &[Value],
    par: &Row,
    f: Dec,
    children: &mut HashMap<String, Row>,
    names: &Map<String, Value>,
    hard: &BTreeSet<String>,
    no4: bool,
) -> i64 {
    use futures::stream::{self, StreamExt};
    let by_id: HashMap<&str, &Value> =
        all_models.iter().filter_map(|m| m.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()).map(|id| (id, m))).collect();
    let ids: Vec<String> = all_models
        .iter()
        .filter_map(|m| m.get("id").and_then(Value::as_str))
        .filter(|s| s.ends_with(":batch"))
        .map(str::to_string)
        .collect();
    let fetched: Vec<(String, Option<Vec<Value>>)> = stream::iter(ids)
        .map(|mid| async move {
            let d = get_json(client, &format!("{}/models/{mid}/endpoints", base())).await;
            let eps = d.as_ref().and_then(|d| d.get("data")).and_then(|d| d.get("endpoints")).and_then(Value::as_array).cloned();
            (mid, eps)
        })
        .buffered(CONCURRENCY)
        .collect()
        .await;
    let mut found: Vec<Found> = Vec::new();
    let mut failed = false;
    for (mid, eps) in fetched {
        let Some(eps) = eps else {
            failed = true;
            continue;
        };
        let bm = mid[..mid.len() - ":batch".len()].to_string();
        for e in eps {
            if !batch_ep_ok(&e) {
                continue;
            }
            let pr = e.get("pricing").cloned().unwrap_or(Value::Null);
            let (pin, pout) = (per_m(pr.get("prompt"), f), per_m(pr.get("completion"), f));
            let (Some(pin), Some(pout)) = (pin, pout) else { continue }; // nie mit 0 $ anlegen
            let num = |x: Option<f64>| x.map(Value::from).unwrap_or(Value::Null);
            let price = json!({"in": pin, "out": pout, "cache_read": num(per_m(pr.get("input_cache_read"), f)),
                               "cache_write": num(per_m(pr.get("input_cache_write"), f))});
            let up = format!("{bm}@{}", tag_of(&e).unwrap_or_default());
            let item = Found { up: up.clone(), base: bm.clone(), ep: e, price };
            match found.iter_mut().find(|x| x.up == up) {
                Some(x) => *x = item, // Python-Dict: später gewinnt, Position bleibt
                None => found.push(item),
            }
        }
    }
    let pid = par.i64("id");
    let rows = db::q(
        "SELECT r.id, r.upstream_model, r.or_batch, r.tier_rates, r.enabled FROM routes r JOIN providers p ON p.id=r.provider_id \
         WHERE p.via_id=?",
        &[&pid],
    );
    let is_only = |r: &Row| r.opt_str("tier_rates").unwrap_or("").contains(ONLY_BATCH);
    let have: BTreeSet<String> = rows.iter().filter(|r| !is_only(r)).map(|r| r.str("upstream_model").to_string()).collect();
    let mut keep: BTreeSet<i64> = BTreeSet::new();
    const COLS: [&str; 9] =
        ["price_in", "price_out", "price_cache_read", "price_cache_write", "tier_rates", "or_batch", "quant", "context_length", "max_output"];
    for it in &found {
        if have.contains(&it.up) {
            continue;
        }
        let e = &it.ep;
        let slug = tag_of(e).unwrap_or_default().split('/').next().unwrap_or("").to_string();
        let m = by_id.get(it.base.as_str()).copied();
        if hard.contains(&slug) || m.is_none() || (no4 && FOUR_BIT.contains(&quant_of(e).as_str())) {
            continue;
        }
        let Some(m) = m else { continue };
        let Some(model_id) = model(m, "existing").0 else { continue }; // nie neue Modelle nur für Batch anlegen
        let label = first_nonempty(&[
            names.get(slug.as_str()).and_then(Value::as_str),
            LABELS.iter().find(|(k, _)| *k == slug).map(|(_, v)| *v),
            e.get("provider_name").and_then(Value::as_str),
            Some(slug.as_str()),
        ]);
        let ch = child(par, &slug, &label, children);
        let mut v = route_values(e, f);
        v.insert("tier_rates".into(), Value::from(pyjson::dumps_opts(&json!({"_only": "batch"}), true, false)));
        v.insert("or_batch".into(), Value::from(pyjson::dumps_opts(&it.price, true, true)));
        v.insert("context_length".into(), e.get("context_length").cloned().unwrap_or(Value::Null));
        v.insert("max_output".into(), e.get("max_completion_tokens").cloned().unwrap_or(Value::Null));
        let vals: Vec<Box<dyn ToSql>> = COLS.iter().map(|c| sqlv(v.get(*c).unwrap_or(&Value::Null))).collect();
        let refs: Vec<&dyn ToSql> = vals.iter().map(|b| b.as_ref()).collect();
        let cid = ch.i64("id");
        let row = db::q1("SELECT id FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?", &[&model_id, &cid, &it.up]);
        if let Some(r) = row {
            let rid = r.i64("id");
            let set: Vec<String> = COLS.iter().map(|c| format!("{c}=?")).collect();
            let sql = format!("UPDATE routes SET {}, enabled=1, sync_off=NULL WHERE id=?", set.join(", "));
            let mut args = refs.clone();
            args.push(&rid);
            db::ex(&sql, &args);
            keep.insert(rid);
        } else {
            let marks: Vec<&str> = COLS.iter().map(|_| "?").collect();
            let sql = format!(
                "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, {}) VALUES(?,?,?,0,1,{})",
                COLS.join(", "),
                marks.join(",")
            );
            let mut args: Vec<&dyn ToSql> = vec![&model_id, &cid, &it.up];
            args.extend(refs);
            keep.insert(db::ex(&sql, &args));
        }
    }
    for r in &rows {
        // nur-Batch-Routen, die OpenRouter nicht mehr anbietet → aus
        if is_only(r) && !keep.contains(&r.i64("id")) && r.bool("enabled") && !failed {
            db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&now(), &r.i64("id")]);
        }
    }
    let mut n = keep.len() as i64;
    for r in rows.iter().filter(|r| !is_only(r)) {
        let v = found.iter().find(|x| x.up == r.str("upstream_model")).map(|x| &x.price);
        let old = r.opt_str("or_batch").filter(|s| !s.is_empty());
        if v.is_none() && failed && old.is_some() {
            continue; // Abruf gescheitert → alten Batch-Preis behalten
        }
        let nv: Option<String> = v.map(|p| pyjson::dumps_opts(p, true, true));
        if nv.as_deref() != r.opt_str("or_batch") {
            db::ex("UPDATE routes SET or_batch=? WHERE id=?", &[&nv, &r.i64("id")]);
        }
        n += i64::from(v.is_some());
    }
    n
}

/// `'~openai/gpt-sol-latest'` u. ä. zeigen immer aufs neueste Modell der Familie (alias_target) → als Alias an unser
/// Zielmodell hängen und vom alten entfernen. → Anzahl gesetzter Aliase.
pub fn sync_aliases(all_models: &[Value]) -> i64 {
    let mut n = 0;
    let split = |s: &str| -> Vec<String> { s.split(',').map(str::trim).filter(|a| !a.is_empty()).map(str::to_string).collect() };
    for m in all_models {
        let Some(mid) = m.get("id").and_then(Value::as_str).filter(|s| s.starts_with('~')) else { continue };
        let alias = mid.to_lowercase();
        let tgt = m.get("alias_target").and_then(|t| t.get("slug")).and_then(Value::as_str).filter(|s| !s.is_empty());
        let tid = tgt.and_then(|t| model(&json!({"id": t}), "existing").0);
        let like = format!("%{alias}%");
        for row in db::q("SELECT id, aliases FROM models WHERE LOWER(COALESCE(aliases,'')) LIKE ?", &[&like]) {
            let cur = split(row.opt_str("aliases").unwrap_or(""));
            if Some(row.i64("id")) != tid && cur.iter().any(|a| a.to_lowercase() == alias) {
                let rest: Vec<String> = cur.iter().filter(|a| a.to_lowercase() != alias).cloned().collect();
                let nv: Option<String> = if rest.is_empty() { None } else { Some(rest.join(", ")) };
                db::ex("UPDATE models SET aliases=? WHERE id=?", &[&nv, &row.i64("id")]);
            }
        }
        if let Some(tid) = tid {
            let cur = split(db::q1("SELECT aliases FROM models WHERE id=?", &[&tid]).as_ref().and_then(|r| r.opt_str("aliases")).unwrap_or(""));
            if !cur.iter().any(|a| a.to_lowercase() == alias) {
                let mut all = cur.clone();
                all.push(mid.to_string());
                db::ex("UPDATE models SET aliases=? WHERE id=?", &[&all.join(", "), &tid]);
            }
            n += 1;
        }
    }
    n
}
