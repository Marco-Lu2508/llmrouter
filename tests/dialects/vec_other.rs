//! Vergleichsvektoren autocache, bedrock (rein), Netzpfade bedrock/kiro gegen Fake-Upstream, sync_prices.
use llmrouter::autocache;
use llmrouter::bedrock::{self, Entry};
use llmrouter::db::{self, RowExt};
use llmrouter::kiro as K;
use serde_json::{Value, json};

use super::util::{Diffs, mapper, client, router, table_of};
use crate::common::FakeUpstream;

pub fn autocache_vecs(vec: &Value, d: &mut Diffs) {
    for c in vec["autocache"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or("?");
        let mut p = c["in"].clone();
        let n = if c["fn"] == "an" { autocache::an(&mut p) } else { autocache::oa(&mut p) };
        d.eq(&format!("autocache[{name}].n"), &json!(n), &c["n"]);
        d.eq(&format!("autocache[{name}].out"), &p, &c["out"]);
        d.eq(&format!("autocache[{name}].has_in"), &json!(autocache::has_marker(&c["in"])), &c["has_marker_in"]);
        d.eq(&format!("autocache[{name}].has_out"), &json!(autocache::has_marker(&p)), &c["has_marker_out"]);
    }
    for (i, c) in vec["has_marker"].as_array().into_iter().flatten().enumerate() {
        d.eq(&format!("has_marker[{i}]"), &json!(autocache::has_marker(&c["in"])), &c["out"]);
    }
}

fn entry_json(e: &Entry) -> Value {
    let mut m = serde_json::Map::new();
    for (k, v) in &e.prices {
        m.insert(k.clone(), json!(v));
    }
    m.insert("_ids".into(), json!(e.ids.iter().cloned().collect::<Vec<_>>()));
    Value::Object(m)
}

/// `bedrock_region` weicht bewusst vom Python-Original ab: Der Host muss stimmen, ein passender Pfad reicht nicht.
pub fn bedrock_pure(vec: &Value, d: &mut Diffs) {
    for r in vec["bedrock_region"].as_array().into_iter().flatten() {
        let u = r[0].as_str().unwrap_or("");
        d.eq(&format!("region_of[{u}]"), &json!(bedrock::region_of(u)), &r[1]);
        d.eq(&format!("is_bedrock[{u}]"), &json!(bedrock::is_bedrock(u)), &r[2]);
    }
    for r in vec["bedrock_n"].as_array().into_iter().flatten() {
        d.eq(&format!("_n[{}]", r[0]), &json!(bedrock::norm_name(r[0].as_str().unwrap_or(""))), &r[1]);
    }
    for c in vec["bedrock_parse"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or("?");
        let t = bedrock::parse_price_file(&c["doc"]);
        d.eq(&format!("parse[{name}].keys"), &json!(t.keys().collect::<Vec<_>>()), &c["keys"]);
        let tj: serde_json::Map<String, Value> = t.iter().map(|(k, v)| (k.clone(), entry_json(v))).collect();
        d.eq(&format!("parse[{name}].table"), &Value::Object(tj), &c["table"]);
    }
    // Reihenfolge der Zusammenführung wie im Generator: claude_new, open, claude_old
    let mut m2 = bedrock::Table::new();
    for n in ["claude_new", "open", "claude_old"] {
        if let Some(c) = vec["bedrock_parse"].as_array().and_then(|a| a.iter().find(|c| c["name"] == n)) {
            for (k, v) in bedrock::parse_price_file(&c["doc"]) {
                m2.entry(k).or_insert(v);
            }
        }
    }
    d.eq("price_for.table_keys", &json!(m2.keys().collect::<Vec<_>>()), &vec["bedrock_price_for_table_keys"]);
    for c in vec["bedrock_price_for"].as_array().into_iter().flatten() {
        let got = bedrock::price_for(&m2, c["display"].as_str().unwrap_or(""), c["id"].as_str().unwrap_or(""));
        d.eq(&format!("price_for[{}|{}].key", c["display"], c["id"]), &got.as_ref().map(|(k, _)| json!(k)).unwrap_or(Value::Null), &c["key"]);
        d.eq(&format!("price_for[{}|{}].has", c["display"], c["id"]), &json!(got.is_some()), &c["has"]);
    }
    for c in vec["bedrock_route_prices"].as_array().into_iter().flatten() {
        let k = c["entry"].as_str().unwrap_or("");
        if let Some(e) = m2.get(k) {
            d.eq(&format!("route_prices[{k}]"), &bedrock::route_prices(e), &c["out"]);
        }
    }
}

pub async fn bedrock_net(vec: &Value, d: &mut Diffs) {
    for c in vec["bedrock_list_models"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or("?");
        let t = table_of(&c["routes"]);
        let fake = FakeUpstream::spawn(router(t)).await;
        bedrock::clear_price_cache();
        let map = mapper(fake.base.clone());
        let (items, err) = bedrock::list_models_via(&client(), "k-secret", c["base_url"].as_str().unwrap_or(""), &map).await;
        d.eq(&format!("bedrock.list_models[{name}].items"), &Value::Array(items), &c["items"]);
        d.eq(&format!("bedrock.list_models[{name}].error"), &json!(err), &c["error"]);
    }
    // Preis-Cache: zweiter Aufruf ohne Preisliste → gleiche Preise aus dem Cache
    let pc = &vec["bedrock_price_cache"];
    let base = "https://bedrock-runtime.eu-central-1.amazonaws.com";
    let first = &vec["bedrock_list_models"][0];
    bedrock::clear_price_cache();
    let f1 = FakeUpstream::spawn(router(table_of(&first["routes"]))).await;
    let r1 = bedrock::list_models_via(&client(), "k", base, &mapper(f1.base.clone())).await;
    let no_prices = &vec["bedrock_list_models"][1];
    let f2 = FakeUpstream::spawn(router(table_of(&no_prices["routes"]))).await;
    let r2 = bedrock::list_models_via(&client(), "k", base, &mapper(f2.base.clone())).await;
    d.eq("bedrock.price_cache.first", &json!([r1.0, r1.1]), &pc["first"]);
    d.eq("bedrock.price_cache.second", &json!([r2.0, r2.1]), &pc["second_without_prices"]);
}

fn route_dump(ids: &[(String, i64)]) -> Value {
    const COLS: [&str; 8] = ["price_in", "price_out", "price_cache_read", "price_cache_write", "price_in_long", "price_out_long", "price_cache_read_long", "price_cache_write_long"];
    let mut m = serde_json::Map::new();
    for (n, id) in ids {
        let r = db::q1("SELECT * FROM routes WHERE id=?", &[id]);
        let cols: serde_json::Map<String, Value> = COLS.iter().map(|c| (c.to_string(), r.as_ref().and_then(|r| r.get(*c)).cloned().unwrap_or(Value::Null))).collect();
        m.insert(n.clone(), Value::Object(cols));
    }
    Value::Object(m)
}

fn audit_dump() -> Value {
    Value::Array(db::q("SELECT * FROM audit ORDER BY id", &[]).iter().map(|r| json!([r.str("action"), r.str("detail"), r.opt_i64("user_id")])).collect())
}

pub async fn bedrock_sync(vec: &Value, d: &mut Diffs) {
    let s = &vec["bedrock_sync"];
    for t in ["routes", "providers", "models", "audit"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    let mut mids = Vec::new();
    for m in s["setup"]["models"].as_array().into_iter().flatten() {
        let (slug, name) = (m[0].as_str().unwrap_or(""), m[1].as_str().unwrap_or(""));
        mids.push(db::ex("INSERT INTO models(slug, name) VALUES(?, ?)", &[&slug, &name]));
    }
    let mut pids = std::collections::HashMap::new();
    for p in s["setup"]["providers"].as_array().into_iter().flatten() {
        let (n, ty, url, en) = (p[0].as_str().unwrap_or(""), p[1].as_str().unwrap_or(""), p[2].as_str().unwrap_or(""), p[3].as_i64().unwrap_or(0));
        pids.insert(n.to_string(), db::ex("INSERT INTO providers(name, type, base_url, enabled) VALUES(?, ?, ?, ?)", &[&n, &ty, &url, &en]));
    }
    let mut ids = Vec::new();
    for r in s["setup"]["routes"].as_array().into_iter().flatten() {
        let mid = mids[r["model"].as_u64().unwrap_or(0) as usize];
        let pid = pids[r["provider"].as_str().unwrap_or("")];
        let (up, key, lt, zero) = (r["upstream"].as_str().unwrap_or(""), r["key"].as_str(), r["lt"].as_i64(), 0i64);
        let id = db::ex("INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, price_key, long_threshold) VALUES(?,?,?,?,?,?,?)", &[&mid, &pid, &up, &zero, &zero, &key, &lt]);
        for (c, v) in r["cols"].as_object().into_iter().flatten() {
            let f = v.as_f64().unwrap_or(0.0);
            db::ex(&format!("UPDATE routes SET {c}=? WHERE id=?"), &[&f, &id]);
        }
        ids.push((r["name"].as_str().unwrap_or("").to_string(), id));
    }
    d.eq("sync.before", &route_dump(&ids), &s["before"]);
    let fake = FakeUpstream::spawn(router(table_of(&s["routes"]))).await;
    let map = mapper(fake.base.clone());
    bedrock::clear_price_cache();
    let res = bedrock::sync_prices_via(&client(), &map).await;
    d.eq("sync.result", &res, &s["result"]);
    d.eq("sync.after", &route_dump(&ids), &s["after"]);
    d.eq("sync.audit", &audit_dump(), &s["audit"]);
    let res2 = bedrock::sync_prices_via(&client(), &map).await;
    d.eq("sync.result2", &res2, &s["result2"]);
    bedrock::clear_price_cache();
    let empty = FakeUpstream::spawn(router(table_of(&json!({})))).await;
    let res3 = bedrock::sync_prices_via(&client(), &mapper(empty.base.clone())).await;
    d.eq("sync.result3", &res3, &s["result3_no_prices"]);
    d.eq("sync.audit_after", &audit_dump(), &s["audit_after"]);
    d.eq("sync.after3", &route_dump(&ids), &s["after3"]);
}

pub async fn kiro_net(vec: &Value, d: &mut Diffs) {
    for c in vec["kiro_list_models"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or("?");
        let t = table_of(&c["routes"]);
        let log = t.log.clone();
        let fake = FakeUpstream::spawn(router(t)).await;
        let map = mapper(fake.base.clone());
        let (items, err, good, arn) = K::models::list_models_via(&client(), Some("ksk_x"), c["base_url"].as_str().unwrap_or(""), &map).await;
        d.eq(&format!("kiro.list_models[{name}]"), &json!([items, err, good, arn]), &c["result"]);
        let l = log.lock().map(|l| l.clone()).unwrap_or_default();
        d.eq(&format!("kiro.list_models[{name}].requests"), &Value::Array(l), &c["log"]);
    }
}
