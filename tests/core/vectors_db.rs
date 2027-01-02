//! Vergleich mit Python auf einer Fixture-DB: order_routes (Reihenfolge, Meta), routes_for, record_usage (alle Spalten),
//! conv_key/conv_turn. Erwartungswerte aus tests/fixtures/core_vectors.json (gen_core_vectors.py).

use std::collections::HashMap;

use llmrouter::core::conv::{conv_key, conv_turn, Ctx, EXPLICIT_TTL};
use llmrouter::core::routing::{order_routes, routes_for, OrderOpts};
use llmrouter::core::stats::Profile;
use llmrouter::core::{now_ts, record_usage};
use llmrouter::db::{self, Row};
use llmrouter::ui::pyfmt::repr_float;
use rusqlite::types::Value as Sql;
use serde_json::Value;

use crate::fix::serial;

const VECTORS: &str = include_str!("../fixtures/core_vectors.json");

fn doc() -> Value {
    serde_json::from_str(VECTORS).expect("vectors json")
}

fn f(v: &Value) -> f64 {
    match v {
        Value::String(s) => s.parse::<f64>().unwrap_or(f64::NAN),
        other => other.as_f64().unwrap_or(f64::NAN),
    }
}

fn sql(v: &Value) -> Sql {
    match v {
        Value::Null => Sql::Null,
        Value::Bool(b) => Sql::Integer(*b as i64),
        Value::Number(n) => n.as_i64().map(Sql::Integer).unwrap_or_else(|| Sql::Real(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => Sql::Text(s.clone()),
        other => Sql::Text(other.to_string()),
    }
}

/// INSERT aus einem JSON-Objekt (Spaltenname → Wert); `skip` = Schlüssel, die nicht in die Tabelle gehören.
fn insert(table: &str, obj: &serde_json::Map<String, Value>, skip: &[&str], extra: &[(&str, Sql)]) -> i64 {
    let mut cols: Vec<String> = Vec::new();
    let mut vals: Vec<Sql> = Vec::new();
    for (k, v) in obj {
        if !skip.contains(&k.as_str()) {
            cols.push(k.clone());
            vals.push(sql(v));
        }
    }
    for (k, v) in extra {
        cols.push((*k).to_string());
        vals.push(v.clone());
    }
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    db::ex(&format!("INSERT INTO {table}({}) VALUES({})", cols.join(","), vec!["?"; cols.len()].join(",")), &refs)
}

struct Ids {
    users: HashMap<String, i64>,
    models: HashMap<String, i64>,
    routes: HashMap<String, i64>,
}

/// Fixture-DB aus der Spec der Vektoren aufbauen (wie gen_core_routing.seed()); idempotent.
fn seed(spec: &Value) -> Ids {
    db::ex("DELETE FROM usage", &[]);
    db::ex("DELETE FROM providers WHERE name LIKE 'vec-%'", &[]);
    db::ex("DELETE FROM models WHERE slug LIKE 'vec/%'", &[]);
    db::ex("DELETE FROM users WHERE email LIKE 'vec%@example.org'", &[]);
    let mut ids = Ids { users: HashMap::new(), models: HashMap::new(), routes: HashMap::new() };
    let mut provs: HashMap<String, i64> = HashMap::new();
    for u in spec["users"].as_array().into_iter().flatten() {
        let (k, email) = (u["key"].as_str().unwrap_or(""), u["email"].as_str().unwrap_or(""));
        let id = db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &"x", &"user", &1.0f64],
        );
        ids.users.insert(k.to_string(), id);
    }
    for p in spec["providers"].as_array().into_iter().flatten() {
        let o = p.as_object().cloned().unwrap_or_default();
        let mut extra: Vec<(&str, Sql)> = vec![("created_at", Sql::Real(1.0))];
        if let Some(v) = o.get("via").and_then(Value::as_str) {
            extra.push(("via_id", Sql::Integer(provs[v])));
        }
        if let Some(v) = o.get("owner").and_then(Value::as_str) {
            extra.push(("owner_user_id", Sql::Integer(ids.users[v])));
        }
        let id = insert("providers", &o, &["via", "owner"], &extra);
        provs.insert(o["name"].as_str().unwrap_or("").to_string(), id);
    }
    for m in spec["models"].as_array().into_iter().flatten() {
        let slug = m["slug"].as_str().unwrap_or("");
        let id = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,1.0)", &[&slug, &slug, &"vec"]);
        ids.models.insert(slug.to_string(), id);
    }
    let mut meta: HashMap<String, (String, String)> = HashMap::new();
    for r in spec["routes"].as_array().into_iter().flatten() {
        let o = r.as_object().cloned().unwrap_or_default();
        let (key, model, prov) = (o["key"].as_str().unwrap_or(""), o["model"].as_str().unwrap_or(""), o["provider"].as_str().unwrap_or(""));
        let extra = [("model_id", Sql::Integer(ids.models[model])), ("provider_id", Sql::Integer(provs[prov]))];
        let id = insert("routes", &o, &["key", "model", "provider"], &extra);
        ids.routes.insert(key.to_string(), id);
        meta.insert(key.to_string(), (model.to_string(), prov.to_string()));
    }
    let now = now_ts();
    for u in spec["usage"].as_array().into_iter().flatten() {
        let o = u.as_object().cloned().unwrap_or_default();
        let key = o["route"].as_str().unwrap_or("");
        let ts = now - o["ago"].as_f64().unwrap_or(0.0);
        let (model, prov) = &meta[key];
        let extra = [
            ("ts", Sql::Real(ts)),
            ("month", Sql::Text(llmrouter::core::month_of(Some(ts)))),
            ("model", Sql::Text(model.clone())),
            ("route_id", Sql::Integer(ids.routes[key])),
            ("provider", Sql::Text(prov.clone())),
        ];
        insert("usage", &o, &["route", "ago"], &extra);
    }
    ids
}

fn profile(p: &Value) -> Profile {
    Profile {
        prompt: p["prompt"].as_i64().unwrap_or(0),
        prefix: p["prefix"].as_i64().unwrap_or(0),
        out: p["out"].as_i64().unwrap_or(0),
        cc: p["cc"].as_bool().unwrap_or(false),
        rate: p["rate"].as_f64().unwrap_or(0.95),
        rate_src: "",
        raw: 0,
    }
}

fn id_of(ids: &Ids, k: &Value) -> Option<i64> {
    k.as_str().map(|s| ids.routes[s])
}

#[test]
fn order_routes_match_python() {
    let _g = serial();
    let d = doc();
    let ids = seed(&d["fixture"]);
    let key_of: HashMap<i64, String> = ids.routes.iter().map(|(k, v)| (*v, k.clone())).collect();
    let cases = d["order"].as_array().expect("order");
    assert!(cases.len() >= 15, "zu wenige order_routes-Vektoren: {}", cases.len());
    let mut fails: Vec<String> = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap_or("?");
        llmrouter::core::reset_caches();
        let a = &c["args"];
        let prof = a.get("prof").filter(|p| p.is_object()).map(profile);
        let ctx = a.get("ctx").filter(|x| x.is_object()).map(|x| Ctx {
            warm: id_of(&ids, &x["warm"]),
            gap: x["gap"].as_f64(),
            ur: x["ur"].as_object().map(|m| m.iter().map(|(k, v)| (ids.routes[k.as_str()], v.as_f64().unwrap_or(0.0))).collect()).unwrap_or_default(),
            turn: x["turn"].as_i64().unwrap_or(1),
            cc_ttl: EXPLICIT_TTL,
        });
        let o = OrderOpts {
            sort: a["sort"].as_str(),
            prefs: a.get("prefs"),
            prof: prof.as_ref(),
            tier: a["tier"].as_str(),
            warm_route: id_of(&ids, &a["warm_route"]),
            probe: a["probe"].as_bool().unwrap_or(false),
            ctx: ctx.as_ref(),
            no_fallback: false,
        };
        let rs = routes_for(ids.models[c["model"].as_str().unwrap_or("")], None, None);
        let (ordered, meta) = order_routes(rs, &o);
        let e = &c["expect"];
        let got: Vec<String> = ordered.iter().map(|r| key_of[&r.route_id].clone()).collect();
        let want: Vec<String> = e["order"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
        if got != want {
            fails.push(format!("{name}: Reihenfolge rust={got:?} python={want:?}"));
        }
        let mut sick: Vec<String> = meta.sick.iter().map(|i| key_of[i].clone()).collect();
        sick.sort();
        let want_sick: Vec<String> = e["sick"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
        if sick != want_sick {
            fails.push(format!("{name}: sick rust={sick:?} python={want_sick:?}"));
        }
        if meta.sticky != e["sticky"].as_bool().unwrap_or(false) {
            fails.push(format!("{name}: sticky rust={}", meta.sticky));
        }
        if meta.probe.map(|i| key_of[&i].clone()).as_deref() != e["probe"].as_str() {
            fails.push(format!("{name}: probe rust={:?} python={}", meta.probe, e["probe"]));
        }
        if meta.sort != e["sort"].as_str().unwrap_or("") {
            fails.push(format!("{name}: sort rust={} python={}", meta.sort, e["sort"]));
        }
        for (what, got_map, want) in [("cost", &meta.cost, &e["cost"]), ("total", &meta.total, &e["total"])] {
            let want_map = want.as_object().cloned().unwrap_or_default();
            if got_map.len() != want_map.len() {
                fails.push(format!("{name}: {what} Anzahl rust={} python={}", got_map.len(), want_map.len()));
            }
            for (k, v) in &want_map {
                match got_map.get(&ids.routes[k.as_str()]) {
                    Some(g) if g.to_bits() == f(v).to_bits() => {}
                    other => fails.push(format!("{name}: {what}[{k}] rust={other:?} python={v}")),
                }
            }
        }
    }
    assert!(fails.is_empty(), "{} Abweichungen:\n{}", fails.len(), fails.join("\n"));
}

#[test]
fn routes_for_match_python() {
    let _g = serial();
    let d = doc();
    let ids = seed(&d["fixture"]);
    let cases = d["routes_for"].as_array().expect("routes_for");
    let key_of: HashMap<i64, String> = ids.routes.iter().map(|(k, v)| (*v, k.clone())).collect();
    let mut fails: Vec<String> = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap_or("?");
        let user: Option<Row> = c["user"].as_str().map(|u| {
            let mut r = Row::new();
            r.insert("id".into(), Value::from(ids.users[u]));
            r
        });
        let rs = routes_for(ids.models[c["model"].as_str().unwrap_or("")], c["provider_type"].as_str(), user.as_ref());
        let want = c["rows"].as_array().cloned().unwrap_or_default();
        let got_keys: Vec<String> = rs.iter().map(|r| key_of[&r.route_id].clone()).collect();
        let want_keys: Vec<String> = want.iter().filter_map(|w| w["key"].as_str().map(String::from)).collect();
        if got_keys != want_keys {
            fails.push(format!("{name}: Routen rust={got_keys:?} python={want_keys:?}"));
            continue;
        }
        for (r, w) in rs.iter().zip(&want) {
            let k = &key_of[&r.route_id];
            let checks: Vec<(&str, Value, &Value)> = vec![
                ("pname", Value::from(r.pname.clone()), &w["pname"]),
                ("plabel", r.plabel.clone().map(Value::from).unwrap_or(Value::Null), &w["plabel"]),
                ("ptype", Value::from(r.ptype.clone()), &w["ptype"]),
                ("base_url", Value::from(r.base_url.clone()), &w["base_url"]),
                ("time_pricing", r.time_pricing.clone().map(Value::from).unwrap_or(Value::Null), &w["time_pricing"]),
                ("ptie", Value::from(r.ptie), &w["ptie"]),
                ("ppin", Value::from(r.ppin), &w["ppin"]),
                ("priority", Value::from(r.priority), &w["priority"]),
                ("mslug", Value::from(r.mslug.clone()), &w["mslug"]),
                ("pdc", r.pdc.clone().map(Value::from).unwrap_or(Value::Null), &w["pdc"]),
                ("pzdr", r.pzdr.map(Value::from).unwrap_or(Value::Null), &w["pzdr"]),
                ("msp", r.supported_params.clone().map(Value::from).unwrap_or(Value::Null), &w["msp"]),
                ("enabled", Value::from(r.enabled), &w["enabled"]),
                ("price_in", Value::from(repr_float(r.price_in)), &w["price_in"]),
                ("price_out", Value::from(repr_float(r.price_out)), &w["price_out"]),
                ("or_fee", r.or_fee.map(|x| Value::from(repr_float(x))).unwrap_or(Value::Null), &w["or_fee"]),
                ("via", Value::from(r.via_id.is_some()), &w["via"]),
                ("powner", Value::from(r.powner.is_some()), &w["powner"]),
            ];
            for (field, got, want) in checks {
                if &got != want {
                    fails.push(format!("{name}/{k}.{field}: rust={got} python={want}"));
                }
            }
        }
    }
    assert!(fails.is_empty(), "{} Abweichungen:\n{}", fails.len(), fails.join("\n"));
}

/// Typisierter Spaltenwert wie `enc()` im Generator: ["i", n] | ["f", repr] | ["s", text] | null.
fn check_cell(got: &Value, want: &Value) -> bool {
    match (want.get(0).and_then(Value::as_str), got) {
        (None, Value::Null) => want.is_null(),
        (Some("i"), Value::Number(n)) => n.as_i64().is_some() && n.as_i64() == want[1].as_i64(),
        (Some("f"), Value::Number(n)) => n.is_f64() && n.as_f64().map(f64::to_bits) == Some(f(&want[1]).to_bits()),
        (Some("s"), Value::String(s)) => Some(s.as_str()) == want[1].as_str(),
        _ => false,
    }
}

#[test]
fn record_usage_rows_match_python() {
    let _g = serial();
    let d = doc();
    let cases = d["usage"].as_array().expect("usage");
    assert!(cases.len() >= 10, "zu wenige record_usage-Vektoren: {}", cases.len());
    let mut fails: Vec<String> = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap_or("?");
        db::ex("DELETE FROM usage", &[]);
        let id = record_usage(c["kw"].as_object().cloned().unwrap_or_default());
        let Some(row) = db::q1("SELECT * FROM usage WHERE id=?", &[&id]) else {
            fails.push(format!("{name}: keine Zeile geschrieben"));
            continue;
        };
        let want = c["row"].as_object().cloned().unwrap_or_default();
        for (k, w) in &want {
            let g = row.get(k).cloned().unwrap_or(Value::Null);
            if !check_cell(&g, w) {
                fails.push(format!("{name}.{k}: rust={g} python={w}"));
            }
        }
        // nach dem Python-Stand dazugekommen: department_id (Kostenstelle), required_geo (Datenresidenz),
        // blocked_models (Modell-Sperren), endpoint (eigener Endpoint des Requests), sub_key_id (Ephemeral Key)
        const RUST_ONLY: &[&str] = &["id", "endpoint", "sub_key_id", "department_id", "required_geo", "blocked_models", "fee_cost", "cost_fees", "web_search_calls", "container_sessions", "image_calls", "advisor_calls", "compaction_calls", "image_out_tokens", "file_search_calls"];
        for k in row.keys().filter(|k| !RUST_ONLY.contains(&k.as_str()) && !want.contains_key(*k)) {
            fails.push(format!("{name}: Spalte {k} nur in Rust"));
        }
    }
    db::ex("DELETE FROM usage", &[]);
    assert!(fails.is_empty(), "{} Abweichungen:\n{}", fails.len(), fails.join("\n"));
}

#[test]
fn conv_key_and_turn_match_python() {
    let _g = serial();
    let d = doc();
    let mut fails: Vec<String> = Vec::new();
    for c in d["conv"].as_array().expect("conv") {
        let name = c["name"].as_str().unwrap_or("?");
        let (slug, ep) = (c["slug"].as_str().unwrap_or(""), c["endpoint"].as_str().unwrap_or("chat"));
        let key = conv_key(c["user_id"].as_i64(), slug, Some(&c["body"]), ep);
        if key.as_deref() != c["key"].as_str() {
            fails.push(format!("{name}: key rust={key:?} python={}", c["key"]));
        }
        let turn = conv_turn(Some(&c["body"]), ep);
        if Some(turn) != c["turn"].as_i64() {
            fails.push(format!("{name}: turn rust={turn} python={}", c["turn"]));
        }
    }
    assert!(fails.is_empty(), "{} Abweichungen:\n{}", fails.len(), fails.join("\n"));
}
