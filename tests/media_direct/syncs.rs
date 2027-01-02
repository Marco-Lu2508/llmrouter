//! Abgleich (sync_openai/google/meta/xiaomi/deepinfra): Python- und Rust-Sync gegen dieselben festen HTTP-Antworten,
//! danach muss der DB-Stand (models/routes) und das Ergebnis-Dict gleich sein (tests/fixtures/gen_media_direct_sync.py).
use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use llmrouter::db::{self, RowExt};
use llmrouter::media_direct as md;
use llmrouter::openrouter::util::{now, sqlv};
use llmrouter::security;
use serde_json::{Map, Value};

use super::vectors::{all, dump};
use crate::common::{FakeUpstream, init_env};

const MODEL_COLS: &str = "slug,name,author,description,enabled,output_modalities,input_modalities,aliases,supported_params,reasoning_info,created_at";
const ROUTE_COLS: &str = "upstream_model,priority,enabled,price_in,price_out,price_cache_read,price_cache_write,context_length,max_output,audio_ok,\
price_change_at,price_in_next,price_out_next,price_cache_read_next,long_threshold,price_in_long,price_out_long,price_cache_read_long,\
media_pricing,deprecated_at,sync_off";

type Resp = Arc<HashMap<String, (u16, Value)>>;

async fn serve(State(r): State<Resp>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let tok = req.uri().query().and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("pageToken=")).map(str::to_string));
    let mut keys = Vec::new();
    if let Some(t) = tok {
        keys.push(format!("{path}?pageToken={t}"));
    }
    keys.push(path);
    for k in keys {
        if let Some((st, j)) = r.get(&k) {
            return (StatusCode::from_u16(*st).unwrap_or(StatusCode::OK), axum::Json(j.clone())).into_response();
        }
    }
    (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"detail": "unbekannt"}))).into_response()
}

fn near_now(v: &Value) -> bool {
    v.as_f64().is_some_and(|x| (x - now()).abs() < 3600.0)
}

fn norm_pricing(s: &str) -> String {
    let re = regex::Regex::new(r#""di_ts": ([0-9.e+-]+)"#).expect("regex");
    re.replace_all(s, |c: &regex::Captures| {
        if c[1].parse::<f64>().is_ok_and(|x| (x - now()).abs() < 3600.0) { "\"di_ts\": \"NOW\"".to_string() } else { c[0].to_string() }
    })
    .to_string()
}

fn rows_to(cols: &str, rows: Vec<db::Row>, extra: &[&str]) -> Vec<Value> {
    rows.into_iter()
        .map(|r| {
            let mut m = Map::new();
            for k in extra.iter().copied().chain(cols.split(',')) {
                let mut v = r.get(k).cloned().unwrap_or(Value::Null);
                if (k == "created_at" || k == "sync_off") && near_now(&v) {
                    v = Value::from("NOW");
                }
                if k == "media_pricing"
                    && let Some(s) = v.as_str() {
                        v = Value::from(norm_pricing(s));
                    }
                m.insert(k.to_string(), v);
            }
            Value::Object(m)
        })
        .collect()
}

pub fn dump_db() -> Value {
    let models = rows_to(MODEL_COLS, db::q(&format!("SELECT {MODEL_COLS} FROM models ORDER BY slug"), &[]), &[]);
    let routes = rows_to(
        ROUTE_COLS,
        db::q("SELECT m.slug AS slug, p.name AS provider, r.* FROM routes r JOIN models m ON m.id=r.model_id JOIN providers p ON p.id=r.provider_id ORDER BY m.slug, r.upstream_model, p.name", &[]),
        &["slug", "provider"],
    );
    serde_json::json!({"models": models, "routes": routes})
}

fn resp_map(v: &Value) -> Resp {
    Arc::new(v.as_object().into_iter().flatten().map(|(k, r)| (k.clone(), (r["status"].as_u64().unwrap_or(200) as u16, r["json"].clone()))).collect())
}

fn setup(steps: &Value, base: &str) -> HashMap<String, i64> {
    let mut ids = HashMap::new();
    for st in steps.as_array().into_iter().flatten() {
        let boxed: Vec<_> = st["args"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|a| match a.as_str() {
                Some(s) if s.starts_with("ENC:") => sqlv(&Value::from(security::encrypt(&s[4..]))),
                Some(s) if s.starts_with('@') => sqlv(&Value::from(ids.get(&s[1..]).copied().unwrap_or(0))),
                Some(s) => sqlv(&Value::from(s.replace("$BASE", base))),
                None => sqlv(a),
            })
            .collect();
        let refs: Vec<&dyn rusqlite::ToSql> = boxed.iter().map(|b| b.as_ref()).collect();
        let id = db::ex(st["sql"].as_str().unwrap_or(""), &refs);
        ids.insert(st["as"].as_str().unwrap_or("_").to_string(), id);
    }
    ids
}

async fn run_step(step: &Value, ids: &HashMap<String, i64>, client: &reqwest::Client) -> Map<String, Value> {
    match step["fn"].as_str().unwrap_or("") {
        "deepinfra" => {
            let p = db::q1("SELECT * FROM providers WHERE name=?", &[&step["provider"].as_str().unwrap_or("")]).expect("Provider");
            let items: Vec<Value> = step["items"].as_array().cloned().unwrap_or_default();
            md::sync_deepinfra(client, &p, &items, &llmrouter::proxy::credentials::fixed_provider_headers(&p).await).await
        }
        f => {
            let pid = ids.get(step["pid"].as_str().unwrap_or("_")).copied();
            match f {
                "openai" => md::sync_openai(client, pid).await,
                "google" => md::sync_google(client, pid).await,
                "meta" => md::sync_meta(client, pid).await,
                _ => md::sync_xiaomi(client, pid).await,
            }
        }
    }
}

/// Ein Szenario: Python-Ergebnis je Schritt (Zähler + DB-Stand) muss gleich dem Rust-Ergebnis sein. Läuft seriell (globale DB).
pub async fn scenario_ok(sid: &str) -> usize {
    init_env();
    let v = all();
    let sc = v["sync"].as_array().into_iter().flatten().find(|s| s["id"] == sid).expect("Szenario").clone();
    for t in ["routes", "models", "providers"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let mut fakes: Vec<FakeUpstream> = Vec::new();
    let mut ids = HashMap::new();
    let mut n = 0;
    for (i, st) in sc["steps"].as_array().into_iter().flatten().enumerate() {
        let r = resp_map(&st["resp"]);
        let fake = FakeUpstream::spawn(Router::new().fallback(serve).with_state(r)).await;
        // Provider-Basis zeigt auf den jeweils aktuellen Fake (Python-Szenarien nutzen feste Pfade, Host egal).
        if i == 0 {
            ids = setup(&sc["setup"], &fake.base);
        } else {
            db::ex("UPDATE providers SET base_url=REPLACE(base_url, ?, ?)", &[&fakes[i - 1].base, &fake.base]);
        }
        md::set_di_api(Some(format!("{}/di", fake.base)));
        let res = run_step(st, &ids, &client).await;
        let mut exp = sc["expect"][i].clone();
        // Anders als früher: Eine leere Liste ist ein Fehler beim Anbieter und schaltet nicht alle Routen ab.
        if st["fn"] == "deepinfra" && st["items"].as_array().is_none_or(Vec::is_empty) {
            exp["res"]["off"] = Value::from(0);
            exp["db"] = sc["expect"][i - 1]["db"].clone();
        }
        assert_eq!(dump(&Value::Object(res)), dump(&exp["res"]), "{sid} Schritt {i}: Ergebnis-Zähler");
        let got = dump_db();
        for k in ["models", "routes"] {
            let (g, w) = (got[k].as_array().cloned().unwrap_or_default(), exp["db"][k].as_array().cloned().unwrap_or_default());
            assert_eq!(g.len(), w.len(), "{sid} Schritt {i}: Anzahl {k}\nrust: {}\npython: {}", dump(&got[k]), dump(&exp["db"][k]));
            for (a, b) in g.iter().zip(w.iter()) {
                assert_eq!(dump(a), dump(b), "{sid} Schritt {i}: {k}");
            }
        }
        fakes.push(fake);
        n += 1;
    }
    md::set_di_api(None);
    let _ = db::q1("SELECT 1", &[]).map(|r| r.i64("1"));
    n
}
