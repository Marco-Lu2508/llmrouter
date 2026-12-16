//! Tests für stats.py und presets.py: Python-Vergleichsvektoren (tests/fixtures/w2_stats_vectors.json, erzeugt von
//! gen_w2_stats_vectors.py) und HTTP-Tests über TestApp, gleiche Namen wie in tests/test_app.py.
mod common;

use common::TestApp;
use llmrouter::core::now_ts;
use llmrouter::db::{self, RowExt};
use llmrouter::stats;
use serde_json::Value;

static SEEDED: std::sync::Once = std::sync::Once::new();

/// Python-Seed einspielen (einmal pro Testprozess): Nutzer, Provider, Modelle, Routen, Usage – mit denselben
/// absoluten Zeitstempeln wie beim Generieren der Vektoren.
fn seed_db(v: &Value) {
    SEEDED.call_once(|| {
        let seed = &v["seed"];
        db::tx(|t| {
            t.execute("DELETE FROM usage", [])?;
            for table in ["users", "providers", "models", "routes", "usage"] {
                for row in seed[table].as_array().into_iter().flatten() {
                    let obj = row.as_object().expect("seed-zeile ist ein Objekt");
                    let cols: Vec<&str> = obj.keys().map(String::as_str).collect();
                    let sql = format!(
                        "INSERT OR REPLACE INTO {table}({}) VALUES({})",
                        cols.join(","),
                        vec!["?"; cols.len()].join(",")
                    );
                    let vals: Vec<rusqlite::types::Value> = obj.values().map(to_sql).collect();
                    t.execute(&sql, rusqlite::params_from_iter(vals.iter()))?;
                }
            }
            Ok(())
        })
        .expect("seed");
    });
}

/// JSON-Wert → SQLite-Wert (Ganzzahlen bleiben Ganzzahlen, Fließkomma REAL).
fn to_sql(x: &Value) -> rusqlite::types::Value {
    use rusqlite::types::Value as S;
    match x {
        Value::Null => S::Null,
        Value::Bool(b) => S::Integer(*b as i64),
        Value::Number(n) => match n.as_i64() {
            Some(i) => S::Integer(i),
            None => S::Real(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => S::Text(s.clone()),
        other => S::Text(other.to_string()),
    }
}

fn vectors() -> Value {
    common::init_env();
    let v: Value = serde_json::from_str(include_str!("fixtures/w2_stats_vectors.json")).expect("vectors");
    // Uhr auf den Anker der Python-Vektoren stellen (für den ganzen Testprozess): Zeitfenster (24 h, 7 Tage, Wochen)
    // liegen sonst Stunden nach dem Erzeugen anders und die Vergleiche kippen je nach Uhrzeit.
    llmrouter::core::set_now_override(v["anchor"].as_f64());
    seed_db(&v);
    v
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    &v["cases"][name]
}

/// Tabellenzeilen der Modellseite aus Python: Reihenfolge, Routen-ID, Tokens und Kennzahlen müssen exakt passen.
#[test]
fn model_routes_table_matches_python() {
    let v = vectors();
    let mid = v["fixture_ids"]["m1"].as_i64().expect("m1");
    let got: Vec<Value> = stats::model_routes_table(mid, "p50", "price", None)
        .into_iter()
        .map(|x| serde_json::json!({"route_id": x["r"]["route_id"], "pname": x["r"]["pname"], "n": x["n"], "nc": x["nc"]}))
        .collect();
    let want: Vec<Value> = case(&v, "model_routes_table")
        .as_array()
        .expect("arr")
        .iter()
        .map(|x| serde_json::json!({"route_id": x["route_id"], "pname": x["pname"], "n": x["n"], "nc": x["nc"]}))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn leaderboard_matches_python() {
    let v = vectors();
    let got = stats::leaderboard("week", 20);
    assert_eq!(Value::Array(got), *case(&v, "leaderboard_week"));
}

#[test]
fn market_share_matches_python() {
    let v = vectors();
    assert_eq!(Value::Array(stats::market_share(30)), *case(&v, "market_share_30"));
}

#[test]
fn top_apps_matches_python() {
    let v = vectors();
    assert_eq!(Value::Array(stats::top_apps(7, 20, None)), *case(&v, "top_apps_7"));
}

#[test]
fn tool_usage_matches_python() {
    let v = vectors();
    assert_eq!(Value::Array(stats::tool_usage(7, 15)), *case(&v, "tool_usage_7"));
}

#[test]
fn weekly_stack_matches_python() {
    let v = vectors();
    assert_eq!(stats::weekly_stack(12, "model", 9), *case(&v, "weekly_stack_by_model"));
    assert_eq!(stats::weekly_stack(12, "author", 9), *case(&v, "weekly_stack_by_author"));
}

#[test]
fn perf_series_matches_python() {
    let v = vectors();
    let anchor = v["anchor"].as_f64().expect("anchor");
    let got = stats::perf_series_at(anchor, "anthropic/claude-x", 7, "p50", 28);
    let want = case(&v, "perf_series_7");
    // Referenzzeit = Anker aus der Fixture (Generator und Rust rechnen gegen denselben Zeitpunkt) → exakter Vergleich.
    // Zahlen werden als f64 verglichen: Python serialisiert ganzzahlige Mittelwerte als `340`, Rust als `340.0`.
    assert_eq!(got["labels"], want["labels"]);
    for key in ["throughput", "latency", "e2e"] {
        let (g, w) = (got[key].as_array().expect("arr"), want[key].as_array().expect("arr"));
        assert_eq!(g.len(), w.len(), "{key}: Provider-Anzahl");
        for (gs, ws) in g.iter().zip(w.iter()) {
            assert_eq!(gs["name"], ws["name"], "{key}: Provider");
            assert_eq!(num_arr(&gs["points"]), num_arr(&ws["points"]), "{key}/{}: points", gs["name"]);
            assert_eq!(num_opt(&gs["avg"]), num_opt(&ws["avg"]), "{key}/{}: avg", gs["name"]);
        }
    }
}

/// Zahl oder null → Option<f64> (Ganzzahl und Float gelten als gleich).
fn num_opt(v: &Value) -> Option<f64> {
    v.as_f64()
}

fn num_arr(v: &Value) -> Vec<Option<f64>> {
    v.as_array().expect("arr").iter().map(num_opt).collect()
}

#[test]
fn model_activity_matches_python() {
    let v = vectors();
    assert_eq!(stats::model_activity("anthropic/claude-x", 30), *case(&v, "model_activity_30"));
}

#[test]
fn credits_overview_matches_python() {
    let v = vectors();
    assert_eq!(stats::credits_overview(1), *case(&v, "credits_overview_user1"));
}

#[test]
fn uptime_bars_matches_python() {
    let v = vectors();
    let rid = v["fixture_ids"]["r1"].as_i64().expect("r1");
    // Labels enthalten Uhrzeit des Laufs (Minuten) und werden nicht verglichen – nur Zähler und Quote.
    let strip = |xs: Vec<Value>| -> Vec<Value> {
        xs.into_iter().map(|x| serde_json::json!({"v": x["v"], "n": x["n"], "cls": x["cls"]})).collect()
    };
    let got = strip(stats::uptime_bars(Some(rid), 3, 3, None));
    let want = strip(case(&v, "uptime_bars_route").as_array().expect("arr").clone());
    assert_eq!(got, want);
}

#[test]
fn fastest_matches_python() {
    let v = vectors();
    assert_eq!(Value::Array(stats::fastest(7, 15)), *case(&v, "fastest_7"));
}

#[test]
fn model_effective_prices_matches_python() {
    let v = vectors();
    let mid = v["fixture_ids"]["m1"].as_i64().expect("m1");
    let got: Vec<Value> = stats::model_effective_prices(mid, "anthropic/claude-x", 7, None)
        .into_iter()
        .map(|x| serde_json::json!({"route_id": x["r"]["route_id"], "eff_in": x["eff_in"], "eff_out": x["eff_out"], "cache_hit": x["cache_hit"], "share": x["share"]}))
        .collect();
    assert_eq!(Value::Array(got), *case(&v, "model_effective_prices"));
}

/// Abfragen auf Vektor-DB: die Fixture muss noch geladen sein, sonst ist der Vergleich sinnlos.
#[test]
fn fixture_db_is_seeded() {
    let _ = vectors();
    assert!(now_ts() > 0.0);
    assert!(db::q1("SELECT COUNT(*) n FROM usage", &[]).is_some_and(|r| r.i64("n") > 0));
}

/// Settings-Seite ist ohne Login nicht erreichbar: GET und POST leiten nach /login um (Router + Auth verdrahtet).
#[tokio::test]
async fn presets_page_requires_login() {
    let _ = vectors(); // gleiche (feste) Uhr wie die übrigen Tests dieses Prozesses
    let app = TestApp::spawn().await;
    let r = app.get("/settings/presets").await;
    assert_eq!(r.status(), reqwest::StatusCode::SEE_OTHER);
    assert!(r.headers()["location"].to_str().unwrap_or("").starts_with("/login"));
    let r = app.post_form("/settings/presets", &[("slug", "x")]).await;
    assert_eq!(r.status(), reqwest::StatusCode::SEE_OTHER);
    assert!(r.headers()["location"].to_str().unwrap_or("").starts_with("/login"));
}
