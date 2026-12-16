//! Port-Tests für core (Preise, Tiers, Kosten) gegen die Python-Vergleichsvektoren.
//! Vektoren: tests/fixtures/core_vectors.json (erzeugt von tests/fixtures/gen_core_vectors.py aus app/core.py).
//! Vergleich ist bitgenau (f64-Gleichheit) – Python und Rust rechnen in derselben Float-Reihenfolge.

use llmrouter::core::prices::{cost_breakdown_r, effective_prices_r, floor_upstream};
use llmrouter::core::route::Route;
use llmrouter::db::Row;
use serde_json::Value;

const VECTORS: &str = include_str!("../fixtures/core_vectors.json");

fn to_row(v: &Value) -> Row {
    v.as_object().cloned().unwrap_or_default()
}

/// Erwartungswert: Python-`repr`-String (exakt) → f64. Zahlen-JSON wird ebenfalls akzeptiert.
fn f(v: &Value) -> f64 {
    match v {
        Value::String(s) => s.parse::<f64>().unwrap_or(f64::NAN),
        other => other.as_f64().unwrap_or(f64::NAN),
    }
}

fn opt_str(v: &Value) -> Option<&str> {
    v.as_str()
}

#[test]
fn vectors_match_python() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors json");
    let cases = doc["cases"].as_array().expect("cases");
    assert!(cases.len() >= 40, "zu wenige Vektoren: {}", cases.len());
    let mut failures: Vec<String> = Vec::new();

    for c in cases {
        let name = c["name"].as_str().unwrap_or("?");
        let route = Route::from_row(&to_row(&c["route"]));
        let prompt = c["prompt"].as_i64().unwrap_or(0);
        let completion = c["completion"].as_i64().unwrap_or(0);
        let cached = c["cached"].as_i64().unwrap_or(0);
        let cw = c["cw"].as_i64().unwrap_or(0);
        let cw1h = c["cw1h"].as_i64().unwrap_or(0);
        let ts = c["ts"].as_f64();
        let batch = c["batch"].as_bool().unwrap_or(false);
        let tier = opt_str(&c["tier"]);
        let upstream = c["upstream"].as_f64();

        let eff = effective_prices_r(&route, prompt, ts, batch, tier);
        let e = &c["eff"];
        let checks: [(&str, f64, f64); 9] = [
            ("in", eff.in_, f(&e["in"])),
            ("out", eff.out, f(&e["out"])),
            ("cache_read", eff.cache_read, f(&e["cache_read"])),
            ("cache_write", eff.cache_write, f(&e["cache_write"])),
            ("cache_write_1h", eff.cache_write_1h, f(&e["cache_write_1h"])),
            ("factor", eff.factor, f(&e["factor"])),
            ("batch_factor", eff.batch_factor, f(&e["batch_factor"])),
            ("discount", eff.discount, f(&e["discount"])),
            ("tier_factor", eff.tier_factor, f(&e["tier_factor"])),
        ];
        for (k, got, want) in checks {
            if got.to_bits() != want.to_bits() {
                failures.push(format!("{name}: eff.{k} rust={got:?} python={want:?}"));
            }
        }
        if eff.long != e["long"].as_bool().unwrap_or(false) {
            failures.push(format!("{name}: eff.long"));
        }

        let mut bd = cost_breakdown_r(&route, prompt, completion, cached, cw, cw1h, ts, batch, tier);
        bd = floor_upstream(bd, upstream);
        let b = &c["bd"];
        let bchecks: [(&str, f64, f64); 5] = [
            ("input", bd.input, f(&b["input"])),
            ("cache_read", bd.cache_read, f(&b["cache_read"])),
            ("cache_write", bd.cache_write, f(&b["cache_write"])),
            ("output", bd.output, f(&b["output"])),
            ("total", bd.total, f(&b["total"])),
        ];
        for (k, got, want) in bchecks {
            if got.to_bits() != want.to_bits() {
                failures.push(format!("{name}: bd.{k} rust={got:?} python={want:?}"));
            }
        }
        if bd.floored != b["floored"].as_bool().unwrap_or(false) {
            failures.push(format!("{name}: bd.floored"));
        }
    }

    assert!(failures.is_empty(), "{} Abweichungen:\n{}", failures.len(), failures.join("\n"));
}
