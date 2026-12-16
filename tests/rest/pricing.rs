//! Preise, Kosten, Zeittarife (tests/test_app.py: test_cache_pricing … test_holidays_and_overnight).
use llmrouter::core;
use llmrouter::db::{self, Row};
use serde_json::{Value, json};

use crate::fix::serial_sync;

/// JSON-Objekt → Row (Python-Dict-Literal).
pub fn row(v: Value) -> Row {
    v.as_object().cloned().unwrap_or_default()
}

/// UTC-Zeitstempel aus "YYYY-MM-DDTHH:MM:SS" (Python: `datetime.fromisoformat(s).replace(tzinfo=utc).timestamp()`).
pub fn ts(s: &str) -> f64 {
    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").expect("iso").and_utc().timestamp() as f64
}

fn close(a: f64, b: f64, eps: f64) -> bool {
    (a - b).abs() < eps
}

#[test]
fn test_cache_pricing() {
    let _g = serial_sync();
    let r = row(json!({"price_in": 3.0, "price_out": 15.0, "price_cache_read": 0.3, "price_cache_write": 3.75, "ptype": "anthropic"}));
    assert!(close(core::cost_for(&r, 1000, 0, 0, 0, 0), 0.003, 1e-12));
    assert!(close(core::cost_for(&r, 1000, 0, 800, 0, 0), (200.0 * 3.0 + 800.0 * 0.3) / 1e6, 1e-12));
    let b = core::cost_breakdown(&r, 10_000, 500, 6000, 3000, 0, None, false, None);
    assert_eq!((b.tokens_input, b.tokens_cache_read, b.tokens_cache_write, b.tokens_output), (1000, 6000, 3000, 500));
    assert!(close(b.input, 1000.0 * 3.0 / 1e6, 1e-12) && close(b.cache_read, 6000.0 * 0.3 / 1e6, 1e-12));
    assert!(close(b.cache_write, 3000.0 * 3.75 / 1e6, 1e-12) && close(b.output, 500.0 * 15.0 / 1e6, 1e-12));
    assert!(close(b.total, b.input + b.cache_read + b.cache_write + b.output, 1e-15));
    // 1-h-Cache-Write = 2× Input (Anthropic), ohne explizite Preise greifen die Standardfaktoren
    let r2 = row(json!({"price_in": 3.0, "price_out": 15.0, "price_cache_read": null, "price_cache_write": null, "ptype": "anthropic"}));
    let b2 = core::cost_breakdown(&r2, 1000, 0, 0, 0, 1000, None, false, None);
    assert!(close(b2.cache_write, 1000.0 * 6.0 / 1e6, 1e-12));
    assert!(close(core::cost_breakdown(&r2, 1000, 0, 1000, 0, 0, None, false, None).cache_read, 1000.0 * 0.3 / 1e6, 1e-12));
    // OpenAI-kompatibel ohne Cache-Preis: konservativ voller Input-Preis
    let r3 = row(json!({"price_in": 2.0, "price_out": 8.0, "price_cache_read": null, "price_cache_write": null, "ptype": "openai"}));
    assert!(close(core::cost_for(&r3, 1000, 0, 900, 0, 0), 1000.0 * 2.0 / 1e6, 1e-12));
    // Mehr Cache als Prompt → gekappt
    assert_eq!(core::cost_breakdown(&r, 100, 0, 500, 0, 0, None, false, None).tokens_cache_read, 100);
}

#[test]
fn test_live_during_stream() {
    let _g = serial_sync();
    core::live::live_start("g1", row(json!({"model": "m", "provider": "p", "user": "x"})));
    core::live::live_tick("g1", 40);
    std::thread::sleep(std::time::Duration::from_millis(300));
    core::live::live_tick("g1", 400);
    let snap = core::live::live_snapshot(true, None); // Admin-Sicht (R4-4): Einzel-Generierungen
    let g = snap["active"][0].clone();
    assert!(g["active"] == json!(true) && g["tokens"] == json!(110));
    assert!(g["tps"].as_f64().is_some_and(|t| t != 0.0) && !g["ttft_ms"].is_null());
    core::live::live_end("g1", row(json!({"tokens": 110, "tps": 300.0, "status": 200})));
    assert!(core::live::live_snapshot(true, None)["active"].as_array().is_some_and(Vec::is_empty));
}

#[test]
fn test_grace_and_months() {
    let _g = serial_sync();
    db::set_setting("billing_mode", "prepaid");
    db::ex("DELETE FROM users WHERE email='g@x.de'", &[]);
    let uid = db::ex("INSERT INTO users(email, pw_hash, role, active, created_at) VALUES('g@x.de','x','user',1,0)", &[]);
    let u = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
    assert!(!core::access_state(&u).0);
    db::ex("INSERT INTO payments(user_id, month, amount, created_at) VALUES(?,?,1,0)", &[&uid, &core::prev_month(&core::month_of(None))]);
    db::set_setting("grace_days", "31");
    assert!(core::access_state(&u).0);
    db::set_setting("grace_days", "0");
    assert!(core::prev_month("2026-01") == "2025-12" && core::next_month("2026-12") == "2027-01");
}

#[test]
fn test_norm() {
    assert_eq!(core::models::norm("claude-sonnet-4-5-20250929"), core::models::norm("anthropic/claude-sonnet-4.5"));
    assert_eq!(core::models::norm("gpt-4o-2024-08-06"), core::models::norm("openai/gpt-4o"));
}
