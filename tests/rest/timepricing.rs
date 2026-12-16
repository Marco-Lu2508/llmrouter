//! Zeittarife, Langer-Kontext-Stufe, Feiertage (tests/test_app.py).
use llmrouter::core;
use llmrouter::db::RowExt;
use serde_json::{Value, json};

use crate::fix::serial_sync;
use crate::pricing::{row, ts};

fn close(a: f64, b: f64, eps: f64) -> bool {
    (a - b).abs() < eps
}

fn pf(r: &llmrouter::db::Row, t: f64) -> (f64, Option<String>) {
    core::price_factor(r, Some(t))
}

#[test]
fn test_time_pricing_peak_offpeak() {
    let _g = serial_sync();
    let tp = json!({"tz": "UTC", "factor": 2.0, "label": "Peak",
        "windows": [{"days": [0, 1, 2, 3, 4], "from": "01:00", "to": "04:00"}, {"days": [0, 1, 2, 3, 4], "from": "06:00", "to": "10:00"}]})
    .to_string();
    let r = row(json!({"price_in": 0.15, "price_out": 0.6, "price_cache_read": 0.003, "price_cache_write": null, "ptype": "openai", "time_pricing": tp}));
    let (mon_peak, mon_off, sat) = (ts("2026-11-16T02:30:00"), ts("2026-11-16T12:00:00"), ts("2026-11-14T02:30:00"));
    assert_eq!(pf(&r, mon_peak), (2.0, Some("Peak".to_string())));
    assert_eq!(pf(&r, mon_off), (1.0, None));
    assert_eq!(pf(&r, sat), (1.0, None));
    assert_eq!(pf(&r, ts("2026-11-16T04:00:00")).0, 1.0); // Ende exklusiv
    let b_peak = core::cost_breakdown(&r, 1_000_000, 1_000_000, 0, 0, 0, Some(mon_peak), false, None);
    let b_off = core::cost_breakdown(&r, 1_000_000, 1_000_000, 0, 0, 0, Some(mon_off), false, None);
    assert!(close(b_off.total, 0.75, 1e-9) && close(b_peak.total, 1.5, 1e-9) && b_peak.factor == 2.0);
    // über Mitternacht + Rabatt
    let night = json!({"tz": "Europe/Berlin", "factor": 0.5, "windows": [{"from": "22:00", "to": "06:00"}]}).to_string();
    let mut r2 = r.clone();
    r2.insert("time_pricing".into(), Value::from(night));
    assert_eq!(pf(&r2, ts("2026-11-16T23:30:00")).0, 0.5); // 00:30 Berlin
    assert_eq!(pf(&r2, ts("2026-11-16T12:00:00")).0, 1.0);
    assert_eq!(pf(&r2, ts("2026-11-16T23:30:00")).1.as_deref(), Some("Off-Peak"));
    // kaputte Angaben werden ignoriert
    for bad in ["{", r#"{"factor": 2}"#, r#"{"factor": 0, "windows":[{"from":"1:00","to":"2:00"}]}"#, r#"{"tz":"Mars/Base","windows":[{"from":"1:00","to":"2:00"}]}"#] {
        assert!(core::parse_time_pricing(&Value::from(bad)).is_none(), "{bad}");
    }
    let mut r3 = r.clone();
    r3.insert("time_pricing".into(), Value::from("{"));
    assert_eq!(core::price_factor(&r3, None), (1.0, None));
}

#[test]
fn test_long_context_tier() {
    let _g = serial_sync();
    let r = row(json!({"price_in": 1.25, "price_out": 10.0, "price_cache_read": 0.125, "price_cache_write": null, "ptype": "openai",
        "long_threshold": 200_000, "price_in_long": 2.5, "price_out_long": 15.0, "price_cache_read_long": 0.25, "price_cache_write_long": null}));
    let short = core::cost_breakdown(&r, 200_000, 1000, 0, 0, 0, None, false, None);
    let long = core::cost_breakdown(&r, 200_001, 1000, 100_000, 0, 0, None, false, None);
    assert!(close(short.total, (200_000.0 * 1.25 + 1000.0 * 10.0) / 1e6, 1e-12) && !short.long);
    assert!(long.long && close(long.input, 100_001.0 * 2.5 / 1e6, 1e-12));
    assert!(close(long.cache_read, 100_000.0 * 0.25 / 1e6, 1e-12) && close(long.output, 1000.0 * 15.0 / 1e6, 1e-12));
    // ohne eigenen Long-Cache-Preis: proportional mitziehen
    let mut r2 = r.clone();
    r2.insert("price_cache_read_long".into(), Value::Null);
    assert!(close(core::effective_prices(&r2, 300_000, None, false, None).f64("cache_read"), 0.25, 1e-12));
    let lt = llmrouter::catalog::long_tier(&json!({"prompt": "0.000003", "overrides": [{"min_prompt_tokens": 200000, "prompt": "0.000006",
        "completion": "0.0000225", "input_cache_read": "0.0000006", "input_cache_write": "0.0000075"}]}));
    assert!(lt.i64("long_threshold") == 200000 && close(lt.f64("price_in_long"), 6.0, 1e-9) && close(lt.f64("price_cache_write_long"), 7.5, 1e-9));
}

#[test]
fn test_holidays_and_overnight() {
    let _g = serial_sync();
    let preset = llmrouter::admin::time_pricing_preset("deepseek").expect("preset");
    let ds = row(json!({"time_pricing": preset.to_string()}));
    assert_eq!(pf(&ds, ts("2027-03-01T02:00:00")).0, 2.0); // Mo 10:00 Peking → Peak
    assert_eq!(pf(&ds, ts("2027-02-08T02:00:00")).0, 1.0); // Mo, aber Frühlingsfest → Off-Peak
    assert_eq!(pf(&ds, ts("2027-03-01T05:00:00")).0, 1.0); // 13:00 Peking = Mittagspause
    assert_eq!(pf(&ds, ts("2027-03-06T02:00:00")).0, 1.0); // Samstag
    let on = row(json!({"time_pricing": json!({"tz": "UTC", "factor": 1.5, "windows": [{"days": [0], "from": "00:00", "to": "01:00"}],
        "holidays": ["2027-12-25"], "holiday_mode": "on"}).to_string()}));
    assert_eq!(pf(&on, ts("2027-12-25T15:00:00")).0, 1.5);
    // Fenster über Mitternacht gehört zum Starttag: Fr 22:00 → Sa 06:00
    let ov = row(json!({"time_pricing": json!({"tz": "UTC", "factor": 0.5, "windows": [{"days": [4], "from": "22:00", "to": "06:00"}]}).to_string()}));
    assert_eq!(pf(&ov, ts("2027-03-05T23:00:00")).0, 0.5); // Fr 23:00
    assert_eq!(pf(&ov, ts("2027-03-06T05:00:00")).0, 0.5); // Sa 05:00
    assert_eq!(pf(&ov, ts("2027-03-07T05:00:00")).0, 1.0); // So 05:00
    let w = core::tp_windows_utc(&Value::from(preset.to_string()));
    assert!(w.iter().all(|x| x.f64("end") > x.f64("start")));
}
