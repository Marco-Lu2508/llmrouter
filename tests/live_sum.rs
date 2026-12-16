//! Live-Durchsatz: aktuelle Rate je Stream (gleitendes Fenster) und Zusammenfassung paralleler Requests
//! (Agent mit Subagenten). Eigenes Test-Binary, weil die Uhr per set_now_override festgestellt wird.

use llmrouter::core::{self, live};
use llmrouter::db::Row;
use serde_json::{Value, json};

fn info(model: &str, prov: &str, user: &str, uid: i64) -> Row {
    let mut r = Row::new();
    for (k, v) in [("model", json!(model)), ("provider", json!(prov)), ("user", json!(user)), ("uid", json!(uid)), ("stream", json!(true))] {
        r.insert(k.into(), v);
    }
    r
}

/// Beide Tests stellen die globale Uhr – nacheinander laufen lassen.
static CLOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn at(t: f64) {
    core::set_now_override(Some(t));
}

fn find<'a>(snap: &'a Row, id: &str) -> &'a Value {
    snap["active"].as_array().unwrap().iter().find(|g| g["id"] == id).unwrap()
}

#[test]
fn test_live_parallel_throughput_summary() {
    let _c = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t0 = 2_000_000_000.0;
    at(t0);
    // drei Subagenten desselben Nutzers auf zwei Modellen + ein fremder Nutzer + einer, der noch wartet
    live::live_start("g-a", info("anthropic/claude-sonnet-4.5", "bedrock", "chef@x", 1));
    live::live_start("g-b", info("anthropic/claude-sonnet-4.5", "anthropic", "chef@x", 1));
    live::live_start("g-c", info("z-ai/glm-5.4", "qwen-tokenplan", "chef@x", 1));
    live::live_start("g-d", info("z-ai/glm-5.4", "qwen-tokenplan", "anna@x", 2));
    live::live_start("g-w", info("z-ai/glm-5.4", "qwen-tokenplan", "chef@x", 1));
    // 10 s lang gleichmäßig: a 400 Zeichen/s (100 tok/s), b 200 (50), c 800 (200), d 80 (20)
    for i in 0..=20 {
        at(t0 + 0.5 * i as f64);
        let k = if i == 0 { 0.05 } else { 1.0 }; // erster Tick (klein) setzt "first", danach je 0,5 s die volle Menge
        live::live_tick("g-a", (200.0 * k) as i64);
        live::live_tick("g-b", (100.0 * k) as i64);
        live::live_tick("g-c", (400.0 * k) as i64);
        live::live_tick("g-d", (40.0 * k) as i64);
    }
    at(t0 + 10.0);
    let me = live::live_snapshot(false, Some(1));
    let a = find(&me, "g-a");
    assert!((a["tps_now"].as_f64().unwrap() - 100.0).abs() < 3.0, "{a}");
    let s = &me["summary"];
    assert_eq!(s["n"], 4, "nur eigene Requests: {s}");
    assert_eq!(s["waiting"], 1);
    let tot = s["tps"].as_f64().unwrap();
    assert!((tot - 350.0).abs() < 8.0, "Gesamtdurchsatz = Summe der aktuellen Raten: {s}");
    let models = s["models"].as_array().unwrap();
    // Gruppen: zuerst die mit den meisten Requests, bei Gleichstand die mit mehr Durchsatz
    assert_eq!(models[0]["model"], "z-ai/glm-5.4", "{s}");
    assert_eq!(models[0]["n"], 2);
    assert_eq!(models[0]["waiting"], 1);
    assert!((models[0]["tps"].as_f64().unwrap() - 200.0).abs() < 6.0);
    assert_eq!(models[1]["model"], "anthropic/claude-sonnet-4.5");
    assert_eq!(models[1]["n"], 2);
    assert!((models[1]["tps"].as_f64().unwrap() - 150.0).abs() < 5.0);
    assert_eq!(models[1]["providers"], json!(["bedrock", "anthropic"]));
    assert!(s.get("users").is_none(), "Nutzerliste nur für Admins");

    // Admin-Sicht: alle Nutzer, je Nutzer zusammengefasst
    let all = live::live_snapshot(true, None);
    let su = &all["summary"];
    assert_eq!(su["n"], 5);
    let users = su["users"].as_array().unwrap();
    assert_eq!(users[0]["user"], "chef@x");
    assert_eq!(users[0]["n"], 4);
    assert_eq!(users[1]["user"], "anna@x");
    assert!((users[1]["tps"].as_f64().unwrap() - 20.0).abs() < 2.0);

    // Denkpause: nach > RATE_WIN s ohne neue Zeichen fällt die aktuelle Rate auf 0, der Schnitt bleibt
    at(t0 + 10.0 + live::RATE_WIN + 0.5);
    let me = live::live_snapshot(false, Some(1));
    let a = find(&me, "g-a");
    assert_eq!(a["tps_now"].as_f64().unwrap(), 0.0, "{a}");
    assert!(a["tps"].as_f64().unwrap() > 50.0, "Durchschnitt seit erstem Token bleibt: {a}");
    assert_eq!(me["summary"]["tps"].as_f64().unwrap(), 0.0);

    // Ende: aus der Zusammenfassung raus, Messpunkte aufgeräumt
    for id in ["g-a", "g-b", "g-c", "g-d", "g-w"] {
        live::live_end(id, Row::new());
    }
    let me = live::live_snapshot(false, Some(1));
    assert_eq!(me["summary"]["n"], 0);
    assert_eq!(me["summary"]["tps"].as_f64().unwrap(), 0.0);
    core::set_now_override(None);
}

#[test]
fn test_live_rate_needs_one_second() {
    let _c = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    // direkt nach dem ersten Token gibt es noch keine belastbare Rate → Fallback auf den Schnitt (None bei < 0,25 s)
    let t0 = 2_100_000_000.0;
    at(t0);
    live::live_start("g-x", info("m/x", "p", "u@x", 9));
    live::live_tick("g-x", 40);
    at(t0 + 0.1);
    let s = live::live_snapshot(false, Some(9));
    let g = find(&s, "g-x");
    assert!(g["tps_now"].is_null(), "{g}");
    assert_eq!(s["summary"]["tps"].as_f64().unwrap(), 0.0);
    live::live_end("g-x", Row::new());
    core::set_now_override(None);
}
