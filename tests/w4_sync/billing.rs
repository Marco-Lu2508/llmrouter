//! Gegenstücke zu tests/test_billing_sync.py (gleiche Namen). Kosten-APIs von OpenAI/Anthropic laufen gegen ein Fake auf 127.0.0.1.
use llmrouter::billing_sync as bs;
use llmrouter::core::stats::{IMG_TOK_MAX, tok_estimate};
use llmrouter::proxy::billing::bill_tokens;
use serde_json::{Value, json};

use super::fix::*;
use super::vectors::{Resp, SERIAL, fake};
use llmrouter::db::{self, RowExt};

const LBL: &str = "OpenAI 23.11.";

/// Fake für die Kosten-APIs: jeder Tag liefert `body` (None = HTTP 500). Gibt Fake + Antwort-Tabelle zurück.
async fn costs(body: Option<Value>) -> (crate::common::FakeUpstream, Resp) {
    let (f, r) = fake().await;
    let e = match body {
        Some(b) => json!({"json": b}),
        None => json!({"status": 500, "json": {"error": "kaputt"}}),
    };
    *r.lock() = json!({"/v1/organization/costs": e, "/v1/organizations/cost_report": e});
    bs::set_cost_urls(Some(format!("{}/v1/organization/costs", f.base)), Some(format!("{}/v1/organizations/cost_report", f.base)));
    (f, r)
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().expect("client")
}

fn img() -> Value {
    json!([{"role": "user", "content": [{"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{}", "A".repeat(500_000))}}]}])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_bill_tokens_never_guesses_where_numbers_exist() {
    let _g = SERIAL.lock().await;
    let e = env();
    let im = img();
    let (di, sub, oai) = (route_of(&e, e.r_di), route_of(&e, e.r_sub), route_of(&e, e.r_oai));
    // Fehler, bevor etwas generiert wurde → 0
    assert_eq!(bill_tokens(&di, false, 0, 0, 0, 502, None, Some(&im)), (0, 0, "none"));
    // usage vom Anbieter (auch teilweise) → genau die
    assert_eq!(bill_tokens(&di, true, 1234, 0, 400, 499, None, Some(&im)), (1234, 100, "provider"));
    // OpenRouter mit Generation-ID → nachschlagen, jetzt nur das Gestreamte
    // R5-4: pending meldet den Prompt geschätzt mit (nie pt=0) – billing_sync gleicht die Differenz ab.
    let im_pt = tok_estimate(&im, IMG_TOK_MAX);
    assert_eq!(bill_tokens(&sub, false, 0, 0, 400, 499, Some("gen-x"), Some(&im)), (im_pt, 100, "pending"));
    // OpenRouter ohne ID → Tagesabgleich über den Zählerstand (mit Prompt-Schätzung)
    assert_eq!(bill_tokens(&sub, false, 0, 0, 400, 499, None, Some(&im)), (im_pt, 100, "pending_day"));
    // OpenAI direkt mit Abrechnungs-Key → Tagesabgleich (mit Prompt-Schätzung)
    assert_eq!(bill_tokens(&oai, false, 0, 0, 400, 499, None, Some(&im)), (im_pt, 100, "pending_day"));
    // direkt ohne Kosten-API → Obergrenze, Bild ≤ 1600 Tokens (nicht Base64-Länge)
    let (pt, ct, src) = bill_tokens(&di, false, 0, 0, 400, 499, None, Some(&im));
    assert!(src == "est" && (1600..1700).contains(&pt) && ct == 100, "{pt} {ct} {src}");
}

#[test]
fn test_tok_estimate_anthropic_base64_flat() {
    let an = json!([{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "A".repeat(400_000)}}]}]);
    assert!(tok_estimate(&an, 750) < 1000 && tok_estimate(&an, IMG_TOK_MAX) < 1800);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_record_usage_default_src() {
    let _g = SERIAL.lock().await;
    let e = env();
    let last = || db::q1("SELECT cost_src FROM usage WHERE model='bs/model' ORDER BY id DESC LIMIT 1", &[]).map(|r| r.str("cost_src").to_string());
    use_(&e, e.r_di, "bs-direct", e.u[0], 0.0, None, 502, None, 1000, None);
    assert_eq!(last().as_deref(), Some("none"));
    use_(&e, e.r_di, "bs-direct", e.u[0], 0.01, None, 200, None, 1000, None);
    assert_eq!(last().as_deref(), Some("provider"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_settle_books_missing_cost_to_unsure_user_only() {
    let _g = SERIAL.lock().await;
    let e = env();
    let p = provider_row(e.oai);
    let (u1, u2) = (e.u[0], e.u[1]);
    use_(&e, e.r_oai, "bs-oai", u1, 0.50, None, 200, Some("provider"), 1000, None); // gemessen
    use_(&e, e.r_oai, "bs-oai", u2, 0.002, None, 499, Some("pending_day"), 0, Some(100_000)); // Abbruch: nur Ausgabe verbucht
    let r = bs::settle(&p, D0, D1, 0.55, LBL);
    assert!((r["diff"].as_f64().unwrap_or(0.0) - 0.048).abs() < 1e-9 && r["note"] == "nachgebucht", "{r}");
    let m = manual("bs-oai");
    assert!(m.len() == 1 && (m[&u2] - 0.048).abs() < 1e-6, "{m:?}"); // nur der Nutzer mit dem Abbruch
    // Zweiter Lauf über run_once: Tag schon gebucht → nichts doppelt
    db::ex("INSERT OR REPLACE INTO provider_days(provider_id, day, note, done_at) VALUES(?,?,?,?)", &[&e.oai, &"2026-11-23", &"x", &1.0]);
    let (_f, _r) = costs(None).await;
    let _ = bs::run_once(&client(), Some(D1 + 40.0 * 3600.0)).await;
    bs::set_cost_urls(None, None);
    assert!((manual("bs-oai")[&u2] - 0.048).abs() < 1e-6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_settle_cap_unexplained_not_charged() {
    let _g = SERIAL.lock().await;
    let e = env();
    let p = provider_row(e.oai);
    use_(&e, e.r_oai, "bs-oai", e.u[0], 0.50, None, 200, Some("provider"), 1000, None);
    use_(&e, e.r_oai, "bs-oai", e.u[1], 0.0, None, 499, Some("pending_day"), 0, Some(1000)); // kann höchstens ~0,00125 $ gekostet haben
    let r = bs::settle(&p, D0, D1, 5.00, LBL); // 4,50 $ mehr: Key woanders benutzt
    let sum: f64 = manual("bs-oai").values().sum();
    assert!(sum < 0.002 && r["note"].as_str().unwrap_or("").contains("nicht erklärbar"), "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_settle_small_price_drift_spread_by_volume() {
    let _g = SERIAL.lock().await;
    let e = env();
    let p = provider_row(e.oai);
    let (u1, u2) = (e.u[0], e.u[1]);
    use_(&e, e.r_oai, "bs-oai", u1, 0.30, None, 200, Some("provider"), 1000, None);
    use_(&e, e.r_oai, "bs-oai", u2, 0.10, None, 200, Some("provider"), 1000, None);
    // v2.5.0 (P0-Fix): Keine Phantom-Nachbelastung mehr auf exakt gemessene Nutzer ohne unsichere Zeilen.
    let r = bs::settle(&p, D0, D1, 0.44, LBL);
    let m = manual("bs-oai");
    assert!(m.is_empty(), "Gemessene Nutzer dürfen keine Phantom-Buchung bekommen: {m:?}");
    assert!(r["note"].as_str().unwrap_or("").contains("NICHT verteilt"), "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_settle_credit_only_unsure() {
    let _g = SERIAL.lock().await;
    let e = env();
    let p = provider_row(e.oai);
    let u2 = e.u[1];
    use_(&e, e.r_oai, "bs-oai", e.u[0], 0.30, None, 200, Some("provider"), 1000, None);
    use_(&e, e.r_oai, "bs-oai", u2, 0.20, None, 499, Some("est"), 200_000, None); // zu hoch geschätzt
    let r = bs::settle(&p, D0, D1, 0.31, LBL); // real nur 0,01 $ für den Abbruch
    let m = manual("bs-oai");
    assert!(m.len() == 1 && (m[&u2] + 0.19).abs() < 1e-6 && r["note"].as_str().unwrap_or("").starts_with("gutgeschrieben"), "{m:?} {r}");
    // mehr als die unsicheren Beträge wird nie gutgeschrieben (gemessene Requests bleiben)
    db::ex("DELETE FROM usage WHERE model='manual' AND provider='bs-oai'", &[]);
    bs::settle(&p, D0, D1, 0.05, LBL);
    assert!((manual("bs-oai")[&u2] + 0.20).abs() < 1e-6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_openrouter_meter_window_with_fee() {
    let _g = SERIAL.lock().await;
    let e = env();
    let (u1, u2) = (e.u[0], e.u[1]);
    use_(&e, e.r_sub, "bs-sub", u1, 0.1055, Some(0.1055), 200, Some("provider"), 1000, None); // 0,10 $ + 5,5 % Gebühr
    use_(&e, e.r_sub, "bs-sub", u2, 0.0, None, 499, Some("pending_day"), 0, Some(50_000));
    db::ex("INSERT INTO provider_meter(provider_id, ts, total) VALUES(?,?,?)", &[&e.or, &(D0 + 60.0), &3.00]);
    db::ex("INSERT INTO provider_meter(provider_id, ts, total) VALUES(?,?,?)", &[&e.or, &(D1 + 60.0), &3.12]);
    let (_f, _r) = costs(None).await;
    let c = client();
    let done = bs::run_once(&c, Some(D1 + bs::LAG + 10.0)).await;
    let got: Vec<_> = done.iter().filter(|x| x.0 == "bs-or").collect();
    assert!(!got.is_empty() && (got[0].2["diff"].as_f64().unwrap_or(0.0) - 0.02).abs() < 1e-9, "{done:?}");
    let m = manual("bs-or");
    assert!(m.len() == 1 && (m[&u2] - 0.02 * 1.055).abs() < 1e-6, "{m:?}"); // inkl. OpenRouter-Gebühr
    assert!(db::q1("SELECT note FROM provider_days WHERE provider_id=? AND day='2026-11-23'", &[&e.or]).is_some());
    // erneuter Lauf bucht nichts doppelt
    bs::run_once(&c, Some(D1 + bs::LAG + 3600.0)).await;
    bs::set_cost_urls(None, None);
    assert!((manual("bs-or")[&u2] - 0.02 * 1.055).abs() < 1e-6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_openai_source_via_patch() {
    let _g = SERIAL.lock().await;
    let e = env();
    let u1 = e.u[0];
    // Python patcht _openai_day auf 0.0 („OpenAI hat nichts berechnet“) – hier liefert das Fake leere Buckets
    let (_f, _r) = costs(Some(json!({"data": []}))).await;
    use_(&e, e.r_oai, "bs-oai", u1, 0.05, None, 502, Some("est"), 50_000, None); // alter Schätzfehler
    db::ex("DELETE FROM provider_days WHERE provider_id=?", &[&e.oai]);
    bs::run_once(&client(), Some(D1 + bs::LAG + 10.0)).await;
    bs::set_cost_urls(None, None);
    assert!((manual("bs-oai")[&u1] + 0.05).abs() < 1e-6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_admin_payments_page_renders() {
    let _g = SERIAL.lock().await;
    let _e = env();
    let app = crate::common::TestApp::spawn().await;
    if db::q1("SELECT 1 FROM users WHERE email='chef@example.org'", &[]).is_none() {
        // Admin direkt anlegen (die Nutzer der Fixture existieren schon → Signup würde keinen Admin ergeben); Login ist echt.
        db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES('chef@example.org',?,'admin',1,1,?)",
            &[&llmrouter::security::hash_password(crate::common::PW), &llmrouter::core::now_ts()],
        );
    }
    let r = app.login("chef@example.org").await;
    assert_eq!(r.status().as_u16(), 303, "Login");
    let r = app.get("/admin/payments").await;
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().await.unwrap_or_default().contains("Anbieter-Abgleich"));
}
