//! H1/M4-Regressionstests (fix-st): Reservierung gegen die teuerste Kandidaten-Route,
//! Output-Obergrenze aus Kontext statt 4096; M5-Non-Stream-Schätzung (reply-Pfad).
#![allow(dead_code)]
use llmrouter::core::Route;
use llmrouter::db;
use serde_json::json;

fn route(pin: f64, pout: f64, max_out: Option<i64>, ctx: Option<i64>) -> Route {
    Route {
        price_in: pin, price_out: pout, max_output: max_out, context_length: ctx,
        upstream_model: "m-x".into(), ..Default::default()
    }
}

// --- H1: Reservierung gegen die teuerste Kandidaten-Route ---------------------------------------

#[test]
fn reserve_uses_most_expensive_candidate() {
    crate::common::init_env();
    let _g = crate::fix::serial();
    // Billige Erstroute $1/$1, teure Fallback-Route $40/$40.
    let cheap = route(1.0, 1.0, Some(100), None);
    let dear = route(40.0, 40.0, Some(100), None);
    let body = json!({"model": "x", "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 1000});
    let (cost_first, _) = llmrouter::core::limits::est_request(&body, Some(&cheap));
    let (cost_all, _) = llmrouter::core::limits::est_request_candidates(&body, Some(&[cheap.clone(), dear.clone()]));
    assert!(cost_all > cost_first * 10.0,
        "Reservierung muss gegen die teure Fallback-Route laufen: first={cost_first} all={cost_all}");
    assert!(cost_all >= 1000.0 * 40.0 / 1e6 - 1e-9, "Output der teuren Route: {cost_all}");
    // reserve_candidates: erster Request startet (Regel bleibt), Ticket bucht teuer.
    // Nutzer direkt anlegen (die Test-DB ist prozessweit, Reihenfolge egal).
    let prow = match db::q1("SELECT * FROM users WHERE email='rs-h1@example.org'", &[]) {
        Some(u) => u,
        None => {
            let pw = llmrouter::security::hash_password("geheim1234");
            let uid = db::ex("INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
                &[&"rs-h1@example.org", &pw, &"user", &llmrouter::core::now_ts()]);
            let _ = uid;
            db::q1("SELECT * FROM users WHERE email='rs-h1@example.org'", &[]).expect("Nutzer")
        }
    };
    let (ok, why, ticket) = llmrouter::core::limits::reserve_candidates(&prow, &body, Some(&[cheap, dear]), None);
    assert!(ok, "erster Request muss starten: {why}");
    let t = ticket.expect("Ticket");
    assert!(t.cost >= 1000.0 * 40.0 / 1e6 - 1e-9, "Ticket-Kosten {} zu niedrig", t.cost);
    llmrouter::core::limits::release(Some(t));
}

// --- H1: Output-Obergrenze aus Kontext statt pauschal 4096 --------------------------------------

#[test]
fn est_output_cap_from_context() {
    crate::common::init_env();
    let _g = crate::fix::serial();
    // Kein max_tokens, Route ohne max_output, aber Kontext 200k → Obergrenze 200k statt 4096.
    let r = route(1.0, 10.0, None, Some(200_000));
    let body = json!({"model": "x", "messages": [{"role": "user", "content": "hi"}]});
    let (cost, toks) = llmrouter::core::limits::est_request(&body, Some(&r));
    assert!(toks >= 200_000, "Tokens {} < Kontext-Obergrenze 200k", toks);
    assert!(cost >= 200_000.0 * 10.0 / 1e6 - 1e-9, "Kosten {} zu niedrig", cost);
    // Ohne Routen-Info bleibt die sichere 128k-Obergrenze.
    let (cost2, toks2) = llmrouter::core::limits::est_request(&body, None);
    assert!(toks2 >= 128_000, "Fallback-Obergrenze: {toks2}");
    let _ = cost2;
}

// --- M4-Dokumentation: image_tokens sind Teil von output_tokens (kein Doppel-Posten) ------------
// Der Test belegt die Zählform: fees_from_oai_response rechnet image_tokens zum Bildsatz,
// und der Kommentar an der Stelle verweist auf die Doku (s. fees.rs). Ein „Herausrechnen“
// aus dem Text-Output wurde im nativen Pfad (gesperrt) nicht gebaut – Überbuchung bleibt
// die sichere Richtung; hier nur die Gebührenseite gegen die Basis rot→grün abgesichert.

#[test]
fn image_tokens_counted_at_image_rate() {
    crate::common::init_env();
    let _g = crate::fix::serial();
    let resp = json!({"output": [{"id": "ig_1", "type": "image_generation_call", "status": "completed"}],
        "usage": {"input_tokens": 100, "output_tokens": 800,
            "output_tokens_details": {"image_tokens": 800, "text_tokens": 0}}});
    let f = llmrouter::core::fees::fees_from_oai_response(&resp, None, 1000.0);
    assert_eq!(f.image_out_tokens, 800);
    assert!((f.total - 800.0 * 30.0 / 1e6).abs() < 1e-9, "Bildgebühr {} != 0.024", f.total);
}
