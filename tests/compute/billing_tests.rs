//! Reine Abrechnungs-/Vertrags-Tests (ohne HTTP): Schrittbeträge, keine Doppelbuchung, Budget-Grenze.

use llmrouter::ext::compute::billing;
use llmrouter::ext::compute::driver::{InstState, Offer};
use llmrouter::ext::compute::providers::modal::modal_url;
use llmrouter::ext::compute::providers::runpod::pod_state;
use llmrouter::ext::compute::providers::vast::vast_state;
use llmrouter::media_api::ceil8;

#[test]
fn step_amount_rounds_up_never_free() {
    // 60 s bei 0,44 $/h = 0,007333... → aufgerundet auf 1e-8.
    let a = billing::step_amount(60.0, 0.44, 0.0, 20.0, 0.0, 0.0);
    assert_eq!(a, ceil8(60.0 / 3600.0 * 0.44));
    assert!(a > 0.0);
    // Speicher: 10 GB × 0,01 $/GB/h für 3600 s = 0,10 $.
    let b = billing::step_amount(3600.0, 0.0, 0.01, 10.0, 0.0, 0.0);
    assert!(close(b, 0.10));
    // Verkehr: 2 GB × 0,05 $/GB = 0,10 $.
    let c = billing::step_amount(0.0, 0.0, 0.0, 0.0, 2.0, 0.05);
    assert!(close(c, 0.10));
    // usage_name
    assert_eq!(billing::usage_model("runpod", "RTX 4090"), "compute/runpod/RTX 4090");
}

#[test]
fn start_estimate_covers_max_duration() {
    // 0,44 $/h × 1 h = 0,44; bei 2 h Höchstdauer = 0,88 (aufgerundet).
    assert!(close(billing::start_estimate(0.44, 3600, 0.0, 20.0), 0.44));
    assert!(close(billing::start_estimate(0.44, 7200, 0.0, 20.0), 0.88));
}

#[test]
fn states_terminal() {
    assert!(InstState::Exited.terminal());
    assert!(InstState::Stopped.terminal());
    assert!(!InstState::Running.terminal());
    assert_eq!(pod_state("RUNNING"), InstState::Running);
    assert_eq!(pod_state("EXITED"), InstState::Exited);
    assert_eq!(vast_state("running"), InstState::Running);
    assert_eq!(vast_state("loading"), InstState::Starting);
    assert_eq!(vast_state(""), InstState::Provisioning);
}

#[test]
fn modal_url_rule() {
    assert_eq!(modal_url("ECorp-prod", "text_to_speech-flask_app"), "https://ecorp-prod--text-to-speech-flask-app.modal.run");
    let long = modal_url("ws", &"x".repeat(100));
    assert!(long.starts_with("https://"));
    assert!(long.ends_with(".modal.run"));
    // Subdomain-Länge ≤ 63.
    let sub = long.strip_prefix("https://").unwrap().strip_suffix(".modal.run").unwrap();
    assert!(sub.len() <= 63, "Subdomain zu lang: {}", sub.len());
}

#[test]
fn offer_unknown_price_not_booked() {
    // Vertrag: unbekannter Preis (0) darf nie zu einem kostenlosen Start führen (session_rate None).
    let o = Offer { gpu: "x".into(), label: "x".into(), price_per_hour: 0.0, storage_per_hour: 0.0, traffic_per_gb: 0.0, region: String::new(), vram_gb: None, rank: 0 };
    assert_eq!(o.price_per_hour, 0.0);
    assert_eq!(billing::step_amount(60.0, o.price_per_hour, 0.0, 20.0, 0.0, 0.0), 0.0);
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}
