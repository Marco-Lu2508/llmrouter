//! Tests für src/media_api/ und src/media_video/ (Gegenstücke zu test_media_models, test_deepinfra_media, test_openai_direct_media,
//! test_google_direct_media, test_meta_xiaomi_direct_media aus tests/test_app.py und test_reconcile_text_cost_both_directions).
//! Vergleichsvektoren: tests/fixtures/media_api_vectors.json (erzeugt von tests/fixtures/gen_media_api.py; Python ist die Wahrheit).
mod common;
#[path = "media_api/dashscope.rs"]
mod dashscope;
#[path = "media_api/e2e_or.rs"]
mod e2e_or;
#[path = "media_api/fix.rs"]
mod fix;
#[path = "media_api/vectors.rs"]
mod vectors;

#[test]
fn vectors_ceil8() {
    assert!(vectors::check(&["ceil8"]) >= 30);
}

#[test]
fn vectors_audio_seconds() {
    assert!(vectors::check(&["audio_seconds"]) >= 13);
}

#[test]
fn vectors_estimates() {
    assert!(vectors::check(&["est_image", "est_speech", "speech_text", "est_stt", "est_rerank", "est_video"]) >= 200);
}

#[test]
fn vectors_charge() {
    assert!(vectors::check(&["charge"]) >= 300);
}

#[test]
fn vectors_order_and_job_out() {
    assert!(vectors::check(&["order", "tag_slug", "job_out"]) >= 50);
}

#[test]
fn vectors_cover_everything() {
    let v = vectors::all();
    let n = v["cases"].as_array().map(Vec::len).unwrap_or(0);
    let mut seen = std::collections::BTreeSet::new();
    for c in v["cases"].as_array().into_iter().flatten() {
        seen.insert(c["fn"].as_str().unwrap_or("").to_string());
    }
    assert_eq!(vectors::check(&[]), n);
    assert_eq!(seen.len(), 12, "{seen:?}");
}
