//! Tests für src/media_direct/ (Gegenstücke zu test_openai_direct_media, test_google_direct_media, test_meta_xiaomi_direct_media,
//! test_deepinfra_media (Sync-/Build-/Kosten-Teil), test_deepinfra_deprecated_iso aus tests/test_app.py).
//! Netz-Pfade (Abgleich) gegen FakeUpstream auf 127.0.0.1. End-to-End über /v1/images, /v1/audio/*, /v1/rerank, /v1/videos
//! steht in media_direct/e2e.rs.
//! Vergleichsvektoren: tests/fixtures/media_direct_vectors.json (tests/fixtures/gen_media_direct.py).
mod common;
#[path = "media_direct/e2e.rs"]
mod e2e;
#[path = "media_direct/named.rs"]
mod named;
#[path = "media_direct/syncs.rs"]
mod syncs;
#[path = "media_direct/vectors.rs"]
mod vectors;
#[path = "media_direct/newmodels.rs"]
mod newmodels;

/// Alle Tests teilen eine Temp-DB und globale Zustände (DI_API) → seriell.
use vectors::SERIAL;

// --- Vergleichsvektoren (Python ist die Wahrheit) ----------------------------------------------------------------

#[test]
fn vectors_pricing_tables_exact() {
    let _g = SERIAL.blocking_lock();
    let _ = common::db_dir();
    assert_eq!(vectors::check(&["table"]), 6);
}

#[test]
fn vectors_di_pricing_and_schema() {
    let _g = SERIAL.blocking_lock();
    assert!(vectors::check(&["di_pricing", "slim_schema", "enum_range", "regexes", "dep_ts"]) >= 60);
}

#[test]
fn vectors_estimates() {
    let _g = SERIAL.blocking_lock();
    assert!(vectors::check(&["estimate", "g_estimate"]) >= 200);
}

#[test]
fn vectors_costs_exact() {
    let _g = SERIAL.blocking_lock();
    assert!(vectors::check(&["oai_cost", "g_usage_cost", "gtok", "cost_of"]) >= 200);
}

#[test]
fn vectors_requests() {
    let _g = SERIAL.blocking_lock();
    let _ = common::db_dir();
    assert!(vectors::check(&["build", "size_for", "url_of", "data_url", "gnative", "api_of"]) >= 100);
}

#[test]
fn vectors_responses() {
    let _g = SERIAL.blocking_lock();
    assert!(vectors::check(&["parse_sse_audio", "g_parts", "pcm_to_wav", "parse_rerank", "parse_audio"]) >= 30);
}

#[test]
fn vectors_cover_everything() {
    let _g = SERIAL.blocking_lock();
    let v = vectors::all();
    let n = v["cases"].as_array().map(Vec::len).unwrap_or(0);
    assert!(n >= 700, "{n}");
    assert_eq!(vectors::check(&[]), n);
}

// --- Abgleich: Python- vs. Rust-Sync gegen dieselben Fixture-Antworten ---------------------------------------------

#[tokio::test]
async fn sync_vectors_openai() {
    let _g = SERIAL.lock().await;
    assert_eq!(syncs::scenario_ok("openai_basic").await, 6);
    assert_eq!(syncs::scenario_ok("openai_all_tables").await, 1);
}

#[tokio::test]
async fn sync_vectors_google() {
    let _g = SERIAL.lock().await;
    assert_eq!(syncs::scenario_ok("google_basic").await, 5);
    assert_eq!(syncs::scenario_ok("google_all_tables").await, 1);
}

#[tokio::test]
async fn sync_vectors_meta_xiaomi() {
    let _g = SERIAL.lock().await;
    assert_eq!(syncs::scenario_ok("meta_basic").await, 4);
    assert_eq!(syncs::scenario_ok("xiaomi_basic").await, 2);
}

#[tokio::test]
async fn sync_vectors_deepinfra() {
    let _g = SERIAL.lock().await;
    assert_eq!(syncs::scenario_ok("deepinfra_basic").await, 5);
    assert_eq!(syncs::scenario_ok("deepinfra_whisper_free").await, 1);
}
