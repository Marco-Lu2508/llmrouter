//! Tests für GPU-Compute (`src/ext/compute/`): Fakes je Anbieter (zustandsbehaftet, nur selbst vergebene IDs,
//! sonst 404) mit Antwortformen aus der Doku. Es gibt nie echte Aufrufe an einen Anbieter mit Anmeldung.
mod common;
#[path = "compute/h.rs"]
mod h;
#[path = "compute/fakes.rs"]
mod fakes;
#[path = "compute/api.rs"]
mod api_tests;
#[path = "compute/billing_tests.rs"]
mod billing_tests;
#[path = "compute/fix_tests.rs"]
mod fix_tests;

use common::FakeUpstream;
use fakes::*;
use llmrouter::ext::compute::driver::Driver;

/// Synchroner Test-Helfer: DB initialisieren + Caches zurücksetzen (Treiber-Tests berühren die DB nicht;
/// die globalen Fake-Flags sind jetzt namensbasiert, sodass keine Sperre nötig ist).
fn serial_sync() -> parking_lot::MutexGuard<'static, ()> {
    crate::h::serial_sync_guard()
}

#[test]
fn fake_runpod_lifecycle() {
    let _g = serial_sync();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let fake = FakeUpstream::spawn(runpod_router()).await;
        let d = runpod_pod_driver(&fake.base);
        let spec = spec("lr_test1", "NVIDIA GeForce RTX 4090-1-GPU");
        let started = d.start(&spec).await.expect("start");
        assert_eq!(started.upstream_id, "pod_test1");
        assert_eq!(started.price_per_hour, Some(0.44));
        let st = d.status("pod_test1").await.expect("status");
        assert_eq!(st.state.as_str(), "running");
        assert!(st.mark.starts_with("lr-") && st.mark.ends_with("lr_test1"), "Marke mit Installations-Praefix: {}", st.mark);
        d.stop("pod_test1").await.expect("stop");
        let st2 = d.status("pod_test1").await.expect("status2");
        assert_eq!(st2.state.as_str(), "exited");
        // Fremde ID → 404-Fehler des Anbieters, kein Erfolg.
        assert!(d.status("pod_fremd").await.is_err());
        let off = d.offers("NVIDIA GeForce RTX 4090-1-GPU", "", 0.5).await.expect("offers");
        assert_eq!(off.len(), 1);
        assert_eq!(off[0].price_per_hour, 0.44);
        // Über Höchstpreis → kein Angebot.
        assert!(d.offers("NVIDIA GeForce RTX 4090-1-GPU", "", 0.1).await.expect("offers").is_empty());
    });
}

#[test]
fn fake_runpod_start_timeout_is_ambiguous() {
    let _g = serial_sync();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let fake = FakeUpstream::spawn(runpod_router()).await;
        *RUNPOD_HANG_START.lock() = true;
        let d = runpod_pod_driver(&fake.base);
        // Kurzes Timeout des Treibers: die Antwort „hängt“, der Start ist unklar (ambiguous).
        let d2 = runpod_pod_driver_timeout(&fake.base);
        let started = d2.start(&spec("lr_hang", "NVIDIA GeForce RTX 4090-1-GPU")).await.expect("start ambiguous");
        assert!(started.unknown);
        // Abgleich findet die Instanz über die Marke und stoppt sie.
        let listed = d.list().await.expect("list");
        assert!(listed.iter().any(|i| i.mark.ends_with("lr_hang")), "Marke im Abgleich: {:?}", listed.iter().map(|i| &i.mark).collect::<Vec<_>>());
        let _ = d; // Fahrer lebt weiter
    });
}

#[test]
fn fake_vast_lifecycle() {
    let _g = serial_sync();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let fake = FakeUpstream::spawn(vast_router()).await;
        let d = vast_driver(&fake.base);
        let started = d.start(&spec("lr_vast1", "RTX 4090")).await.expect("start");
        assert_eq!(started.upstream_id, "12345");
        let st = d.status("12345").await.expect("status");
        assert_eq!(st.state.as_str(), "running");
        assert!(st.mark.starts_with("lr-") && st.mark.ends_with("lr_vast1"), "Marke mit Installations-Praefix: {}", st.mark);
        assert_eq!(st.price_per_hour, Some(0.35));
        d.stop("12345").await.expect("stop");
        let st2 = d.status("12345").await.expect("status2");
        assert_eq!(st2.state.as_str(), "exited"); // nach Destroy weg → terminal
        // Unbekannte ID: Anbieter antwortet 404 → Treiber meldet terminal (exited), kein Fehler.
        let unk = d.status("99999").await.expect("unbekannt = terminal");
        assert_eq!(unk.state.as_str(), "exited");
        let off = d.offers("RTX 4090", "", 0.4).await.expect("offers");
        assert_eq!(off.len(), 1);
        assert_eq!(off[0].price_per_hour, 0.35);
    });
}

#[test]
fn fake_lambda_lifecycle() {
    let _g = serial_sync();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let fake = FakeUpstream::spawn(lambda_router()).await;
        let d = lambda_driver(&fake.base);
        let started = d.start(&spec("lr_lam1", "gpu_1x_l40s")).await.expect("start");
        assert_eq!(started.upstream_id, "inst_lam1");
        let st = d.status("inst_lam1").await.expect("status");
        assert_eq!(st.state.as_str(), "running");
        assert!(st.mark.starts_with("lr-") && st.mark.ends_with("lr_lam1"), "Tag mit Installations-Praefix: {}", st.mark);
        assert_eq!(st.price_per_hour, Some(0.99));
        d.stop("inst_lam1").await.expect("stop");
        assert!(d.status("inst_lam1").await.is_err()); // terminiert → 404 beim Fake
        let off = d.offers("gpu_1x_l40s", "us-west-1", 2.0).await.expect("offers");
        assert_eq!(off.len(), 1);
        assert_eq!(off[0].price_per_hour, 0.99);
    });
}

#[test]
fn fake_cloudrun_lifecycle() {
    let _g = serial_sync();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let fake = FakeUpstream::spawn(cloudrun_router()).await;
        let d = cloudrun_driver(&fake.base);
        let mut s = spec("cr1", "nvidia-l4");
        s.region = "europe-west4".to_string();
        s.extra.insert("price_per_hour".to_string(), "2.5".to_string());
        let started = d.start(&s).await.expect("start");
        assert!(started.upstream_id.contains("lr-") && started.upstream_id.contains("cr1"), "CloudRun-Name mit Praefix: {}", started.upstream_id);
        assert_eq!(started.price_per_hour, Some(2.5));
        let st = d.status(&started.upstream_id).await.expect("status");
        assert_eq!(st.state.as_str(), "running");
        assert!(st.mark.ends_with("cr1"), "Marke mit Praefix: {}", st.mark);
        d.stop(&started.upstream_id).await.expect("stop");
        let listed = d.list().await.expect("list");
        assert!(listed.iter().all(|i| !i.mark.is_empty() || i.upstream_id.contains("lr-cmp")));
        // Ohne Preis in der Vorlage → Ablehnung (unknown_price), kein Start.
        let mut s2 = spec("cr2", "nvidia-l4");
        s2.region = "europe-west4".to_string();
        let err = d.start(&s2).await.expect_err("ohne Preis muss abgelehnt werden");
        assert_eq!(err.class, "unknown_price");
    });
}

#[test]
fn fake_modal_no_restart_start() {
    let _g = serial_sync();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let fake = FakeUpstream::spawn(wellness_router()).await;
        let d = modal_driver(&fake.base);
        let mut s = spec("mo1", "A100");
        s.image = format!("{}/svc", fake.base);
        s.extra.insert("price_per_hour".to_string(), "1.5".to_string());
        let started = d.start(&s).await.expect("start");
        assert_eq!(started.upstream_id, s.image);
        assert_eq!(started.price_per_hour, Some(1.5));
        let st = d.status(&started.upstream_id).await.expect("status");
        assert_eq!(st.state.as_str(), "running");
        d.stop(&started.upstream_id).await.expect("stop noop");
        // Ohne Preis → unknown_price (nie kostenlos); mit Preis, aber ohne Adresse → unsupported (kein REST-Start bei Modal).
        let s_none = spec("mo0", "A100");
        let err0 = d.start(&s_none).await.expect_err("ohne Preis abgelehnt");
        assert_eq!(err0.class, "unknown_price");
        let mut s2 = spec("mo2", "A100");
        s2.extra.insert("price_per_hour".to_string(), "1.5".to_string());
        s2.image = String::new();
        let d2 = modal_driver_no_endpoint(&fake.base);
        let err = d2.start(&s2).await.expect_err("ohne Adresse abgelehnt");
        assert_eq!(err.class, "unsupported");
    });
}
