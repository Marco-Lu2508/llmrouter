//! Restliche Python-Tests aus tests/test_app.py und tests/test_compat_harness.py (Preise, Zeittarife, Reasoning,
//! Katalog, Abrechnung, Kompatibilität) – gleiche Namen wie in Python.
//! Alle Tests teilen eine Temp-DB und prozessweite Caches → serialisiert über `fix::serial()`.

mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "rest/pricing.rs"]
mod pricing;
#[path = "rest/timepricing.rs"]
mod timepricing;
#[path = "rest/billing.rs"]
mod billing;
#[path = "rest/reasoning.rs"]
mod reasoning;
#[path = "rest/routing.rs"]
mod routing;
#[path = "rest/cost.rs"]
mod cost;
#[path = "rest/audio.rs"]
mod audio;
#[path = "rest/parity.rs"]
mod parity;
#[path = "responses/fake.rs"]
mod fake;
#[path = "rest/compat.rs"]
mod compat;
#[path = "rest/modelpage.rs"]
mod modelpage;
