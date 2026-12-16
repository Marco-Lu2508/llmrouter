//! fix-ba-Tests (K3/E1/H3/M6/M3) als eigenes Test-Target: `cargo test --test batch_fixba`.
mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "proxy/formats.rs"]
mod formats;
#[path = "batch/fake2.rs"]
mod fake2;
#[path = "batch/fixba.rs"]
mod fixba;
