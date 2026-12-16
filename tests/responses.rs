//! Tests für src/responses/, src/completions.rs und den Router von src/apipaths/ (Gegenstücke zu tests/test_app.py und
//! tests/test_compat_harness.py, gleiche Namen).
#[path = "common/mod.rs"]
mod common;
#[path = "responses/fake.rs"]
mod fake;
#[path = "responses/http.rs"]
mod http;
#[path = "responses/bridge.rs"]
mod bridge;
#[path = "responses/vectors.rs"]
mod vectors;
