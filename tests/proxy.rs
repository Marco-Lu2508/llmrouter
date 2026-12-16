//! Tests für src/proxy/ (Gegenstücke zu den Proxy-Tests aus tests/test_app.py, gleiche Namen).
//! Alle Tests teilen eine Temp-DB und prozessweite Caches → serialisiert über `fix::serial()`.

mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "proxy/formats.rs"]
mod formats;
#[path = "proxy/streams.rs"]
mod streams;
#[path = "proxy/signatures.rs"]
mod signatures;
#[path = "proxy/build.rs"]
mod build;
#[path = "proxy/routing.rs"]
mod routing;
#[path = "proxy/vertex.rs"]
mod vertex;
#[path = "proxy/endpoints.rs"]
mod endpoints;
#[path = "proxy/sec_limits.rs"]
mod sec_limits;
