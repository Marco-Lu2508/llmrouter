//! Tests für core/tiers: Python-Vergleichsvektoren (Preise, order_routes, routes_for, record_usage, conv_key) und
//! die Routing-Tests aus tests/test_conv_routing.py, test_pin_first.py, test_routing_learn.py (gleiche Namen).
//! Alle Tests teilen eine Temp-DB und prozessweite Caches → serialisiert über `fix::serial()`.

mod common;
#[path = "core/conv_routing.rs"]
mod conv_routing;
#[path = "core/fix.rs"]
mod fix;
#[path = "core/http.rs"]
mod http;
#[path = "core/pin_first.rs"]
mod pin_first;
#[path = "core/routing_learn.rs"]
mod routing_learn;
#[path = "core/vectors.rs"]
mod vectors;
#[path = "core/vectors_db.rs"]
mod vectors_db;
#[path = "core/review.rs"]
mod review;
