//! Tests für src/pages/ + src/clients/ (Gegenstücke zu den Seiten-Tests aus tests/test_app.py, gleiche Namen).
//! Alle Tests teilen eine Temp-DB und prozessweite Caches → serialisiert über `fix::serial()`.

mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "pages/basic.rs"]
mod basic;
#[path = "pages/render.rs"]
mod render;
