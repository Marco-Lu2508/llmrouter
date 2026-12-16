//! Azure/Microsoft Foundry als Anbieter: Datenebene (OpenAI-v1 + Claude-Messages, Key + Entra),
//! ARM-Import, Retail-Preise, Fehler/Rate-Limits – nur Fake-Server auf 127.0.0.1.
mod common;
#[path = "azure/fakes.rs"]
mod fakes;
#[path = "azure/data_plane.rs"]
mod data_plane;
#[path = "azure/errors.rs"]
mod errors;
#[path = "azure/import_prices.rs"]
mod import_prices;
#[path = "azure/admin_ui.rs"]
mod admin_ui;
#[path = "azure/host_security.rs"]
mod host_security;
