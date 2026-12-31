//! Ausgehende Requests: `public` ist der Client für URLs aus Upstream-Antworten/Nutzerdaten
//! (Ergebnis-URLs, Icon-Downloads) mit DNS-Guard gegen private Ziele. Admin-konfigurierte
//! Provider-/IdP-/MCP-Ziele laufen weiter über den normalen Client in `state.rs`.
pub mod public;
pub mod ws;
