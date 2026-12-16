//! Produktname und daraus abgeleitete Kennungen.
//!
//! Der Anzeigename der Instanz kommt aus der Einstellung `site_name` (Admin → Einstellungen), Standard
//! „LLM Router“. Daraus abgeleitet: `slug` (klein, nur a–z/0–9, z. B. für Provider-IDs in Client-Konfigs und
//! `<slug>/auto`) und `env_prefix` (groß, für Umgebungsvariablen in der Doku, z. B. `LLMROUTER_API_KEY`).
//! Technische Kennungen (Metriken, Header, OTEL-Attribute, Binary) heißen immer `llmrouter` – unabhängig vom Namen.
use std::sync::OnceLock;

use crate::db;

/// Technische Kennung des Produkts (Crate, Binary, Metrik-Präfix, OTEL-Namensraum).
pub const PRODUCT: &str = "llmrouter";
/// Anzeigename, wenn `site_name` leer ist.
pub const DEFAULT_NAME: &str = "LLM Router";
/// Präfix eigener HTTP-Header (Antworten an Clients, Webhooks).
pub const HDR: &str = "x-llmrouter-";
/// Interner Provider-Name für Ablehnungen durch den Router selbst (usage.provider).
pub const SELF_PROVIDER: &str = "router";

/// Anzeigename der Instanz.
pub fn site_name() -> String {
    let s = db::get_setting("site_name");
    let s = s.trim();
    if s.is_empty() { DEFAULT_NAME.to_string() } else { s.to_string() }
}

/// Kurzname aus einem Anzeigenamen: klein, nur a–z/0–9; leer → `llmrouter`.
pub fn slug_of(name: &str) -> String {
    let s: String = name.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).take(32).collect();
    if s.is_empty() { PRODUCT.to_string() } else { s }
}

/// Kurzname der Instanz (z. B. `llmrouter`), für Provider-IDs in Client-Konfigs und `<slug>/auto`.
pub fn slug() -> String {
    slug_of(&site_name())
}

/// Präfix für Umgebungsvariablen in Doku/Beispielen (z. B. `LLMROUTER`).
pub fn env_prefix() -> String {
    slug().to_uppercase()
}

/// Name der Umgebungsvariable für den API-Key in Doku/Beispielen (z. B. `LLMROUTER_API_KEY`).
pub fn key_env() -> String {
    format!("{}_API_KEY", env_prefix())
}

/// Präfix für Meldungen des Routers selbst an API-Clients (z. B. „LLM Router: Monatslimit erreicht“).
pub fn msg(why: &str) -> String {
    format!("{}: {why}", site_name())
}

/// Eigene CA (PEM) aus `LR_CA_CERT` (Dateipfad), einmal gelesen. Nur wenn sie wie ein Zertifikat aussieht.
pub fn ca_pem() -> Option<&'static str> {
    static CA: OnceLock<Option<String>> = OnceLock::new();
    CA.get_or_init(|| {
        let p = std::env::var("LR_CA_CERT").ok().filter(|p| !p.trim().is_empty())?;
        let s = std::fs::read_to_string(p.trim()).ok()?;
        (s.contains("-----BEGIN CERTIFICATE-----") && s.len() < 64_000).then_some(s)
    })
    .as_deref()
}

/// Dateiname der eigenen CA in Doku/Beispielen (`LR_CA_NAME`, sonst `<slug>-ca.crt`). None = keine eigene CA.
pub fn ca_name() -> Option<String> {
    ca_pem()?;
    let n = std::env::var("LR_CA_NAME").unwrap_or_default();
    let n: String = n.trim().chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).take(64).collect();
    Some(if n.is_empty() { format!("{}-ca.crt", slug()) } else { n })
}

/// SHA-256-Fingerabdruck der eigenen CA (DER, `AA:BB:…`), zum Abgleich in der Doku.
pub fn ca_fingerprint() -> Option<String> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let pem = ca_pem()?;
    let a = pem.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let b = a + pem[a..].find("-----END CERTIFICATE-----")?;
    let b64: String = pem[a..b].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let d = sha2::Sha256::digest(&der);
    Some(d.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slug_of("LLM Router"), "llmrouter");
        assert_eq!(slug_of("Acme-AI Gateway!"), "acmeaigateway");
        assert_eq!(slug_of("Übersicht"), "bersicht");
        assert_eq!(slug_of("***"), "llmrouter");
    }
}
