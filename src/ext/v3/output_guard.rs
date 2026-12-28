//! Output-Guardrails (inkl. Streaming-Sliding-Window-Puffer & Canary-Firewall).
//!
//! Prüft Modell-Antworten auf:
//! - Canary-Leak & Markdown-Image-Exfiltration (`canary::inspect_text`)
//! - PII / API-Key-Leaks (über bestehende `gw_guard::pii::scan`)
//! - Konfigurierbare `blocked_terms`
//! - Fail-Closed Default (`on_error = "block"`), optional `"allow"`

use crate::ext::gw_guard::pii;
use crate::db;

use super::canary;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutAction {
    Allow(String),
    Mask(String),
    Block(String),
}

/// Konfigurierte Output-Guardrail-Policy laden.
pub fn enabled() -> bool {
    db::get_setting("output_guardrails_on") == "1"
}

pub fn block_pii() -> bool {
    db::get_setting("output_guardrails_pii_mode") == "block"
}

/// Prüft einen vollständigen Antworttext oder ein Sliding-Window-Stück.
pub fn check_text(text: &str, canary_tok: Option<&str>, blocked_terms: &[String], mask_pii: bool, pii_block: bool) -> OutAction {
    if let Some(f) = canary::inspect_text(text, canary_tok) {
        let reason = match f {
            canary::Finding::CanaryLeak => "canary_leak",
            canary::Finding::MarkdownExfiltration(_) => "markdown_exfiltration",
        };
        return OutAction::Block(reason.to_string());
    }
    let low = text.to_lowercase();
    for term in blocked_terms {
        let t = term.trim().to_lowercase();
        if !t.is_empty() && low.contains(&t) {
            return OutAction::Block("blocked_term".to_string());
        }
    }
    if pii_block {
        let (_, hits) = pii::scan(text, &pii::KINDS);
        if !hits.is_empty() {
            return OutAction::Block("pii_output".to_string());
        }
    } else if mask_pii {
        let (masked, hits) = pii::scan(text, &pii::KINDS);
        if !hits.is_empty() {
            return OutAction::Mask(masked);
        }
    }
    OutAction::Allow(text.to_string())
}

/// Sliding-Window-Puffer für Streaming-Outputs, damit Secrets/Canarys über Chunk-Grenzen
/// hinweg sicher erkannt werden.
pub struct StreamWindow {
    buf: String,
    window: usize,
    canary: Option<String>,
    terms: Vec<String>,
}

impl StreamWindow {
    pub fn new(window: usize, canary: Option<String>, terms: Vec<String>) -> Self {
        Self { buf: String::new(), window: window.clamp(32, 4096), canary, terms }
    }

    /// Nimmt einen neuen Chunk auf und gibt `Err(reason)` zurück, sobald ein Leak erkannt wird.
    pub fn push(&mut self, chunk: &str) -> Result<(), String> {
        self.buf.push_str(chunk);
        match check_text(&self.buf, self.canary.as_deref(), &self.terms, false, false) {
            OutAction::Block(r) => Err(r),
            _ => {
                if self.buf.len() > self.window {
                    let keep_from = self.buf.len() - self.window;
                    let mut cut = keep_from;
                    while cut < self.buf.len() && !self.buf.is_char_boundary(cut) {
                        cut += 1;
                    }
                    self.buf.drain(..cut);
                }
                Ok(())
            }
        }
    }
}
