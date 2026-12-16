//! Port von app/thoughts.py – Denkspur-Gedächtnis pro Tool-Call. Damit Reasoning-Modelle in Tool-Schleifen nie an
//! fehlenden Signaturen scheitern (Claude thinking, Gemini thought_signature, OpenRouter reasoning_details).
//!
//! Kanonisches Format = OpenRouter `reasoning_details` (reasoning.text mit signature, reasoning.encrypted mit data).
//! Aufteilung: `store` (Speicher), `details` (Konvertierung), `recorder` (Mitschreiben), `inject` (Wiederherstellen).
mod details;
mod inject;
mod recorder;
mod store;

pub use self::details::{an_to_details, details_to_an};
pub use self::inject::{inject_an, inject_oa};
pub use self::recorder::Recorder;
pub use self::store::{clear, recall};

/// Gültigkeit eines Eintrags in Sekunden (6 h).
pub const TTL: i64 = 6 * 3600;
pub const MAX_ENTRIES: usize = 20000;
pub const MAX_BYTES: i64 = 64_000_000;
pub const AN_FMT: &str = "anthropic-claude-v1";
pub const GEMINI_SKIP: &str = "skip_thought_signature_validator";
