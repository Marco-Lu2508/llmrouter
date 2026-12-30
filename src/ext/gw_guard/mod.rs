//! Port von app/ext/gw_guard.py – Guardrails (PII maskieren/blocken, Wortlisten, Längenlimit, Moderation).
pub mod config;
pub mod pii;
pub mod store;

pub use config::{active, effective, merge, normalize, parent_effective, summary};
pub use pii::scan;
pub mod check;
pub mod walk;

pub use check::{ModResult, ModerationError, TermHit, Terms, add_openai_host, check_input, moderate, moderation_provider, remove_openai_host};
