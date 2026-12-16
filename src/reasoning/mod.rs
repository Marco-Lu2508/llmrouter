//! Port von app/reasoning.py – Reasoning-/Thinking-Dialekte je Anbieter, Effort-Mapping, API-Effort-Sync.
//! Teile: `tables` (Konstanten), `spec` (Client-Wunsch lesen, clamp), `levels` (Fähigkeiten, public),
//! `apply` (Upstream-Payload setzen), `budget` (Qwen fit_budget), `sync` (Live-Probe + sync_api_efforts).

pub mod apply;
pub mod budget;
pub mod info;
pub mod levels;
pub mod spec;
pub mod sync;
pub mod tables;

pub use apply::{apply_oa, normalize_out};
pub use budget::fit_budget;
pub use info::{model_info, needs_responses, openai_api_levels, style};
pub use levels::{levels, public, public_info};
pub use spec::{clamp, spec, Spec};
pub use sync::{parse_allowed, probe, sync_api_efforts};
