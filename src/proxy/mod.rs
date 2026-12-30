//! Port von app/proxy.py – API-Gateway: OpenAI- und Anthropic-Format rein, OpenAI-/Anthropic-/Kiro-Provider raus.
//! Auth, Monatsfreigabe, Routing mit Fallback, Messung von tok/s, TTFT und Kosten.
//!
//! Teildateien: `util` (Fehler/Antworten/Helfer), `fields` (Allowlists/Betas), `tools` (Hosted Tools, Thinking-Fix,
//! Erkennung), `upstream` (Header + Request-Bau), `decision` (Routing-Begründung), `prepare`/`prepare2` (Modell/Routen/
//! Budget), `billing` (Token-Herkunft, Kosten, Lernen), `stream` (Streaming ohne Pufferung), `reply` (Nicht-Stream),
//! `attempt` (Versuchsschleife), `handle` (Auth + Pipeline + Cache), `models` (/v1/models), `endpoints` (Routen),
//! `shim*`/`hooks` (lokale Nachbauten für Module, die in diesem Worktree noch Stubs sind).
pub mod attempt;
pub mod billing;
pub mod cache_key;
pub mod credentials;
pub mod decision;
pub mod endpoints;
pub mod fields;
pub mod handle;
pub mod hooks;
pub mod models;
pub mod prepare;
mod prepare2;
pub mod reply;
pub mod stages;
pub mod stream;
pub mod tools;
pub mod upstream;
pub mod util;

pub use attempt::{OR_RETRY, PROVIDER_ACCOUNT, RETRY_STATUS, cool_until};
pub use endpoints::router;
pub use handle::{MAX_BODY, authenticate, authenticate_any, handle, model_candidates, model_fallback_ok};
pub use prepare::{effective_with_host, geo_filter, log_reject, prepare, request_host_of};
pub use tools::{count_images, drop_hosted_tools, has_audio_input, has_image_input, wants_json};
pub use upstream::{build_upstream, provider_headers, route_headers};
pub use util::{Rq, Rsp, err, redact};
