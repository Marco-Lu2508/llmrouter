//! Port von app/responses.py – OpenAI Responses-API (`POST /v1/responses`) und Übersetzung in beide Richtungen.
//!
//! Wege: Client spricht Responses + Route ist OpenAI → nativ durchreichen (`native`); sonst Responses → Chat übersetzen,
//! normale Pipeline (`routes`), zurück nach Responses (`out`). Chat/Messages → Responses-only-Modell: `convert`/`events`
//! (von der Versuchsschleife in proxy/ genutzt). Hosted Tools rechnet OpenAI außerhalb der Token-Preise ab → raus aus
//! `tools`. `store` ist standardmäßig AUS; fremde Response-IDs sind gesperrt (usage.gen_id gehört dem Nutzer).
//!
//! Teildateien: `convert` (Usage, Chat→Responses), `events` (Responses-SSE→Chat-Chunks), `request` (Responses→Chat),
//! `out` (Chat→Responses, Stream), `native` (Validierung/Payload), `native_call` (OpenAI-Durchreichen + Abrechnung), `routes` (Endpunkte).
pub mod background;
pub mod convert;
pub mod events;
pub mod native;
pub mod native_call;
pub mod out;
pub mod request;
pub mod routes;
pub mod ws;

use serde_json::Value;

use crate::core::Route;

pub use convert::{chat_to_responses, responses_only, responses_to_chat, usage_c2r, usage_r2c};
pub use events::RespToChat;
pub use native::{bill, native_payload, validate};
pub use out::{chat_stream_to_responses, chat_to_responses_response};
pub use request::{BadRequest, NsMap, PREV_ID_HINT, flatten_tools, responses_to_chat_request};
pub use routes::router;

pub const RESP_FIELDS: &[&str] = &[
    "model", "input", "instructions", "max_output_tokens", "temperature", "top_p", "tools", "tool_choice", "parallel_tool_calls", "text",
    "reasoning", "stream", "truncation", "include", "previous_response_id", "store", "prompt_cache_key", "safety_identifier", "user",
    "top_logprobs", "max_tool_calls", "metadata", "prompt_cache_options", "background", "background_options", "stream_options",
    "service_tier",
];
pub const INCLUDE_OK: &[&str] = &[
    "reasoning.encrypted_content", "message.output_text.logprobs", "message.input_image.image_url",
];
/// Führt der Client selbst aus. `clock`/`video_read` sind Hosted-Tools ohne Gebühr (Video: explizit
/// „No additional fee“; clock: keine Preiszeile) und laufen nur nativ (s. `native_only_field`).
pub const CLIENT_TOOLS: &[&str] = &["function", "custom", "namespace", "local_shell", "shell", "apply_patch", "clock", "video_read"];
/// Ohne Übersetzung in Chat-Funktionen.
pub const NATIVE_ONLY_TOOLS: &[&str] = &["custom", "local_shell", "shell", "apply_patch", "clock", "video_read"];
/// Kleinstes `max_output_tokens`, das die Responses-API annimmt (darunter 400 `The number must be >= 16`).
pub const RESP_MIN_OUTPUT: i64 = 16;
pub const NS_SEP: &str = "__";
pub const RESPONSES_ONLY_HINTS: &[&str] = &["only supported in v1/responses", "not a chat model", "use the v1/responses endpoint"];

/// `f"{prefix}_{uuid4().hex[:24]}"`
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", &uuid::Uuid::new_v4().simple().to_string()[..24])
}

/// Python `int(v or 0)` auf JSON-Werten (ungültig → 0).
pub fn pyint0(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        Some(Value::Bool(b)) => i64::from(*b),
        _ => 0,
    }
}

/// Route ist die echte OpenAI-API (nur dort gibt es Responses nativ).
pub fn is_native(r: &Route) -> bool {
    // Azure (v1-Dialekt …/openai/v1) kann Responses nativ – aber je Feature nur das Belegte
    // (s. `native.rs`: background/cancel/resume; Rest auf Azure → 400).
    // Azure-Routen erkennt man am Dialekt-Marker (core::routing setzt ptype auf openai/anthropic).
    if crate::azure::is_azure_route(r) {
        return crate::azure::dialect_of(r) == "openai";
    }
    let host_ok = url::Url::parse(&r.base_url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).is_some_and(|h| h == "api.openai.com");
    r.ptype == "openai" && (host_ok || r.pname == "openai")
}

/// Ist die Route Azure? (Feature-Gating: nur Belegtes durchlassen.)
pub fn is_azure(r: &Route) -> bool {
    crate::azure::is_azure_route(r)
}

