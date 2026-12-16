//! Port von app/kiro.py: Kiro (Amazon Q Developer / CodeWhisperer) mit langlebigem API-Key (`ksk_…`).
//!
//! - Auth: `Authorization: Bearer <key>` + `tokentype: API_KEY`. Nur der regionale Host `https://q.<region>.amazonaws.com`.
//! - Modelle: `GET /ListAvailableModels?origin=AI_EDITOR` (kostenlos).
//! - Chat: `POST /generateAssistantResponse` → AWS-EventStream (binär), immer gestreamt.
//! - Kiro rechnet in Credits pro Request ab (`meteringEvent.usage`).
//!
//! Untermodule: `models` (Modellliste), `request` (OpenAI-Chat → conversationState), `stream` (EventStream + Antwort).
pub mod answer;
pub mod body;
pub mod models;
pub mod request;
pub mod sse;
pub mod stream;

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

pub use answer::collect;
pub use body::build_request;
pub use models::list_models;
pub use sse::oa_events;
pub use stream::{EventStream, encode_event};

/// Zusatz-Credit laut kiro.dev/pricing = teuerster Fall → Untergrenze bei öffentlicher Nutzung.
pub const CREDIT_USD: f64 = 0.04;
pub const TARGET: &str = "AmazonCodeWhispererStreamingService.GenerateAssistantResponse";
pub const ORIGIN: &str = "AI_EDITOR";
pub const REGIONS: [&str; 2] = ["us-east-1", "eu-central-1"];
pub const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];
/// output_config.effort + thinking adaptive.
pub const ADAPTIVE: [&str; 3] = ["claude-opus-5", "claude-opus-5.5", "claude-sonnet-5"];
/// reasoning.effort.
pub const NATIVE_REASONING: [&str; 3] = ["gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna"];
pub const MAX_IMAGES: usize = 10;
pub const MAX_TOOL_DESC: usize = 9000;
pub(crate) const EMPTY: &str = "Please proceed with the task.";
pub(crate) const TOOL: &str = "Tool results provided.";
pub(crate) const IMG_FORMATS: [(&str, &str); 5] = [
    ("image/png", "png"),
    ("image/jpeg", "jpeg"),
    ("image/jpg", "jpeg"),
    ("image/gif", "gif"),
    ("image/webp", "webp"),
];

static KIRO_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^https://q\.(us-east-1|eu-central-1)\.amazonaws\.com$").expect("regex"));

/// Fehler-Event im Kiro-Stream (ThrottlingException, ValidationException …). Text = Python-`str(KiroError)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KiroError(pub String);

impl std::fmt::Display for KiroError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for KiroError {}

/// Python `base_url.rstrip("/")`; None → "".
pub(crate) fn norm(base_url: &str) -> &str {
    base_url.trim_end_matches('/')
}

pub fn is_kiro(base_url: &str) -> bool {
    KIRO_HOST_RE.is_match(norm(base_url))
}

/// Request-Header wie `headers(key, target, accept)`. `target = None` → kein Content-Type/x-amz-target.
pub fn headers(key: Option<&str>, target: Option<&str>, accept: &str) -> Vec<(&'static str, String)> {
    let mut h: Vec<(&'static str, String)> = vec![
        ("accept", accept.to_string()),
        ("tokentype", "API_KEY".into()),
        ("amz-sdk-request", "attempt=1; max=1".into()),
        ("amz-sdk-invocation-id", uuid::Uuid::new_v4().to_string()),
        ("x-amzn-codewhisperer-optout", "true".into()),
    ];
    if let Some(t) = target {
        h.push(("content-type", "application/x-amz-json-1.0".into()));
        h.push(("x-amz-target", t.to_string()));
    }
    if let Some(k) = key.filter(|k| !k.is_empty()) {
        h.push(("authorization", format!("Bearer {k}")));
    }
    h
}

/// Standard-Header für Streaming-Chat (`headers(key)` mit Default-Target/-Accept).
pub fn chat_headers(key: Option<&str>) -> Vec<(&'static str, String)> {
    headers(key, Some(TARGET), "application/vnd.amazon.eventstream")
}

pub fn supports_images(model: &str) -> bool {
    model.to_lowercase().contains("claude") // Kiro nimmt Bilder nur bei Claude-Modellen an
}

/// Reasoning-Stufen für Modellseite/Chat/`/v1/models`; None = kein Reasoning.
pub fn levels(model: &str) -> Option<Value> {
    let m = model.to_lowercase();
    if ADAPTIVE.contains(&m.as_str()) {
        // ohne Felder denkt Claude auf Kiro nicht → abschaltbar
        return Some(json!({"mode": "effort", "levels": EFFORTS, "can_off": true, "default": null, "always": false}));
    }
    if NATIVE_REASONING.contains(&m.as_str()) {
        // ohne Feld gilt Kiros Standard; „aus“ ist nicht dokumentiert
        return Some(json!({"mode": "effort", "levels": EFFORTS, "can_off": false, "default": null, "always": true}));
    }
    None
}
