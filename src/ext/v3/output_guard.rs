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

/// Prüft alle Textfelder einer OpenAI- oder Anthropic-Antwort (`choices[].message.{content,reasoning_content,tool_calls}`, `content[].text`).
pub fn check_response_body(
    body: &mut serde_json::Value,
    canary_tok: Option<&str>,
    blocked_terms: &[String],
    mask_pii: bool,
    pii_block: bool,
) -> Result<(), String> {
    let apply = |s: &str| -> Result<Option<String>, String> {
        match check_text(s, canary_tok, blocked_terms, mask_pii, pii_block) {
            OutAction::Block(r) => Err(r),
            OutAction::Mask(m) => Ok(Some(m)),
            OutAction::Allow(_) => Ok(None),
        }
    };
    if let Some(choices) = body.get_mut("choices").and_then(serde_json::Value::as_array_mut) {
        for ch in choices.iter_mut() {
            if let Some(msg) = ch.get_mut("message") {
                for f in ["content", "reasoning_content"] {
                    if let Some(s) = msg.get(f).and_then(serde_json::Value::as_str).map(str::to_string)
                        && let Some(m) = apply(&s)?
                    {
                        msg[f] = serde_json::json!(m);
                    }
                }
                if let Some(tcs) = msg.get_mut("tool_calls").and_then(serde_json::Value::as_array_mut) {
                    for tc in tcs.iter_mut() {
                        if let Some(args) = tc.pointer("/function/arguments").and_then(serde_json::Value::as_str).map(str::to_string)
                            && let Some(m) = apply(&args)?
                        {
                            tc["function"]["arguments"] = serde_json::json!(m);
                        }
                    }
                }
            }
        }
    }
    if let Some(parts) = body.get_mut("content").and_then(serde_json::Value::as_array_mut) {
        for p in parts.iter_mut() {
            if let Some(t) = p.get("text").and_then(serde_json::Value::as_str).map(str::to_string)
                && let Some(m) = apply(&t)?
            {
                p["text"] = serde_json::json!(m);
            }
        }
    }
    Ok(())
}

/// Felder ohne Inhalt für Menschen (Kennungen, Typen, Dateidaten) – dort würde eine Maske das Protokoll zerstören.
fn is_technical(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k == "id" || key.ends_with("Id") || k.ends_with("_id") || matches!(k.as_str(), "jsonrpc" | "method" | "kind" | "role" | "type" | "state" | "timestamp" | "mimetype" | "bytes")
}

/// Prüft alle Texte einer beliebigen JSON-Antwort (z. B. von A2A-Agents) mit den eingestellten Output-Guardrails.
pub fn check_json(v: &mut serde_json::Value) -> Result<(), String> {
    use serde_json::Value;
    fn walk(v: &mut Value, pii_block: bool) -> Result<(), String> {
        match v {
            Value::String(s) => match check_text(s, None, &[], true, pii_block) {
                OutAction::Block(r) => return Err(r),
                OutAction::Mask(m) => *s = m,
                OutAction::Allow(_) => {}
            },
            Value::Array(a) => a.iter_mut().try_for_each(|x| walk(x, pii_block))?,
            Value::Object(o) => o.iter_mut().filter(|(k, x)| !(x.is_string() && is_technical(k))).try_for_each(|(_, x)| walk(x, pii_block))?,
            _ => {}
        }
        Ok(())
    }
    if enabled() { walk(v, block_pii()) } else { Ok(()) }
}

/// Prüft alle Textfelder einer OpenAI-Responses-API-Antwort
/// (`output_text`, `output[].content[].{text,refusal}`, `output[].summary[].text`, `output[].arguments`).
pub fn check_responses_body(
    body: &mut serde_json::Value,
    canary_tok: Option<&str>,
    blocked_terms: &[String],
    mask_pii: bool,
    pii_block: bool,
) -> Result<(), String> {
    let apply = |s: &str| -> Result<Option<String>, String> {
        match check_text(s, canary_tok, blocked_terms, mask_pii, pii_block) {
            OutAction::Block(r) => Err(r),
            OutAction::Mask(m) => Ok(Some(m)),
            OutAction::Allow(_) => Ok(None),
        }
    };
    if let Some(s) = body.get("output_text").and_then(serde_json::Value::as_str).map(str::to_string)
        && let Some(m) = apply(&s)?
    {
        body["output_text"] = serde_json::json!(m);
    }
    if let Some(output) = body.get_mut("output").and_then(serde_json::Value::as_array_mut) {
        for item in output.iter_mut() {
            if let Some(args) = item.get("arguments").and_then(serde_json::Value::as_str).map(str::to_string)
                && let Some(m) = apply(&args)?
            {
                item["arguments"] = serde_json::json!(m);
            }
            for arr_key in ["content", "summary"] {
                if let Some(parts) = item.get_mut(arr_key).and_then(serde_json::Value::as_array_mut) {
                    for p in parts.iter_mut() {
                        for f in ["text", "refusal"] {
                            if let Some(t) = p.get(f).and_then(serde_json::Value::as_str).map(str::to_string)
                                && let Some(m) = apply(&t)?
                            {
                                p[f] = serde_json::json!(m);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sliding-Window-Puffer für Streaming-Outputs, damit Secrets/Canarys über Chunk-Grenzen
/// hinweg sicher erkannt werden.
pub struct StreamWindow {
    buf: String,
    window: usize,
    canary: Option<String>,
    terms: Vec<String>,
    pii_block: bool,
}

impl StreamWindow {
    pub fn new(window: usize, canary: Option<String>, terms: Vec<String>) -> Self {
        Self { buf: String::new(), window: window.clamp(32, 4096), canary, terms, pii_block: false }
    }

    pub fn with_pii_block(mut self, block: bool) -> Self {
        self.pii_block = block;
        self
    }

    /// Nimmt einen neuen Chunk auf und gibt `Err(reason)` zurück, sobald ein Leak/PII erkannt wird.
    pub fn push(&mut self, chunk: &str) -> Result<(), String> {
        self.buf.push_str(chunk);
        match check_text(&self.buf, self.canary.as_deref(), &self.terms, false, self.pii_block) {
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
