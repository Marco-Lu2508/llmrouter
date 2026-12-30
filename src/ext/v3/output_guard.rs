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
    if pii_block || mask_pii {
        // `replace` statt `scan`: ohne Längengrenze, sonst bliebe das Ende sehr langer Antworten ungeprüft
        let mut hits = 0usize;
        let masked = pii::replace(text, &pii::KINDS, &mut |k, _| {
            hits += 1;
            pii::token(k).to_string()
        });
        if hits > 0 {
            return if pii_block { OutAction::Block("pii_output".to_string()) } else { OutAction::Mask(masked) };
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
    check_docs(std::slice::from_mut(v))
}

/// Wie `check_json` für mehrere zusammengehörige Dokumente (Events eines Streams). Texte desselben Feldes werden auch
/// aneinandergehängt geprüft: Ein Secret, das auf mehrere Events oder `parts` verteilt ist, fällt sonst nicht auf.
pub fn check_docs(docs: &mut [serde_json::Value]) -> Result<(), String> {
    use serde_json::Value;
    use std::collections::BTreeMap;
    fn collect<'a>(v: &'a mut Value, key: &str, out: &mut BTreeMap<String, Vec<&'a mut String>>) {
        match v {
            Value::String(s) if !is_technical(key) => out.entry(key.to_string()).or_default().push(s),
            Value::Array(a) => a.iter_mut().for_each(|x| collect(x, key, out)),
            Value::Object(o) => o.iter_mut().for_each(|(k, x)| collect(x, k, out)),
            _ => {}
        }
    }
    if !enabled() {
        return Ok(());
    }
    let block = block_pii();
    let mut fields = BTreeMap::new();
    docs.iter_mut().for_each(|d| collect(d, "", &mut fields));
    for parts in fields.values_mut() {
        if parts.len() > 1 {
            check_joined(parts, block)?;
        }
        for s in parts.iter_mut() {
            match check_text(s, None, &[], true, block) {
                OutAction::Block(r) => return Err(r),
                OutAction::Mask(m) => **s = m,
                OutAction::Allow(_) => {}
            }
        }
    }
    Ok(())
}

/// Prüft die Stücke als einen Text. Eine Fundstelle über mehrere Stücke wird im ersten ersetzt und aus den übrigen entfernt.
fn check_joined(parts: &mut [&mut String], block: bool) -> Result<(), String> {
    let mut ends = Vec::with_capacity(parts.len());
    let mut all = String::new();
    for p in parts.iter() {
        all.push_str(p);
        ends.push(all.len());
    }
    if canary::inspect_text(&all, None).is_some() {
        return Err("markdown_exfiltration".into());
    }
    let mut spans = pii::spans(&all, &pii::KINDS);
    if spans.is_empty() {
        return Ok(());
    }
    if block {
        return Err("pii_output".into());
    }
    for (kind, s, e) in spans.iter_mut().filter(|x| x.0 == "email") {
        // „a@x.de“ + „Danke“ sieht zusammen wie eine längere Adresse aus: am Stückende aufhören, wenn sie dort schon vollständig ist
        let from = ends.partition_point(|b| *b <= *s);
        if let Some(b) = ends[from..].iter().take_while(|b| **b < *e).find(|b| pii::spans(&all[*s..**b], &[*kind]) == [(*kind, 0, **b - *s)]) {
            *e = *b;
        }
    }
    let (mut start, mut i) = (0, 0);
    for (p, end) in parts.iter_mut().zip(ends) {
        let (mut out, mut pos) = (String::new(), start);
        while i < spans.len() && spans[i].1 < end {
            let (kind, s, e) = spans[i];
            if s >= start {
                out.push_str(&all[pos..s]);
                out.push_str(pii::token(kind));
            }
            pos = e.min(end);
            if e > end {
                break; // geht im nächsten Stück weiter
            }
            i += 1;
        }
        out.push_str(&all[pos..end]);
        **p = out;
        start = end;
    }
    Ok(())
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
