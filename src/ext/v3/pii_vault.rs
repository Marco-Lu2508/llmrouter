//! Zero-Leak-PII-Vault (Reversible Tokenization im RAM).
//!
//! Ersetzt sensible Daten pro `(user_id, conv_id)` konsistent durch typisierte Platzhalter
//! (`<EMAIL_1>`, `<IBAN_1>`, `<SECRET_1>`) und de-tokenisiert die Modell-Antwort auf dem Rückweg.
//! Isoliert pro User + Konversation, TTL 15 min, hartes Speicher-Cap.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::bounded::Bounded;

const VAULT_TTL_S: f64 = 900.0;
const MAX_VAULT_SCOPES: usize = 10_000;
const MAX_ENTRIES_PER_SCOPE: usize = 200;

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b").expect("email"));
static IBAN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}\s?[A-Z0-9]{1,4}\b").expect("iban"));

#[derive(Default, Clone)]
struct ScopeMap {
    updated_at: f64,
    orig_to_tok: HashMap<String, String>,
    tok_to_orig: HashMap<String, String>,
    counters: HashMap<&'static str, usize>,
}

static VAULT: LazyLock<Bounded<(i64, String), ScopeMap>> = LazyLock::new(|| Bounded::new(MAX_VAULT_SCOPES));
/// Abgelaufene Scopes höchstens einmal je Minute aufräumen, nicht bei jedem Textstück.
static GC: LazyLock<Bounded<(), ()>> = LazyLock::new(|| Bounded::new(1));

fn intern(scope: &mut ScopeMap, kind: &'static str, orig: &str) -> String {
    if let Some(tok) = scope.orig_to_tok.get(orig) {
        return tok.clone();
    }
    if scope.orig_to_tok.len() >= MAX_ENTRIES_PER_SCOPE {
        return format!("[{kind}_REDACTED]");
    }
    let n = scope.counters.entry(kind).or_insert(0);
    *n += 1;
    let tok = format!("<{kind}_{n}>");
    scope.orig_to_tok.insert(orig.to_string(), tok.clone());
    scope.tok_to_orig.insert(tok.clone(), orig.to_string());
    tok
}

type Map<'a> = &'a mut dyn FnMut(&str) -> String;

fn map_str(v: &mut Value, f: Map) {
    if let Value::String(s) = v {
        *s = f(s);
    }
}

/// Alle Texte eines JSON-Werts, auch Objekt-Schlüssel (Tool-Argumente haben kein festes Schema).
fn map_all(v: &mut Value, f: Map) {
    match v {
        Value::String(s) => *s = f(s),
        Value::Array(a) => a.iter_mut().for_each(|x| map_all(x, f)),
        Value::Object(m) => {
            for (k, mut x) in std::mem::take(m) {
                map_all(&mut x, f);
                m.insert(f(&k), x);
            }
        }
        _ => {}
    }
}

/// JSON als Text (OpenAI-Tool-Argumente): geparst ersetzen, sonst zerstört ein Treffer hinter `\n` die Escape-Sequenz.
fn map_json_text(v: &mut Value, f: Map) {
    let Value::String(s) = v else { return };
    let Ok(old) = serde_json::from_str::<Value>(s) else {
        *s = f(s);
        return;
    };
    let mut new = old.clone();
    map_all(&mut new, f);
    if new != old {
        *s = new.to_string();
    }
}

/// Text oder Liste von Inhaltsblöcken.
fn map_content(v: &mut Value, f: Map) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(|b| map_block(b, f)),
        other => map_str(other, f),
    }
}

/// Ein Inhaltsblock (OpenAI-Part oder Anthropic-Block, auch Tool-Aufruf und -Ergebnis). `thinking` gehört in beide
/// Richtungen dazu: Der Client schickt es zurück, und die Signatur passt nur zum ursprünglichen Text.
fn map_block(b: &mut Value, f: Map) {
    if !b.is_object() {
        return map_str(b, f);
    }
    for k in ["text", "thinking"] {
        if let Some(t) = b.get_mut(k) {
            map_str(t, f);
        }
    }
    let kind = b.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    if kind.ends_with("tool_use") {
        if let Some(i) = b.get_mut("input") {
            map_all(i, f);
        }
    } else if kind.ends_with("tool_result") {
        if let Some(c) = b.get_mut("content") {
            map_content(c, f);
        }
    } else if kind == "document"
        && let Some(src) = b.get_mut("source")
    {
        let key = match src.get("type").and_then(Value::as_str) {
            Some("text") => "data",
            Some("content") => "content",
            _ => return,
        };
        if let Some(c) = src.get_mut(key) {
            map_content(c, f);
        }
    }
}

fn map_message(m: &mut Value, f: Map) {
    if let Some(c) = m.get_mut("content") {
        map_content(c, f);
    }
    for k in ["reasoning_content", "reasoning"] {
        if let Some(t) = m.get_mut(k) {
            map_str(t, f);
        }
    }
    for tc in m.get_mut("tool_calls").and_then(Value::as_array_mut).into_iter().flatten() {
        if let Some(a) = tc.pointer_mut("/function/arguments") {
            map_json_text(a, f);
        }
        if let Some(i) = tc.pointer_mut("/custom/input") {
            map_str(i, f);
        }
    }
    if let Some(a) = m.pointer_mut("/function_call/arguments") {
        map_json_text(a, f);
    }
}

/// Tokenisiert einen Request-Body (OpenAI und Anthropic) samt Tool-Aufrufen und -Ergebnissen aus dem Verlauf.
pub fn tokenize_request_body(user_id: i64, conv_id: &str, body: &mut Value, now: f64) {
    let f = &mut |s: &str| tokenize(user_id, conv_id, s, now).0;
    if let Some(sys) = body.get_mut("system") {
        map_content(sys, f);
    }
    for m in body.get_mut("messages").and_then(Value::as_array_mut).into_iter().flatten() {
        map_message(m, f);
    }
}

/// De-tokenisiert einen Response-Body (OpenAI `choices[].message`, Anthropic `content[]`).
pub fn detokenize_response_body(user_id: i64, conv_id: &str, body: &mut Value, now: f64) {
    let f = &mut |s: &str| detokenize(user_id, conv_id, s, now);
    for ch in body.get_mut("choices").and_then(Value::as_array_mut).into_iter().flatten() {
        if let Some(m) = ch.get_mut("message") {
            map_message(m, f);
        }
    }
    if let Some(c) = body.get_mut("content") {
        map_content(c, f);
    }
}

pub fn tokenize(user_id: i64, conv_id: &str, text: &str, now: f64) -> (String, usize) {
    if !EMAIL_RE.is_match(text) && !IBAN_RE.is_match(text) {
        return (text.to_string(), 0);
    }
    if GC.once_per((), 60.0, now) {
        VAULT.purge(VAULT_TTL_S, now);
    }
    VAULT.update((user_id, conv_id.to_string()), now, |scope| {
        if now - scope.updated_at > VAULT_TTL_S {
            *scope = ScopeMap::default();
        }
        scope.updated_at = now;
        let mut count = 0usize;
        let out1 = EMAIL_RE.replace_all(text, |caps: &regex::Captures| {
            count += 1;
            intern(scope, "EMAIL", &caps[0])
        });
        let out2 = IBAN_RE.replace_all(&out1, |caps: &regex::Captures| {
            count += 1;
            intern(scope, "IBAN", &caps[0])
        });
        (out2.into_owned(), count)
    })
}

/// Für Text, der an Dritte geht, aber nicht zurückkommt (externe Guardrails, Moderation): Ist der Tresor an, werden
/// E-Mail und IBAN endgültig durch `<EMAIL>`/`<IBAN>` ersetzt – auch ohne Konversations-ID.
pub fn mask_if_on(text: &str) -> String {
    if crate::db::get_setting("pii_vault_on") != "1" {
        return text.to_string();
    }
    IBAN_RE.replace_all(&EMAIL_RE.replace_all(text, "<EMAIL>"), "<IBAN>").into_owned()
}

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<(?:EMAIL|IBAN)_\d+>").expect("tok"));

/// De-tokenisiert `<EMAIL_n>` / `<IBAN_n>` in einem einzigen Pass (keine kaskadierende Ersetzung!).
pub fn detokenize(user_id: i64, conv_id: &str, text: &str, now: f64) -> String {
    let replaced = VAULT.read(&(user_id, conv_id.to_string()), |scope| {
        if now - scope.updated_at > VAULT_TTL_S || scope.tok_to_orig.is_empty() {
            return None;
        }
        let out = TOKEN_RE.replace_all(text, |caps: &regex::Captures| {
            let tok = &caps[0];
            scope.tok_to_orig.get(tok).map(String::as_str).unwrap_or(tok).to_string()
        });
        Some(out.into_owned())
    });
    replaced.flatten().unwrap_or_else(|| text.to_string())
}

/// Löscht einen Vault-Scope (Tests / DSGVO-Reset).
pub fn clear_scope(user_id: i64, conv_id: &str) {
    VAULT.remove(&(user_id, conv_id.to_string()));
}

/// Chunk-übergreifender Streaming-De-Tokenizer für `<EMAIL_n>` / `<IBAN_n>` über SSE-Grenzen.
///
/// Puffert potenziell unvollständige `<...`-Token-Fragmente am Ende eines Chunks (max. 64 Bytes)
/// und ersetzt vollständige Platzhalter ausschließlich für den eigenen `(user_id, conv_id)`-Scope.
pub struct StreamDetokenizer {
    user_id: i64,
    conv_id: String,
    tok_to_orig: Vec<(String, String)>,
    pending: String,
}

const MAX_PENDING_TOK_BYTES: usize = 64;

impl StreamDetokenizer {
    pub fn new(user_id: i64, conv_id: &str, now: f64) -> Self {
        let tok_to_orig = VAULT
            .read(&(user_id, conv_id.to_string()), |s| {
                let live = now - s.updated_at <= VAULT_TTL_S;
                s.tok_to_orig.iter().filter(|_| live).map(|(k, v)| (k.clone(), v.clone())).collect()
            })
            .unwrap_or_default();
        Self { user_id, conv_id: conv_id.to_string(), tok_to_orig, pending: String::new() }
    }

    pub fn is_active(&self) -> bool {
        !self.tok_to_orig.is_empty()
    }

    fn has_token_prefix(&self, frag: &str) -> bool {
        self.tok_to_orig.iter().any(|(tok, _)| tok.starts_with(frag))
    }

    /// Füttert einen neuen Text-Delta-Chunk und liefert den sicher freigebbaren, de-tokenisierten Teil.
    pub fn push(&mut self, chunk: &str) -> String {
        if self.tok_to_orig.is_empty() {
            return chunk.to_string();
        }
        let _ = (self.user_id, &self.conv_id);
        let mut combined = std::mem::take(&mut self.pending);
        combined.push_str(chunk);

        // Zuerst alle vollständigen Platzhalter in einem einzigen Pass ersetzen (keine Kaskade!).
        combined = TOKEN_RE
            .replace_all(&combined, |caps: &regex::Captures| {
                let tok = &caps[0];
                self.tok_to_orig.iter().find(|(t, _)| t == tok).map(|(_, o)| o.as_str()).unwrap_or(tok).to_string()
            })
            .into_owned();

        // Prüfen, ob am Ende ein offenes `<...`-Fragment steht, das Präfix eines bekannten Tokens ist.
        if let Some(lt_pos) = combined.rfind('<') {
            let tail = &combined[lt_pos..];
            if !tail.contains('>') && tail.len() <= MAX_PENDING_TOK_BYTES && self.has_token_prefix(tail) {
                self.pending = tail.to_string();
                combined.truncate(lt_pos);
            }
        }
        combined
    }

    /// Gibt am Stream-Ende eventuell gepufferte Restzeichen zurück.
    pub fn flush(&mut self) -> String {
        let rest = std::mem::take(&mut self.pending);
        TOKEN_RE
            .replace_all(&rest, |caps: &regex::Captures| {
                let tok = &caps[0];
                self.tok_to_orig.iter().find(|(t, _)| t == tok).map(|(_, o)| o.as_str()).unwrap_or(tok).to_string()
            })
            .into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tool_calls_and_results_are_masked_and_restored() {
        let args = json!({"text": "Hallo\na@example.org"}).to_string();
        let mut b = json!({"messages": [
            {"role": "assistant", "content": null, "tool_calls": [{"function": {"name": "mail", "arguments": args}}]},
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "an a@example.org", "signature": "s"}, {"type": "tool_use", "input": {"to": ["a@example.org"]}}]},
            {"role": "user", "content": [{"type": "tool_result", "content": "b@example.org"}, {"type": "tool_result", "content": [{"type": "text", "text": "a@example.org"}]}]}
        ]});
        let now = crate::db::now();
        tokenize_request_body(9001, "tools", &mut b, now);
        assert!(!b.to_string().contains("example.org"), "{b}");
        let inner: Value = serde_json::from_str(b["messages"][0]["tool_calls"][0]["function"]["arguments"].as_str().unwrap()).unwrap();
        assert_eq!(inner["text"], "Hallo\n<EMAIL_1>");
        let mut r = json!({"content": [{"type": "thinking", "thinking": "<EMAIL_1>"}, {"type": "tool_use", "input": {"to": "<EMAIL_2>"}}]});
        detokenize_response_body(9001, "tools", &mut r, now);
        assert_eq!(r["content"][0]["thinking"], "a@example.org");
        assert_eq!(r["content"][1]["input"]["to"], "b@example.org");
    }
}
