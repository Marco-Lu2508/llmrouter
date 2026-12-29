//! Zero-Leak-PII-Vault (Reversible Tokenization im RAM).
//!
//! Ersetzt sensible Daten pro `(user_id, conv_id)` konsistent durch typisierte Platzhalter
//! (`<EMAIL_1>`, `<IBAN_1>`, `<SECRET_1>`) und de-tokenisiert die Modell-Antwort auf dem Rückweg.
//! Isoliert pro User + Konversation, TTL 15 min, hartes Speicher-Cap.

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use regex::Regex;

const VAULT_TTL_S: f64 = 900.0;
const MAX_VAULT_SCOPES: usize = 10_000;
const MAX_ENTRIES_PER_SCOPE: usize = 200;

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b").expect("email"));
static IBAN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}\s?[A-Z0-9]{1,4}\b").expect("iban"));

#[derive(Default)]
struct ScopeMap {
    updated_at: f64,
    orig_to_tok: HashMap<String, String>,
    tok_to_orig: HashMap<String, String>,
    counters: HashMap<&'static str, usize>,
}

static VAULT: LazyLock<Mutex<HashMap<(i64, String), ScopeMap>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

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

    /// Tokenisiert einen Request-Body (OpenAI-Strings, Content-Arrays, Anthropic `system` & `content[]`).
    pub fn tokenize_request_body(user_id: i64, conv_id: &str, body: &mut serde_json::Value, now: f64) {
        if let Some(sys) = body.get_mut("system") {
            tokenize_text_or_parts(user_id, conv_id, sys, now);
        }
        if let Some(msgs) = body.get_mut("messages").and_then(serde_json::Value::as_array_mut) {
            for m in msgs.iter_mut() {
                if let Some(c) = m.get_mut("content") {
                    tokenize_text_or_parts(user_id, conv_id, c, now);
                }
            }
        }
    }

    fn tokenize_text_or_parts(user_id: i64, conv_id: &str, v: &mut serde_json::Value, now: f64) {
        match v {
            serde_json::Value::String(s) => {
                let (tok, _) = tokenize(user_id, conv_id, s, now);
                *s = tok;
            }
            serde_json::Value::Array(arr) => {
                for item in arr.iter_mut() {
                    if let Some(t) = item.get("text").and_then(serde_json::Value::as_str).map(str::to_string) {
                        let (tok, _) = tokenize(user_id, conv_id, &t, now);
                        item["text"] = serde_json::json!(tok);
                    }
                }
            }
            _ => {}
        }
    }

    /// De-tokenisiert einen Response-Body (OpenAI `choices[].message.{content,reasoning_content,tool_calls}`, Anthropic `content[].text`).
    pub fn detokenize_response_body(user_id: i64, conv_id: &str, body: &mut serde_json::Value, now: f64) {
        if let Some(choices) = body.get_mut("choices").and_then(serde_json::Value::as_array_mut) {
            for ch in choices.iter_mut() {
                if let Some(msg) = ch.get_mut("message") {
                    for f in ["content", "reasoning_content"] {
                        if let Some(s) = msg.get(f).and_then(serde_json::Value::as_str).map(str::to_string) {
                            msg[f] = serde_json::json!(detokenize(user_id, conv_id, &s, now));
                        }
                    }
                    if let Some(tcs) = msg.get_mut("tool_calls").and_then(serde_json::Value::as_array_mut) {
                        for tc in tcs.iter_mut() {
                            if let Some(args) = tc.pointer("/function/arguments").and_then(serde_json::Value::as_str).map(str::to_string) {
                                tc["function"]["arguments"] = serde_json::json!(detokenize(user_id, conv_id, &args, now));
                            }
                        }
                    }
                }
            }
        }
        if let Some(parts) = body.get_mut("content").and_then(serde_json::Value::as_array_mut) {
            for p in parts.iter_mut() {
                if let Some(t) = p.get("text").and_then(serde_json::Value::as_str).map(str::to_string) {
                    p["text"] = serde_json::json!(detokenize(user_id, conv_id, &t, now));
                }
            }
        }
    }
pub fn tokenize(user_id: i64, conv_id: &str, text: &str, now: f64) -> (String, usize) {
    let mut map = VAULT.lock();
    map.retain(|_, v| now - v.updated_at <= VAULT_TTL_S);
    if map.len() >= MAX_VAULT_SCOPES
        && let Some(oldest) = map.iter().min_by(|a, b| a.1.updated_at.total_cmp(&b.1.updated_at)).map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
    let scope = map.entry((user_id, conv_id.to_string())).or_default();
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
    let map = VAULT.lock();
    let Some(scope) = map.get(&(user_id, conv_id.to_string())) else {
        return text.to_string();
    };
    if now - scope.updated_at > VAULT_TTL_S || scope.tok_to_orig.is_empty() {
        return text.to_string();
    }
    TOKEN_RE
        .replace_all(text, |caps: &regex::Captures| {
            let tok = &caps[0];
            scope.tok_to_orig.get(tok).map(String::as_str).unwrap_or(tok).to_string()
        })
        .into_owned()
}

/// Löscht einen Vault-Scope (Tests / DSGVO-Reset).
pub fn clear_scope(user_id: i64, conv_id: &str) {
    VAULT.lock().remove(&(user_id, conv_id.to_string()));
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
        let map = VAULT.lock();
        let tok_to_orig = map
            .get(&(user_id, conv_id.to_string()))
            .filter(|s| now - s.updated_at <= VAULT_TTL_S && !s.tok_to_orig.is_empty())
            .map(|s| s.tok_to_orig.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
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
