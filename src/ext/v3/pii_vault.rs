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

/// Maskiert E-Mails und IBANs reversibel im Vault für `(user_id, conv_id)`.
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

/// De-tokenisiert `<EMAIL_n>` / `<IBAN_n>` ausschließlich für denselben `(user_id, conv_id)`.
pub fn detokenize(user_id: i64, conv_id: &str, text: &str, now: f64) -> String {
    let map = VAULT.lock();
    let Some(scope) = map.get(&(user_id, conv_id.to_string())) else {
        return text.to_string();
    };
    if now - scope.updated_at > VAULT_TTL_S || scope.tok_to_orig.is_empty() {
        return text.to_string();
    }
    let mut out = text.to_string();
    for (tok, orig) in &scope.tok_to_orig {
        if out.contains(tok) {
            out = out.replace(tok, orig);
        }
    }
    out
}

/// Löscht einen Vault-Scope (Tests / DSGVO-Reset).
pub fn clear_scope(user_id: i64, conv_id: &str) {
    VAULT.lock().remove(&(user_id, conv_id.to_string()));
}
