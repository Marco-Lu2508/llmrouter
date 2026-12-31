//! Zero-Leak-PII-Vault (Reversible Tokenization im RAM).
//!
//! Ersetzt sensible Daten pro `(user_id, conv_id)` konsistent durch typisierte Platzhalter
//! (`<EMAIL_1>`, `<IBAN_1>`, `<SECRET_1>`, `<TERM_1>`) und de-tokenisiert die Modell-Antwort auf dem Rückweg.
//! Isoliert pro User + Konversation, TTL 15 min, hartes Speicher-Cap.
//!
//! Bewusst nur im RAM und nicht im Cluster verteilt: Klartext verlässt den Knoten nie. Das genügt, weil jede Anfrage den
//! ganzen Verlauf mitbringt – ein anderer Knoten vergibt die Platzhalter daraus neu, und die Antwort läuft über denselben.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::bounded::Bounded;
use crate::ext::gw_guard::pii;

const VAULT_TTL_S: f64 = 900.0;
const MAX_VAULT_SCOPES: usize = 10_000;
const MAX_ENTRIES_PER_SCOPE: usize = 200;

/// Kategorien ohne eigene Einstellung. IP-Adressen fehlen bewusst: In Code und Logs braucht das Modell sie oft.
pub const DEFAULT_KINDS: &str = "email,phone,iban,card,secret";

pub const MAX_TERMS: usize = 200;
pub const MAX_TERM_CHARS: usize = 128;
pub const MAX_TERMS_TOTAL_CHARS: usize = 16_384;
/// Fehlertext, wenn eigene Begriffe wegen eines Regex-Fehlers nicht angewendet werden können (fail-closed, M13).
pub const TERMS_ERROR: &str = "Ihre eigenen PII-Begriffe konnten nicht angewendet werden – Anfrage zum Schutz Ihrer Daten blockiert";

/// Was ersetzt wird: Kategorien (`pii_vault_kinds`) und eigene Begriffe (`pii_vault_terms`, z. B. Namen).
struct Rules {
    kinds: Vec<&'static str>,
    terms: Option<Regex>,
    /// Eigene Begriffe waren gesetzt, ließen sich aber nicht bauen (M13): Dann darf nichts im Klartext raus.
    terms_broken: bool,
}

/// Eingeschaltete Kategorien.
pub fn kinds() -> Vec<&'static str> {
    rules().kinds.clone()
}

fn rules() -> std::sync::Arc<Rules> {
    type Cached = Option<(String, std::sync::Arc<Rules>)>;
    static CACHE: parking_lot::Mutex<Cached> = parking_lot::Mutex::new(None);
    let (kinds, terms) = if crate::db::pool().is_some() { (crate::db::get_setting("pii_vault_kinds"), crate::db::get_setting("pii_vault_terms")) } else { Default::default() };
    let key = format!("{kinds}\u{0}{terms}");
    let mut g = CACHE.lock();
    if let Some((k, r)) = g.as_ref()
        && *k == key
    {
        return r.clone();
    }
    let on = if kinds.trim().is_empty() { DEFAULT_KINDS } else { &kinds };
    let (terms_re, terms_broken) = terms_regex_status(&terms);
    let r = std::sync::Arc::new(Rules { kinds: pii::KINDS.iter().copied().filter(|k| on.split(',').any(|x| x.trim() == *k)).collect(), terms: terms_re, terms_broken });
    *g = Some((key, r.clone()));
    r
}

pub fn parse_terms(raw: &str) -> Vec<String> {
    let mut t: Vec<String> = raw.split([',', '\n']).map(|x| x.trim().to_string()).filter(|x| x.chars().count() >= 2).collect();
    t.sort_by_key(|x| std::cmp::Reverse(x.len())); // „Anna Schmidt“ vor „Anna“
    t.dedup();
    t
}

/// Validierung beim Speichern (admin_ui): Anzahl, Länge je Begriff und Gesamtgröße des Regex begrenzen.
pub fn validate_terms(raw: &str) -> Result<(), String> {
    let t = parse_terms(raw);
    if t.len() > MAX_TERMS {
        return Err(format!("Höchstens {MAX_TERMS} eigene PII-Begriffe (jetzt {})", t.len()));
    }
    if let Some(x) = t.iter().find(|x| x.chars().count() > MAX_TERM_CHARS) {
        return Err(format!("Ein PII-Begriff ist zu lang (max. {MAX_TERM_CHARS} Zeichen): „{}…“", x.chars().take(20).collect::<String>()));
    }
    let total: usize = t.iter().map(|x| x.len()).sum();
    if total > MAX_TERMS_TOTAL_CHARS {
        return Err(format!("Eigene PII-Begriffe zusammen zu lang (max. {MAX_TERMS_TOTAL_CHARS} Zeichen)"));
    }
    if !t.is_empty() {
        let _ = build_terms_regex(&t).map_err(|e| format!("Eigene PII-Begriffe ungültig: {e}"))?;
    }
    Ok(())
}

fn build_terms_regex(t: &[String]) -> Result<Regex, String> {
    let edge = |c: Option<char>| if c.is_some_and(|c| c.is_alphanumeric() || c == '_') { r"\b" } else { "" };
    let alts: Vec<String> = t.iter().map(|x| format!("{}{}{}", edge(x.chars().next()), regex::escape(x), edge(x.chars().last()))).collect();
    regex::RegexBuilder::new(&format!("(?i)(?:{})", alts.join("|")))
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| e.to_string())
}

/// Ganze Wörter, Groß-/Kleinschreibung egal. Zweiter Wert: Begriffe waren gesetzt, sind aber kaputt (fail-closed).
fn terms_regex_status(raw: &str) -> (Option<Regex>, bool) {
    let t = parse_terms(raw);
    if t.is_empty() {
        return (None, false);
    }
    match build_terms_regex(&t) {
        Ok(re) => (Some(re), false),
        Err(e) => {
            tracing::warn!("Eigene PII-Begriffe lassen sich nicht bauen ({e}) – Anfragen werden blockiert statt Klartext zu senden");
            (None, true)
        }
    }
}

/// Sind eigene Begriffe gesetzt, aber kaputt? Dann muss der Aufrufer fail-closed abbrechen (M13).
pub fn terms_broken() -> bool {
    // Ohne DB (frühe Tests) gibt es keine Begriffe – rules() liest dann leer.
    rules().terms_broken
}

fn tag(kind: &str) -> &'static str {
    match kind {
        "email" => "EMAIL",
        "phone" => "PHONE",
        "iban" => "IBAN",
        "card" => "CARD",
        "ip" => "IP",
        "secret" => "SECRET",
        _ => "TERM",
    }
}

/// Alle Treffer der eingestellten Regeln ersetzen. Eigene Begriffe kommen nach den Mustern, damit ein Name
/// innerhalb einer E-Mail-Adresse deren Erkennung nicht zerstört.
fn replace_all(text: &str, f: &mut dyn FnMut(&'static str, &str) -> String) -> String {
    let r = rules();
    let out = pii::replace(text, &r.kinds, &mut |k, m| f(tag(k), m));
    match &r.terms {
        // Platzhalter überspringen, sonst träfe der Begriff „Email“ das Innere von <EMAIL_1>
        Some(re) => {
            let mut done = String::with_capacity(out.len());
            let mut pos = 0;
            for t in TOKEN_RE.find_iter(&out) {
                done.push_str(&re.replace_all(&out[pos..t.start()], |c: &regex::Captures| f("TERM", &c[0])));
                done.push_str(t.as_str());
                pos = t.end();
            }
            done.push_str(&re.replace_all(&out[pos..], |c: &regex::Captures| f("TERM", &c[0])));
            done
        }
        None => out,
    }
}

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
/// Err(TERMS_ERROR) = eigene Begriffe kaputt (M13): Aufrufer muss abbrechen statt Klartext zu senden.
pub fn tokenize_request_body(user_id: i64, conv_id: &str, body: &mut Value, now: f64) -> Result<(), &'static str> {
    if terms_broken() {
        return Err(TERMS_ERROR);
    }
    let f = &mut |s: &str| tokenize(user_id, conv_id, s, now).0;
    if let Some(sys) = body.get_mut("system") {
        map_content(sys, f);
    }
    for m in body.get_mut("messages").and_then(Value::as_array_mut).into_iter().flatten() {
        map_message(m, f);
    }
    Ok(())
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
    // Erst nur suchen: Die meisten Textstücke enthalten nichts und brauchen den Tresor nicht.
    let mut hits = 0usize;
    replace_all(text, &mut |_, m| {
        hits += 1;
        m.to_string()
    });
    if hits == 0 {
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
        (replace_all(text, &mut |kind, m| intern(scope, kind, m)), hits)
    })
}

/// Für Text, der an Dritte geht, aber nicht zurückkommt (externe Guardrails, Moderation): Ist der Tresor an, werden
/// dieselben Daten endgültig ersetzt (`<EMAIL>`, `<IBAN>` …) – auch ohne Konversations-ID.
pub fn mask_if_on(text: &str) -> String {
    if crate::db::get_setting("pii_vault_on") != "1" {
        return text.to_string();
    }
    // M13: Kaputte eigene Begriffe bedeuten, dass mask_if_on den Text nicht wie versprochen schützt.
    // Die Aufrufer in der Guardrail-Kette prüfen `terms_broken()` vorher und brechen fail-closed ab;
    // hier bleibt die Kategorie-Maske bestehen (kein Durchreichen der Rohbegriffe als „maskiert“).
    replace_all(text, &mut |kind, _| format!("<{kind}>"))
}

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<(?:EMAIL|PHONE|IBAN|CARD|IP|SECRET|TERM)(?:_\d+)?>").expect("tok"));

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
        tokenize_request_body(9001, "tools", &mut b, now).unwrap();
        assert!(!b.to_string().contains("example.org"), "{b}");
        let inner: Value = serde_json::from_str(b["messages"][0]["tool_calls"][0]["function"]["arguments"].as_str().unwrap()).unwrap();
        assert_eq!(inner["text"], "Hallo\n<EMAIL_1>");
        let mut r = json!({"content": [{"type": "thinking", "thinking": "<EMAIL_1>"}, {"type": "tool_use", "input": {"to": "<EMAIL_2>"}}]});
        detokenize_response_body(9001, "tools", &mut r, now);
        assert_eq!(r["content"][0]["thinking"], "a@example.org");
        assert_eq!(r["content"][1]["input"]["to"], "b@example.org");
    }
}
