//! Output-Guardrails (inkl. Streaming-Sliding-Window-Puffer & Canary-Firewall).
//!
//! Prüft Modell-Antworten auf:
//! - Canary-Leak & Markdown-Image-Exfiltration (`canary::inspect_text`)
//! - PII / API-Key-Leaks (über bestehende `gw_guard::pii::scan`)
//! - Gesperrte Begriffe aus den Guardrails (global, Nutzer, Key), mit derselben Suche wie bei Eingaben
//! - Fail-Closed Default (`on_error = "block"`), optional `"allow"`

use crate::db::{self, Row};
use crate::ext::gw_guard::{self, TermHit, Terms, pii};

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

/// Gesperrte Begriffe für Antworten an diesen Nutzer und Key; leer, solange die Output-Guardrails aus sind.
pub fn terms(user: &Row, key: &Row) -> Terms {
    if enabled() { Terms::new(&gw_guard::effective(Some(user), Some(key)).blocked_terms) } else { Terms::default() }
}

pub fn block_pii() -> bool {
    db::get_setting("output_guardrails_pii_mode") == "block"
}

/// Prüft einen vollständigen Antworttext oder ein Sliding-Window-Stück.
pub fn check_text(text: &str, canary_tok: Option<&str>, blocked_terms: &Terms, mask_pii: bool, pii_block: bool) -> OutAction {
    if let Some(f) = canary::inspect_text(text, canary_tok) {
        let reason = match f {
            canary::Finding::CanaryLeak => "canary_leak",
            canary::Finding::MarkdownExfiltration(_) => "markdown_exfiltration",
        };
        return OutAction::Block(reason.to_string());
    }
    if blocked_terms.hit(text) {
        return OutAction::Block("blocked_term".to_string());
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

/// Textfelder einer Chat-Antwort (`message` bzw. `delta`).
pub const CHAT_TEXT: [&str; 4] = ["content", "reasoning", "reasoning_content", "refusal"];

/// Wendet `apply` auf jeden Text in `v` an und übernimmt eine Maske.
fn in_place(v: Option<&mut serde_json::Value>, apply: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<(), String> {
    use serde_json::Value;
    match v {
        Some(Value::String(s)) => {
            if let Some(m) = apply(s)? {
                *s = m;
            }
            Ok(())
        }
        Some(Value::Array(a)) => a.iter_mut().try_for_each(|x| in_place(Some(x), apply)),
        Some(Value::Object(o)) => o.iter_mut().try_for_each(|(_, x)| in_place(Some(x), apply)),
        _ => Ok(()),
    }
}

/// Prüft alle Textfelder einer OpenAI- oder Anthropic-Antwort (`choices[].message.{content,reasoning_content,tool_calls}`, `content[].text`).
pub fn check_response_body(
    body: &mut serde_json::Value,
    canary_tok: Option<&str>,
    blocked_terms: &Terms,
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
        for msg in choices.iter_mut().filter_map(|c| c.get_mut("message")) {
            CHAT_TEXT.iter().try_for_each(|f| in_place(msg.get_mut(f), &apply))?;
            for d in msg.get_mut("reasoning_details").and_then(serde_json::Value::as_array_mut).into_iter().flatten() {
                in_place(d.get_mut("text"), &apply)?;
                in_place(d.get_mut("summary"), &apply)?;
            }
            for tc in msg.get_mut("tool_calls").and_then(serde_json::Value::as_array_mut).into_iter().flatten() {
                in_place(tc.pointer_mut("/function/arguments"), &apply)?;
            }
        }
    }
    // Anthropic: Text, Denkblöcke und Tool-Argumente
    for p in body.get_mut("content").and_then(serde_json::Value::as_array_mut).into_iter().flatten() {
        ["text", "thinking", "input"].iter().try_for_each(|f| in_place(p.get_mut(f), &apply))?;
    }
    Ok(())
}

/// Kennungen und Typen: Eine Maske würde das Protokoll zerstören. Das gilt nur für kurze Werte ohne Leerraum, wie sie dort
/// üblich sind – alles andere wird auch in diesen Feldern geprüft.
fn is_technical(key: &str, value: &str) -> bool {
    let k = key.to_ascii_lowercase();
    value.len() <= 64
        && !value.contains(char::is_whitespace)
        && (k == "id" || key.ends_with("Id") || k.ends_with("_id") || matches!(k.as_str(), "jsonrpc" | "method" | "kind" | "role" | "type" | "state" | "timestamp" | "mimetype"))
}

/// Inhalt eines Felds, in dem Dateien als Base64 stehen (A2A `bytes`, MCP `data` und `blob`).
enum FileData {
    Text(String),
    Binary,
    /// Kein Base64, also gewöhnlicher Text
    Plain,
}

fn file_data(key: &str, value: &str) -> FileData {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    // Nur Zeilenumbrüche sind in Base64 üblich. Ein Satz ohne Satzzeichen sähe sonst auch wie eine Datei aus.
    if !matches!(key, "bytes" | "data" | "blob" | "encrypted_content") || value.contains([' ', '\t']) {
        return FileData::Plain;
    }
    let flat: String = value.split_whitespace().collect();
    let raw = STANDARD.decode(&flat).or_else(|_| URL_SAFE_NO_PAD.decode(flat.trim_end_matches('=')));
    match raw.map(String::from_utf8) {
        Ok(Ok(t)) if !t.contains('\0') => FileData::Text(t),
        Ok(_) if value.len() > 64 => FileData::Binary,
        _ => FileData::Plain,
    }
}

/// Alle Texte eines Dokuments in Reihenfolge, mit dem Namen ihres Felds. Dateien prüft `check_files`; kurze Werte, die nur
/// zufällig wie Base64 aussehen, zählen zusätzlich als Text.
fn collect<'a>(v: &'a mut serde_json::Value, key: &'a str, out: &mut Vec<(&'a str, &'a mut String)>) {
    use serde_json::Value;
    match v {
        Value::String(s) if !is_technical(key, s) && (s.len() <= 64 || matches!(file_data(key, s), FileData::Plain)) => out.push((key, s)),
        Value::Array(a) => a.iter_mut().for_each(|x| collect(x, key, out)),
        Value::Object(o) => o.iter_mut().for_each(|(k, x)| collect(x, k, out)),
        _ => {}
    }
}

/// Textdateien in Base64-Feldern dekodiert prüfen. Andere Dateien (Bilder, PDF) bleiben unverändert.
fn check_files(v: &mut serde_json::Value, key: &str, terms: &Terms, block: bool) -> Result<(), String> {
    use base64::Engine;
    use serde_json::Value;
    match v {
        Value::String(s) => {
            if let FileData::Text(t) = file_data(key, s) {
                match check_text(&t, None, terms, true, block) {
                    OutAction::Block(r) => return Err(r),
                    OutAction::Mask(m) => *s = base64::engine::general_purpose::STANDARD.encode(m),
                    OutAction::Allow(_) => {}
                }
            }
            Ok(())
        }
        Value::Array(a) => a.iter_mut().try_for_each(|x| check_files(x, key, terms, block)),
        Value::Object(o) => o.iter_mut().try_for_each(|(k, x)| check_files(x, k, terms, block)),
        _ => Ok(()),
    }
}

/// Prüft alle Texte einer beliebigen JSON-Antwort (z. B. von A2A-Agents) mit den eingestellten Output-Guardrails.
pub fn check_json(v: &mut serde_json::Value, terms: &Terms) -> Result<(), String> {
    check_docs(std::slice::from_mut(v), terms)
}

/// Wie `check_json` für mehrere zusammengehörige Dokumente (Events eines Streams). Texte werden über alle Felder
/// hinweg, je Feld aneinandergehängt und einzeln geprüft: Ein Secret, das auf mehrere Events, `parts` oder Felder verteilt
/// ist, fällt sonst nicht auf.
pub fn check_docs(docs: &mut [serde_json::Value], terms: &Terms) -> Result<(), String> {
    if !enabled() {
        return Ok(());
    }
    let block = block_pii();
    let how = if docs.len() > 1 { Join::Stream } else { Join::Fields };
    docs.iter_mut().try_for_each(|d| check_files(d, "", terms, block))?;
    let mut texts = Vec::new();
    docs.iter_mut().for_each(|d| collect(d, "", &mut texts));
    // Zuerst über alles hinweg: Einzeln gesehen sähe das Ende einer IBAN wie eine Telefonnummer aus, und der Anfang bliebe stehen.
    let mut all: Vec<&mut String> = texts.iter_mut().map(|(_, s)| &mut **s).collect();
    check_joined(&mut all, terms, block, Join::Mixed)?;
    let mut fields: std::collections::BTreeMap<&str, Vec<&mut String>> = Default::default();
    for (k, s) in &mut texts {
        fields.entry(k).or_default().push(s);
    }
    for parts in fields.values_mut() {
        check_joined(parts, terms, block, how)?;
        for s in parts.iter_mut() {
            match check_text(s, None, terms, true, block) {
                OutAction::Block(r) => return Err(r),
                OutAction::Mask(m) => **s = m,
                OutAction::Allow(_) => {}
            }
        }
    }
    Ok(())
}

/// Prüft eine Folge eigenständiger Nachrichten (MCP), ohne sie zurückzuhalten: jede für sich, dazu das Ende der vorigen
/// zusammen mit dem Anfang der nächsten.
pub struct MessageGuard {
    tail: String,
    terms: Terms,
}

impl MessageGuard {
    pub fn new(terms: Terms) -> Self {
        Self { tail: String::new(), terms }
    }

    /// Maskiert die Nachricht oder lehnt sie ab. Eine abgelehnte darf nicht weitergegeben werden.
    pub fn check(&mut self, doc: &mut serde_json::Value) -> Result<(), String> {
        if !enabled() {
            return Ok(());
        }
        let joined = |tail: &str, doc: &mut serde_json::Value| {
            let mut texts = Vec::new();
            collect(doc, "", &mut texts);
            texts.iter().fold(tail.to_string(), |all, (_, t)| all + t)
        };
        // Zuerst die Grenze zur vorigen Nachricht, noch unmaskiert: Das Ende einer IBAN sähe allein wie eine Telefonnummer aus.
        // Der Anfang ist schon beim Client, maskieren ginge also nicht mehr.
        let all = joined(&self.tail, doc);
        let border = self.tail.len();
        if canary::inspect_text(&all, None).is_some() {
            return Err("markdown_exfiltration".into());
        }
        if self.terms.hit(&all) {
            return Err("blocked_term".into());
        }
        if mixed_spans(&all).iter().any(|(_, s, e)| *s < border && border < *e) {
            return Err("pii_output".into());
        }
        check_docs(std::slice::from_mut(doc), &self.terms)?;
        let mut all = joined(&self.tail, doc);
        let mut cut = all.len().saturating_sub(self.terms.max_len().max(256));
        while !all.is_char_boundary(cut) {
            cut += 1;
        }
        // An einer Wortgrenze schneiden, sonst wird aus dem Rest von „scat“ das Wort „cat“
        if cut > 0 {
            cut += all[cut..].find(char::is_whitespace).unwrap_or(0);
        }
        self.tail = all.split_off(cut);
        Ok(())
    }
}

/// Ein Server-Sent Event: `head` mit den geprüften Zeilen `event`/`id`/`retry`, `data` als zusammengesetzter Text.
/// Kommentare und unbekannte Felder entfallen.
#[derive(Default)]
pub struct SseEvent {
    pub head: String,
    pub data: Option<String>,
}

impl SseEvent {
    /// `block` steht zwischen zwei Leerzeilen, Zeilenenden sind schon `\n`.
    pub fn parse(block: &str, terms: &Terms) -> Self {
        let mut ev = SseEvent::default();
        for line in block.split('\n') {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            let plain = (1..=128).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b));
            match field {
                "data" => match &mut ev.data {
                    Some(d) => {
                        d.push('\n');
                        d.push_str(value);
                    }
                    None => ev.data = Some(value.to_string()),
                },
                "event" | "id" if plain && matches!(check_text(value, None, terms, true, false), OutAction::Allow(_)) => {
                    ev.head.push_str(&format!("{field}: {value}\n"));
                }
                "retry" if value.len() <= 9 && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => ev.head.push_str(&format!("retry: {value}\n")),
                _ => {}
            }
        }
        ev
    }

    pub fn is_empty(&self) -> bool {
        self.head.is_empty() && self.data.is_none()
    }

    /// Daten als JSON; Text ohne JSON (z. B. `[DONE]`) als JSON-String.
    pub fn json(&self) -> serde_json::Value {
        self.data.as_ref().map_or(serde_json::Value::Null, |d| serde_json::from_str(d).unwrap_or_else(|_| serde_json::json!(d)))
    }

    /// Fertiges Event mit den geprüften Daten `new`. Unveränderte Daten bleiben Zeichen für Zeichen gleich.
    pub fn render(&self, new: &serde_json::Value, out: &mut String) {
        out.push_str(&self.head);
        if let Some(raw) = &self.data {
            let text = match new {
                v if *v == self.json() => raw.clone(),
                serde_json::Value::String(s) if serde_json::from_str::<serde_json::Value>(raw).is_err() => s.clone(),
                v => v.to_string(),
            };
            for l in text.split('\n') {
                out.push_str("data: ");
                out.push_str(l);
                out.push('\n');
            }
        }
        out.push('\n');
    }
}

/// Wie Stücke zusammengehören – davon hängt ab, was über ihre Grenzen hinweg als Fund zählt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Join {
    /// Fortlaufender Text aus vielen Events: im Zweifel mehr maskieren
    Stream,
    /// Dasselbe Feld mehrmals in einem Dokument: Vollständige Adressen am Rand gehören nur zu ihrem Stück
    Fields,
    /// Verschiedene Felder: nur Funde mit Prüfziffer oder festem Aufbau. Zwei Zahlenfelder ergeben sonst schnell eine
    /// „Telefonnummer“, Name und Handle eine „E-Mail-Adresse“.
    Mixed,
}

/// Funde, die auch über fremde Stücke hinweg eindeutig sind (`Join::Mixed`).
fn mixed_spans(all: &str) -> Vec<(&'static str, usize, usize)> {
    let mut spans = pii::spans(all, &["iban", "card", "secret"]);
    spans.retain(|(k, s, e)| *k != "card" || all[*s..*e].contains([' ', '-']));
    spans
}

/// Prüft die Stücke als einen Text. Eine Fundstelle über mehrere Stücke wird im ersten ersetzt und aus den übrigen entfernt.
fn check_joined(parts: &mut [&mut String], terms: &Terms, block: bool, how: Join) -> Result<(), String> {
    if parts.len() < 2 {
        return Ok(());
    }
    let mut ends = Vec::with_capacity(parts.len());
    let mut all = String::new();
    for p in parts.iter() {
        all.push_str(p);
        ends.push(all.len());
    }
    if canary::inspect_text(&all, None).is_some() {
        return Err("markdown_exfiltration".into());
    }
    if terms.hit(&all) {
        return Err("blocked_term".into());
    }
    let mut spans = if how == Join::Mixed { mixed_spans(&all) } else { pii::spans(&all, &pii::KINDS) };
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
        if how == Join::Fields
            && let Some(b) = ends[from..].iter().take_while(|b| **b < *e).find(|b| pii::spans(&all[**b..*e], &[*kind]) == [(*kind, 0, *e - **b)])
        {
            *s = *b;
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
    blocked_terms: &Terms,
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
#[derive(Clone)]
pub struct StreamWindow {
    buf: String,
    window: usize,
    canary: Option<String>,
    terms: Terms,
    pii_block: bool,
    pending: bool,
}

impl StreamWindow {
    pub fn new(window: usize, canary: Option<String>, terms: Terms) -> Self {
        let window = window.clamp(32, 4096).max(terms.max_len() + 32);
        Self { buf: String::new(), window, canary, terms, pii_block: false, pending: false }
    }

    pub fn with_pii_block(mut self, block: bool) -> Self {
        self.pii_block = block;
        self
    }

    /// Nimmt einen neuen Chunk auf und gibt `Err(reason)` zurück, sobald ein Leak/PII erkannt wird.
    pub fn push(&mut self, chunk: &str) -> Result<(), String> {
        self.buf.push_str(chunk);
        if let OutAction::Block(r) = check_text(&self.buf, self.canary.as_deref(), &Terms::default(), false, self.pii_block) {
            return Err(r);
        }
        self.pending = match self.terms.find(&self.buf, true) {
            TermHit::Yes => return Err("blocked_term".into()),
            hit => hit == TermHit::Open,
        };
        if self.buf.len() > self.window {
            let mut cut = self.buf.len() - self.window;
            while !self.buf.is_char_boundary(cut) {
                cut += 1;
            }
            // An einer Wortgrenze schneiden, sonst wird aus dem Rest von „scat“ das Wort „cat“
            cut += self.buf[cut..].find(char::is_whitespace).unwrap_or(0);
            self.buf.drain(..cut);
        }
        Ok(())
    }

    /// Endet der Text gerade mit einem gesperrten Begriff, der noch weitergehen könnte? Dann hält der Aufrufer die Ausgabe
    /// bis zum nächsten Stück (`push`) oder bis zum Ende (`end`) zurück.
    pub fn pending(&self) -> bool {
        self.pending
    }

    /// Es kommt kein Text mehr.
    pub fn end(&self) -> Result<(), String> {
        if self.pending { Err("blocked_term".into()) } else { Ok(()) }
    }
}

/// Prüft einen Responses-Stream (HTTP, WebSocket, Wiederaufnahme) Event für Event, je Textfeld in einem eigenen Fenster.
pub struct ResponsesGuard {
    fresh: StreamWindow,
    open: std::collections::BTreeMap<String, StreamWindow>,
}

impl ResponsesGuard {
    pub fn new(canary: Option<String>, terms: Terms) -> Self {
        Self { fresh: StreamWindow::new(512, canary, terms).with_pii_block(enabled() || block_pii()), open: Default::default() }
    }

    pub fn event(&mut self, ev: &serde_json::Value) -> Result<(), String> {
        const KINDS: [&str; 5] =
            ["response.output_text", "response.reasoning_summary_text", "response.reasoning_text", "response.function_call_arguments", "response.refusal"];
        let Some((kind, step)) = ev["type"].as_str().and_then(|t| t.rsplit_once('.')).filter(|(k, _)| KINDS.contains(k)) else { return Ok(()) };
        let key = format!("{kind} {} {} {} {}", ev["item_id"], ev["output_index"], ev["content_index"], ev["summary_index"]);
        match step {
            "delta" => match ev["delta"].as_str().filter(|t| !t.is_empty()) {
                Some(t) => self.open.entry(key).or_insert_with(|| self.fresh.clone()).push(t),
                None => Ok(()),
            },
            "done" => {
                for t in ["text", "arguments", "refusal"].iter().filter_map(|f| ev[*f].as_str()) {
                    if let OutAction::Block(r) = check_text(t, self.fresh.canary.as_deref(), &self.fresh.terms, false, self.fresh.pii_block) {
                        return Err(r);
                    }
                }
                self.open.remove(&key).map_or(Ok(()), |w| w.end())
            }
            _ => Ok(()),
        }
    }

    /// Siehe `StreamWindow::pending`.
    pub fn pending(&self) -> bool {
        self.open.values().any(StreamWindow::pending)
    }

    /// Ende der Antwort; `response` ist ihr vollständiger Stand, falls das Event ihn enthält.
    pub fn end(&self, response: Option<&mut serde_json::Value>) -> Result<(), String> {
        self.open.values().try_for_each(StreamWindow::end)?;
        response.map_or(Ok(()), |r| check_responses_body(r, self.fresh.canary.as_deref(), &self.fresh.terms, false, self.fresh.pii_block))
    }
}
