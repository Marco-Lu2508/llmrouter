//! Externe Ausgabe-Regeln auf Antworten anwenden: fertiges JSON und SSE-Ströme aller Formate (Chat, Messages, Responses, MCP).
//!
//! Im Strom kommt Text in Stücken („max@“ + „example.com“). Einzeln geprüft fiele nichts auf und jedes Stück kostete einen
//! Aufruf. Deshalb wird der Text je Feld über die Ereignisse hinweg gesammelt, abschnittsweise geprüft und erst danach
//! gesendet. Die letzten `HOLD` Zeichen bleiben zurück, bis klar ist, wie sie weitergehen: Was höchstens so lang ist,
//! wird immer am Stück geprüft, auch über eine Abschnittsgrenze hinweg.
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::Duration;

use axum::body::Bytes;
use futures::{Stream, StreamExt as _};
use serde_json::{Value, json};
use tokio::time::Instant;

use super::ext_guardrails::{SseEvents, check_rules};
use super::guardrail_adapters as adapters;
use crate::core::geo::Duties;
use crate::db::{self, Row, RowExt};

/// So viele neue Zeichen lösen eine Prüfung aus.
const SECTION: usize = 400;
/// So viele Zeichen am Ende eines noch wachsenden Feldes werden nicht gesendet.
const HOLD: usize = 120;
/// Spätestens nach dieser Zeit wird geprüft, was da ist.
const MAX_WAIT: Duration = Duration::from_secs(2);
/// So lange darf der Client nichts hören, dann folgt ein SSE-Kommentar.
const QUIET: Duration = Duration::from_secs(10);

/// Größtes einzelnes Ereignis und so viel wartet höchstens insgesamt. Ein Bild steht als Base64 in einem Ereignis.
const MAX_HELD: usize = 32 << 20;
/// So viel Text merkt sich der Strom als schon geprüft.
const MAX_SEEN: usize = 4 << 20;
/// So viel sammelt eine Regel, die nur meldet.
const MAX_REPORT: usize = 4 << 20;

/// Schlüssel, deren Zeichenketten der Mensch oder ein Werkzeug zu sehen bekommt.
const TEXT: &[&str] = &[
    "text", "content", "reasoning", "reasoning_content", "refusal", "thinking", "summary", "arguments", "partial_json", "output_text", "transcript",
    "delta", "output", "title", "snippet", "description",
];
/// Darunter zählt jede Zeichenkette (freie Datenstrukturen).
const ANY: &[&str] = &["input", "structuredContent"];
/// Nie an Dritte: Binärdaten, Verweise, Signaturen und das Echo der Anfrage.
const SKIP: &[&str] = &[
    "data", "b64_json", "partial_image_b64", "url", "image_url", "signature", "encrypted_content", "id", "type", "tools", "instructions", "metadata",
    "model", "tool_choice",
];
const BINARY: &[&str] = &[
    "image", "image_url", "input_image", "input_audio", "audio", "file", "input_file", "document", "redacted_thinking", "computer_call", "video",
    "video_url", "image_generation_call",
];

/// Eine Textstelle: Zeiger ins JSON, Feld im Strom (`None` = vollständiger Text) und Inhalt.
struct Leaf {
    ptr: String,
    field: Option<String>,
    text: String,
}

fn leaves(v: &Value) -> Vec<Leaf> {
    let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
    if ty.starts_with("response.") && ty.contains("audio") && !ty.contains("transcript") {
        return Vec::new(); // Ton als Base64
    }
    // Felder eines Stroms unterscheiden sich durch diese Angaben (n > 1, mehrere Blöcke oder Werkzeuge gleichzeitig).
    let head: String = ["type", "index", "item_id", "output_index", "content_index", "summary_index"]
        .iter()
        .map(|k| format!("{}|", v.get(k).map(Value::to_string).unwrap_or_default()))
        .collect();
    let mut out = Vec::new();
    walk(v, String::new(), head, "", false, &mut out);
    out
}

fn walk(v: &Value, ptr: String, field: String, name: &str, all: bool, out: &mut Vec<Leaf>) {
    match v {
        Value::String(s) if !s.is_empty() && (all || TEXT.contains(&name)) => {
            let grows = ptr.contains("/delta") || (ptr.starts_with("/choices/") && ptr.ends_with("/text"));
            out.push(Leaf { ptr, field: grows.then_some(field), text: s.clone() });
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                let n = x.get("index").and_then(Value::as_i64).unwrap_or(i as i64);
                walk(x, format!("{ptr}/{i}"), format!("{field}/{n}"), name, all, out);
            }
        }
        Value::Object(o) => {
            if o.get("type").and_then(Value::as_str).is_some_and(|t| BINARY.contains(&t)) {
                return;
            }
            for (k, x) in o {
                if all || !SKIP.contains(&k.as_str()) {
                    let esc = k.replace('~', "~0").replace('/', "~1");
                    walk(x, format!("{ptr}/{esc}"), format!("{field}/{k}"), k, all || ANY.contains(&k.as_str()), out);
                }
            }
        }
        _ => {}
    }
}

/// Die aktiven Ausgabe-Regeln eines Nutzers samt Pflichten der Anfrage. Die Pflichten (Datenresidenz, ZDR) stehen beim
/// Anlegen fest: Im Strom ist der Endpoint der Anfrage nicht mehr bekannt.
#[derive(Clone)]
pub struct OutCheck {
    user: Row,
    key: Row,
    rules: Vec<Row>,
    duties: Duties,
    zdr: bool,
}

impl OutCheck {
    /// `req` = Anfrage mit `_lr_host`/`_lr_geo_wish` (oder `Null`). `None` = keine Regel aktiv.
    pub fn new(user: &Row, key: &Row, req: &Value) -> Option<OutCheck> {
        let rules = db::q(
            "SELECT * FROM external_guardrails WHERE enabled=1 AND direction='output' AND (user_id IS NULL OR user_id=?) ORDER BY id",
            &[&user.i64("id")],
        );
        if rules.is_empty() {
            return None;
        }
        let (duties, zdr) = crate::proxy::prepare::body_duties(Some(user), Some(key), req);
        Some(OutCheck { user: user.clone(), key: key.clone(), rules, duties, zdr })
    }

    /// Nur `report`-Regeln? Dann darf der Strom nie warten.
    fn only_report(&self) -> bool {
        self.rules.iter().all(|r| adapters::cfg_of(r).action == adapters::Action::Report)
    }

    /// Texte prüfen; Ergebnis in gleicher Reihenfolge, maskierte Stellen ersetzt. Err = Grund der Sperre.
    async fn texts(&self, texts: &[String]) -> Result<Vec<String>, String> {
        let mut uniq: Vec<String> = texts.to_vec();
        uniq.sort_unstable();
        uniq.dedup();
        let mut body = json!({"content": uniq.iter().map(|t| json!({"type": "text", "text": t})).collect::<Vec<_>>()});
        check_rules(&self.user, &self.key, &mut body, &self.rules, &uniq, (&self.duties, self.zdr), true).await.map_err(|e| e.message)?;
        let done: HashMap<&str, String> =
            uniq.iter().enumerate().map(|(i, t)| (t.as_str(), body["content"][i]["text"].as_str().unwrap_or("").to_string())).collect();
        Ok(texts.iter().map(|t| done.get(t.as_str()).cloned().unwrap_or_default()).collect())
    }

    /// Fertige Antwort prüfen und maskieren.
    pub async fn json(&self, body: &mut Value) -> Result<(), String> {
        let found = leaves(body);
        let texts: Vec<String> = found.iter().map(|l| l.text.clone()).collect();
        let new = self.texts(&texts).await?;
        for (l, n) in found.iter().zip(new).filter(|(l, n)| l.text != *n) {
            if let Some(slot) = body.pointer_mut(&l.ptr) {
                *slot = Value::String(n);
            }
        }
        Ok(())
    }

    /// Gesammelten SSE-Strom prüfen und maskieren.
    pub async fn sse(self, raw: &[u8]) -> Result<Vec<u8>, String> {
        let mut g = OutStream::new(self);
        let mut out = g.push(raw).await?;
        out.extend(g.finish().await?);
        Ok(out)
    }
}

/// Ein vollständiges Ereignis, das auf seine Prüfung wartet.
struct Held {
    raw: Vec<u8>,
    json: Value,
    leaves: Vec<Leaf>,
}

/// Prüft einen SSE-Strom abschnittsweise. Was nicht beanstandet wird, verlässt ihn Byte für Byte unverändert.
pub struct OutStream {
    chk: OutCheck,
    events: SseEvents,
    held: VecDeque<Held>,
    /// Zeichen seit der letzten Prüfung
    fresh: usize,
    since: Instant,
    /// Schon geprüfte vollständige Texte: Responses wiederholt denselben Text in bis zu vier Abschluss-Ereignissen.
    seen: HashMap<String, String>,
    /// Bytes in `held` und in `seen`
    held_bytes: usize,
    seen_bytes: usize,
}

/// JSON eines Ereignisses; `Null`, wenn es keins trägt.
fn event_json(raw: &[u8]) -> Result<Value, String> {
    let text = String::from_utf8_lossy(raw);
    let data: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("data:")).map(|d| d.strip_prefix(' ').unwrap_or(d)).collect();
    match data.join("\n").trim() {
        "" | "[DONE]" => Ok(Value::Null),
        d => serde_json::from_str(d).map_err(|_| "nicht prüfbares Stream-Ereignis".to_string()),
    }
}

impl OutStream {
    pub fn new(chk: OutCheck) -> OutStream {
        OutStream { chk, events: SseEvents::new(), held: VecDeque::new(), fresh: 0, since: Instant::now(), seen: HashMap::new(), held_bytes: 0, seen_bytes: 0 }
    }

    /// Neue Bytes; Rückgabe = was jetzt gesendet werden darf. Err = sperren.
    pub async fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let mut whole = false;
        for raw in self.events.push(bytes) {
            whole |= self.hold(raw)?;
        }
        if self.events.pending() > MAX_HELD {
            return Err("Stream-Ereignis zu groß".into());
        }
        // Text wartet auf seine Fortsetzung, dahinter stauen sich etwa Bilder: prüfen, was da ist, und alles freigeben.
        if self.held_bytes > MAX_HELD {
            return self.release(true).await;
        }
        if whole || self.fresh >= SECTION || (self.fresh > 0 && self.since.elapsed() >= MAX_WAIT) {
            return self.release(false).await;
        }
        Ok(self.front())
    }

    /// Prüfen, was da ist, wenn der Anbieter eine Pause macht.
    pub async fn idle(&mut self) -> Result<Vec<u8>, String> {
        if self.fresh == 0 { Ok(Vec::new()) } else { self.release(false).await }
    }

    /// Ende des Stroms: alles prüfen und freigeben.
    pub async fn finish(&mut self) -> Result<Vec<u8>, String> {
        let rest = self.events.finish();
        if !rest.is_empty() {
            self.hold(rest)?;
        }
        self.release(true).await
    }

    /// Ereignis aufnehmen; `true` = es enthält einen vollständigen, noch nicht geprüften Text.
    fn hold(&mut self, raw: Vec<u8>) -> Result<bool, String> {
        let json = event_json(&raw)?;
        let leaves = leaves(&json);
        if self.fresh == 0 {
            self.since = Instant::now();
        }
        self.fresh += leaves.iter().map(|l| l.text.chars().count()).sum::<usize>();
        let whole = leaves.iter().any(|l| l.field.is_none() && !self.seen.contains_key(&l.text));
        self.held_bytes += raw.len();
        self.held.push_back(Held { raw, json, leaves });
        Ok(whole)
    }

    /// Ereignisse ohne Text am Anfang der Schlange müssen nicht warten.
    fn front(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while self.held.front().is_some_and(|h| h.leaves.is_empty()) {
            let raw = self.held.pop_front().map(|h| h.raw).unwrap_or_default();
            self.held_bytes -= raw.len();
            out.extend(raw);
        }
        out
    }

    async fn release(&mut self, last: bool) -> Result<Vec<u8>, String> {
        // Text je Feld über alle wartenden Ereignisse, dazu neue vollständige Texte.
        let mut grown: BTreeMap<String, String> = BTreeMap::new();
        let mut whole: Vec<String> = Vec::new();
        for l in self.held.iter().flat_map(|h| &h.leaves) {
            match &l.field {
                Some(f) => grown.entry(f.clone()).or_default().push_str(&l.text),
                None if !self.seen.contains_key(&l.text) => whole.push(l.text.clone()),
                None => {}
            }
        }
        self.fresh = 0;
        let ask: Vec<String> = grown.values().chain(&whole).cloned().collect();
        if !ask.is_empty() {
            let mut new = self.chk.texts(&ask).await?;
            let new_whole = new.split_off(grown.len());
            for (old, new) in whole.into_iter().zip(new_whole) {
                self.seen_bytes += old.len() + new.len();
                self.seen.insert(old, new);
            }
            let fields: Vec<Field> = grown.iter().zip(new).map(|((id, old), new)| Field::new(id, old, new)).collect();
            let n = if last { self.held.len() } else { self.sendable(&fields) };
            return Ok(self.send(n, &fields));
        }
        let n = self.held.len();
        Ok(self.send(n, &[]))
    }

    /// Wie viele Ereignisse vom Anfang an dürfen raus? Von jedem noch wachsenden Feld muss genug zurückbleiben, und was
    /// zurückbleibt, darf von keiner Maskierung berührt sein (sonst ließe sich die Ersetzung nicht mehr aufteilen).
    fn sendable(&self, fields: &[Field]) -> usize {
        let mut rest: HashMap<&str, usize> = HashMap::new(); // Zeichen je Feld hinter der Schnittstelle
        let mut after = 0; // Zeichen aller Felder hinter der Schnittstelle
        let mut closed: HashMap<&str, bool> = HashMap::new();
        let mut n = self.held.len();
        for h in self.held.iter().rev() {
            let ok = fields.iter().all(|f| {
                let r = rest.get(f.id.as_str()).copied().unwrap_or(0);
                // Folgt auf das letzte Stück viel anderer Text, ist das Feld abgeschlossen.
                let done = closed.get(f.id.as_str()).copied().unwrap_or(after >= 2 * HOLD);
                (r >= HOLD.min(f.len) || (r == 0 && done)) && (r == f.len || r <= f.same_end)
            });
            if ok {
                break;
            }
            for l in &h.leaves {
                let c = l.text.chars().count();
                if let Some(id) = &l.field {
                    closed.entry(id).or_insert(after >= 2 * HOLD);
                    *rest.entry(id).or_default() += c;
                }
                after += c;
            }
            n -= 1;
        }
        n
    }

    /// Die ersten `n` Ereignisse ausgeben; maskierter Text steht vollständig im ersten Stück seines Feldes.
    fn send(&mut self, n: usize, fields: &[Field]) -> Vec<u8> {
        let mut sent: HashMap<String, usize> = HashMap::new();
        for l in self.held.iter().take(n).flat_map(|h| &h.leaves) {
            if let Some(id) = &l.field {
                *sent.entry(id.clone()).or_default() += l.text.chars().count();
            }
        }
        let mut masked: HashMap<&str, String> = fields
            .iter()
            .filter(|f| f.new.is_some())
            .filter_map(|f| {
                let new = f.new.as_ref()?;
                let kept = f.len - sent.get(&f.id)?;
                let take = new.chars().count().saturating_sub(kept);
                Some((f.id.as_str(), new.chars().take(take).collect()))
            })
            .collect();
        let mut out = Vec::new();
        for mut h in self.held.drain(..n) {
            self.held_bytes -= h.raw.len();
            let mut changed = false;
            for l in &h.leaves {
                let new = match &l.field {
                    Some(id) => masked.get_mut(id.as_str()).map(std::mem::take),
                    None => self.seen.get(&l.text).filter(|s| **s != l.text).cloned(),
                };
                if let (Some(new), Some(slot)) = (new, h.json.pointer_mut(&l.ptr)) {
                    *slot = Value::String(new);
                    changed = true;
                }
            }
            if changed { out.extend(rewrite(&h.raw, &h.json)) } else { out.extend(h.raw) }
        }
        // Vergessen kostet nur eine erneute Prüfung.
        if self.seen_bytes > MAX_SEEN {
            self.seen.clear();
            self.seen_bytes = 0;
        }
        // Wird etwas zurückgehalten, muss es spätestens nach `MAX_WAIT` erneut geprüft werden.
        out.extend(self.front());
        out
    }
}

/// Geprüfter Text eines Feldes.
struct Field {
    id: String,
    len: usize,
    /// Ersetzter Text, wenn eine Regel maskiert hat
    new: Option<String>,
    /// So viele Zeichen am Ende sind vor und nach der Maskierung gleich
    same_end: usize,
}

impl Field {
    fn new(id: &str, old: &str, new: String) -> Field {
        let len = old.chars().count();
        if old == new {
            return Field { id: id.into(), len, new: None, same_end: len };
        }
        let same_end = old.chars().rev().zip(new.chars().rev()).take_while(|(a, b)| a == b).count();
        Field { id: id.into(), len, new: Some(new), same_end }
    }
}

/// Ereignis mit neuem Inhalt; `event:`/`id:` und die Art der Zeilenenden bleiben.
fn rewrite(raw: &[u8], json: &Value) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out: String = text.lines().filter(|l| !l.is_empty() && !l.starts_with("data:")).map(|l| format!("{l}{nl}")).collect();
    out.push_str(&format!("data: {json}{nl}{nl}"));
    out.into_bytes()
}

/// Fehler-Ereignis im Format des Clients.
pub fn error_frame(fmt: &str, why: &str) -> String {
    match fmt {
        "anthropic" => format!("event: error\ndata: {}\n\n", json!({"type": "error", "error": {"type": "api_error", "message": why}})),
        "responses" => format!("event: error\ndata: {}\n\n", json!({"type": "error", "error": {"type": "content_filter", "message": why}})),
        _ => format!("data: {}\n\ndata: [DONE]\n\n", json!({"error": {"message": why, "type": "content_filter"}})),
    }
}

/// Einen Antwort-Strom durch die externen Regeln leiten. Reine `report`-Regeln laufen nebenher und halten nichts auf.
pub fn guard<S, E>(inner: S, chk: OutCheck, fmt: &'static str) -> impl Stream<Item = Result<Bytes, E>> + Send
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    async_stream::stream! {
        futures::pin_mut!(inner);
        if chk.only_report() {
            // Nur Ereignisse mit Text aufheben, und auch davon nicht beliebig viel.
            let (mut events, mut seen, mut full) = (SseEvents::new(), Vec::new(), false);
            while let Some(item) = inner.next().await {
                if let (Ok(b), false) = (&item, full) {
                    for raw in events.push(b) {
                        if event_json(&raw).map_or(true, |v| !leaves(&v).is_empty()) {
                            seen.extend(raw);
                        }
                    }
                    full = seen.len() > MAX_REPORT || events.pending() > MAX_HELD;
                    if full {
                        events = SseEvents::new(); // sonst läge der Rest bis zum Ende des Stroms im Speicher
                    }
                }
                yield item;
            }
            if full {
                let ids = (Some(chk.user.i64("id")), Some(chk.key.i64("id")));
                crate::ext::gw_guard::store::log_event(ids.0, ids.1, "external", "skipped", "stream too large: only the beginning was checked");
            } else {
                seen.extend(events.finish());
            }
            tokio::spawn(async move {
                if let Err(why) = chk.sse(&seen).await {
                    tracing::warn!("Ausgabe-Regel (nur melden): {why}");
                }
            });
            return;
        }
        let mut g = OutStream::new(chk);
        let mut heard = Instant::now();
        let mut failed = None;
        loop {
            let (step, end) = match tokio::time::timeout(MAX_WAIT, inner.next()).await {
                Err(_) => (g.idle().await, false),
                Ok(Some(Ok(b))) => (g.push(&b).await, false),
                Ok(Some(Err(e))) => {
                    failed = Some(e);
                    (g.finish().await, true)
                }
                Ok(None) => (g.finish().await, true),
            };
            match step {
                Ok(out) if !out.is_empty() => {
                    heard = Instant::now();
                    yield Ok(Bytes::from(out));
                }
                Ok(_) if !end && heard.elapsed() >= QUIET => {
                    heard = Instant::now();
                    yield Ok(Bytes::from_static(b": keepalive\n\n"));
                }
                Ok(_) => {}
                Err(why) => {
                    super::alerts::emit("guardrail_block".into(), "high".into(), format!("stream blocked (external): {why}"));
                    yield Ok(Bytes::from(error_frame(fmt, &why)));
                    return;
                }
            }
            if end {
                break;
            }
        }
        if let Some(e) = failed {
            yield Err(e);
        }
    }
}

#[cfg(test)]
#[path = "ext_output/tests.rs"]
mod tests;
