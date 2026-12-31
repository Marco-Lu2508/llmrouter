//! Output-Guardrails für Antworten von MCP-Servern. Jede JSON-RPC-Nachricht wird einzeln geprüft und sofort weitergegeben,
//! damit langlebige Streams live bleiben.
use serde_json::{Value, json};

use crate::ext::gw_guard::Terms;
use crate::ext::v3::mcp_next::tool_allowed;
use crate::ext::v3::output_guard::{MessageGuard, SseEvent};

/// Größte Antwort bzw. größtes Event, das geprüft wird.
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;

fn alert(reason: &str) {
    crate::ext::v3::alerts::emit("guardrail_block".into(), "high".into(), format!("mcp blocked: {reason}"));
}

/// Fehler anstelle einer gesperrten Antwort, damit der Client nicht endlos wartet. None = Nachricht erwartet keine Antwort
/// (Benachrichtigung oder Anfrage des Servers) und entfällt.
fn refusal(v: &Value, reason: &str, terms: &Terms) -> Option<Value> {
    if let Value::Array(a) = v {
        let all: Vec<Value> = a.iter().filter_map(|x| refusal(x, reason, terms)).collect();
        return (!all.is_empty()).then(|| json!(all));
    }
    if v.get("result").is_none() && v.get("error").is_none() {
        return None;
    }
    // Die Kennung stammt vom Server; nur in üblicher Form zurückgeben
    let id = v.get("id").filter(|i| i.is_number() || i.as_str().is_some_and(|s| s.len() <= 64 && !s.contains(char::is_whitespace) && !terms.hit(s)));
    Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": format!("Antwort durch Output-Guardrail blockiert ({reason})")}}))
}

/// Werkzeuge, die ein Sub-Key sehen darf. Gilt für jede Antwort mit einer Werkzeugliste, egal ob JSON, Batch oder SSE.
pub struct ToolFilter {
    pub patterns: Vec<String>,
    pub server: String,
}

impl ToolFilter {
    fn apply(&self, v: &mut Value) {
        if let Value::Array(a) = v {
            a.iter_mut().for_each(|x| self.apply(x));
        } else if let Some(Value::Array(tools)) = v.pointer_mut("/result/tools") {
            tools.retain(|t| t["name"].as_str().is_some_and(|n| tool_allowed(&self.patterns, &self.server, n)));
        }
    }
}

pub struct McpGuard {
    tools: Option<ToolFilter>,
    messages: MessageGuard,
    terms: Terms,
    buf: Vec<u8>,
}

impl McpGuard {
    /// Der Inhalt wird nur bei eingeschalteten Output-Guardrails geprüft (`MessageGuard`), die Werkzeugliste immer.
    pub fn new(terms: Terms, tools: Option<ToolFilter>) -> Self {
        Self { tools, messages: MessageGuard::new(terms.clone()), terms, buf: Vec::new() }
    }

    /// Geprüfte Nachricht; None = entfällt.
    fn message(&mut self, mut v: Value) -> Option<Value> {
        if let Some(t) = &self.tools {
            t.apply(&mut v);
        }
        let before = v.clone();
        match self.messages.check(&mut v) {
            Ok(()) => Some(v),
            Err(reason) => {
                alert(&reason);
                refusal(&before, &reason, &self.terms)
            }
        }
    }

    /// Vollständige Antwort ohne Stream. None = gesperrt, ohne dass es eine Nachricht zum Beantworten gibt.
    pub fn whole(&mut self, raw: Vec<u8>) -> Option<Vec<u8>> {
        if raw.iter().all(u8::is_ascii_whitespace) {
            return Some(raw);
        }
        let parsed = serde_json::from_slice::<Value>(&raw);
        let is_json = parsed.is_ok();
        let before = parsed.unwrap_or_else(|_| json!(String::from_utf8_lossy(&raw)));
        Some(match self.message(before.clone())? {
            v if v == before => raw,
            Value::String(s) if !is_json => s.into_bytes(),
            v => v.to_string().into_bytes(),
        })
    }

    /// Nächstes Stück eines SSE-Streams → alles, was jetzt vollständig und geprüft ist. None = Event zu groß.
    pub fn push(&mut self, chunk: &[u8]) -> Option<String> {
        self.buf.extend_from_slice(chunk);
        let mut out = String::new();
        while let Some((end, next)) = event_end(&self.buf) {
            let block: Vec<u8> = self.buf.drain(..next).take(end).collect();
            self.event(&block, &mut out);
        }
        (self.buf.len() <= MAX_MESSAGE).then_some(out)
    }

    /// Ende des Streams: letztes Event ohne Leerzeile.
    pub fn finish(&mut self) -> String {
        let (block, mut out) = (std::mem::take(&mut self.buf), String::new());
        self.event(&block, &mut out);
        out
    }

    fn event(&mut self, block: &[u8], out: &mut String) {
        let text = String::from_utf8_lossy(block).trim_start_matches('\u{feff}').replace("\r\n", "\n").replace('\r', "\n");
        let ev = SseEvent::parse(&text, &self.terms);
        if ev.is_empty() {
            // Kommentare halten die Verbindung offen: weitergeben, aber ohne Inhalt
            if text.starts_with(':') {
                out.push_str(":\n\n");
            }
            return;
        }
        if let Some(v) = self.message(ev.json()) {
            ev.render(&v, out);
        }
    }
}

/// Erstes Event-Ende: (Länge des Events, Anfang des nächsten). Zeilen enden mit `\n`, `\r\n` oder `\r`.
fn event_end(b: &[u8]) -> Option<(usize, usize)> {
    // Länge des Zeilenendes ab `i`. Ein `\r` ganz am Ende bleibt offen, es könnte noch ein `\n` folgen.
    let eol = |i: usize| match b.get(i)? {
        b'\n' => Some(1),
        b'\r' => b.get(i + 1).map(|n| if *n == b'\n' { 2 } else { 1 }),
        _ => None,
    };
    let mut i = 0;
    while i < b.len() {
        match eol(i) {
            Some(n) => match eol(i + n) {
                Some(m) => return Some((i, i + n + m)),
                None => i += n,
            },
            None => i += 1,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_end_at_blank_lines() {
        assert_eq!(event_end(b"data: a\n\nb"), Some((7, 9)));
        assert_eq!(event_end(b"data: a\r\n\r\nb"), Some((7, 11)));
        assert_eq!(event_end(b"data: a\r\rb"), Some((7, 9)));
        for open in [&b""[..], b"data: a", b"data: a\n", b"data: a\r\n", b"data: a\r\n\r", b"a\nb\n"] {
            assert_eq!(event_end(open), None, "{open:?}");
        }
    }

    #[test]
    fn sub_keys_see_only_their_tools() {
        let filter = || Some(ToolFilter { patterns: vec!["gh.search_*".into()], server: "gh".into() });
        let list = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "search_code"}, {"name": "delete_repo"}, {}]}});
        let sse = format!("event: message\ndata: {list}\n\n");
        let out = McpGuard::new(Terms::default(), filter()).push(sse.as_bytes()).unwrap();
        assert!(out.contains("search_code") && !out.contains("delete_repo"), "{out}");
        // Im Batch darf der Server die Antworten in beliebiger Reihenfolge schicken
        let batch = json!([{"id": 2, "result": {}}, list]).to_string().into_bytes();
        let out = String::from_utf8(McpGuard::new(Terms::default(), filter()).whole(batch).unwrap()).unwrap();
        assert!(out.contains("search_code") && !out.contains("delete_repo"), "{out}");
        let raw = list.to_string().into_bytes();
        assert_eq!(McpGuard::new(Terms::default(), None).whole(raw.clone()).unwrap(), raw);
    }

    #[test]
    fn only_answers_are_replaced_by_errors() {
        let t = Terms::default();
        assert_eq!(refusal(&json!({"id": 7, "result": {}}), "x", &t).unwrap()["id"], 7);
        assert_eq!(refusal(&json!({"id": "mit Leerzeichen", "result": {}}), "x", &t).unwrap()["id"], Value::Null);
        assert!(refusal(&json!({"method": "notifications/message", "params": {}}), "x", &t).is_none());
        assert!(refusal(&json!({"id": 1, "method": "sampling/createMessage"}), "x", &t).is_none());
        assert_eq!(refusal(&json!([{"id": 1, "result": 1}, {"method": "m"}]), "x", &t).unwrap().as_array().unwrap().len(), 1);
    }
}
