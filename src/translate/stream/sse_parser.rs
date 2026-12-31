//! `SseParser`: Port von `iter_sse` – Bytes → (event, data), inkrementell und robust gegen beliebige Chunk-Grenzen/`\r\n`.
use crate::translate::sse_raw;

/// Hartes Limit für ein einzelnes SSE-Event (`buf`-Rest + `data` + `event` zusammen).
/// Größte legitime Events im Code/Tests: Base64-Bilder um 500_000 Zeichen
/// (tests/w4_sync/billing.rs); Gemini/OpenAI-Bild-Events im Stream bleiben deutlich unter 8 MB.
/// Darüber gilt der Stream als fehlerhaft (OOM-Schutz) statt RAM unbegrenzt wachsen zu lassen.
pub const MAX_EVENT_BYTES: usize = 8 * 1024 * 1024;
/// Fehlertext bei Überschreitung (wird vom Aufrufer als Stream-Fehler weitergereicht).
pub const TOO_LARGE: &str = "stream event too large";

/// Zustandsbehaftet: `push` liefert sofort alle vollständigen Events des bisherigen Puffers, `finish` den Rest.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    event: Option<String>,
    data: Vec<String>,
    /// Zeichenlänge der gesammelten `data:`-Zeilen inkl. Trennzeichen (für das Limit ohne Kopie).
    data_len: usize,
    overflow: bool,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Err(TOO_LARGE) = ein Event überschreitet MAX_EVENT_BYTES; danach bleibt der Parser im Fehlerzustand.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<(Option<String>, String)>, &'static str> {
        if self.overflow {
            return Err(TOO_LARGE);
        }
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut start = 0usize;
        while let Some(rel) = self.buf[start..].iter().position(|b| *b == b'\n') {
            let mut line = &self.buf[start..start + rel];
            start += rel + 1;
            while let [rest @ .., b'\r'] = line {
                line = rest; // Python: rstrip(b"\r")
            }
            if line.is_empty() {
                if !self.data.is_empty() {
                    out.push((self.event.take(), self.data.join("\n")));
                }
                self.event = None;
                self.data.clear();
                self.data_len = 0;
                continue;
            }
            if line[0] == b':' {
                continue;
            }
            let text = String::from_utf8_lossy(line);
            let (k, v) = match text.split_once(':') {
                Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
                None => (&*text, ""),
            };
            match k {
                "event" => self.event = Some(v.to_string()),
                "data" => {
                    self.data_len += v.len() + 1;
                    self.data.push(v.to_string());
                }
                _ => {}
            }
            // Rest (noch nicht verarbeitete Bytes) + gesammelte Event-Teile zusammen gegen das Limit prüfen.
            if self.data_len + self.event.as_ref().map_or(0, |e| e.len()) + (self.buf.len() - start) > MAX_EVENT_BYTES {
                return Err(self.fail());
            }
        }
        if self.data_len + self.event.as_ref().map_or(0, |e| e.len()) + (self.buf.len() - start) > MAX_EVENT_BYTES {
            return Err(self.fail());
        }
        self.buf.drain(..start);
        Ok(out)
    }

    fn fail(&mut self) -> &'static str {
        self.overflow = true;
        self.buf.clear();
        self.event = None;
        self.data.clear();
        self.data_len = 0;
        TOO_LARGE
    }

    pub fn finish(&mut self) -> Option<(Option<String>, String)> {
        if self.overflow {
            return None;
        }
        // Letzte Zeile ohne abschließendes \n noch als Zeile verarbeiten (sonst geht das letzte Event verloren).
        if !self.buf.is_empty() {
            let mut line: &[u8] = &std::mem::take(&mut self.buf);
            while let [rest @ .., b'\r'] = line {
                line = rest;
            }
            if !line.is_empty() && line[0] != b':' {
                let text = String::from_utf8_lossy(line);
                let (k, v) = match text.split_once(':') {
                    Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
                    None => (&*text, ""),
                };
                match k {
                    "event" => self.event = Some(v.to_string()),
                    "data" => self.data.push(v.to_string()),
                    _ => {}
                }
            }
        }
        if self.data.is_empty() {
            self.event = None;
            self.data_len = 0;
            return None;
        }
        self.data_len = 0;
        Some((self.event.take(), std::mem::take(&mut self.data).join("\n")))
    }
}

/// Lesen eines Rohstreams (Chunks) mit `SseParser` → alle Events (Tests/Hilfe).
/// Bei Überschreitung kommen die bis dahin vollständigen Events zurück, der Rest entfällt.
pub fn parse_all(chunks: &[&[u8]]) -> Vec<(Option<String>, String)> {
    let mut p = SseParser::new();
    let mut ev = Vec::new();
    for c in chunks {
        match p.push(c) {
            Ok(mut v) => ev.append(&mut v),
            Err(_) => return ev,
        }
    }
    ev.extend(p.finish());
    ev
}

/// `sse_raw` als Re-Export für Aufrufer, die kein weiteres Modul brauchen.
pub fn sse_frame_raw(body: &str, event: Option<&str>) -> Vec<u8> {
    sse_raw(body, event)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_flushes_last_event_without_trailing_newline() {
        // Letztes Event ohne \n und ohne Leerzeile: usage-Events am Stream-Ende gingen sonst verloren.
        let ev = parse_all(&[b"event: message_delta\ndata: {\"usage\":{\"output_tokens\":3}}"]);
        assert_eq!(ev, vec![(Some("message_delta".to_string()), "{\"usage\":{\"output_tokens\":3}}".to_string())]);
        // Schon mit \n\n abgeschlossen: finish darf kein zweites Event erfinden.
        let ev = parse_all(&[b"data: {\"a\":1}\n\n"]);
        assert_eq!(ev.len(), 1);
        let mut p = SseParser::new();
        assert_eq!(p.push(b"data: x\n").unwrap().len(), 0);
        assert_eq!(p.finish(), Some((None, "x".to_string())));
        assert_eq!(p.finish(), None); // kein Doppel-Event
    }

    #[test]
    fn oversized_event_is_refused_and_stays_refused() {
        let mut p = SseParser::new();
        let big = vec![b'a'; MAX_EVENT_BYTES + 1];
        let mut one = b"data: ".to_vec();
        one.extend_from_slice(&big);
        assert_eq!(p.push(&one), Err(TOO_LARGE)); // eine Zeile ohne \n
        assert_eq!(p.push(b"data: x\n\n"), Err(TOO_LARGE)); // bleibt im Fehlerzustand
        assert_eq!(p.finish(), None);
        // Viele kleine data-Zeilen, die zusammen über dem Limit liegen.
        let mut p = SseParser::new();
        let chunk = format!("data: {}\n", "a".repeat(1024 * 1024));
        let mut err = false;
        for _ in 0..10 {
            if p.push(chunk.as_bytes()).is_err() {
                err = true;
                break;
            }
        }
        assert!(err);
        // Legitimes großes Event (500_000 Zeichen Base64 wie in den Tests) geht durch.
        let ok = format!("data: {}\n\n", "A".repeat(500_000));
        let ev = parse_all(&[ok.as_bytes()]);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].1.len(), 500_000);
    }
}
