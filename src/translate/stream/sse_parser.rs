//! `SseParser`: Port von `iter_sse` – Bytes → (event, data), inkrementell und robust gegen beliebige Chunk-Grenzen/`\r\n`.
use crate::translate::sse_raw;

/// Zustandsbehaftet: `push` liefert sofort alle vollständigen Events des bisherigen Puffers, `finish` den Rest.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    event: Option<String>,
    data: Vec<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<(Option<String>, String)> {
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
                "data" => self.data.push(v.to_string()),
                _ => {}
            }
        }
        self.buf.drain(..start);
        out
    }

    pub fn finish(&mut self) -> Option<(Option<String>, String)> {
        if self.data.is_empty() {
            return None;
        }
        Some((self.event.take(), self.data.join("\n")))
    }
}

/// Lesen eines Rohstreams (Chunks) mit `SseParser` → alle Events (Tests/Hilfe).
pub fn parse_all(chunks: &[&[u8]]) -> Vec<(Option<String>, String)> {
    let mut p = SseParser::new();
    let mut ev = Vec::new();
    for c in chunks {
        ev.extend(p.push(c));
    }
    ev.extend(p.finish());
    ev
}

/// `sse_raw` als Re-Export für Aufrufer, die kein weiteres Modul brauchen.
pub fn sse_frame_raw(body: &str, event: Option<&str>) -> Vec<u8> {
    sse_raw(body, event)
}
