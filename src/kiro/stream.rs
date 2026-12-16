//! AWS-EventStream-Dekodierung (Port von `EventStream`, `_headers_of`, `encode_event` aus app/kiro.py). CRC32 selbst
//! implementiert (IEEE, wie `zlib.crc32`), keine AWS-SDKs.
use std::sync::LazyLock;

use serde_json::{Value, json};

use super::KiroError;

static CRC_TABLE: LazyLock<[u32; 256]> = LazyLock::new(|| {
    let mut t = [0u32; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    t
});

/// CRC-32 (IEEE 802.3) wie `zlib.crc32`.
pub fn crc32(data: &[u8]) -> u32 {
    let t = &*CRC_TABLE;
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = t[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// Ein Header-Wert (AWS-Typ-Tags 0..9). Strings/Bytes als UTF-8-Lossy bzw. Hex.
#[derive(Debug, Clone, PartialEq)]
pub enum HVal {
    Bool(bool),
    Int(i64),
    Str(String),
    /// Typ 6 (Byte-Array, Python `bytes`)
    Bytes(Vec<u8>),
    /// Typ 9 (UUID, Python-Hex-String)
    Hex(String),
}

impl HVal {
    /// Als Text (Python `str`), für `:event-type` usw.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            HVal::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Header-Block → Map (Python-Dict, Reihenfolge = Einfügung; spätere Keys überschreiben). Unbekannter Typ → Abbruch.
pub fn headers_of(buf: &[u8]) -> Vec<(String, HVal)> {
    let mut out: Vec<(String, HVal)> = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let n = buf[i] as usize;
        let name = String::from_utf8_lossy(&buf[i + 1..(i + 1 + n).min(buf.len())]).into_owned();
        i += 1 + n;
        if i >= buf.len() {
            break;
        }
        let t = buf[i];
        i += 1;
        let v = match t {
            0 | 1 => HVal::Bool(t == 0),
            2 => {
                let v = buf.get(i).copied().unwrap_or(0) as i64; // Python: `buf[i]` (vorzeichenlos)
                i += 1;
                HVal::Int(v)
            }
            3 => {
                let v = i16::from_be_bytes(take2(buf, i)) as i64;
                i += 2;
                HVal::Int(v)
            }
            4 => {
                let v = i32::from_be_bytes(take4(buf, i)) as i64;
                i += 4;
                HVal::Int(v)
            }
            5 | 8 => {
                let v = i64::from_be_bytes(take8(buf, i));
                i += 8;
                HVal::Int(v)
            }
            6 | 7 => {
                let ln = u16::from_be_bytes(take2(buf, i)) as usize;
                let end = (i + 2 + ln).min(buf.len());
                let raw = &buf[(i + 2).min(end)..end];
                i += 2 + ln;
                if t == 7 {
                    HVal::Str(String::from_utf8_lossy(raw).into_owned())
                } else {
                    HVal::Bytes(raw.to_vec())
                }
            }
            9 => {
                let end = (i + 16).min(buf.len());
                let hx = hex::encode(&buf[i.min(end)..end]);
                i += 16;
                HVal::Hex(hx)
            }
            _ => break,
        };
        match out.iter_mut().find(|(k, _)| *k == name) {
            Some(slot) => slot.1 = v,
            None => out.push((name, v)),
        }
    }
    out
}

fn take2(b: &[u8], i: usize) -> [u8; 2] {
    let mut a = [0u8; 2];
    for (k, slot) in a.iter_mut().enumerate() {
        *slot = b.get(i + k).copied().unwrap_or(0);
    }
    a
}
fn take4(b: &[u8], i: usize) -> [u8; 4] {
    let mut a = [0u8; 4];
    for (k, slot) in a.iter_mut().enumerate() {
        *slot = b.get(i + k).copied().unwrap_or(0);
    }
    a
}
fn take8(b: &[u8], i: usize) -> [u8; 8] {
    let mut a = [0u8; 8];
    for (k, slot) in a.iter_mut().enumerate() {
        *slot = b.get(i + k).copied().unwrap_or(0);
    }
    a
}

/// Inkrementeller Parser: `feed(bytes)` → Liste (headers, payload).
#[derive(Default)]
pub struct EventStream {
    pub buf: Vec<u8>,
}

/// Ein fertiges Frame: Header-Map + Payload-Bytes.
pub type Frame = (Vec<(String, HVal)>, Vec<u8>);

impl EventStream {
    pub fn new() -> Self {
        Self::default()
    }

    /// Python `feed`: gibt alle vollständigen Frames zurück, Rest bleibt im Puffer. Fehler → `KiroError`.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Frame>, KiroError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.buf.len() >= 12 {
            let total = u32::from_be_bytes(take4(&self.buf, 0)) as usize;
            let hlen = u32::from_be_bytes(take4(&self.buf, 4)) as usize;
            let pcrc = u32::from_be_bytes(take4(&self.buf, 8));
            if !(16..=32_000_000).contains(&total) || crc32(&self.buf[..8]) != pcrc {
                return Err(KiroError("Kiro-EventStream beschädigt".into()));
            }
            if self.buf.len() < total {
                break;
            }
            let msg: Vec<u8> = self.buf.drain(..total).collect();
            let want = u32::from_be_bytes(take4(&msg, total - 4));
            if crc32(&msg[..total - 4]) != want {
                return Err(KiroError("Kiro-EventStream: Prüfsumme falsch".into()));
            }
            let hstart = 12usize;
            let hend = (hstart + hlen).min(total - 4);
            let hdr = headers_of(&msg[hstart..hend]);
            let body = msg[hend..total - 4].to_vec();
            out.push((hdr, body));
        }
        Ok(out)
    }
}

/// Ein Header-Eintrag für Frame-Encoding: Typ 7 (String) mit 2-Byte-Länge.
fn str_header(name: &str, val: &str) -> Vec<u8> {
    let n = name.as_bytes();
    let v = val.as_bytes();
    let mut b = vec![n.len() as u8];
    b.extend_from_slice(n);
    b.push(7);
    b.extend_from_slice(&(v.len() as u16).to_be_bytes());
    b.extend_from_slice(v);
    b
}

/// Für Tests/Fakes: ein EventStream-Frame bauen (wie `encode_event`).
pub fn encode_event(event_type: &str, payload: &Value, message_type: &str) -> Vec<u8> {
    let mut hd = str_header(":message-type", message_type);
    let kind_key = if message_type == "event" { ":event-type" } else { ":exception-type" };
    hd.extend(str_header(kind_key, event_type));
    hd.extend(str_header(":content-type", "application/json"));
    let body = crate::pyjson::dumps_opts(payload, true, false).into_bytes(); // Python: json.dumps (ensure_ascii)
    let total = (12 + hd.len() + body.len() + 4) as u32;
    let mut pre = Vec::with_capacity(12);
    pre.extend_from_slice(&total.to_be_bytes());
    pre.extend_from_slice(&(hd.len() as u32).to_be_bytes());
    let pcrc = crc32(&pre);
    pre.extend_from_slice(&pcrc.to_be_bytes());
    let mut msg = pre;
    msg.extend(hd);
    msg.extend(body);
    let mcrc = crc32(&msg);
    msg.extend_from_slice(&mcrc.to_be_bytes());
    msg
}

/// Frame-Header-Wert als JSON-Vorschau (Hilfe für Tests).
pub fn hval_json(v: &HVal) -> Value {
    match v {
        HVal::Bool(b) => json!(b),
        HVal::Int(i) => json!(i),
        HVal::Str(s) => json!(s),
        HVal::Bytes(b) => json!({"$hex": hex::encode(b)}),
        HVal::Hex(h) => json!(h),
    }
}
