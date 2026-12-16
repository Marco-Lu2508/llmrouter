//! Verzeichnis-Eintrag: normalisierte Attribute, GUID-Umrechnung, Subject- und Sperr-Erkennung, RDN-Wert.
use std::collections::HashMap;

use ldap3::SearchEntry;

use super::Cfg;

/// Ein Verzeichnis-Eintrag mit normalisierten Attributnamen (klein).
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub dn: String,
    pub text: HashMap<String, Vec<String>>,
    pub bin: HashMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    pub(crate) fn from_search(se: &SearchEntry) -> Entry {
        let mut text: HashMap<String, Vec<String>> = HashMap::new();
        let mut bin: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
        for (k, v) in &se.attrs {
            text.entry(k.to_lowercase()).or_default().extend(v.iter().cloned());
        }
        for (k, v) in &se.bin_attrs {
            bin.entry(k.to_lowercase()).or_default().extend(v.iter().cloned());
        }
        Entry { dn: se.dn.clone(), text, bin }
    }

    pub fn values(&self, attr: &str) -> Vec<String> {
        let k = attr.to_lowercase();
        let mut out: Vec<String> = self.text.get(&k).cloned().unwrap_or_default();
        if out.is_empty() && let Some(bs) = self.bin.get(&k) {
            out = bs.iter().map(|b| String::from_utf8_lossy(b).trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        out
    }

    pub fn first(&self, attr: &str) -> Option<String> {
        self.values(attr).into_iter().find(|v| !v.trim().is_empty())
    }
}

/// GUID-Bytes (AD, little-endian in den ersten drei Feldern) → Textform `xxxxxxxx-xxxx-…`.
pub fn guid_text(b: &[u8]) -> Option<String> {
    if b.len() != 16 {
        return None;
    }
    let f1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let f2 = u16::from_le_bytes([b[4], b[5]]);
    let f3 = u16::from_le_bytes([b[6], b[7]]);
    let hex = |bs: &[u8]| bs.iter().map(|x| format!("{x:02x}")).collect::<String>();
    Some(format!("{f1:08x}-{f2:04x}-{f3:04x}-{}-{}", hex(&b[8..10]), hex(&b[10..16])))
}

/// GUID-Text → Bytes (Umkehrung von `guid_text`).
pub fn guid_bytes(s: &str) -> Option<Vec<u8>> {
    let t = s.trim().trim_matches(['{', '}']);
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() != 5 || parts.iter().map(|p| p.len()).collect::<Vec<_>>() != vec![8, 4, 4, 4, 12] {
        return None;
    }
    let parse = |p: &str| u64::from_str_radix(p, 16).ok();
    let f1 = parse(parts[0])? as u32;
    let f2 = parse(parts[1])? as u16;
    let f3 = parse(parts[2])? as u16;
    let mut out = Vec::with_capacity(16);
    out.extend(f1.to_le_bytes());
    out.extend(f2.to_le_bytes());
    out.extend(f3.to_le_bytes());
    for p in parts[3..].iter() {
        if p.len() % 2 != 0 {
            return None;
        }
        let raw = (0..p.len()).step_by(2).map(|j| u8::from_str_radix(&p[j..j + 2], 16)).collect::<Result<Vec<u8>, _>>().ok()?;
        out.extend(raw);
    }
    (out.len() == 16).then_some(out)
}

pub(crate) fn guid_filter_value(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

/// Stabiler Subject-Wert: GUID-Text bei Binär-Attributen, sonst Text, sonst die DN (klein).
pub fn subject_of(cfg: &Cfg, e: &Entry) -> String {
    let attr = cfg.attr_subject.trim();
    let key = attr.to_lowercase();
    if !attr.is_empty() {
        if let Some(b) = e.bin.get(&key).and_then(|bs| bs.first()) && let Some(g) = guid_text(b) {
            return g;
        }
        if let Some(v) = e.first(attr) {
            let v = v.trim().to_string();
            if key == "objectguid"
                && v.len() == 16
                && !v.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
                && let Some(g) = guid_text(v.as_bytes())
            {
                return g;
            }
            if !v.is_empty() {
                return v;
            }
        }
        if let Some(b) = e.bin.get(&key).and_then(|bs| bs.first()) && let Ok(s) = std::str::from_utf8(b) && !s.trim().is_empty() {
            return s.trim().to_string();
        }
    }
    e.dn.trim().to_lowercase()
}

pub fn is_disabled(cfg: &Cfg, e: &Entry) -> bool {
    if e.values("pwdAccountLockedTime").iter().any(|v| !v.trim().is_empty()) {
        return true;
    }
    if cfg.ad_disabled_check
        && let Some(v) = e.first("userAccountControl")
        && let Ok(n) = v.trim().parse::<i64>()
        && n & 0x2 != 0
    {
        return true;
    }
    false
}

/// Erster RDN-Wert einer DN (z. B. „CN=LLM Users,…“ → „LLM Users“), mit DN-Unescaping.
pub fn first_rdn_value(dn: &str) -> String {
    let mut esc = false;
    let mut first = String::new();
    for c in dn.chars() {
        if esc {
            esc = false;
            first.push(c);
            continue;
        }
        if c == '\\' {
            esc = true;
            first.push(c);
            continue;
        }
        if c == ',' {
            break;
        }
        first.push(c);
    }
    let Some((_, v)) = first.split_once('=') else { return String::new() };
    let mut out = String::new();
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let n1 = chars.next().unwrap_or_default();
            let n2 = chars.peek().copied().unwrap_or_default();
            if n1.is_ascii_hexdigit() && n2.is_ascii_hexdigit() {
                let _ = chars.next();
                if let Ok(b) = u8::from_str_radix(&format!("{n1}{n2}"), 16) {
                    out.push(b as char);
                    continue;
                }
            }
            out.push(n1);
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

