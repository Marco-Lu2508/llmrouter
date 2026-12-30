//! PII-Erkennung (E-Mail, Telefon, IBAN, Karte, IP, Secrets) – Port von `scan` und `_DETECTORS` aus gw_guard.py.
//! Alle Muster laufen über `regex` (lineare Zeit, keine Backtracking-DoS, R5-7). Die Blick-Checks aus den
//! Lookaround-Versionen (`(?<![...])`, `(?![...])`) laufen als Code-Prüfung auf dem Treffer-Kontext,
//! die Eingabe wird pro Stelle auf 1 MB begrenzt (danach blockieren statt weiter scannen).
use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use regex::Regex;

pub const KINDS: [&str; 6] = ["email", "phone", "iban", "card", "ip", "secret"];

/// Maximale Zeichenlänge pro Textstelle für den Scan (R5-7).
pub const MAX_SCAN_CHARS: usize = 1_000_000;

pub fn kind_label(k: &str) -> &'static str {
    match k {
        "email" => "E-Mail",
        "phone" => "Telefon",
        "iban" => "IBAN",
        "card" => "Kreditkarte",
        "ip" => "IP-Adresse",
        "secret" => "API-Keys/Secrets",
        _ => "",
    }
}

/// Platzhalter einer Kategorie.
pub fn token(k: &str) -> &'static str {
    match k {
        "email" => "[EMAIL]",
        "phone" => "[TELEFON]",
        "iban" => "[IBAN]",
        "card" => "[KARTE]",
        "ip" => "[IP]",
        "secret" => "[SECRET]",
        _ => "[?]",
    }
}

// Reihenfolge wie Python: Secrets zuerst (Schlüssel-Blöcke enthalten beliebige Zeichen), IBAN/Karte vor Telefon.
// `pre`/`post` sind die ehemaligen Lookaround-Klassen; Prüfung in Code (siehe `ctx_ok`).
const SECRET_SRC: [(&str, &str, &str); 9] = [
    (r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)", "", ""),
    (r"sk-[A-Za-z0-9_\-]{20,}", "[A-Za-z0-9]", ""),
    (r"(?:AKIA|ASIA)[0-9A-Z]{16}", "[A-Za-z0-9]", "[0-9A-Z]"),
    (r"gh[pousr]_[A-Za-z0-9]{30,}", "[A-Za-z0-9]", ""),
    (r"github_pat_[A-Za-z0-9_]{22,}", "[A-Za-z0-9]", ""),
    (r"glpat-[A-Za-z0-9_\-]{20,}", "[A-Za-z0-9]", ""),
    (r"xox[abprs]-[A-Za-z0-9\-]{10,}", "[A-Za-z0-9]", ""),
    (r"AIza[0-9A-Za-z_\-]{35}", "[A-Za-z0-9]", ""),
    (r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "[A-Za-z0-9]", ""),
];
const EMAIL_SRC: (&str, &str, &str) = (r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}", "[A-Za-z0-9._%+-]", "[A-Za-z]");
const IBAN_SRC: (&str, &str, &str) = (r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?", "[A-Za-z0-9]", "[A-Za-z0-9]");
const CARD_SRC: (&str, &str, &str) = (r"\d(?:[ -]?\d){12,18}", "[\\d.,]", "[\\d]");
const IPV4_SRC: (&str, &str, &str) = (r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)", "[\\d.]", "[\\d]");
const IPV6_SRC: (&str, &str, &str) = (r"(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})", "[0-9A-Fa-f:]", "[0-9A-Fa-f:]");
const PHONE_SRC: (&str, &str, &str) = (r"(?:(?:\+|00)[1-9]\d{0,2}[ .-]?(?:\(0\)[ .-]?)?|0)\(?\d{2,5}\)?[ ./-]?\d{3,}(?:[ .-]?\d{2,})*", "[\\w+.,/-]", "[\\w]");

fn rx(src: &str) -> Regex {
    // Konstante Muster aus dem Quelltext – ein Fehler wäre ein Programmierfehler, kein Eingabefehler.
    Regex::new(src).expect("PII-Regex ist konstant und gültig")
}

type Check = fn(&str) -> bool;

/// Ein Detektor: Muster ohne Lookarounds + Kontext-Klassen (vorher/nachher verbotener Nachbar) + Inhalts-Check.
struct Detector {
    kind: &'static str,
    res: Vec<(Regex, &'static str, &'static str)>,
    ok: Option<Check>,
}

static DETECTORS: LazyLock<Vec<Detector>> = LazyLock::new(|| {
    let m = |x: &'static [(&'static str, &'static str, &'static str)]| x.iter().map(|(s, a, b)| (rx(s), *a, *b)).collect::<Vec<_>>();
    vec![
        Detector { kind: "secret", res: m(&SECRET_SRC), ok: None },
        Detector { kind: "iban", res: vec![(rx(IBAN_SRC.0), IBAN_SRC.1, IBAN_SRC.2)], ok: Some(iban_ok) },
        Detector { kind: "card", res: vec![(rx(CARD_SRC.0), CARD_SRC.1, CARD_SRC.2)], ok: Some(card_ok) },
        Detector { kind: "email", res: vec![(rx(EMAIL_SRC.0), EMAIL_SRC.1, EMAIL_SRC.2)], ok: None },
        Detector { kind: "ip", res: vec![(rx(IPV4_SRC.0), IPV4_SRC.1, IPV4_SRC.2)], ok: None },
        Detector { kind: "ip", res: vec![(rx(IPV6_SRC.0), IPV6_SRC.1, IPV6_SRC.2)], ok: Some(ipv6_ok) },
        Detector { kind: "phone", res: vec![(rx(PHONE_SRC.0), PHONE_SRC.1, PHONE_SRC.2)], ok: Some(phone_ok) },
    ]
});

/// Luhn-Prüfung (wie vorher).
fn luhn(d: &str) -> bool {
    let mut s = 0u32;
    let mut alt = false;
    for ch in d.chars().rev() {
        let Some(mut n) = ch.to_digit(10) else { return false };
        if alt {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        s += n;
        alt = !alt;
    }
    s.is_multiple_of(10)
}

/// IBAN-Prüfziffer (mod 97), wie `int("".join(str(int(c,36)) …)) % 97 == 1` – ohne Bigints.
fn iban_ok(s: &str) -> bool {
    let s: String = s.chars().filter(|c| *c != ' ').collect();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let r = format!("{}{}", &s[4..], &s[..4]);
    let mut m: u32 = 0;
    for c in r.chars() {
        let Some(v) = c.to_digit(36) else { return false };
        // v ≥ 10 ergibt in Python zwei Ziffern (z. B. "A" → "10")
        m = if v >= 10 { (m * 100 + v) % 97 } else { (m * 10 + v) % 97 };
    }
    m == 1
}

fn card_ok(s: &str) -> bool {
    let d: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    let mut seen = std::collections::HashSet::new();
    d.chars().for_each(|c| {
        seen.insert(c);
    });
    (13..=19).contains(&d.len()) && seen.len() > 1 && luhn(&d)
}

fn ipv6_ok(s: &str) -> bool {
    s.matches(':').count() >= 2 && s.chars().any(|c| c.is_ascii_hexdigit()) && s.parse::<Ipv6Addr>().is_ok()
}

fn phone_ok(s: &str) -> bool {
    let d = s.chars().filter(|c| c.is_ascii_digit()).count();
    let intl = s.starts_with('+') || s.starts_with("00");
    let min = if intl { 7 } else { 8 };
    (min..=15).contains(&d)
}

/// Ist `c` in der (kleinen) Klasse? Klassen sind ASCII-Mengen wie `[A-Za-z0-9]` oder `[\d.]`.
fn in_class(c: char, cls: &str) -> bool {
    if cls.is_empty() {
        return false;
    }
    let inner = cls.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(cls);
    let b = inner.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if i + 1 < b.len() => {
                let n = b[i + 1] as char;
                let hit = match n {
                    'd' => c.is_ascii_digit(),
                    'w' => c.is_ascii_alphanumeric() || c == '_',
                    _ => c == n,
                };
                if hit {
                    return true;
                }
                i += 2;
            }
            _ if i + 2 < b.len() && b[i + 1] == b'-' => {
                if (b[i] as char) <= c && c <= (b[i + 2] as char) {
                    return true;
                }
                i += 3;
            }
            _ => {
                if c == b[i] as char {
                    return true;
                }
                i += 1;
            }
        }
    }
    false
}

/// Kontext-Check (ersetzt die Lookarounds): Nachbar vor/nach dem Treffer darf nicht zur Klasse gehören.
/// Sonderfall IPV4: zusätzlich kein `.`+Ziffer danach (wie `(?!\.?\d)`), und kein `.`+Ziffer davor wird
/// durch die Klasse `[\d.]` bereits abgedeckt.
fn ctx_ok(text: &str, start: usize, end: usize, pre: &str, post: &str, kind: &str) -> bool {
    let b = text.as_bytes();
    if start > 0 {
        // letztes Zeichen (UTF-8-sicher über char_indices-Anker)
        let prev = text[..start].chars().next_back();
        if let Some(c) = prev
            && in_class(c, pre)
        {
            return false;
        }
    }
    if end < b.len() {
        let next = text[end..].chars().next();
        if let Some(c) = next {
            if in_class(c, post) {
                return false;
            }
            if kind == "ip" && c == '.' {
                // `(?!\.?\d)`: Punkt gefolgt von Ziffer (direkte Ziffer via post abgedeckt)
                let after = text[end + 1..].chars().next();
                if after.is_some_and(|d| d.is_ascii_digit()) {
                    return false;
                }
            }
        }
    }
    true
}

/// Normalisiert Text gegen Unicode-Evasion (entfernt unsichtbare Formatzeichen wie Zero-Width-Space,
/// Soft-Hyphen, BOM, Bidi-Steuerzeichen und wandelt Fullwidth-ASCII in normales ASCII um).
pub fn normalize_for_scan(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{00AD}' | '\u{FEFF}'
            | '\u{180E}' | '\u{034F}' | '\u{200E}' | '\u{200F}'
            | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => continue,
            '\u{3000}' => out.push(' '),
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(a) = char::from_u32(ch as u32 - 0xFEE0) {
                    out.push(a);
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

/// → (maskierter Text, {kind: anzahl}). Nur Kategorien aus `kinds`.
/// Eingaben über `MAX_SCAN_CHARS` werden auf diese Länge gekappt (im Block-Modus blockt der Aufrufer
/// fail-closed vorab).
pub fn scan(text: &str, kinds: &[&str]) -> (String, BTreeMap<String, usize>) {
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    let capped: String = if text.chars().count() > MAX_SCAN_CHARS {
        text.chars().take(MAX_SCAN_CHARS).collect()
    } else {
        text.to_string()
    };
    let out = replace(&capped, kinds, &mut |kind, _| {
        *found.entry(kind.to_string()).or_insert(0) += 1;
        token(kind).to_string()
    });
    (out, found)
}

/// Ersetzt jeden Treffer der Kategorien `kinds` durch das Ergebnis von `f(kategorie, treffer)`.
pub fn replace(text: &str, kinds: &[&str], f: &mut dyn FnMut(&'static str, &str) -> String) -> String {
    let mut text = text.to_string();
    for d in DETECTORS.iter().filter(|d| kinds.contains(&d.kind)) {
        for (r, pre, post) in &d.res {
            let mut out = String::new();
            let mut pos = 0usize;
            for m in r.find_iter(&text) {
                let (s, e) = (m.start(), m.end());
                if ctx_ok(&text, s, e, pre, post, d.kind) && d.ok.is_none_or(|ok| ok(m.as_str())) {
                    out.push_str(&text[pos..s]);
                    out.push_str(&f(d.kind, m.as_str()));
                    pos = e;
                }
            }
            if pos > 0 {
                out.push_str(&text[pos..]);
                text = out;
            }
        }
    }
    text
}

/// Fundstellen `(kategorie, start, ende)` im Originaltext, sortiert und ohne Überschneidung.
pub fn spans(text: &str, kinds: &[&str]) -> Vec<(&'static str, usize, usize)> {
    let mut text = text.to_string();
    let mut found = Vec::new();
    for d in DETECTORS.iter().filter(|d| kinds.contains(&d.kind)) {
        for (r, pre, post) in &d.res {
            let hits: Vec<(usize, usize)> = r
                .find_iter(&text)
                .filter(|m| ctx_ok(&text, m.start(), m.end(), pre, post, d.kind) && d.ok.is_none_or(|ok| ok(m.as_str())))
                .map(|m| (m.start(), m.end()))
                .collect();
            for (s, e) in hits {
                // gleich lang überschreiben: Positionen bleiben gültig, spätere Muster finden die Stelle nicht noch einmal
                text.replace_range(s..e, &"\u{1}".repeat(e - s));
                found.push((d.kind, s, e));
            }
        }
    }
    found.sort_unstable_by_key(|x| x.1);
    found
}

/// Nur-Lesen-Variante für die Block-Prüfung ohne Maskierung (gleiche Detektoren).
pub fn scan_found(text: &str, kinds: &[&str]) -> BTreeMap<String, usize> {
    scan(text, kinds).1
}
