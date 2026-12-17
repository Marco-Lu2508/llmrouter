//! RFC 6238 TOTP (HMAC-SHA1, 6 Ziffern, 30-s-Schritt) + Base32-Codec + Backup-Codes.
//!
//! Regeln: ±1 Schritt Toleranz (Uhrdrift), Replay-Schutz über `last_step` (ein Schritt darf nur einmal
//! erfolgreich sein), Backup-Codes sind Zufallscodes, nur gesaltete SHA-256-Hashes werden gespeichert
//! und jeder Code ist einmalig (nach einem Erfolg wird er aus der Liste entfernt).
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// 30 Sekunden je Schritt (RFC 6238).
pub const STEP_SECS: i64 = 30;

/// Base32 (RFC 4648, Alphabet A–Z2–7) ohne Padding.
pub fn base32_encode(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len() * 8 / 5 + 2);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Base32 dekodieren (tolerant gegen Kleinbuchstaben, Leerzeichen/Bindestrich-Gruppierung und Padding).
/// `None`, wenn ein Zeichen außerhalb des Alphabets steht.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(s.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.chars() {
        if c == '=' || c.is_whitespace() || c == '-' {
            continue;
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Zeitstempel (Unix-Sekunden) → Zeitschritt.
pub fn step_of(at_secs: i64) -> i64 {
    at_secs.div_euclid(STEP_SECS)
}

/// TOTP-Code für einen Schritt (RFC 4226 dynamische Trunkierung, 6 Ziffern).
pub fn code_for_step(secret: &[u8], step: i64) -> String {
    let counter = step.to_be_bytes();
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("HMAC-SHA1 akzeptiert jede Schlüssellänge");
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let off = (digest[19] & 0x0f) as usize;
    let bin = ((digest[off] as u32 & 0x7f) << 24) | ((digest[off + 1] as u32) << 16) | ((digest[off + 2] as u32) << 8) | digest[off + 3] as u32;
    format!("{:06}", bin % 1_000_000)
}

/// TOTP-Code zur Zeit `at_secs`.
pub fn code_at(secret: &[u8], at_secs: i64) -> String {
    code_for_step(secret, step_of(at_secs))
}

/// Code gegen `step-1`, `step`, `step+1` prüfen (Toleranz ±1 Schritt). Liefert den übereinstimmenden
/// Schritt (für den Replay-Schutz gegen `last_step`), sonst `None`.
pub fn verify_step(secret: &[u8], code: &str, at_secs: i64) -> Option<i64> {
    let want = code.trim();
    if want.len() != 6 || !want.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = step_of(at_secs);
    [step - 1, step, step + 1].into_iter().find(|&s| crate::security::compare_digest(code_for_step(secret, s).as_bytes(), want.as_bytes()))
}

/// Gesamtprüfung inkl. Replay-Schutz: gefundener Schritt muss strikt größer als `last_step` sein.
pub fn verify(secret: &[u8], code: &str, at_secs: i64, last_step: i64) -> bool {
    verify_step(secret, code, at_secs).is_some_and(|s| s > last_step)
}

/// Neuer Zufalls-Secret (160 Bit wie RFC 4226/6238-Tests).
pub fn new_secret() -> Vec<u8> {
    let mut b = [0u8; 20];
    rand::fill(&mut b[..]);
    b.to_vec()
}

/// Zufälliger Backup-Code (Lesbarkeit: Gruppen zu 4 Zeichen, Alphabet ohne verwechselbare Zeichen).
pub fn new_backup_code() -> String {
    const A: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut b = [0u8; 12];
    rand::fill(&mut b[..]);
    let raw: String = b.iter().map(|x| A[*x as usize % A.len()] as char).collect();
    format!("{}-{}-{}", &raw[0..4], &raw[4..8], &raw[8..12])
}

/// Backup-Codes werden gesalzt gehasht gespeichert (`salt$hex`, SHA-256 über `salt:code`).
/// Normalisierung: Großbuchstaben, ohne Bindestrich/Leerzeichen.
pub fn normalize_backup(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace() && *c != '-').flat_map(|c| c.to_uppercase()).collect()
}

fn hash_backup(code_norm: &str, salt: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(b":");
    h.update(code_norm.as_bytes());
    format!("{}${}", hex::encode(salt), hex::encode(h.finalize()))
}

/// Hash für einen neuen Backup-Code erzeugen (Zufallssalz).
pub fn hash_backup_new(code: &str) -> String {
    let mut salt = [0u8; 16];
    rand::fill(&mut salt[..]);
    hash_backup(&normalize_backup(code), &salt)
}

/// Backup-Code gegen die gespeicherten Hashes (`salt$hex`-Liste) prüfen. Bei Treffer wird der
/// Eintrag entfernt (Einmalverbrauch) und die verkürzte Liste zurückgegeben.
pub fn consume_backup(code: &str, hashes: &[String]) -> Option<Vec<String>> {
    let norm = normalize_backup(code);
    for (i, stored) in hashes.iter().enumerate() {
        let Some((salt_hex, want)) = stored.split_once('$') else { continue };
        let Ok(salt) = hex::decode(salt_hex) else { continue };
        let calc = hash_backup(&norm, &salt);
        let got = calc.split('$').nth(1).unwrap_or("");
        if crate::security::compare_digest(got.as_bytes(), want.as_bytes()) {
            let mut rest = hashes.to_vec();
            rest.remove(i);
            return Some(rest);
        }
    }
    None
}
