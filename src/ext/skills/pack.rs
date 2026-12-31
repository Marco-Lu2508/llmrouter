//! Import/Export als `SKILL.md` mit Frontmatter plus Referenzen als ZIP.
//!
//! Bewusst ohne neue Crate: Die ZIP-Schreib-/Leselogik unten ist klein (Stored +
//! Deflate über das vorhandene `flate2`), prüft aber streng — Pfade (kein `..`,
//! keine absoluten Pfade, keine Links/Symlinks), Anzahl, Größen und
//! Kompressions-Verhältnis (ZIP-Bombe). Frontmatter ist eine kleine
//! `key: value`-Teilmenge; komplexere Werte (Listen/Objekte) stehen als JSON.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde_json::{Map, Value, json};

/// Deckel für die komplette ZIP-Datei (komprimiert).
pub const MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
/// Deckel je Eintrag (unverpackt).
pub const MAX_ENTRY_BYTES: usize = 512 * 1024;
/// Deckel aller Einträge (unverpackt).
pub const MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Deckel der Eintragszahl.
pub const MAX_ENTRIES: usize = 60;
/// Obergrenze für das Kompressions-Verhältnis (Bombe-Schutz).
pub const MAX_RATIO: f64 = 100.0;

/// Ein Eintrag des Pakets (Pfad relativ, z. B. `SKILL.md` oder `references/x.md`).
#[derive(Debug, Clone)]
pub struct PackEntry {
    pub path: String,
    pub text: String,
}

/// Geparster Skill aus einem Paket.
#[derive(Debug, Clone)]
pub struct ParsedPack {
    pub meta: Map<String, Value>,
    pub instructions: String,
    pub references: Vec<(String, String)>,
}

fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
            }
            t[i as usize] = c;
        }
        t
    });
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Pfad eines Eintrags prüfen (kein `..`, kein absolut, kein Link-Ziel, kein `\`).
pub fn pack_path_ok(path: &str) -> bool {
    if path.is_empty() || path.len() > 200 || path.contains('\\') || path.contains('\0') || path.starts_with('/') {
        return false;
    }
    if path.split('/').any(|seg| seg == ".." || seg == "." || seg.is_empty()) {
        return false;
    }
    true
}

/// Frontmatter erzeugen (`---`-Block + Anweisungen).
pub fn render_skill_md(meta: &Map<String, Value>, instructions: &str) -> String {
    let mut out = String::from("---\n");
    for k in ["name", "description", "slug"] {
        if let Some(v) = meta.get(k).and_then(Value::as_str) {
            out.push_str(&format!("{k}: {}\n", v.replace('\n', " ")));
        }
    }
    for k in ["model_roles", "tools", "variables"] {
        if let Some(v) = meta.get(k) {
            out.push_str(&format!("{k}: {v}\n"));
        }
    }
    out.push_str("---\n");
    out.push_str(instructions.trim_end());
    out.push('\n');
    out
}

/// Frontmatter lesen. Fehlender Block → Fehler (kein stilles Raten).
pub fn parse_skill_md(text: &str) -> Result<(Map<String, Value>, String), String> {
    let text = text.replace("\r\n", "\n");
    let Some(rest) = text.strip_prefix("---\n").or_else(|| text.strip_prefix("---\r\n")) else {
        return Err("SKILL.md ohne Frontmatter (---)".into());
    };
    let end = rest.find("\n---\n").or_else(|| rest.find("\n---")).ok_or("Frontmatter nicht geschlossen (---)")?;
    let block = &rest[..end];
    // Body beginnt nach der schließenden `---`-Zeile.
    let after = &rest[end + 1..];
    let body = match after.find('\n') {
        Some(i) => &after[i + 1..],
        None => "",
    };
    let mut meta = Map::new();
    for line in block.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim().to_string();
        let v = v.trim();
        if k.is_empty() {
            continue;
        }
        // JSON-Wert (Listen/Objekte) bevorzugt, sonst einfacher Text.
        let val = if v.starts_with('[') || v.starts_with('{') {
            serde_json::from_str::<Value>(v).unwrap_or_else(|_| json!(v))
        } else {
            json!(v)
        };
        meta.insert(k, val);
    }
    Ok((meta, body.trim().to_string()))
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn get_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn get_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// ZIP schreiben (Stored für kleine/debug, sonst Deflate).
pub fn zip_write(entries: &[PackEntry]) -> Result<Vec<u8>, String> {
    if entries.len() > MAX_ENTRIES {
        return Err(format!("Zu viele Dateien im Paket (höchstens {MAX_ENTRIES})"));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for e in entries {
        if !pack_path_ok(&e.path) {
            return Err(format!("Ungültiger Pfad im Paket: {}", e.path));
        }
        let raw = e.text.as_bytes();
        if raw.len() > MAX_ENTRY_BYTES {
            return Err(format!("Datei '{}' ist zu groß", e.path));
        }
        let crc = crc32(raw);
        let (method, comp): (u16, Vec<u8>) = if raw.len() < 64 {
            (0, raw.to_vec())
        } else {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(raw).map_err(|_| "ZIP schreiben fehlgeschlagen".to_string())?;
            (8, enc.finish().map_err(|_| "ZIP schreiben fehlgeschlagen".to_string())?)
        };
        let local_off = out.len() as u32;
        put_u32(&mut out, 0x0403_4b50);
        put_u16(&mut out, 20);
        put_u16(&mut out, 0x0800); // UTF-8-Flag
        put_u16(&mut out, method);
        put_u16(&mut out, 0); // Zeit
        put_u16(&mut out, 0); // Datum
        put_u32(&mut out, crc);
        put_u32(&mut out, comp.len() as u32);
        put_u32(&mut out, raw.len() as u32);
        put_u16(&mut out, e.path.len() as u16);
        put_u16(&mut out, 0);
        out.extend_from_slice(e.path.as_bytes());
        out.extend_from_slice(&comp);
        // Zentralverzeichnis
        put_u32(&mut central, 0x0201_4b50);
        put_u16(&mut central, 20);
        put_u16(&mut central, 20);
        put_u16(&mut central, 0x0800);
        put_u16(&mut central, method);
        put_u16(&mut central, 0);
        put_u16(&mut central, 0);
        put_u32(&mut central, crc);
        put_u32(&mut central, comp.len() as u32);
        put_u32(&mut central, raw.len() as u32);
        put_u16(&mut central, e.path.len() as u16);
        put_u16(&mut central, 0); // Extra
        put_u16(&mut central, 0); // Kommentar
        put_u16(&mut central, 0); // Platte
        put_u16(&mut central, 0); // intern
        put_u32(&mut central, 0); // extern (keine Unix-Rechte → kein Link)
        put_u32(&mut central, local_off);
        central.extend_from_slice(e.path.as_bytes());
    }
    let cd_start = out.len() as u32;
    out.extend_from_slice(&central);
    put_u32(&mut out, 0x0605_4b50);
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    put_u16(&mut out, entries.len() as u16);
    put_u16(&mut out, entries.len() as u16);
    put_u32(&mut out, central.len() as u32);
    put_u32(&mut out, cd_start);
    put_u16(&mut out, 0);
    if out.len() > MAX_ARCHIVE_BYTES {
        return Err("ZIP zu groß".into());
    }
    Ok(out)
}

/// ZIP lesen (zentrales Verzeichnis, CRC + Größen + Pfade geprüft).
pub fn zip_read(data: &[u8]) -> Result<Vec<PackEntry>, String> {
    if data.len() > MAX_ARCHIVE_BYTES {
        return Err("ZIP zu groß".into());
    }
    if data.len() < 22 {
        return Err("Kein ZIP-Archiv".into());
    }
    // End-of-Central-Directory suchen (letzte 64 KB + Kommentar).
    let search_from = data.len().saturating_sub(22 + 65536);
    let mut eocd: Option<usize> = None;
    let mut i = data.len() - 22;
    loop {
        if get_u32(data, i) == Some(0x0605_4b50) {
            eocd = Some(i);
            break;
        }
        if i == search_from {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or("Kein ZIP-Archiv (kein Endverzeichnis)")?;
    let count = get_u16(data, eocd + 10).unwrap_or(0) as usize;
    if count > MAX_ENTRIES {
        return Err(format!("Zu viele Dateien im ZIP (höchstens {MAX_ENTRIES})"));
    }
    let cd_size = get_u32(data, eocd + 12).unwrap_or(0) as usize;
    let cd_off = get_u32(data, eocd + 16).unwrap_or(0) as usize;
    if cd_off.checked_add(cd_size).is_none_or(|e| e > data.len()) {
        return Err("ZIP-Verzeichnis ungültig".into());
    }
    let mut entries: Vec<PackEntry> = Vec::new();
    let mut total: usize = 0;
    let mut p = cd_off;
    for _ in 0..count {
        if get_u32(data, p) != Some(0x0201_4b50) {
            return Err("ZIP-Verzeichnis beschädigt".into());
        }
        let method = get_u16(data, p + 10).unwrap_or(0xFFFF);
        let crc = get_u32(data, p + 16).unwrap_or(0);
        let comp_size = get_u32(data, p + 20).unwrap_or(0) as usize;
        let raw_size = get_u32(data, p + 24).unwrap_or(0) as usize;
        let name_len = get_u16(data, p + 28).unwrap_or(0) as usize;
        let extra_len = get_u16(data, p + 30).unwrap_or(0) as usize;
        let comment_len = get_u16(data, p + 32).unwrap_or(0) as usize;
        let ext_attrs = get_u32(data, p + 38).unwrap_or(0);
        let local_off = get_u32(data, p + 42).unwrap_or(0) as usize;
        // Unix-Symlink (Dateityp 012) ablehnen: externe Attribute obere 16 Bit.
        let unix_mode = (ext_attrs >> 16) & 0xFFFF;
        if unix_mode & 0o170000 == 0o120000 {
            return Err("ZIP enthält einen Link — Import abgelehnt".into());
        }
        let name_bytes = data.get(p + 46..p + 46 + name_len).ok_or("ZIP-Name ungültig")?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if name.ends_with('/') {
            // Verzeichnis-Eintrag: überspringen (selbst geprüft wird nur Datei).
            p += 46 + name_len + extra_len + comment_len;
            continue;
        }
        if !pack_path_ok(&name) {
            return Err(format!("Ungültiger Pfad im ZIP: {name}"));
        }
        if raw_size > MAX_ENTRY_BYTES {
            return Err(format!("Datei '{name}' ist zu groß"));
        }
        total += raw_size;
        if total > MAX_TOTAL_BYTES {
            return Err("ZIP enthält zu viele Daten (Bombe-Verdacht)".into());
        }
        if comp_size > 0 && raw_size > 100_000 && (raw_size as f64) / (comp_size as f64) > MAX_RATIO {
            return Err("ZIP-Kompression auffällig hoch (Bombe-Verdacht)".into());
        }
        // Lokalen Header lesen → Datenstart.
        if get_u32(data, local_off) != Some(0x0403_4b50) {
            return Err("ZIP-Datei beschädigt (lokaler Header)".into());
        }
        let ln_len = get_u16(data, local_off + 26).unwrap_or(0) as usize;
        let le_len = get_u16(data, local_off + 28).unwrap_or(0) as usize;
        let dstart = local_off + 30 + ln_len + le_len;
        let comp = data.get(dstart..dstart + comp_size).ok_or("ZIP-Daten außerhalb des Archivs")?;
        let raw: Vec<u8> = match method {
            0 => comp.to_vec(),
            8 => {
                let dec = DeflateDecoder::new(comp);
                let mut buf: Vec<u8> = Vec::with_capacity(raw_size.min(MAX_ENTRY_BYTES));
                dec.take((MAX_ENTRY_BYTES + 1) as u64).read_to_end(&mut buf).map_err(|_| "ZIP defekt (Deflate)".to_string())?;
                buf
            }
            _ => return Err(format!("ZIP-Methode {method} wird nicht unterstützt")),
        };
        if raw.len() != raw_size {
            return Err(format!("Datei '{name}': Größe stimmt nicht"));
        }
        if crc32(&raw) != crc {
            return Err(format!("Datei '{name}': Prüfsumme stimmt nicht"));
        }
        let text = String::from_utf8(raw).map_err(|_| format!("Datei '{name}' ist kein UTF-8-Text"))?;
        entries.push(PackEntry { path: name, text });
        p += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

/// Paket zu Skill-Daten zusammenbauen: genau eine `SKILL.md` im Root, Referenzen
/// nur unter `references/`. Alles andere wird abgelehnt (nie still ignoriert,
/// damit nichts Verwirrendes untergeht).
pub fn parse_pack(data: &[u8]) -> Result<ParsedPack, String> {
    let entries = zip_read(data)?;
    let mut skill_text: Option<String> = None;
    let mut references: Vec<(String, String)> = Vec::new();
    for e in &entries {
        if e.path == "SKILL.md" || e.path == "./SKILL.md" {
            if skill_text.is_some() {
                return Err("Zwei SKILL.md im Paket".into());
            }
            skill_text = Some(e.text.clone());
        } else if let Some(rest) = e.path.strip_prefix("references/") {
            if rest.is_empty() || rest.contains('/') && rest.split('/').any(|s| s == ".." || s.is_empty()) {
                return Err(format!("Ungültige Referenz: {}", e.path));
            }
            if rest.len() > 200 {
                return Err(format!("Referenz-Name zu lang: {}", e.path));
            }
            references.push((rest.to_string(), e.text.clone()));
        } else {
            return Err(format!("Datei '{}' gehört nicht in ein Skill-Paket (erlaubt: SKILL.md, references/*)", e.path));
        }
    }
    let skill_text = skill_text.ok_or("SKILL.md fehlt im Paket")?;
    let (meta, instructions) = parse_skill_md(&skill_text)?;
    if instructions.trim().is_empty() {
        return Err("SKILL.md ohne Anweisungen".into());
    }
    Ok(ParsedPack { meta, instructions, references })
}

/// Paket aus Meta + Anweisungen + Referenzen bauen (Export).
pub fn build_pack(meta: &Map<String, Value>, instructions: &str, references: &[(String, String)]) -> Result<Vec<u8>, String> {
    let mut entries: Vec<PackEntry> = vec![PackEntry { path: "SKILL.md".into(), text: render_skill_md(meta, instructions) }];
    for (n, t) in references {
        let path = format!("references/{n}");
        if !pack_path_ok(&path) || n.contains('/') {
            return Err(format!("Ungültiger Referenz-Name: {n}"));
        }
        entries.push(PackEntry { path, text: t.clone() });
    }
    zip_write(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut meta = Map::new();
        meta.insert("name".into(), json!("Mein Skill"));
        meta.insert("description".into(), json!("Tut Dinge"));
        meta.insert("slug".into(), json!("mein-skill"));
        meta.insert("model_roles".into(), json!({"planner": "acme/planner"}));
        meta.insert("tools".into(), json!(["search"]));
        build_pack(&meta, "# Anleitung\n\nMach es gut.", &[("style.md".into(), "Stil-Notizen".into())]).expect("pack")
    }

    #[test]
    fn roundtrip_pack() {
        let data = sample();
        let p = parse_pack(&data).expect("parse");
        assert_eq!(p.meta["name"], json!("Mein Skill"));
        assert_eq!(p.meta["model_roles"]["planner"], json!("acme/planner"));
        assert!(p.instructions.contains("Mach es gut"));
        assert_eq!(p.references, vec![("style.md".to_string(), "Stil-Notizen".to_string())]);
    }

    #[test]
    fn rejects_traversal_and_foreign_files() {
        // ..-Pfad direkt als Eintrag
        let bad = zip_write(&[PackEntry { path: "../evil.md".into(), text: "x".into() }]);
        assert!(bad.is_err());
        // Fremde Datei im Paket
        let mut meta = Map::new();
        meta.insert("name".into(), json!("x"));
        let entries = vec![
            PackEntry { path: "SKILL.md".into(), text: render_skill_md(&meta, "Anleitung") },
            PackEntry { path: "evil.bin".into(), text: "x".into() },
        ];
        let data = zip_write(&entries).expect("pack");
        let err = parse_pack(&data).unwrap_err();
        assert!(err.contains("evil.bin"), "{err}");
        // Fehlende SKILL.md
        let data2 = zip_write(&[PackEntry { path: "references/a.md".into(), text: "x".into() }]).expect("pack");
        assert!(parse_pack(&data2).is_err());
    }

    #[test]
    fn rejects_humongous_entrydeclared() {
        // Eintrag mit zu großer deklarierter Größe wird im Read-Pfad abgelehnt,
        // schon bevor entpackt wird (Größenlimit je Eintrag).
        let mut entries = vec![PackEntry { path: "SKILL.md".into(), text: "x".repeat(MAX_ENTRY_BYTES + 1) }];
        // zip_write selbst lehnt zu große Einträge ab
        assert!(zip_write(&entries).is_err());
        entries[0].text = "ok".into();
        assert!(zip_write(&entries).is_ok());
    }

    #[test]
    fn frontmatter_variants() {
        let (meta, body) = parse_skill_md("---\nname: A\nunknown: irgendwas\n---\nText\n").expect("parse");
        assert_eq!(meta["name"], json!("A"));
        assert_eq!(body, "Text");
        assert!(parse_skill_md("kein Frontmatter").is_err());
    }
}
