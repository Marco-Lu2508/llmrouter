//! Anhänge: Bild, PDF, Text/Code, Video und Audio hochladen; Typ am Inhalt erkennen.
//! PDF-Text über `lopdf` (echte Bibliothek, mit Zeitgrenze und höchstens 200 Seiten);
//! für Modelle mit Datei-Eingabe wird die Datei als `file`-Teil gesendet, sonst als Text.
use std::panic::AssertUnwindSafe;
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};

use super::auth::new_id;

/// Höchste Dateigröße je Anhang (Bytes).
pub const MAX_BYTES: usize = 10 * 1024 * 1024;
/// Höchste Zahl Anhänge je Nutzer.
pub const MAX_PER_USER: i64 = 200;
/// Obergrenze für extrahierten Text (Zeichen).
pub const MAX_TEXT: usize = 100_000;
/// Höchste Seitenzahl bei der PDF-Textgewinnung.
pub const MAX_PDF_PAGES: u16 = 200;
/// Zeitgrenze für die PDF-Textgewinnung.
pub const PDF_TIMEOUT_S: u64 = 5;

/// Inhaltstyp am Anfang der Datei erkennen (nie am Dateinamen).
pub fn sniff(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        return "image/jpeg";
    }
    if bytes.starts_with(b"GIF8") {
        return "image/gif";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return match &bytes[8..12] {
            b"M4A " | b"M4B " => "audio/mp4",
            b"avif" => "image/avif",
            b"heic" | b"heix" | b"mif1" => "application/octet-stream",
            b"qt  " => "video/quicktime",
            _ => "video/mp4",
        };
    }
    if bytes.starts_with(b"\x1a\x45\xdf\xa3") {
        return "video/webm";
    }
    if bytes.starts_with(b"glTF") {
        return "model/gltf-binary";
    }
    if bytes.starts_with(b"ID3") || (bytes.len() > 1 && bytes[0] == 0xFF && bytes[1] & 0xE0 == 0xE0) {
        return "audio/mpeg";
    }
    if bytes.starts_with(b"OggS") {
        return "audio/ogg";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
        return "audio/wav";
    }
    if looks_like_text(bytes) {
        return "text/plain";
    }
    "application/octet-stream"
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    // Am Ende der Probe darf ein Zeichen abgeschnitten sein (`error_len` = None), mittendrin nicht.
    if std::str::from_utf8(sample).is_err_and(|e| e.error_len().is_some() || bytes.len() <= 4096) {
        return false;
    }
    let bad = sample.iter().filter(|b| (**b) < 9 || ((**b) > 13 && (**b) < 32)).count();
    bad * 10 < sample.len()
}

/// PDF-Text mit `lopdf` gewinnen: Paneik-sicher, mit Zeitgrenze und Seitenlimit.
/// Gibt None zurück, wenn kein Text gefunden wird (Aufrufer meldet das ehrlich).
pub fn pdf_text(bytes: &[u8]) -> Option<String> {
    let owned = bytes.to_vec();
    let handle = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let doc = lopdf::Document::load_mem(&owned).ok()?;
            let mut out = String::new();
            for page_no in doc.get_pages().keys().copied().take(MAX_PDF_PAGES as usize) {
                let Ok(content) = doc.extract_text(&[page_no]) else { continue };
                out.push_str(&content);
                out.push('\n');
                if out.chars().count() > MAX_TEXT {
                    break;
                }
            }
            Some(out)
        }));
        match result {
            Ok(Some(s)) => Some(s),
            _ => None,
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(PDF_TIMEOUT_S);
    loop {
        if handle.is_finished() {
            if let Ok(Some(s)) = handle.join() {
                let trimmed = s.split_whitespace().collect::<Vec<_>>().join(" ");
                // Schriften ohne Zeichentabelle ergeben nur Platzhalter, das ist kein Text.
                if trimmed.chars().any(char::is_alphanumeric) && !trimmed.contains("Identity-H Unimplemented") {
                    return Some(trimmed.chars().take(MAX_TEXT).collect());
                }
            }
            return None;
        }
        if std::time::Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Text aus einer Datei gewinnen (PDF/Text/Code), sonst None.
pub fn extract_text(ct: &str, bytes: &[u8]) -> Option<String> {
    if ct == "application/pdf" {
        return pdf_text(bytes);
    }
    if ct == "text/plain" {
        let s = String::from_utf8_lossy(bytes).to_string();
        return Some(s.chars().take(MAX_TEXT).collect());
    }
    None
}

/// Anhang-Zeile (nur eigene).
pub fn own_attachment(uid: i64, id: &str) -> Option<Row> {
    db::q1("SELECT * FROM studio_attachments WHERE id=? AND user_id=?", &[&id, &uid])
}

/// Anzeige-Form eines Anhangs (Vertrag: `{id,ref,kind,mime,name,bytes,has_text,url}`).
pub fn attachment_json(r: &Row) -> Value {
    let id = r.str("id").to_string();
    json!({
        "id": id, "ref": id, "kind": r.str("kind"), "mime": r.str("mime"),
        "name": r.str("name"), "bytes": r.f64("bytes"),
        "has_text": r.opt_str("text_out").is_some_and(|s| !s.trim().is_empty()),
        "url": format!("/api/studio/attachments/{id}/content"),
        "created_at": r.f64("created_at"),
    })
}

/// Art aus dem Inhaltstyp (Vertragskinds: image|pdf|text|video|audio).
pub fn kind_of_mime(ct: &str) -> Option<&'static str> {
    if ct.starts_with("image/") {
        Some("image")
    } else if ct == "application/pdf" {
        Some("pdf")
    } else if ct.starts_with("video/") {
        Some("video")
    } else if ct.starts_with("audio/") {
        Some("audio")
    } else if ct == "text/plain" {
        Some("text")
    } else {
        None
    }
}

/// Anhang speichern. Der Inhalt liegt verschlüsselt in der DB; extrahierter
/// Text wird zusätzlich (für Modelle ohne Datei-Eingabe) mitgespeichert.
pub fn store(uid: i64, name: &str, bytes: &[u8]) -> Result<Row, (u16, String)> {
    if bytes.is_empty() {
        return Err((400, "Datei ist leer".into()));
    }
    if bytes.len() > MAX_BYTES {
        return Err((413, format!("Datei zu groß (max. {} MB)", MAX_BYTES / 1_000_000)));
    }
    let n = db::q1("SELECT COUNT(*) n FROM studio_attachments WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
    if n >= MAX_PER_USER {
        // Älteste zuerst, aber nie, was in Besetzung oder Storyboard steckt.
        db::ex(
            "DELETE FROM studio_attachments WHERE id IN (SELECT a.id FROM studio_attachments a WHERE a.user_id=?1 \
             AND NOT EXISTS (SELECT 1 FROM studio_cast c WHERE c.user_id=?1 AND instr(c.refs, a.id)>0) \
             AND NOT EXISTS (SELECT 1 FROM studio_shots s WHERE s.start_ref=a.id OR s.end_ref=a.id) \
             ORDER BY a.created_at LIMIT ?2)",
            &[&uid, &(n - MAX_PER_USER + 1)],
        );
    }
    let ct = sniff(bytes);
    let Some(kind) = kind_of_mime(ct) else {
        return Err((400, "Dateityp wird nicht unterstützt (Bild, Video, Audio, PDF oder Text)".into()));
    };
    let text_out = extract_text(ct, bytes);
    let id = new_id("att_");
    let media_kind = if ct.starts_with("image/") { "image" } else { "" };
    let enc = crate::security::encrypt(&base64::engine::general_purpose::STANDARD.encode(bytes));
    db::ex(
        "INSERT INTO studio_attachments(id, user_id, kind, media_kind, name, content_enc, text_out, mime, bytes, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[&id, &uid, &kind, &media_kind, &super::auth::cut(name, 120), &enc, &text_out, &ct, &(bytes.len() as f64), &db::now()],
    );
    own_attachment(uid, &id).ok_or((500, "Anhang konnte nicht gespeichert werden".into()))
}

/// Inhalt eines Anhangs zurückgeben (Base64) – nur für den Besitzer.
pub fn content_b64(r: &Row) -> Option<String> {
    let enc = r.opt_str("content_enc")?;
    let plain = crate::security::decrypt(Some(enc));
    if plain.is_empty() {
        return None;
    }
    Some(plain)
}

/// Rohbytes eines Anhangs (für die Inhalt-Auslieferung).
pub fn content_bytes(r: &Row) -> Option<Vec<u8>> {
    let b64 = content_b64(r)?;
    base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).ok()
}

/// Anhang als Nachrichten-Teil für das Modell formen.
/// Bild: `image_url` mit echtem MIME. PDF: `file`-Teil mit `file_data` (Chat-API-Format),
/// wenn das Modell Dateien kann; sonst extrahierter Text. Audio ohne Text: ehrliche Notiz
/// mit Transkriptions-Hinweis (`has_text=false` beim Speichern). Unbekannte Binärdateien
/// werden nie als „Inhalt als Anlage dabei“ behauptet.
pub fn message_part_with_file(r: &Row, model_accepts_files: bool) -> Value {
    let kind = r.str("kind").to_string();
    let mime = r.str("mime").to_string();
    if kind == "image"
        && !mime.is_empty()
        && let Some(b64) = content_b64(r)
    {
        return json!({"type": "image_url", "image_url": {"url": format!("data:{mime};base64,{b64}")}});
    }
    if kind == "pdf" && model_accepts_files
        && let Some(b64) = content_b64(r)
    {
        return json!({
            "type": "file",
            "file": {"filename": r.str("name"), "file_data": format!("data:application/pdf;base64,{b64}")}
        });
    }
    if let Some(t) = r.opt_str("text_out").filter(|s| !s.trim().is_empty()) {
        return json!({"type": "text", "text": format!("[Datei: {}]\n{}", r.str("name"), t)});
    }
    if kind == "pdf" {
        return json!({"type": "text", "text": format!("[PDF: {} – kein Text darin gefunden, vermutlich eingescannt]", r.str("name"))});
    }
    if kind == "audio" {
        return json!({"type": "text", "text": format!("[Audio: {} – der Inhalt liegt dir nicht als Text vor]", r.str("name"))});
    }
    json!({"type": "text", "text": format!("[Datei: {} ({}) – Inhalt nicht als Text verfügbar]", r.str("name"), if mime.is_empty() { "unbekannt" } else { mime.as_str() })})
}

