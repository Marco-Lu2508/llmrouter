//! OpenAI-Chat → Kiro `conversationState` (Port von `_text`, `_sniff`, `_images`, `_tool_result`, `_spec`, `build_request`).
use base64::Engine;
use serde_json::{Value, json};

use super::models::{str_of, truthy};
use super::{IMG_FORMATS, MAX_IMAGES, MAX_TOOL_DESC};

/// Schema-Platzhalter für Tools ohne Parameter.
fn empty_schema() -> Value {
    json!({"type": "object", "properties": {}})
}

/// Textinhalt einer Nachricht: String, oder Summe aller `text`/`input_text`-Parts.
pub(crate) fn text_of(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter(|p| p.is_object() && matches!(p.get("type").and_then(|t| t.as_str()), Some("text" | "input_text")))
            .map(|p| p.get("text").filter(|t| truthy(t)).map(str_of).unwrap_or_default())
            .collect(),
        _ => String::new(),
    }
}

/// Bildtyp aus Magic-Bytes (PNG/JPEG/GIF/WEBP), sonst leer.
pub(crate) fn sniff(raw: &[u8]) -> &'static str {
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if raw.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if raw.starts_with(b"GIF87a") || raw.starts_with(b"GIF89a") {
        "image/gif"
    } else if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        "image/webp"
    } else {
        ""
    }
}

/// Ein Kiro-Bild: `{"format", "source": {"bytes": base64}}`.
pub type KiroImage = Value;

/// Bilder aus `content` → (Kiro-Bilder, Hinweistexte). Nur `data:…;base64,`-URLs; entfernte URLs werden nicht geladen
/// (SSRF ins VPN).
pub(crate) fn images_of(content: Option<&Value>) -> (Vec<KiroImage>, Vec<String>) {
    let mut imgs = Vec::new();
    let mut notes = Vec::new();
    let Some(Value::Array(parts)) = content else {
        return (imgs, notes);
    };
    for p in parts {
        let Some(obj) = p.as_object() else { continue };
        if !matches!(obj.get("type").and_then(|t| t.as_str()), Some("image_url" | "input_image")) {
            continue;
        }
        let url = match obj.get("image_url") {
            Some(Value::Object(o)) => o.get("url").map(str_of).unwrap_or_default(),
            Some(v) => str_of(v),
            None => String::new(),
        };
        if let Some(rest) = url.strip_prefix("data:").filter(|_| url.contains(";base64,")) {
            let (head, data) = rest.split_once(',').unwrap_or((rest, ""));
            let Some(raw) = b64decode_py(data) else {
                continue;
            };
            let sniffed = sniff(&raw);
            let mime = if sniffed.is_empty() {
                head.split(';').next().unwrap_or("").to_lowercase()
            } else {
                sniffed.to_string()
            };
            if let Some((_, fmt)) = IMG_FORMATS.iter().find(|(m, _)| *m == mime) {
                imgs.push(json!({"format": fmt, "source": {"bytes": base64::engine::general_purpose::STANDARD.encode(&raw)}}));
            }
        } else if !url.is_empty() {
            let short: String = url.chars().take(200).collect();
            notes.push(format!("[Bild-URL nicht übertragen: {short}]"));
        }
    }
    (imgs, notes)
}

/// Python `base64.b64decode(data, validate=False)` (3.14, nicht strikt): Zeichen außerhalb des Alphabets und `=`
/// mitten im Text werden übersprungen; am Ende muss das Padding die letzte Vierergruppe vervollständigen
/// (sonst `binascii.Error` → None).
pub(crate) fn b64decode_py(data: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut quad, mut pads, mut acc) = (0u8, 0u8, 0u32);
    for &c in data.as_bytes() {
        let v = match c {
            b'=' => {
                pads = pads.saturating_add(1);
                continue;
            }
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        pads = 0;
        acc = (acc << 6) | v;
        quad += 1;
        match quad {
            2 => out.push((acc >> 4) as u8),
            3 => out.push((acc >> 2) as u8),
            4 => {
                out.push(acc as u8);
                quad = 0;
            }
            _ => {}
        }
        acc &= 0x3f;
    }
    if quad == 0 || (quad >= 2 && quad + pads >= 4) { Some(out) } else { None }
}

/// Tool-Message → `toolResults`-Eintrag.
pub(crate) fn tool_result(m: &Value) -> Value {
    let text = text_of(m.get("content"));
    json!({
        "toolUseId": m.get("tool_call_id").map(str_of).unwrap_or_default(),
        "status": if truthy(m.get("is_error").unwrap_or(&Value::Null)) { "error" } else { "success" },
        "content": [{"text": if text.is_empty() { "(no output)".to_string() } else { text }}],
    })
}

/// Tool-Spezifikation; Name/Beschreibung auf `MAX_TOOL_DESC` Zeichen gekürzt.
pub(crate) fn spec(name: &str, desc: Option<&str>, params: Option<&Value>) -> Value {
    let desc: String = desc.unwrap_or(name).chars().take(MAX_TOOL_DESC).collect();
    let schema = match params {
        Some(p) if p.is_object() && p.as_object().is_some_and(|o| !o.is_empty()) => p.clone(),
        _ => empty_schema(),
    };
    json!({"toolSpecification": {"name": name, "description": desc, "inputSchema": {"json": schema}}})
}

/// Interne Turn-Darstellung (Python-Dicts `{"role", "text", "images", "results"|"uses"}`).
#[derive(Clone)]
pub(crate) struct Turn {
    pub role: &'static str,
    pub text: String,
    pub images: Vec<KiroImage>,
    pub results: Vec<Value>,
    pub uses: Vec<Value>,
}

impl Turn {
    pub(crate) fn user(text: &str) -> Turn {
        Turn { role: "user", text: text.to_string(), images: vec![], results: vec![], uses: vec![] }
    }
}

/// Assistant-Message → Turn mit `uses` (Tool-Calls, Argumente als JSON-Objekt; kaputt → `{}`).
pub(crate) fn assistant_turn(m: &Value) -> Turn {
    let mut uses = Vec::new();
    for c in m.get("tool_calls").and_then(|v| v.as_array()).into_iter().flatten() {
        let fn_ = c.get("function").cloned().unwrap_or(Value::Null);
        let raw = fn_.get("arguments").filter(|v| truthy(v)).map(str_of).unwrap_or_else(|| "{}".into());
        let args: Value = serde_json::from_str(&raw).unwrap_or(json!({}));
        let input = if args.is_object() { args } else { json!({"value": args}) };
        let id = c.get("id").filter(|v| truthy(v)).map(str_of).unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
        uses.push(json!({
            "name": fn_.get("name").filter(|v| truthy(v)).map(str_of).unwrap_or_default(),
            "toolUseId": id,
            "input": input,
        }));
    }
    Turn {
        role: "assistant",
        text: text_of(m.get("content")),
        images: vec![],
        results: vec![],
        uses,
    }
}

/// Gleiche Rolle hintereinander zusammenführen (Python-Logik in `build_request`).
pub(crate) fn merge_into(prev: &mut Turn, t: Turn) {
    prev.text = [prev.text.as_str(), t.text.as_str()].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join("\n\n");
    if t.role == "user" {
        prev.images.extend(t.images);
        prev.results.extend(t.results);
    } else {
        prev.uses.extend(t.uses);
    }
}

/// Bilder budgetieren: neueste zuerst, max `MAX_IMAGES` insgesamt.
pub(crate) fn cap_images(turns: &mut [Turn]) {
    let mut budget = MAX_IMAGES as i64;
    for t in turns.iter_mut().rev() {
        if t.role == "user" && !t.images.is_empty() {
            let keep = budget.max(0) as usize;
            let n = t.images.len();
            t.images = if keep == 0 { vec![] } else { t.images.split_off(n.saturating_sub(keep)) };
            budget -= t.images.len() as i64;
        }
    }
}

