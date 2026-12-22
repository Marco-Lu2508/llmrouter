//! Marken-Logos, Icons und Modalitäts-Chips als HTML – aus app/ui.py (alogo_html, icon, _mod_chip).
use super::fmt::{escape, round_half_even};
use super::icons::{ICONS, LOGO};
use crate::logos;

pub fn icon(name: &str, cls: &str) -> String {
    let path = ICONS.iter().find(|(k, _)| *k == name).map(|(_, v)| *v).unwrap_or("");
    // Klassen nur aus ungefährlichen Zeichen (Attribut-sicher, R3-2)
    let cls: String = cls.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ')).collect();
    format!("<svg class=\"i {cls}\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">{path}</svg>")
}

/// Autoren-Logo: echtes Marken-Logo (OpenRouter/LobeHub) oder Buchstaben-Avatar.
pub fn alogo_html(author: Option<&str>, size: i64, round: bool) -> String {
    let author = author.filter(|a| !a.is_empty());
    let f = logos::logo_file(author, true);
    let cls = format!("alogo{}", if round { " round" } else { "" });
    if let Some(f) = f {
        // echtes Marken-Logo; OpenRouter-Icons wie dort randlos (ohne Kachel), sonst LobeHub-SVG auf Kachel.
        let orl = f.starts_with("or/") || f.starts_with("orx/");
        let pad = if orl { 0 } else { 2.max(round_half_even(size as f64 * 0.14)) };
        let extra = if orl { " orimg" } else if f.ends_with(".png") { " png" } else { "" };
        let mono = if logos::is_mono(Some(&f)) { " mono" } else { "" };
        return format!(
            "<span class=\"{cls} img{mono}{extra}\" style=\"width:{size}px;height:{size}px;padding:{pad}px\" \
             aria-hidden=\"true\"><img src=\"/static/logos/{f}\" alt=\"\" width=\"{w}\" height=\"{w}\" \
             loading=\"lazy\" decoding=\"async\"></span>",
            w = size - 2 * pad
        );
    }
    let a = author.unwrap_or("?").to_lowercase();
    let first: String = author.unwrap_or("?").chars().take(1).collect::<String>().to_uppercase();
    let (bg, fg, g) = match LOGO.iter().find(|(k, ..)| *k == a) {
        Some((_, bg, fg, g)) => (bg.to_string(), fg.to_string(), g.to_string()),
        None => {
            let h = a.chars().map(|c| c as u32 as u64).sum::<u64>() % 360;
            (format!("hsl({h} 55% 46%)"), "#fff".to_string(), first)
        }
    };
    let k = if g.chars().count() > 1 { 0.42 } else { 0.55 };
    let fs = 9.max((size as f64 * k) as i64);
    let border = if bg == "#fff" { "box-shadow:inset 0 0 0 1px rgba(3,8,10,.12);" } else { "" };
    format!(
        "<span class=\"alogo{}\" style=\"width:{size}px;height:{size}px;background:{bg};color:{fg};\
         font-size:{fs}px;{border}\" aria-hidden=\"true\">{}</span>",
        if round { " round" } else { "" },
        escape(&g)
    )
}

/// Modalitäts-Chip (Text, Bild, Datei, Audio, Video).
pub fn mod_chip(m: &str) -> String {
    let (cls, ic, label) = match m {
        "text" => ("txt", "text", "Text"),
        "image" => ("img", "image", "Bild"),
        "file" => ("file", "file", "Datei"),
        "audio" => ("aud", "audio", "Audio"),
        "video" => ("vid", "video", "Video"),
        other => ("txt", "text", other),
    };
    format!("<span class=\"mod {cls}\" title=\"{}\">{}</span>", escape(&super::msgs::msg(label)), icon(ic, ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod_chip_escapes_unknown_label() {
        let h = mod_chip("\"><svg onload=alert(1)>");
        assert!(!h.contains("<svg onload"), "{h}");
        assert!(!h.contains("onload=alert(1)>\""), "{h}");
        assert!(h.contains("&#34;"), "{h}");
        assert!(mod_chip("image").contains("title=\"Bild\""));
    }

    #[test]
    fn icon_cls_is_allowlisted() {
        let h = icon("text", "\"><svg onload=alert(1)>");
        assert!(!h.contains("<svg onload"), "{h}");
        assert!(h.starts_with("<svg class=\"i \""));
        assert!(icon("text", "s14 big-2_x").contains("class=\"i s14 big-2_x\""));
        assert!(icon("text", "s14;evil").contains("class=\"i s14\""));
    }

    #[test]
    fn alogo_fallback_escapes_first_letter() {
        let h = alogo_html(Some("\"><svg onload=alert(1)>"), 20, false);
        assert!(!h.contains("<svg onload"), "{h}");
        assert!(h.contains("&quot;") || h.contains("&#34;"), "{h}");
    }
}
