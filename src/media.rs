//! Port von app/media.py – Anzeige-Logik für Medien-Preise (pricing, price_rows, headline, sku_label).
//! Medien-Sync (kind_of, *_pricing, sync): `media/sync.rs`.

pub mod sync;

use serde_json::Value;

use crate::db::{Row, RowExt};

pub const LABEL: &[(&str, &str)] = &[
    ("image", "Bild"), ("video", "Video"), ("speech", "Sprachausgabe"), ("transcription", "Transkription"),
    ("rerank", "Rerank"), ("embeddings", "Embeddings"), ("text", "Text"),
];

/// Tokens für ein 1-Megapixel-Bild (Python `IMG_TOKENS_1K`).
const IMG_TOKENS_1K: f64 = 4500.0;

const UNIT_DE: &[(&str, &str)] = &[
    ("image", "Bild"), ("megapixel", "Megapixel"), ("mtok", "1M Tokens"), ("second", "Sekunde"), ("request", "Request"),
];

const SKU_WORDS: &[(&str, &str)] = &[
    ("minimum_cents_per_generation", "Mindestpreis pro Video"), ("cents_per_image_input", "Eingabebild"),
    ("cents_per_megapixel_second_precise", "Megapixel-Sekunde (präzise)"), ("cents_per_megapixel_second_creative", "Megapixel-Sekunde (kreativ)"),
    ("cents_per_second_video_continuation", "Video-Fortsetzung"), ("cents_per_video_output_second", "Video"),
    ("cents_per_second_output", "Video"), ("text_to_video_duration_seconds", "Text→Video"),
    ("image_to_video_duration_seconds", "Bild→Video"), ("long_reference_duration_seconds", "Video mit Referenz, lang"),
    ("reference_duration_seconds", "Video mit Referenz"), ("long_duration_seconds", "Video, lang"),
    ("duration_seconds", "Video"), ("video_tokens", "Video-Tokens"), ("reference_input_images", "Referenzbild"),
    ("reference_images", "Referenzbild"),
];

const SKU_SPECIAL: &[(&str, &str)] = &[
    ("per_video_5s", "Video (je angefangene 5 s)"), ("video_tokens", "Video-Tokens"), ("duration_seconds", "Video (höchste Stufe)"),
];

/// Einheit → Anzeige-Text (unbekannt → unverändert).
fn unit_de(u: &str) -> String {
    UNIT_DE.iter().find(|(k, _)| *k == u).map(|(_, v)| crate::ui::msgs::msg(v).into_owned()).unwrap_or_else(|| u.to_string())
}

/// Zahl aus einem JSON-Feld; fehlend/null/keine Zahl → None.
fn fnum(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64)
}

/// media.pricing(route) → Medien-Preisinfo aus routes.media_pricing (JSON). Kein gültiges Objekt → None.
pub fn pricing(route: &Row) -> Option<Row> {
    let raw = route.opt_str("media_pricing").unwrap_or("null");
    match serde_json::from_str::<Value>(raw).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// media.sku_label: OpenRouter-Video-SKU → lesbares Label (duration_seconds_with_audio_720p → „Video mit Ton · 720p“).
pub fn sku_label(key: &str) -> String {
    let k = key.to_lowercase();
    if let Some((_, v)) = SKU_SPECIAL.iter().find(|(x, _)| *x == k) {
        return v.to_string();
    }
    let hit = SKU_WORDS.iter().find(|(p, _)| k.starts_with(p));
    let base = hit.map(|(_, l)| l.to_string());
    let rest = hit.map(|(p, _)| k[p.len()..].to_string()).unwrap_or_else(|| k.clone());
    let parts: Vec<&str> = rest.trim_matches('_').split('_').filter(|x| !x.is_empty()).collect();
    let mut extra: Vec<String> = Vec::new();
    let mut res: Option<String> = None;
    let mut i = 0;
    while i < parts.len() {
        let w = parts[i];
        if w == "with" && i + 1 < parts.len() {
            let nx = parts[i + 1];
            extra.push(match nx {
                "audio" => "mit Ton".to_string(),
                "video" => "mit Video-Eingabe".to_string(),
                o => format!("mit {o}"),
            });
            if nx == "video" && i + 2 < parts.len() && parts[i + 2] == "input" {
                i += 1;
            }
            i += 2;
            continue;
        }
        if w == "without" && i + 1 < parts.len() {
            let nx = parts[i + 1];
            extra.push(if nx == "audio" { "ohne Ton".to_string() } else { format!("ohne {nx}") });
            i += 2;
            continue;
        }
        // Auflösung wie „720p“ / „1080k“ (Ziffern + p|k)
        if let Some(last) = w.chars().last().filter(|c| *c == 'p' || *c == 'k') {
            let head = &w[..w.len() - last.len_utf8()];
            if !head.is_empty() && head.chars().all(|c| c.is_ascii_digit()) {
                res = Some(if last == 'k' { w.to_uppercase() } else { w.to_string() });
            }
        }
        i += 1;
    }
    let mut words = vec![base.unwrap_or_else(|| k.replace('_', " "))];
    words.extend(extra);
    let lab = words.join(" ");
    match res {
        Some(r) => format!("{lab} · {r}"),
        None => lab,
    }
}

// @@ teil2 @@

/// media.price_rows(mp) → [{label, price, unit}] für die Modellseite.
pub fn price_rows(mp: &Row) -> Vec<Row> {
    let kind = mp.get("kind").and_then(Value::as_str).unwrap_or("");
    let mut out: Vec<Row> = Vec::new();
    let row = |label: String, price: Option<f64>, unit: String| -> Row {
        let mut r = Row::new();
        r.insert("label".into(), Value::from(label));
        r.insert("price".into(), price.and_then(serde_json::Number::from_f64).map(Value::Number).unwrap_or(Value::Null));
        r.insert("unit".into(), Value::from(unit));
        r
    };
    let names = |k: &str| -> String {
        match k {
            "output_image" => "Ergebnisbild",
            "input_image" => "Eingabebild",
            "input_text" => "Text-Eingabe",
            "input_reference" => "Referenz",
            "input_font" => "Schrift-Referenz",
            other => other,
        }
        .to_string()
    };
    match kind {
        "image" => {
            for it in mp.get("items").and_then(Value::as_array).into_iter().flatten() {
                let billable = it.get("billable").and_then(Value::as_str).unwrap_or("");
                let mut label = names(billable);
                if let Some(v) = it.get("variant").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    label = format!("{label} · {v}");
                }
                let unit = unit_de(it.get("unit").and_then(Value::as_str).unwrap_or(""));
                out.push(row(label, fnum(it.get("price")), unit));
            }
        }
        "video" => {
            let mut skus: Vec<(&String, &Value)> = mp.get("skus").and_then(Value::as_object).into_iter().flatten().collect();
            skus.sort_by(|a, b| {
                fnum(a.1.get("price")).unwrap_or(0.0).partial_cmp(&fnum(b.1.get("price")).unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal)
            });
            for (key, v) in skus {
                let unit = unit_de(v.get("unit").and_then(Value::as_str).unwrap_or(""));
                out.push(row(sku_label(key), fnum(v.get("price")), unit));
            }
        }
        "speech" => {
            if let Some(pc) = fnum(mp.get("per_char")).filter(|x| *x != 0.0) {
                out.push(row("Text".into(), Some(pc * 1000.0), "1K Zeichen".into()));
            }
            if let Some(ps) = fnum(mp.get("per_second")).filter(|x| *x != 0.0) {
                out.push(row("Audio-Ausgabe".into(), Some(ps * 60.0), "Minute".into()));
            }
        }
        "transcription" => {
            if let Some(ps) = fnum(mp.get("per_second")).filter(|x| *x != 0.0) {
                out.push(row("Audio-Eingabe".into(), Some(ps * 60.0), "Minute".into()));
            }
            if let Some(po) = fnum(mp.get("per_mtok_out")).filter(|x| *x != 0.0) {
                out.push(row("Text-Ausgabe".into(), Some(po), "1M Tokens".into()));
            }
        }
        "rerank" | "embeddings" => match fnum(mp.get("per_mtok")).filter(|x| *x != 0.0) {
            Some(p) => out.push(row("Eingabe".into(), Some(p), "1M Tokens".into())),
            None => out.push(row("nach Verbrauch".into(), None, "echter Anbieterpreis + Gebühr".into())),
        },
        _ => {}
    }
    out
}

/// media.headline(mp) → typischer Einstiegspreis für Listen/Karten: (Preis $, Einheit). None = nach Verbrauch.
/// Die Einheit steht in der Sprache des Requests (Deutsch ohne Request-Kontext).
pub fn headline(mp: &Row) -> (Option<f64>, String) {
    let (p, u) = headline_de(mp);
    (p, crate::ui::msgs::msg(&u).into_owned())
}

fn headline_de(mp: &Row) -> (Option<f64>, String) {
    let kind = mp.get("kind").and_then(Value::as_str).unwrap_or("");
    // Medien-Aufträge haben eine einfache Preisregel statt einer Postenliste.
    if let Some(a) = mp.get("gen_price").and_then(|g| g.get("amount")).and_then(Value::as_f64) {
        let unit = match mp["gen_price"].get("per").and_then(Value::as_str) {
            Some("second" | "predict_second") => "Sekunde",
            Some("image") => "Bild",
            _ => "Aufruf",
        };
        return (Some(a), unit.into());
    }
    match kind {
        "image" => {
            let outs: Vec<&Value> = mp
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|i| i.get("billable").and_then(Value::as_str) == Some("output_image")
                    && i.get("unit").and_then(Value::as_str) != Some("request"))
                .collect();
            if outs.is_empty() {
                return (None, "Bild".into());
            }
            let base: Vec<&Value> = {
                let nv: Vec<&Value> = outs.iter().copied().filter(|i| !truthy_str(i.get("variant"))).collect();
                if nv.is_empty() { outs.clone() } else { nv }
            };
            // min nach Preis, mtok-Einträge auf ~1 MP umgerechnet
            let eff = |i: &Value| -> f64 {
                let p = fnum(i.get("price")).unwrap_or(0.0);
                if i.get("unit").and_then(Value::as_str) == Some("mtok") { p * IMG_TOKENS_1K / 1e6 } else { p }
            };
            let best = base.iter().copied().min_by(|a, b| eff(a).partial_cmp(&eff(b)).unwrap_or(std::cmp::Ordering::Equal));
            let Some(i) = best else { return (None, "Bild".into()) };
            let p = fnum(i.get("price")).unwrap_or(0.0);
            match i.get("unit").and_then(Value::as_str).unwrap_or("") {
                "mtok" => (Some(p * IMG_TOKENS_1K / 1e6), "Bild (~1 MP)".into()),
                "megapixel" => (Some(p), "Megapixel".into()),
                _ => (Some(p), "Bild".into()),
            }
        }
        "video" => {
            let skus: Vec<&Value> = mp.get("skus").and_then(Value::as_object).into_iter().flat_map(|o| o.values()).collect();
            let prices = |unit: &str| -> Vec<f64> {
                skus.iter()
                    .filter(|v| v.get("unit").and_then(Value::as_str) == Some(unit))
                    .filter_map(|v| fnum(v.get("price")))
                    .collect()
            };
            let min = |v: Vec<f64>| v.into_iter().fold(f64::INFINITY, f64::min);
            let sec = prices("second");
            if !sec.is_empty() {
                return (Some(min(sec)), "Sekunde".into());
            }
            let tok = prices("mtok");
            if !tok.is_empty() {
                return (Some(min(tok)), "1M Video-Tokens".into());
            }
            let req = prices("request");
            if req.is_empty() { (None, "Video".into()) } else { (Some(min(req)), "Video".into()) }
        }
        "speech" => {
            if let Some(pc) = fnum(mp.get("per_char")).filter(|x| *x != 0.0) {
                return (Some(pc * 1000.0), "1K Zeichen".into());
            }
            match fnum(mp.get("per_second")).filter(|x| *x != 0.0) {
                Some(ps) => (Some(ps * 60.0), "Minute Audio".into()),
                None => (None, String::new()),
            }
        }
        "transcription" => match fnum(mp.get("per_second")).filter(|x| *x != 0.0) {
            Some(ps) => (Some(ps * 60.0), "Minute Audio".into()),
            None => (None, String::new()),
        },
        "rerank" | "embeddings" => match fnum(mp.get("per_mtok")).filter(|x| *x != 0.0) {
            Some(p) => (Some(p), "1M Tokens".into()),
            None => (None, "nach Verbrauch".into()),
        },
        _ => (None, String::new()),
    }
}

/// Python-Truthy für ein optionales JSON-Feld (fehlend, null, "" → falsch).
fn truthy_str(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}
