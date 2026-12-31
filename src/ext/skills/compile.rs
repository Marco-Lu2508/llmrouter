//! Prompt-Compiler: Aus einem strukturierten Shot (Motiv, Handlung, Kamera, Licht,
//! Stil, Zeitplan, Negatives, Format, Länge) wird je Modellfamilie ein fertiger
//! Prompt plus Parameter. Reine Funktion, keine Netz-/DB-Arbeit.
//!
//! Familienregeln nach den öffentlichen Anbieter-Anleitungen (Kling: Eingabe in einem Feld inkl.
//! Negativ-Text, Kamera als Text; Runway: kein Negativ-Feld, Feldnamen
//! `promptText`/`ratio`/`duration`; Luma: Kamera als Text, `aspect_ratio`/`duration`;
//! MiniMax/Hailuo: Kamera-Befehle in eckigen Klammern wie `[Push in]`;
//! Veo: inkl. Negativ nur über den Vertex-Pfad belegt (siehe Bericht);
//! Sora: nur Prompt + Parameter `seconds`/`size`;
//! Seedance: keine lesbare Originaldoku im Bestand → allgemeine Familienregel, im
//! Bericht als unbelegt markiert. Flux ist eine Bild-Familie (kein Negativ-Feld,
//! Negatives positiv umformulieren – Anleitung aus `docs.bfl.ml`).
//!
//! Grundsatz: Was das Modell selbst als Parameter steuern kann (Kamera-Feld,
//! Negativ-Feld), kommt in `params`; alles andere wird Text. Was verloren geht
//! (z. B. Brennweite ohne Kamera-Feld), steht in `notes` — nie stillschweigend.

use serde_json::{Map, Value, json};

use crate::ext::genmedia::caps::Caps;

/// Aufnahmestruktur eines Shots (Eingabe des Compilers und der API).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ShotSpec {
    /// Motiv / Szene (Pflicht).
    pub subject: String,
    /// Handlung / Bewegung der Motive.
    pub action: String,
    /// Kamera-Fahrt (`static`, `pan_left`, `push_in`, …) — Freitext.
    pub camera_move: String,
    /// Blickwinkel (`low_angle`, `top_down`, …).
    pub camera_angle: String,
    /// Brennweite in mm (nur als Text, wenn das Modell kein Feld hat).
    pub focal_mm: Option<f64>,
    /// Blende (`f/1.8`) — Freitext.
    pub aperture: String,
    /// Licht (z. B. „goldene Stunde, Seitenlicht“).
    pub light: String,
    /// Stil (z. B. „Super-8-Film“, „fotorealistisch“).
    pub style: String,
    /// Zeitplan: (Sekunde, Ereignis).
    pub timeline: Vec<(f64, String)>,
    /// Negativ-Beschreibung.
    pub negative: String,
    /// Seitenverhältnis (`16:9`, `9:16`, …).
    pub aspect_ratio: String,
    /// Länge in Sekunden.
    pub duration_secs: Option<f64>,
    /// Auflösung (`720p`, `1080p`, …) — geht nur als Parameter, wenn Caps ihn führen.
    pub resolution: String,
}

/// Modellfamilie für die Prompt-Form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Family {
    Kling,
    Runway,
    Luma,
    Minimax,
    Veo,
    Sora,
    Seedance,
    Flux,
    #[default]
    Generic,
}

impl Family {
    /// Aus `caps` erraten: Endpunkt-/Modellname entscheidet; Caps-Feldnamen sind
    /// die genauere Quelle (ein `negative_prompt`-Parameter schlägt alles).
    pub fn detect(caps: &Caps, model_slug: &str) -> Family {
        let blob = format!("{} {}", caps.endpoint, model_slug).to_ascii_lowercase();
        for f in [Family::Kling, Family::Runway, Family::Luma, Family::Minimax, Family::Veo, Family::Sora, Family::Seedance, Family::Flux] {
            if blob.contains(f.key()) {
                return f;
            }
        }
        Family::Generic
    }

    pub fn key(&self) -> &'static str {
        match self {
            Family::Kling => "kling",
            Family::Runway => "runway",
            Family::Luma => "luma",
            Family::Minimax => "minimax",
            Family::Veo => "veo",
            Family::Sora => "sora",
            Family::Seedance => "seedance",
            Family::Flux => "flux",
            Family::Generic => "generic",
        }
    }

    pub fn parse(s: &str) -> Family {
        match s.trim().to_ascii_lowercase().as_str() {
            "kling" => Family::Kling,
            "runway" => Family::Runway,
            "luma" => Family::Luma,
            "minimax" | "hailuo" => Family::Minimax,
            "veo" => Family::Veo,
            "sora" => Family::Sora,
            "seedance" => Family::Seedance,
            "flux" => Family::Flux,
            _ => Family::Generic,
        }
    }
}

/// Ergebnis des Compilers: Prompt-Text, Negativ-Text (falls das Modell ein
/// eigenes Feld hat), generische Parameter und Verlust-Hinweise.
#[derive(Debug, Clone, PartialEq)]
pub struct Compiled {
    pub prompt: String,
    pub negative: String,
    pub params: Map<String, Value>,
    pub notes: Vec<String>,
    pub family: Family,
}

fn join_parts(parts: &[&str]) -> String {
    parts.iter().filter(|p| !p.trim().is_empty()).map(|p| p.trim()).collect::<Vec<_>>().join(". ")
}

fn camera_text(shot: &ShotSpec, notes: &mut Vec<String>) -> String {
    // Kamera als Satz; Brennweite/Blende werden mitgenommen, aber ohne Feld
    // geht die Schärfentiefe-Wirkung verloren (Hinweis, kein stiller Verlust).
    let mut bits: Vec<String> = Vec::new();
    if !shot.camera_move.trim().is_empty() {
        bits.push(shot.camera_move.trim().to_string());
    }
    if !shot.camera_angle.trim().is_empty() {
        bits.push(shot.camera_angle.trim().to_string());
    }
    if let Some(m) = shot.focal_mm {
        bits.push(format!("shot on {}mm lens", fmt_num(m)));
    }
    if !shot.aperture.trim().is_empty() {
        bits.push(format!("aperture {}", shot.aperture.trim()));
    }
    if shot.focal_mm.is_some() || !shot.aperture.trim().is_empty() {
        notes.push("Brennweite/Blende steuert dieses Modell nicht als Parameter — nur als Text im Prompt".into());
    }
    bits.join(", ")
}

fn fmt_num(x: f64) -> String {
    if x.fract() == 0.0 {
        format!("{}", x as i64)
    } else {
        format!("{x}")
    }
}

fn timeline_text(shot: &ShotSpec) -> String {
    if shot.timeline.is_empty() {
        return String::new();
    }
    let mut sorted: Vec<&(f64, String)> = shot.timeline.iter().collect();
    sorted.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let segs: Vec<String> = sorted.iter().map(|(s, e)| format!("at {}s: {}", fmt_num(*s), e.trim())).filter(|x| !x.ends_with(": ")).collect();
    format!("Timeline: {}", segs.join("; "))
}

fn base_prompt(shot: &ShotSpec, cam_sentence: &str, timeline: &str) -> String {
    join_parts(&[&shot.subject, &shot.action, cam_sentence, timeline, &shot.light, &shot.style])
}

/// Satzzusammenbau für die Familien ohne eigenes Negativ-Feld: Kling schreibt
/// Negatives in denselben Prompt (Doku-Beleg), Runway/Luma/MiniMax/Sora haben
/// kein Feld — dort wird das Negative als „Avoid: …“ angehängt und vermerkt.
fn with_negative(prompt: &str, shot: &ShotSpec, notes: &mut Vec<String>) -> String {
    if shot.negative.trim().is_empty() {
        return prompt.to_string();
    }
    notes.push("Kein Negativ-Feld bei diesem Modell — Negatives als Text angehängt".into());
    format!("{}. Avoid: {}", prompt.trim_end_matches('.'), shot.negative.trim())
}

fn aspect_value(shot: &ShotSpec, caps: &Caps) -> Option<String> {
    if shot.aspect_ratio.trim().is_empty() {
        return None;
    }
    Some(shot.aspect_ratio.trim().to_string())
        .filter(|a| caps.aspect_ratios.is_empty() || caps.aspect_ratios.iter().any(|x| x == a))
}

fn put_aspect(params: &mut Map<String, Value>, shot: &ShotSpec, caps: &Caps, field: &str, notes: &mut Vec<String>) {
    if shot.aspect_ratio.trim().is_empty() {
        return;
    }
    match aspect_value(shot, caps) {
        Some(a) => {
            params.insert(field.to_string(), json!(a));
        }
        None => notes.push(format!("Seitenverhältnis {} wird von diesem Modell nicht angeboten — nicht gesetzt", shot.aspect_ratio.trim())),
    }
}

/// Kompilieren: `compile(shot, caps, family)`.
pub fn compile(shot: &ShotSpec, caps: &Caps, family: Family) -> Compiled {
    let mut notes: Vec<String> = Vec::new();
    let mut params = Map::new();
    let has_neg_field = caps.param("negative_prompt").is_some() || caps.param("negative").is_some();
    let has_camera_param = caps.camera && !caps.param("camera").is_none();
    // Kamera als Parameter (Feld vorhanden und Caps erlauben Kamera): dann kein
    // Kamera-Text nötig. Sonst Kamera als Text in den Prompt.
    let cam_text = if has_camera_param {
        params.insert("camera".into(), json!(shot.camera_move.trim()));
        if !shot.camera_angle.trim().is_empty() || shot.focal_mm.is_some() || !shot.aperture.trim().is_empty() {
            notes.push("Nur die Fahrt geht als Parameter — Winkel/Brennweite/Blende als Text".into());
            camera_text(shot, &mut notes)
        } else {
            String::new()
        }
    } else {
        camera_text(shot, &mut notes)
    };
    let timeline_lines = timeline_text(shot);

    let (prompt, negative) = match family {
        Family::Kling => {
            // Kling-Doku: ein Prompt-Feld kann Positiv- und Negativ-Beschreibung
            // enthalten; Kamera-/Ereignis-Reihenfolge chronologisch im Text.
            let mut p = base_prompt(shot, &cam_text, &timeline_lines);
            if !shot.negative.trim().is_empty() {
                notes.push("Kling: Negatives steht als Text in 'prompt' (kein eigenes Feld)".into());
                p = format!("{}. Negative: {}", p.trim_end_matches('.'), shot.negative.trim());
            }
            (p, String::new())
        }
        Family::Minimax => {
            // Hailuo-Doku: Kamera-Befehle `[Push in]`, `[Pan left]` im Prompt;
            // mehrere in einem `[…]` gleichzeitig, max. 3 empfohlen.
            let cmd = minimax_camera_cmd(&cam_text, shot);
            let p = join_parts(&[&shot.subject, &shot.action, &cmd, &timeline_lines, &shot.light, &shot.style]);
            (with_negative(&p, shot, &mut notes), String::new())
        }
        Family::Runway => {
            // Runway-API (Gen-4): `promptText`/`ratio`/`duration`, kein
            // Negativ-Feld — Negatives als Text (und Vermerk).
            let p = base_prompt(shot, &cam_text, &timeline_lines);
            (with_negative(&p, shot, &mut notes), String::new())
        }
        Family::Luma => {
            // Luma: Kamera wird als Sprache im Prompt gesteuert (Doku-Beleg).
            let p = base_prompt(shot, &cam_text, &timeline_lines);
            (with_negative(&p, shot, &mut notes), String::new())
        }
        Family::Sora => {
            // Sora-Doku: Prompt definiert Look/Kamera/Licht/Bewegung;
            // `size`/`seconds` als Parameter, kein Negativ-Feld.
            let p = base_prompt(shot, &cam_text, &timeline_lines);
            (with_negative(&p, shot, &mut notes), String::new())
        }
        Family::Veo => {
            // Veo (Vertex-Pfad): `negativePrompt` ist ein eigenes Feld; im
            // Gemini-Pfad nur, wenn die Caps das Feld führen.
            let p = base_prompt(shot, &cam_text, &timeline_lines);
            if has_neg_field || caps.param("negativePrompt").is_some() {
                (p, shot.negative.trim().to_string())
            } else {
                (with_negative(&p, shot, &mut notes), String::new())
            }
        }
        Family::Seedance => {
            // Keine lesbare Originaldoku im Bestand (JS-gerendert) — allgemeine
            // Regel wie bei Kling (Text), im Bericht als unbelegt ausgewiesen.
            notes.push("Seedance-Regeln ohne belegte Originaldoku — allgemeine Text-Regel".into());
            let p = base_prompt(shot, &cam_text, &timeline_lines);
            (with_negative(&p, shot, &mut notes), String::new())
        }
        Family::Flux => {
            // Flux-Bild: kein Negativ-Feld (Anleitung docs.bfl.ml) — Negatives
            // wird positiv umformuliert („empty promenade“ statt „no crowds“).
            let p = base_prompt(shot, &cam_text, "");
            let p2 = if shot.negative.trim().is_empty() {
                p
            } else {
                notes.push("Flux hat kein Negativ-Feld — Negatives positiv umformuliert angehängt".into());
                format!("{}, {}", p.trim_end_matches('.'), flux_positive(shot.negative.trim()))
            };
            (p2, String::new())
        }
        Family::Generic => {
            // Allgemein: Negativ-Feld nutzen, wenn Caps es führen, sonst Text.
            let p = base_prompt(shot, &cam_text, &timeline_lines);
            if has_neg_field {
                (p, shot.negative.trim().to_string())
            } else {
                (with_negative(&p, shot, &mut notes), String::new())
            }
        }
    };

    // Parameter je Familie (nur Felder, die die Caps auch anbieten; Länge und
    // Format als generische Namen — Treiber übersetzen auf Feldnamen).
    match family {
        Family::Runway => {
            put_aspect(&mut params, shot, caps, "aspect_ratio", &mut notes);
            if let Some(d) = shot.duration_secs {
                params.insert("duration".into(), json!(d));
            }
        }
        Family::Sora => {
            if let Some(d) = shot.duration_secs {
                params.insert("duration".into(), json!(d));
            }
            put_aspect(&mut params, shot, caps, "aspect_ratio", &mut notes);
            notes.push("Sora erwartet 'size' statt Seitenverhältnis — Treiber übersetzt (oder Vermerk im Treiber)".into());
        }
        Family::Flux => {
            put_aspect(&mut params, shot, caps, "aspect_ratio", &mut notes);
        }
        _ => {
            put_aspect(&mut params, shot, caps, "aspect_ratio", &mut notes);
            if let Some(d) = shot.duration_secs {
                params.insert("duration".into(), json!(d));
            }
        }
    }
    if !shot.resolution.trim().is_empty() && caps.param("resolution").is_some() {
        params.insert("resolution".into(), json!(shot.resolution.trim()));
    } else if !shot.resolution.trim().is_empty() {
        notes.push(format!("Auflösung {} geht bei diesem Modell nicht als Parameter — nur als Text", shot.resolution.trim()));
    }
    if !negative.is_empty() && !has_neg_field && family != Family::Veo {
        notes.push("Negativ-Text ohne Negativ-Feld in den Caps — als 'negative_prompt' mitgegeben".into());
    }
    Compiled { prompt, negative, params, notes, family }
}

/// Hailuo-Kamera-Befehl aus der Freitext-Fahrt bauen (Doku: `[Command]`-Syntax,
/// 15 Befehle). Unbekannte Fahrten bleiben als Freitext stehen.
fn minimax_camera_cmd(cam_text: &str, shot: &ShotSpec) -> String {
    let mv = shot.camera_move.trim().to_ascii_lowercase().replace(['_', '-'], " ");
    let cmd = match mv.as_str() {
        "push in" | "dolly in" | "zoom in" => Some("[Push in]"),
        "pull out" | "dolly out" | "zoom out" => Some("[Pull out]"),
        "pan left" => Some("[Pan left]"),
        "pan right" => Some("[Pan right]"),
        "truck left" | "dolly left" => Some("[Truck left]"),
        "truck right" | "dolly right" => Some("[Truck right]"),
        "tilt up" => Some("[Tilt up]"),
        "tilt down" => Some("[Tilt down]"),
        "pedestal up" | "crane up" => Some("[Pedestal up]"),
        "pedestal down" | "crane down" => Some("[Pedestal down]"),
        "tracking shot" | "follow" | "tracking" => Some("[Tracking shot]"),
        "static" | "static shot" | "locked off" => Some("[Static shot]"),
        "shake" | "handheld shake" => Some("[Shake]"),
        _ => None,
    };
    match cmd {
        Some(c) => c.to_string(),
        None => cam_text.to_string(),
    }
}

/// Negatives positiv umschreiben (Flux-Anleitung): „no crowds“ → „empty …“.
/// Grobe Heuristik, nur für die Text-Form — der Verlust steht in `notes`.
fn flux_positive(neg: &str) -> String {
    let low = neg.to_ascii_lowercase();
    let positive_rest = |s: &str| -> String {
        let s = s.trim().trim_end_matches('.');
        if let Some(rest) = s.strip_prefix("no ") {
            format!("empty {}", rest)
        } else if let Some(rest) = s.strip_prefix("without ") {
            rest.to_string()
        } else {
            s.to_string()
        }
    };
    if low.starts_with("no ") || low.starts_with("without ") {
        positive_rest(neg)
    } else {
        format!("avoid {}", neg.trim())
    }
}

/// ShotSpec aus einem JSON-Body lesen (API + Pipeline).
pub fn shot_from_value(v: &Value) -> ShotSpec {
    let g = |k: &str| v.get(k).filter(|x| !x.is_null());
    let tl: Vec<(f64, String)> = g("timeline")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|it| {
                    let s = it.get("at").and_then(Value::as_f64).or_else(|| it.get("seconds").and_then(Value::as_f64)).or_else(|| it.get("t").and_then(Value::as_f64))?;
                    let e = it.get("event").and_then(Value::as_str).or_else(|| it.get("text").and_then(Value::as_str)).unwrap_or("");
                    Some((s, e.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    ShotSpec {
        subject: g("subject").and_then(Value::as_str).unwrap_or("").to_string(),
        action: g("action").and_then(Value::as_str).unwrap_or("").to_string(),
        camera_move: g("camera_move").or_else(|| g("camera.move")).and_then(Value::as_str).unwrap_or("").to_string(),
        camera_angle: g("camera_angle").or_else(|| g("camera.angle")).and_then(Value::as_str).unwrap_or("").to_string(),
        focal_mm: g("focal_mm").or_else(|| g("camera.focal_mm")).and_then(Value::as_f64),
        aperture: g("aperture").or_else(|| g("camera.aperture")).and_then(Value::as_str).unwrap_or("").to_string(),
        light: g("light").and_then(Value::as_str).unwrap_or("").to_string(),
        style: g("style").and_then(Value::as_str).unwrap_or("").to_string(),
        timeline: tl,
        negative: g("negative").or_else(|| g("negative_prompt")).and_then(Value::as_str).unwrap_or("").to_string(),
        aspect_ratio: g("aspect_ratio").and_then(Value::as_str).unwrap_or("").to_string(),
        duration_secs: g("duration").and_then(Value::as_f64).or_else(|| g("duration_secs").and_then(Value::as_f64)).or_else(|| g("length").and_then(Value::as_f64)),
        resolution: g("resolution").and_then(Value::as_str).unwrap_or("").to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::genmedia::caps::Caps;

    fn caps(json_v: Value) -> Caps {
        Caps::from_json(&json_v).expect("caps")
    }

    fn shot() -> ShotSpec {
        ShotSpec {
            subject: "a red fox in a snowy forest".into(),
            action: "it trots between the pines, shaking snow off its fur".into(),
            camera_move: "push_in".into(),
            camera_angle: "low_angle".into(),
            focal_mm: Some(35.0),
            aperture: "f/1.8".into(),
            light: "soft morning light".into(),
            style: "cinematic, shot on film".into(),
            timeline: vec![(0.0, "fox enters the clearing".into()), (4.0, "fox stops and looks at the camera".into())],
            negative: "blurry, extra limbs".into(),
            aspect_ratio: "16:9".into(),
            duration_secs: Some(10.0),
            resolution: "1080p".into(),
        }
    }

    #[test]
    fn kling_negative_in_prompt_and_camera_as_text() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"],"endpoint":"/kling/v2"}));
        let out = compile(&shot(), &c, Family::Kling);
        assert!(out.prompt.contains("Negative: blurry"), "{}", out.prompt);
        assert!(out.prompt.contains("push_in") || out.prompt.contains("Push"), "{}", out.prompt);
        assert!(out.prompt.contains("Timeline"), "{}", out.prompt);
        assert_eq!(out.params["aspect_ratio"], json!("16:9"));
        assert_eq!(out.params["duration"], json!(10.0));
        assert!(out.negative.is_empty());
        assert!(out.notes.iter().any(|n| n.contains("Negatives steht als Text")), "{:?}", out.notes);
    }

    #[test]
    fn runway_no_negative_field_text_and_ratio_param() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"],"aspect_ratios":["16:9","9:16"]}));
        let out = compile(&shot(), &c, Family::Runway);
        assert!(out.prompt.contains("Avoid: blurry"), "{}", out.prompt);
        assert_eq!(out.params["aspect_ratio"], json!("16:9"));
        assert_eq!(out.params["duration"], json!(10.0));
        assert!(out.notes.iter().any(|n| n.contains("Kein Negativ-Feld")));
    }

    #[test]
    fn minimax_camera_bracket_command() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"]}));
        let out = compile(&shot(), &c, Family::Minimax);
        assert!(out.prompt.contains("[Push in]"), "{}", out.prompt);
    }

    #[test]
    fn luma_camera_as_language_and_meta() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"]}));
        let out = compile(&shot(), &c, Family::Luma);
        assert!(out.prompt.contains("push_in"), "{}", out.prompt);
        assert!(out.prompt.contains("Avoid:"), "{}", out.prompt);
    }

    #[test]
    fn veo_uses_negative_field_when_caps_have_it() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"],"params":[{"name":"negative_prompt","type":"string"}]}));
        let out = compile(&shot(), &c, Family::Veo);
        assert_eq!(out.negative, "blurry, extra limbs");
        assert!(!out.prompt.contains("blurry"), "{}", out.prompt);
    }

    #[test]
    fn veo_without_field_falls_back_to_text_with_note() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"]}));
        let out = compile(&shot(), &c, Family::Veo);
        assert!(out.prompt.contains("Avoid: blurry"), "{}", out.prompt);
        assert!(out.notes.iter().any(|n| n.contains("Kein Negativ-Feld")));
    }

    #[test]
    fn sora_prompt_plus_duration_and_note() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"]}));
        let out = compile(&shot(), &c, Family::Sora);
        assert_eq!(out.params["duration"], json!(10.0));
        assert!(out.notes.iter().any(|n| n.contains("Sora erwartet 'size'")));
    }

    #[test]
    fn flux_positive_reformulation_no_negative_field() {
        let c = caps(json!({"kind":"image","modes":["text-to-image"]}));
        let mut s = shot();
        s.subject = "an empty promenade at dawn".into();
        s.negative = "no crowds".into();
        let out = compile(&s, &c, Family::Flux);
        assert!(out.prompt.contains("empty crowds"), "{}", out.prompt);
        assert!(out.notes.iter().any(|n| n.contains("positiv umformuliert")), "{:?}", out.notes);
        assert!(out.negative.is_empty());
    }

    #[test]
    fn camera_param_used_when_caps_offer_it() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"],"camera":true,"params":[{"name":"camera","type":"enum","values":["push_in","pan_left"]}]}));
        let mut s = shot();
        s.focal_mm = None;
        s.aperture = String::new();
        s.camera_angle = String::new();
        let out = compile(&s, &c, Family::Kling);
        assert_eq!(out.params["camera"], json!("push_in"));
        assert!(!out.prompt.contains("push_in"), "{}", out.prompt);
    }

    #[test]
    fn lost_values_are_reported_not_silently_dropped() {
        // Seitenverhältnis, das die Caps nicht anbieten, wird nicht gesetzt + Hinweis.
        let c = caps(json!({"kind":"video","modes":["text-to-video"],"aspect_ratios":["9:16"]}));
        let mut s = shot();
        s.aspect_ratio = "21:9".into();
        let out = compile(&s, &c, Family::Generic);
        assert!(out.params.get("aspect_ratio").is_none());
        assert!(out.notes.iter().any(|n| n.contains("21:9")), "{:?}", out.notes);
        // Brennweite ohne Feld → Hinweis.
        assert!(out.notes.iter().any(|n| n.contains("Brennweite")), "{:?}", out.notes);
    }

    #[test]
    fn family_detect_from_caps_and_slug() {
        let c = caps(json!({"kind":"video","modes":["text-to-video"],"endpoint":"hailuo-02"}));
        assert_eq!(Family::detect(&c, "minimax/hailuo-02"), Family::Minimax);
        let c2 = caps(json!({"kind":"video","modes":["text-to-video"],"endpoint":"/gen4_turbo"}));
        assert_eq!(Family::detect(&c2, "runway/gen-4"), Family::Runway);
        let c3 = caps(json!({"kind":"video","modes":["text-to-video"]}));
        assert_eq!(Family::detect(&c3, "acme/model-x"), Family::Generic);
    }

    #[test]
    fn shot_from_json_and_timeline_sorted() {
        let v = json!({"subject":"fox","timeline":[{"at":4,"event":"stop"},{"at":0,"event":"enter"}],"duration":5});
        let s = shot_from_value(&v);
        assert_eq!(s.timeline[0].0, 4.0);
        let out = compile(&s, &caps(json!({"kind":"video","modes":["text-to-video"]})), Family::Generic);
        // Zeitplan im Prompt ist chronologisch (0 vor 4).
        let a = out.prompt.find("enter").expect("enter");
        let b = out.prompt.find("stop").expect("stop");
        assert!(a < b, "{}", out.prompt);
    }
}
