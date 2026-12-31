//! Fähigkeiten je Modell (Capability-Schema): serde-Typen, JSON in `routes.media_pricing.gen_caps`,
//! Prüfung einer Anfrage mit verständlichen Fehlern und Ableitung aus Anbieter-Schemata
//! (Higgsfield-OpenAPI, fal-OpenAPI, Replicate-`openapi_schema`).
//!
//! Die generische Anfrage (`POST /v1/media/generations`) spricht diese Namen:
//! `model`, `mode`, `prompt`, `negative_prompt`, `params` (generische Parameter),
//! `inputs[]` mit `role`+URL, `n`. Treiber übersetzen auf ihre Feldnamen.
//!
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::db::RowExt;

/// Medien-Art.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    #[default]
    Image,
    Video,
    Audio,
    #[serde(rename = "3d")]
    Model3d,
}

impl MediaKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MediaKind::Image => "image",
            MediaKind::Video => "video",
            MediaKind::Audio => "audio",
            MediaKind::Model3d => "3d",
        }
    }
    pub fn parse(s: &str) -> Option<MediaKind> {
        match s.trim().to_ascii_lowercase().as_str() {
            "image" => Some(MediaKind::Image),
            "video" => Some(MediaKind::Video),
            "audio" | "speech" => Some(MediaKind::Audio),
            "3d" | "model3d" => Some(MediaKind::Model3d),
            _ => None,
        }
    }
    /// `models.output_modalities` dafür. Nie leer: Das hieße Textmodell, und es stünde in der Chat-Auswahl.
    pub fn modality(&self) -> &'static str {
        match self {
            MediaKind::Image => "image",
            MediaKind::Video => "video",
            MediaKind::Audio => "speech",
            MediaKind::Model3d => "3d",
        }
    }
}

/// Arbeitsweise.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    TextToImage,
    TextToVideo,
    TextToAudio,
    // Ohne Angabe schriebe serde `text-to3d`; die alte Form bleibt lesbar.
    #[serde(rename = "text-to-3d", alias = "text-to3d")]
    TextTo3d,
    ImageToVideo,
    ImageToImage,
    #[serde(rename = "image-to-3d", alias = "image-to3d")]
    ImageTo3d,
    VideoToVideo,
    AudioToVideo,
    Edit,
    Extend,
    Upscale,
    LipSync,
    Inpaint,
    Outpaint,
    Other,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::TextToImage => "text-to-image",
            Mode::TextToVideo => "text-to-video",
            Mode::TextToAudio => "text-to-audio",
            Mode::TextTo3d => "text-to-3d",
            Mode::ImageToVideo => "image-to-video",
            Mode::ImageToImage => "image-to-image",
            Mode::ImageTo3d => "image-to-3d",
            Mode::VideoToVideo => "video-to-video",
            Mode::AudioToVideo => "audio-to-video",
            Mode::Edit => "edit",
            Mode::Extend => "extend",
            Mode::Upscale => "upscale",
            Mode::LipSync => "lip-sync",
            Mode::Inpaint => "inpaint",
            Mode::Outpaint => "outpaint",
            Mode::Other => "other",
        }
    }
    pub fn parse(s: &str) -> Option<Mode> {
        Some(match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "text-to-image" | "t2i" => Mode::TextToImage,
            "text-to-video" | "t2v" => Mode::TextToVideo,
            "text-to-audio" | "t2a" | "text-to-speech" | "tts" => Mode::TextToAudio,
            "text-to-3d" | "t23d" => Mode::TextTo3d,
            "image-to-video" | "i2v" => Mode::ImageToVideo,
            "image-to-image" | "i2i" | "img2img" => Mode::ImageToImage,
            "image-to-3d" | "i23d" => Mode::ImageTo3d,
            "video-to-video" | "v2v" => Mode::VideoToVideo,
            "audio-to-video" | "a2v" => Mode::AudioToVideo,
            "edit" | "editing" => Mode::Edit,
            "extend" | "extension" => Mode::Extend,
            "upscale" | "upscaling" => Mode::Upscale,
            "lip-sync" | "lipsync" => Mode::LipSync,
            "inpaint" | "inpainting" => Mode::Inpaint,
            "outpaint" | "outpainting" => Mode::Outpaint,
            "other" => Mode::Other,
            _ => return None,
        })
    }
    /// Standard-Eingaberollen je Arbeitsweise (für Erkennung, wenn `mode` fehlt).
    pub fn default_inputs(&self) -> &[&'static str] {
        match self {
            Mode::ImageToVideo | Mode::ImageToImage | Mode::ImageTo3d | Mode::Upscale => &["start_frame"],
            Mode::VideoToVideo | Mode::Extend => &["video"],
            Mode::AudioToVideo | Mode::LipSync => &["audio", "video"],
            Mode::Inpaint | Mode::Outpaint => &["start_frame", "mask"],
            Mode::Edit => &["reference"],
            _ => &[],
        }
    }
    pub fn needs_prompt(&self) -> bool {
        !matches!(self, Mode::Upscale | Mode::LipSync | Mode::Extend)
    }
}

/// Eine Eingabe-Rolle mit Anzahl, Format und Größe.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InputRole {
    /// z. B. `start_frame`, `end_frame`, `reference`, `video`, `audio`, `mask`.
    pub role: String,
    #[serde(default = "one")]
    pub min: i64,
    #[serde(default = "one")]
    pub max: i64,
    /// Erlaubte Formate/Mime-Typen (`image/png`, `png`, …); leer = alles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<String>,
    /// Maximale Dateigröße in Bytes (0 = keine Grenze).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_bytes: i64,
    /// Feldname beim Anbieter (z. B. Higgsfield `image_url`, Replicate `image`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
    /// Kamera-/Anker-Eingabe (fal `image_url` mit `role` im selben Objekt).
    #[serde(default, skip_serializing_if = "is_false")]
    pub per_item_role: bool,
}

fn one() -> i64 {
    1
}
fn is_zero(v: &i64) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

/// Ein generischer Parameter.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Param {
    /// Generischer Name (z. B. `aspect_ratio`, `duration`, `resolution`, `seed`).
    pub name: String,
    /// `enum` | `integer` | `number` | `boolean` | `string`
    #[serde(rename = "type", default = "def_enum")]
    pub ty: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// Feldname beim Anbieter, falls abweichend vom generischen Namen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
    /// Abhängigkeit: `{"param": "resolution", "values": ["1080p"]}` – dieser Parameter
    /// gilt nur, wenn der andere Parameter einen dieser Werte hat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depends_on: Option<DependsOn>,
}

fn def_enum() -> String {
    "enum".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DependsOn {
    pub param: String,
    pub values: Vec<Value>,
}

/// Fähigkeiten eines Modells (eine Route bzw. ein Endpunkt).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Caps {
    pub kind: MediaKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modes: Vec<Mode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<InputRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<Param>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aspect_ratios: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolutions: Vec<String>,
    /// Erlaubte Längen in Sekunden (Video/Audio).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lengths: Vec<f64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub audio: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub camera: bool,
    /// Entwurf-Variante vorhanden (z. B. „draft“ bei Veo/Higgsfield).
    #[serde(default, skip_serializing_if = "is_false")]
    pub draft: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub seed: bool,
    /// Maximal sinnvolle Ausgabenzahl (`n`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_outputs: i64,
    /// Anbieter-Endpunktpfad (Higgsfield-Modellpfad, fal-`endpoint_id`, Replicate-Modell).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    /// Feldname des Prompts beim Anbieter (Replicate oft `prompt`, fal meist ebenso).
    #[serde(default = "def_prompt", skip_serializing_if = "is_prompt")]
    pub prompt_field: String,
}

fn def_prompt() -> String {
    "prompt".to_string()
}
fn is_prompt(s: &str) -> bool {
    s == "prompt"
}

impl Caps {
    pub fn param(&self, name: &str) -> Option<&Param> {
        self.params.iter().find(|p| p.name == name)
    }
    pub fn input_role(&self, role: &str) -> Option<&InputRole> {
        self.inputs.iter().find(|r| r.role == role)
    }
    pub fn has_mode(&self, m: Mode) -> bool {
        self.modes.contains(&m)
    }
    /// JSON für `routes.media_pricing.gen_caps` (kompakt, sortiert wie `dumps_sorted`).
    pub fn to_json_string(&self) -> String {
        let v = serde_json::to_value(self).unwrap_or(Value::Null);
        crate::media_direct::dumps_sorted(&v)
    }
    /// Aus `media_pricing.gen_caps` einer Routen-Zeile lesen.
    pub fn of_route(route: &crate::db::Row) -> Option<Caps> {
        let mp = crate::media::pricing(route)?;
        let c = mp.get("gen_caps")?;
        serde_json::from_value(c.clone()).ok()
    }
    /// Aus einem freien JSON-Objekt lesen (Admin-Import, Tests).
    pub fn from_json(v: &Value) -> Option<Caps> {
        serde_json::from_value(v.clone()).ok()
    }
}

/// Geprüfte Anfrage (Ausgabe von [`validate_request`]).
pub struct CheckedRequest {
    pub mode: Mode,
    pub prompt: Option<String>,
    pub params: Map<String, Value>,
    /// Eingaben je Rolle: (Rolle, URL).
    pub inputs: Vec<(String, String)>,
    pub n: i64,
}

fn err(msg: String) -> String {
    msg
}

fn val_eq(a: &Value, b: &Value) -> bool {
    // Zahlen robust vergleichen (5 vs 5.0).
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-9,
        _ => a == b,
    }
}

/// Felder, die eine Anfrage außer den Optionen des Modells enthalten darf.
const TOP_FIELDS: &[&str] = &[
    "model", "kind", "mode", "prompt", "negative_prompt", "seed", "n", "params", "inputs", "start_frame", "end_frame", "reference", "video", "audio",
    "mask", "image", "provider", "tags", "metadata", "user", "duration", "seconds", "secs", "aspect_ratio",
];

/// Anfrage gegen die Fähigkeiten prüfen. Fehler = verständliche deutsche Meldung.
/// Erkennt die Arbeitsweise aus `mode` oder aus den Eingabe-Rollen; setzt Vorgaben
/// ein und lehnt unbekannte Parameter/Rollen ab (nie still verwerfen).
pub fn validate_request(caps: &Caps, body: &Value) -> Result<CheckedRequest, String> {
    let get = |k: &str| body.get(k).filter(|v| !v.is_null()).cloned().unwrap_or(Value::Null);
    let s_of = |k: &str| get(k).as_str().map(str::to_string).unwrap_or_default();

    // Vertippte oder falsch benannte Felder melden statt übergehen: Sonst wird etwas anderes berechnet als bestellt.
    if let Some(o) = body.as_object() {
        let known = |k: &str| TOP_FIELDS.contains(&k) || k.starts_with("_lr_") || caps.param(k).is_some() || caps.input_role(k).is_some();
        if let Some(k) = o.iter().find(|(k, v)| !v.is_null() && !known(k)).map(|(k, _)| k) {
            return Err(format!("Unbekanntes Feld '{k}' (Modell-Optionen gehören in 'params': {})", caps.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")));
        }
    }
    let kind = s_of("kind");
    if !kind.is_empty() && kind != caps.kind.as_str() {
        return Err(format!("Das Modell erzeugt '{}', angefragt ist '{kind}'", caps.kind.as_str()));
    }

    // Eingaben einsammeln: inputs[] [{role, url}] + Kurzformen je Rolle.
    let mut inputs: Vec<(String, String)> = Vec::new();
    if let Some(arr) = get("inputs").as_array() {
        for it in arr {
            let role = it.get("role").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let url = it
                .get("url")
                .or_else(|| it.get("image_url"))
                .or_else(|| it.get("src"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if role.is_empty() {
                let r = if caps.kind == MediaKind::Model3d || matches!(caps.kind, MediaKind::Image) { "reference" } else { "start_frame" };
                inputs.push((r.to_string(), url));
            } else {
                inputs.push((role, url));
            }
        }
    }
    // Kurzformen: start_frame/end_frame/reference/video/audio/mask als Feld (String oder Array).
    for role in ["start_frame", "end_frame", "reference", "video", "audio", "mask", "image"] {
        let v = get(role);
        match &v {
            Value::String(s) if !s.trim().is_empty() => inputs.push((role.to_string(), s.trim().to_string())),
            Value::Array(a) => {
                for x in a {
                    if let Some(s) = x.as_str().filter(|s| !s.trim().is_empty()) {
                        inputs.push((role.to_string(), s.trim().to_string()));
                    } else if let Some(u) = x.get("url").and_then(Value::as_str) {
                        inputs.push((role.to_string(), u.trim().to_string()));
                    }
                }
            }
            Value::Object(o) => {
                if let Some(u) = o.get("url").and_then(Value::as_str) {
                    inputs.push((role.to_string(), u.trim().to_string()));
                }
            }
            _ => {}
        }
    }
    // Leere Einträge weg ( inputs:[{}] darf kein falsches „Eingabe fehlt“ erzeugen).
    inputs.retain(|(_, u)| !u.is_empty());

    // Arbeitsweise bestimmen.
    let mode_s = s_of("mode");
    let mode = if !mode_s.trim().is_empty() {
        Mode::parse(&mode_s).ok_or_else(|| err(format!("Unbekannte Arbeitsweise '{mode_s}' (erlaubt: {})", caps.modes.iter().map(|m| m.as_str()).collect::<Vec<_>>().join(", "))))?
    } else if inputs.iter().any(|(r, _)| r == "video") {
        Mode::VideoToVideo
    } else if inputs.iter().any(|(r, _)| r == "audio") {
        Mode::AudioToVideo
    } else if inputs.is_empty() {
        match caps.kind {
            MediaKind::Image => Mode::TextToImage,
            MediaKind::Video => Mode::TextToVideo,
            MediaKind::Audio => Mode::TextToAudio,
            MediaKind::Model3d => Mode::TextTo3d,
        }
    } else if inputs.iter().any(|(r, _)| r == "mask") {
        Mode::Inpaint
    } else if caps.kind == MediaKind::Model3d {
        Mode::ImageTo3d
    } else if caps.kind == MediaKind::Video {
        Mode::ImageToVideo
    } else {
        Mode::ImageToImage
    };
    if !caps.modes.is_empty() && !caps.modes.contains(&mode) {
        return Err(format!(
            "Arbeitsweise '{}' wird von diesem Modell nicht unterstützt (erlaubt: {})",
            mode.as_str(),
            caps.modes.iter().map(|m| m.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }

    let prompt = {
        let p = get("prompt");
        let s = p.as_str().map(|x| x.trim().to_string()).unwrap_or_default();
        if s.is_empty() { None } else { Some(s) }
    };
    let negative = get("negative_prompt");
    if mode.needs_prompt() && prompt.is_none() && inputs.is_empty() {
        return Err("Feld 'prompt' fehlt".to_string());
    }
    if mode.needs_prompt() && prompt.is_none() && mode == Mode::TextToImage && inputs.is_empty() {
        return Err("Feld 'prompt' fehlt".to_string());
    }

    // Rollen gegen die Beschreibung prüfen (Anzahl je Rolle).
    let mut counts: Map<String, Value> = Map::new();
    for (r, _) in &inputs {
        let n = counts.get(r).and_then(Value::as_i64).unwrap_or(0) + 1;
        counts.insert(r.clone(), json!(n));
    }
    for role in counts.keys() {
        let n = counts.get(role).and_then(Value::as_i64).unwrap_or(0);
        match caps.input_role(role) {
            Some(ir) => {
                if n < ir.min {
                    return Err(format!("Eingabe '{role}' wird {}-mal gebraucht (bekommen: {n})", ir.min));
                }
                if ir.max > 0 && n > ir.max {
                    return Err(format!("Eingabe '{role}' darf höchstens {}-mal vorkommen (bekommen: {n})", ir.max));
                }
            }
            None => {
                if !caps.inputs.is_empty() {
                    return Err(format!(
                        "Eingabe-Rolle '{role}' wird von diesem Modell nicht unterstützt (erlaubt: {})",
                        caps.inputs.iter().map(|i| i.role.as_str()).collect::<Vec<_>>().join(", ")
                    ));
                }
            }
        }
    }
    for ir in &caps.inputs {
        if ir.min > 0 && counts.get(&ir.role).and_then(Value::as_i64).unwrap_or(0) < ir.min {
            // Rollen-Pflicht gilt nur für die gewählte Arbeitsweise (Vorgabe-Rollen).
            if mode.default_inputs().contains(&ir.role.as_str()) || ir.min > 1 {
                return Err(format!("Eingabe '{role}' fehlt (mindestens {}×)", ir.min, role = ir.role));
            }
        }
    }

    // Parameter: params{} + Top-Level-Kurzformen (aspect_ratio, duration, …).
    let mut raw: Map<String, Value> = Map::new();
    if let Some(p) = get("params").as_object() {
        for (k, v) in p {
            if !v.is_null() {
                raw.insert(k.clone(), v.clone());
            }
        }
    }
    for p in &caps.params {
        if !raw.contains_key(&p.name) {
            let v = get(&p.name);
            if !v.is_null() {
                raw.insert(p.name.clone(), v);
            }
        }
    }
    if !negative.is_null() && !raw.contains_key("negative_prompt") {
        raw.insert("negative_prompt".to_string(), negative);
    }
    let seed_top = get("seed");
    if !seed_top.is_null() && !raw.contains_key("seed") {
        raw.insert("seed".to_string(), seed_top);
    }

    let mut params: Map<String, Value> = Map::new();
    for p in &caps.params {
        let dep_ok = p.depends_on.as_ref().is_none_or(|d| {
            let cur = raw.get(&d.param);
            cur.is_some_and(|c| d.values.iter().any(|v| val_eq(c, v)))
        });
        let has = raw.contains_key(&p.name);
        if dep_ok {
            if !has {
                if p.required {
                    return Err(format!("Parameter '{name}' fehlt", name = p.name));
                }
                if let Some(d) = &p.default {
                    params.insert(p.name.clone(), d.clone());
                }
                continue;
            }
            if let Some(e) = check_param_value(p, &raw[&p.name]) {
                return Err(e);
            }
            params.insert(p.name.clone(), raw[&p.name].clone());
        } else if has {
            return Err(format!("Parameter '{name}' gilt hier nicht (hängt von '{other}' ab)", name = p.name, other = p.depends_on.as_ref().map(|d| d.param.as_str()).unwrap_or("")));
        } else if p.required {
            return Err(format!("Parameter '{name}' fehlt", name = p.name));
        }
    }
    // Unbekannte Parameter ablehnen (nie still verwerfen) – außer den Durchreich-Feldern,
    // die der Treiber selbst kennt (negative_prompt/seed, wenn nicht beschrieben).
    let known: std::collections::HashSet<&str> = caps.params.iter().map(|p| p.name.as_str()).collect();
    for k in raw.keys() {
        if !known.contains(k.as_str()) {
            return Err(format!("Unbekannter Parameter '{k}' für dieses Modell (erlaubt: {})", caps.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")));
        }
    }

    // Ausgabenzahl.
    let n_raw = get("n");
    let mut n: i64 = n_raw.as_i64().unwrap_or(1);
    if n_raw.is_number() && n_raw.as_i64().is_none() {
        n = n_raw.as_f64().map(|f| f as i64).unwrap_or(1);
    }
    if let Some(p) = caps.param("n") {
        if let Some(mx) = p.max
            && (n < 1 || (n as f64) > mx)
        {
                return Err(format!("'n' muss zwischen 1 und {} liegen", mx as i64));
        }
    } else if caps.max_outputs > 0 && n > caps.max_outputs {
        return Err(format!("'n' darf höchstens {} sein", caps.max_outputs));
    }
    if n < 1 {
        n = 1;
    }

    Ok(CheckedRequest { mode, prompt, params, inputs, n })
}

fn check_param_value(p: &Param, v: &Value) -> Option<String> {
    match p.ty.as_str() {
        "enum" => {
            if !p.values.is_empty() && !p.values.iter().any(|x| val_eq(x, v)) {
                let show: Vec<String> = p.values.iter().take(12).map(|x| x.to_string()).collect();
                return Some(format!("Parameter '{name}' muss einer dieser Werte sein: {}", show.join(", "), name = p.name));
            }
            None
        }
        "integer" | "number" => {
            let x = v.as_f64()?;
            if let Some(lo) = p.min
                && x < lo
            {
                return Some(format!("Parameter '{name}' ist zu klein (mindestens {lo})", name = p.name));
            }
            if let Some(hi) = p.max
                && x > hi
            {
                return Some(format!("Parameter '{name}' ist zu groß (höchstens {hi})", name = p.name));
            }
            None
        }
        "boolean" => {
            if v.is_boolean() { None } else { Some(format!("Parameter '{name}' muss true oder false sein", name = p.name)) }
        }
        "string" => {
            if v.is_string() { None } else { Some(format!("Parameter '{name}' muss ein Text sein", name = p.name)) }
        }
        _ => None,
    }
}

/// Preisregel aus `media_pricing.gen_price`: `{"amount": USD, "per": "request"|"second"|"image"|"predict_second"}`.
/// Fehlend/0 → `None` (Preis unbekannt). Tippfehler in `per` (Regel vorhanden, Einheit falsch)
/// → `Err` mit Meldung: Konfigurationsfehler, Aufrufer muss ablehnen statt zu raten.
pub fn gen_price_of(route: &crate::db::Row) -> Option<(f64, String)> {
    gen_price_checked(route).unwrap_or_default()
}

/// Wie `gen_price_of`, aber mit Unterscheidung: Ok(None) = keine Regel hinterlegt,
/// Ok(Some((amount, per))) = gültig, Err = Regel vorhanden aber ungültig (422).
pub fn gen_price_checked(route: &crate::db::Row) -> Result<Option<(f64, String)>, String> {
    let Some(mp) = crate::media::pricing(route) else { return Ok(None) };
    let Some(g) = mp.get("gen_price") else { return Ok(None) };
    if g.is_null() {
        return Ok(None);
    }
    let amount = g.get("amount").and_then(Value::as_f64);
    let per_raw = g.get("per").and_then(Value::as_str).unwrap_or("request").trim().to_ascii_lowercase();
    let amount = match amount {
        Some(a) if a > 0.0 && a.is_finite() => a,
        _ => return Err(format!("Preisregel ungültig: amount muss > 0 sein (gefunden: {g})")),
    };
    if !matches!(per_raw.as_str(), "request" | "second" | "image" | "predict_second") {
        return Err(format!("Preisregel ungültig: per='{per_raw}' ist keine bekannte Einheit (request|second|image|predict_second)"));
    }
    Ok(Some((amount, per_raw)))
}

/// Schätzung aus der Preisregel der Route (USD, noch ohne Gebühr).
/// `n` und `secs` sind die Werte DER ANFRAGE (Start-Schätzung) bzw. der gemeldeten
/// Laufzeit (Abschluss bei `predict_second`). Fehlt die Länge bei `second`/
/// `predict_second`, ist der Preis unbekannt (`None`) — nie mit 1 Sekunde raten.
pub fn estimate_from_rule(route: &crate::db::Row, n: i64, secs: f64, predict_secs: Option<f64>) -> Option<f64> {
    let (amount, per) = gen_price_of(route)?;
    let v = match per.as_str() {
        // Eine Anfrage mit n Ausgabewünschen: der Anbieter erzeugt n Ergebnisse
        // (der Treiber muss n auch übermitteln, sonst lehnen wir vorher ab).
        "request" => amount * n.max(1) as f64,
        "image" => amount * n.max(1) as f64,
        "second" => {
            if !(secs > 0.0 && secs.is_finite()) {
                return None;
            }
            // n Ausgabewünsche = n bezahlte Generierungen à `secs` Sekunden.
            amount * secs * n.max(1) as f64
        }
        "predict_second" => {
            let s = predict_secs.filter(|x| *x > 0.0 && x.is_finite()).unwrap_or(secs);
            if !(s > 0.0 && s.is_finite()) {
                return None;
            }
            amount * s
        }
        _ => amount,
    };
    v.is_finite().then_some(v)
}

/// Gebühr wie bei den übrigen Medien-Routen: `or_fee` des Providers (5,5 % Standard).
/// Gilt für die geschätzte und die vom Anbieter gemeldete Kostenbasis gleichermaßen.
pub fn with_fee(route: &crate::db::Row, base_usd: f64) -> f64 {
    let fee = route.opt_f64("or_fee").unwrap_or(5.5).clamp(0.0, 50.0);
    crate::media_api::bill::ceil8(base_usd * (1.0 + fee / 100.0))
}

/// Generische Eingabe-Rolle zu einem Anbieter-Feldnamen (für Schema-Ableitung).
pub fn role_for_field(field: &str) -> &'static str {
    let f = field.to_ascii_lowercase();
    if f.contains("mask") {
        "mask"
    } else if f.contains("end_frame") || f.contains("last_frame") || f.contains("image_2") || f.contains("_end") {
        "end_frame"
    } else if f.contains("audio") || f.contains("voice") {
        "audio"
    } else if f.contains("video") || f.contains("clip") {
        "video"
    } else if f.contains("frame") || f.contains("start") || f.contains("first") || f.contains("image") || f.contains("img") || f.contains("photo") {
        "start_frame"
    } else {
        "reference"
    }
}

/// Art aus einem Kategorien-/Modellstring (z. B. fal `text-to-image`, Higgsfield-Pfad).
pub fn kind_from_hint(hint: &str) -> Option<MediaKind> {
    let h = hint.to_ascii_lowercase();
    if h.contains("3d") || h.contains("model3d") {
        Some(MediaKind::Model3d)
    } else if h.contains("video") {
        Some(MediaKind::Video)
    } else if h.contains("audio") || h.contains("speech") || h.contains("tts") || h.contains("music") {
        Some(MediaKind::Audio)
    } else if h.contains("image") {
        Some(MediaKind::Image)
    } else {
        None
    }
}

/// Arbeitsweise aus einem Kategorie-/Pfadstring.
pub fn mode_from_hint(hint: &str) -> Option<Mode> {
    let h = hint.to_ascii_lowercase().replace('_', "-");
    for cand in [
        "lip-sync", "image-to-video", "text-to-video", "image-to-3d", "text-to-3d", "text-to-image", "image-to-image",
        "video-to-video", "text-to-audio", "audio-to-video",
    ] {
        if h.contains(cand) {
            return Mode::parse(cand);
        }
    }
    if h.contains("inpaint") {
        Some(Mode::Inpaint)
    } else if h.contains("upscale") {
        Some(Mode::Upscale)
    } else if h.contains("extend") {
        Some(Mode::Extend)
    } else if h.contains("edit") {
        Some(Mode::Edit)
    } else {
        None
    }
}

/// Fähigkeiten aus einem JSON-Schema/Input-Schema ableiten (OpenAPI-Properties).
/// Erkennt Eingabe-Rollen (URI-/Array-Felder), Parameter (Typ/Werte/Bereich/Vorgabe)
/// und füllt Seitenverhältnis/Auflösung/Länge aus den Parametern.
pub fn caps_from_schema(kind: MediaKind, mode_hint: Option<Mode>, endpoint: &str, schema: &Value) -> Caps {
    let props = crate::media_direct::schema::props(schema);
    let required: Vec<String> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    let mut caps = Caps { kind, endpoint: endpoint.to_string(), ..Default::default() };
    let mut modes: Vec<Mode> = Vec::new();
    let mut inputs: Vec<InputRole> = Vec::new();
    let mut params: Vec<Param> = Vec::new();

    let add_mode = |m: Mode, modes: &mut Vec<Mode>| {
        if !modes.contains(&m) {
            modes.push(m);
        }
    };
    if let Some(m) = mode_hint {
        add_mode(m, &mut modes);
    }
    for (name, raw) in props.iter() {
        if crate::media_direct::SKIP_PROPS.contains(&name.as_str()) {
            continue;
        }
        let p = crate::media_direct::schema::resolve(schema, raw);
        let ty = p.get("type").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let fmt = p.get("format").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let lname = name.to_ascii_lowercase();
        let is_uri = fmt.contains("uri") || lname.contains("_url") || lname.ends_with("url") || lname.contains("image") && ty == "string";
        let is_media = is_uri || lname.contains("video") || lname.contains("audio") || lname.contains("mask");
        if is_media && (ty == "string" || ty == "array" || ty.is_empty()) && !lname.contains("prompt") {
            let role = role_for_field(name);
            let max = if ty == "array" { 8 } else { 1 };
            let min = if required.contains(name) { 1 } else { 0 };
            inputs.push(InputRole { role: role.to_string(), min, max, formats: vec![], max_bytes: 0, field: name.clone(), per_item_role: false });
            let inferred = match role {
                "video" => Mode::VideoToVideo,
                "audio" => Mode::AudioToVideo,
                "mask" => Mode::Inpaint,
                "start_frame" => match kind {
                    MediaKind::Video => Mode::ImageToVideo,
                    MediaKind::Model3d => Mode::ImageTo3d,
                    _ => Mode::ImageToImage,
                },
                _ => Mode::Edit,
            };
            add_mode(inferred, &mut modes);
            continue;
        }
        if lname == "prompt" || lname == "text" {
            continue; // Prompt ist generisch, kein Parameter
        }
        // Parameter ableiten (Enum/Range/Vorgabe), generische Namen bevorzugen.
        let en = crate::media_direct::schema::enum_of(schema, name);
        let mut pr = Param { name: name.clone(), ty: "string".to_string(), required: required.contains(name), field: String::new(), ..Default::default() };
        if let Some(e) = en {
            pr.ty = "enum".to_string();
            pr.values = e;
        } else {
            match ty.as_str() {
                "integer" => pr.ty = "integer".to_string(),
                "number" => pr.ty = "number".to_string(),
                "boolean" => pr.ty = "boolean".to_string(),
                _ => pr.ty = "string".to_string(),
            }
            if let Some((lo, hi)) = crate::media_direct::schema::range_of(schema, name) {
                pr.min = lo.as_f64();
                pr.max = hi.as_f64();
            }
        }
        if let Some(d) = p.get("default") {
            pr.default = Some(d.clone());
        }
        // Bekannte generische Namen bleiben; seed/audio separat markieren.
        if lname == "seed" {
            caps.seed = true;
        }
        params.push(pr);
    }
    // Seitenverhältnis/Auflösung/Länge aus den Parametern spiegeln.
    if let Some(p) = params.iter().find(|x| x.name == "aspect_ratio" || x.name == "ratio") {
        caps.aspect_ratios = p.values.iter().filter_map(Value::as_str).map(str::to_string).collect();
    }
    if let Some(p) = params.iter().find(|x| x.name == "resolution" || x.name == "size") {
        caps.resolutions = p.values.iter().filter_map(Value::as_str).map(str::to_string).collect();
    }
    for dn in ["duration", "seconds", "duration_seconds"] {
        if let Some(p) = params.iter().find(|x| x.name == dn) {
            caps.lengths = p.values.iter().filter_map(Value::as_f64).collect();
            if caps.lengths.is_empty()
                && let (Some(lo), Some(hi)) = (p.min, p.max)
            {
                let mut x = lo;
                while x <= hi && caps.lengths.len() < 64 {
                    caps.lengths.push(x);
                    x += 1.0;
                }
            }
        }
    }
    if params.iter().any(|x| x.name == "generate_audio" || x.name == "audio") {
        caps.audio = true;
    }
    if params.iter().any(|x| x.name.contains("camera")) {
        caps.camera = true;
    }
    if params
        .iter()
        .any(|x| x.values.iter().any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("draft"))))
    {
        caps.draft = true;
    }
    if modes.is_empty() {
        add_mode(
            match kind {
                MediaKind::Image => Mode::TextToImage,
                MediaKind::Video => Mode::TextToVideo,
                MediaKind::Audio => Mode::TextToAudio,
                MediaKind::Model3d => Mode::TextTo3d,
            },
            &mut modes,
        );
    }
    caps.modes = modes;
    caps.inputs = inputs;
    caps.params = params;
    if let Some(p) = caps.param("num_images").or_else(|| caps.param("num_outputs")) {
        caps.max_outputs = p.max.unwrap_or(4.0) as i64;
    }
    caps
}

/// Fähigkeiten als JSON für die öffentliche Modellantwort (ohne interne Feldnamen).
pub fn caps_public(caps: &Caps) -> Value {
    // Pflicht nur, wenn jede Arbeitsweise die Eingabe braucht (so prüft es auch `validate_request`): Ein Modell für Text und
    // Bild als Vorlage darf ohne Bild laufen.
    let need = |i: &InputRole| if i.min > 1 || (!caps.modes.is_empty() && caps.modes.iter().all(|m| m.default_inputs().contains(&i.role.as_str()))) { i.min } else { 0 };
    json!({
        "kind": caps.kind.as_str(),
        "modes": caps.modes.iter().map(|m| m.as_str()).collect::<Vec<_>>(),
        "inputs": caps.inputs.iter().map(|i| json!({"role": i.role, "min": need(i), "max": i.max,
            "formats": i.formats, "max_bytes": i.max_bytes})).collect::<Vec<_>>(),
        "params": caps.params.iter().map(|p| {
            let mut o = json!({"name": p.name, "type": p.ty});
            if !p.values.is_empty() { o["values"] = json!(p.values); }
            if let Some(v) = p.min { o["min"] = json!(v); }
            if let Some(v) = p.max { o["max"] = json!(v); }
            if let Some(v) = &p.default { o["default"] = v.clone(); }
            if p.required { o["required"] = json!(true); }
            if let Some(d) = &p.depends_on { o["depends_on"] = json!({"param": d.param, "values": d.values}); }
            o
        }).collect::<Vec<_>>(),
        "aspect_ratios": caps.aspect_ratios,
        "resolutions": caps.resolutions,
        "lengths": caps.lengths,
        "audio": caps.audio,
        "camera": caps.camera,
        "draft": caps.draft,
        "seed": caps.seed,
        "max_outputs": caps.max_outputs,
    })
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn hf_caps() -> Caps {
        Caps::from_json(&json!({
            "kind": "video", "modes": ["text-to-video", "image-to-video"],
            "inputs": [{"role": "start_frame", "min": 0, "max": 1, "field": "image_url"}],
            "params": [
                {"name": "duration", "type": "enum", "values": [5, 10], "default": 5},
                {"name": "cfg_scale", "type": "number", "min": 0.0, "max": 1.0, "default": 0.5}
            ],
            "endpoint": "/kling-video/v2.5-turbo/pro/text-to-video"
        }))
        .expect("caps")
    }

    #[test]
    fn validate_ok_and_defaults() {
        let c = hf_caps();
        let r = validate_request(&c, &json!({"prompt": "x"})).expect("ok");
        assert_eq!(r.mode.as_str(), "text-to-video");
        assert_eq!(r.params["duration"], json!(5));
    }

    #[test]
    fn validate_rejects_bad_enum_and_unknown() {
        let c = hf_caps();
        let e = validate_request(&c, &json!({"prompt": "x", "params": {"duration": 7}})).err().expect("fehler");
        assert!(e.contains("duration"), "{e}");
        let e2 = validate_request(&c, &json!({"prompt": "x", "params": {"quatsch": 1}})).err().expect("fehler");
        assert!(e2.contains("Unbekannter Parameter"), "{e2}");
        let e3 = validate_request(&c, &json!({"prompt": "x", "mode": "upscale"})).err().expect("fehler");
        assert!(e3.contains("wird von diesem Modell nicht unterstützt"), "{e3}");
    }

    #[test]
    fn validate_missing_role() {
        let mut c = hf_caps();
        c.inputs[0].min = 1;
        let e = validate_request(&c, &json!({"prompt": "x", "mode": "image-to-video"})).err().expect("fehler");
        assert!(e.contains("start_frame"), "{e}");
    }

    #[test]
    fn schema_derivation() {
        let schema = json!({
            "type": "object", "required": ["prompt"],
            "properties": {
                "prompt": {"type": "string"},
                "image_url": {"type": "string", "format": "uri"},
                "duration": {"type": "integer", "enum": [5, 10], "default": 5},
                "aspect_ratio": {"type": "string", "enum": ["16:9", "9:16"]},
                "cfg_scale": {"type": "number", "minimum": 0, "maximum": 1}
            }
        });
        let c = caps_from_schema(MediaKind::Video, Some(Mode::ImageToVideo), "/x", &schema);
        assert!(c.inputs.iter().any(|i| i.role == "start_frame"), "{c:?}");
        assert!(c.param("duration").is_some());
        assert_eq!(c.aspect_ratios.len(), 2);
        assert_eq!(c.lengths, vec![5.0, 10.0]);
    }
}



#[cfg(test)]
mod mode_tests {
    use super::Mode;

    /// Gelesen und geschrieben wird derselbe Name wie in der API.
    #[test]
    fn mode_names_match_the_api() {
        for m in [Mode::TextToImage, Mode::TextTo3d, Mode::ImageTo3d, Mode::ImageToVideo, Mode::LipSync, Mode::Other] {
            assert_eq!(serde_json::to_value(m).unwrap(), m.as_str());
            assert_eq!(serde_json::from_value::<Mode>(m.as_str().into()).unwrap(), m);
        }
    }
}
