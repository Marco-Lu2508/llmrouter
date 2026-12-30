//! OpenAI direkt: Preise (offizielle Modellseiten, geprüft 2026-11-23), Kosten exakt aus `usage`, Requests, Abgleich.
//! Cache-Rabatt wird NICHT abgezogen (lieber minimal zu viel als zu wenig). Modelle ohne vollständigen Preis → nicht angeboten.
use std::sync::LazyLock;

use serde_json::{json, Map, Value};

use super::build::{url_of, urls_of, Audio, R};
use super::py::{bget, bump, int_nn, int_or, max1, numv, py_str, truthy};
use super::{dumps_sorted, mp_of, FilePart, Req};
use crate::db::{self, Row, RowExt};

pub const OPENAI_CHECKED: &str = "2026-11-23";
const OAI_VOICES: &[&str] = &["alloy", "ash", "ballad", "coral", "echo", "fable", "nova", "onyx", "sage", "shimmer", "verse", "marin", "cedar"];
const OAI_VOICES_TTS1: &[&str] = &["alloy", "ash", "coral", "echo", "fable", "nova", "onyx", "sage", "shimmer"];
const OAI_FMT: &[&str] = &["mp3", "opus", "aac", "flac", "wav", "pcm"];
/// Ein-/Ausgabe-Modalitäten je Art (Python `OAI_IN`).
pub const OAI_IN: &[(&str, &str)] = &[("image", "text,image"), ("speech", "text"), ("transcription", "audio")];

pub fn oai_in(kind: &str) -> Option<&'static str> {
    OAI_IN.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

fn img_params() -> Value {
    json!({"quality": {"type": "enum", "values": ["auto", "low", "medium", "high"]},
           "size": {"type": "enum", "values": ["auto", "1024x1024", "1536x1024", "1024x1536"]},
           "background": {"type": "enum", "values": ["auto", "transparent", "opaque"]},
           "output_format": {"type": "enum", "values": ["png", "jpeg", "webp"]},
           "n": {"type": "range", "min": 1, "max": 10}, "input_references": {"type": "range", "min": 0, "max": 16}})
}

fn img(text_in: f64, img_in: f64, img_out: f64, text_out: f64) -> Value {
    let items = json!([{"billable": "output_image", "unit": "mtok", "price": img_out}, {"billable": "input_image", "unit": "mtok", "price": img_in},
                       {"billable": "input_text", "unit": "mtok", "price": text_in}]);
    json!({"kind": "image", "items": items, "tok": {"text_in": text_in, "img_in": img_in, "img_out": img_out, "text_out": text_out}, "params": img_params()})
}

fn tts_params(voices: &[&str]) -> Value {
    json!({"voice": voices, "response_format": OAI_FMT})
}

/// Preistabelle (Reihenfolge wie Python).
pub static OPENAI_MEDIA: LazyLock<Vec<(&'static str, Value)>> = LazyLock::new(|| {
    vec![
        ("gpt-image-1.5", img(5.0, 8.0, 32.0, 10.0)),
        ("chatgpt-image-latest", img(5.0, 8.0, 32.0, 10.0)),
        ("gpt-image-1-mini", img(2.0, 2.5, 8.0, 0.0)),
        ("gpt-image-2", img(5.0, 8.0, 30.0, 0.0)),
        ("gpt-image-2.5-flare", img(5.0, 8.0, 30.0, 0.0)),
        ("gpt-image-2.5-sunburst", img(5.0, 8.0, 30.0, 0.0)),
        ("gpt-image-2.6-flare", img(5.0, 8.0, 30.0, 0.0)),
        ("gpt-image-2.6-sunburst", img(5.0, 8.0, 30.0, 0.0)),
        ("tts-1", json!({"kind": "speech", "per_char": 15.0 / 1e6, "params": tts_params(OAI_VOICES_TTS1)})),
        ("tts-1-hd", json!({"kind": "speech", "per_char": 30.0 / 1e6, "params": tts_params(OAI_VOICES_TTS1)})),
        ("gpt-4o-mini-tts", json!({"kind": "speech", "tok": {"text_in": 0.60, "audio_out": 12.0}, "per_second": 21.0 * 12.0 / 1e6 * 1.5,
                                    "params": tts_params(OAI_VOICES)})),
        ("whisper-1", json!({"kind": "transcription", "per_second": 0.006 / 60.0})),
        ("gpt-transcribe", json!({"kind": "transcription", "per_second": 0.0045 / 60.0})),
        ("gpt-4o-transcribe", json!({"kind": "transcription", "tok": {"audio_in": 2.50, "text_in": 2.50, "text_out": 10.0},
                                     "per_second": 40.0 * 2.50 / 1e6 * 1.25, "per_mtok_out": 10.0})),
        ("gpt-4o-transcribe-diarize", json!({"kind": "transcription", "tok": {"audio_in": 2.50, "text_in": 2.50, "text_out": 10.0},
                                              "per_second": 40.0 * 2.50 / 1e6 * 1.25, "per_mtok_out": 10.0})),
        ("gpt-4o-mini-transcribe", json!({"kind": "transcription", "tok": {"audio_in": 1.25, "text_in": 1.25, "text_out": 5.0},
                                           "per_second": 40.0 * 1.25 / 1e6 * 1.25, "per_mtok_out": 5.0})),
    ]
});

/// Text-Modell, das nur OpenAI direkt hat.
pub struct OaiText {
    pub id: &'static str,
    pub name: &'static str,
    pub price_in: f64,
    pub price_out: f64,
    pub cache_read: f64,
    pub cache_write: f64,
    pub ctx: i64,
    pub max_out: i64,
    pub input: &'static str,
    pub audio_ok: Option<i64>,
    pub params: &'static str,
    pub desc: &'static str,
    /// Vorlage (gleicher Anbieter): Modalitäten/Parameter/Reasoning des Modells und Fähigkeiten der Route übernehmen.
    /// Langkontext-Tarif + Tier-Raten nur, wenn die Grundpreise identisch sind (gleiches Modell, andere Konfiguration).
    pub like: Option<&'static str>,
}

const CHAT_PARAMS: &str = "frequency_penalty,logprobs,max_completion_tokens,max_tokens,presence_penalty,response_format,seed,stop,\
structured_outputs,temperature,tool_choice,tools,top_logprobs,top_p";
const AUDIO_PARAMS: &str = "audio,max_completion_tokens,max_tokens,modalities,stop,temperature,tool_choice,tools,top_p";

pub static OPENAI_TEXT: &[OaiText] = &[
    OaiText { id: "chat-latest", name: "OpenAI: ChatGPT (chat-latest)", price_in: 5.0, price_out: 30.0, cache_read: 0.50, cache_write: 5.0, ctx: 400_000,
        max_out: 128_000, input: "image,text", audio_ok: None, params: CHAT_PARAMS,
        desc: "chat-latest zeigt immer auf das aktuelle Instant-Modell aus ChatGPT. Der Snapshot dahinter wird von OpenAI regelmäßig aktualisiert – für Produktion empfiehlt OpenAI ein festes Modell.", like: None },
    OaiText { id: "gpt-audio", name: "OpenAI: GPT Audio", price_in: 32.0, price_out: 64.0, cache_read: 32.0, cache_write: 32.0, ctx: 128_000,
        max_out: 16_384, input: "audio,text", audio_ok: Some(1), params: AUDIO_PARAMS,
        desc: "Chat mit Audio-Ein- und -Ausgabe (modalities: [\"text\", \"audio\"]). Direkt bei OpenAI werden alle Tokens zum Audio-Tarif berechnet; über OpenRouter exakt nach Verbrauch.", like: None },
    OaiText { id: "gpt-audio-1.5", name: "OpenAI: GPT Audio 1.5", price_in: 32.0, price_out: 64.0, cache_read: 32.0, cache_write: 32.0, ctx: 128_000,
        max_out: 16_384, input: "audio,text", audio_ok: Some(1), params: AUDIO_PARAMS,
        desc: "Chat mit Audio-Ein- und -Ausgabe. Direkt bei OpenAI werden alle Tokens zum Audio-Tarif berechnet.", like: None },
    // Healthcare-Konfigurationen (developers.openai.com/api/docs/pricing, „Specialized models“, geprüft 2026-12-08):
    // gleiche Standard-Preise wie das Basismodell → Langkontext-/Tier-Tarif wird von der Basisroute übernommen.
    OaiText { id: "gpt-6.2-astra-healthcare", name: "OpenAI: GPT-6.2 Astra (Healthcare)", price_in: 8.0, price_out: 40.0, cache_read: 0.40, cache_write: 10.0,
        ctx: 0, max_out: 0, input: "", audio_ok: None, params: "", desc: HC_DESC, like: Some("gpt-6.2-astra") },
    OaiText { id: "gpt-6.2-sol-healthcare", name: "OpenAI: GPT-6.2 Sol (Healthcare)", price_in: 2.0, price_out: 10.0, cache_read: 0.10, cache_write: 2.5,
        ctx: 0, max_out: 0, input: "", audio_ok: None, params: "", desc: HC_DESC, like: Some("gpt-6.2-sol") },
    OaiText { id: "gpt-6-astra-healthcare", name: "OpenAI: GPT-6 Astra (Healthcare)", price_in: 10.0, price_out: 50.0, cache_read: 1.0, cache_write: 0.0,
        ctx: 0, max_out: 0, input: "", audio_ok: None, params: "", desc: HC_DESC, like: Some("gpt-6-astra") },
    OaiText { id: "gpt-6.1-sol-healthcare", name: "OpenAI: GPT-6.1 Sol (Healthcare)", price_in: 2.0, price_out: 10.0, cache_read: 0.10, cache_write: 0.0,
        ctx: 0, max_out: 0, input: "", audio_ok: None, params: "", desc: HC_DESC, like: Some("gpt-6.1-sol") },
];

const HC_DESC: &str = "Healthcare-Konfiguration von OpenAI: gleiches Modell wie die Basisversion, für Gesundheits- und Medizin-Anwendungen \
konfiguriert. Gleicher Preis wie das Basismodell.";

fn tget(tok: &Map<String, Value>, k: &str) -> Option<f64> {
    tok.get(k).and_then(|v| v.as_f64())
}

fn tok_of(mp: &Map<String, Value>) -> Map<String, Value> {
    mp.get("tok").and_then(Value::as_object).cloned().unwrap_or_default()
}

fn dget(v: &Value, k: &str) -> Value {
    let x = bget(v, k);
    if truthy(x) { x.clone() } else { json!({}) }
}

fn cost_tokens(kind: &str, u: &Value, tok: &Map<String, Value>) -> Option<f64> {
    let t = |k: &str| tget(tok, k);
    match kind {
        "image" => {
            let (ind, outd) = (dget(u, "input_tokens_details"), dget(u, "output_tokens_details"));
            let ti = int_nn(bget(&ind, "text_tokens"), bget(u, "input_tokens")).ok()?;
            let ii = int_or(bget(&ind, "image_tokens"), 0).ok()?;
            let oi = int_nn(bget(&outd, "image_tokens"), bget(u, "output_tokens")).ok()?;
            let to = int_or(bget(&outd, "text_tokens"), 0).ok()?;
            let to_price = match t("text_out") {
                Some(x) if x != 0.0 => x,
                _ => t("img_out")?,
            };
            Some(((ti as f64) * t("text_in")? + (ii as f64) * t("img_in")? + (oi as f64) * t("img_out")? + (to as f64) * to_price) / 1e6)
        }
        "speech" => {
            let (a, b) = (int_or(bget(u, "input_tokens"), 0).ok()?, int_or(bget(u, "output_tokens"), 0).ok()?);
            Some(((a as f64) * t("text_in")? + (b as f64) * t("audio_out")?) / 1e6)
        }
        "transcription" => {
            let ind = dget(u, "input_token_details");
            let ai = int_nn(bget(&ind, "audio_tokens"), bget(u, "input_tokens")).ok()?;
            let ti = int_or(bget(&ind, "text_tokens"), 0).ok()?;
            let out = int_or(bget(u, "output_tokens"), 0).ok()?;
            Some(((ai as f64) * t("audio_in")? + (ti as f64) * t("text_in")? + (out as f64) * t("text_out")?) / 1e6)
        }
        _ => None,
    }
}

/// Exakte Kosten aus der OpenAI-Antwort ($). None = nicht bestimmbar (→ Schätzung).
pub fn oai_cost(route: &Row, kind: &str, usage: Option<&Value>, chars: i64, secs: f64) -> Option<f64> {
    let mp = mp_of(route);
    let tok = tok_of(&mp);
    let null = Value::Null;
    let u = usage.filter(|u| u.is_object()).unwrap_or(&null);
    let per_char = mp.get("per_char").map(numv).unwrap_or(0.0);
    if kind == "speech" && per_char != 0.0 {
        return Some(chars as f64 * per_char);
    }
    if kind == "transcription" && tok.is_empty() {
        let s = if bget(u, "type").as_str() == Some("duration") { numv(bget(u, "seconds")) } else { 0.0 };
        let m = if secs > s { secs } else { s };
        return Some(m * mp.get("per_second").map(numv).unwrap_or(0.0));
    }
    if !truthy(u) {
        return None;
    }
    cost_tokens(kind, u, &tok)
}

fn pick(body: &Value, keys: &[&str]) -> Map<String, Value> {
    let mut b = Map::new();
    for k in keys {
        let v = bget(body, k);
        if !v.is_null() {
            b.insert((*k).into(), v.clone());
        }
    }
    b
}

pub fn oai_build(route: &Row, kind: &str, body: &Value, audio: Audio<'_>) -> R<Req> {
    let base = route.str("base_url").trim_end_matches('/').to_string();
    let mp = mp_of(route);
    let um = route.str("upstream_model");
    match kind {
        "image" => {
            let mut b = pick(body, &["prompt", "n", "size", "quality", "background", "output_format", "output_compression", "moderation", "user"]);
            b.insert("model".into(), Value::from(um));
            let refs = urls_of(body, "input_references");
            if !refs.is_empty() {
                b.insert("images".into(), Value::Array(refs.iter().take(16).map(|u| json!({"image_url": u})).collect()));
                let mask = bget(body, "mask");
                if truthy(mask) {
                    let u = url_of(mask).filter(|s| !s.is_empty()).map(Value::from).unwrap_or_else(|| mask.clone());
                    b.insert("mask".into(), json!({"image_url": u}));
                }
                if truthy(bget(body, "input_fidelity")) {
                    b.insert("input_fidelity".into(), body["input_fidelity"].clone());
                }
                return Ok(Req::json(base + "/images/edits", Value::Object(b)));
            }
            if !b.get("prompt").is_some_and(truthy) {
                return Err("Feld 'prompt' fehlt".into());
            }
            Ok(Req::json(base + "/images/generations", Value::Object(b)))
        }
        "speech" => {
            let text = bget(body, "input").as_str().unwrap_or("");
            if text.is_empty() {
                return Err("Feld 'input' (Text) fehlt".into());
            }
            let v = if truthy(bget(body, "voice")) { body["voice"].clone() } else { Value::from("alloy") };
            let voices = mp.get("params").and_then(|p| p.get("voice")).and_then(Value::as_array).cloned().unwrap_or_default();
            if !voices.is_empty() && !super::py::py_in(&v, &voices) {
                return Err(format!("'voice' muss einer von {} sein", super::py::join_vals(&voices, ", ")));
            }
            let rf = if truthy(bget(body, "response_format")) { body["response_format"].clone() } else { Value::from("mp3") };
            let mut b = Map::new();
            b.insert("model".into(), Value::from(um));
            b.insert("input".into(), Value::from(text));
            b.insert("voice".into(), v);
            b.insert("response_format".into(), rf);
            for k in ["speed", "instructions"] {
                if !bget(body, k).is_null() {
                    b.insert(k.into(), body[k].clone());
                }
            }
            if mp.get("tok").is_some_and(truthy) {
                b.insert("stream_format".into(), Value::from("sse")); // liefert usage (Tokens) → exakte Abrechnung
            }
            Ok(Req::json(base + "/audio/speech", Value::Object(b)))
        }
        "transcription" => {
            let Some((raw, fmt)) = audio else { return Err("Audiodatei fehlt".into()) };
            let mut data = Map::new();
            data.insert("model".into(), Value::from(um));
            for k in ["language", "prompt", "temperature"] {
                let v = bget(body, k);
                if !(v.is_null() || v.as_str() == Some("")) {
                    data.insert(k.into(), Value::from(py_str(v)));
                }
            }
            let mut rf = if truthy(bget(body, "response_format")) { py_str(&body["response_format"]) } else { "json".to_string() };
            if um.contains("diarize") {
                data.insert("chunking_strategy".into(), Value::from("auto"));
                if !["json", "text", "diarized_json"].contains(&rf.as_str()) {
                    rf = "json".into();
                }
            }
            data.insert("response_format".into(), Value::from(rf));
            let f = if fmt.is_empty() { "mp3" } else { fmt };
            let files = vec![FilePart { field: "file".into(), filename: format!("audio.{f}"), bytes: raw.to_vec(), content_type: "application/octet-stream".into() }];
            let tg = bget(body, "timestamp_granularities");
            if truthy(tg) {
                let l: Vec<Value> = match tg {
                    Value::Array(a) => a.clone(),
                    Value::String(s) => s.chars().map(|c| Value::from(c.to_string())).collect(),
                    _ => vec![],
                };
                data.insert("timestamp_granularities[]".into(), Value::Array(l));
            }
            Ok(Req { url: base + "/audio/transcriptions", data: Some(data), files: Some(files), ..Default::default() })
        }
        _ => Err("Diese Art gibt es bei OpenAI direkt nicht".into()),
    }
}

/// OpenAI TTS mit stream_format=sse: speech.audio.delta (Base64) + speech.audio.done (usage).
pub fn parse_sse_audio(raw: &[u8]) -> (Vec<u8>, Option<Value>) {
    let (mut out, mut usage) = (Vec::new(), None);
    for line in String::from_utf8_lossy(raw).lines() {
        let Some(rest) = line.strip_prefix("data:") else { continue };
        let Ok(ev) = serde_json::from_str::<Value>(rest.trim()) else { continue };
        let t = bget(&ev, "type").as_str().unwrap_or("");
        if t == "speech.audio.delta" && truthy(bget(&ev, "audio")) {
            if let Some(b) = ev["audio"].as_str().and_then(super::py::b64_py) {
                out.extend(b);
            }
        } else if t == "speech.audio.done" {
            usage = ev.get("usage").filter(|u| u.is_object()).cloned();
        }
    }
    (out, usage)
}

static RE_PX: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(\d{3,4})x(\d{3,4})\n?$").unwrap_or_else(|_| regex::Regex::new("a^").unwrap()));

/// Obergrenze vor dem Request (Limit-Prüfung/Routing); abgerechnet wird danach exakt.
pub fn oai_estimate(mp: &Map<String, Value>, kind: &str, body: &Value, secs: f64, chars: i64) -> f64 {
    let tok = tok_of(mp);
    let t = |k: &str| tget(&tok, k).unwrap_or(0.0);
    let n = int_or(bget(body, "n"), 1).unwrap_or(1).max(1);
    match kind {
        "image" => {
            let q = super::py::s_or_empty(&json!(if truthy(bget(body, "quality")) { py_str(&body["quality"]) } else { "auto".into() })).to_lowercase();
            let mut out_tok: i64 = match q.as_str() { "low" => 1100, "medium" => 4300, _ => 8000 };
            let sz = if truthy(bget(body, "size")) { py_str(&body["size"]) } else { String::new() };
            if let Some(m) = RE_PX.captures(&sz) {
                let px = (m[1].parse::<i64>().unwrap_or(0) * m[2].parse::<i64>().unwrap_or(0)) as f64 / 1_572_864.0;
                out_tok = ((out_tok as f64) * if px > 1.0 { px } else { 1.0 }) as i64;
            }
            let refs = bget(body, "input_references").as_array().map(|a| a.len()).unwrap_or(0) as f64;
            let prompt = (if truthy(bget(body, "prompt")) { py_str(&body["prompt"]).chars().count() } else { 0 }) as f64 / 3.0 + 50.0;
            ((n as f64) * (out_tok as f64) * t("img_out") + refs * 1600.0 * t("img_in") + prompt * t("text_in")) / 1e6
        }
        "speech" => {
            let pc = mp.get("per_char").map(numv).unwrap_or(0.0);
            let c = max1(chars as f64);
            if pc != 0.0 {
                return pc * c;
            }
            (c / 3.0 * t("text_in") + c / 14.0 * 21.0 * 1.5 * t("audio_out")) / 1e6
        }
        "transcription" => {
            let s = max1(secs);
            mp.get("per_second").map(numv).unwrap_or(0.0) * s + mp.get("per_mtok_out").map(numv).unwrap_or(0.0) * s * 5.0 / 1e6
        }
        _ => 0.0,
    }
}

/// Routen-Spalten, die von der Vorlage übernommen werden (Fähigkeiten, keine Preise).
const LIKE_CAPS: &[&str] = &["reasoning_caps", "implicit_cache", "upstream_api", "max_prompt", "no_images", "max_images", "max_body", "params"];
/// Nur bei identischen Grundpreisen: Langkontext- und Tier-Tarif der Vorlage.
const LIKE_PRICED: &[&str] = &["long_threshold", "price_in_long", "price_out_long", "price_cache_read_long", "price_cache_write_long", "tier_rates"];

/// Direkt-Text-Tabelle eines Anbieters abgleichen: gelistet → Modell + Route (offizieller Preis), nicht gelistet → Route aus.
pub(crate) fn sync_text_table(p: &Row, author: &str, table: &[OaiText], ids: &std::collections::HashSet<String>, res: &mut Map<String, Value>) {
    use super::synccommon::switch_off;
    for t in table {
        let slug = format!("{author}/{}", t.id);
        let r = db::q1(
            "SELECT r.id, r.enabled, r.sync_off FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug=? AND r.provider_id=?",
            &[&slug, &p.i64("id")],
        );
        if !ids.contains(t.id) {
            if let Some(r) = r.filter(|r| r.bool("enabled")) {
                switch_off(r.i64("id"));
                bump(res, "off", 1);
            }
            continue;
        }
        // Vorlage: Route beim selben Anbieter + ihr Modell
        let lr = t.like.and_then(|l| db::q1("SELECT * FROM routes WHERE provider_id=? AND upstream_model=? AND (media_pricing IS NULL OR media_pricing='')", &[&p.i64("id"), &l]));
        if t.like.is_some() && lr.is_none() {
            continue; // Vorlage fehlt → lieber nichts anlegen als mit falschen Fähigkeiten/Tarifen
        }
        let lm = lr.as_ref().and_then(|r| db::q1("SELECT * FROM models WHERE id=?", &[&r.i64("model_id")]));
        let mdb = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
            None => {
                let im = if t.input.is_empty() { lm.as_ref().map(|m| m.str("input_modalities").to_string()).unwrap_or_else(|| "text".into()) } else { t.input.to_string() };
                let sp: Value = if t.params.is_empty() { lm.as_ref().and_then(|m| m.get("supported_params").cloned()).unwrap_or(Value::Null) } else { Value::from(t.params) };
                let ri = lm.as_ref().and_then(|m| m.get("reasoning_info").cloned()).unwrap_or(Value::Null);
                let (spb, rib) = (crate::openrouter::util::sqlv(&sp), crate::openrouter::util::sqlv(&ri));
                let id = db::ex(
                    "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities, supported_params, reasoning_info) VALUES(?,?,?,?,1,?,?,?,?,?)",
                    &[&slug, &t.name, &author, &t.desc, &crate::openrouter::util::now(), &"text", &im, spb.as_ref(), rib.as_ref()],
                );
                bump(res, "new_models", 1);
                id
            }
            Some(m) => m.i64("id"),
        };
        let lv = |k: &str| lr.as_ref().and_then(|r| r.get(k).cloned()).unwrap_or(Value::Null);
        let cx: Value = if t.ctx != 0 { t.ctx.into() } else { lv("context_length") };
        let mo: Value = if t.max_out != 0 { t.max_out.into() } else { lv("max_output") };
        let (pi, po, cr, cw, ao) = (t.price_in, t.price_out, t.cache_read, t.cache_write, t.audio_ok);
        let rid = if let Some(r) = r {
            let (cxb, mob) = (crate::openrouter::util::sqlv(&cx), crate::openrouter::util::sqlv(&mo));
            db::ex(
                "UPDATE routes SET price_in=?, price_out=?, price_cache_read=?, price_cache_write=?, context_length=?, max_output=?, audio_ok=?, enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL WHERE id=?",
                &[&pi, &po, &cr, &cw, cxb.as_ref(), mob.as_ref(), &ao, &r.i64("id")],
            );
            r.i64("id")
        } else {
            let (cxb, mob) = (crate::openrouter::util::sqlv(&cx), crate::openrouter::util::sqlv(&mo));
            db::ex(
                "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, price_in, price_out, price_cache_read, price_cache_write, context_length, max_output, audio_ok) VALUES(?,?,?,0,1,?,?,?,?,?,?,?)",
                &[&mdb, &p.i64("id"), &t.id, &pi, &po, &cr, &cw, cxb.as_ref(), mob.as_ref(), &ao],
            )
        };
        if let Some(l) = &lr {
            let same = (l.f64("price_in") - pi).abs() < 1e-9 && (l.f64("price_out") - po).abs() < 1e-9;
            let cols: Vec<&str> = LIKE_CAPS.iter().chain(LIKE_PRICED.iter()).copied().collect();
            let vals: Vec<Value> = cols.iter().map(|c| if same || LIKE_CAPS.contains(c) { lv(c) } else { Value::Null }).collect();
            let boxed: Vec<_> = vals.iter().map(crate::openrouter::util::sqlv).collect();
            let sql = format!("UPDATE routes SET {} WHERE id=?", cols.iter().map(|c| format!("{c}=?")).collect::<Vec<_>>().join(", "));
            let mut args: Vec<&dyn rusqlite::ToSql> = boxed.iter().map(|b| b.as_ref()).collect();
            args.push(&rid);
            db::ex(&sql, &args);
        }
        bump(res, "routes", 1);
    }
}

/// OpenAI-Medienrouten: Modell-Liste (kostenlos) ∩ Preistabelle → Routen am direkten Provider; weg → aus.
pub async fn sync_openai(client: &reqwest::Client, provider_id: Option<i64>) -> Map<String, Value> {
    use super::synccommon::*;
    let mut res = res0();
    for p in providers_like("base_url LIKE '%api.openai.com%'", provider_id) {
        let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
        let Some(ids) = openai_style_ids(client, &p, &hdr).await.filter(|s| !s.is_empty()) else { continue };
        sync_text_table(&p, "openai", OPENAI_TEXT, &ids, &mut res);
        let pid = p.i64("id");
        let old = old_routes(pid, "openai");
        let mut seen = std::collections::HashSet::new();
        for (mid, base) in OPENAI_MEDIA.iter() {
            if !ids.contains(*mid) {
                continue;
            }
            let mut mp = base.as_object().cloned().unwrap_or_default();
            mp.insert("api".into(), Value::from("openai"));
            mp.insert("checked".into(), Value::from(OPENAI_CHECKED));
            let kind = mp.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
            let js = dumps_sorted(&Value::Object(mp));
            if let Some(o) = old.get(*mid) {
                update_media(o.i64("id"), &js);
                seen.insert(o.i64("id"));
            } else {
                let slug = format!("openai/{mid}");
                let m = db::q1("SELECT id, output_modalities FROM models WHERE slug=?", &[&slug]);
                if let Some(m) = &m {
                    let om = m.str("output_modalities");
                    if !om.is_empty() && om != kind {
                        continue; // gleicher Name, andere Art → nie umstempeln
                    }
                }
                let mid_db = match m {
                    None => {
                        let id = db::ex(
                            "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities) VALUES(?,?,?,?,1,?,?,?)",
                            &[&slug, &format!("OpenAI: {mid}"), &"openai", &"", &crate::openrouter::util::now(), &kind, &oai_in(&kind).unwrap_or("")],
                        );
                        bump(&mut res, "new_models", 1);
                        id
                    }
                    Some(m) => {
                        if m.str("output_modalities").is_empty() {
                            db::ex("UPDATE models SET output_modalities=? WHERE id=?", &[&kind, &m.i64("id")]);
                        }
                        m.i64("id")
                    }
                };
                seen.insert(insert_media(mid_db, pid, mid, &js));
            }
            bump(&mut res, "routes", 1);
        }
        off_unseen(&old, &seen, &mut res);
    }
    res
}
