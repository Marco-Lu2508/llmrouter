//! Qwen Token Plan (Abo) – Medien über die native DashScope-API des Plans (nicht OpenAI-kompatibel):
//! Bilder (`multimodal-generation`, synchron), Videos (`video-synthesis`, asynchroner Task + `GET /tasks/{id}`),
//! Sprachausgabe (`SpeechSynthesizer`), Spracherkennung (`multimodal-generation` mit `input_audio`).
//!
//! Basis ist der Host der Provider-URL (`https://token-plan.maas.qwencloudapi.com/compatible-mode/v1` →
//! `https://token-plan.maas.qwencloudapi.com/api/v1/…`), Key = Plan-Key (Bearer).
//!
//! Abgerechnet wird immer zum regulären Listenpreis des Anbieters (Stand 12.12.2026, feste Tabelle `TP_MEDIA`) –
//! das Abo verbraucht Credits in gleicher Größenordnung; Aktionspreise geben wir nicht weiter, fehlende Stufen werden
//! zur nächsthöheren Stufe abgerechnet (lieber zu teuer). Routen legt `sync()` an (Provider-Sync-Schleife).
use serde_json::{Map, Value, json};

use super::build::{data_url_bytes, url_of, urls_of};
use super::py::{b64_enc, bget, int_or, numv, py_float, py_str, truthy};
use super::{FETCH_LIMIT, Req, fetch_bytes, mp_of};
use crate::db::{self, Row, RowExt};

pub const API: &str = "dashscope";
pub const PROVIDER: &str = "qwen-tokenplan";

type R<T> = Result<T, String>;

/// Ein Medien-Modell des Plans: Upstream-ID, Art, Katalog-Modelle, die die Route bekommen (erstes fehlt → anlegen).
pub struct TpMedia {
    pub ds: &'static str,
    pub kind: &'static str,
    pub slugs: &'static [&'static str],
    /// (Name, Beschreibung, input_modalities) für ein neu anzulegendes Katalog-Modell `slugs[0]`.
    pub new_model: Option<(&'static str, &'static str, &'static str)>,
}

pub const TP_MEDIA: &[TpMedia] = &[
    TpMedia { ds: "qwen-image-3.0-pro", kind: "image", slugs: &["qwen/qwen-image-3-pro"], new_model: None },
    TpMedia {
        ds: "wan2.7-image",
        kind: "image",
        slugs: &["alibaba/wan-2.7-image"],
        new_model: Some((
            "Alibaba: Wan 2.7 Image",
            "Wan 2.7 Image von Alibaba: Text-zu-Bild und Bildbearbeitung mit bis zu 9 Referenzbildern, Ausgabe in 1K oder 2K.",
            "text,image",
        )),
    },
    TpMedia {
        ds: "wan2.7-image-pro",
        kind: "image",
        slugs: &["alibaba/wan-2.7-image-pro"],
        new_model: Some((
            "Alibaba: Wan 2.7 Image Pro",
            "Wan 2.7 Image Pro von Alibaba: höhere Qualität, Text-zu-Bild bis 4K, Bildbearbeitung mit bis zu 9 Referenzbildern (bis 2K).",
            "text,image",
        )),
    },
    TpMedia { ds: "wan3.0-video", kind: "video", slugs: &["alibaba/wan-3.0"], new_model: None },
    TpMedia { ds: "happyhorse-1.1", kind: "video", slugs: &["alibaba/happyhorse-1.1"], new_model: None },
    TpMedia { ds: "happywan", kind: "video", slugs: &["alibaba/happywan"], new_model: None },
    TpMedia { ds: "qwen-audio-3.0-tts-plus", kind: "speech", slugs: &["qwen/qwen-audio-3.0-tts-plus"], new_model: None },
    TpMedia {
        ds: "qwen-audio-3.0-asr-flash",
        kind: "transcription",
        slugs: &["qwen/qwen-audio-3.0-asr-flash"],
        new_model: Some((
            "Qwen: Qwen-Audio-3.0-ASR Flash",
            "Spracherkennung von Qwen (Juni 2026): 30 Sprachen, chinesische Dialekte, Satzzeichen und Zahlen-Normalisierung; Audio bis 5 Minuten.",
            "audio",
        )),
    },
];

const IMG_AR: &[&str] = &["1:1", "1:2", "1:4", "2:1", "2:3", "3:2", "3:4", "4:1", "4:3", "4:5", "5:4", "9:16", "16:9"];
const HH_AR: &[&str] = &["16:9", "9:16", "1:1", "4:3", "3:4", "4:5", "5:4", "9:21", "21:9"];
const WAN_AR: &[&str] = &["adaptive", "21:9", "16:9", "4:3", "1:1", "3:4", "9:16"];

fn range(a: i64, b: i64) -> Vec<i64> {
    (a..=b).collect()
}

fn img_params(n_max: i64, refs_max: i64, res: &[&str]) -> Value {
    json!({"aspect_ratio": {"type": "enum", "values": IMG_AR}, "input_references": {"type": "range", "min": 0, "max": refs_max},
           "n": {"type": "range", "min": 1, "max": n_max}, "resolution": {"type": "enum", "values": res}, "seed": {"type": "boolean"}})
}

fn sec_skus(p480: f64, p720: f64, p1080: f64, input_video: bool) -> Value {
    let mut m = Map::new();
    for (r, p) in [("480p", p480), ("720p", p720), ("1080p", p1080)] {
        m.insert(format!("duration_seconds_{r}"), json!({"price": p, "unit": "second"}));
        if input_video {
            m.insert(format!("input_video_seconds_{r}"), json!({"price": p, "unit": "second"}));
        }
    }
    Value::Object(m)
}

/// Preisliste (`routes.media_pricing`) im selben Format wie die übrigen Medien-Routen, plus `api`/`ds`.
pub fn pricing_of(e: &TpMedia) -> Value {
    let mut v = match e.ds {
        // Listenpreise QwenCloud International (= OpenRouter-Endpoint „alibaba“ ohne Gebühr)
        "qwen-image-3.0-pro" => json!({"kind": "image", "items": [
            {"billable": "input_image", "price": 0.003, "unit": "image", "variant": null},
            {"billable": "output_image", "price": 0.04, "unit": "image", "variant": "1k"},
            {"billable": "output_image", "price": 0.075, "unit": "image", "variant": "2k"}], "params": img_params(6, 3, &["1K", "2K"])}),
        "wan2.7-image" => json!({"kind": "image", "items": [{"billable": "output_image", "price": 0.03, "unit": "image", "variant": null}],
                                 "params": img_params(4, 9, &["1K", "2K"])}),
        "wan2.7-image-pro" => json!({"kind": "image", "items": [{"billable": "output_image", "price": 0.075, "unit": "image", "variant": null}],
                                     "params": img_params(4, 9, &["1K", "2K", "4K"])}),
        "wan3.0-video" => json!({"kind": "video", "aspect_ratios": WAN_AR, "audio": true, "durations": range(2, 30),
                                 "frame_images": ["first_frame", "last_frame"], "resolutions": ["480p", "720p", "1080p"], "seed": true,
                                 "max_refs": 9, "skus": sec_skus(0.05, 0.10, 0.20, false)}),
        // 480p hat keinen eigenen veröffentlichten Preis → wie 720p (lieber zu teuer)
        "happyhorse-1.1" => json!({"kind": "video", "aspect_ratios": HH_AR, "audio": null, "durations": range(3, 15),
                                   "frame_images": ["first_frame"], "resolutions": ["480p", "720p", "1080p"], "seed": true, "max_refs": 9,
                                   "skus": sec_skus(0.0988, 0.0988, 0.1278, false)}),
        "happywan" => json!({"kind": "video", "aspect_ratios": WAN_AR, "audio": true, "durations": range(2, 45),
                             "frame_images": ["first_frame", "last_frame"], "resolutions": ["480p", "720p", "1080p"], "seed": true,
                             "max_refs": 50, "skus": sec_skus(0.05, 0.10, 0.20, true)}),
        "qwen-audio-3.0-tts-plus" => json!({"kind": "speech", "per_char": 0.00002, "per_second": null,
                                            "params": {"response_format": ["mp3", "wav", "pcm", "opus"],
                                                       "voice": ["longanhuan_v3.6", "longanlingxin", "longanlufeng"]}}),
        "qwen-audio-3.0-asr-flash" => json!({"kind": "transcription", "per_second": 0.000035}),
        _ => json!({"kind": e.kind}),
    };
    v["api"] = json!(API);
    v["passthrough"] = json!([]);
    v
}

/// `scheme://host[:port]` der Provider-URL.
pub fn host(route: &Row) -> String {
    let base = route.str("base_url");
    match url::Url::parse(base) {
        Ok(u) => {
            let mut h = format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""));
            if let Some(p) = u.port() {
                h.push_str(&format!(":{p}"));
            }
            h
        }
        Err(_) => base.trim_end_matches('/').to_string(),
    }
}

/// Erlaubter Präfix für Requests mit unserem Key.
pub fn api_prefix(route: &Row) -> String {
    format!("{}/api/v1/", host(route))
}

fn sfield(body: &Value, k: &str) -> String {
    let v = bget(body, k);
    if truthy(v) { py_str(v) } else { String::new() }
}

fn pmax(mp: &Map<String, Value>, k: &str) -> Option<i64> {
    mp.get("params").and_then(|p| p.get(k)).and_then(|r| r.get("max")).and_then(Value::as_i64)
}

fn enum_vals(mp: &Map<String, Value>, k: &str) -> Vec<String> {
    mp.get("params").and_then(|p| p.get(k)).and_then(|r| r.get("values").or(Some(r))).and_then(Value::as_array)
        .map(|a| a.iter().map(py_str).collect()).unwrap_or_default()
}

fn ar_of(s: &str) -> Option<(f64, f64)> {
    let (a, b) = s.split_once(':')?;
    let (a, b) = (a.trim().parse::<f64>().ok()?, b.trim().parse::<f64>().ok()?);
    (a > 0.0 && b > 0.0).then_some((a, b))
}

/// Seitenverhältnis + Kantenlänge der Stufe (1K/2K/4K) → `B*H` (Vielfaches von 16, Fläche ≤ Stufe²).
fn dims(ar: (f64, f64), side: f64) -> String {
    let area = side * side;
    let w = (area * ar.0 / ar.1).sqrt();
    let h = w * ar.1 / ar.0;
    let r16 = |x: f64| ((x / 16.0).floor() * 16.0).max(256.0) as i64;
    format!("{}*{}", r16(w), r16(h))
}

fn side_of(res: &str) -> Option<f64> {
    match res.to_uppercase().as_str() {
        "1K" => Some(1024.0),
        "2K" => Some(2048.0),
        "4K" => Some(4096.0),
        _ => None,
    }
}

static RE_PX: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^\s*(\d{3,5})\s*[x*×]\s*(\d{3,5})\s*$").expect("regex"));

fn build_image(route: &Row, mp: &Map<String, Value>, body: &Value) -> R<Req> {
    let ds = route.str("upstream_model");
    let prompt = sfield(body, "prompt");
    if prompt.trim().is_empty() {
        return Err("Feld 'prompt' fehlt".into());
    }
    let refs = urls_of(body, "input_references");
    if let Some(mx) = pmax(mp, "input_references")
        && refs.len() as i64 > mx
    {
        return Err(format!("Höchstens {mx} Referenzbilder (input_references)"));
    }
    let mut content = vec![json!({"text": prompt})];
    content.extend(refs.iter().map(|u| json!({"image": u})));
    let mut p = Map::new();
    let n = int_or(bget(body, "n"), 1).map_err(|e| e.to_string())?;
    let nmax = pmax(mp, "n").unwrap_or(4);
    if !(1..=nmax).contains(&n) {
        return Err(format!("n muss zwischen 1 und {nmax} liegen"));
    }
    if n != 1 {
        p.insert("n".into(), json!(n));
    }
    let res = sfield(body, "resolution");
    let resolutions = enum_vals(mp, "resolution");
    if !res.is_empty() && !resolutions.iter().any(|r| r.eq_ignore_ascii_case(&res)) {
        return Err(format!("resolution '{res}' – erlaubt: {}", resolutions.join(", ")));
    }
    let size = sfield(body, "size");
    let ar = sfield(body, "aspect_ratio");
    if let Some(c) = RE_PX.captures(&size) {
        p.insert("size".into(), json!(format!("{}*{}", &c[1], &c[2])));
    } else if !size.is_empty() && side_of(&size).is_none() {
        return Err(format!("size '{size}' – erwartet BREITExHÖHE, z. B. 1024x1024"));
    } else {
        let tier = if !res.is_empty() { res.clone() } else { size.clone() };
        match (ar_of(&ar), side_of(&tier)) {
            (Some(a), s) => {
                p.insert("size".into(), json!(dims(a, s.unwrap_or(if ds.starts_with("wan") { 2048.0 } else { 1024.0 }))));
            }
            (None, Some(_)) if ds.starts_with("wan") => {
                p.insert("size".into(), json!(tier.to_uppercase()));
            }
            (None, Some(s)) => {
                p.insert("size".into(), json!(dims((1.0, 1.0), s)));
            }
            (None, None) if !ar.is_empty() => return Err(format!("aspect_ratio '{ar}' – erwartet z. B. 16:9")),
            _ => {}
        }
    }
    if truthy(bget(body, "seed")) {
        p.insert("seed".into(), json!(int_or(bget(body, "seed"), 0).map_err(|e| e.to_string())?));
    }
    let neg = sfield(body, "negative_prompt");
    if !neg.is_empty() && ds.starts_with("qwen-image") {
        p.insert("negative_prompt".into(), json!(neg));
    }
    p.insert("watermark".into(), json!(false));
    if ds.starts_with("qwen-image-3") {
        p.insert("response_format".into(), json!("b64_json")); // Bild direkt in der Antwort, kein zweiter Abruf
    }
    let b = json!({"model": ds, "input": {"messages": [{"role": "user", "content": content}]}, "parameters": p});
    Ok(Req::json(format!("{}/api/v1/services/aigc/multimodal-generation/generation", host(route)), b))
}

/// HappyHorse hat je Eingabe ein eigenes Modell: Startbild → i2v, Referenzbilder → r2v, sonst t2v.
pub fn video_model(route: &Row, body: &Value) -> String {
    let ds = route.str("upstream_model");
    if ds != "happyhorse-1.1" {
        return ds.to_string();
    }
    let has_first = bget(body, "frame_images").as_array().is_some_and(|a| !a.is_empty());
    let has_refs = !urls_of(body, "input_references").is_empty();
    format!("{ds}-{}", if has_first { "i2v" } else if has_refs { "r2v" } else { "t2v" })
}

fn build_video(route: &Row, mp: &Map<String, Value>, body: &Value) -> R<Req> {
    let model = video_model(route, body);
    let hh = model.starts_with("happyhorse");
    let frames: Vec<Value> = bget(body, "frame_images").as_array().cloned().unwrap_or_default();
    let ft = |f: &Value| if truthy(bget(f, "frame_type")) { py_str(&f["frame_type"]) } else { "first_frame".to_string() };
    let refs = urls_of(body, "input_references");
    let mut media: Vec<Value> = Vec::new();
    for f in &frames {
        let t = ft(f);
        let allowed: Vec<String> = mp.get("frame_images").and_then(Value::as_array).map(|a| a.iter().map(py_str).collect()).unwrap_or_default();
        if !allowed.contains(&t) {
            return Err(format!("frame_type '{t}' wird von diesem Modell nicht unterstützt"));
        }
        let Some(u) = url_of(f).filter(|u| !u.is_empty()) else { return Err("frame_images: Bild-URL fehlt".into()) };
        media.push(json!({"type": t, "url": u}));
    }
    if !frames.is_empty() && !refs.is_empty() {
        return Err("Start-/Endbild und Referenzbilder lassen sich nicht kombinieren".into());
    }
    let max_refs = mp.get("max_refs").and_then(Value::as_i64).unwrap_or(9);
    if refs.len() as i64 > max_refs {
        return Err(format!("Höchstens {max_refs} Referenzbilder (input_references)"));
    }
    media.extend(refs.iter().map(|u| json!({"type": "reference_image", "url": u})));
    let prompt = sfield(body, "prompt");
    if prompt.trim().is_empty() && media.is_empty() {
        return Err("Feld 'prompt' fehlt".into());
    }
    let mut input = Map::new();
    if !prompt.is_empty() {
        input.insert("prompt".into(), json!(prompt));
    }
    if !media.is_empty() {
        input.insert("media".into(), Value::Array(media));
    }
    let mut p = Map::new();
    let res = sfield(body, "resolution").to_lowercase();
    if !res.is_empty() {
        let ok: Vec<String> = mp.get("resolutions").and_then(Value::as_array).map(|a| a.iter().map(py_str).collect()).unwrap_or_default();
        if !ok.contains(&res) {
            return Err(format!("resolution '{res}' – erlaubt: {}", ok.join(", ")));
        }
        p.insert("resolution".into(), json!(res.to_uppercase()));
    }
    if truthy(bget(body, "duration")) {
        let d = py_float(bget(body, "duration")).unwrap_or(0.0);
        let ds: Vec<i64> = mp.get("durations").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
        if d.fract() != 0.0 || !ds.contains(&(d as i64)) {
            return Err(format!("duration {d} s – erlaubt: {}–{} s", ds.first().unwrap_or(&0), ds.last().unwrap_or(&0)));
        }
        p.insert("duration".into(), json!(d as i64));
    }
    let ar = sfield(body, "aspect_ratio");
    let i2v = model.ends_with("-i2v");
    if !ar.is_empty() && !i2v {
        let ok: Vec<String> = mp.get("aspect_ratios").and_then(Value::as_array).map(|a| a.iter().map(py_str).collect()).unwrap_or_default();
        if !ok.contains(&ar) {
            return Err(format!("aspect_ratio '{ar}' – erlaubt: {}", ok.join(", ")));
        }
        p.insert("ratio".into(), json!(ar));
    }
    let ga = bget(body, "generate_audio");
    if !ga.is_null() && !hh {
        p.insert("audio".into(), json!(truthy(ga)));
    }
    if truthy(bget(body, "seed")) {
        p.insert("seed".into(), json!(int_or(bget(body, "seed"), 0).map_err(|e| e.to_string())?));
    }
    p.insert("watermark".into(), json!(false));
    let b = json!({"model": model, "input": input, "parameters": p});
    let mut r = Req::json(format!("{}/api/v1/services/aigc/video-generation/video-synthesis", host(route)), b);
    r.headers.push(("X-DashScope-Async".into(), "enable".into()));
    Ok(r)
}

fn speech_fmt(body: &Value) -> String {
    let rf = sfield(body, "response_format").to_lowercase();
    if rf.is_empty() { "mp3".into() } else { rf }
}

fn build_speech(route: &Row, mp: &Map<String, Value>, body: &Value) -> R<Req> {
    let text = if truthy(bget(body, "input")) { py_str(&body["input"]) } else { String::new() };
    if text.trim().is_empty() {
        return Err("Feld 'input' fehlt".into());
    }
    let fmt = speech_fmt(body);
    let fmts = mp.get("params").and_then(|p| p.get("response_format")).and_then(Value::as_array).map(|a| a.iter().map(py_str).collect::<Vec<_>>()).unwrap_or_default();
    if !fmts.contains(&fmt) {
        return Err(format!("response_format '{fmt}' – erlaubt: {}", fmts.join(", ")));
    }
    let voices = mp.get("params").and_then(|p| p.get("voice")).and_then(Value::as_array).map(|a| a.iter().map(py_str).collect::<Vec<_>>()).unwrap_or_default();
    let voice = {
        let v = sfield(body, "voice");
        if v.is_empty() { voices.first().cloned().unwrap_or_else(|| "longanhuan_v3.6".into()) } else { v }
    };
    let b = json!({"model": route.str("upstream_model"), "input": {"text": text, "voice": voice, "format": fmt}});
    Ok(Req::json(format!("{}/api/v1/services/audio/tts/SpeechSynthesizer", host(route)), b))
}

fn audio_mime(fmt: &str) -> String {
    match fmt {
        "mp3" | "mpeg" | "mpga" => "audio/mpeg".into(),
        "m4a" | "mp4" => "audio/mp4".into(),
        "wav" => "audio/wav".into(),
        "ogg" => "audio/ogg".into(),
        "opus" => "audio/opus".into(),
        "webm" => "audio/webm".into(),
        "flac" => "audio/flac".into(),
        "aac" => "audio/aac".into(),
        "amr" => "audio/amr".into(),
        other => format!("audio/{other}"),
    }
}

fn build_stt(route: &Row, body: &Value, audio: super::build::Audio<'_>) -> R<Req> {
    let Some((raw, fmt)) = audio else { return Err("Audiodatei fehlt".into()) };
    let fmt = if fmt.is_empty() { "mp3".to_string() } else { fmt.to_lowercase() };
    let data = format!("data:{};base64,{}", audio_mime(&fmt), b64_enc(raw));
    let mut p = Map::new();
    p.insert("format".into(), json!(if fmt == "mpga" || fmt == "mpeg" { "mp3".to_string() } else { fmt.clone() }));
    let lang = sfield(body, "language");
    if !lang.is_empty() {
        p.insert("language_hints".into(), json!([lang]));
    }
    let b = json!({"model": route.str("upstream_model"),
                   "input": {"messages": [{"role": "user", "content": [{"type": "input_audio", "input_audio": {"data": data}}]}]},
                   "parameters": p});
    Ok(Req::json(format!("{}/api/v1/services/aigc/multimodal-generation/generation", host(route)), b))
}

/// OpenAI/OpenRouter-Body → DashScope-Request. `Err` = passt nicht (400).
pub fn ds_build(route: &Row, kind: &str, body: &Value, audio: super::build::Audio<'_>) -> R<Req> {
    let mp = mp_of(route);
    match kind {
        "image" => build_image(route, &mp, body),
        "video" => build_video(route, &mp, body),
        "speech" => build_speech(route, &mp, body),
        "transcription" => build_stt(route, body, audio),
        _ => Err(format!("{kind} gibt es beim Token Plan nicht")),
    }
}

fn items(mp: &Map<String, Value>, billable: &str) -> Vec<(Option<String>, f64)> {
    mp.get("items").and_then(Value::as_array).into_iter().flatten()
        .filter(|i| bget(i, "billable").as_str() == Some(billable))
        .map(|i| (bget(i, "variant").as_str().map(str::to_lowercase), numv(bget(i, "price"))))
        .collect()
}

fn max_price(xs: &[(Option<String>, f64)]) -> f64 {
    xs.iter().map(|x| x.1).fold(0.0, f64::max)
}

/// Preis eines Ausgabebilds für eine Stufe (1k/2k); unbekannt → teuerste Stufe.
fn out_price(mp: &Map<String, Value>, tier: Option<&str>) -> f64 {
    let outs = items(mp, "output_image");
    tier.and_then(|t| outs.iter().find(|x| x.0.as_deref() == Some(t)).map(|x| x.1))
        .or_else(|| outs.iter().find(|x| x.0.is_none()).map(|x| x.1))
        .unwrap_or_else(|| max_price(&outs))
}

/// Bild-Stufe aus dem Request: 1K → 1k, 2K/4K → 2k (Fläche > 2,25 MP), Größe B×H → nach Fläche; sonst unbekannt.
fn tier_of(body: &Value) -> Option<&'static str> {
    let size = sfield(body, "size");
    if let Some(c) = RE_PX.captures(&size) {
        let a = c[1].parse::<f64>().unwrap_or(0.0) * c[2].parse::<f64>().unwrap_or(0.0);
        return Some(if a > 2_250_000.0 { "2k" } else { "1k" });
    }
    let res = { let r = sfield(body, "resolution"); if r.is_empty() { size } else { r } };
    match side_of(&res) {
        Some(s) if s * s > 2_250_000.0 => Some("2k"),
        Some(_) => Some("1k"),
        None => None,
    }
}

fn sku(mp: &Map<String, Value>, prefix: &str, res: &str) -> f64 {
    let skus = mp.get("skus").and_then(Value::as_object).cloned().unwrap_or_default();
    let hit = skus.get(&format!("{prefix}_{res}")).map(|v| numv(bget(v, "price")));
    hit.unwrap_or_else(|| skus.iter().filter(|(k, _)| k.starts_with(prefix)).map(|(_, v)| numv(bget(v, "price"))).fold(0.0, f64::max))
}

/// Video-Auflösung des Requests; ohne Angabe nimmt der Anbieter 1080P.
fn video_res(body: &Value) -> String {
    let r = sfield(body, "resolution").to_lowercase();
    if r.is_empty() { "1080p".into() } else { r }
}

fn video_secs(mp: &Map<String, Value>, body: &Value) -> f64 {
    let d = py_float(bget(body, "duration")).unwrap_or(0.0);
    if d > 0.0 {
        return d;
    }
    // „-1“/fehlend: der Anbieter wählt (wan/happywan) bzw. 5 s (HappyHorse) → längste mögliche Dauer als Obergrenze
    mp.get("durations").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_f64).fold(0.0, f64::max).max(5.0)
}

/// Obergrenze vor dem Request ($).
pub fn ds_estimate(mp: &Map<String, Value>, kind: &str, body: &Value, secs: f64, chars: i64) -> f64 {
    match kind {
        "image" => {
            let n = int_or(bget(body, "n"), 1).unwrap_or(1).max(1) as f64;
            let refs = urls_of(body, "input_references").len() as f64;
            n * out_price(mp, tier_of(body)) + refs * max_price(&items(mp, "input_image"))
        }
        "video" => sku(mp, "duration_seconds", &video_res(body)) * video_secs(mp, body),
        "speech" => mp.get("per_char").map(numv).unwrap_or(0.0) * chars.max(1) as f64,
        "transcription" => mp.get("per_second").map(numv).unwrap_or(0.0) * secs.max(1.0),
        _ => 0.0,
    }
}

fn u_f(u: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter().find_map(|k| py_float(bget(u, k)).filter(|x| *x > 0.0))
}

/// Exakte Kosten eines Bild-Requests aus `usage` (qwen-image-3: output_/input_image_count + *_type; wan: image_count).
pub fn image_cost(route: &Row, d: &Value, n_got: usize) -> f64 {
    let mp = mp_of(route);
    let u = bget(d, "usage");
    if let Some(n) = u_f(u, &["output_image_count"]) {
        let tier = py_str(bget(u, "output_image_type")).to_lowercase();
        let t = if tier.ends_with("2k") { Some("2k") } else if tier.ends_with("1k") { Some("1k") } else { None };
        let inp = u_f(u, &["input_image_count"]).unwrap_or(0.0) * max_price(&items(&mp, "input_image"));
        return n * out_price(&mp, t) + inp;
    }
    let n = u_f(u, &["image_count"]).unwrap_or(n_got as f64);
    let tier = match (u_f(u, &["width"]), u_f(u, &["height"])) {
        (Some(w), Some(h)) => Some(if w * h > 2_250_000.0 { "2k" } else { "1k" }),
        _ => None,
    };
    n * out_price(&mp, tier)
}

/// Bilder der Antwort (`output.choices[].message.content[].image`: Data-URL oder https-URL) → [{b64_json, media_type}].
pub async fn images(client: &reqwest::Client, d: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for c in bget(bget(d, "output"), "choices").as_array().into_iter().flatten() {
        for part in bget(bget(c, "message"), "content").as_array().into_iter().flatten() {
            let Some(u) = part.get("image").and_then(Value::as_str) else { continue };
            let got = match data_url_bytes(u) {
                Some(x) => Some(x),
                None => fetch_bytes(client, u, FETCH_LIMIT).await,
            };
            if let Some((raw, ct)) = got {
                let mt = super::reply::image_media_type(&ct).unwrap_or_else(|| "image/png".to_string());
                out.push(json!({"b64_json": b64_enc(&raw), "media_type": mt}));
            }
        }
    }
    out
}

/// Audio der TTS-Antwort (`output.audio.data` Base64 oder `output.audio.url`).
pub async fn speech_audio(client: &reqwest::Client, d: &Value, body: &Value) -> Option<(Vec<u8>, String)> {
    let a = bget(bget(d, "output"), "audio");
    let ct = match speech_fmt(body).as_str() {
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "pcm" => "audio/pcm",
        "opus" => "audio/ogg",
        _ => "application/octet-stream",
    }
    .to_string();
    if let Some(s) = a.get("data").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return super::py::b64_py(s).map(|b| (b, ct));
    }
    let url = a.get("url").and_then(Value::as_str)?;
    let (b, got) = fetch_bytes(client, url, FETCH_LIMIT).await?;
    Some((b, if got.starts_with("audio/") { got } else { ct }))
}

pub fn speech_cost(route: &Row, d: &Value, chars: usize) -> f64 {
    let per = mp_of(route).get("per_char").map(numv).unwrap_or(0.0);
    per * u_f(bget(d, "usage"), &["characters"]).unwrap_or(chars as f64)
}

/// Erkannter Text (`output.text` bzw. `output.choices[0].message.content[0].text`).
pub fn stt_text(d: &Value) -> String {
    let o = bget(d, "output");
    if truthy(bget(o, "text")) {
        return py_str(&o["text"]);
    }
    let c = bget(o, "choices").as_array().and_then(|a| a.first()).map(|c| bget(bget(c, "message"), "content").clone()).unwrap_or(Value::Null);
    match c {
        Value::Array(a) => a.iter().filter_map(|p| p.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join(""),
        Value::String(s) => s,
        _ => String::new(),
    }
}

/// Abgerechnete Sekunden: die längere von Anbieter-Angabe und eigener Messung, angefangene Sekunde zählt.
pub fn stt_seconds(d: &Value, measured: f64) -> f64 {
    u_f(bget(d, "usage"), &["duration", "seconds"]).unwrap_or(0.0).max(measured).ceil().max(1.0)
}

pub fn stt_cost(route: &Row, secs: f64) -> f64 {
    mp_of(route).get("per_second").map(numv).unwrap_or(0.0) * secs
}

/// Task-ID aus der Antwort auf `video-synthesis`.
pub fn task_id(d: &Value) -> Option<String> {
    bget(bget(d, "output"), "task_id").as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

/// Kosten eines fertigen Video-Tasks: Sekunden (usage, sonst Request) × Preis der Auflösung (+ Eingabevideo-Sekunden).
pub fn video_cost(route: &Row, d: &Value, body: &Value) -> f64 {
    let mp = mp_of(route);
    let u = bget(d, "usage");
    let res = match u_f(u, &["SR", "resolution"]) {
        Some(sr) if sr >= 1000.0 => "1080p".to_string(),
        Some(sr) if sr >= 700.0 => "720p".to_string(),
        Some(_) => "480p".to_string(),
        None => video_res(body),
    };
    let secs = u_f(u, &["output_video_duration", "video_duration", "duration"]).unwrap_or_else(|| video_secs(&mp, body));
    let input = u_f(u, &["input_video_duration"]).unwrap_or(0.0);
    sku(&mp, "duration_seconds", &res) * secs + if input > 0.0 { sku(&mp, "input_video_seconds", &res) * input } else { 0.0 }
}

/// Status-URL eines Tasks.
pub fn task_url(route: &Row, task: &str) -> String {
    format!("{}/api/v1/tasks/{task}", host(route))
}

/// Token-Plan-Status → unser Video-Status.
pub fn task_status(d: &Value) -> &'static str {
    match bget(bget(d, "output"), "task_status").as_str().unwrap_or("") {
        "SUCCEEDED" => "completed",
        "FAILED" | "UNKNOWN" => "failed",
        "CANCELED" => "cancelled",
        "RUNNING" => "in_progress",
        _ => "pending",
    }
}

pub fn task_error(d: &Value) -> String {
    let o = bget(d, "output");
    let m = [bget(o, "message"), bget(d, "message"), bget(o, "code")].into_iter().find(|v| truthy(v)).map(py_str);
    m.unwrap_or_else(|| "Video-Erstellung beim Anbieter fehlgeschlagen".into())
}

fn bump(res: &mut Value, k: &str) {
    res[k] = json!(res.get(k).and_then(Value::as_i64).unwrap_or(0) + 1);
}

/// Medien-Routen des Token Plans anlegen/aktualisieren (idempotent). Fehlende Katalog-Modelle aus `new_model` anlegen,
/// abgeschaltete Routen bleiben aus (Admin-Entscheidung), Preislisten werden auf die Tabelle gezogen.
pub fn sync() -> Value {
    let mut res = json!({"new": 0, "updated": 0, "models": 0});
    let Some(p) = db::q1("SELECT id FROM providers WHERE name=?", &[&PROVIDER]) else { return res };
    let pid = p.i64("id");
    for e in TP_MEDIA {
        let mp = super::dumps_sorted(&pricing_of(e));
        for (i, slug) in e.slugs.iter().enumerate() {
            let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[slug]) {
                Some(m) => m.i64("id"),
                None => match (i, e.new_model) {
                    (0, Some((name, desc, im))) => {
                        let author = slug.split('/').next().unwrap_or("alibaba");
                        bump(&mut res, "models");
                        db::ex(
                            "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities) VALUES(?,?,?,?,1,?,?,?)",
                            &[slug, &name, &author, &desc, &crate::core::now_ts(), &e.kind, &im],
                        )
                    }
                    _ => continue, // Katalog-Modell (noch) nicht da – kommt mit dem nächsten Katalog-Abgleich
                },
            };
            match db::q1("SELECT id, media_pricing FROM routes WHERE provider_id=? AND model_id=? AND upstream_model=?", &[&pid, &mid, &e.ds]) {
                Some(r) => {
                    if r.str("media_pricing") != mp {
                        db::ex("UPDATE routes SET media_pricing=? WHERE id=?", &[&mp, &r.i64("id")]);
                        bump(&mut res, "updated");
                    }
                }
                None => {
                    db::ex(
                        "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, price_in, price_out, media_pricing) VALUES(?,?,?,0,1,0,0,?)",
                        &[&mid, &pid, &e.ds, &mp],
                    );
                    bump(&mut res, "new");
                    db::audit("direct_route_added", json!({"provider": PROVIDER, "model": slug, "upstream": e.ds, "kind": e.kind}), None);
                }
            }
        }
    }
    if res["new"].as_i64().unwrap_or(0) + res["models"].as_i64().unwrap_or(0) > 0 {
        crate::core::reset_caches();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dims_keep_area_and_ratio() {
        assert_eq!(dims((1.0, 1.0), 1024.0), "1024*1024");
        assert_eq!(dims((16.0, 9.0), 1024.0), "1360*768");
        assert_eq!(dims((9.0, 16.0), 2048.0), "1536*2720");
    }

    #[test]
    fn tiers() {
        assert_eq!(tier_of(&json!({"size": "2048x2048"})), Some("2k"));
        assert_eq!(tier_of(&json!({"size": "1024*1024"})), Some("1k"));
        assert_eq!(tier_of(&json!({"resolution": "2K"})), Some("2k"));
        assert_eq!(tier_of(&json!({})), None);
    }

    #[test]
    fn every_entry_has_prices() {
        for e in TP_MEDIA {
            let mp = pricing_of(e);
            let m = mp.as_object().cloned().unwrap_or_default();
            let est = ds_estimate(&m, e.kind, &json!({"prompt": "x", "duration": 5}), 10.0, 100);
            assert!(est > 0.0, "{} ohne Preis", e.ds);
            assert_eq!(mp["api"], API);
        }
    }
}
