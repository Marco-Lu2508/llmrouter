//! Meta (Muse Image: $0,01 pro geliefertem Bild, OpenAI-Images-API; Muse Voice Transcribe über /asr/transcribe) und Xiaomi
//! (MiMo-ASR über chat/completions).
//! Meta: dev.meta.ai/docs/pricing-rate-limits (2026-11-23); Xiaomi: mimo.mi.com (Stand 2026-11-18) – ASR 0,074 $/Audio-Stunde;
//! TTS „limited-time free“ → nicht angeboten (nie 0 $).
use std::collections::HashSet;

use serde_json::{json, Map, Value};

use super::build::{data_url_bytes, urls_of, Audio, R};
use super::py::{b64_enc, bget, bump, int_or, numv, py_str, s_or_empty, truthy};
use super::synccommon::*;
use super::{api_of, dumps_sorted, FilePart, Req};
use crate::db::{self, Row, RowExt};
use crate::openrouter::util::now;

/// (Modell-ID, Preisdaten, Aliase)
pub fn meta_media() -> Vec<(&'static str, Value, Vec<&'static str>)> {
    vec![("muse-image-1.0", json!({"kind": "image", "per_image": 0.01, "items": [{"billable": "output_image", "unit": "image", "price": 0.01}],
        "params": {"n": {"type": "range", "min": 1, "max": 4}, "input_references": {"type": "range", "min": 0, "max": 4}}}),
        vec!["meta/muse-image", "muse-image"]),
        // Muse Voice Transcribe: 0,18 $ pro Audio-Stunde (dev.meta.ai/docs/pricing-rate-limits, geprüft 2026-12-08), Meta zählt
        // volle Sekunden abgerundet – wir angefangene Sekunden (nie unter Einkauf). Upload: WAV mono 16 Bit, ≤ 10 min, ≤ 32 MB.
        ("muse-voice-transcribe-1.0", json!({"kind": "transcription", "per_second": 0.18 / 3600.0, "max_seconds": 600}), vec![])]
}

/// Text-Modelle, die (noch) nur Meta direkt hat. Muse Ember 1.1: dev.meta.ai (Blog + docs/muse-ember, geprüft 2026-12-08):
/// 0,07 $ / 0,35 $ / Cache-Lesen 0,002 $ pro 1M, kein Langkontext-Aufschlag. Bis 15.12. bei Meta gratis – wir rechnen trotzdem
/// ab dem ersten Tag den regulären Preis (Aktion ohne Nachweis auf der Rechnung → nie unter Einkauf riskieren).
pub static META_TEXT: &[super::openai::OaiText] = &[super::openai::OaiText {
    id: "muse-ember-1.1", name: "Meta: Muse Ember 1.1", price_in: 0.07, price_out: 0.35, cache_read: 0.002, cache_write: 0.0, ctx: 1_048_576,
    max_out: 524_288, input: "", audio_ok: None, params: "",
    desc: "Muse Ember 1.1 ist Metas kleinstes, effizientestes Modell für viele gleichartige Aufgaben: Subagenten, Tool-Calls, Routing und \
Extraktion aus Dokumenten. Nachfolger von Muse Ember 1.0 – besser bei mehrstufigen Tool-Workflows und Code, 30 % günstiger und ohne \
Langkontext-Aufschlag (1M Kontext, bis 512K Ausgabe).",
    like: Some("muse-ember-1.0"),
}];

pub fn xiaomi_media() -> Vec<(&'static str, Value, Vec<&'static str>)> {
    vec![("mimo-v2.5-asr", json!({"kind": "transcription", "per_second": 0.074 / 3600.0}), vec![])]
}

#[allow(clippy::too_many_arguments)]
async fn sync_table(client: &reqwest::Client, wh: &str, provider_id: Option<i64>, table: Vec<(&'static str, Value, Vec<&'static str>)>, text: &[super::openai::OaiText], api: &str, author: &str, checked: &str) -> Map<String, Value> {
    let mut res = res0();
    for p in providers_like(wh, provider_id) {
        let hdr = crate::proxy::credentials::fixed_provider_headers(&p).await;
        let Some(ids) = openai_style_ids(client, &p, &hdr).await.filter(|s| !s.is_empty()) else { continue };
        super::openai::sync_text_table(&p, author, text, &ids, &mut res);
        let pid = p.i64("id");
        let old = old_routes(pid, api);
        let mut seen: HashSet<i64> = HashSet::new();
        for (mid, base, aliases) in &table {
            if !ids.contains(*mid) {
                continue;
            }
            let mut mp = base.as_object().cloned().unwrap_or_default();
            mp.insert("api".into(), Value::from(api));
            mp.insert("checked".into(), Value::from(checked));
            let kind = mp.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
            let js = dumps_sorted(&Value::Object(mp));
            if let Some(o) = old.get(*mid) {
                update_media(o.i64("id"), &js);
                seen.insert(o.i64("id"));
                bump(&mut res, "routes", 1);
                continue;
            }
            let slug = format!("{author}/{mid}");
            let m = db::q1("SELECT id, output_modalities, aliases FROM models WHERE slug=?", &[&slug]);
            if let Some(m) = &m {
                let om = m.str("output_modalities");
                if !om.is_empty() && om != kind {
                    continue;
                }
            }
            let mdb = match &m {
                None => {
                    let mut cap = author.to_string();
                    if let Some(f) = cap.get_mut(0..1) {
                        f.make_ascii_uppercase();
                    }
                    let al = aliases.join(", ");
                    let al: Option<&str> = if al.is_empty() { None } else { Some(&al) };
                    bump(&mut res, "new_models", 1);
                    db::ex(
                        "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities, aliases) VALUES(?,?,?,?,1,?,?,?,?)",
                        &[&slug, &format!("{cap}: {mid}"), &author, &"", &now(), &kind, &super::openai::oai_in(&kind).unwrap_or("text"), &al],
                    )
                }
                Some(m) => m.i64("id"),
            };
            seen.insert(insert_media(mdb, pid, mid, &js));
            bump(&mut res, "routes", 1);
        }
        off_unseen(&old, &seen, &mut res);
    }
    res
}

pub async fn sync_meta(client: &reqwest::Client, provider_id: Option<i64>) -> Map<String, Value> {
    sync_table(client, "base_url LIKE '%api.meta.ai%'", provider_id, meta_media(), META_TEXT, "meta", "meta", "2026-11-23").await
}

pub async fn sync_xiaomi(client: &reqwest::Client, provider_id: Option<i64>) -> Map<String, Value> {
    sync_table(client, "base_url LIKE '%xiaomimimo.com%'", provider_id, xiaomi_media(), &[], "xiaomi", "xiaomi", "2026-11-23").await
}

/// Meta (OpenAI-Images-API) und Xiaomi (ASR über chat/completions mit input_audio).
pub fn compat_build(route: &Row, kind: &str, body: &Value, audio: Audio<'_>) -> R<Req> {
    let base = route.str("base_url").trim_end_matches('/').to_string();
    let um = route.str("upstream_model");
    let api = api_of(route);
    if api == "meta" && kind == "image" {
        let refs = urls_of(body, "input_references");
        let n = int_or(bget(body, "n"), 1)?;
        if n > 4 {
            return Err("Höchstens 4 Bilder pro Request (n ≤ 4)".into());
        }
        if !refs.is_empty() {
            let mut files = Vec::new();
            for (i, u) in refs.iter().take(4).enumerate() {
                let Some((raw, mime)) = data_url_bytes(u) else { return Err("Referenzbilder bitte als data:-URL (Base64)".into()) };
                files.push(FilePart { field: "image[]".into(), filename: format!("ref{i}.{}", mime.rsplit('/').next().unwrap_or("")), bytes: raw, content_type: mime });
            }
            let mut data = Map::new();
            data.insert("model".into(), Value::from(um));
            data.insert("prompt".into(), Value::from(s_or_empty(bget(body, "prompt"))));
            data.insert("n".into(), Value::from(n.to_string()));
            return Ok(Req { url: base + "/images/edits", data: Some(data), files: Some(files), ..Default::default() });
        }
        if !truthy(bget(body, "prompt")) {
            return Err("Feld 'prompt' fehlt".into());
        }
        return Ok(Req::json(base + "/images/generations", json!({"model": um, "prompt": body["prompt"], "n": n})));
    }
    if api == "meta" && kind == "transcription" {
        let Some((raw, fmt)) = audio else { return Err("Audiodatei fehlt".into()) };
        let max = super::media_pricing_of(route).get("max_seconds").map(numv).filter(|v| *v > 0.0).unwrap_or(600.0);
        let w = super::audio::to_mono_wav(raw, fmt, max)?;
        let diarize = body.get("diarize").is_some_and(truthy);
        let segs = bget(body, "response_format").as_str() == Some("verbose_json");
        let mut rq = json!({"model": um, "audioEncoding": "WAV", "mode": if diarize { "DIARIZATION" } else if segs { "ENDPOINTING" } else { "PUSH_TO_TALK" }});
        if let Some(l) = bget(body, "language").as_str().and_then(super::audio::lang_name) {
            rq["languageBias"] = json!([l]);
        }
        let files = vec![
            FilePart { field: "request".into(), filename: String::new(), bytes: rq.to_string().into_bytes(), content_type: "application/json".into() },
            FilePart { field: "audio".into(), filename: "audio.wav".into(), bytes: w.wav, content_type: "audio/wav".into() },
        ];
        return Ok(Req { url: base + "/asr/transcribe", files: Some(files), ..Default::default() });
    }
    if api == "xiaomi" && kind == "transcription" {
        let Some((raw, fmt)) = audio else { return Err("Audiodatei fehlt".into()) };
        let ct = match fmt {
            "mp3" => "audio/mpeg", "wav" => "audio/wav", "m4a" => "audio/mp4", "ogg" => "audio/ogg", "flac" => "audio/flac", "webm" => "audio/webm",
            _ => "audio/wav",
        };
        let msg = json!({"role": "user", "content": [{"type": "input_audio", "input_audio": {"data": format!("data:{ct};base64,{}", b64_enc(raw))}}]});
        let lang = if truthy(bget(body, "language")) { py_str(&body["language"]) } else { "auto".into() };
        return Ok(Req::json(base + "/chat/completions", json!({"model": um, "messages": [msg], "asr_options": {"language": lang}})));
    }
    Err("Diese Art gibt es bei diesem Anbieter nicht".into())
}

pub fn compat_estimate(mp: &Map<String, Value>, kind: &str, body: &Value, secs: f64) -> f64 {
    let f = |k: &str| mp.get(k).map(numv).unwrap_or(0.0);
    match kind {
        "image" => f("per_image") * (int_or(bget(body, "n"), 1).unwrap_or(1).max(1) as f64),
        "transcription" => {
            let s = ((secs as i64) + 1) as f64;
            f("per_second") * if 1.0 > s { 1.0 } else { s }
        }
        _ => 0.0,
    }
}
