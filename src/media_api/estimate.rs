//! Schätzungen (Obergrenzen, $ inkl. Gebühr) und Audio-Dauer aus den Daten.
use serde_json::Value;

use crate::db::Row;
use crate::media;
use crate::media_direct as md;
use crate::media_direct::py::{bget, int_or, numv, py_str, truthy};
use crate::pyjson;

const RES_MULT: &[(&str, f64)] = &[("0.5k", 0.25), ("512", 0.25), ("768", 0.6), ("1k", 1.0), ("1.5k", 2.25), ("2k", 4.0), ("3k", 9.0), ("4k", 16.0)];
const IMG_TOKENS_1K: f64 = 4500.0; // ~Bild-Tokens für 1 Megapixel (gemessen: 4175 bei 1K)

fn mp_api_direct(mp: &Row) -> bool {
    !matches!(mp.get("api"), None | Some(Value::Null)) && mp.get("api").and_then(Value::as_str) != Some("openrouter")
}

/// `str(body.get(k) or "")`.
fn sfield(body: &Value, k: &str) -> String {
    let v = bget(body, k);
    if truthy(v) { py_str(v) } else { String::new() }
}

fn res_mult(body: &Value) -> f64 {
    let r = sfield(body, "resolution").to_lowercase();
    if let Some((_, m)) = RES_MULT.iter().find(|(k, _)| *k == r) {
        return *m;
    }
    let size = sfield(body, "size");
    if let Some((w, h)) = size.split_once('x')
        && (3..=4).contains(&w.len()) && (3..=4).contains(&h.len())
        && w.bytes().all(|c| c.is_ascii_digit()) && h.bytes().all(|c| c.is_ascii_digit())
    {
        let (w, h): (f64, f64) = (w.parse().unwrap_or(0.0), h.parse().unwrap_or(0.0));
        return (w * h / 1_048_576.0).max(0.25);
    }
    4.0 // unbekannt → 2K annehmen (lieber zu hoch)
}

fn item_cost(i: &Value, tokens_mult: f64) -> f64 {
    let price = numv(bget(i, "price"));
    match bget(i, "unit").as_str() {
        Some("mtok") => price * IMG_TOKENS_1K * tokens_mult / 1e6,
        Some("megapixel") => price * tokens_mult.max(1.0),
        _ => price,
    }
}

fn is(i: &Value, k: &str, v: &str) -> bool {
    bget(i, k).as_str() == Some(v)
}

fn max_of(it: impl Iterator<Item = f64>) -> f64 {
    it.fold(None, |a: Option<f64>, x| Some(match a { Some(m) if m >= x => m, _ => x })).unwrap_or(0.0)
}

pub fn est_image(route: &Row, body: &Value) -> f64 {
    let mp = media::pricing(route).unwrap_or_default();
    if mp_api_direct(&mp) {
        return md::estimate(route, "image", body, 0.0, 0);
    }
    let items: Vec<Value> = mp.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    let n = int_or(bget(body, "n"), 1).unwrap_or(1).clamp(1, 10);
    let mult = res_mult(body);
    let res = sfield(body, "resolution").to_lowercase();
    let outs: Vec<&Value> = items.iter().filter(|i| is(i, "billable", "output_image") && !is(i, "unit", "request")).collect();
    let matched: Vec<&Value> = outs
        .iter()
        .copied()
        .filter(|i| truthy(bget(i, "variant")) && !res.is_empty() && py_str(&i["variant"]).to_lowercase() == res)
        .collect();
    let pick = if matched.is_empty() { &outs } else { &matched };
    let per_img = max_of(pick.iter().map(|i| item_cost(i, mult)));
    let extra = items.iter().filter(|i| is(i, "billable", "output_image") && is(i, "unit", "request")).fold(0.0, |a, i| a + numv(bget(i, "price")));
    let nrefs = bget(body, "input_references").as_array().map(Vec::len).unwrap_or(0);
    let ins: Vec<&Value> = items
        .iter()
        .filter(|i| ["input_image", "input_reference", "input_font"].iter().any(|b| is(i, "billable", b)))
        .collect();
    let in_img = max_of(ins.iter().filter(|i| !is(i, "unit", "request")).map(|i| item_cost(i, 1.6 * mult))) * nrefs as f64;
    let in_req = if nrefs > 0 { max_of(ins.iter().filter(|i| is(i, "unit", "request")).map(|i| numv(bget(i, "price")))) } else { 0.0 };
    let txt = items.iter().find(|i| is(i, "billable", "input_text") && is(i, "unit", "mtok")).map(|i| numv(bget(i, "price"))).unwrap_or(0.0);
    let plen = sfield(body, "prompt").chars().count() as f64;
    n as f64 * per_img + extra + in_img + in_req + txt * (plen / 3.0 + 50.0) / 1e6
}

pub fn speech_text(body: &Value) -> String {
    match bget(body, "input") {
        Value::Array(a) => a
            .iter()
            .filter(|t| t.is_object())
            .map(|t| if truthy(bget(t, "text")) { py_str(&t["text"]) } else { String::new() })
            .collect::<Vec<_>>()
            .join(" "),
        v if truthy(v) => py_str(v),
        _ => String::new(),
    }
}

/// Dauer aus den Audiodaten: WAV-Header, MP3-Frame-Bitrate, PCM (24 kHz/16 Bit mono); sonst vorsichtig 16 kbit/s
/// (Sprach-Opus/AAC liegt meist darüber → eher zu lang geschätzt, nie zu kurz).
pub fn audio_seconds(data: &[u8], fmt: Option<&str>) -> f64 {
    let fmt = fmt.unwrap_or("").to_lowercase();
    let fallback = data.len() as f64 * 8.0 / 16000.0;
    let u16le = |i: usize| data.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as f64);
    let u32le = |i: usize| data.get(i..i + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64);
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        let hdr = (|| {
            let ch = u16le(22)?;
            let rate = u32le(24)?;
            let bits = u16le(34)?;
            let size = match data.windows(4).skip(12).position(|w| w == b"data") {
                Some(p) => u32le(12 + p + 4)?,
                None => data.len() as f64 - 44.0,
            };
            Some(size / (rate * ch * bits / 8.0).max(1.0))
        })();
        return hdr.unwrap_or(fallback);
    }
    if fmt == "pcm" {
        return data.len() as f64 / 48000.0;
    }
    let looks_mp3 = data.len() > 2 && data[0] == 0xFF && data[1] & 0xE0 == 0xE0;
    if fmt == "mp3" || data.starts_with(b"ID3") || looks_mp3 {
        let mut j: i64 = 0;
        if data.starts_with(b"ID3") {
            if data.len() < 10 {
                return fallback;
            }
            j = 10 + (((data[6] & 0x7F) as i64) << 21 | ((data[7] & 0x7F) as i64) << 14 | ((data[8] & 0x7F) as i64) << 7 | (data[9] & 0x7F) as i64);
        }
        const T3: [u32; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
        const T2: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
        let lim = (data.len() as i64 - 4).min(200_000);
        while j < lim {
            let u = j as usize;
            if data[u] == 0xFF && data[u + 1] & 0xE0 == 0xE0 {
                let ver = (data[u + 1] >> 3) & 3;
                let idx = (data[u + 2] >> 4) as usize;
                let tab = if ver == 3 { &T3 } else { &T2 };
                if 0 < idx && idx < 15 {
                    return data.len() as f64 * 8.0 / (tab[idx] as f64 * 1000.0);
                }
            }
            j += 1;
        }
    }
    fallback
}

pub fn est_speech(route: &Row, body: &Value, audio: Option<&[u8]>) -> f64 {
    let mp = media::pricing(route).unwrap_or_default();
    let chars = speech_text(body).chars().count();
    if mp_api_direct(&mp) {
        return md::estimate(route, "speech", body, 0.0, chars as i64);
    }
    let f = |k: &str| mp.get(k).map(numv).unwrap_or(0.0);
    let mut c = f("per_char") * chars as f64;
    if f("per_second") != 0.0 {
        let secs = match audio.filter(|a| !a.is_empty()) {
            Some(a) => audio_seconds(a, bget(body, "response_format").as_str()),
            None => (chars as f64 / 8.0).max(10.0),
        };
        c += f("per_second") * secs;
    }
    c
}

pub fn est_stt(route: &Row, secs: f64) -> f64 {
    let mp = media::pricing(route).unwrap_or_default();
    if mp_api_direct(&mp) {
        return md::estimate(route, "transcription", &Value::Object(Default::default()), secs, 0);
    }
    let f = |k: &str| mp.get(k).map(numv).unwrap_or(0.0);
    f("per_second") * secs + f("per_mtok_out") * secs * 5.0 / 1e6
}

pub fn est_rerank(route: &Row, body: &Value) -> f64 {
    let mp = media::pricing(route).unwrap_or_default();
    if mp_api_direct(&mp) {
        return md::estimate(route, "rerank", body, 0.0, 0);
    }
    let docs: Vec<Value> = bget(body, "documents").as_array().cloned().unwrap_or_default();
    let per_mtok = mp.get("per_mtok").map(numv).unwrap_or(0.0);
    if per_mtok != 0.0 {
        let q = sfield(body, "query").chars().count();
        let dj = pyjson::dumps(&Value::Array(docs.clone())).chars().count();
        let toks = ((q * docs.len().max(1)) as f64 + dj as f64) / 3.0;
        return per_mtok * toks / 1e6;
    }
    0.0035 * docs.len().div_ceil(100).max(1) as f64 // ohne Preisliste: ~Cohere-Satz pro Suche, großzügig
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav_and_mp3_seconds() {
        let mut wav = b"RIFF".to_vec();
        wav.extend((36u32 + 32000).to_le_bytes());
        wav.extend(b"WAVEfmt ");
        wav.extend(16u32.to_le_bytes());
        wav.extend(1u16.to_le_bytes());
        wav.extend(1u16.to_le_bytes());
        wav.extend(16000u32.to_le_bytes());
        wav.extend(32000u32.to_le_bytes());
        wav.extend(2u16.to_le_bytes());
        wav.extend(16u16.to_le_bytes());
        wav.extend(b"data");
        wav.extend(32000u32.to_le_bytes());
        wav.extend(vec![0u8; 32000]);
        assert!((audio_seconds(&wav, Some("wav")) - 1.0).abs() < 1e-9);
        assert_eq!(audio_seconds(&[0u8; 96000], Some("pcm")), 2.0);
        assert_eq!(audio_seconds(b"ID3\0\0", Some("mp3")), 5.0 * 8.0 / 16000.0); // ID3 zu kurz → vorsichtige Schätzung
        assert_eq!(audio_seconds(&[1, 2, 3, 4], None), 4.0 * 8.0 / 16000.0);
    }
}
