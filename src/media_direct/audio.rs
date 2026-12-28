//! Audio für Upstreams mit festem Eingabeformat (Meta Muse Voice Transcribe: nur WAV, mono, 16-Bit-PCM, 16/24 kHz).
//! Passendes WAV geht unverändert durch; alles andere (MP3, M4A/AAC, FLAC, OGG/Vorbis, WAV in anderen Raten/Kanälen) wird
//! lokal dekodiert, auf mono gemischt und auf 24 kHz (native Rate des Modells) umgerechnet.
use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::errors::Error as SErr;
use symphonia::core::formats::FormatOptions;
use symphonia::core::formats::probe::Hint;
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;

pub const MONO_RATE: u32 = 24_000;

/// Ergebnis: WAV-Bytes, Abtastrate, Dauer in Sekunden.
#[derive(Debug, Clone, PartialEq)]
pub struct MonoWav {
    pub wav: Vec<u8>,
    pub rate: u32,
    pub secs: f64,
}

fn u16le(d: &[u8], i: usize) -> Option<u16> {
    d.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(d: &[u8], i: usize) -> Option<u32> {
    d.get(i..i + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// WAV, das Meta direkt nimmt (RIFF/WAVE, PCM, mono, 16 Bit, 16/24 kHz) → Dauer; sonst None.
fn ready_wav(d: &[u8]) -> Option<f64> {
    if d.len() < 12 || &d[..4] != b"RIFF" || &d[8..12] != b"WAVE" {
        return None;
    }
    let (mut i, mut fmt, mut size) = (12usize, None, None);
    while i + 8 <= d.len() {
        let id = &d[i..i + 4];
        let len = u32le(d, i + 4)? as usize;
        if id == b"fmt " {
            fmt = Some((u16le(d, i + 8)?, u16le(d, i + 10)?, u32le(d, i + 12)?, u16le(d, i + 22)?));
        } else if id == b"data" {
            size = Some(len.min(d.len().saturating_sub(i + 8)));
            break;
        }
        i += 8 + len + (len & 1);
    }
    let (tag, ch, rate, bits) = fmt?;
    (tag == 1 && ch == 1 && bits == 16 && (rate == 16_000 || rate == 24_000)).then(|| size.unwrap_or(0) as f64 / (rate as f64 * 2.0))
}

/// Mono-Samples (f32) auf `to` Hz: beim Herunterrechnen Mittelwert über das Quellfenster (einfacher Tiefpass gegen Aliasing),
/// beim Hochrechnen linear interpoliert.
pub fn resample(x: &[f32], from: u32, to: u32) -> Vec<f32> {
    if from == to || x.is_empty() {
        return x.to_vec();
    }
    let ratio = from as f64 / to as f64;
    let n = ((x.len() as f64) / ratio).floor() as usize;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let pos = i as f64 * ratio;
        if ratio > 1.0 {
            let a = pos.floor() as usize;
            let b = (((i + 1) as f64 * ratio).floor() as usize).clamp(a + 1, x.len());
            let s: f32 = x[a..b].iter().sum();
            out.push(s / (b - a) as f32);
        } else {
            let a = pos.floor() as usize;
            let f = (pos - a as f64) as f32;
            let (p, q) = (x[a.min(x.len() - 1)], x[(a + 1).min(x.len() - 1)]);
            out.push(p + (q - p) * f);
        }
    }
    out
}

fn wav16(samples: &[f32], rate: u32) -> Vec<u8> {
    let mut pcm = Vec::with_capacity(samples.len() * 2);
    for s in samples {
        pcm.extend_from_slice(&((s.clamp(-1.0, 1.0) * 32767.0).round() as i16).to_le_bytes());
    }
    super::google::pcm_to_wav(&pcm, rate)
}

/// Beliebiges unterstütztes Audio → WAV mono 16 Bit (16/24 kHz). `max_secs`: Abbruch beim Dekodieren, sobald das Audio
/// länger wird (schützt vor riesigen Dateien).
pub fn to_mono_wav(raw: &[u8], fmt: &str, max_secs: f64) -> Result<MonoWav, String> {
    if let Some(secs) = ready_wav(raw) {
        if secs > max_secs {
            return Err(too_long(max_secs));
        }
        let rate = u32le(raw, 24).unwrap_or(MONO_RATE);
        return Ok(MonoWav { wav: raw.to_vec(), rate, secs });
    }
    let mss = MediaSourceStream::new(Box::new(std::io::Cursor::new(raw.to_vec())), Default::default());
    let mut hint = Hint::new();
    if !fmt.is_empty() {
        hint.with_extension(fmt);
    }
    let unsupported = || format!("Audioformat '{fmt}' kann ich für dieses Modell nicht umwandeln (geht: wav, mp3, m4a/aac, flac, ogg/vorbis)");
    let mut format = symphonia::default::get_probe()
        .probe(&hint, mss, FormatOptions::default(), MetadataOptions::default())
        .map_err(|_| unsupported())?;
    let track = format
        .tracks()
        .iter()
        .find(|t| t.codec_params.as_ref().and_then(|c| c.audio()).is_some())
        .ok_or_else(unsupported)?;
    let tid = track.id;
    let audio_params = track.codec_params.as_ref().and_then(|c| c.audio()).ok_or_else(unsupported)?.clone();
    let mut rate = audio_params.sample_rate.unwrap_or(0);
    let mut dec = symphonia::default::get_codecs().make_audio_decoder(&audio_params, &AudioDecoderOptions::default()).map_err(|_| unsupported())?;
    let mut mono: Vec<f32> = Vec::new();
    // Harte Stichproben-Obergrenze unabhängig von `rate` (schützt vor RAM-Explosion bei rate==0 / komprimierter Stille)
    const MAX_SAMPLES: usize = 48_000 * 60 * 30;
    const MAX_RAW_SAMPLES: usize = 48_000 * 600 * 2;
    let sample_cap = MAX_SAMPLES.min(MAX_RAW_SAMPLES);
    static DECODE_SEM: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));
    let _permit = DECODE_SEM.try_acquire().map_err(|_| "Zu viele gleichzeitige Audio-Umwandlungen – kurz später erneut versuchen".to_string())?;
    let mut interleaved: Vec<f32> = Vec::new();
    loop {
        let pkt = match format.next_packet() {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(SErr::IoError(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(SErr::ResetRequired) => break,
            Err(_) => return Err("Audiodatei ist beschädigt".into()),
        };
        if pkt.track_id != tid {
            continue;
        }
        match dec.decode(&pkt) {
            Ok(buf) => {
                let spec = buf.spec();
                rate = spec.rate();
                let ch = spec.channels().count().max(1);
                let added = buf.frames();
                if mono.len().saturating_add(added) > sample_cap {
                    return Err(too_long(max_secs));
                }
                interleaved.clear();
                buf.copy_to_vec_interleaved(&mut interleaved);
                mono.extend(interleaved.chunks(ch).map(|f| f.iter().sum::<f32>() / ch as f32));
                if rate > 0 && mono.len() as f64 / rate as f64 > max_secs {
                    return Err(too_long(max_secs));
                }
            }
            Err(SErr::DecodeError(_)) => continue,
            Err(_) => return Err("Audiodatei ist beschädigt".into()),
        }
    }
    if rate == 0 || mono.is_empty() {
        return Err("Keine Audiodaten in der Datei".into());
    }
    let to = if rate == 16_000 { 16_000 } else { MONO_RATE };
    let out = resample(&mono, rate, to);
    let secs = out.len() as f64 / to as f64;
    Ok(MonoWav { wav: wav16(&out, to), rate: to, secs })
}

fn too_long(max: f64) -> String {
    format!("Audio zu lang: höchstens {} Minuten pro Request", (max / 60.0).round())
}

/// ISO-639-1 → Sprachname für `languageBias` (Meta erwartet Namen wie "German"). Unbekannt → None (Modell erkennt selbst).
pub fn lang_name(code: &str) -> Option<&'static str> {
    let c = code.trim().to_lowercase();
    let c = c.split(['-', '_']).next().unwrap_or("");
    Some(match c {
        "en" | "english" => "English", "de" | "german" | "deutsch" => "German", "fr" | "french" => "French", "es" | "spanish" => "Spanish",
        "it" | "italian" => "Italian", "pt" | "portuguese" => "Portuguese", "nl" | "dutch" => "Dutch", "pl" | "polish" => "Polish",
        "tr" | "turkish" => "Turkish", "ru" | "russian" => "Russian", "uk" | "ukrainian" => "Ukrainian", "ar" | "arabic" => "Arabic",
        "hi" | "hindi" => "Hindi", "ja" | "japanese" => "Japanese", "ko" | "korean" => "Korean", "zh" | "chinese" => "Chinese",
        "vi" | "vietnamese" => "Vietnamese", "th" | "thai" => "Thai", "id" | "indonesian" => "Indonesian", "sv" | "swedish" => "Swedish",
        "da" | "danish" => "Danish", "no" | "nb" | "norwegian" => "Norwegian", "fi" | "finnish" => "Finnish", "cs" | "czech" => "Czech",
        "el" | "greek" => "Greek", "he" | "hebrew" => "Hebrew", "ro" | "romanian" => "Romanian", "hu" | "hungarian" => "Hungarian",
        "tl" | "fil" | "tagalog" => "Tagalog", "ms" | "malay" => "Malay", "bn" | "bengali" => "Bengali",
        _ => return None,
    })
}
