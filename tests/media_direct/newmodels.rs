//! Nach der Python-Ablösung neu: Direkt-Text-Modelle mit Vorlage (OpenAI-Healthcare, Meta Muse Ember 1.1) und Nano Banana 3.
//! Preise = offizielle Listen (Stand 2026-12-08); Fähigkeiten/Langkontext-Tarif kommen von der Vorlage-Route.
use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use llmrouter::db::{self, RowExt};
use llmrouter::media_direct as md;
use llmrouter::security;
use serde_json::{Value, json};
use sha2::Digest;

use super::vectors::SERIAL;
use crate::common::{FakeUpstream, init_env};

type Lists = Arc<parking_lot::Mutex<HashMap<String, Vec<&'static str>>>>;

async fn serve(State(l): State<Lists>, req: Request) -> Response {
    let ids = l.lock().get(req.uri().path()).cloned().unwrap_or_default();
    axum::Json(json!({"data": ids.iter().map(|i| json!({"id": i})).collect::<Vec<_>>()})).into_response()
}

fn route(slug: &str, pid: i64, up: &str) -> Option<db::Row> {
    db::q1("SELECT r.* FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug=? AND r.provider_id=? AND r.upstream_model=?", &[&slug, &pid, &up])
}

#[allow(clippy::too_many_arguments)]
fn template(slug: &str, im: &str, pid: i64, up: &str, p: (f64, f64, f64, f64), long: (i64, f64, f64, f64, f64), ctx: i64, mo: i64) {
    let mid = db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities,input_modalities,supported_params,reasoning_info) VALUES(?,?,?,1,0,'text',?,?,?)",
        &[&slug, &format!("N {slug}"), &slug.split('/').next().unwrap_or(""), &im, &"reasoning,tools,max_tokens", &r#"{"efforts":["low","high"]}"#],
    );
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,priority,enabled,price_in,price_out,price_cache_read,price_cache_write,context_length,max_output,\
         long_threshold,price_in_long,price_out_long,price_cache_read_long,price_cache_write_long,reasoning_caps,implicit_cache) VALUES(?,?,?,0,1,?,?,?,?,?,?,?,?,?,?,?,?,1)",
        &[&mid, &pid, &up, &p.0, &p.1, &p.2, &p.3, &ctx, &mo, &long.0, &long.1, &long.2, &long.3, &long.4, &r#"{"effort":true}"#],
    );
}

#[tokio::test]
async fn direct_text_with_template_healthcare_and_ember() {
    let _g = SERIAL.lock().await;
    init_env();
    for t in ["routes", "models", "providers"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    let lists: Lists = Arc::new(parking_lot::Mutex::new(HashMap::new()));
    let fake = FakeUpstream::spawn(Router::new().fallback(serve).with_state(lists.clone())).await;
    let ins = "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,'openai',?,?,1,0)";
    let oai = db::ex(ins, &[&"openai", &"OpenAI", &format!("{}/o/v1", fake.base), &security::encrypt("k")]);
    let meta = db::ex(ins, &[&"meta", &"Meta", &format!("{}/m/v1", fake.base), &security::encrypt("k")]);
    template("openai/gpt-6.2-astra", "text,image", oai, "gpt-6.2-astra", (8.0, 40.0, 0.4, 10.0), (272_000, 16.0, 60.0, 0.8, 20.0), 1_050_000, 128_000);
    template("meta/muse-ember-1.0", "text,image,file", meta, "muse-ember-1.0", (0.1, 0.5, 0.004, 0.125), (200_000, 0.3, 1.5, 0.012, 0.0), 1_048_576, 524_288);
    lists.lock().insert("/o/v1/models".into(), vec!["gpt-6.2-astra", "gpt-6.2-astra-healthcare", "gpt-6.1-sol-healthcare"]);
    lists.lock().insert("/m/v1/models".into(), vec!["muse-ember-1.0", "muse-ember-1.1"]);
    let client = reqwest::Client::builder().no_proxy().build().expect("client");

    let r = md::sync_openai(&client, Some(oai)).await;
    assert_eq!(r["new_models"], 1, "{r:?}");
    // Healthcare: offizieller Preis = Basispreis → Langkontext-Tarif + Fähigkeiten der Basisroute übernommen
    let m = db::q1("SELECT * FROM models WHERE slug='openai/gpt-6.2-astra-healthcare'", &[]).expect("Modell angelegt");
    assert_eq!(m.str("name"), "OpenAI: GPT-6.2 Astra (Healthcare)");
    assert_eq!(m.str("input_modalities"), "text,image");
    assert_eq!(m.str("supported_params"), "reasoning,tools,max_tokens");
    assert_eq!(m.str("reasoning_info"), r#"{"efforts":["low","high"]}"#);
    assert_eq!(m.str("output_modalities"), "text");
    let h = route("openai/gpt-6.2-astra-healthcare", oai, "gpt-6.2-astra-healthcare").expect("Route");
    assert_eq!((h.f64("price_in"), h.f64("price_out"), h.f64("price_cache_read"), h.f64("price_cache_write")), (8.0, 40.0, 0.4, 10.0));
    assert_eq!((h.i64("context_length"), h.i64("max_output")), (1_050_000, 128_000));
    assert_eq!((h.i64("long_threshold"), h.f64("price_in_long"), h.f64("price_out_long"), h.f64("price_cache_read_long")), (272_000, 16.0, 60.0, 0.8));
    assert_eq!(h.str("reasoning_caps"), r#"{"effort":true}"#);
    assert_eq!(h.i64("implicit_cache"), 1);
    assert!(h.bool("enabled"));
    // gelistet, aber ohne Vorlage-Route beim Anbieter → lieber nichts anlegen
    assert!(db::q1("SELECT id FROM models WHERE slug='openai/gpt-6.1-sol-healthcare'", &[]).is_none());

    // Muse Ember 1.1: eigener (niedrigerer) Preis → Fähigkeiten ja, Langkontext-Aufschlag der 1.0 NICHT
    let r = md::sync_meta(&client, Some(meta)).await;
    assert_eq!(r["new_models"], 1, "{r:?}");
    let e = route("meta/muse-ember-1.1", meta, "muse-ember-1.1").expect("Route");
    assert_eq!((e.f64("price_in"), e.f64("price_out"), e.f64("price_cache_read"), e.f64("price_cache_write")), (0.07, 0.35, 0.002, 0.0));
    assert_eq!((e.i64("context_length"), e.i64("max_output")), (1_048_576, 524_288));
    assert!(e.opt_f64("long_threshold").is_none() && e.opt_f64("price_in_long").is_none(), "kein Langkontext-Tarif bei 1.1");
    assert_eq!(e.str("reasoning_caps"), r#"{"effort":true}"#);
    let em = db::q1("SELECT * FROM models WHERE slug='meta/muse-ember-1.1'", &[]).expect("Modell");
    assert_eq!(em.str("input_modalities"), "text,image,file");
    assert_eq!(em.str("author"), "meta");
    assert!(em.str("description").contains("Muse Ember 1.1"));

    // Anbieter listet das Modell nicht mehr → Route aus; wieder gelistet → wieder an (kein Doppel-Modell)
    lists.lock().insert("/o/v1/models".into(), vec!["gpt-6.2-astra"]);
    let r = md::sync_openai(&client, Some(oai)).await;
    assert_eq!(r["off"], 1, "{r:?}");
    let h = route("openai/gpt-6.2-astra-healthcare", oai, "gpt-6.2-astra-healthcare").expect("Route");
    assert!(!h.bool("enabled") && h.opt_f64("sync_off").is_some());
    lists.lock().insert("/o/v1/models".into(), vec!["gpt-6.2-astra", "gpt-6.2-astra-healthcare"]);
    let r = md::sync_openai(&client, Some(oai)).await;
    assert_eq!(r.get("new_models").and_then(Value::as_i64).unwrap_or(0), 0, "{r:?}");
    let h = route("openai/gpt-6.2-astra-healthcare", oai, "gpt-6.2-astra-healthcare").expect("Route");
    assert!(h.bool("enabled") && h.opt_f64("sync_off").is_none());
    assert_eq!(db::q1("SELECT count(*) n FROM models WHERE slug='openai/gpt-6.2-astra-healthcare'", &[]).map(|r| r.i64("n")), Some(1));
}

#[test]
fn nano_banana_3_price_and_8k_estimate() {
    let (_, v) = md::GOOGLE_MEDIA.iter().find(|(k, _)| *k == "gemini-nano-banana-3").expect("Eintrag");
    assert_eq!(v["tok"], json!({"text_in": 1.5, "text_out": 7.5, "img_out": 30.0}));
    assert_eq!(v["params"]["resolution"]["values"], json!(["1K", "2K", "4K", "8K"]));
    let mp = v.as_object().cloned().unwrap_or_default();
    let est = |res: &str| md::g_estimate(&mp, "image", &json!({"prompt": "x", "resolution": res}), 0);
    // 8K: 11.340 Bild-Tokens laut Google → Vorab-Schätzung muss darüber liegen (0,3402 $ pro Bild)
    assert!(est("8K") >= 0.3402, "{}", est("8K"));
    assert!(est("8K") > est("4K") && est("4K") > est("2K") && est("2K") > est("1K"));
}


// ------------------------------------------------------------------------------------------------ Meta Muse Voice Transcribe
fn wav(rate: u32, ch: u16, secs: f64) -> Vec<u8> {
    let n = (rate as f64 * secs) as usize;
    let mut pcm = Vec::with_capacity(n * ch as usize * 2);
    for i in 0..n {
        let s = ((i as f64 * 440.0 * std::f64::consts::TAU / rate as f64).sin() * 12000.0) as i16;
        for _ in 0..ch {
            pcm.extend_from_slice(&s.to_le_bytes());
        }
    }
    let mut w = b"RIFF".to_vec();
    w.extend((36 + pcm.len() as u32).to_le_bytes());
    w.extend(b"WAVEfmt ");
    w.extend(16u32.to_le_bytes());
    w.extend(1u16.to_le_bytes());
    w.extend(ch.to_le_bytes());
    w.extend(rate.to_le_bytes());
    w.extend((rate * ch as u32 * 2).to_le_bytes());
    w.extend((ch * 2).to_le_bytes());
    w.extend(16u16.to_le_bytes());
    w.extend(b"data");
    w.extend((pcm.len() as u32).to_le_bytes());
    w.extend(pcm);
    w
}

fn hdr(w: &[u8]) -> (u16, u32, u16) {
    (u16::from_le_bytes([w[22], w[23]]), u32::from_le_bytes([w[24], w[25], w[26], w[27]]), u16::from_le_bytes([w[34], w[35]]))
}

#[test]
fn meta_audio_conversion() {
    use llmrouter::media_direct::audio::{lang_name, to_mono_wav};
    // 48 kHz Stereo → 24 kHz mono, Dauer bleibt
    let w = to_mono_wav(&wav(48_000, 2, 1.5), "wav", 600.0).expect("umwandeln");
    assert_eq!((w.rate, hdr(&w.wav)), (24_000, (1, 24_000, 16)));
    assert!((w.secs - 1.5).abs() < 1e-3, "{}", w.secs);
    assert_eq!(w.wav.len(), 44 + 36_000 * 2);
    // Pegel bleibt erhalten (kein Stummschalten durchs Mischen/Umrechnen)
    let peak = w.wav[44..].chunks(2).map(|b| i16::from_le_bytes([b[0], b[1]]).unsigned_abs()).max().unwrap_or(0);
    assert!((11_000..=12_100).contains(&peak), "{peak}");
    // 8 kHz mono → 24 kHz (hochgerechnet)
    let up = to_mono_wav(&wav(8_000, 1, 1.0), "wav", 600.0).expect("hoch");
    assert_eq!((up.rate, (up.secs - 1.0).abs() < 1e-3), (24_000, true));
    // passendes WAV (mono, 16 Bit, 16/24 kHz) geht byte-gleich durch
    for r in [16_000, 24_000] {
        let raw = wav(r, 1, 0.5);
        let p = to_mono_wav(&raw, "wav", 600.0).expect("durch");
        assert_eq!((p.wav == raw, p.rate, (p.secs - 0.5).abs() < 1e-6), (true, r, true));
    }
    // Limit, kaputte/unbekannte Formate
    assert!(to_mono_wav(&wav(24_000, 1, 1.5), "wav", 1.0).unwrap_err().contains("zu lang"));
    assert!(to_mono_wav(&wav(48_000, 2, 1.5), "wav", 1.0).unwrap_err().contains("zu lang"));
    assert!(to_mono_wav(b"\x1aE\xdf\xa3 kein echtes webm", "webm", 600.0).unwrap_err().contains("nicht umwandeln"));
    assert_eq!((lang_name("de"), lang_name("pt-BR"), lang_name("English"), lang_name("xx")), (Some("German"), Some("Portuguese"), Some("English"), None));
}

#[derive(Default, Clone)]
struct MetaSeen {
    request: Value,
    request_ct: String,
    request_named: bool,
    audio: Vec<u8>,
}

static META_SEEN: parking_lot::Mutex<Option<MetaSeen>> = parking_lot::Mutex::new(None);

async fn meta_asr(mut m: axum::extract::Multipart) -> Response {
    let mut s = MetaSeen::default();
    while let Ok(Some(f)) = m.next_field().await {
        let (name, named, ct) = (f.name().unwrap_or("").to_string(), f.file_name().is_some(), f.content_type().unwrap_or("").to_string());
        let b = f.bytes().await.unwrap_or_default();
        if name == "request" {
            s.request = serde_json::from_slice(&b).unwrap_or(Value::Null);
            s.request_ct = ct;
            s.request_named = named;
        } else if name == "audio" {
            s.audio = b.to_vec();
        }
    }
    let diar = s.request["mode"] == "DIARIZATION";
    *META_SEEN.lock() = Some(s);
    let turns = if diar {
        json!([{"turnId": 0, "startMs": 0, "endMs": 700, "transcript": "Hallo", "speaker": "A"}, {"turnId": 1, "startMs": 800, "endMs": 1490, "transcript": "Welt", "speaker": "B"}])
    } else {
        json!([])
    };
    axum::Json(json!({"sessionId": "s-1", "transcript": "Hallo Welt", "audioDurationMs": 1500, "turns": turns})).into_response()
}

#[tokio::test]
async fn meta_voice_transcribe_direct() {
    let _g = SERIAL.lock().await;
    init_env();
    for t in ["routes", "models", "providers"] {
        db::ex(&format!("DELETE FROM {t}"), &[]);
    }
    let r = Router::new()
        .route("/mv/v1/models", axum::routing::get(|| async { axum::Json(json!({"data": [{"id": "muse-image-1.0"}, {"id": "muse-voice-transcribe-1.0"}]})) }))
        .route("/mv/v1/asr/transcribe", axum::routing::post(meta_asr).layer(axum::extract::DefaultBodyLimit::max(32_000_000)));
    let fake = FakeUpstream::spawn(r).await;
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('meta','Meta','openai',?,?,1,0)",
        &[&format!("{}/mv/v1", fake.base), &security::encrypt("k")],
    );
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let res = md::sync_meta(&client, Some(pid)).await;
    assert_eq!(res["routes"], 2, "{res:?}");
    let rt = route("meta/muse-voice-transcribe-1.0", pid, "muse-voice-transcribe-1.0").expect("Route");
    let mp: Value = serde_json::from_str(rt.str("media_pricing")).expect("json");
    assert_eq!((mp["kind"].clone(), mp["api"].clone(), mp["max_seconds"].clone()), (json!("transcription"), json!("meta"), json!(600)));
    assert!((mp["per_second"].as_f64().unwrap_or(0.0) * 3600.0 - 0.18).abs() < 1e-12);

    let (app, key, c) = crate::e2e::app_key("e2e-metavoice@example.org").await;
    // 1,5 s Stereo/48 kHz → Meta bekommt WAV mono 24 kHz, Sprache als Name; 2 angefangene Sekunden × 0,18 $/h
    let form = reqwest::multipart::Form::new().text("model", "meta/muse-voice-transcribe-1.0").text("language", "de")
        .part("file", crate::e2e::part(&wav(48_000, 2, 1.5), "a.wav", "audio/wav"));
    let resp = crate::e2e::post_form(&app, &c, &key, "/v1/audio/transcriptions", form).await;
    assert_eq!(resp.status(), 200);
    let j: Value = resp.json().await.expect("json");
    assert_eq!((j["text"].clone(), j["duration"].clone(), j.get("segments").is_none()), (json!("Hallo Welt"), json!(1.5), true));
    let cost = j["usage"]["cost"].as_f64().unwrap_or(0.0);
    assert!((0.0001..=0.0001 + 1e-8).contains(&cost), "{cost}");
    let seen = META_SEEN.lock().clone().expect("Meta aufgerufen");
    assert_eq!(seen.request, json!({"model": "muse-voice-transcribe-1.0", "audioEncoding": "WAV", "mode": "PUSH_TO_TALK", "languageBias": ["German"]}));
    assert_eq!((seen.request_ct.as_str(), seen.request_named), ("application/json", false));
    assert_eq!(hdr(&seen.audio), (1, 24_000, 16));
    let u = crate::e2e::usage_row(j["id"].as_str().unwrap_or(""));
    assert_eq!((u.str("provider"), u.str("model")), ("meta", "meta/muse-voice-transcribe-1.0"));
    assert!(u.f64("cost") >= 0.0001, "{}", u.f64("cost"));

    // Sprecher-Erkennung: diarize → DIARIZATION, Turns als segments mit speaker
    let form = reqwest::multipart::Form::new().text("model", "meta/muse-voice-transcribe-1.0").text("diarize", "true").text("response_format", "verbose_json")
        .part("file", crate::e2e::part(&wav(24_000, 1, 1.5), "b.wav", "audio/wav"));
    let j: Value = crate::e2e::post_form(&app, &c, &key, "/v1/audio/transcriptions", form).await.json().await.expect("json");
    assert_eq!(j["segments"], json!([{"id": 0, "start": 0.0, "end": 0.7, "text": "Hallo", "speaker": "A"}, {"id": 1, "start": 0.8, "end": 1.49, "text": "Welt", "speaker": "B"}]));
    let seen = META_SEEN.lock().clone().expect("Meta aufgerufen");
    assert_eq!((seen.request["mode"].clone(), seen.request.get("languageBias").is_none()), (json!("DIARIZATION"), true));
    assert_eq!(seen.audio, wav(24_000, 1, 1.5), "passendes WAV unverändert");

    // > 2 MB Upload (axum-Standardlimit) geht durch: 130 s WAV ≈ 6,2 MB
    let big = wav(24_000, 1, 130.0);
    let form = reqwest::multipart::Form::new().text("model", "meta/muse-voice-transcribe-1.0").part("file", crate::e2e::part(&big, "big.wav", "audio/wav"));
    let resp = crate::e2e::post_form(&app, &c, &key, "/v1/audio/transcriptions", form).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(META_SEEN.lock().clone().map(|s| s.audio.len()), Some(big.len()));
    // > 10 min → klare Fehlermeldung statt Upstream-400
    let long = wav(16_000, 1, 601.0);
    let form = reqwest::multipart::Form::new().text("model", "meta/muse-voice-transcribe-1.0").part("file", crate::e2e::part(&long, "c.wav", "audio/wav"));
    let resp = crate::e2e::post_form(&app, &c, &key, "/v1/audio/transcriptions", form).await;
    let st = resp.status().as_u16();
    let txt = resp.text().await.unwrap_or_default();
    assert!(st >= 400 && txt.contains("zu lang"), "{st} {txt}");
}


/// Static-URLs tragen den Inhalts-Hash: geänderte JS/CSS kommen sofort beim Browser an (7 Tage Cache), statt
/// unter einer nie hochgezählten Versionsnummer alt zu bleiben.
#[tokio::test]
async fn static_assets_are_content_hashed() {
    let _g = SERIAL.lock().await;
    let (app, _key, c) = crate::e2e::app_key("e2e-assets@example.org").await;
    let html = c.get(app.url("/login")).send().await.expect("GET").text().await.expect("html");
    let re = regex::Regex::new(r#"/static/pages\.js\?v=([0-9a-f]{10})""#).expect("re");
    let v = re.captures(&html).map(|m| m[1].to_string()).unwrap_or_else(|| panic!("kein gehashter pages.js-Link: {}", &html[..html.len().min(600)]));
    let body = llmrouter::assets::Static::get("pages.js").expect("pages.js").data;
    assert_eq!(v, hex::encode(sha2::Sha256::digest(&body))[..10]);
    let r = c.get(app.url(&format!("/static/pages.js?v={v}"))).send().await.expect("GET");
    assert_eq!(r.status(), 200);
    assert!(!html.contains("?v=78\""));
    for f in ["app.js", "app.css", "refine.css", "theme.js"] {
        assert!(html.contains(&llmrouter::assets::asset_url(f)), "{f}");
    }
}
