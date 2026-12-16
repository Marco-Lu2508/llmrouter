//! Port von `test_media_models` und `test_deepinfra_media` (tests/test_app.py).
//! Katalog/Sync/Preise/Anzeige laufen hier; Medien-API (/v1/images …), Video-Jobs, Playground und Seiten sind
//! TODO(W5)/TODO(W6), DeepInfra-Sync liegt in provider_sync/media_direct (anderer Task, Stub).

use llmrouter::db::{self, RowExt};
use llmrouter::media;
use serde_json::{json, Value};

use super::{data, j, route_by_up, run_sync, setup};

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn om(slug: &str) -> String {
    db::q1("SELECT output_modalities FROM models WHERE slug=?", &[&slug]).map(|r| r.str("output_modalities").to_string()).unwrap_or_default()
}

#[tokio::test]
async fn test_media_models() {
    crate::common::init_env();
    let _s = crate::fake::SERIAL.lock().await;
    crate::fake::reset_db();
    let (_up, fk, pid) = setup(data::media_fake(), "or-media", None).await;
    let res = run_sync(pid).await;
    let m = res.get("media").cloned().unwrap_or(Value::Null);
    let c = |k: &str| m[k].as_i64().unwrap_or(-1);
    assert!(c("image") == 1 && c("video") == 1 && c("speech") == 1 && c("transcription") == 1 && c("rerank") == 1, "{m}");
    assert!(om("acme/img-gen") == "image" && om("acme/vid-gen") == "video" && om("acme/tts-1") == "speech");
    // :free nie, Bild+Text ohne API nie
    assert!(db::q1("SELECT 1 FROM models WHERE slug IN ('acme/img-free:free','acme/img-out')", &[]).is_none());
    let ri = route_by_up("acme/img-gen@together").expect("img");
    let mp = j(&ri, "media_pricing");
    let prices: Vec<f64> = mp["items"].as_array().map(|a| a.iter().filter_map(|i| i["price"].as_f64()).collect()).unwrap_or_default();
    assert!(prices == [0.0211, 0.005275] && ri.f64("price_in") == 0.0);
    assert!(route_by_up("acme/img-gen@wafer").is_none(), "ohne Ergebnisbild-Preis nie");
    // Video: SKU-Preise × Gebühr, Auflösungen; TTS/STT/Rerank-Preise
    let rv = j(&route_by_up("acme/vid-gen@together").expect("vid"), "media_pricing");
    assert!(close(rv["skus"]["duration_seconds_720p"]["price"].as_f64().unwrap_or(0.0), 0.1055));
    assert_eq!(rv["durations"], json!([4, 8]));
    let rt = j(&route_by_up("acme/tts-1@together").expect("tts"), "media_pricing");
    assert!(close(rt["per_char"].as_f64().unwrap_or(0.0), 0.00001055) && rt["params"]["voice"] == json!(["anna", "ben"]));
    let rs = j(&route_by_up("acme/stt-1@together").expect("stt"), "media_pricing");
    assert!(close(rs["per_second"].as_f64().unwrap_or(0.0), 0.0001055));
    let rr = j(&route_by_up("acme/rerank-1@together").expect("rerank"), "media_pricing");
    assert!(rr["usage_only"] == true && rr["per_mtok"].is_null());
    // Anzeige (Modellseite): Zeilen und Einstiegspreis je Art
    let rows = media::price_rows(mp.as_object().unwrap_or(&Default::default()));
    assert_eq!(rows[0]["label"], "Ergebnisbild");
    assert_eq!(media::headline(mp.as_object().unwrap_or(&Default::default())), (Some(0.0211), "Bild".to_string()));
    let vrows = media::price_rows(rv.as_object().unwrap_or(&Default::default()));
    assert!(vrows[0]["label"].as_str().unwrap_or("").contains("720p"));
    assert_eq!(media::headline(rr.as_object().unwrap_or(&Default::default())), (None, "nach Verbrauch".to_string()));
    // TODO(W5): /v1/images (+ /generations, /edits), /v1/audio/speech (x-llmrouter-cost 0.0001055, /generation-Nachprüfung
    //   media_api.reconcile_once), /v1/audio/transcriptions (WAV 1 s → 0.000211), /v1/rerank (usage.cost × Gebühr),
    //   /v1/videos (Job anlegen, pollen, genau einmal abrechnen, Besitzer-Prüfung, Content-Proxy), media_api.reserve,
    //   Discovery /v1/images/models, /v1/videos/models, /v1/audio/speech/models – media_api.rs/media_video.rs sind Stubs.
    // TODO(W6): Playground, Modellseiten je Art (/acme/tts-1 …), /docs#media, /settings/activity, 403 ohne CSRF.
    // Endpoint verschwindet bei OpenRouter → Route aus
    fk.lock().endpoints.insert("/api/v1/models/acme/rerank-1/endpoints".into(), json!([]));
    run_sync(pid).await;
    let off = db::q1("SELECT enabled FROM routes WHERE upstream_model='acme/rerank-1@together'", &[]).map(|r| r.i64("enabled"));
    assert_eq!(off, Some(0));
}

/// Port von `test_deepinfra_media`: der DeepInfra-Sync (`provider_sync.sync_deepinfra`, `media_direct`) liegt nicht in
/// diesem Task – geprüft wird hier die Anzeige des von ihm geschriebenen `media_pricing` (Bild-Preis 0,005 $, Video-SKU).
#[test]
fn test_deepinfra_media() {
    let img = json!({"kind": "image", "api": "deepinfra", "items": [{"billable": "output_image", "unit": "image", "variant": null, "price": 0.005}],
                     "schema": {"properties": {"prompt": {"type": "string"}}}});
    let rows = media::price_rows(img.as_object().unwrap_or(&Default::default()));
    assert!(rows.len() == 1 && rows[0]["label"] == "Ergebnisbild" && rows[0]["unit"] == "Bild");
    assert_eq!(media::headline(img.as_object().unwrap_or(&Default::default())), (Some(0.005), "Bild".to_string()));
    let vid = json!({"kind": "video", "api": "deepinfra", "skus": {"720p": {"price": 0.1, "unit": "second"}, "1080p": {"price": 0.15, "unit": "second"}}});
    assert_eq!(media::headline(vid.as_object().unwrap_or(&Default::default())), (Some(0.1), "Sekunde".to_string()));
    let tts = json!({"kind": "speech", "per_char": 0.000000001, "per_second": null});
    assert_eq!(media::headline(tts.as_object().unwrap_or(&Default::default())).1, "1K Zeichen");
    // TODO(W4/W5): provider_sync.sync_deepinfra (Katalog aus /models/list + in_schema, 0-Cent/abgekündigt nie, Modelle nie
    //   umstempeln), media_direct (Request-Übersetzung je Art, Kosten = inference_status.cost, Video-Hintergrund-Job,
    //   verwaiste Jobs ohne Kosten) und die Seiten/Discovery – dort noch Stubs.
}
