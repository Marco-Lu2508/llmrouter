//! Fake-Daten der Python-Tests (tests/test_app.py: `_or_models`, `_or_eps`, `_media_models`, `MEDIA_EPS` …) als JSON.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::fake::Fake;

pub fn or_models() -> Vec<Value> {
    vec![
        json!({"id": "deepseek/ds-test", "name": "DeepSeek: DS Test", "canonical_slug": "deepseek/ds-test-20261101",
               "architecture": {"input_modalities": ["text"], "output_modalities": ["text"]}, "supported_parameters": ["reasoning", "tools"],
               "reasoning": {"mandatory": false, "supported_efforts": ["high", "low", "none"], "default_effort": "high"},
               "links": {"details": "/api/v1/models/deepseek/ds-test-20261101/endpoints"}}),
        json!({"id": "newco/new-model", "name": "NewCo: New Model", "description": "Neu bei OpenRouter", "created": 1795000000,
               "architecture": {"input_modalities": ["text", "image"], "output_modalities": ["text"]}, "supported_parameters": ["tools"]}),
        json!({"id": "acme/img-out", "architecture": {"output_modalities": ["image", "text"]}}),
        json!({"id": "deepseek/ds-test:free", "architecture": {"output_modalities": ["text"]}}),
        json!({"id": "openrouter/auto", "architecture": {"output_modalities": ["text"]}}),
        json!({"id": "~deepseek/ds-latest", "name": "DS Latest", "alias_target": {"slug": "deepseek/ds-test", "name": "DS Test"},
               "architecture": {"output_modalities": ["text"]}}),
        json!({"id": "acme/direct-only", "name": "Acme: Direct Only", "architecture": {"input_modalities": ["text"], "output_modalities": ["text"]},
               "supported_parameters": ["max_tokens"]}),
        json!({"id": "deepseek/ds-test:batch", "name": "DS Test (batch)", "architecture": {"output_modalities": ["text"]},
               "links": {"details": "/api/v1/models/deepseek/ds-test-20261101/endpoints"}}),
    ]
}

/// Endpoint-Listen (Pfad → Liste); `wafer` = ob der Wafer-Endpoint von ds-test existiert (`OR_STATE["wafer"]`).
pub fn or_eps(wafer: bool) -> BTreeMap<String, Value> {
    let mut ds = vec![
        json!({"provider_name": "Baidu", "tag": "baidu/fp8", "quantization": "fp8", "context_length": 131072, "max_completion_tokens": 32768,
               "pricing": {"prompt": "0.000000132", "completion": "0.000000396", "input_cache_read": "0.0000000042"},
               "supported_parameters": ["max_tokens", "reasoning", "temperature"]}),
        json!({"provider_name": "Baidu", "tag": "baidu/fp8/flex", "service_tier": "flex", "pricing": {"prompt": "0.0000001", "completion": "0.0000002"}}),
        json!({"provider_name": "Gratis", "tag": "gratis", "pricing": {"prompt": "0", "completion": "0"}}),
        json!({"provider_name": "DeepInfra", "tag": "deepinfra/fp8", "pricing": {"prompt": "0.0000013", "completion": "0.0000026"}}),
    ];
    if wafer {
        ds.push(json!({"provider_name": "Wafer", "tag": "wafer/us", "quantization": "mxfp4", "context_length": 1048576,
                       "pricing": {"prompt": "0.00000019", "completion": "0.000008"},
                       "supported_parameters": ["max_tokens", "reasoning", "tools", "tool_choice"]}));
    }
    let batch = json!([
        {"provider_name": "Baidu", "tag": "baidu/fp8", "pricing": {"prompt": "0.00000005", "completion": "0.0000002", "input_cache_read": "0.000000002"}},
        {"provider_name": "Gratis", "tag": "gratis", "pricing": {"prompt": "0", "completion": "0"}},
        {"provider_name": "Together", "tag": "together", "quantization": "fp8", "pricing": {"prompt": "0.0000001", "completion": "0.0000004"}}
    ]);
    let direct = json!([{"provider_name": "DeepInfra", "tag": "deepinfra/fp8", "quantization": "fp8",
                         "pricing": {"prompt": "0.0000004", "completion": "0.0000008"}, "supported_parameters": ["max_tokens"]}]);
    let newco = json!([
        {"provider_name": "Together", "tag": "together", "quantization": "unknown", "context_length": 400000,
         "pricing": {"prompt": "0.000001", "completion": "0.000002", "internal_reasoning": "0.000003", "discount": 0.2,
                     "overrides": [{"min_prompt_tokens": 200000, "prompt": "0.000002", "completion": "0.000004"},
                                   {"utc_start": 0, "utc_end": 1400, "prompt": "0.000001", "completion": "0.000002"},
                                   {"utc_start": 1400, "utc_end": 0, "prompt": "0.0000005", "completion": "0.000001"}]},
         "supported_parameters": ["tools", "max_tokens"], "status": 0, "uptime_last_30m": 99.5},
        {"provider_name": "Together", "tag": "together/fast", "service_tier": "priority",
         "pricing": {"prompt": "0.000002", "completion": "0.000006"}, "supported_parameters": ["tools", "max_tokens"]},
        {"provider_name": "Morph", "tag": "morph/fast", "service_tier": "priority", "status": -2,
         "pricing": {"prompt": "0.0000009", "completion": "0.0000018"}, "supported_parameters": ["tools", "max_tokens"]}
    ]);
    BTreeMap::from([
        ("/api/v1/models/deepseek/ds-test:batch/endpoints".to_string(), batch),
        ("/api/v1/models/deepseek/ds-test-20261101/endpoints".to_string(), Value::from(ds)),
        ("/api/v1/models/acme/direct-only/endpoints".to_string(), direct),
        ("/api/v1/models/newco/new-model/endpoints".to_string(), newco),
    ])
}

pub fn or_providers() -> Vec<Value> {
    ["baidu:Baidu", "wafer:Wafer", "together:Together", "morph:Morph", "deepinfra:DeepInfra"]
        .iter()
        .map(|s| {
            let (a, b) = s.split_once(':').unwrap_or(("", ""));
            json!({"slug": a, "name": b})
        })
        .collect()
}

/// Fake-Daten wie der Python-Test (Text-Modelle, Anbieter, Anbieter-Seite von Baidu).
pub fn base_fake() -> Fake {
    Fake {
        text_models: or_models(),
        all_models: or_models(),
        providers: or_providers(),
        endpoints: or_eps(true),
        pages: BTreeMap::from([("baidu".to_string(), "Baidu Qianfan Models | OpenRouter".to_string())]),
        ..Default::default()
    }
}

fn media_models() -> Vec<Value> {
    let m = |id: &str, name: &str, i: Value, o: &str, ep: &str| {
        json!({"id": id, "name": name, "architecture": {"input_modalities": i, "output_modalities": [o]}, "endpoints": [ep]})
    };
    let mut img = m("acme/img-gen", "Acme: Img Gen", json!(["text", "image"]), "image", "/api/v1/images");
    img["created"] = json!(1795000000);
    vec![
        img,
        m("acme/vid-gen", "Acme: Vid Gen", json!(["text", "image"]), "video", "/api/v1/videos"),
        m("acme/tts-1", "Acme: TTS 1", json!(["text"]), "speech", "/api/v1/audio/speech"),
        m("acme/stt-1", "Acme: STT 1", json!(["audio"]), "transcription", "/api/v1/audio/transcriptions"),
        m("acme/rerank-1", "Acme: Rerank 1", json!(["text"]), "rerank", "/api/v1/rerank"),
        json!({"id": "acme/img-free:free", "architecture": {"output_modalities": ["image"]}, "endpoints": ["/api/v1/images"]}),
    ]
}

/// Fake-Daten des Medien-Tests: Text-Daten + Medien-Modelle, -Endpoints, Video- und Sprach-Listen.
pub fn media_fake() -> Fake {
    let mut f = base_fake();
    f.text_models.extend(media_models());
    f.all_models = f.text_models.clone();
    let tg = |pr: Value| json!([{"provider_name": "Together", "tag": "together", "pricing": pr}]);
    f.endpoints.insert("/api/v1/models/acme/vid-gen/endpoints".into(), tg(json!({})));
    f.endpoints.insert("/api/v1/models/acme/tts-1/endpoints".into(), tg(json!({"prompt": "0.00001", "completion": "0"})));
    f.endpoints.insert("/api/v1/models/acme/stt-1/endpoints".into(), tg(json!({"prompt": "0.0001", "completion": "0"})));
    f.endpoints.insert("/api/v1/models/acme/rerank-1/endpoints".into(), tg(json!({"prompt": "0", "completion": "0"})));
    f.endpoints.insert(
        "/api/v1/images/models/acme/img-gen/endpoints".into(),
        json!([
            {"provider_name": "Together", "provider_slug": "together", "provider_tag": "together",
             "supported_parameters": {"resolution": {"type": "enum", "values": ["1K", "2K"]}, "n": {"type": "range", "min": 1, "max": 2}},
             "pricing": [{"billable": "output_image", "unit": "image", "cost_usd": 0.02}, {"billable": "input_image", "unit": "image", "cost_usd": 0.005}]},
            {"provider_name": "Wafer", "provider_slug": "wafer", "provider_tag": "wafer", "pricing": [{"billable": "input_image", "unit": "image", "cost_usd": 0.001}]}
        ]),
    );
    f.videos = vec![json!({"id": "acme/vid-gen", "supported_durations": [4, 8], "supported_resolutions": ["720p", "1080p"], "generate_audio": false,
                           "pricing_skus": {"duration_seconds_720p": "0.10", "duration_seconds_1080p": "0.20"}})];
    f.speech = vec![json!({"id": "acme/tts-1", "output_modalities": [{"type": "speech", "supported_parameters": {
        "voice": {"type": "enum", "values": ["anna", "ben"]}, "response_format": {"type": "enum", "values": ["mp3", "pcm"]}}}]})];
    f
}
