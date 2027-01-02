//! W4 (sync): Gegenstücke zu tests/test_billing_sync.py, tests/test_direct_sync.py und den
//! DeepInfra-/Direkt-Tests aus tests/test_app.py. Nur Fakes auf 127.0.0.1 – keine echten Netz-Calls.
mod common;
#[path = "w4_sync/billing.rs"]
mod billing;
#[path = "w4_sync/direct.rs"]
mod direct;
#[path = "w4_sync/dump.rs"]
mod dump;
#[path = "w4_sync/fix.rs"]
mod fix;
#[path = "w4_sync/vectors.rs"]
mod vectors;

use llmrouter::admin_upstream::reasoning_caps_from;
use llmrouter::billing_sync::{ceil8, kind, Kind};
use llmrouter::direct_sync::{self as ds};
use llmrouter::provider_sync::{dep_ts, DI_LIST};
use serde_json::json;

#[test]
fn test_dep_ts_formats() {
    assert_eq!(dep_ts(Some(&json!(1_700_000_000))), Some(1_700_000_000.0));
    assert_eq!(dep_ts(Some(&json!(0))), None);
    assert_eq!(dep_ts(Some(&json!(true))), None);
    assert_eq!(dep_ts(None), None);
    assert_eq!(dep_ts(Some(&json!("2026-02-26T08:32:52+00:00"))), Some(1_772_094_772.0));
    assert_eq!(dep_ts(Some(&json!("2026-02-26T08:32:52Z"))), Some(1_772_094_772.0));
    assert_eq!(dep_ts(Some(&json!("kaputt"))), None);
}

#[test]
fn test_di_list_url() {
    assert_eq!(DI_LIST, "https://api.deepinfra.com/models/list");
}

#[test]
fn test_plain_pricing_rules() {
    let base = json!({"prompt": 0.0000015, "completion": 0.000009});
    let mk = |extra: serde_json::Value| {
        let mut m = base.as_object().unwrap().clone();
        for (k, v) in extra.as_object().unwrap() {
            m.insert(k.clone(), v.clone());
        }
        json!({"pricing": m})
    };
    assert!(ds::plain(&mk(json!({"image": 0.0000015, "audio": 0.000003, "web_search": 0.014}))));
    assert!(!ds::plain(&mk(json!({"image": 0.0025}))));          // eigener Bildpreis
    assert!(!ds::plain(&mk(json!({"request": 0.01}))));          // Request-Preis
    assert!(ds::plain(&mk(json!({"image": 0}))));
}

#[test]
fn test_tokenplan_family_mapping() {
    assert_eq!(ds::target("qwen-tokenplan", "glm-5.4"), (Some("z-ai/glm-5.4".into()), vec!["alibaba".into(), "z-ai".into()]));
    assert_eq!(
        ds::target("qwen-tokenplan", "deepseek-v5-pro"),
        (Some("deepseek/deepseek-v5-pro".into()), vec!["alibaba".into(), "deepseek".into()])
    );
    assert_eq!(ds::target("qwen-tokenplan", "qwen4.1-max").0.as_deref(), Some("qwen/qwen4.1-max"));
    for skip in ["auto", "decision-model", "qwen-image-3.0-pro", "wan3.0-video", "qwen-audio-3.0-tts-plus"] {
        assert!(ds::TP_SKIP.is_match(skip), "{skip}");
    }
    assert!(!ds::TP_SKIP.is_match("glm-5.4"));
}

#[test]
fn test_ceil8_matches_python() {
    assert_eq!(ceil8(0.048), 0.048);
    assert!((ceil8(0.1234567891) - 0.12345679).abs() < 1e-12);
}

#[test]
fn test_reasoning_caps_from_anthropic() {
    let m = json!({"capabilities": {"thinking": {"types": {"enabled": {"supported": true}, "adaptive": {"supported": true}, "disabled": {"supported": false}}},
                                    "effort": {"supported": true, "low": {"supported": true}, "high": {"supported": true}, "max": {"supported": false}}}});
    let s = reasoning_caps_from(&m).expect("caps");
    let v: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert_eq!(v["enabled"], json!(true));
    assert_eq!(v["disabled"], json!(false));
    assert_eq!(v["efforts"], json!(["low", "high"]));
    assert!(v.get("between_tools").is_none(), "nicht genannt → an_caps ergänzt nach Version");
    let m = json!({"capabilities": {"thinking": {"types": {"between_tools": {"supported": true}}}}});
    let v: serde_json::Value = serde_json::from_str(&reasoning_caps_from(&m).unwrap()).unwrap();
    assert_eq!(v["between_tools"], json!(true));
    assert!(reasoning_caps_from(&json!({})).is_none());
}

#[test]
fn test_billing_kind_sources() {
    use llmrouter::db::Row;
    let mut p = Row::new();
    p.insert("type".into(), json!("openai"));
    p.insert("base_url".into(), json!("https://api.openai.com/v1"));
    p.insert("billing_key_enc".into(), json!("tok"));
    p.insert("api_key_enc".into(), json!("tok"));
    p.insert("via_id".into(), json!(null));
    assert_eq!(kind(Some(&p)), Some(Kind::OpenAi));
    p.insert("billing_key_enc".into(), json!(null));
    assert_eq!(kind(Some(&p)), None);
    assert_eq!(kind(None), None);
}

// --- Python-Vektoren: Tagesabgleich, direct_sync, DeepInfra-Sync, fetch_upstream_models --------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vectors_billing_sync_matches_python() {
    let _g = vectors::SERIAL.lock().await;
    assert!(vectors::run_all("billing_").await >= 30);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vectors_direct_sync_matches_python() {
    let _g = vectors::SERIAL.lock().await;
    assert!(vectors::run_all("direct_sync").await >= 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vectors_provider_sync_and_fetch_match_python() {
    let _g = vectors::SERIAL.lock().await;
    assert!(vectors::run_all("provider_sync").await + vectors::run_all("fetch_upstream").await >= 15);
}
