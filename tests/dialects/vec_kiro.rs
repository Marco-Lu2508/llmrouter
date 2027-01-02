//! Vergleichsvektoren kiro: build_request, Header, EventStream, Antwort (Stream + Collect).
use bytes::Bytes;
use futures::StreamExt;
use llmrouter::kiro::{self as K, stream::{HVal, hval_json}};
use serde_json::{Value, json};

use super::util::{Diffs, hex_to_bytes, mask, mask_text};

fn opt_i64(v: &Value) -> Option<i64> {
    v.as_i64()
}

pub fn build(vec: &Value, d: &mut Diffs) {
    for c in vec["kiro_build"].as_array().into_iter().flatten() {
        let rspec = if c["rspec"].is_null() { None } else { Some(&c["rspec"]) };
        let arn = c["profile_arn"].as_str();
        let got = K::build_request(&c["oa"], c["model"].as_str().unwrap_or(""), opt_i64(&c["max_output"]), rspec, arn, c["images_ok"].as_bool());
        let name = c["name"].as_str().unwrap_or("?");
        // Seit den Vektoren: Claude ab 4.7 nimmt keine Sampling-Werte, 4.5/4.6 nur einen davon.
        let mut want = c["out"].clone();
        let gone: &[&str] = match name {
            "think_opus_none" | "think_opus_empty" | "think_off" | "think_noeffort_dict" => &["temperature", "topP"],
            "think_non_adaptive" => &["topP"],
            _ => &[],
        };
        if let Some(inf) = want.get_mut("inferenceConfig").and_then(Value::as_object_mut) {
            inf.retain(|k, _| !gone.contains(&k.as_str()));
            if !gone.is_empty() && inf.is_empty() {
                want.as_object_mut().unwrap().remove("inferenceConfig");
            }
        }
        d.eq(&format!("build_request[{name}]"), &mask(&got), &mask(&want));
    }
}

pub fn headers_misc(vec: &Value, d: &mut Diffs) {
    for (i, c) in vec["kiro_headers"].as_array().into_iter().flatten().enumerate() {
        let key = c["key"].as_str();
        let accept = c["accept"].as_str();
        let got = if c["target"].as_str() == Some("__default__") {
            match accept {
                Some(a) => K::headers(key, Some(K::TARGET), a),
                None => K::chat_headers(key),
            }
        } else {
            K::headers(key, c["target"].as_str(), accept.unwrap_or("application/vnd.amazon.eventstream"))
        };
        let got: serde_json::Map<String, Value> = got.into_iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        d.eq(&format!("headers[{i}]"), &mask(&Value::Object(got)), &mask(&c["out"]));
    }
    let m = &vec["kiro_misc"];
    for r in m["is_kiro"].as_array().into_iter().flatten() {
        d.eq(&format!("is_kiro[{}]", r[0]), &json!(K::is_kiro(r[0].as_str().unwrap_or(""))), &r[1]);
    }
    for r in m["supports_images"].as_array().into_iter().flatten() {
        d.eq(&format!("supports_images[{}]", r[0]), &json!(K::supports_images(r[0].as_str().unwrap_or(""))), &r[1]);
    }
    for r in m["levels"].as_array().into_iter().flatten() {
        d.eq(&format!("levels[{}]", r[0]), &K::levels(r[0].as_str().unwrap_or("")).unwrap_or(Value::Null), &r[1]);
    }
}

fn hdr_json(h: &[(String, HVal)]) -> Value {
    Value::Object(h.iter().map(|(k, v)| (k.clone(), hval_json(v))).collect())
}

pub fn eventstream(vec: &Value, d: &mut Diffs) {
    for c in vec["eventstream"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or("?");
        let mut es = K::EventStream::new();
        let mut results = Vec::new();
        for ch in c["chunks"].as_array().into_iter().flatten() {
            match es.feed(&hex_to_bytes(ch.as_str().unwrap_or(""))) {
                Ok(fr) => results.push(json!({"frames": fr.iter().map(|(h, p)| json!([hdr_json(h), hex::encode(p)])).collect::<Vec<_>>()})),
                Err(e) => {
                    results.push(json!({"error": format!("KiroError: {e}")}));
                    break;
                }
            }
        }
        d.eq(&format!("eventstream[{name}].results"), &Value::Array(results), &c["results"]);
        d.eq(&format!("eventstream[{name}].buf_len"), &json!(es.buf.len()), &c["buf_len"]);
    }
    for (i, c) in vec["encode_event"].as_array().into_iter().flatten().enumerate() {
        let got = K::encode_event(c["type"].as_str().unwrap_or(""), &c["payload"], c["mt"].as_str().unwrap_or("event"));
        d.eq_text(&format!("encode_event[{i}]"), &hex::encode(got), c["hex"].as_str().unwrap_or(""));
    }
    for c in vec["crc32"].as_array().into_iter().flatten() {
        let got = K::stream::crc32(&hex_to_bytes(c["hex"].as_str().unwrap_or("")));
        d.eq(&format!("crc32[{}]", c["hex"].as_str().unwrap_or("").len()), &json!(got), &c["crc"]);
    }
}

async fn run_stream(chunks: &[String], model: &str, ctx: Option<i64>, bill: bool) -> Vec<String> {
    let items: Vec<Result<Bytes, std::io::Error>> = chunks.iter().map(|h| Ok(Bytes::from(hex_to_bytes(h)))).collect();
    let s = K::oa_events(futures::stream::iter(items), model.to_string(), ctx, bill);
    futures::pin_mut!(s);
    let mut out = Vec::new();
    while let Some(x) = s.next().await {
        out.push(x);
    }
    out
}

pub async fn answer(vec: &Value, d: &mut Diffs) {
    for c in vec["kiro_answer"].as_array().into_iter().flatten() {
        let name = c["name"].as_str().unwrap_or("?");
        let model = c["model"].as_str().unwrap_or("");
        let ctx = opt_i64(&c["ctx"]);
        let bill = c["bill"].as_bool().unwrap_or(true);
        for tag in ["stream", "stream_split"] {
            let chunks: Vec<String> = c[tag]["chunks"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
            let got: Vec<Value> = run_stream(&chunks, model, ctx, bill).await.iter().map(|s| json!(mask_text(s))).collect();
            let want: Vec<Value> = c[tag]["out"].as_array().into_iter().flatten().map(|s| json!(mask_text(s.as_str().unwrap_or("")))).collect();
            d.eq(&format!("answer[{name}].{tag}"), &Value::Array(got), &Value::Array(want));
        }
        let raw = hex_to_bytes(c["raw"].as_str().unwrap_or(""));
        let got = match K::collect(&raw, model, ctx, bill, c["pt_fallback"].as_i64().unwrap_or(0)) {
            Ok(v) => json!({"ok": v}),
            Err(e) => json!({"error": e.to_string()}),
        };
        d.eq(&format!("answer[{name}].collect"), &mask(&got), &mask(&c["collect"]));
    }
}
