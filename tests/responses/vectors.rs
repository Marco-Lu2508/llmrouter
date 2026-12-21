//! Python-Vektoren (tests/fixtures/responses_vectors.json, erzeugt von gen_responses_vectors.py mit dem Original):
//! reine Umsetzungsfunktionen aus responses/completions/apipaths, inkl. Chunk-Grenzen der Stream-Umsetzer.
use bytes::Bytes;
use futures::{StreamExt, stream};
use llmrouter::apipaths::{close_match, ratio};
use llmrouter::completions as cp;
use llmrouter::core::Route;
use llmrouter::responses as rs;
use llmrouter::translate::util::set_clock;
use llmrouter::web::pathfix::fix_path;
use regex::Regex;
use serde_json::{Map, Value, json};

fn cases() -> Vec<Value> {
    let v: Value = serde_json::from_str(include_str!("../fixtures/responses_vectors.json")).expect("vectors");
    v["cases"].as_array().cloned().unwrap_or_default()
}

/// Zufällige IDs (`resp_<24 hex>` …) maskieren wie der Generator.
fn mask(v: &Value) -> Value {
    let re = Regex::new(r"\b(resp|msg|rs|fc|call)_[0-9a-f]{24}\b").expect("re");
    match v {
        Value::String(s) => Value::String(re.replace_all(s, "${1}_X").into_owned()),
        Value::Array(a) => Value::Array(a.iter().map(mask).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), mask(x))).collect()),
        other => other.clone(),
    }
}

/// Gegenstück zu `sse_split`: SSE-Bytes → [[event, data]].
fn sse_split(raw: &[u8]) -> Value {
    let s = String::from_utf8_lossy(raw).into_owned();
    let mut out = Vec::new();
    for block in s.split("\n\n") {
        if block.trim().is_empty() {
            continue;
        }
        let (mut ev, mut data): (Value, Option<String>) = (Value::Null, None);
        for line in block.split('\n') {
            if let Some(e) = line.strip_prefix("event: ") {
                ev = json!(e);
            } else if let Some(d) = line.strip_prefix("data: ") {
                data = Some(d.to_string());
            }
        }
        let d = match data {
            Some(d) => serde_json::from_str::<Value>(&d).unwrap_or(json!(d)),
            None => Value::Null,
        };
        out.push(json!([ev, d]));
    }
    mask(&Value::Array(out))
}

fn route_of(v: &Value) -> Route {
    Route::from_row(v.as_object().unwrap_or(&Map::new()))
}

fn nsmap_of(v: &Value) -> rs::NsMap {
    let mut m = rs::NsMap::default();
    for (k, x) in v.as_object().into_iter().flatten() {
        m.0.push((k.clone(), x[0].as_str().unwrap_or("").into(), x[1].as_str().unwrap_or("").into()));
    }
    m
}

fn nsmap_json(m: &rs::NsMap) -> Value {
    Value::Object(m.0.iter().map(|(k, ns, f)| (k.clone(), json!([ns, f]))).collect())
}

fn chunks_of(c: &Value) -> Vec<Bytes> {
    c["chunks"].as_array().into_iter().flatten().map(|x| Bytes::from(x.as_str().unwrap_or("").to_string())).collect()
}

fn byte_stream(ch: Vec<Bytes>) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Unpin + Send + 'static {
    stream::iter(ch.into_iter().map(Ok::<Bytes, std::io::Error>))
}

fn ev_json(e: &(Option<String>, String)) -> Value {
    let d = if e.1 == "[DONE]" { json!("[DONE]") } else { serde_json::from_str(&e.1).unwrap_or(Value::Null) };
    json!([e.0, d])
}

/// Gegenstück zu `run_events` des Generators: groups[0] = Start, groups[i+1] = Ausgabe für Event i, letzte Gruppe nach Ende.
fn run_events(c: &Value) -> Value {
    let mut r = rs::RespToChat::new();
    let mut groups: Vec<Vec<Value>> = vec![r.start().iter().map(ev_json).collect()];
    for ev in c["events"].as_array().into_iter().flatten() {
        if r.done {
            break;
        }
        let out = r.push(ev[0].as_str(), ev[1].as_str().unwrap_or(""));
        groups.push(out.iter().map(ev_json).collect());
    }
    let fin: Vec<Value> = r.finish().iter().map(ev_json).collect();
    if r.done && groups.len() > 1 {
        if let Some(g) = groups.last_mut() {
            g.extend(fin);
        } // Python: break → [DONE] im Schritt des letzten Events
    } else if r.done {
        groups[0].extend(fin);
    } else {
        groups.push(fin);
    }
    json!(groups)
}

fn run_case(c: &Value) -> Result<Value, String> {
    let a = c["args"].as_array().cloned().unwrap_or_default();
    let s = |i: usize| a.get(i).and_then(Value::as_str).unwrap_or("").to_string();
    let opt_s = |i: usize| a.get(i).and_then(Value::as_str).map(String::from);
    Ok(match c["fn"].as_str().unwrap_or("") {
        "usage_r2c" => rs::usage_r2c(a.first().filter(|v| !v.is_null())),
        "usage_c2r" => rs::usage_c2r(a.first().filter(|v| !v.is_null())).unwrap_or(Value::Null),
        "chat_to_responses" => rs::chat_to_responses(&a[0]),
        "responses_to_chat" => rs::responses_to_chat(&a[0], &s(1)),
        "flatten_tools" => {
            let (t, m) = rs::flatten_tools(a[0].as_array().map(Vec::as_slice).unwrap_or(&[])).map_err(|e| e.0)?;
            json!([t, nsmap_json(&m)])
        }
        "responses_to_chat_request" => mask(&rs::responses_to_chat_request(&a[0]).map_err(|e| e.0)?),
        "chat_to_responses_response" => {
            let m = a.get(2).filter(|v| !v.is_null()).map(nsmap_of);
            mask(&rs::chat_to_responses_response(&a[0], &s(1), m.as_ref()))
        }
        "_validate" => rs::validate(&a[0]).map(Value::from).unwrap_or(Value::Null),
        "native_payload" => rs::native_payload(&a[0], &route_of(&a[1]), opt_s(2).as_deref()),
        "is_native" => json!(rs::is_native(&route_of(&a[0]))),
        "responses_only" => json!(rs::responses_only(&s(0))),
        "to_chat" => cp::to_chat(&a[0], a[1].as_bool().unwrap_or(false)).map_err(|e| e.0)?,
        "_unfence" => json!(cp::unfence(&s(0))),
        "_text_of" => json!(cp::msg_text(&a[0])),
        "get_close_matches" => {
            let ps: Vec<String> = a[1].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
            let refs: Vec<&str> = ps.iter().map(String::as_str).collect();
            json!(close_match(&s(0), &refs, 0.75).map(|x| vec![x]).unwrap_or_default())
        }
        "ratio" => json!(ratio(&s(0), &s(1))),
        "fix_path" => json!(fix_path(&s(0), Some(&s(1)))),
        other => return Err(format!("unbekannte Funktion {other}")),
    })
}

fn run_async(c: &Value) -> Value {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let ch = chunks_of(c);
        let collect = |s: Vec<Result<Bytes, std::io::Error>>| -> Vec<u8> { s.into_iter().filter_map(Result::ok).flat_map(|b| b.to_vec()).collect() };
        match c["fn"].as_str().unwrap_or("") {
            "chat_stream_to_responses" => {
                let m = c.get("nsmap").filter(|v| v.is_object()).map(nsmap_of);
                let out = rs::chat_stream_to_responses(byte_stream(ch), "mod/x".into(), m).collect::<Vec<_>>().await;
                sse_split(&collect(out))
            }
            "_legacy_stream" => {
                let out = cp::legacy_stream(byte_stream(ch), c["echo"].as_str().unwrap_or("").into()).collect::<Vec<_>>().await;
                sse_split(&collect(out))
            }
            "_fim_stream" => sse_split(&collect(cp::fim_stream(byte_stream(ch)).collect::<Vec<_>>().await)),
            _ => Value::Null,
        }
    })
}

fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64() || (x.as_f64().zip(y.as_f64()).is_some_and(|(p, q)| (p - q).abs() < 1e-9)),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q)),
        (Value::Object(x), Value::Object(y)) => x.len() == y.len() && x.iter().all(|(k, p)| y.get(k).is_some_and(|q| same(p, q))),
        _ => a == b,
    }
}

#[test]
fn test_python_vectors_responses_completions_apipaths() {
    set_clock(Some(1_700_000_000));
    let mut fails: Vec<String> = Vec::new();
    let all = cases();
    assert!(all.len() > 150, "zu wenige Vektoren: {}", all.len());
    for c in &all {
        let name = c["name"].as_str().unwrap_or("?");
        let f = c["fn"].as_str().unwrap_or("");
        let got: Result<Value, String> = match f {
            "responses_events_to_chat" => Ok(run_events(c)),
            "chat_stream_to_responses" | "_legacy_stream" | "_fim_stream" => Ok(run_async(c)),
            _ => run_case(c),
        };
        // ent-fees: _validate erlaubt jetzt gebührenexplizit gezählte Hosted-Tools (web_search);
        // der Python-Vektor erwartet noch die alte Ablehnung. Genau diese Abweichung ist gewollt.
        let fee_validate_deviation = f == "_validate"
            && c["args"].to_string().contains("\"web_search\"")
            && got.is_ok();
        let ok = fee_validate_deviation || match (&got, c.get("error"), c.get("out")) {
            (Err(e), Some(exp), _) => exp.as_str() == Some(e.as_str()),
            (Ok(g), None, Some(exp)) => {
                let g = if f == "responses_to_chat" || f == "chat_to_responses" { mask(g) } else { g.clone() };
                same(&g, exp)
            }
            _ => false,
        };
        if !ok {
            fails.push(format!("{name} {}\n  erwartet: {}\n  erhalten: {:?}", c["args"].to_string().chars().take(200).collect::<String>(), c.get("out").or(c.get("error")).map(|v| v.to_string()).unwrap_or_default(), got));
        }
    }
    set_clock(None);
    assert!(fails.is_empty(), "{} von {} Vektoren weichen ab:\n{}", fails.len(), all.len(), fails.iter().take(6).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn test_responses_converters_roundtrip() {
    let p = json!({"model": "m", "messages": [{"role": "system", "content": "S"}, {"role": "user", "content": [{"type": "text", "text": "A"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,xx"}}]},
        {"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "R"}], "max_completion_tokens": 40, "reasoning_effort": "low",
        "response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": {"type": "object"}}}});
    let r = rs::chat_to_responses(&p);
    assert_eq!(r["input"][1]["content"][1], json!({"type": "input_image", "image_url": "data:image/png;base64,xx"}));
    assert!(r["input"][2]["type"] == "function_call" && r["input"][3]["type"] == "function_call_output");
    assert!(r["max_output_tokens"] == 40 && r["reasoning"] == json!({"effort": "low"}) && r["text"]["format"]["type"] == "json_schema");
    let inp: Vec<Value> = r["input"].as_array().map(|a| a[1..].to_vec()).unwrap_or_default();
    let back = rs::responses_to_chat_request(&json!({"model": "m", "instructions": "S", "input": inp, "max_output_tokens": 10,
        "text": r["text"], "reasoning": {"effort": "low"}}))
    .expect("ok");
    assert_eq!(back["messages"][0], json!({"role": "system", "content": "S"}));
    assert_eq!(back["messages"][2]["tool_calls"][0]["id"], "c1");
    assert!(back["response_format"]["type"] == "json_schema" && back["reasoning_effort"] == "low");
    assert!(rs::responses_to_chat_request(&json!({"model": "m", "input": "x", "previous_response_id": "r"})).is_err());
}

/// Die Responses-API nimmt `max_output_tokens` erst ab 16 an (Chat Completions schon ab 1): beim Umsetzen und im
/// nativen Durchreichen anheben statt den Request mit 400 scheitern zu lassen. (Vektoren 9, 10, 93 bewusst angepasst.)
#[test]
fn responses_max_output_tokens_minimum() {
    let msg = json!([{"role": "user", "content": "ping"}]);
    assert_eq!(rs::chat_to_responses(&json!({"model": "m", "messages": msg, "max_tokens": 1}))["max_output_tokens"], 16);
    assert_eq!(rs::chat_to_responses(&json!({"model": "m", "messages": msg, "max_completion_tokens": 300}))["max_output_tokens"], 300);
    assert!(rs::chat_to_responses(&json!({"model": "m", "messages": msg})).get("max_output_tokens").is_none());
    assert_eq!(rs::RESP_MIN_OUTPUT, 16);
}
