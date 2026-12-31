//! Tests für den Port von app/translate.py und app/thoughts.py.
//! 1. Vergleichsvektoren: `tests/fixtures/translate_vectors.json` (erzeugt von `gen_translate_vectors.py` mit dem
//!    Python-Original) – exakte serde_json::Value-Gleichheit je Fall.
//! 2. Portierte Python-Testfunktionen gleichen Namens. Die HTTP-Tests des Python-Originals (Proxy-Pfad) stehen in W3.
use std::sync::Mutex;

use llmrouter::thoughts::{self, Recorder};
use llmrouter::translate::util::set_clock;
use llmrouter::translate::{self as tr, Meter, SseParser, StreamConv};
use serde_json::{Value, json};

/// Der Thoughts-Speicher ist prozessweit; Tests, die ihn nutzen, laufen nacheinander.
static LOCK: Mutex<()> = Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/translate_vectors.json")).expect("vectors")
}

fn opt(v: &Value) -> Option<&Value> {
    if v.is_null() { None } else { Some(v) }
}

fn parse_data(d: &str) -> Value {
    serde_json::from_str::<Value>(d).unwrap_or_else(|_| json!(d))
}

/// Gegenstück zu `sse_split` im Generator: SSE-Bytes → [[event, data]] mit JSON-geparsten Daten.
fn split_sse(raw: &[u8]) -> Value {
    let mut p = SseParser::new();
    let mut out: Vec<Value> = p.push(raw).unwrap().into_iter().map(|(e, d)| json!([e, parse_data(&d)])).collect();
    if let Some((e, d)) = p.finish() {
        out.push(json!([e, parse_data(&d)]));
    }
    Value::Array(out)
}

fn meter_json(m: &Meter) -> Value {
    json!({"chars": m.chars, "pt": m.pt, "ct": m.ct, "got_usage": m.got_usage, "finish": m.finish, "tools": m.tools,
           "cached": m.cached, "cache_write": m.cache_write, "cache_write_1h": m.cache_write_1h,
           "upstream_cost": m.upstream_cost, "or_fee": m.or_fee, "tier": m.tier})
}

fn events_of(c: &Value) -> Vec<(Option<String>, String)> {
    c["events"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|e| (e[0].as_str().map(str::to_string), e[1].as_str().unwrap_or("").to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn bytes_json(b: &[u8]) -> Value {
    json!({"__bytes__": String::from_utf8_lossy(b)})
}

/// Treibt den passenden Stream-Konverter Event für Event (wie der Python-Generator) und protokolliert die Chunks je Schritt:
/// groups[0] = Start, groups[i+1] = Ausgabe für Event i, letzte Gruppe = Ausgabe nach Eingabe-Ende (nur wenn nicht vorher `done`).
fn run_stream(c: &Value) -> Value {
    let ev = events_of(c);
    let name = c["fn"].as_str().unwrap_or("");
    let args = c["args"].as_array().cloned().unwrap_or_default();
    let kw = c["kwargs"].clone();
    let model = args[0].as_str().unwrap_or("");
    let gid = args[1].as_str().unwrap_or("");
    let mut meter = Meter::new(0.0);
    meter.or_fee = c["meter_in"]["or_fee"].as_f64();
    let mut rec = Recorder::new(None);
    let mut total: i64 = 0;
    let mut groups: Vec<Vec<String>> = Vec::new();
    {
        let mut live = |n: i64| total += n;
        let mut ctx = tr::Ctx { meter: &mut meter, live: &mut live, rec: &mut rec, now: 0.0 };
        let mut conv: Box<dyn tr::StreamConv> = match name {
            "an_stream_to_oa" => Box::new(tr::AnToOaStream::new(
                model,
                gid,
                kw["include_usage"].as_bool().unwrap_or(false),
                kw["provider"].as_str(),
            )),
            "oa_stream_to_an" => Box::new(tr::OaToAnStream::new(model, gid)),
            "oa_stream_to_oa" => Box::new(tr::OaToOaStream::new(
                model,
                gid,
                tr::OaOpts {
                    include_usage: kw["include_usage"].as_bool().unwrap_or(false),
                    exclude: kw["exclude"].as_bool().unwrap_or(false),
                    provider: kw["provider"].as_str(),
                },
            )),
            _ => Box::new(tr::AnToAnStream::new(model, gid)),
        };
        let lossy = |o: tr::Out| -> Vec<String> { o.iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect() };
        groups.push(lossy(conv.start(&mut ctx)));
        for (e, d) in &ev {
            if conv.done() {
                break; // Python: break/return – der Generator fordert kein weiteres Event an
            }
            groups.push(lossy(conv.push(e.as_deref(), d, &mut ctx)));
        }
        if !conv.done() {
            groups.push(lossy(conv.finish(&mut ctx))); // Eingabe erschöpft → Schlussschritt
        }
    }
    let joined: Vec<u8> = groups.iter().flatten().flat_map(|s| s.as_bytes().iter().copied()).collect();
    json!({"sse": split_sse(&joined), "meter": meter_json(&meter), "live": total, "groups": groups})
}

fn iter_sse_case(c: &Value) -> Value {
    let mut p = SseParser::new();
    let mut out: Vec<Value> = Vec::new();
    for ch in c["chunks"].as_array().cloned().unwrap_or_default() {
        for (e, d) in p.push(ch.as_str().unwrap_or("").as_bytes()).unwrap() {
            out.push(json!([e, d]));
        }
    }
    if let Some((e, d)) = p.finish() {
        out.push(json!([e, d]));
    }
    Value::Array(out)
}

/// Fälle mit Lambda im Generator: Eingaben hier 1:1 wie im Generator, Ausgaben werden mit dem Python-Ergebnis verglichen.
fn lambda_case(name: &str) -> Result<Value, String> {
    match name {
        "sse_dict_and_str" => Ok(json!([
            bytes_json(&tr::sse(&json!({"a": "ä"}), Some("message_start"))),
            bytes_json(&tr::sse_raw("raw", None))
        ])),
        "one_reasoning_field_move" => {
            let mut m = json!({"reasoning_content": "R", "content": "x"});
            tr::one_reasoning_field(&mut m);
            Ok(m)
        }
        "th_recorder_merge_details" => {
            let mut rec = Recorder::new(None);
            rec.oa_part(&json!({"reasoning_details": [{"type": "reasoning.text", "text": "Ab",
                                                       "format": "anthropic-claude-v1", "index": 0}], "reasoning": "Ab"}));
            rec.oa_part(&json!({"reasoning_details": [{"type": "reasoning.text", "text": "c", "signature": "SG", "index": 0}]}));
            rec.oa_part(&json!({"tool_calls": [{"index": 0, "id": "tc1", "extra_content": {"google": {"thought_signature": "GS"}}}]}));
            Ok(json!([rec.details(), rec.text, rec.tools, rec.gsig]))
        }
        "th_recall_after_save" => {
            thoughts::clear();
            let mut r = Recorder::new(Some(777));
            r.an_event(&json!({"type": "content_block_start", "index": 0,
                               "content_block": {"type": "thinking", "thinking": "Denke", "signature": ""}}));
            r.an_event(&json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": " weiter"}}));
            r.an_event(&json!({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "SIGA"}}));
            r.an_event(&json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_a"}}));
            r.save();
            Ok(thoughts::recall(Some(777), "toolu_a").unwrap_or(Value::Null))
        }
        "th_recall_other_user" => Ok(thoughts::recall(Some(778), "toolu_a").unwrap_or(Value::Null)),
        "th_inject_an" => {
            let mut p = json!({"thinking": {"type": "enabled", "budget_tokens": 1024},
                               "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_a", "name": "w", "input": {}}]}]});
            thoughts::inject_an(&mut p, Some(777));
            Ok(p)
        }
        "th_inject_an_disabled" => {
            let mut p = json!({"thinking": {"type": "disabled"},
                               "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_a", "name": "w", "input": {}}]}]});
            thoughts::inject_an(&mut p, Some(777));
            Ok(p)
        }
        "th_inject_oa_openrouter" => {
            thoughts::clear();
            let mut rec3 = Recorder::new(Some(5));
            rec3.oa_part(&json!({"reasoning_details": [{"type": "reasoning.text", "text": "P", "signature": "SP",
                                                        "format": "anthropic-claude-v1", "index": 0}],
                                 "tool_calls": [{"index": 0, "id": "call_x"}]}));
            rec3.save();
            let mut p = json!({"messages": [{"role": "assistant", "content": null, "tool_calls": [{"id": "call_x", "function": {}}]}]});
            let route = json!({"ptype": "openrouter", "base_url": "https://openrouter.ai/api/v1", "upstream_model": "anthropic/claude-x"});
            thoughts::inject_oa(&mut p, Some(5), &route);
            thoughts::clear();
            Ok(p)
        }
        other => Err(format!("unbekannter Lambda-Fall {other}")),
    }
}

fn arr(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

fn run_case(c: &Value) -> Result<Value, String> {
    let name = c["name"].as_str().unwrap_or("");
    let f = c["fn"].as_str().unwrap_or("");
    let a = c["args"].as_array().cloned().unwrap_or_default();
    let s = |k: usize| a.get(k).and_then(Value::as_str).unwrap_or("");
    let i = |k: usize| a.get(k).and_then(Value::as_i64).unwrap_or(0);
    match f {
        "oa_to_an_request" => tr::oa_to_an_request(&a[0], s(1), i(2), None),
        "an_to_oa_request" => tr::an_to_oa_request(&a[0], s(1), s(2)),
        "an_caps" => Ok(tr::an_caps(s(0), a.get(1).and_then(Value::as_str))),
        "cache_counts" => {
            let (r, w5, w1) = tr::cache_counts(opt(&a[0]));
            Ok(json!([r, w5, w1]))
        }
        "an_usage" => {
            let (p, c2) = tr::an_usage(&a[0]);
            Ok(json!([p, c2]))
        }
        "an_usage_out" => Ok(tr::an_usage_out(i(0), i(1), i(2), i(3))),
        "oa_usage_out" => Ok(tr::oa_usage_out(i(0), i(1), i(2), i(3))),
        "oa_usage" => {
            let (p, c2) = tr::oa_usage(&a[0]);
            Ok(json!([p, c2]))
        }
        "an_to_oa_response" => Ok(tr::an_to_oa_response(&a[0], s(1), s(2), None)),
        "oa_to_an_response" => Ok(tr::oa_to_an_response(&a[0], s(1), s(2), None)),
        "upstream_error_message" => {
            let raw = a[0]["__bytes__"].as_str().unwrap_or("").as_bytes().to_vec();
            Ok(json!(tr::upstream_error_message(&raw)))
        }
        "an_schema" => Ok(tr::an_schema(&a[0])),
        "an_to_details" => Ok(Value::Array(thoughts::an_to_details(&arr(&a[0])))),
        "details_to_an" => Ok(Value::Array(thoughts::details_to_an(&arr(&a[0])))),
        "iter_sse" => Ok(iter_sse_case(c)),
        "an_stream_to_oa" | "oa_stream_to_an" | "oa_stream_to_oa" | "an_stream_to_an" => Ok(run_stream(c)),
        "<lambda>" => lambda_case(name),
        other => Err(format!("unbekannte Funktion {other}")),
    }
}

/// Bewusste Abweichungen von der Python-Referenz (Geld-Sicherheit), je Fall ein JSON-Pointer + neuer Wert.
/// - an_stream_to_an_message_without_object: Usage ohne Input-Zähler (nur output_tokens) gilt nicht als echte
///   Usage → der Prompt wird geschätzt statt mit 0 Tokens gebucht (Abschluss-Review M5).
const DEVIATIONS: &[(&str, &str, &str)] = &[("an_stream_to_an_message_without_object", "/meter/got_usage", "false")];

fn apply_deviations(name: &str, want: &mut Value) {
    for (case, ptr, val) in DEVIATIONS {
        if *case == name
            && let Some(slot) = want.pointer_mut(ptr)
        {
            *slot = serde_json::from_str(val).expect("Abweichungswert");
        }
    }
}

#[test]
fn vectors_match_python() {
    let _g = guard();
    set_clock(Some(1_700_000_000));
    let fx = fixture();
    let mut failures: Vec<String> = Vec::new();
    let cases = fx["cases"].as_array().expect("cases");
    for c in cases {
        let name = c["name"].as_str().unwrap_or("?").to_string();
        let got = run_case(c);
        let want: Result<Value, String> = match c.get("error").and_then(Value::as_str) {
            Some(e) => Err(e.to_string()),
            None => {
                let mut w = c["out"].clone();
                apply_deviations(&name, &mut w);
                Ok(w)
            }
        };
        if got != want {
            failures.push(format!("{name}:\n  got  {got:?}\n  want {want:?}"));
        }
    }
    thoughts::clear();
    assert!(failures.is_empty(), "{} von {} Fällen weichen ab:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

#[test]
fn vector_constants_match_python() {
    let fx = fixture();
    let k = &fx["consts"];
    assert_eq!(k["TTL"], json!(thoughts::TTL));
    assert_eq!(k["MAX_ENTRIES"], json!(thoughts::MAX_ENTRIES));
    assert_eq!(k["AN_FMT"], json!(thoughts::AN_FMT));
    assert_eq!(k["GEMINI_SKIP"], json!(thoughts::GEMINI_SKIP));
    assert_eq!(k["JSON_ONLY"], json!(tr::req::JSON_ONLY));
    assert_eq!(k["EFFORTS"], json!(tr::EFFORTS));
    let an2oa: serde_json::Map<String, Value> = tr::STOP_AN2OA.iter().map(|(a, b)| (a.to_string(), json!(b))).collect();
    assert_eq!(k["STOP_AN2OA"], Value::Object(an2oa));
    let oa2an: serde_json::Map<String, Value> = tr::STOP_OA2AN.iter().map(|(a, b)| (a.to_string(), json!(b))).collect();
    assert_eq!(k["STOP_OA2AN"], Value::Object(oa2an));
    let eb: serde_json::Map<String, Value> = tr::EFFORT_BUDGET.iter().map(|(a, b)| (a.to_string(), json!(b))).collect();
    assert_eq!(k["EFFORT_BUDGET"], Value::Object(eb));
    assert_eq!(k["OR_ONLY"], json!(tr::OR_ONLY));
}

// --- portierte Python-Testfunktionen ---------------------------------------------------------------------------------

#[test]
fn test_cache_counts_all_formats() {
    assert_eq!(tr::cache_counts(Some(&json!({"input_tokens": 10, "cache_read_input_tokens": 70, "cache_creation_input_tokens": 20}))), (70, 20, 0));
    assert_eq!(tr::cache_counts(Some(&json!({"cache_creation_input_tokens": 30, "cache_creation": {"ephemeral_1h_input_tokens": 10}}))), (0, 20, 10));
    assert_eq!(tr::cache_counts(Some(&json!({"prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 64}}))), (64, 0, 0));
    assert_eq!(tr::cache_counts(Some(&json!({"prompt_tokens": 100, "prompt_cache_hit_tokens": 40}))), (40, 0, 0));
    assert_eq!(tr::cache_counts(None), (0, 0, 0));
    assert_eq!(
        tr::an_usage_out(100, 5, 70, 20),
        json!({"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 70, "cache_creation_input_tokens": 20})
    );
}

#[test]
fn test_cache_control_survives_openai_to_anthropic() {
    let body = json!({"messages": [
        {"role": "system", "content": [{"type": "text", "text": "Langer Systemprompt", "cache_control": {"type": "ephemeral"}}]},
        {"role": "user", "content": [{"type": "text", "text": "Frage", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]}]});
    let out = tr::oa_to_an_request(&body, "claude-x", 1000, None).unwrap();
    assert_eq!(out["system"][0]["cache_control"], json!({"type": "ephemeral"}));
    assert_eq!(out["messages"][0]["content"][0]["cache_control"]["ttl"], "1h");
}

/// Nur die translate-Anteile. Die Kostenrechnung (`core.cost_breakdown`) gehört zu W-core und ist hier nicht portiert.
#[test]
fn test_never_undercharge() {
    assert_eq!(tr::oa_usage(&json!({"prompt_tokens": 15, "completion_tokens": 18, "total_tokens": 175})), (15, 160));
    assert_eq!(
        tr::oa_usage(&json!({"prompt_tokens": 10, "completion_tokens": 50, "total_tokens": 60, "completion_tokens_details": {"reasoning_tokens": 30}})),
        (10, 50)
    );
    let (rd, w5, w1) = tr::cache_counts(Some(&json!({"prompt_tokens": 12000, "prompt_tokens_details": {"cached_tokens": 4000, "cache_write_tokens": 7000}})));
    assert_eq!((rd, w5, w1), (4000, 7000, 0));
    assert_eq!(
        tr::cache_counts(Some(&json!({"input_tokens_details": {"cached_tokens": 4000, "cache_write_tokens": 7000,
                                                              "cache_write_tokens_details": {"ttl_30m_tokens": 3000, "ttl_12h_tokens": 4000}}}))),
        (4000, 3000, 4000)
    );
}

#[test]
fn test_upstream_error_formats() {
    assert!(tr::upstream_error_message(br#"[{"error":{"code":400,"message":"contents is not specified"}}]"#).contains("contents is not specified"));
    assert_eq!(tr::upstream_error_message(br#"{"error":{"message":"boom"}}"#), "boom");
    assert_eq!(tr::upstream_error_message(br#""nur text""#), "nur text");
    assert!(tr::upstream_error_message(b"<html>bad gateway</html>").starts_with("<html>"));
}

/// Gegenstück zu `test_thinking_signatures_survive_tool_loops` – nur die Teile ohne Proxy (Schritte 5–10).
/// Die HTTP-Schritte 1–4 (Antwort/Stream über den Router) kommen mit W3.
#[test]
fn test_thinking_signatures_survive_tool_loops() {
    let _g = guard();
    thoughts::clear();

    // 5/6: Gedächtnis pro Nutzer; Denken aus → nichts einsetzen
    let mut rec = Recorder::new(Some(42));
    rec.an_message(&[
        json!({"type": "thinking", "thinking": "Ich brauche das Wetter.", "signature": "sig-abc"}),
        json!({"type": "tool_use", "id": "toolu_s1", "name": "wetter", "input": {}}),
    ]);
    rec.save();
    assert!(thoughts::recall(Some(42), "toolu_s1").is_some());
    assert!(thoughts::recall(Some(1042), "toolu_s1").is_none());
    let mut p = json!({"thinking": {"type": "disabled"},
                       "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_s1", "name": "w", "input": {}}]}]});
    assert_eq!(thoughts::inject_an(&mut p, Some(42)), 0);
    assert_eq!(p["messages"][0]["content"][0]["type"], "tool_use");

    // 7: Anthropic-Client → OpenRouter-Route: thinking-Blöcke werden reasoning_details
    let oa = tr::an_to_oa_request(
        &json!({"messages": [{"role": "user", "content": "x"}, {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "hm", "signature": "S1"}, {"type": "redacted_thinking", "data": "ENC"},
            {"type": "tool_use", "id": "toolu_x", "name": "w", "input": {}}]}]}),
        "anthropic/claude-x",
        "max_tokens",
    )
    .unwrap();
    assert_eq!(
        oa["messages"][1]["reasoning_details"],
        json!([{"type": "reasoning.text", "text": "hm", "signature": "S1", "format": "anthropic-claude-v1", "index": 0},
               {"type": "reasoning.encrypted", "data": "ENC", "format": "anthropic-claude-v1", "index": 1}])
    );

    // 8: OpenRouter-Stream (signierte Claude-Denkspur) → Anthropic-Client bekommt echte thinking-Blöcke
    let evs: Vec<(Option<String>, String)> = vec![
        (None, r#"{"choices":[{"index":0,"delta":{"reasoning":"Plan","reasoning_details":[{"type":"reasoning.text","text":"Plan","format":"anthropic-claude-v1","index":0}]}}]}"#.into()),
        (None, r#"{"choices":[{"index":0,"delta":{"reasoning_details":[{"type":"reasoning.text","signature":"SIGOR","format":"anthropic-claude-v1","index":0}]}}]}"#.into()),
        (None, r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_or","type":"function","function":{"name":"w","arguments":"{}"}}]}}]}"#.into()),
        (None, r#"{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#.into()),
        (None, "[DONE]".into()),
    ];
    let mut rec = Recorder::new(Some(4242));
    let mut meter = Meter::new(0.0);
    let mut live = |_n: i64| {};
    let out = {
        let mut ctx = tr::Ctx { meter: &mut meter, live: &mut live, rec: &mut rec, now: 0.0 };
        let mut conv = tr::OaToAnStream::new("m", "g");
        let mut o: Vec<u8> = conv.start(&mut ctx).concat();
        for (e, d) in &evs {
            o.extend(conv.push(e.as_deref(), d, &mut ctx).concat());
        }
        o.extend(conv.finish(&mut ctx).concat());
        o
    };
    let frames = split_sse(&out);
    let frames = frames.as_array().unwrap();
    let starts: Vec<&str> = frames
        .iter()
        .filter(|f| f[1]["type"] == "content_block_start")
        .filter_map(|f| f[1]["content_block"]["type"].as_str())
        .collect();
    assert_eq!(starts, vec!["thinking", "tool_use"]);
    let deltas: Vec<&Value> = frames.iter().filter(|f| f[1]["type"] == "content_block_delta").map(|f| &f[1]["delta"]).collect();
    assert!(deltas.contains(&&json!({"type": "thinking_delta", "thinking": "Plan"})));
    assert!(deltas.contains(&&json!({"type": "signature_delta", "signature": "SIGOR"})));
    assert_eq!(thoughts::recall(Some(4242), "call_or").unwrap()["or"][0]["signature"], "SIGOR");

    // 9: OpenAI-Client → OpenRouter: fehlende reasoning_details aus dem Gedächtnis
    let mut p = json!({"messages": [{"role": "assistant", "content": null, "tool_calls": [{"id": "call_or", "type": "function", "function": {"name": "w", "arguments": "{}"}}]}]});
    let route = json!({"ptype": "openrouter", "base_url": "https://openrouter.ai/api/v1", "upstream_model": "anthropic/claude-x"});
    assert_eq!(thoughts::inject_oa(&mut p, Some(4242), &route), 1);
    assert_eq!(p["messages"][0]["reasoning_details"][0]["signature"], "SIGOR");
    assert_eq!(p["messages"][0]["reasoning"], "Plan");

    // 10: Gemini direkt – bekannte Signatur zurück, sonst Platzhalter nur beim ersten parallelen Call
    let mut rec = Recorder::new(Some(4242));
    rec.oa_part(&json!({"tool_calls": [{"id": "fc-1", "extra_content": {"google": {"thought_signature": "GSIG"}}, "function": {"name": "w", "arguments": "{}"}}]}));
    rec.save();
    let g = json!({"ptype": "openai", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "upstream_model": "gemini-3.8-flash"});
    let mut p = json!({"messages": [
        {"role": "assistant", "tool_calls": [{"id": "fc-1", "function": {}}]},
        {"role": "assistant", "tool_calls": [{"id": "fremd-1", "function": {}}, {"id": "fremd-2", "function": {}}]}]});
    thoughts::inject_oa(&mut p, Some(4242), &g);
    assert_eq!(p["messages"][0]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], "GSIG");
    assert_eq!(p["messages"][1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], thoughts::GEMINI_SKIP);
    assert!(p["messages"][1]["tool_calls"][1].get("extra_content").is_none());
    let mut p = json!({"messages": [{"role": "assistant", "tool_calls": [{"id": "x", "function": {}}]}]});
    let g25 = json!({"ptype": "openai", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "upstream_model": "gemini-2.5-flash"});
    thoughts::inject_oa(&mut p, Some(4242), &g25);
    assert!(p["messages"][0]["tool_calls"][0].get("extra_content").is_none());
    thoughts::clear();
}

/// Inkrementell: `SseParser` liefert bei Byte-für-Byte-Eingabe dieselben Events wie bei einem Block, und der Konverter
/// gibt für das erste Event schon vor dem Rest des Streams Ausgabe frei (kein Puffern).
#[test]
fn sse_parser_bytewise_and_converter_streams_without_buffering() {
    let raw = "event: message_start\r\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3}}}\r\n\r\n\
               : ping\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n\
               data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hä\"}}\n\n";
    let whole = tr::parse_all(&[raw.as_bytes()]);
    let bytes: Vec<&[u8]> = raw.as_bytes().chunks(1).collect();
    assert_eq!(tr::parse_all(&bytes), whole);
    assert_eq!(whole.len(), 3);

    let mut p = SseParser::new();
    let mut meter = Meter::new(0.0);
    let mut rec = Recorder::new(None);
    let mut live = |_n: i64| {};
    let mut ctx = tr::Ctx { meter: &mut meter, live: &mut live, rec: &mut rec, now: 0.0 };
    let mut conv = tr::AnToOaStream::new("m", "g", false, None);
    let mut first_out = 0;
    let mut events = 0;
    for b in raw.as_bytes() {
        for (e, d) in p.push(&[*b]).unwrap() {
            events += 1;
            let o = conv.push(e.as_deref(), &d, &mut ctx);
            if events == 1 {
                first_out = o.len();
            }
        }
    }
    assert_eq!(events, 3);
    assert_eq!(first_out, 1, "Rollen-Chunk muss sofort nach message_start kommen");
    assert!(!conv.done());
}
