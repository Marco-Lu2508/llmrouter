//! OTLP-Spans (OpenTelemetry + Langfuse-OTel) und Langfuse-Legacy-Batch.
//! Port von `_av`, `_attrs`, `otel_span`, `otlp_payload`, `langfuse_legacy_batch` aus observe.py.
use serde_json::{Map, Value, json};

use super::config::Cfg;
use super::event::{self, cost_details, ids, iso, meta, ns, operation, text, times, truthy, usage_details};
use crate::db::Row;

/// OTLP-Attributwert (Python `_av`): bool, int, float, Liste, sonst String.
pub fn av(v: &Value) -> Value {
    match v {
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) if n.is_i64() || n.is_u64() => json!({ "intValue": n.to_string() }),
        Value::Number(n) => json!({ "doubleValue": n.as_f64().unwrap_or(0.0) }),
        Value::Array(xs) => json!({ "arrayValue": { "values": xs.iter().map(av).collect::<Vec<_>>() } }),
        Value::String(s) => json!({ "stringValue": s }),
        other => json!({ "stringValue": other.to_string() }),
    }
}

/// Attribut-Liste; None/leere Strings fallen weg (Python `_attrs`).
pub fn attrs(d: &[(String, Option<Value>)]) -> Vec<Value> {
    d.iter()
        .filter_map(|(k, v)| match v {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() => None,
            Some(v) => Some(json!({ "key": k, "value": av(v) })),
        })
        .collect()
}

fn s(v: Option<&str>) -> Option<Value> {
    v.map(Value::from)
}

fn int_or_none(ev: &Row, k: &str) -> Option<Value> {
    if truthy(ev.get(k)) { Some(Value::from(event::int(ev.get(k)))) } else { None }
}

/// Ein OTLP-Span pro Request nach den GenAI-Konventionen (+ Langfuse-Attribute bei `langfuse`).
pub fn span(ev: &Row, c: &Cfg, langfuse: bool) -> Value {
    let (trace_id, span_id) = ids(ev);
    let (start, end, first) = times(ev);
    let op = operation(ev);
    let status = event::int(ev.get("status"));
    let pt = event::int(ev.get("prompt_tokens"));
    let provider = text(ev, "provider");
    let model = text(ev, "model");
    let user = user_text(ev, c);
    let mut a: Vec<(String, Option<Value>)> = vec![
        ("gen_ai.operation.name".into(), s(Some(op))),
        ("gen_ai.provider.name".into(), s(provider)),
        ("gen_ai.system".into(), s(provider)),
        ("gen_ai.request.model".into(), s(model)),
        ("gen_ai.response.model".into(), s(text(ev, "upstream_model"))),
        ("gen_ai.response.id".into(), s(text(ev, "gen_id"))),
        ("gen_ai.usage.input_tokens".into(), Some(Value::from(pt))),
        ("gen_ai.usage.output_tokens".into(), Some(Value::from(event::int(ev.get("completion_tokens"))))),
        ("gen_ai.usage.cache_read.input_tokens".into(), int_or_none(ev, "cached_tokens")),
        ("gen_ai.usage.cache_write.input_tokens".into(), int_or_none(ev, "cache_write_tokens")),
        ("gen_ai.usage.reasoning.output_tokens".into(), int_or_none(ev, "reasoning_tokens")),
        (
            "gen_ai.response.finish_reasons".into(),
            text(ev, "finish_reason").map(|f| json!([f])),
        ),
        ("gen_ai.response.service_tier".into(), s(text(ev, "service_tier"))),
        (
            "gen_ai.response.time_to_first_chunk".into(),
            if truthy(ev.get("ttft_ms")) { Some(json!(event::num(ev.get("ttft_ms")).unwrap_or(0.0) / 1000.0)) } else { None },
        ),
        ("gen_ai.usage.cost".into(), Some(json!(event::num(ev.get("cost")).unwrap_or(0.0)))),
        ("http.response.status_code".into(), if status != 0 { Some(Value::from(status)) } else { None }),
        ("error.type".into(), if status >= 400 { Some(Value::from(status.to_string())) } else { None }),
        ("user.id".into(), user.clone().map(Value::from)),
        ("llmrouter.usage_id".into(), ev.get("id").and_then(Value::as_i64).map(Value::from)),
        ("llmrouter.cost_usd".into(), Some(json!(event::num(ev.get("cost")).unwrap_or(0.0)))),
        ("llmrouter.route_why".into(), s(text(ev, "route_why"))),
        ("llmrouter.route_note".into(), s(text(ev, "route_note"))),
        ("llmrouter.app_name".into(), s(text(ev, "app_name"))),
        ("llmrouter.api_format".into(), s(text(ev, "api_format"))),
        ("llmrouter.stream".into(), Some(Value::from(truthy(ev.get("stream"))))),
        ("llmrouter.latency_ms".into(), ev.get("latency_ms").and_then(|v| event::num(Some(v))).map(|f| Value::from(f as i64))),
        ("llmrouter.ttft_ms".into(), ev.get("ttft_ms").and_then(|v| event::num(Some(v))).map(|f| Value::from(f as i64))),
        ("llmrouter.tps".into(), ev.get("tps").and_then(|v| event::num(Some(v))).map(Value::from)),
        ("llmrouter.route_id".into(), ev.get("route_id").and_then(Value::as_i64).map(Value::from)),
        ("llmrouter.key_id".into(), ev.get("key_id").and_then(Value::as_i64).map(Value::from)),
        ("llmrouter.best_provider".into(), s(text(ev, "best_provider"))),
    ];
    if langfuse {
        let mut extra: Vec<(String, Option<Value>)> = vec![
            ("langfuse.observation.type".into(), s(Some("generation"))),
            ("langfuse.observation.model.name".into(), s(text(ev, "upstream_model").or(model))),
            ("langfuse.observation.usage_details".into(), Some(Value::from(json_text(&usage_details(ev))))),
            ("langfuse.observation.cost_details".into(), Some(Value::from(json_text(&cost_details(ev))))),
            ("langfuse.observation.completion_start_time".into(), first.and_then(|f| iso(Some(f))).map(Value::from)),
            (
                "langfuse.observation.level".into(),
                s(Some(if status >= 400 { "ERROR" } else { "DEFAULT" })),
            ),
            (
                "langfuse.observation.status_message".into(),
                if status >= 400 {
                    Some(Value::from(text(ev, "error").map(String::from).unwrap_or(format!("HTTP {status}"))))
                } else {
                    None
                },
            ),
            ("langfuse.user.id".into(), user.clone().map(Value::from)),
            ("langfuse.trace.name".into(), Some(Value::from(trace_name(ev)))),
            ("langfuse.release".into(), Some(Value::from(crate::config::VERSION))),
            (
                "langfuse.environment".into(),
                Some(c.langfuse.environment.clone()).filter(|x| !x.is_empty()).map(Value::from),
            ),
        ];
        for (k, v) in meta(ev) {
            extra.push((format!("langfuse.observation.metadata.{k}"), Some(Value::from(v.clone()))));
            if matches!(k.as_str(), "provider" | "app_name" | "route_why" | "gen_id") {
                extra.push((format!("langfuse.trace.metadata.{k}"), Some(Value::from(v))));
            }
        }
        a.extend(extra);
    }
    let mut sp = json!({
        "traceId": trace_id,
        "spanId": span_id,
        "name": trace_name(ev),
        "kind": 3,
        "startTimeUnixNano": ns(start),
        "endTimeUnixNano": ns(end),
        "attributes": attrs(&a),
    });
    if let Some(f) = first {
        sp["events"] = json!([{ "timeUnixNano": ns(f), "name": "gen_ai.first_chunk", "attributes": [] }]);
    }
    if status >= 400 {
        let msg = text(ev, "error").map(String::from).unwrap_or(format!("HTTP {status}"));
        sp["status"] = json!({ "code": 2, "message": msg.chars().take(300).collect::<String>() });
    }
    sp
}

fn trace_name(ev: &Row) -> String {
    format!("{} {}", operation(ev), text(ev, "model").unwrap_or("")).trim().to_string()
}

fn json_text(m: &Map<String, Value>) -> String {
    Value::Object(m.clone()).to_string()
}

/// Nutzer-Kennung: user_id als Text, bei aktivem E-Mail-Schalter die Adresse (siehe `user::label`).
pub fn user_text(ev: &Row, c: &Cfg) -> Option<String> {
    let uid = ev.get("user_id").filter(|v| !v.is_null())?;
    let id = event::int(Some(uid));
    if c.email {
        return Some(super::user::label(id));
    }
    Some(id.to_string())
}
