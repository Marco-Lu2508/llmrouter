//! Konvertierung Anthropic-Blöcke ↔ reasoning_details.
use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::translate::util::{as_int, sget, sstr, truthy};
use super::AN_FMT;

/// Anthropic-Denkblöcke → reasoning_details (Index = Position im Block-Array).
pub fn an_to_details(blocks: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    for (k, b) in blocks.iter().enumerate() {
        match sstr(sget(b, "type")).as_str() {
            "thinking" => {
                let sig = sget(b, "signature").filter(|v| truthy(Some(v))).cloned();
                out.push(json!({"type": "reasoning.text", "text": sstr(sget(b, "thinking")),
                                "signature": sig.unwrap_or(Value::Null), "format": AN_FMT, "index": k}));
            }
            "redacted_thinking" if truthy(sget(b, "data")) => {
                out.push(json!({"type": "reasoning.encrypted", "data": sget(b, "data").cloned().unwrap_or(Value::Null),
                                "format": AN_FMT, "index": k}));
            }
            _ => {}
        }
    }
    out
}

/// Nur signierte Claude-Denkspur wird zu Blöcken – unsignierte würde Anthropic ablehnen.
pub fn details_to_an(details: &[Value]) -> Vec<Value> {
    let mut items: Vec<&Value> = details.iter().filter(|x| x.is_object()).collect();
    items.sort_by_key(|x| as_int(sget(x, "index")));
    let mut out = Vec::new();
    for d in items {
        let fmt = sstr(sget(d, "format"));
        if !fmt.is_empty() && !fmt.starts_with("anthropic") {
            continue;
        }
        match sstr(sget(d, "type")).as_str() {
            "reasoning.text" if truthy(sget(d, "signature")) => {
                out.push(json!({"type": "thinking", "thinking": sstr(sget(d, "text")),
                                "signature": sget(d, "signature").cloned().unwrap_or(Value::Null)}));
            }
            "reasoning.encrypted" if truthy(sget(d, "data")) => {
                out.push(json!({"type": "redacted_thinking", "data": sget(d, "data").cloned().unwrap_or(Value::Null)}));
            }
            _ => {}
        }
    }
    out
}

/// Stream-Deltas von reasoning_details nach index zusammenführen (Text anhängen, Signatur/Daten übernehmen).
pub(super) fn merge_detail(acc: &mut BTreeMap<i64, Map<String, Value>>, d: &Value, pos: usize) {
    let i = match sget(d, "index") {
        Some(v) => as_int(Some(v)),
        None => pos as i64,
    };
    let cur = acc.entry(i).or_insert_with(|| {
        let mut m = Map::new();
        m.insert("index".into(), json!(i));
        m
    });
    let Some(obj) = d.as_object() else { return };
    for (k, v) in obj {
        if v.is_null() || k == "index" {
            continue;
        }
        if (k == "text" || k == "summary") && v.is_string() {
            let prev = cur.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            cur.insert(k.clone(), Value::String(prev + v.as_str().unwrap_or("")));
        } else {
            cur.insert(k.clone(), v.clone());
        }
    }
}
