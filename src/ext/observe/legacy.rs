//! Langfuse-Legacy-Ingestion (POST /api/public/ingestion): je Ereignis trace-create + generation-create.
//! Port von `langfuse_legacy_batch` aus observe.py.
use serde_json::{Map, Value, json};

use super::config::Cfg;
use super::event::{self, cost_details, ids, iso, meta, operation, text, times, truthy, usage_details};
use super::user;
use crate::db::Row;

pub fn batch(evs: &[Row], c: &Cfg) -> Value {
    let mut items: Vec<Value> = Vec::with_capacity(evs.len() * 2);
    for ev in evs {
        let (trace_id, span_id) = ids(ev);
        let (start, end, first) = times(ev);
        let status = event::int(ev.get("status"));
        let op = operation(ev);
        let name = format!("{op} {}", text(ev, "model").unwrap_or("")).trim().to_string();
        let meta_map: Map<String, Value> = meta(ev).into_iter().map(|(k, v)| (k, Value::from(v))).collect();
        let ud = usage_details(ev);
        let input = ud.get("input").cloned().unwrap_or(Value::from(0));
        let output = ud.get("output").cloned().unwrap_or(Value::from(0));
        let total = ud.get("total").cloned().unwrap_or(Value::from(0));
        let user_id = user_label_opt(ev, c);
        let env = Some(c.langfuse.environment.clone()).filter(|x| !x.is_empty());

        let mut trace = json!({
            "id": trace_id,
            "timestamp": iso(Some(start)),
            "name": name,
            "userId": user_id,
            "metadata": meta_map,
            "release": crate::config::VERSION,
            "tags": [crate::brand::PRODUCT],
        });
        let mut gen_meta = meta_map.clone();
        gen_meta.insert("model".into(), Value::from(text(ev, "model").unwrap_or("")));
        let mut generation = json!({
            "id": span_id,
            "traceId": trace_id,
            "name": name,
            "startTime": iso(Some(start)),
            "endTime": iso(Some(end)),
            "model": text(ev, "upstream_model").or(text(ev, "model")),
            "usageDetails": Value::Object(ud),
            "usage": {"input": input, "output": output, "total": total, "unit": "TOKENS"},
            "costDetails": Value::Object(cost_details(ev)),
            "level": if status >= 400 { "ERROR" } else { "DEFAULT" },
            "metadata": Value::Object(gen_meta),
        });
        if let Some(e) = &env {
            trace["environment"] = Value::from(e.clone());
            generation["environment"] = Value::from(e.clone());
        }
        if let Some(f) = first {
            generation["completionStartTime"] = Value::from(iso(Some(f)).unwrap_or_default());
        }
        if status >= 400 {
            let msg = text(ev, "error").map(String::from).unwrap_or(format!("HTTP {status}"));
            generation["statusMessage"] = Value::from(msg.chars().take(500).collect::<String>());
        }
        let ts = iso(Some(end));
        items.push(json!({"id": format!("{trace_id}-t"), "timestamp": ts, "type": "trace-create", "body": trace}));
        items.push(json!({"id": format!("{trace_id}-g"), "timestamp": ts, "type": "generation-create", "body": generation}));
    }
    let _ = truthy(None);
    json!({"batch": items, "metadata": {"sdk_name": crate::brand::PRODUCT, "sdk_version": crate::config::VERSION}})
}

fn user_label_opt(ev: &Row, c: &Cfg) -> Option<String> {
    let uid = ev.get("user_id").filter(|v| !v.is_null())?;
    let id = event::int(Some(uid));
    Some(if c.email { user::label(id) } else { id.to_string() })
}
