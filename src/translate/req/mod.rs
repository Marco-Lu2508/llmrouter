//! Requests: OpenAI-Chat → Anthropic-Messages (`oa_to_an_request`) und zurück (`an_to_oa_request`).
//! Port von app/translate.py, Abschnitte „OpenAI-Request → Anthropic-Request“ und „Anthropic-Request → OpenAI-Request“.
use serde_json::{Map, Value, json};

use super::util::{as_int, pystr, sget, sstr, truthy};
use super::{EFFORTS, an_caps, clamp_effort, effort_budget, caps_list};

pub const JSON_ONLY: &str = "Antworte ausschließlich mit einem gültigen JSON-Objekt – kein Text davor oder danach, kein Markdown-Codeblock.";
const AN_FORMATS: &[&str] = &["date-time", "time", "date", "duration", "email", "hostname", "uri", "ipv4", "ipv6", "uuid"];
const AN_DROP: &[&str] = &[
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "maxItems",
    "uniqueItems", "minProperties", "maxProperties", "patternProperties", "propertyNames",
];

fn obj_or_empty(v: Option<&Value>) -> Value {
    match v {
        Some(x) if x.is_object() => x.clone(),
        _ => json!({}),
    }
}

/// `_json_args`: Tool-Argument-String → Objekt (`{"_raw": …}` bei kaputtem JSON, `{"value": …}` bei Nicht-Objekten).
pub fn json_args(s: Option<&Value>) -> Value {
    match s {
        Some(v) if v.is_object() => v.clone(),
        None | Some(Value::Null) => json!({}),
        Some(Value::String(t)) if t.is_empty() => json!({}),
        Some(Value::String(t)) => match serde_json::from_str::<Value>(t) {
            Ok(v) if v.is_object() => v,
            Ok(v) => json!({"value": v}),
            Err(_) => json!({"_raw": t}),
        },
        Some(other) => json!({"_raw": pystr(other)}),
    }
}

fn oa_image_to_an(url: &str) -> Value {
    if let Some(rest) = url.strip_prefix("data:") {
        let (head, b64) = rest.split_once(',').unwrap_or((rest, ""));
        let media = head.split(';').next().filter(|s| !s.is_empty()).unwrap_or("image/png");
        json!({"type": "image", "source": {"type": "base64", "media_type": media, "data": b64}})
    } else {
        json!({"type": "image", "source": {"type": "url", "url": url}})
    }
}

pub(super) fn an_image_to_oa(block: &Value) -> Value {
    let src = obj_or_empty(sget(block, "source"));
    let url = if sstr(sget(&src, "type")) == "base64" {
        let media = sget(&src, "media_type").map(pystr).unwrap_or_else(|| "image/png".into());
        let data = sget(&src, "data").map(pystr).unwrap_or_default();
        format!("data:{media};base64,{data}")
    } else {
        sstr(sget(&src, "url"))
    };
    json!({"type": "image_url", "image_url": {"url": url}})
}

fn merge_consecutive(msgs: Vec<Value>) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for m in msgs {
        let role = sstr(sget(&m, "role"));
        let content = m.get("content").and_then(Value::as_array).cloned().unwrap_or_default();
        if let Some(last) = out.last_mut()
            && sstr(sget(last, "role")) == role {
                if let Some(arr) = last.get_mut("content").and_then(Value::as_array_mut) {
                    arr.extend(content);
                }
                continue;
            }
        out.push(json!({"role": role, "content": content}));
    }
    out
}

/// `an_reasoning`: OpenRouter-`reasoning` / `reasoning_effort` → Anthropic thinking + output_config.effort.
pub fn an_reasoning(out: &mut Value, r: &Value, effort: Option<String>, caps: &Value) {
    let budget = sget(r, "max_tokens").cloned();
    let mut effort = match effort {
        Some(e) if !e.is_empty() => Some(e),
        _ => sget(r, "effort").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string),
    };
    let off = sget(r, "enabled") == Some(&Value::Bool(false)) || effort.as_deref() == Some("none");
    let on = effort.is_some() || truthy(budget.as_ref()) || truthy(sget(r, "enabled"));
    if !on && !off {
        return; // nichts verlangt → Modell-Default
    }
    let show = !truthy(sget(r, "exclude"));
    let caps_efforts = caps_list(caps);
    if truthy(sget(caps, "adaptive")) {
        if off {
            if truthy(sget(caps, "disabled")) {
                out["thinking"] = json!({"type": "disabled"});
            } else if let Some(e) = clamp_effort(Some("low"), &caps_efforts) {
                // z. B. Opus 5.5/Fable: Denken nicht abschaltbar → so wenig wie möglich
                out["output_config"] = json!({"effort": e});
            }
            return;
        }
        if effort.is_none() && truthy(budget.as_ref()) {
            let b = as_int(budget.as_ref());
            effort = Some(
                if b < 4096 { "low" } else if b < 16000 { "medium" } else if b < 32000 { "high" } else { "xhigh" }
                    .to_string(),
            );
        }
        out["thinking"] = if show { json!({"type": "adaptive", "display": "summarized"}) } else { json!({"type": "adaptive"}) };
        if let Some(e) = clamp_effort(effort.as_deref(), &caps_efforts) {
            out["output_config"] = json!({"effort": e});
        }
    } else if truthy(sget(caps, "enabled")) {
        if off {
            return;
        }
        let bud = if truthy(budget.as_ref()) {
            as_int(budget.as_ref())
        } else {
            effort.as_deref().and_then(effort_budget).unwrap_or(8192)
        };
        let mut b = bud.max(1024);
        let cap = as_int(sget(caps, "max_output"));
        if cap != 0 {
            b = b.min((cap - 4096).max(1024));
        }
        out["thinking"] = json!({"type": "enabled", "budget_tokens": b});
        if as_int(out.get("max_tokens")) <= b {
            out["max_tokens"] = json!(b + 4096);
        }
        if cap != 0 && as_int(out.get("max_tokens")) > cap {
            out["max_tokens"] = json!(cap);
        }
    } else {
        return;
    }
    for k in ["temperature", "top_k", "top_p"] {
        if let Some(o) = out.as_object_mut() {
            o.shift_remove(k);
        }
    }
}

/// JSON-Schema → was Anthropic Structured Outputs annimmt (wie `transform_schema()` des SDK).
pub fn an_schema(s: &Value) -> Value {
    if let Some(arr) = s.as_array() {
        return Value::Array(arr.iter().map(an_schema).collect());
    }
    let Some(obj) = s.as_object() else { return s.clone() };
    let mut out = Map::new();
    let mut notes: Vec<String> = Vec::new();
    for (k, v) in obj {
        let k = k.as_str();
        if AN_DROP.contains(&k) || (k == "minItems" && v.as_i64().is_some_and(|n| n > 1)) {
            notes.push(format!("{k}: {}", crate::pyjson::dumps(v)));
        } else if k == "format" && v.as_str().is_some_and(|f| !AN_FORMATS.contains(&f)) {
            notes.push(format!("format: {}", v.as_str().unwrap_or_default()));
        } else if k == "oneOf" {
            out.insert("anyOf".into(), an_schema(v));
        } else if matches!(k, "properties" | "$defs" | "definitions") && v.is_object() {
            let m: Map<String, Value> = v.as_object().into_iter().flatten().map(|(n, x)| (n.clone(), an_schema(x))).collect();
            out.insert(k.into(), Value::Object(m));
        } else if matches!(k, "items" | "anyOf" | "allOf" | "prefixItems") {
            out.insert(k.into(), an_schema(v));
        } else if k == "additionalProperties" {
            continue;
        } else {
            out.insert(k.into(), v.clone());
        }
    }
    let is_obj = sget(&Value::Object(out.clone()), "type").and_then(Value::as_str) == Some("object") || out.contains_key("properties");
    if is_obj {
        out.insert("additionalProperties".into(), Value::Bool(false));
    }
    if !notes.is_empty() {
        let desc = sstr(out.get("description")).to_string();
        let joined = format!("{} {{{}}}", desc, notes.join(", "));
        out.insert("description".into(), Value::String(joined.trim().to_string()));
    }
    Value::Object(out)
}

/// `an_response_format`: json_schema → `output_config.format`, json_object → System-Anweisung, sonst Fehler.
pub fn an_response_format(out: &mut Value, rf: Option<&Value>) -> Result<(), String> {
    let Some(rf) = rf.filter(|r| r.is_object()) else { return Ok(()) };
    let kind = sget(rf, "type").cloned().unwrap_or(Value::Null);
    if kind.is_null() || kind.as_str() == Some("text") {
        return Ok(());
    }
    match kind.as_str() {
        Some("json_schema") => {
            let js = obj_or_empty(sget(rf, "json_schema"));
            let sch = match sget(&js, "schema") {
                Some(s) if s.is_object() => s,
                _ => return Err("response_format json_schema ohne `json_schema.schema`".into()),
            };
            let mut oc = obj_or_empty(out.get("output_config"));
            oc["format"] = json!({"type": "json_schema", "schema": an_schema(sch)});
            out["output_config"] = oc;
            Ok(())
        }
        Some("json_object") => {
            let mut sys: Vec<Value> = out.get("system").and_then(Value::as_array).cloned().unwrap_or_default();
            sys.push(json!({"type": "text", "text": JSON_ONLY}));
            out["system"] = Value::Array(sys);
            Ok(())
        }
        _ => Err(format!("response_format '{}' wird nicht unterstützt (json_schema, json_object, text)", pystr(&kind))),
    }
}

mod an_to_oa;
mod oa_to_an;

pub use self::an_to_oa::an_to_oa_request;
pub use self::oa_to_an::oa_to_an_request;
