//! Schema-Helfer und Preise → media_pricing (DeepInfra).
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use super::py::{bget, float_str, int_or, py_float, py_str, s_or_empty, to_int, truthy};
use super::{di_kind, IMG_REF_FIELDS, SKIP_PROPS};

static EMPTY: LazyLock<Map<String, Value>> = LazyLock::new(Map::new);

/// Cent → $ (None bei ≤ 0 / ungültig).
pub fn cent(v: &Value) -> Option<f64> {
    let x = py_float(v)?;
    if x > 0.0 { Some(x / 100.0) } else { None }
}

pub fn props(schema: &Value) -> &Map<String, Value> {
    schema.get("properties").and_then(Value::as_object).unwrap_or(&EMPTY)
}

/// `$ref`/`allOf` auf `definitions` auflösen (nur eine Ebene – reicht für Enums).
pub fn resolve(schema: &Value, p: &Value) -> Value {
    let Some(po) = p.as_object() else { return p.clone() };
    let defs = schema.get("definitions").and_then(Value::as_object);
    let direct = po.get("$ref").filter(|v| truthy(v));
    let via_all = || {
        po.get("allOf").and_then(Value::as_array).into_iter().flatten().find_map(|x| x.as_object().and_then(|o| o.get("$ref")).filter(|v| truthy(v)))
    };
    let Some(r) = direct.or_else(via_all).and_then(Value::as_str) else { return p.clone() };
    let name = r.rsplit('/').next().unwrap_or("");
    match defs.and_then(|d| d.get(name)) {
        Some(d) => {
            let mut out = d.as_object().cloned().unwrap_or_default();
            for (k, v) in po {
                if k != "$ref" && k != "allOf" {
                    out.insert(k.clone(), v.clone());
                }
            }
            Value::Object(out)
        }
        None => p.clone(),
    }
}

pub fn enum_of(schema: &Value, name: &str) -> Option<Vec<Value>> {
    let p = props(schema).get(name).filter(|p| p.is_object())?;
    let p = resolve(schema, p);
    if let Some(a) = p.get("enum").filter(|v| truthy(v)).and_then(Value::as_array) {
        return Some(a.clone());
    }
    let it = p.get("items").filter(|v| v.is_object())?;
    let it = resolve(schema, it);
    it.get("enum").filter(|v| truthy(v)).and_then(Value::as_array).cloned()
}

/// (minimum, maximum) – Null wenn fehlend; None wenn keine Grenze gesetzt.
pub fn range_of(schema: &Value, name: &str) -> Option<(Value, Value)> {
    let p = props(schema).get(name).filter(|p| p.is_object())?;
    let (lo, hi) = (bget(p, "minimum"), bget(p, "maximum"));
    if lo.is_null() && hi.is_null() { None } else { Some((lo.clone(), hi.clone())) }
}

/// Nur was wir brauchen (Typen, Enums, Grenzen, Format) – das volle Schema wäre zu groß fürs Routen-JSON.
pub fn slim_schema(s: &Value) -> Value {
    if !s.is_object() {
        return json!({});
    }
    let req: Vec<Value> = s.get("required").and_then(Value::as_array).into_iter().flatten().filter(|x| x.is_string()).cloned().collect();
    let mut out_props = Map::new();
    for (k, p) in props(s) {
        if SKIP_PROPS.contains(&k.as_str()) || !p.is_object() {
            continue;
        }
        let q = resolve(s, p);
        let mut e = Map::new();
        for x in ["type", "format", "minimum", "maximum", "default"] {
            if let Some(v) = q.get(x).filter(|v| !v.is_null()) {
                e.insert(x.into(), v.clone());
            }
        }
        if let Some(en) = enum_of(s, k) {
            e.insert("enum".into(), Value::from(en.into_iter().take(400).collect::<Vec<_>>()));
        }
        if let Some(items) = q.get("items").filter(|v| v.is_object()) {
            let r = resolve(s, items);
            let mut im = Map::new();
            for x in ["type", "format"] {
                if let Some(v) = r.get(x).filter(|v| truthy(v)) {
                    im.insert(x.into(), v.clone());
                }
            }
            e.insert("items".into(), Value::Object(im));
        }
        out_props.insert(k.clone(), Value::Object(e));
    }
    json!({"required": req, "properties": out_props})
}

static RE_PER_M: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\s*([0-9]+(?:\.[0-9]+)?)\s*/\s*M").unwrap_or_else(|_| Regex::new("a^").unwrap()));
static RE_TOK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([0-9][0-9,]{2,})\s*tokens").unwrap_or_else(|_| Regex::new("a^").unwrap()));
static RE_PER5: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\s*([0-9]+(?:\.[0-9]+)?)\s*per\s*5\s*s").unwrap_or_else(|_| Regex::new("a^").unwrap()));

fn fmax(xs: impl Iterator<Item = f64>) -> Option<f64> {
    xs.reduce(|m, x| if x > m { x } else { m })
}

pub fn max_dollar_per_m(text: &str) -> Option<f64> {
    fmax(RE_PER_M.captures_iter(text).filter_map(|c| c[1].parse::<f64>().ok()))
}

pub fn max_tokens_in(text: &str) -> Option<i64> {
    RE_TOK.captures_iter(text).filter_map(|c| c[1].replace(',', "").parse::<i64>().ok()).max()
}

fn jf(x: f64) -> Value {
    Value::from(x)
}

fn opt_list(v: Option<Vec<Value>>) -> Value {
    match v {
        Some(x) if !x.is_empty() => Value::Array(x),
        _ => Value::Null,
    }
}

/// `dict(base, **extra)`
fn merged(base: &Map<String, Value>, extra: Value) -> Value {
    let mut m = base.clone();
    if let Value::Object(e) = extra {
        for (k, v) in e {
            m.insert(k, v);
        }
    }
    Value::Object(m)
}

fn or_val(v: &Value, d: Value) -> Value {
    if truthy(v) { v.clone() } else { d }
}

/// `int(v or 0)`; ungültig → None (Python würde die Ausnahme durchreichen).
fn int0(v: &Value) -> Option<i64> {
    int_or(v, 0).ok()
}

/// DeepInfra-Preisangabe → unser media_pricing (Preise in $, ohne Aufschlag – direkte Abrechnung).
pub fn di_pricing(item: &Value, schema: &Value) -> Option<Value> {
    let kind = item.get("type").and_then(Value::as_str).and_then(di_kind);
    let empty = json!({});
    let pr = item.get("pricing").filter(|v| truthy(v)).unwrap_or(&empty);
    let t = pr.get("type").cloned().unwrap_or(Value::Null);
    let ts = t.as_str().unwrap_or("");
    let full = ["short", "full"].iter().map(|k| s_or_empty(bget(pr, k))).collect::<Vec<_>>().join(" ");
    let mut base = Map::new();
    base.insert("kind".into(), kind.map(Value::from).unwrap_or(Value::Null));
    base.insert("api".into(), Value::from("deepinfra"));
    base.insert("di_type".into(), t.clone());
    base.insert("schema".into(), schema.clone());
    match kind? {
        "image" => match ts {
            "image_units" => {
                let p = cent(bget(pr, "cents_per_image_unit"))?;
                let (dw, dh, it) = (int0(bget(pr, "default_width"))?, int0(bget(pr, "default_height"))?, int0(bget(pr, "default_iterations"))?);
                let var = if dw != 0 && dh != 0 { Value::from(format!("{dw}×{dh}")) } else { Value::Null };
                let items = json!([{"billable": "output_image", "unit": "image", "price": p, "variant": var}]);
                let nz = |x: i64| if x != 0 { Value::from(x) } else { Value::Null };
                Some(merged(&base, json!({"items": items, "unit_px": nz(dw.wrapping_mul(dh)), "unit_steps": nz(it), "params": img_params(schema)})))
            }
            "input_tokens" => {
                let p = cent(bget(pr, "cents_per_input_token"))?;
                let tok = max_tokens_in(&full).filter(|x| *x != 0).unwrap_or(2520);
                Some(merged(&base, json!({"items": [{"billable": "output_image", "unit": "mtok", "price": p * 1e6}], "img_tokens": tok, "params": img_params(schema)})))
            }
            _ => None,
        },
        "video" => {
            let props_s = props(schema);
            let en = |k: &str| opt_list(enum_of(schema, k));
            let or2 = |a: Value, b: Value| if a.is_null() { b } else { a };
            let first = ["image", "image_url", "img_url", "media", "first_frame_url"].iter().any(|k| props_s.contains_key(*k));
            let common = merged(
                &base,
                json!({"durations": durations(schema), "resolutions": en("resolution"), "aspect_ratios": or2(en("aspect_ratio"), en("ratio")),
                       "sizes": en("size"), "frame_images": if first { json!(["first_frame"]) } else { Value::Null },
                       "audio": if props_s.contains_key("generate_audio") { Value::Bool(true) } else { Value::Null }}),
            );
            let cm = common.as_object().cloned().unwrap_or_default();
            let with = |skus: Value, extra: Option<(&str, f64)>| {
                let mut m = cm.clone();
                m.insert("skus".into(), skus);
                if let Some((k, v)) = extra {
                    m.insert(k.into(), jf(v));
                }
                Some(Value::Object(m))
            };
            match ts {
                "output_length" => {
                    let rows: Vec<Value> = match pr.get("table") {
                        Some(tb) if tb.is_object() => tb.get("rows").filter(|v| truthy(v)).and_then(Value::as_array).cloned().unwrap_or_default(),
                        _ => vec![],
                    };
                    let mut skus: Map<String, Value> = Map::new();
                    for row in rows {
                        let cells: Vec<Value> = match &row {
                            Value::Array(a) => a.clone(),
                            Value::String(s) => s.chars().map(|c| Value::from(c.to_string())).collect(),
                            _ => continue,
                        };
                        if cells.len() < 2 {
                            continue;
                        }
                        let res = py_str(&cells[0]).to_lowercase();
                        let raw = py_str(&cells[1]).replace('$', "");
                        let Some(price) = float_str(raw.split('/').next().unwrap_or("")) else { continue };
                        if price > 0.0 {
                            skus.insert(format!("duration_seconds_{res}"), json!({"price": price, "unit": "second"}));
                        }
                    }
                    if let Some(p) = cent(bget(pr, "cents_per_output_sec"))
                        && !skus.contains_key("duration_seconds") {
                            let mx = skus.values().filter_map(|v| v.get("price").and_then(Value::as_f64)).fold(p, |a, x| if x > a { x } else { a });
                            skus.insert("duration_seconds".into(), json!({"price": mx, "unit": "second"}));
                        }
                    if skus.is_empty() { None } else { with(Value::Object(skus), None) }
                }
                "image_units" => {
                    let p = cent(bget(pr, "cents_per_image_unit"))?;
                    with(json!({"per_video_5s": {"price": p, "unit": "request"}}), Some(("per5", p)))
                }
                "frame_units" => {
                    let p5 = RE_PER5.captures(&full).and_then(|m| m[1].parse::<f64>().ok()).filter(|x| *x > 0.0)?;
                    with(json!({"per_video_5s": {"price": p5, "unit": "request"}}), Some(("per5", p5)))
                }
                "input_tokens" => {
                    let p = cent(bget(pr, "cents_per_input_token"));
                    let top = max_dollar_per_m(&full);
                    let p = p?;
                    let a = p * 1e6;
                    let b = top.unwrap_or(0.0);
                    let pm = if b > a { b } else { a };
                    with(json!({"video_tokens": {"price": pm, "unit": "mtok"}}), None)
                }
                _ => None,
            }
        }
        "speech" if ts == "input_character_length" => {
            let p = cent(bget(pr, "cents_per_input_chars"))?;
            let mut params = Map::new();
            for k in ["voice", "voice_id", "preset_voice", "speaker"] {
                if let Some(e) = enum_of(schema, k).filter(|e| !e.is_empty()) {
                    params.insert("voice".into(), Value::Array(e));
                    break;
                }
            }
            if let Some(f) = enum_of(schema, "response_format").filter(|e| !e.is_empty()).or_else(|| enum_of(schema, "output_format").filter(|e| !e.is_empty())) {
                params.insert("response_format".into(), Value::Array(f));
            }
            Some(merged(&base, json!({"per_char": p, "params": params})))
        }
        "transcription" if ts == "input_length" => {
            let p = cent(bget(pr, "cents_per_input_sec"))?;
            let params = match enum_of(schema, "language").filter(|e| !e.is_empty()) {
                Some(e) => json!({"language": e}),
                None => json!({}),
            };
            Some(merged(&base, json!({"per_second": p, "params": params})))
        }
        "rerank" if ts == "input_tokens" => {
            let p = cent(bget(pr, "cents_per_input_token"))?;
            Some(merged(&base, json!({"per_mtok": p * 1e6})))
        }
        _ => None,
    }
}

/// `int(float(x))` für Enum-Werte; None = TypeError/ValueError.
fn int_of_float(x: &Value) -> Option<i64> {
    let f = py_float(x)?;
    if f.is_finite() { Some(f as i64) } else { None }
}

pub fn durations(schema: &Value) -> Value {
    for k in ["duration", "seconds", "duration_seconds"] {
        if let Some(en) = enum_of(schema, k).filter(|e| !e.is_empty()) {
            let mut v: Vec<i64> = Vec::new();
            for x in &en {
                match int_of_float(x) {
                    Some(i) => v.push(i),
                    None => return Value::Null,
                }
            }
            v.sort_unstable();
            v.dedup();
            return json!(v);
        }
        if let Some((lo, hi)) = range_of(schema, k)
            && truthy(&hi) {
                let lo = int_or(&lo, 1).unwrap_or(1);
                let Ok(hi) = to_int(&hi) else { return Value::Null };
                return json!((lo.max(1)..=hi).collect::<Vec<i64>>());
            }
    }
    Value::Null
}

fn img_params(schema: &Value) -> Value {
    let p = props(schema);
    let mut out = Map::new();
    if let Some(e) = enum_of(schema, "aspect_ratio").filter(|e| !e.is_empty()) {
        out.insert("aspect_ratio".into(), json!({"type": "enum", "values": e}));
    }
    if let Some(e) = enum_of(schema, "size").filter(|e| !e.is_empty()) {
        out.insert("size".into(), json!({"type": "enum", "values": e}));
    } else if p.contains_key("width") && p.contains_key("height") {
        let w = &p["width"];
        out.insert("size".into(), json!({"type": "range", "min": bget(w, "minimum"), "max": bget(w, "maximum")}));
    }
    if let Some((lo, hi)) = range_of(schema, "num_images") {
        out.insert("n".into(), json!({"type": "range", "min": or_val(&lo, json!(1)), "max": or_val(&hi, json!(1))}));
    }
    let refs: Vec<&str> = IMG_REF_FIELDS.iter().copied().filter(|k| p.contains_key(*k)).collect();
    if !refs.is_empty() {
        let mut mx = 1i64;
        for k in &refs {
            if bget(&p[*k], "type").as_str() == Some("array") {
                mx = mx.max(4);
            }
        }
        mx = mx.max(refs.iter().filter(|k| k.starts_with("input_image")).count() as i64);
        let req = schema.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
        let need = refs.iter().any(|k| req.iter().any(|r| r.as_str() == Some(k)));
        out.insert("input_references".into(), json!({"type": "range", "min": i64::from(need), "max": mx}));
    }
    if p.contains_key("mask") {
        out.insert("mask".into(), json!({"type": "image"}));
    }
    Value::Object(out)
}
