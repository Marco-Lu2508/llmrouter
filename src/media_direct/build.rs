//! DeepInfra-Request bauen (OpenAI/OpenRouter-Body → native Inference-API). `Err(text)` = Python `ValueError` (→ 400).
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use super::py::{b64_py, bget, float_err, join_vals, py_in, py_str, s_or_empty, truthy};
use super::{api_of, di_api, mp_of, FilePart, Req, IMG_REF_FIELDS, SKIP_PROPS};
use crate::db::{Row, RowExt};
use crate::pyjson;

pub type R<T> = Result<T, String>;
/// Audio-Upload: (Bytes, Format).
pub type Audio<'a> = Option<(&'a [u8], &'a str)>;

static RE_DATA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)^data:([\w/+.-]+);base64,(.+)$").unwrap_or_else(|_| Regex::new("a^").unwrap()));
static RE_SIZE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d{3,4})[x*×](\d{3,4})\n?$").unwrap_or_else(|_| Regex::new("a^").unwrap()));
static RE_STAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d+)\*(\d+)$").unwrap_or_else(|_| Regex::new("a^").unwrap()));

/// `_url_of(ref)`: String, `image_url` (String | {url}) oder `url`.
pub fn url_of(r: &Value) -> Option<String> {
    match r {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => match o.get("image_url") {
            Some(Value::Object(iu)) => iu.get("url").and_then(Value::as_str).map(str::to_string),
            Some(Value::String(s)) => Some(s.clone()),
            _ => o.get("url").and_then(Value::as_str).map(str::to_string),
        },
        _ => None,
    }
}

/// `[u for u in (_url_of(x) for x in (body.get(key) or [])) if u]`
pub fn urls_of(body: &Value, key: &str) -> Vec<String> {
    body.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(url_of).filter(|u| !u.is_empty()).collect()
}

/// `_data_url_bytes(u)` → (Bytes, Mime).
pub fn data_url_bytes(u: &str) -> Option<(Vec<u8>, String)> {
    let c = RE_DATA.captures(u)?;
    Some((b64_py(&c[2])?, c[1].to_string()))
}

fn str_val(o: Option<String>) -> Value {
    o.map(Value::from).unwrap_or(Value::Null)
}

/// Binärfelder (`format: binary`) als Upload, Rest als Formularfelder – sonst JSON.
fn finish(route: &Row, schema: &Value, mut b: Map<String, Value>, audio: Audio<'_>) -> Req {
    let p = super::schema::props(schema);
    let mut files: Vec<FilePart> = Vec::new();
    let keys: Vec<String> = b.keys().cloned().collect();
    for k in keys {
        if bget(p.get(&k).unwrap_or(&Value::Null), "format").as_str() == Some("binary") {
            let v = b.remove(&k).unwrap_or(Value::Null);
            let raw: Option<Vec<u8>> = match (&k[..], audio) {
                ("audio", Some((a, _))) if v.is_null() => Some(a.to_vec()),
                _ => data_url_bytes(&py_str(&v)).map(|x| x.0),
            };
            if let Some(raw) = raw.filter(|r| !r.is_empty()) {
                files.push(FilePart { field: k.clone(), filename: format!("{k}.bin"), bytes: raw, content_type: "application/octet-stream".into() });
            }
        }
    }
    let url = format!("{}/v1/inference/{}", di_api(), route.str("upstream_model"));
    if !files.is_empty() {
        let data: Map<String, Value> = b
            .iter()
            .map(|(k, v)| {
                let s = match v {
                    Value::Array(_) | Value::Object(_) => pyjson::dumps_opts(v, true, false),
                    Value::Bool(x) => if *x { "true" } else { "false" }.to_string(),
                    o => py_str(o),
                };
                (k.clone(), Value::from(s))
            })
            .collect();
        return Req { url, data: Some(data), files: Some(files), ..Default::default() };
    }
    Req::json(url, Value::Object(b))
}

fn passthrough(schema: &Value, body: &Value, b: &mut Map<String, Value>, taken: &[&str]) -> R<()> {
    let p = super::schema::props(schema);
    let Some(bo) = body.as_object() else { return Ok(()) };
    for (k, v) in bo {
        if taken.contains(&k.as_str()) || b.contains_key(k) || !p.contains_key(k) || SKIP_PROPS.contains(&k.as_str()) || v.is_null() {
            continue;
        }
        let simple = |x: &Value| matches!(x, Value::String(_) | Value::Number(_) | Value::Bool(_));
        let ok = simple(v) || v.as_array().is_some_and(|a| a.iter().all(|x| matches!(x, Value::String(_) | Value::Number(_) | Value::Bool(_))));
        if ok {
            let en = bget(&p[k], "enum").as_array().filter(|a| !a.is_empty());
            if let Some(en) = en
                && !py_in(v, en) {
                    return Err(format!("'{k}' muss einer von {} sein", join_vals(&en[..en.len().min(30)], ", ")));
                }
            b.insert(k.clone(), v.clone());
        }
    }
    Ok(())
}

fn enum_list<'a>(p: &'a Map<String, Value>, k: &str) -> Option<&'a Vec<Value>> {
    p.get(k).and_then(|x| x.get("enum")).and_then(Value::as_array).filter(|a| !a.is_empty())
}

fn type_is(p: &Map<String, Value>, k: &str, t: &str) -> bool {
    p.get(k).and_then(|x| x.get("type")).and_then(Value::as_str) == Some(t)
}

/// `'720p' + '16:9'` → passende Größe aus dem Enum ('1280*720'); sonst die erste mit der Auflösung.
pub fn size_for(sizes: &[Value], res: &str, ar: &Value) -> R<String> {
    let r = res.to_lowercase();
    let r = r.trim();
    let want: i64 = match r {
        "2k" => 1440,
        "4k" => 2160,
        "780p" => 720,
        _ => r.trim_end_matches('p').parse::<i64>().map_err(|_| format!("Unbekannte Auflösung '{res}'"))?,
    };
    for s in sizes {
        let ss = py_str(s);
        let Some(m) = RE_STAR.captures(&ss) else { continue };
        let (Ok(w), Ok(h)) = (m[1].parse::<i64>(), m[2].parse::<i64>()) else { continue };
        if want != 0 && w.min(h) != want {
            continue;
        }
        if truthy(ar) {
            let t = py_str(ar);
            let parts: Vec<&str> = t.split(':').collect();
            if parts.len() == 2
                && let (Some(a), Some(c)) = (super::py::float_str(parts[0]), super::py::float_str(parts[1]))
                    && c != 0.0 && h != 0 && ((w as f64 / h as f64) - a / c).abs() > 0.02 {
                        continue;
                    }
        }
        return Ok(ss);
    }
    Err(format!("Keine passende Größe für {res} {} – erlaubt: {}", if truthy(ar) { py_str(ar) } else { String::new() }, join_vals(sizes, ", ")))
}

fn s_list(v: &[Value], n: usize) -> String {
    join_vals(&v[..v.len().min(n)], ", ")
}

fn int_field(body: &Value, k: &str) -> R<i64> {
    super::py::int_or(bget(body, k), 1).map_err(|e| e.to_string())
}

/// OpenAI/OpenRouter-Body → Request beim direkten Provider. `Err` = Request passt nicht zum Modell (400).
pub fn build(route: &Row, kind: &str, body: &Value, audio: Audio<'_>) -> R<Req> {
    let mp = mp_of(route);
    match api_of(route).as_str() {
        "openai" => return super::openai::oai_build(route, kind, body, audio),
        "google" => return super::google::g_build(route, kind, body),
        "meta" | "xiaomi" => return super::compat::compat_build(route, kind, body, audio),
        super::dashscope::API => return super::dashscope::ds_build(route, kind, body, audio),
        _ => {}
    }
    let mut schema = mp.get("schema").filter(|v| truthy(v)).cloned().unwrap_or_else(|| json!({}));
    let p_orig: Map<String, Value> = super::schema::props(&schema).clone();
    let p = &p_orig;
    let mut b: Map<String, Value> = Map::new();
    let taken: Vec<&str> = vec![
        "model", "provider", "user", "n", "size", "input_references", "resolution", "response_format", "voice", "input", "speed", "query",
        "documents", "top_n", "return_documents", "duration", "frame_images", "generate_audio", "aspect_ratio",
    ];
    match kind {
        "image" => build_image(&schema, p, body, &mut b, &taken)?,
        "speech" => build_speech(&schema, p, body, &mut b, &taken)?,
        "transcription" => {
            let Some((_, _)) = audio else { return Err("Audiodatei fehlt".into()) };
            b.insert("audio".into(), Value::Null);
            let lang = bget(body, "language");
            if truthy(lang) {
                if let Some(en) = enum_list(p, "language").map(|_| bget(&p["language"], "enum").as_array().cloned().unwrap_or_default())
                    && !py_in(lang, &en) {
                        return Err(format!("'language' muss einer von {} … sein", s_list(&en, 40)));
                    }
                b.insert("language".into(), lang.clone());
            }
            if truthy(bget(body, "prompt")) && p.contains_key("initial_prompt") {
                b.insert("initial_prompt".into(), body["prompt"].clone());
            }
            if p.contains_key("task") {
                b.insert("task".into(), Value::from("transcribe"));
            }
            let mut t = taken.clone();
            t.extend(["prompt", "language", "input_audio", "file", "response_format", "timestamp_granularities", "temperature"]);
            passthrough(&schema, body, &mut b, &t)?;
            let mut np = p.clone();
            let mut au = np.get("audio").and_then(Value::as_object).cloned().unwrap_or_default();
            au.insert("format".into(), Value::from("binary"));
            np.insert("audio".into(), Value::Object(au));
            if let Some(so) = schema.as_object_mut() {
                so.insert("properties".into(), Value::Object(np));
            }
        }
        "rerank" => {
            let docs: Vec<Value> = bget(body, "documents").as_array().into_iter().flatten().map(|d| match d {
                Value::String(_) => d.clone(),
                o => Value::from(pyjson::dumps_opts(o, false, false)),
            }).collect();
            b.insert("queries".into(), json!([s_or_empty(bget(body, "query"))]));
            b.insert("documents".into(), Value::Array(docs));
            let mut t = taken.clone();
            t.push("instruction");
            passthrough(&schema, body, &mut b, &t)?;
            if truthy(bget(body, "instruction")) && p.contains_key("instruction") {
                b.insert("instruction".into(), body["instruction"].clone());
            }
        }
        "video" => build_video(&schema, p, body, &mut b, &taken)?,
        _ => {}
    }
    let req = schema.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
    for kv in &req {
        let k = py_str(kv);
        let empty = Value::Null;
        let pk = p.get(&k).unwrap_or(&empty);
        if !b.contains_key(&k) && !SKIP_PROPS.contains(&k.as_str()) && bget(pk, "format").as_str() != Some("binary") {
            let d = bget(pk, "default");
            if !d.is_null() {
                b.insert(k.clone(), d.clone());
            } else if let Some(e) = bget(pk, "enum").as_array().filter(|a| !a.is_empty()) {
                b.insert(k.clone(), e[0].clone());
            }
        }
    }
    let missing: Vec<String> = req.iter().map(py_str).filter(|k| !b.contains_key(k) && !SKIP_PROPS.contains(&k.as_str())).collect();
    if !missing.is_empty() {
        return Err(format!("Für dieses Modell fehlt: {}", missing.join(", ")));
    }
    Ok(finish(route, &schema, b, audio))
}

fn build_image(schema: &Value, p: &Map<String, Value>, body: &Value, b: &mut Map<String, Value>, taken: &[&str]) -> R<()> {
    if truthy(bget(body, "prompt")) {
        let k = if p.contains_key("prompt") { "prompt" } else if p.contains_key("instruction") { "instruction" } else { "prompt" };
        b.insert(k.into(), body["prompt"].clone());
    }
    let n = int_field(body, "n")?;
    if n > 1 {
        if !p.contains_key("num_images") {
            return Err("Dieses Modell erzeugt nur 1 Bild pro Request (n=1)".into());
        }
        b.insert("num_images".into(), Value::from(n));
    }
    let sz = s_or_empty(bget(body, "size"));
    let m = RE_SIZE.captures(&sz);
    let res_v = bget(body, "resolution");
    if p.contains_key("size") && (!sz.is_empty() || truthy(res_v)) {
        let en: Vec<Value> = enum_list(p, "size").cloned().unwrap_or_default();
        let res = s_or_empty(res_v);
        let want = [sz.replace(['x', '×'], "*"), sz.clone(), res.to_uppercase(), res.clone()];
        let hit = want.iter().find(|w| !w.is_empty() && (en.is_empty() || py_in(&Value::from(w.as_str()), &en)));
        if let Some(h) = hit {
            b.insert("size".into(), Value::from(h.as_str()));
        } else if !en.is_empty() {
            return Err(format!("'size' muss einer von {} sein", s_list(&en, 20)));
        }
    } else if let (Some(m), true) = (m, p.contains_key("width") && p.contains_key("height")) {
        b.insert("width".into(), Value::from(m[1].parse::<i64>().unwrap_or(0)));
        b.insert("height".into(), Value::from(m[2].parse::<i64>().unwrap_or(0)));
    }
    let ar = bget(body, "aspect_ratio");
    if truthy(ar) {
        let k = if p.contains_key("aspect_ratio") { Some("aspect_ratio") } else if p.contains_key("ratio") { Some("ratio") } else { None };
        if let Some(k) = k {
            if let Some(en) = enum_list(p, k)
                && !py_in(ar, en) {
                    return Err(format!("'aspect_ratio' muss einer von {} sein", join_vals(en, ", ")));
                }
            b.insert(k.into(), ar.clone());
        }
    }
    let mut refs = urls_of(body, "input_references");
    if !refs.is_empty() {
        let slots: Vec<&str> = IMG_REF_FIELDS.iter().copied().filter(|k| p.contains_key(*k)).collect();
        if slots.is_empty() {
            return Err("Dieses Modell nimmt keine Referenzbilder".into());
        }
        for k in slots {
            if refs.is_empty() {
                break;
            }
            if type_is(p, k, "array") {
                b.insert(k.into(), Value::from(std::mem::take(&mut refs)));
            } else {
                b.insert(k.into(), Value::from(refs.remove(0)));
            }
        }
    }
    let mask = bget(body, "mask");
    if truthy(mask) && p.contains_key("mask") {
        b.insert("mask".into(), str_val(url_of(mask).filter(|s| !s.is_empty())).as_str().map(Value::from).unwrap_or_else(|| mask.clone()));
    }
    if truthy(bget(body, "output_format")) && p.contains_key("output_format") {
        b.insert("output_format".into(), body["output_format"].clone());
    }
    let mut t = taken.to_vec();
    t.extend(["prompt", "mask", "output_format"]);
    passthrough(schema, body, b, &t)
}

fn build_speech(schema: &Value, p: &Map<String, Value>, body: &Value, b: &mut Map<String, Value>, taken: &[&str]) -> R<()> {
    let inp = bget(body, "input");
    let text = match inp {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().filter(|t| t.is_object()).map(|t| s_or_empty(bget(t, "text"))).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    };
    b.insert(if p.contains_key("text") { "text" } else { "input" }.into(), Value::from(text));
    let voice = bget(body, "voice");
    if truthy(voice) {
        for k in ["voice", "voice_id", "preset_voice", "speaker"] {
            if p.contains_key(k) {
                b.insert(k.into(), if type_is(p, k, "array") { json!([voice]) } else { voice.clone() });
                break;
            }
        }
    }
    let fmt = bget(body, "response_format");
    for k in ["output_format", "response_format"] {
        if p.contains_key(k) {
            let en = enum_list(p, k);
            if truthy(fmt) && en.is_none_or(|e| py_in(fmt, e)) {
                b.insert(k.into(), fmt.clone());
            } else if en.is_some_and(|e| py_in(&Value::from("mp3"), e)) {
                b.insert(k.into(), Value::from("mp3"));
            }
            break;
        }
    }
    let speed = bget(body, "speed");
    if !speed.is_null() {
        for k in ["speed", "speaking_rate"] {
            if p.contains_key(k) {
                b.insert(k.into(), speed.clone());
                break;
            }
        }
    }
    if truthy(bget(body, "instructions")) && p.contains_key("instruct") {
        b.insert("instruct".into(), body["instructions"].clone());
    }
    let mut t = taken.to_vec();
    t.push("instructions");
    passthrough(schema, body, b, &t)
}

fn build_video(schema: &Value, p: &Map<String, Value>, body: &Value, b: &mut Map<String, Value>, taken: &[&str]) -> R<()> {
    if truthy(bget(body, "prompt")) {
        b.insert("prompt".into(), body["prompt"].clone());
    }
    let dur = bget(body, "duration");
    if truthy(dur) {
        for k in ["duration", "seconds", "duration_seconds"] {
            if p.contains_key(k) {
                let v = if type_is(p, k, "integer") { Value::from(float_err(dur)? as i64) } else { dur.clone() };
                b.insert(k.into(), v);
                break;
            }
        }
    }
    let res = s_or_empty(bget(body, "resolution"));
    if !res.is_empty() {
        if p.contains_key("resolution") {
            let en = enum_list(p, "resolution").cloned();
            let pool: Vec<Value> = en.clone().unwrap_or_else(|| vec![Value::from(res.as_str())]);
            let hit = pool.iter().find(|x| py_str(x).to_lowercase() == res.to_lowercase());
            let Some(hit) = hit else {
                return Err(format!("'resolution' muss einer von {} sein", join_vals(&en.unwrap_or_default(), ", ")));
            };
            b.insert("resolution".into(), hit.clone());
        } else if let Some(en) = enum_list(p, "size") {
            b.insert("size".into(), Value::from(size_for(en, &res, bget(body, "aspect_ratio"))?));
        }
    }
    let sz = bget(body, "size");
    if truthy(sz) && p.contains_key("size") && !b.contains_key("size") {
        if let Some(en) = enum_list(p, "size")
            && !py_in(sz, en) {
                return Err(format!("'size' muss einer von {} sein", join_vals(en, ", ")));
            }
        b.insert("size".into(), sz.clone());
    }
    let ar = bget(body, "aspect_ratio");
    if truthy(ar) {
        for k in ["aspect_ratio", "ratio"] {
            if p.contains_key(k) {
                b.insert(k.into(), ar.clone());
                break;
            }
        }
    }
    let ga = bget(body, "generate_audio");
    if !ga.is_null() && p.contains_key("generate_audio") {
        b.insert("generate_audio".into(), Value::Bool(truthy(ga)));
    }
    let frames: Vec<Value> = bget(body, "frame_images").as_array().cloned().unwrap_or_default();
    let ft = |f: &Value| bget(f, "frame_type").clone();
    let first = frames.iter().find(|f| f.is_object() && (ft(f).is_null() || ft(f).as_str() == Some("first_frame")));
    let last = frames.iter().find(|f| f.is_object() && ft(f).as_str() == Some("last_frame"));
    let refs = urls_of(body, "input_references");
    let uv = |f: &Value| str_val(url_of(f));
    if let Some(f) = first {
        let u = uv(f);
        if p.contains_key("media") {
            b.insert("media".into(), json!([{"type": "first_frame", "url": u}]));
        } else {
            let Some(k) = ["image", "image_url", "img_url", "first_frame_url"].into_iter().find(|k| p.contains_key(*k)) else {
                return Err("Dieses Modell nimmt kein Startbild".into());
            };
            b.insert(k.into(), u);
        }
    }
    if let Some(f) = last {
        let u = uv(f);
        if p.contains_key("media") {
            let m = b.entry("media").or_insert_with(|| json!([]));
            if let Some(a) = m.as_array_mut() {
                a.push(json!({"type": "last_frame", "url": u}));
            }
        } else if p.contains_key("last_frame_url") {
            b.insert("last_frame_url".into(), u);
        }
    }
    if !refs.is_empty() && p.contains_key("media") {
        let m = b.entry("media").or_insert_with(|| json!([]));
        if let Some(a) = m.as_array_mut() {
            a.extend(refs.iter().map(|u| json!({"type": "reference_image", "url": u})));
        }
    }
    let mut t = taken.to_vec();
    t.push("prompt");
    passthrough(schema, body, b, &t)
}
