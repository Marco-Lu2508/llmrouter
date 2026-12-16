//! Python-Vergleichsvektoren (tests/fixtures/media_direct_vectors.json, erzeugt von gen_media_direct.py):
//! Preise, Kosten, Schätzungen, Request-/Antwort-Umsetzung – Ausgabe muss Byte für Byte (JSON wie `json.dumps(sort_keys=True)`)
//! der Python-Ausgabe entsprechen.
use llmrouter::db::Row;
use llmrouter::media_direct::{self as md, py};
use llmrouter::pyjson;
use serde_json::{json, Map, Value};

/// Alle Tests teilen eine Temp-DB und globale Zustände (DI_API) → seriell.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn all() -> Value {
    static RAW: &str = include_str!("../fixtures/media_direct_vectors.json");
    serde_json::from_str(RAW).expect("Vektordatei")
}

pub fn dump(v: &Value) -> String {
    pyjson::dumps_opts(v, false, true)
}

fn row(v: &Value) -> Row {
    v.as_object().cloned().unwrap_or_default()
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

fn nf(x: Option<f64>) -> Value {
    x.map(Value::from).unwrap_or(Value::Null)
}

fn b64d(v: &Value) -> Vec<u8> {
    py::b64_py(v.as_str().unwrap_or("")).unwrap_or_default()
}

fn b64e(b: &[u8]) -> String {
    py::b64_enc(b)
}

fn req_val(r: md::Req) -> Value {
    let files = r.files.as_ref().map(|fs| {
        Value::Array(fs.iter().map(|p| json!({"field": p.field, "filename": p.filename, "content_type": p.content_type, "b64": b64e(&p.bytes)})).collect())
    });
    json!({"url": r.url, "json": r.json_body, "data": r.data, "files": files})
}

fn tables(name: &str) -> Value {
    let obj = |it: Vec<(&str, Value)>| Value::Object(it.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<Map<_, _>>());
    match name {
        "openai_media" => obj(md::OPENAI_MEDIA.iter().map(|(k, v)| (*k, v.clone())).collect()),
        "google_media" => obj(md::GOOGLE_MEDIA.iter().map(|(k, v)| (*k, v.clone())).collect()),
        "meta_media" => obj(md::compat::meta_media().into_iter().map(|(k, v, al)| (k, with_aliases(v, &al))).collect()),
        "xiaomi_media" => obj(md::compat::xiaomi_media().into_iter().map(|(k, v, al)| (k, with_aliases(v, &al))).collect()),
        "openai_text" => obj(md::OPENAI_TEXT.iter().map(|t| {
            let mut m = json!({"name": t.name, "in": t.price_in, "out": t.price_out, "cache_read": t.cache_read, "cache_write": t.cache_write,
                               "ctx": t.ctx, "max_out": t.max_out, "input": t.input, "params": t.params, "desc": t.desc});
            if let (Some(a), Some(o)) = (t.audio_ok, m.as_object_mut()) {
                o.insert("audio_ok".into(), json!(a));
            }
            (t.id, m)
        }).collect()),
        _ => obj(md::GOOGLE_TEXT.iter().map(|t| {
            let t4 = |x: Option<(f64, f64, f64, f64)>| x.map(|(a, b, c, d)| json!([a, b, c, d])).unwrap_or(Value::Null);
            let l4 = t.long.map(|(a, b, c, d)| json!([a, b, c, d])).unwrap_or(Value::Null);
            let mut m = json!({"like": t.like, "name": t.name, "in": t.price_in, "out": t.price_out, "cr": t.cr, "next": t4(t.next), "long": l4});
            if let Some(o) = m.as_object_mut() {
                if let Some(c) = t.ctx { o.insert("ctx".into(), json!(c)); }
                if let Some(c) = t.max_out { o.insert("max_out".into(), json!(c)); }
                if let Some(c) = t.desc { o.insert("desc".into(), json!(c)); }
            }
            (t.id, m)
        }).collect()),
    }
}

/// Nach der Python-Ablösung hinzugekommene Tabelleneinträge (Preise je Eintrag in eigenen Tests geprüft).
const RUST_ONLY: &[(&str, &str)] = &[
    ("openai_text", "gpt-6.2-astra-healthcare"),
    ("openai_text", "gpt-6.2-sol-healthcare"),
    ("openai_text", "gpt-6-astra-healthcare"),
    ("openai_text", "gpt-6.1-sol-healthcare"),
    ("google_media", "gemini-nano-banana-3"),
    ("meta_media", "muse-voice-transcribe-1.0"),
];

fn with_aliases(mut v: Value, al: &[&str]) -> Value {
    if !al.is_empty() {
        v["aliases"] = json!(al);
    }
    v
}

fn audio_of(inp: &Value) -> Option<(Vec<u8>, String)> {
    let a = inp.get("audio").filter(|a| a.is_object())?;
    Some((b64d(&a["b64"]), s(a, "fmt")))
}

/// Ausgabe der Rust-Funktion zu einem Vektor.
pub fn run(c: &Value) -> Value {
    let inp = &c["in"];
    let fnn = c["fn"].as_str().unwrap_or("");
    match fnn {
        "build" => {
            let aud = audio_of(inp);
            match md::build(&row(&inp["route"]), inp["kind"].as_str().unwrap_or(""), &inp["body"], aud.as_ref().map(|(a, f)| (a.as_slice(), f.as_str()))) {
                Ok(r) => req_val(r),
                Err(e) => json!({"error": e}),
            }
        }
        "estimate" => json!(md::estimate(&row(&inp["route"]), inp["kind"].as_str().unwrap_or(""), &inp["body"], inp["secs"].as_f64().unwrap_or(0.0), inp["chars"].as_i64().unwrap_or(0))),
        "di_pricing" => md::di_pricing(&inp["item"], &inp["schema"]).unwrap_or(Value::Null),
        "slim_schema" => md::slim_schema(&inp["schema"]),
        "enum_range" => {
            let (sc, n) = (&inp["schema"], inp["name"].as_str().unwrap_or(""));
            json!({"enum": md::enum_of(sc, n), "range": md::range_of(sc, n).map(|(a, b)| json!([a, b]))})
        }
        "regexes" => {
            let t = inp["text"].as_str().unwrap_or("");
            json!({"m": nf(md::schema::max_dollar_per_m(t)), "t": md::schema::max_tokens_in(t)})
        }
        "dep_ts" => nf(py::dep_ts(&inp["v"])),
        "table" => {
            // Python-Einträge müssen exakt gleich bleiben; neue Einträge gibt es nur in Rust (nach der Umstellung) → explizit freigegeben
            let name = inp["name"].as_str().unwrap_or("");
            let mut t = tables(name);
            let exp: Value = serde_json::from_str(c["out"].as_str().unwrap_or("")).unwrap_or(Value::Null);
            if let (Some(o), Some(exp)) = (t.as_object_mut(), exp.as_object()) {
                let extra: Vec<String> = o.keys().filter(|k| !exp.contains_key(*k)).cloned().collect();
                for k in &extra {
                    assert!(RUST_ONLY.contains(&(name, k.as_str())), "neuer Tabelleneintrag {name}/{k} ohne Freigabe in RUST_ONLY");
                    o.remove(k);
                }
            }
            t
        }
        "url_of" => md::build::url_of(&inp["v"]).map(Value::from).unwrap_or(Value::Null),
        "data_url" => md::build::data_url_bytes(inp["u"].as_str().unwrap_or("")).map(|(b, m)| json!({"b64": b64e(&b), "mime": m})).unwrap_or(Value::Null),
        "size_for" => {
            let sizes: Vec<Value> = inp["sizes"].as_array().cloned().unwrap_or_default();
            match md::build::size_for(&sizes, inp["res"].as_str().unwrap_or(""), &inp["ar"]) {
                Ok(x) => json!({"ok": x}),
                Err(e) => json!({"error": e}),
            }
        }
        "gnative" => json!(md::gnative(&json!({"base_url": inp["u"]}).as_object().cloned().unwrap_or_default())),
        "api_of" => json!(md::api_of(&row(&inp["route"]))),
        "cost_of" => nf(md::cost_of(&inp["d"])),
        "oai_cost" => nf(md::oai_cost(&row(&inp["route"]), inp["kind"].as_str().unwrap_or(""), inp.get("usage").filter(|u| !u.is_null()), inp["chars"].as_i64().unwrap_or(0), inp["secs"].as_f64().unwrap_or(0.0))),
        "parse_sse_audio" => {
            let (a, u) = md::parse_sse_audio(inp["raw"].as_str().unwrap_or("").as_bytes());
            json!({"b64": b64e(&a), "usage": u})
        }
        "g_usage_cost" => nf(md::g_usage_cost_at(&row(&inp["route"]), inp["kind"].as_str().unwrap_or(""), &inp["d"], inp["at"].as_f64())),
        "g_estimate" => json!(md::g_estimate_at(&md::media_pricing_of(&row(&inp["route"])), inp["kind"].as_str().unwrap_or(""), &inp["body"], inp["chars"].as_i64().unwrap_or(0), inp["at"].as_f64())),
        "gtok" => Value::Object(md::gtok(&row(&inp["mp"]), inp["at"].as_f64())),
        "g_parts" => Value::Array(md::g_parts(&inp["d"])),
        "pcm_to_wav" => {
            let n = inp["n"].as_u64().unwrap_or(0) as usize;
            let pcm: Vec<u8> = (0..n).map(|i| ((i * 7) % 256) as u8).collect();
            json!({"b64": b64e(&md::pcm_to_wav(&pcm, inp["rate"].as_u64().unwrap_or(24000) as u32))})
        }
        "parse_rerank" => Value::Array(md::parse_rerank(&inp["d"], &inp["body"])),
        "parse_audio" => md::parse_audio(&inp["d"]).map(|(b, ct)| json!({"b64": b64e(&b), "ct": ct})).unwrap_or(Value::Null),
        other => json!({"unbekannte_funktion": other}),
    }
}

/// Alle Fälle einer Funktion (oder alle) prüfen; Rückgabe = Anzahl geprüfter Fälle.
pub fn check(fn_filter: &[&str]) -> usize {
    let v = all();
    let mut n = 0;
    let mut bad: Vec<String> = Vec::new();
    for c in v["cases"].as_array().into_iter().flatten() {
        let f = c["fn"].as_str().unwrap_or("");
        if !fn_filter.is_empty() && !fn_filter.contains(&f) {
            continue;
        }
        n += 1;
        let want = c["out"].as_str().unwrap_or("");
        let got = dump(&run(c));
        // Python-Ausgabe wurde bereits mit json.dumps(sort_keys) erzeugt; Rust-Ausgabe wie pyjson.
        let want_norm = dump(&serde_json::from_str::<Value>(want).unwrap_or(Value::Null));
        if got != want_norm {
            bad.push(format!("{}: rust={} python={}", c["id"], got.chars().take(300).collect::<String>(), want_norm.chars().take(300).collect::<String>()));
        }
    }
    assert!(bad.is_empty(), "{} von {} Vektoren weichen ab:\n{}", bad.len(), n, bad.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
    n
}
