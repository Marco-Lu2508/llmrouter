//! Python-Vergleichsvektoren (tests/fixtures/media_api_vectors.json, erzeugt von gen_media_api.py): ceil8, charge, Schätzungen,
//! audio_seconds, order, Job-Ausgabe – Ausgabe muss Byte für Byte (json.dumps(sort_keys)) der Python-Ausgabe entsprechen.
use llmrouter::db::Row;
use llmrouter::media_api as ma;
use llmrouter::media_direct::py;
use llmrouter::media_video as mv;
use llmrouter::pyjson;
use serde_json::{Value, json};

pub fn all() -> Value {
    static RAW: &str = include_str!("../fixtures/media_api_vectors.json");
    serde_json::from_str(RAW).expect("Vektordatei")
}

fn dump(v: &Value) -> String {
    pyjson::dumps_opts(v, false, true)
}

fn row(v: &Value) -> Row {
    v.as_object().cloned().unwrap_or_default()
}

fn bytes(v: &Value) -> Vec<u8> {
    py::b64_py(v.as_str().unwrap_or("")).unwrap_or_default()
}

/// Ausgabe der Rust-Funktion zu einem Vektor.
fn run(c: &Value) -> Value {
    let inp = &c["in"];
    match c["fn"].as_str().unwrap_or("") {
        "ceil8" => json!(ma::ceil8(inp["v"].as_f64().unwrap_or(0.0))),
        "audio_seconds" => json!(ma::audio_seconds(&bytes(&inp["b64"]), inp["fmt"].as_str())),
        "est_image" => json!(ma::est_image(&row(&inp["route"]), &inp["body"])),
        "est_speech" => {
            let a = inp.get("audio").filter(|a| !a.is_null()).map(bytes);
            json!(ma::est_speech(&row(&inp["route"]), &inp["body"], a.as_deref()))
        }
        "speech_text" => json!(ma::speech_text(&inp["body"])),
        "est_stt" => json!(ma::est_stt(&row(&inp["route"]), inp["secs"].as_f64().unwrap_or(0.0))),
        "est_rerank" => json!(ma::est_rerank(&row(&inp["route"]), &inp["body"])),
        "est_video" => json!(mv::est_video(&row(&inp["route"]), &inp["body"])),
        "charge" => {
            let u = inp.get("usage").filter(|u| !u.is_null());
            let (a, up, ex) = ma::charge(&row(&inp["route"]), u, inp["est"].as_f64().unwrap_or(0.0));
            json!([a, up, ex])
        }
        "order" => {
            let body = inp["body"].clone();
            let routes: Vec<Row> = inp["routes"].as_array().into_iter().flatten().map(row).collect();
            let rs = ma::order(routes, &|r| ma::est_speech(r, &body, None), &inp["prefs"]);
            json!(rs.iter().map(|r| format!("{}|{}", r["upstream_model"].as_str().unwrap_or(""), r["pname"].as_str().unwrap_or(""))).collect::<Vec<_>>())
        }
        "tag_slug" => json!(inp["routes"].as_array().into_iter().flatten().map(|r| json!([ma::tag_of(&row(r)), ma::slug_of(&row(r))])).collect::<Vec<_>>()),
        "job_out" => mv::job_out(&row(&inp["v"]), inp.get("up").filter(|u| !u.is_null())),
        other => json!({"unbekannte_funktion": other}),
    }
}

/// Alle Fälle einer Funktion (oder alle) prüfen; Rückgabe = Anzahl geprüfter Fälle.
pub fn check(fn_filter: &[&str]) -> usize {
    let v = all();
    let (mut n, mut bad) = (0, Vec::<String>::new());
    for c in v["cases"].as_array().into_iter().flatten() {
        let f = c["fn"].as_str().unwrap_or("");
        if !fn_filter.is_empty() && !fn_filter.contains(&f) {
            continue;
        }
        n += 1;
        let want = dump(&serde_json::from_str::<Value>(c["out"].as_str().unwrap_or("null")).unwrap_or(Value::Null));
        let got = dump(&run(c));
        if got != want {
            bad.push(format!("{}: rust={} python={}", c["id"], got.chars().take(300).collect::<String>(), want.chars().take(300).collect::<String>()));
        }
    }
    assert!(bad.is_empty(), "{} von {} Vektoren weichen ab:\n{}", bad.len(), n, bad.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
    n
}
