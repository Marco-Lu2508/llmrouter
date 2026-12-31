//! Antworten lesen, Schätzungen (Obergrenzen, $) und der DeepInfra-Video-Job (antwortet synchron, dauert Minuten).
use serde_json::{json, Map, Value};

use super::build::{data_url_bytes, build};
use super::py::{b64_enc, b64_py, bget, int_or, max1, numv, py_float, py_str, truthy};
use super::{api_of, mp_of, RUNNING};
use crate::db::{Row, RowExt};
use crate::pyjson;

/// `cost_of(d)`: `inference_status.cost` (> 0) oder None.
pub fn cost_of(d: &Value) -> Option<f64> {
    let c = py_float(bget(&bget(d, "inference_status").clone(), "cost"))?;
    if c > 0.0 { Some(c) } else { None }
}

/// Ergebnis-Datei vom Anbieter holen – NUR über den öffentlichen Client (`net::public`): https,
/// DNS-Guard gegen private Ziele, Redirect-Prüfung je Hop, Größe streamend begrenzt. Der übergebene
/// Client wird bewusst ignoriert (URL stammt aus der Upstream-Antwort, nicht vom Admin).
pub async fn fetch_bytes(_client: &reqwest::Client, url: &str, limit: usize) -> Option<(Vec<u8>, String)> {
    let u = url::Url::parse(url).ok()?;
    crate::net::public::fetch_limited(crate::net::public::Source::Foreign, &u, &[], limit).await
}

/// Bild-Medientyp aus der Allowlist (sonst None → Aufrufer entscheidet den Ersatz).
pub fn image_media_type(ct: &str) -> Option<String> {
    let base = ct.split(';').next().unwrap_or("").trim().to_lowercase();
    ["image/png", "image/jpeg", "image/webp", "image/gif"].contains(&base.as_str()).then_some(base)
}

pub const FETCH_LIMIT: usize = 40_000_000;

fn data_of(u: &Value) -> Option<(Vec<u8>, String)> {
    data_url_bytes(&if truthy(u) { py_str(u) } else { String::new() })
}

/// `images` + `image_url` der Antwort → [{b64_json, media_type}].
pub async fn parse_images(client: &reqwest::Client, d: &Value) -> Vec<Value> {
    let mut list: Vec<Value> = bget(d, "images").as_array().cloned().unwrap_or_default();
    if truthy(bget(d, "image_url")) {
        list.push(d["image_url"].clone());
    }
    let mut out = Vec::new();
    for u in &list {
        let mut got = data_of(u);
        if got.is_none()
            && let Some(s) = u.as_str() {
                got = fetch_bytes(client, s, FETCH_LIMIT).await;
            }
        if let Some((raw, ct)) = got {
            let mt = image_media_type(&ct).unwrap_or_else(|| "image/png".to_string());
            out.push(json!({"b64_json": b64_enc(&raw), "media_type": mt}));
        }
    }
    out
}

pub fn parse_audio(d: &Value) -> Option<(Vec<u8>, String)> {
    let a = bget(d, "audio").as_str()?;
    if let Some(g) = data_url_bytes(a) {
        return Some(g);
    }
    let fmt = if truthy(bget(d, "output_format")) { py_str(&d["output_format"]).to_lowercase() } else { "wav".to_string() };
    let ct = match fmt.as_str() {
        "mp3" => "audio/mpeg", "wav" => "audio/wav", "opus" => "audio/ogg", "flac" => "audio/flac", "pcm" => "audio/pcm", "aac" => "audio/aac",
        _ => "application/octet-stream",
    };
    Some((b64_py(a)?, ct.to_string()))
}

pub fn parse_rerank(d: &Value, body: &Value) -> Vec<Value> {
    let scores = bget(d, "scores").as_array().cloned().unwrap_or_default();
    let docs = bget(body, "documents").as_array().cloned().unwrap_or_default();
    let mut res: Vec<(usize, f64)> = scores
        .iter()
        .enumerate()
        .filter_map(|(i, s)| match s {
            Value::Number(n) => n.as_f64().map(|f| (i, f)),
            Value::Bool(b) => Some((i, f64::from(u8::from(*b)))),
            _ => None,
        })
        .collect();
    res.sort_by(|a, b| (-a.1).partial_cmp(&(-b.1)).unwrap_or(std::cmp::Ordering::Equal));
    let tn = bget(body, "top_n");
    if truthy(tn) {
        let n = super::py::to_int(tn).unwrap_or(1).max(1) as usize;
        res.truncate(n);
    }
    let rd = truthy(bget(body, "return_documents"));
    res.into_iter()
        .map(|(i, s)| {
            let mut m = Map::new();
            m.insert("index".into(), Value::from(i as i64));
            m.insert("relevance_score".into(), Value::from(s));
            if rd && i < docs.len() {
                m.insert("document".into(), if docs[i].is_object() { docs[i].clone() } else { json!({"text": docs[i]}) });
            }
            Value::Object(m)
        })
        .collect()
}

static RE_PX: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^(\d{3,4})[x*×](\d{3,4})\n?$").unwrap_or_else(|_| regex::Regex::new("a^").unwrap()));

fn arr_len(v: &Value) -> usize {
    v.as_array().map(Vec::len).unwrap_or(0)
}

fn estimate_image(mp: &Map<String, Value>, body: &Value) -> f64 {
    let n = int_or(bget(body, "n"), 1).unwrap_or(1).max(1) as f64;
    let it = mp.get("items").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap_or(json!({}));
    let price = numv(bget(&it, "price"));
    if bget(&it, "unit").as_str() == Some("mtok") {
        let refs = arr_len(bget(body, "input_references")) as f64;
        let tok = mp.get("img_tokens").filter(|v| truthy(v)).map(numv).unwrap_or(2520.0);
        return n * price * tok / 1e6 + refs * price * 1120.0 / 1e6;
    }
    let mut mult = 1.0f64;
    let sz = if truthy(bget(body, "size")) { py_str(&body["size"]) } else { String::new() };
    let px = RE_PX.captures(&sz).map(|m| (m[1].parse::<i64>().unwrap_or(0) * m[2].parse::<i64>().unwrap_or(0)) as f64);
    let unit_px = mp.get("unit_px").map(numv).unwrap_or(0.0);
    let s_or_r = if truthy(bget(body, "size")) { py_str(&body["size"]) } else if truthy(bget(body, "resolution")) { py_str(&body["resolution"]) } else { String::new() };
    if unit_px != 0.0 && px.is_some_and(|p| p != 0.0) {
        let q = px.unwrap_or(0.0) / unit_px;
        mult = if q > 1.0 { q } else { 1.0 };
    } else if px.is_some_and(|p| p != 0.0) {
        let q = px.unwrap_or(0.0) / 1_048_576.0;
        mult = if q > 1.0 { q } else { 1.0 };
    } else if ["2K", "4K"].contains(&s_or_r.to_uppercase().as_str()) {
        mult = if s_or_r.to_uppercase() == "2K" { 4.0 } else { 16.0 };
    }
    let steps = [bget(body, "num_inference_steps"), bget(body, "steps_num")].into_iter().find(|v| truthy(v));
    let us = mp.get("unit_steps").map(numv).unwrap_or(0.0);
    if let (true, Some(s)) = (us != 0.0, steps) {
        let q = numv(s) / us;
        mult *= if q > 1.0 { q } else { 1.0 };
    }
    n * price * mult * 2.0 // ×2: Bildeinheiten-Formel nicht offen → großzügig
}

fn estimate_video(mp: &Map<String, Value>, body: &Value) -> f64 {
    let d0 = numv(bget(body, "duration"));
    let d = if d0 != 0.0 {
        d0
    } else {
        let m = mp.get("durations").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_f64).filter(|x| *x > 0.0).fold(None, |a: Option<f64>, x| Some(a.map_or(x, |m| if x > m { x } else { m })));
        m.unwrap_or(10.0)
    };
    let skus = mp.get("skus").and_then(Value::as_object).cloned().unwrap_or_default();
    let per5 = mp.get("per5").map(numv).unwrap_or(0.0);
    if per5 != 0.0 {
        let di = d as i64;
        let k = (-((-di).div_euclid(5))).max(1);
        return per5 * (k as f64) * 2.0;
    }
    let maxp = |unit: &str| skus.values().filter(|v| bget(v, "unit").as_str() == Some(unit)).map(|v| numv(bget(v, "price"))).fold(0.0f64, |a, x| if x > a { x } else { a });
    let (sec, tok) = (maxp("second"), maxp("mtok"));
    let (a, b) = (sec * d, tok * 60_000.0 * d / 1e6);
    if b > a { b } else { a }
}

/// Obergrenze vor dem Request ($).
pub fn estimate(route: &Row, kind: &str, body: &Value, secs: f64, chars: i64) -> f64 {
    let mp = mp_of(route);
    match api_of(route).as_str() {
        "openai" => return super::openai::oai_estimate(&mp, kind, body, secs, chars),
        "google" => return super::google::g_estimate(&mp, kind, body, chars),
        "meta" | "xiaomi" => return super::compat::compat_estimate(&mp, kind, body, secs),
        super::dashscope::API => return super::dashscope::ds_estimate(&mp, kind, body, secs, chars),
        _ => {}
    }
    let f = |k: &str| mp.get(k).map(numv).unwrap_or(0.0);
    match kind {
        "image" => estimate_image(&mp, body),
        "video" => estimate_video(&mp, body),
        "speech" => f("per_char") * (chars.max(1) as f64),
        "transcription" => f("per_second") * max1(secs),
        "rerank" => {
            let docs = bget(body, "documents");
            let docs_v = if truthy(docs) { docs.clone() } else { json!([]) };
            let q = if truthy(bget(body, "query")) { py_str(&body["query"]).chars().count() } else { 0 };
            let toks = ((q * arr_len(&docs_v).max(1)) as f64 + pyjson::dumps(&docs_v).chars().count() as f64) / 3.0;
            f("per_mtok") * toks / 1e6
        }
        _ => 0.0,
    }
}

/// Abschluss-Rückruf des Video-Jobs: (vid, Route, Status, Ergebnis-URL, Kosten, Fehler, Latenz s).
pub type Booker = std::sync::Arc<dyn Fn(&str, Option<&Row>, &str, Option<&str>, Option<f64>, Option<&str>, f64) + Send + Sync>;

/// Entschlüsselter Provider-Key einer Route (leer bei Fehler).
pub fn route_key(route: &Row) -> String {
    crate::security::decrypt(route.opt_str("api_key_enc"))
}

pub fn new_vid() -> String {
    format!("vid_{}", &uuid::Uuid::new_v4().simple().to_string()[..24])
}

fn exc_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() { "ReadTimeout" } else if e.is_connect() { "ConnectError" } else if e.is_body() || e.is_decode() { "ReadError" } else { "HTTPError" }
}

struct Running(String);
impl Drop for Running {
    fn drop(&mut self) {
        if let Ok(mut g) = RUNNING.lock() {
            g.remove(&self.0);
        }
    }
}

fn plabel(route: &Row) -> String {
    let l = route.str("plabel");
    if l.is_empty() { route.str("pname").to_string() } else { l.to_string() }
}

/// Hintergrund-Task: Anbieter der Reihe nach, Ergebnis-URL + exakte Kosten speichern, genau einmal buchen.
pub async fn run_video(vid: &str, routes: &[Row], body: &Value, client: &reqwest::Client, booker: Booker) {
    if let Ok(mut g) = RUNNING.lock() {
        g.insert(vid.to_string());
    }
    let _guard = Running(vid.to_string());
    let mut last_err = "kein Anbieter erreichbar".to_string();
    for route in routes {
        let req = match build(route, "video", body, None) {
            Ok(r) => r,
            Err(e) => {
                last_err = e;
                break;
            }
        };
        let t0 = std::time::Instant::now();
        let key = match crate::proxy::credentials::fixed_key(route.i64("provider_id"), route.opt_str("api_key_enc")).await {
            Ok(k) => k,
            Err(why) => {
                last_err = why;
                continue;
            }
        };
        let hdr = vec![("Authorization".to_string(), format!("Bearer {key}"))];
        let r = match req.send(client, &hdr, 1800.0).await {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("{}: {}", plabel(route), exc_name(&e));
                continue;
            }
        };
        let status = r.status().as_u16();
        let d: Value = match crate::proxy::util::read_limited(r, 64 * 1024 * 1024).await {
            Ok(b) => serde_json::from_slice(&b).unwrap_or(json!({})),
            Err(e) => {
                last_err = format!("{}: {}", plabel(route), e);
                continue;
            }
        };
        let d = if d.is_object() { d } else { json!({}) };
        if status >= 400 {
            let det = d.get("detail").filter(|v| truthy(v)).map(py_str).unwrap_or_else(|| format!("Provider-Fehler {status}"));
            last_err = super::py::head(&det, 300);
            if [402, 429, 500, 502, 503, 504, 401, 403].contains(&status) {
                continue;
            }
            break;
        }
        let url = if truthy(bget(&d, "video_url")) {
            Some(py_str(&d["video_url"]))
        } else {
            match bget(&d, "videos") {
                Value::Array(a) => a.first().filter(|v| truthy(v)).map(py_str),
                _ => None,
            }
        };
        let cost = cost_of(&d);
        let lat = t0.elapsed().as_secs_f64();
        match url {
            None => {
                last_err = "Anbieter lieferte kein Video".into();
                booker(vid, Some(route), "failed", None, cost, Some(&last_err), lat);
            }
            Some(u) => booker(vid, Some(route), "completed", Some(&u), cost, None, lat),
        }
        return;
    }
    booker(vid, None, "failed", None, None, Some(&last_err), 0.0);
}
