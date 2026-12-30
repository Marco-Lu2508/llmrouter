//! /v1/images (+ /generations, /edits): Bilder erzeugen, Kosten exakt aus der Antwort bzw. Schätzung.
use axum::body::Body;
use axum::extract::{Request, State};
use bytes::Bytes;
use axum::response::Response;
use base64::Engine;
use serde_json::{Map, Value, json};

use super::bill::{Book, book, charge, gen_id};
use super::estimate::est_image;
use super::form::{self, FormErr};
use super::send::{mk, or_body, run};
use super::*;
use crate::media_direct as md;
use crate::media_direct::py::{int_or, py_str, to_int};
use crate::net::public::Source;

pub const IMG_FIELDS: &[&str] = &[
    "prompt", "n", "input_references", "aspect_ratio", "resolution", "size", "quality", "output_format", "output_compression", "background",
    "seed", "negative_prompt", "frame_count", "frame_duration_ms", "markup", "style", "user",
];

/// `int(x or 0)`.
pub fn iv(v: &Value) -> i64 {
    int_or(v, 0).unwrap_or(0)
}

/// Link für den Client; None = nicht weitergeben (javascript:, data:, Ziele im eigenen Netz bei Cloud-Anbietern …).
/// Manche Cloud-Speicher nennen http-Links, obwohl sie https können – die werden umgestellt.
fn image_link(raw: &str, source: Source) -> Option<String> {
    let mut u = url::Url::parse(raw).ok()?;
    if source.link_ok(&u) {
        return Some(raw.to_string());
    }
    (u.scheme() == "http" && u.port().is_none() && u.set_scheme("https").is_ok() && source.link_ok(&u)).then(|| u.to_string())
}

/// Bild-Ergebnisse aus der Upstream-Antwort validieren (R3-6): `url` nur, wenn `source` dorthin verweisen darf (sonst Feld
/// weg, Objekt ohne b64_json und ohne gültige URL wird verworfen), `media_type` nur aus der Allowlist.
pub fn sanitize_images(imgs: Vec<Value>, source: Source) -> Vec<Value> {
    let mut out = Vec::new();
    for mut x in imgs {
        let has_b64 = truthy(bget(&x, "b64_json"));
        let keep = match x.as_object_mut() {
            Some(o) => {
                if let Some(u) = o.get("url").and_then(Value::as_str).map(str::to_string) {
                    match image_link(&u, source) {
                        Some(ok) => o.insert("url".into(), json!(ok)),
                        None => o.remove("url"),
                    };
                }
                if let Some(mt) = o.get("media_type").and_then(Value::as_str).map(str::to_string)
                    && md::reply::image_media_type(&mt).is_none()
                {
                    // Bei b64_json auf den Standard normalisieren, sonst Feld ganz entfernen.
                    if has_b64 {
                        o.insert("media_type".into(), json!("image/png"));
                    } else {
                        o.remove("media_type");
                    }
                }
                has_b64 || o.contains_key("url")
            }
            None => false,
        };
        if keep {
            out.push(x);
        }
    }
    out
}

fn b64(raw: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(raw)
}

/// Axum-Handler (API-Key).
pub async fn images_h(State(st): State<AppState>, req: Request) -> Response {
    let (rq, body) = split(req);
    match authed(&rq) {
        Ok(a) => images_body(&st, &rq, a, body).await,
        Err(e) => e,
    }
}

/// Playground (pages): Session-Auth, Body bereits gelesen.
pub async fn images(st: AppState, rq: Rq, auth: Auth, body: Bytes) -> Response {
    images_body(&st, &rq, auth, Body::from(body)).await
}

pub async fn images_body(st: &AppState, rq: &Rq, (key, user): Auth, body: Body) -> Response {
    match read_json(&rq.headers, body).await {
        Ok(b) => generate_images(st, rq, &key, &user, b).await,
        Err(e) => e,
    }
}

/// OpenAI-Format (multipart: image/image[] + prompt) → Referenzbilder.
pub async fn image_edits_h(State(st): State<AppState>, req: Request) -> Response {
    let (rq, body) = split(req);
    match authed(&rq) {
        Ok(a) => image_edits_body(&st, &rq, a, body).await,
        Err(e) => e,
    }
}

pub async fn image_edits(st: AppState, rq: Rq, auth: Auth, body: Bytes) -> Response {
    image_edits_body(&st, &rq, auth, Body::from(body)).await
}

pub async fn image_edits_body(st: &AppState, rq: &Rq, (key, user): Auth, body: Body) -> Response {
    if content_length(&rq.headers) > MAX_BODY {
        return too_big(MAX_BODY);
    }
    let form = match form::parse(&rq.headers, body).await {
        Ok(f) => f,
        Err(FormErr::TooBig) => return too_big(MAX_BODY),
        Err(FormErr::Broken) => return err(400, "multipart/form-data erwartet (image, prompt, model)"),
    };
    let data_url = |f: &form::FormFile| format!("data:{};base64,{}", f.ctype.as_deref().filter(|c| !c.is_empty()).unwrap_or("image/png"), b64(&f.data));
    let mut refs: Vec<Value> = Vec::new();
    for name in ["image", "image[]"] {
        for f in form.files_named(name) {
            refs.push(json!({"type": "image_url", "image_url": {"url": data_url(f)}}));
        }
    }
    let mut body = Map::new();
    for k in ["model", "prompt", "n", "size", "quality", "background", "output_format", "user", "aspect_ratio"] {
        if let Some(v) = form.get(k).filter(|v| !v.is_empty()) {
            body.insert(k.to_string(), json!(v));
        }
    }
    // Maske (Inpainting/Radieren) – nur Modelle mit mask-Feld
    if let Some(m) = form.file("mask") {
        body.insert("mask".into(), json!(data_url(m)));
    }
    if let Some(n) = body.get("n").cloned() {
        match to_int(&n) {
            Ok(i) => {
                body.insert("n".into(), json!(i));
            }
            Err(_) => return err(400, "n muss eine Zahl sein"),
        }
    }
    let empty = refs.is_empty();
    body.insert("input_references".into(), Value::Array(refs));
    if empty {
        return err(400, "Mindestens ein Bild (image) mitschicken");
    }
    generate_images(st, rq, &key, &user, Value::Object(body)).await
}

/// Host und Geo-Wunsch kommen immer aus den Headern, nie aus dem Body (`_lr_host` dort wird überschrieben).
async fn generate_images(st: &AppState, rq: &Rq, key: &Row, user: &Row, body: Value) -> Response {
    let app = app_of(&rq.headers);
    let host = crate::proxy::prepare::request_host_of(&rq.headers);
    let wish = crate::proxy::prepare::geo_wish_of(&rq.headers);
    let (host, wish) = (host.as_str(), wish.as_deref());
    if !truthy(bget(&body, "prompt")) && !truthy(bget(&body, "input_references")) {
        return err(400, "Feld 'prompt' fehlt");
    }
    let mut body = body;
    if let Some(o) = body.as_object_mut() {
        o.insert("_lr_host".into(), serde_json::json!(host));
        if let Some(w) = wish {
            o.insert("_lr_geo_wish".into(), serde_json::json!(w));
        }
    }
    let (mut body, ge) = crate::proxy::hooks::check_input(st, user, key, body, "openai", "images").await;
    if let Some(o) = body.as_object_mut() {
        o.remove("_lr_host");
        o.remove("_lr_geo_wish");
    }
    if let Some(ge) = ge {
        return err_code(u16::try_from(ge.status).unwrap_or(400), &ge.message, ge.kind.as_deref().unwrap_or("invalid_request_error"));
    }
    let (model, routes) = match model_routes_host_wish(key, user, bget(&body, "model"), "image", Some(host), wish) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let mslug = model.str("slug").to_string();
    let rs = order(routes, &|r| est_image(r, &body), bget(&body, "provider"));
    if rs.is_empty() {
        return err(400, "Kein Provider passt zu deinen provider-Vorgaben");
    }
    let est_max = rs.iter().map(|r| est_image(r, &body)).fold(0.0f64, f64::max);
    if let Err(e) = super::policies(&rq.headers, user, key, &body, &mslug, est_max) {
        return e;
    }
    let (ok, why, _guard) = reserve(user, key, est_max);
    if !ok {
        return err_code(429, &crate::brand::msg(&why), "limit_exceeded");
    }
    let _guard = _guard;
    let make = |rt: &Row| mk(rt, "image", &body, None, || ("/images".to_string(), or_body(rt, &body, IMG_FIELDS)));
    let (route, r, lat) = match run(&st.client, user, key, &mslug, &rs, "image", &make).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    let data = match r.json() {
        Some(d) if d.is_object() => d,
        _ => return err(502, "Provider lieferte kein JSON"),
    };
    let api = md::api_of(&route);
    let null = Value::Null;
    let (imgs, usage): (Vec<Value>, Value) = match api.as_str() {
        "deepinfra" => (md::parse_images(&st.client, &data).await, json!({"cost": md::cost_of(&data)})),
        md::dashscope::API => {
            let imgs = md::dashscope::images(&st.client, &data).await;
            let c = md::dashscope::image_cost(&route, &data, imgs.len());
            (imgs, json!({"cost": c}))
        }
        "google" => {
            let imgs = md::g_parts(&data)
                .into_iter()
                .filter(|x| py_str(&x["mime"]).starts_with("image/"))
                .map(|x| json!({"b64_json": x["data"], "media_type": if truthy(&x["mime"]) { x["mime"].clone() } else { json!("image/png") }}))
                .collect();
            let u = data.get("usageMetadata").filter(|u| u.is_object()).unwrap_or(&null);
            let usage = json!({"cost": md::g_usage_cost(&route, "image", &data), "prompt_tokens": bget(u, "promptTokenCount").clone(),
                               "completion_tokens": bget(u, "candidatesTokenCount").clone(), "total_tokens": bget(u, "totalTokenCount").clone()});
            (imgs, usage)
        }
        "meta" => {
            let mut imgs: Vec<Value> = list_of(&data).into_iter().filter(|x| x.is_object() && (truthy(bget(x, "b64_json")) || truthy(bget(x, "url")))).collect();
            let fmt = if truthy(bget(&data, "output_format")) { py_str(&data["output_format"]) } else { "webp".to_string() };
            let mt = match fmt.as_str() { "png" => "image/png", "jpeg" => "image/jpeg", _ => "image/webp" };
            for x in &mut imgs {
                set_default(x, "media_type", mt);
            }
            let per = media::pricing(&route).and_then(|m| m.get("per_image").cloned()).map(|v| md::py::numv(&v)).unwrap_or(0.0);
            let n = imgs.len() as f64;
            (imgs, json!({"cost": n * per}))
        }
        "openai" => {
            let mut imgs: Vec<Value> = list_of(&data).into_iter().filter(Value::is_object).collect();
            let u = data.get("usage").filter(|u| u.is_object()).cloned().unwrap_or_else(|| json!({}));
            let usage = json!({"cost": md::oai_cost(&route, "image", Some(&u), 0, 0.0), "prompt_tokens": bget(&u, "input_tokens").clone(),
                               "completion_tokens": bget(&u, "output_tokens").clone(), "total_tokens": bget(&u, "total_tokens").clone()});
            let fmt = if truthy(bget(&body, "output_format")) { py_str(&body["output_format"]) } else { "png".to_string() };
            let mt = match fmt.as_str() { "jpeg" => "image/jpeg", "webp" => "image/webp", _ => "image/png" };
            for x in &mut imgs {
                set_default(x, "media_type", mt);
            }
            (imgs, usage)
        }
        _ => {
            let imgs: Vec<Value> = list_of(&data).into_iter().filter(Value::is_object).collect();
            (imgs, data.get("usage").filter(|u| u.is_object()).cloned().unwrap_or_else(|| json!({})))
        }
    };
    // R3-6: url/media_type aus der Upstream-Antwort validieren, bevor abgerechnet/ausgegeben wird.
    let source = Source::of_provider(route.str("base_url"), route.opt_str("pgeo"));
    let mut imgs = sanitize_images(imgs, source);
    // Wenn der Client (z. B. Medien-Playground unter strenger img-src CSP) b64_json anfordert,
    // externe URLs SSRF-sicher serverseitig nachladen und inline als b64_json ausliefern.
    if bget(&body, "response_format").as_str() == Some("b64_json") {
        use base64::Engine;
        for x in &mut imgs {
            if truthy(bget(x, "b64_json")) {
                continue;
            }
            let Some(u_str) = bget(x, "url").as_str().map(str::to_string) else { continue };
            let Ok(u) = url::Url::parse(&u_str) else { continue };
            if let Some((bytes, ct)) = crate::net::public::fetch_limited(source, &u, &[], 20 * 1024 * 1024).await
                && let Some(mt) = md::reply::image_media_type(&ct).or_else(|| sniff_image_type(&bytes).map(str::to_string))
                && let Some(o) = x.as_object_mut()
            {
                o.insert("b64_json".into(), json!(base64::engine::general_purpose::STANDARD.encode(&bytes)));
                o.insert("media_type".into(), json!(mt));
                o.remove("url");
            }
        }
    }
    let mut est_body = body.clone();
    if let Some(o) = est_body.as_object_mut() {
        o.insert("n".into(), json!(imgs.len().max(1)));
    }
    let (amount, up, exact) = charge(&route, Some(&usage), est_image(&route, &est_body));
    let genid = gen_id("gen-img-");
    let nrefs = bget(&body, "input_references").as_array().map(Vec::len).unwrap_or(0);
    let mut b = Book::new(user, Some(key), &mslug, &route, "image", genid.clone());
    b.units = imgs.len() as f64;
    b.amount = amount;
    b.upstream = up;
    b.latency = lat;
    b.detail = json!({"n": imgs.len(), "resolution": bget(&body, "resolution").clone(), "aspect_ratio": bget(&body, "aspect_ratio").clone(),
                      "size": bget(&body, "size").clone(), "refs": nrefs});
    b.upstream_gen = r.header("x-generation-id");
    b.exact = exact;
    b.app_name = app;
    b.prompt_tokens = iv(bget(&usage, "prompt_tokens"));
    b.completion_tokens = iv(bget(&usage, "completion_tokens"));
    book(b);
    if imgs.is_empty() {
        return err(502, &format!("Provider hat kein Bild geliefert{}", if amount != 0.0 { " (berechnet laut Provider)" } else { "" }));
    }
    let out: Vec<Value> = imgs
        .iter()
        .map(|x| {
            let mut o = Map::new();
            for k in ["b64_json", "url", "media_type", "revised_prompt"] {
                if truthy(bget(x, k)) {
                    o.insert(k.into(), x[k].clone());
                }
            }
            Value::Object(o)
        })
        .collect();
    let created = if truthy(bget(&data, "created")) { py_float_i(&data["created"]) } else { crate::core::now_ts() as i64 };
    json_resp(
        200,
        &json!({"id": genid, "created": created, "model": mslug, "provider": label_of(&route), "data": out,
                "usage": {"prompt_tokens": iv(bget(&usage, "prompt_tokens")), "completion_tokens": iv(bget(&usage, "completion_tokens")),
                          "total_tokens": iv(bget(&usage, "total_tokens")), "cost": amount}}),
    )
}

fn sniff_image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else {
        None
    }
}

fn py_float_i(v: &Value) -> i64 {
    to_int(v).unwrap_or_else(|_| md::py::py_float(v).map(|f| f as i64).unwrap_or(0))
}

/// `data.get("data") or []`.
fn list_of(d: &Value) -> Vec<Value> {
    d.get("data").and_then(Value::as_array).cloned().unwrap_or_default()
}

fn set_default(x: &mut Value, k: &str, v: &str) {
    if let Some(o) = x.as_object_mut() {
        o.entry(k.to_string()).or_insert_with(|| json!(v));
    }
}

#[cfg(test)]
mod unit {
    use super::{image_link, sanitize_images};
    use crate::net::public::Source;
    use serde_json::json;

    #[test]
    fn sanitize_drops_bad_url_and_media_type() {
        let got = sanitize_images(vec![
            json!({"b64_json": "aGVsbG8=", "url": "javascript:alert(1)", "media_type": "x\";base64,AAAA"}),
            json!({"url": "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="}),
            json!({"url": "https://cdn.example.org/bild.png", "media_type": "image/webp"}),
            json!({"b64_json": "aGVsbG8=", "media_type": "image/png"}),
        ], Source::Foreign);
        assert_eq!(got.len(), 3);
        assert!(got[0].get("url").is_none(), "javascript-url muss weg: {got:?}");
        assert_eq!(got[0]["media_type"], "image/png", "boeser media_type wird normalisiert: {got:?}");
        assert_eq!(got[1]["url"], "https://cdn.example.org/bild.png");
        assert_eq!(got[1]["media_type"], "image/webp");
        assert_eq!(got[2]["media_type"], "image/png");
    }
    #[test]
    fn image_links_depend_on_the_provider() {
        let link = |u: &str, s| image_link(u, s);
        assert_eq!(link("http://cdn.example.org/a.png?x=1", Source::Foreign).as_deref(), Some("https://cdn.example.org/a.png?x=1"));
        assert_eq!(link("http://192.168.1.5:8080/a.png", Source::LocalProvider).as_deref(), Some("http://192.168.1.5:8080/a.png"));
        for bad in ["ftp://cdn.example.org/a.png", "javascript:alert(1)", "http://169.254.169.254/latest"] {
            assert!(link(bad, Source::LocalProvider).is_none(), "{bad}");
        }
        if !crate::net::public::allow_private() {
            for bad in ["http://192.168.1.5/a.png", "https://10.0.0.5/a.png", "http://127.0.0.1/a.png", "http://localhost/a.png", "https://[::1]/a.png", "http://cdn.example.org:8080/a.png"] {
                assert!(link(bad, Source::Foreign).is_none(), "{bad}");
            }
        }
    }
}
