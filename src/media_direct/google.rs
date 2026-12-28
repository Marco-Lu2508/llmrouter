//! Google direkt (Gemini API): Preise (ai.google.dev, geprüft 2026-11-23), Stichtag-Erhöhungen (`change_at` → `tok_next`),
//! native generateContent-Requests, Kosten exakt aus usageMetadata, Abgleich inkl. „-latest“-Textaliase.
use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::build::{data_url_bytes, urls_of, R};
use super::Req;
use super::py::{b64_enc, bget, bump, int_or, join_vals, max1, numv, py_str, s_or_empty, truthy};
use super::synccommon::*;
use super::{dumps_sorted, mp_of};
use crate::db::{self, Row, RowExt};
use crate::openrouter::util::now;

pub const GOOGLE_CHECKED: &str = "2026-11-23";
/// 2027-01-01 00:00 UTC (Google: „through December 31, 2026“ → lieber früher teurer).
pub const JAN_2027: f64 = 1798761600.0;
const G_VOICES: &[&str] = &[
    "Zephyr", "Puck", "Charon", "Kore", "Fenrir", "Leda", "Orus", "Aoede", "Callirrhoe", "Autonoe", "Enceladus", "Iapetus", "Umbriel", "Algieba",
    "Despina", "Erinome", "Algenib", "Rasalgethi", "Laomedeia", "Achernar", "Alnilam", "Schedar", "Gacrux", "Pulcherrima", "Achird",
    "Zubenelgenubi", "Vindemiatrix", "Sadachbia", "Sadaltager", "Sulafat",
];
const G_AR: &[&str] = &["1:1", "2:3", "3:2", "3:4", "4:3", "4:5", "5:4", "9:16", "16:9", "21:9"];
/// Gleiches Modell → Alias statt neuem Eintrag.
pub static G_ALIAS_OF: &[(&str, &str)] = &[("nano-banana-pro-preview", "gemini-3-pro-image-preview")];

fn alias_of(mid: &str) -> Option<&'static str> {
    G_ALIAS_OF.iter().find(|(k, _)| *k == mid).map(|(_, v)| *v)
}

fn gtts(t_in: f64, a_out: f64, nxt: Option<(f64, f64)>) -> Value {
    let mut d = json!({"kind": "speech", "tok": {"text_in": t_in, "audio_out": a_out}, "per_second": 25.0 * a_out / 1e6 * 1.25,
                       "params": {"voice": G_VOICES, "response_format": ["wav", "pcm"]}});
    if let (Some((a, b)), Some(o)) = (nxt, d.as_object_mut()) {
        o.insert("change_at".into(), json!(JAN_2027));
        o.insert("tok_next".into(), json!({"text_in": a, "audio_out": b}));
    }
    d
}

fn gimg(t_in: f64, t_out: f64, i_out: f64, res: &[&str], refs: i64) -> Value {
    let items = json!([{"billable": "output_image", "unit": "mtok", "price": i_out}, {"billable": "input_image", "unit": "mtok", "price": t_in},
                       {"billable": "input_text", "unit": "mtok", "price": t_in}]);
    let mut p = json!({"aspect_ratio": {"type": "enum", "values": G_AR}, "input_references": {"type": "range", "min": 0, "max": refs}});
    if res.len() > 1 {
        p["resolution"] = json!({"type": "enum", "values": res});
    }
    json!({"kind": "image", "items": items, "tok": {"text_in": t_in, "text_out": t_out, "img_out": i_out}, "params": p})
}

const R3: &[&str] = &["1K", "2K", "4K"];
const R4: &[&str] = &["512", "1K", "2K", "4K"];
const R1: &[&str] = &["1K"];
const R8: &[&str] = &["1K", "2K", "4K", "8K"];

pub static GOOGLE_MEDIA: LazyLock<Vec<(&'static str, Value)>> = LazyLock::new(|| {
    vec![
        ("gemini-2.5-flash-preview-tts", gtts(0.50, 10.0, None)),
        ("gemini-2.5-pro-preview-tts", gtts(1.00, 20.0, None)),
        ("gemini-3.1-flash-tts-preview", gtts(1.00, 20.0, None)),
        ("gemini-3.8-flash-tts", gtts(0.50, 9.0, Some((1.00, 18.0)))),
        ("gemini-3.8-flash-lite-tts", gtts(0.50, 6.0, Some((1.00, 12.0)))),
        ("gemini-3-pro-image", gimg(2.0, 12.0, 120.0, R3, 14)),
        ("gemini-3-pro-image-preview", gimg(2.0, 12.0, 120.0, R3, 14)),
        ("nano-banana-pro-preview", gimg(2.0, 12.0, 120.0, R3, 14)),
        ("gemini-3.1-flash-image", gimg(0.50, 3.0, 60.0, R4, 14)),
        ("gemini-3.1-flash-image-preview", gimg(0.50, 3.0, 60.0, R4, 14)),
        ("gemini-3.1-flash-lite-image", gimg(0.25, 1.5, 30.0, R1, 3)),
        ("gemini-nano-banana-2.1", gimg(1.50, 7.5, 30.0, R3, 14)),
        // ai.google.dev/gemini-api/docs/models/gemini-nano-banana-3 (geprüft 2026-12-08): 1,50 $ Eingabe, 7,50 $ Text/Thinking, 30 $ Bild pro 1M
        ("gemini-nano-banana-3", gimg(1.50, 7.5, 30.0, R8, 14)),
        ("gemini-2.5-flash-image", gimg(0.30, 2.5, 30.0, R1, 3)),
    ]
});

/// Text-Modelle nur bei Google direkt. „-latest“: Ziel nicht dokumentiert → teuerstes aktuelles Modell der Familie.
pub struct GText {
    pub id: &'static str,
    pub like: &'static str,
    pub name: &'static str,
    pub price_in: f64,
    pub price_out: f64,
    pub cr: f64,
    pub next: Option<(f64, f64, f64, f64)>,
    pub long: Option<(i64, f64, f64, f64)>,
    pub ctx: Option<i64>,
    pub max_out: Option<i64>,
    pub desc: Option<&'static str>,
}

pub static GOOGLE_TEXT: &[GText] = &[
    GText { id: "gemini-flash-latest", like: "gemini-3.8-flash", name: "Google: Gemini Flash (latest)", price_in: 0.75, price_out: 3.75, cr: 0.075,
        next: Some((JAN_2027, 1.50, 7.50, 0.15)), long: None, ctx: None, max_out: None, desc: None },
    GText { id: "gemini-flash-lite-latest", like: "gemini-3.5-flash-lite", name: "Google: Gemini Flash-Lite (latest)", price_in: 0.30, price_out: 2.50,
        cr: 0.03, next: None, long: None, ctx: None, max_out: None, desc: None },
    GText { id: "gemini-pro-latest", like: "gemini-3.1-pro-preview", name: "Google: Gemini Pro (latest)", price_in: 2.0, price_out: 12.0, cr: 0.20,
        next: None, long: Some((200_000, 4.0, 18.0, 0.40)), ctx: None, max_out: None, desc: None },
    GText { id: "gemini-robotics-er-2-preview", like: "gemini-3.8-flash", name: "Google: Gemini Robotics-ER 2 (Preview)", price_in: 1.0, price_out: 5.0,
        cr: 0.10, next: Some((JAN_2027, 2.0, 10.0, 0.20)), long: None, ctx: Some(131072), max_out: Some(65536),
        desc: Some("Vision-Language-Modell für Robotik: räumliches Verständnis, Planung und Orchestrierung von Robotern.") },
];

/// Native Basis-Adresse: `…/openai` am Ende entfernen.
pub fn gnative(route: &Row) -> String {
    let b = route.str("base_url").trim_end_matches('/');
    b.strip_suffix("/openai").unwrap_or(b).to_string()
}

/// Preise zum Zeitpunkt `now` (`None` = jetzt): ab `change_at` gilt `tok_next`.
pub fn gtok(mp: &Map<String, Value>, at: Option<f64>) -> Map<String, Value> {
    let now_v = at.filter(|x| *x != 0.0).unwrap_or_else(now);
    if mp.get("change_at").is_some_and(truthy) && mp.get("tok_next").is_some_and(truthy) && now_v >= numv(&mp["change_at"]) {
        return mp["tok_next"].as_object().cloned().unwrap_or_default();
    }
    mp.get("tok").filter(|v| truthy(v)).and_then(Value::as_object).cloned().unwrap_or_default()
}

async fn google_ids(client: &reqwest::Client, p: &Row) -> Option<HashSet<String>> {
    let key = crate::security::decrypt(p.opt_str("api_key_enc"));
    let base = gnative(p);
    let (mut ids, mut tok): (HashSet<String>, Option<String>) = (HashSet::new(), None);
    for _ in 0..10 {
        let mut url = format!("{base}/models?pageSize=1000");
        if let Some(t) = &tok {
            url.push_str(&format!("&pageToken={}", percent_encoding::utf8_percent_encode(t, percent_encoding::NON_ALPHANUMERIC)));
        }
        let r = client.get(url).header("x-goog-api-key", key.as_str()).timeout(Duration::from_secs(30)).send().await;
        let j: Option<Value> = match r {
            Ok(r) if r.status().as_u16() == 200 => crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice(&b).ok()),
            _ => None,
        };
        let j = j.filter(Value::is_object)?;
        for m in j.get("models").filter(|v| truthy(v)).and_then(Value::as_array).into_iter().flatten() {
            let n = if truthy(bget(m, "name")) { py_str(&m["name"]) } else { String::new() };
            ids.insert(n.rsplit('/').next().unwrap_or("").to_string());
        }
        tok = j.get("nextPageToken").filter(|v| truthy(v)).map(py_str);
        if tok.is_none() {
            return Some(ids);
        }
    }
    Some(ids)
}

fn nv(x: Option<f64>) -> Value {
    x.map(Value::from).unwrap_or(Value::Null)
}

fn sync_text(p: &Row, ids: &HashSet<String>, res: &mut Map<String, Value>) {
    use crate::openrouter::util::sqlv;
    for t in GOOGLE_TEXT {
        let slug = format!("google/{}", t.id);
        let pid = p.i64("id");
        let r = db::q1("SELECT r.id, r.enabled FROM routes r JOIN models m ON m.id=r.model_id WHERE m.slug=? AND r.provider_id=?", &[&slug, &pid]);
        if !ids.contains(t.id) {
            if let Some(r) = r.filter(|r| r.bool("enabled")) {
                switch_off(r.i64("id"));
                bump(res, "off", 1);
            }
            continue;
        }
        let like_slug = format!("google/{}", t.like);
        let tm = db::q1("SELECT * FROM models WHERE slug=?", &[&like_slug]);
        let tr = db::q1("SELECT * FROM routes WHERE provider_id=? AND upstream_model=?", &[&pid, &t.like]);
        let mdb = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
            None => {
                let desc = t.desc.map(str::to_string).unwrap_or_else(|| {
                    format!("Alias von Google: zeigt immer auf die neueste Version. Abgerechnet wie das teuerste aktuelle Modell der Familie ({}).", t.like)
                });
                let im = tm.as_ref().map(|m| m.str("input_modalities").to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "text,image".into());
                let sp = tm.as_ref().and_then(|m| m.get("supported_params").cloned()).unwrap_or(Value::Null);
                let ri = tm.as_ref().and_then(|m| m.get("reasoning_info").cloned()).unwrap_or(Value::Null);
                let (spb, rib) = (sqlv(&sp), sqlv(&ri));
                let id = db::ex(
                    "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities, supported_params, reasoning_info) VALUES(?,?,?,?,1,?,?,?,?,?)",
                    &[&slug, &t.name, &"google", &desc, &now(), &"text", &im, spb.as_ref(), rib.as_ref()],
                );
                bump(res, "new_models", 1);
                id
            }
            Some(m) => m.i64("id"),
        };
        let none4 = (None, None, None, None);
        let nx = t.next.map(|(a, b, c, d)| (Some(a), Some(b), Some(c), Some(d))).unwrap_or(none4);
        let lg = t.long.map(|(a, b, c, d)| (Some(a as f64), Some(b), Some(c), Some(d))).unwrap_or(none4);
        let cw = tr.as_ref().map(|r| r.f64("price_cache_write")).filter(|x| *x != 0.0).unwrap_or(0.0);
        let ctx = t.ctx.map(Value::from).unwrap_or_else(|| tr.as_ref().map(|r| r.get("context_length").cloned().unwrap_or(Value::Null)).unwrap_or(Value::from(1048576)));
        let mo = t.max_out.map(Value::from).unwrap_or_else(|| tr.as_ref().map(|r| r.get("max_output").cloned().unwrap_or(Value::Null)).unwrap_or(Value::from(65536)));
        let vals: Vec<(&str, Value)> = vec![
            ("price_in", t.price_in.into()), ("price_out", t.price_out.into()), ("price_cache_read", t.cr.into()), ("price_cache_write", cw.into()),
            ("context_length", ctx), ("max_output", mo), ("price_change_at", nv(nx.0)), ("price_in_next", nv(nx.1)), ("price_out_next", nv(nx.2)),
            ("price_cache_read_next", nv(nx.3)), ("long_threshold", nv(lg.0)), ("price_in_long", nv(lg.1)), ("price_out_long", nv(lg.2)),
            ("price_cache_read_long", nv(lg.3)),
        ];
        let boxed: Vec<_> = vals.iter().map(|(_, v)| sqlv(v)).collect();
        let cols: Vec<&str> = vals.iter().map(|(k, _)| *k).collect();
        if let Some(r) = r {
            let rid = r.i64("id");
            let sql = format!("UPDATE routes SET {}, enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL WHERE id=?", cols.iter().map(|c| format!("{c}=?")).collect::<Vec<_>>().join(", "));
            let mut args: Vec<&dyn rusqlite::ToSql> = boxed.iter().map(|b| b.as_ref()).collect();
            args.push(&rid);
            db::ex(&sql, &args);
        } else {
            let sql = format!("INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, {}) VALUES(?,?,?,0,1,{})", cols.join(", "), vec!["?"; cols.len()].join(","));
            let (um, mut args): (&str, Vec<&dyn rusqlite::ToSql>) = (t.id, vec![&mdb, &pid]);
            args.push(&um);
            args.extend(boxed.iter().map(|b| b.as_ref()));
            db::ex(&sql, &args);
        }
        bump(res, "routes", 1);
    }
}

/// Google-Medienrouten + Text-Aliase abgleichen.
pub async fn sync_google(client: &reqwest::Client, provider_id: Option<i64>) -> Map<String, Value> {
    let mut res = res0();
    for p in providers_like("base_url LIKE '%generativelanguage.googleapis.com%'", provider_id) {
        let Some(ids) = google_ids(client, &p).await.filter(|s| !s.is_empty()) else { continue };
        sync_text(&p, &ids, &mut res);
        let pid = p.i64("id");
        let old = old_routes(pid, "google");
        let mut seen = HashSet::new();
        for (mid, base) in GOOGLE_MEDIA.iter() {
            if !ids.contains(*mid) {
                continue;
            }
            let mut mp = base.as_object().cloned().unwrap_or_default();
            mp.insert("api".into(), Value::from("google"));
            mp.insert("checked".into(), Value::from(GOOGLE_CHECKED));
            let kind = mp.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
            let js = dumps_sorted(&Value::Object(mp));
            if let Some(o) = old.get(*mid) {
                update_media(o.i64("id"), &js);
                seen.insert(o.i64("id"));
                bump(&mut res, "routes", 1);
                continue;
            }
            let tgt_name = alias_of(mid).unwrap_or(mid);
            let target = format!("google/{tgt_name}");
            let m = db::q1("SELECT id, output_modalities, aliases FROM models WHERE slug=?", &[&target]);
            if let Some(m) = &m {
                let om = m.str("output_modalities");
                if !om.is_empty() && om != kind {
                    continue;
                }
            }
            let mdb = match &m {
                None => {
                    let im = if kind == "image" { "text,image" } else { "text" };
                    bump(&mut res, "new_models", 1);
                    db::ex(
                        "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities) VALUES(?,?,?,?,1,?,?,?)",
                        &[&target, &format!("Google: {tgt_name}"), &"google", &"", &now(), &kind, &im],
                    )
                }
                Some(m) => m.i64("id"),
            };
            if alias_of(mid).is_some() {
                // Alias-Name zusätzlich auflösbar machen
                let cur = m.as_ref().map(|m| m.str("aliases").to_string()).unwrap_or_default();
                let al: Vec<String> = cur.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
                let add: Vec<String> = [mid.to_string(), format!("google/{mid}")].into_iter().filter(|a| !al.contains(a)).collect();
                if !add.is_empty() {
                    let all: Vec<String> = al.into_iter().chain(add).collect();
                    db::ex("UPDATE models SET aliases=? WHERE id=?", &[&all.join(", "), &mdb]);
                }
            }
            seen.insert(insert_media(mdb, pid, mid, &js));
            bump(&mut res, "routes", 1);
        }
        off_unseen(&old, &seen, &mut res);
    }
    res
}

fn vstr(v: &Value) -> String {
    py_str(v)
}

pub fn g_build(route: &Row, kind: &str, body: &Value) -> R<Req> {
    let mp = mp_of(route);
    let url = format!("{}/models/{}:generateContent", gnative(route), route.str("upstream_model"));
    match kind {
        "speech" => {
            let mut text = bget(body, "input").as_str().unwrap_or("").to_string();
            if text.is_empty() {
                return Err("Feld 'input' (Text) fehlt".into());
            }
            let v = if truthy(bget(body, "voice")) { vstr(&body["voice"]) } else { "Kore".to_string() };
            if !G_VOICES.contains(&v.as_str()) {
                return Err(format!("'voice' muss einer von {} sein", G_VOICES.join(", ")));
            }
            if truthy(bget(body, "instructions")) {
                text = format!("{}: {text}", vstr(&body["instructions"]));
            }
            Ok(Req::json(url, json!({"contents": [{"parts": [{"text": text}]}], "generationConfig": {"responseModalities": ["AUDIO"],
                "speechConfig": {"voiceConfig": {"prebuiltVoiceConfig": {"voiceName": v}}}}})))
        }
        "image" => {
            if int_or(bget(body, "n"), 1)? > 1 {
                return Err("Gemini erzeugt 1 Bild pro Request (n=1)".into());
            }
            let mut parts: Vec<Value> = if truthy(bget(body, "prompt")) { vec![json!({"text": vstr(&body["prompt"])})] } else { vec![] };
            let refs = urls_of(body, "input_references");
            let mxv = mp.get("params").and_then(|p| p.get("input_references")).and_then(|r| r.get("max"));
            let mx = mxv.filter(|v| truthy(v)).map(super::py::to_int).transpose()?.unwrap_or(3);
            if refs.len() as i64 > mx {
                return Err(format!("Höchstens {mx} Referenzbilder"));
            }
            for u in &refs {
                let Some((raw, mime)) = data_url_bytes(u) else { return Err("Referenzbilder bei Gemini bitte als data:-URL (Base64)".into()) };
                parts.push(json!({"inlineData": {"mimeType": mime, "data": b64_enc(&raw)}}));
            }
            if parts.is_empty() {
                return Err("Feld 'prompt' fehlt".into());
            }
            let mut ic = Map::new();
            let ar = bget(body, "aspect_ratio");
            if truthy(ar) {
                if !ar.as_str().is_some_and(|s| G_AR.contains(&s)) {
                    return Err(format!("'aspect_ratio' muss einer von {} sein", G_AR.join(", ")));
                }
                ic.insert("aspectRatio".into(), ar.clone());
            }
            let res = s_or_empty(bget(body, "resolution")).to_uppercase().replace("0.5K", "512");
            if !res.is_empty() {
                let allowed: Vec<Value> = mp.get("params").and_then(|p| p.get("resolution")).and_then(|r| r.get("values")).filter(|v| truthy(v)).and_then(Value::as_array).cloned().unwrap_or_else(|| vec![json!("1K")]);
                if !allowed.iter().any(|x| py_str(x).to_uppercase() == res) {
                    return Err(format!("'resolution' muss einer von {} sein", join_vals(&allowed, ", ")));
                }
                ic.insert("imageSize".into(), Value::from(res));
            }
            let mut gc = json!({"responseModalities": ["TEXT", "IMAGE"]});
            if !ic.is_empty() {
                gc["imageConfig"] = Value::Object(ic);
            }
            Ok(Req::json(url, json!({"contents": [{"parts": parts}], "generationConfig": gc})))
        }
        _ => Err("Diese Art gibt es bei Google direkt (noch) nicht".into()),
    }
}

/// Exakte Kosten aus `usageMetadata` ($); None = nicht bestimmbar.
pub fn g_usage_cost(route: &Row, kind: &str, d: &Value) -> Option<f64> {
    g_usage_cost_at(route, kind, d, None)
}

/// Wie `g_usage_cost`, aber zum Zeitpunkt `at` (Stichtag-Preise; None = jetzt).
pub fn g_usage_cost_at(route: &Row, kind: &str, d: &Value, at: Option<f64>) -> Option<f64> {
    let u = d.get("usageMetadata").filter(|u| u.is_object())?;
    let tok = gtok(&mp_of(route), at);
    let t = |k: &str| tok.get(k).and_then(Value::as_f64);
    let pin = int_or(bget(u, "promptTokenCount"), 0).ok()?;
    let cand = int_or(bget(u, "candidatesTokenCount"), 0).ok()?;
    let th = int_or(bget(u, "thoughtsTokenCount"), 0).ok()?;
    if kind == "speech" {
        return Some(((pin as f64) * t("text_in")? + ((cand + th) as f64) * t("audio_out")?) / 1e6);
    }
    let det = bget(u, "candidatesTokensDetails");
    let mut img: i64 = 0;
    if truthy(det) {
        for x in det.as_array()? {
            if py_str(bget(x, "modality")).to_uppercase() == "IMAGE" {
                img += int_or(bget(x, "tokenCount"), 0).ok()?;
            }
        }
    } else {
        img = cand; // ohne Aufschlüsselung: alles zum (teureren) Bild-Preis
    }
    Some(((pin as f64) * t("text_in")? + (img as f64) * t("img_out")? + ((cand - img + th) as f64) * t("text_out")?) / 1e6)
}

/// Inline-Daten der Antwort: [{mime, data}].
pub fn g_parts(d: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for c in d.get("candidates").filter(|v| truthy(v)).and_then(Value::as_array).into_iter().flatten() {
        let parts = c.get("content").filter(|v| truthy(v)).and_then(|c| c.get("parts")).filter(|v| truthy(v));
        for p in parts.and_then(Value::as_array).into_iter().flatten() {
            let idt = [p.get("inlineData"), p.get("inline_data")].into_iter().flatten().find(|v| truthy(v));
            if let Some(i) = idt.filter(|i| i.is_object() && truthy(bget(i, "data"))) {
                let mime = [i.get("mimeType"), i.get("mime_type")].into_iter().flatten().find(|v| truthy(v)).cloned().unwrap_or(json!(""));
                out.push(json!({"mime": mime, "data": i["data"]}));
            }
        }
    }
    out
}

/// PCM (16 Bit, mono) → WAV.
pub fn pcm_to_wav(pcm: &[u8], rate: u32) -> Vec<u8> {
    let mut o = Vec::with_capacity(pcm.len() + 44);
    o.extend_from_slice(b"RIFF");
    o.extend_from_slice(&(36 + pcm.len() as u32).to_le_bytes());
    o.extend_from_slice(b"WAVEfmt ");
    o.extend_from_slice(&16u32.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&rate.to_le_bytes());
    o.extend_from_slice(&(rate.wrapping_mul(2)).to_le_bytes());
    o.extend_from_slice(&2u16.to_le_bytes());
    o.extend_from_slice(&16u16.to_le_bytes());
    o.extend_from_slice(b"data");
    o.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    o.extend_from_slice(pcm);
    o
}

pub fn g_estimate(mp: &Map<String, Value>, kind: &str, body: &Value, chars: i64) -> f64 {
    g_estimate_at(mp, kind, body, chars, None)
}

/// Wie `g_estimate`, aber zum Zeitpunkt `at` (None = jetzt).
pub fn g_estimate_at(mp: &Map<String, Value>, kind: &str, body: &Value, chars: i64, at: Option<f64>) -> f64 {
    let tok = gtok(mp, at);
    let t = |k: &str| tok.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    match kind {
        "speech" => {
            let c = max1(chars as f64);
            let secs = c / 14.0;
            (c / 3.0 * t("text_in") + secs * 25.0 * 1.5 * t("audio_out")) / 1e6
        }
        "image" => {
            let res = if truthy(bget(body, "resolution")) { py_str(&body["resolution"]).to_uppercase() } else { "1K".into() };
            // 8K nur bei Modellen, die 8K anbieten (Nano Banana 3: 11.340 Bild-Tokens); sonst wie bisher
            let has8k = mp.get("params").and_then(|p| p.get("resolution")).and_then(|r| r.get("values")).and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("8K")));
            let it = match res.as_str() { "512" | "0.5K" => 800.0, "1K" => 1300.0, "2K" => 1700.0, "8K" if has8k => 11400.0, _ => 3800.0 };
            let refs = bget(body, "input_references").as_array().map(|a| a.len()).unwrap_or(0) as f64;
            (it * t("img_out") + (refs * 1300.0 + 300.0) * t("text_in") + 1500.0 * t("text_out")) / 1e6
        }
        _ => 0.0,
    }
}
