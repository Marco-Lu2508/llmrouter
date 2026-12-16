//! Medien-Sync über OpenRouter (Python `media.sync`, `kind_of`, `unit_price`, `*_pricing`): Bild, Video, Sprachausgabe,
//! Transkription, Rerank, Embeddings. Pro Anbieter-Endpoint eine Route `<or-id>@<tag>` beim Kind-Provider, Preise in
//! `routes.media_pricing` (JSON, $ inkl. OpenRouter-Gebühr, aufgerundet).

use std::collections::{BTreeSet, HashMap};

use futures::stream::{self, StreamExt};
use rusqlite::ToSql;
use serde_json::{json, Map, Value};

use crate::db::{self, Row, RowExt};
use crate::openrouter::dec::Dec;
use crate::openrouter::util::{first_nonempty, now, sqlv};
use crate::openrouter::{self as or, base, child, dec_of, direct_slugs_for, get_json, model, split_up, CONCURRENCY, LABELS};
use crate::pyjson;

pub const KINDS: [&str; 6] = ["image", "video", "speech", "transcription", "rerank", "embeddings"];

/// Medien-API-Pfad je Art (Python `API`).
pub fn api_path(kind: &str) -> &'static str {
    match kind {
        "image" => "/api/v1/images",
        "video" => "/api/v1/videos",
        "speech" => "/api/v1/audio/speech",
        "transcription" => "/api/v1/audio/transcriptions",
        "rerank" => "/api/v1/rerank",
        _ => "/api/v1/embeddings",
    }
}

/// Medien-Art eines OpenRouter-Modells (None = reines Textmodell → normaler Sync bzw. nicht unterstützt).
pub fn kind_of(m: &Value) -> Option<&'static str> {
    let mid = m.get("id").and_then(Value::as_str).unwrap_or("");
    if mid.is_empty() || !mid.contains('/') || mid.contains(':') || mid.contains('@') || mid.starts_with("openrouter/") || mid.starts_with('~') {
        return None;
    }
    let out: Option<Vec<&str>> = m.get("architecture").and_then(|a| a.get("output_modalities")).and_then(Value::as_array).filter(|a| !a.is_empty()).map(|a| a.iter().filter_map(Value::as_str).collect());
    if out.is_none_or(|o| o == ["text"]) {
        return None;
    }
    let eps: BTreeSet<&str> = m.get("endpoints").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    // Video vor Bild (Omni-Modelle)
    ["video", "image", "speech", "transcription", "rerank", "embeddings"].into_iter().find(|k| eps.contains(api_path(k)))
}

/// `$` pro Einheit (× 10^exp, z. B. 6 für Tokens) inkl. Gebühr, auf 8 Stellen AUFgerundet. ≤0/ungültig → None.
pub fn unit_price(v: Option<&Value>, f: Dec, exp: u32) -> Option<f64> {
    unit_price_dec(dec_of(v)?, f, exp)
}

fn unit_price_dec(d: Dec, f: Dec, exp: u32) -> Option<f64> {
    if !d.is_pos() {
        return None;
    }
    Some(d.scale_by_pow10(exp)?.times(f)?.ceil_to_f64(8))
}

fn num(x: Option<f64>) -> Value {
    x.map(Value::from).unwrap_or(Value::Null)
}

fn sku_unit(key: &str) -> &'static str {
    let k = key.to_lowercase();
    if k.contains("token") {
        "mtok" // Preis pro 1 Mio. Tokens
    } else if k.contains("image") || k.contains("reference") {
        "image"
    } else if k.contains("second") || k.contains("duration") {
        "second"
    } else {
        "request"
    }
}

fn or_empty(v: Option<&Value>, empty: Value) -> Value {
    match v {
        Some(x) if crate::openrouter::util::truthy(x) => x.clone(),
        _ => empty,
    }
}

pub fn video_pricing(vm: &Value, f: Dec) -> Option<Value> {
    let mut skus = Map::new();
    for (k, v) in vm.get("pricing_skus").and_then(Value::as_object).into_iter().flatten() {
        let unit = sku_unit(k);
        let exp = if unit == "mtok" { 6 } else { 0 };
        let p = if k.to_lowercase().starts_with("cents_") { dec_of(Some(v)).and_then(|d| d.div_pow10(2)).and_then(|d| unit_price_dec(d, f, exp)) } else { unit_price(Some(v), f, exp) };
        if let Some(p) = p {
            skus.insert(k.clone(), json!({"price": p, "unit": unit}));
        }
    }
    if skus.is_empty() {
        return None;
    }
    let g = |k: &str| vm.get(k).cloned().unwrap_or(Value::Null);
    Some(json!({"kind": "video", "skus": skus, "durations": g("supported_durations"), "resolutions": g("supported_resolutions"),
        "aspect_ratios": g("supported_aspect_ratios"), "sizes": g("supported_sizes"), "frame_images": g("supported_frame_images"),
        "audio": g("generate_audio"), "seed": g("seed"), "passthrough": or_empty(vm.get("allowed_passthrough_parameters"), json!([]))}))
}

pub fn image_pricing(ep: &Value, f: Dec) -> Option<Value> {
    let mut items: Vec<Value> = Vec::new();
    for it in ep.get("pricing").and_then(Value::as_array).into_iter().flatten().filter(|i| i.is_object()) {
        let unit = it.get("unit").and_then(Value::as_str).unwrap_or("");
        let Some(p) = unit_price(it.get("cost_usd"), f, if unit == "token" { 6 } else { 0 }) else { continue };
        let g = |k: &str| it.get(k).cloned().unwrap_or(Value::Null);
        items.push(json!({"billable": g("billable"), "unit": if unit == "token" { "mtok" } else { unit }, "variant": g("variant"), "price": p}));
    }
    if !items.iter().any(|i| i["billable"] == "output_image") {
        return None; // ohne Preis fürs Ergebnisbild nie anbieten
    }
    Some(json!({"kind": "image", "items": items, "params": or_empty(ep.get("supported_parameters"), json!({})),
        "passthrough": or_empty(ep.get("allowed_passthrough_parameters"), json!([])),
        "streaming": ep.get("supports_streaming").is_some_and(crate::openrouter::util::truthy)}))
}

pub fn token_pricing(kind: &str, ep: &Value, f: Dec, extra: Option<Map<String, Value>>) -> Option<Value> {
    let pr = ep.get("pricing").cloned().unwrap_or(Value::Null);
    let (prompt, compl) = (pr.get("prompt"), pr.get("completion"));
    let (mut v, ok) = match kind {
        "speech" => {
            let (pc, ps) = (unit_price(prompt, f, 0), unit_price(compl, f, 0));
            (json!({"kind": kind, "per_char": num(pc), "per_second": num(ps)}), pc.is_some() || ps.is_some())
        }
        "transcription" => {
            let ps = unit_price(prompt, f, 0);
            (json!({"kind": kind, "per_second": num(ps), "per_mtok_out": num(unit_price(compl, f, 6))}), ps.is_some())
        }
        // meist leer → Abrechnung nach usage.cost
        "rerank" => (json!({"kind": kind, "usage_only": true, "per_mtok": num(unit_price(prompt, f, 6))}), true),
        _ => {
            let p = unit_price(prompt, f, 6);
            (json!({"kind": kind, "per_mtok": num(p)}), p.is_some())
        }
    };
    if !ok {
        return None;
    }
    if let (Some(o), Some(x)) = (v.as_object_mut(), extra) {
        o.extend(x);
    }
    Some(v)
}

/// Sprach-Parameter (`voice`, `response_format` …) aus `/audio/speech/models`.
pub fn speech_params(sm: Option<&Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for o in sm.and_then(|s| s.get("output_modalities")).and_then(Value::as_array).into_iter().flatten() {
        if o.get("type").and_then(Value::as_str) != Some("speech") {
            continue;
        }
        for (k, d) in o.get("supported_parameters").and_then(Value::as_object).into_iter().flatten() {
            if let Some(vals) = d.get("values").and_then(Value::as_array).filter(|a| !a.is_empty()) {
                out.insert(k.clone(), Value::from(vals.iter().take(400).cloned().collect::<Vec<_>>()));
            }
        }
    }
    out
}

fn by_id(v: Option<Value>) -> HashMap<String, Value> {
    v.as_ref()
        .and_then(|d| d.get("data"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| Some((x.get("id").and_then(Value::as_str).filter(|s| !s.is_empty())?.to_string(), x.clone())))
        .collect()
}

/// Spalten einer Medien-Route (Python `cols = list(v)`).
const COLS: [&str; 7] = ["price_in", "price_out", "media_pricing", "context_length", "quant", "or_status", "or_uptime"];

fn upsert(model_id: i64, child_id: i64, up: &str, v: &Map<String, Value>) -> i64 {
    let vals: Vec<Box<dyn ToSql>> = COLS.iter().map(|c| sqlv(v.get(*c).unwrap_or(&Value::Null))).collect();
    let refs: Vec<&dyn ToSql> = vals.iter().map(|b| b.as_ref()).collect();
    if let Some(r) = db::q1("SELECT id FROM routes WHERE model_id=? AND provider_id=? AND upstream_model=?", &[&model_id, &child_id, &up]) {
        let rid = r.i64("id");
        let set: Vec<String> = COLS.iter().map(|c| format!("{c}=?")).collect();
        let sql = format!("UPDATE routes SET {}, enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL WHERE id=?", set.join(", "));
        let mut args = refs;
        args.push(&rid);
        db::ex(&sql, &args);
        return rid;
    }
    let marks: Vec<&str> = COLS.iter().map(|_| "?").collect();
    let sql = format!("INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, {}) VALUES(?,?,?,0,1,{})", COLS.join(", "), marks.join(","));
    let mut args: Vec<&dyn ToSql> = vec![&model_id, &child_id, &up];
    args.extend(refs);
    db::ex(&sql, &args)
}

fn bump(res: &mut Map<String, Value>, k: &str) {
    let n = res.get(k).and_then(Value::as_i64).unwrap_or(0);
    res.insert(k.into(), Value::from(n + 1));
}

/// Endpoint-Liste eines Medien-Modells (Bild: `{endpoints}`, sonst `{data:{endpoints}}`).
async fn eps_of(client: &reqwest::Client, m: Value, k: String) -> (Value, String, Option<Vec<Value>>) {
    let id = m.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let url = if k == "image" { format!("{}/images/models/{id}/endpoints", base()) } else { format!("{}/models/{id}/endpoints", base()) };
    let d = get_json(client, &url).await;
    let e = if k == "image" { d.as_ref().and_then(|d| d.get("endpoints")) } else { d.as_ref().and_then(|d| d.get("data")).and_then(|d| d.get("endpoints")) };
    (m, k, e.and_then(Value::as_array).cloned())
}

/// Alle Medien-Modelle eines OpenRouter-Zugangs abgleichen. Routen, die OpenRouter nicht mehr führt, gehen aus.
pub async fn sync(
    client: &reqwest::Client,
    par: &Row,
    f: Dec,
    children: &mut HashMap<String, Row>,
    names: &Map<String, Value>,
    hard: &BTreeSet<String>,
    soft: &BTreeSet<String>,
) -> Map<String, Value> {
    let mut res = Map::new();
    for k in KINDS {
        res.insert(k.into(), Value::from(0));
    }
    for k in ["media_models", "media_new_models", "media_failed"] {
        res.insert(k.into(), Value::from(0));
    }
    let data = get_json(client, &format!("{}/models?output_modalities=all", base())).await;
    let allm: Vec<Value> = data.as_ref().and_then(|d| d.get("data")).and_then(Value::as_array).into_iter().flatten().filter(|m| m.is_object()).cloned().collect();
    if allm.len() < or::min_models() {
        res.insert("media_error".into(), Value::from("Modellliste unvollständig – Medien unverändert"));
        return res;
    }
    let todo: Vec<(Value, String)> = allm.into_iter().filter_map(|m| kind_of(&m).map(|k| (m, k.to_string()))).collect();
    let vmap = by_id(get_json(client, &format!("{}/videos/models", base())).await);
    let smap = by_id(get_json(client, &format!("{}/audio/speech/models", base())).await);
    let results: Vec<_> = stream::iter(todo).map(|(m, k)| eps_of(client, m, k)).buffered(CONCURRENCY).collect().await;
    let (mut seen, mut failed_models): (BTreeSet<i64>, BTreeSet<String>) = (BTreeSet::new(), BTreeSet::new());
    let scope = par.opt_str("or_scope").filter(|s| !s.is_empty()).unwrap_or("all").to_string();
    for (m, k, eps) in &results {
        let k: &str = k.as_str();
        let mid = m.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        let Some(eps) = eps.as_ref().filter(|_| !(k == "video" && !vmap.contains_key(&mid))) else {
            failed_models.insert(mid);
            bump(&mut res, "media_failed");
            continue;
        };
        let mut model_id: Option<i64> = None;
        for e in eps {
            let tag = [e.get("provider_tag"), e.get("tag")].into_iter().flatten().filter_map(Value::as_str).find(|s| !s.is_empty()).unwrap_or("").to_string();
            if tag.is_empty() {
                continue;
            }
            let slug = tag.split('/').next().unwrap_or("").to_string();
            if hard.contains(&slug) {
                continue;
            }
            let mp = match k {
                "image" => image_pricing(e, f),
                "video" => vmap.get(&mid).and_then(|vm| video_pricing(vm, f)),
                "speech" => token_pricing(k, e, f, Some(Map::from_iter([("params".to_string(), Value::Object(speech_params(smap.get(&mid))))]))),
                _ => token_pricing(k, e, f, None),
            };
            let Some(mp) = mp else { continue };
            let emb_soft = k == "embeddings" && soft.contains(&slug);
            if model_id.is_none() {
                let (id, created) = model(m, &scope);
                let Some(id) = id else { break };
                model_id = Some(id);
                if created {
                    bump(&mut res, "media_new_models");
                }
                let cur = db::q1("SELECT output_modalities om FROM models WHERE id=?", &[&id]).and_then(|r| r.opt_str("om").map(str::to_string));
                if !created && cur.as_deref() != Some(k) && db::q1("SELECT 1 FROM routes WHERE model_id=? AND media_pricing IS NULL AND enabled=1", &[&id]).is_some() {
                    model_id = None; // läuft bei uns schon als Chat-/anderes Modell → nie umstempeln
                    break;
                }
                db::ex("UPDATE models SET output_modalities=? WHERE id=? AND output_modalities!=?", &[&k, &id, &k]);
                if emb_soft && direct_slugs_for(Some(id)).contains(&slug) {
                    continue;
                }
            } else if emb_soft && direct_slugs_for(model_id).contains(&slug) {
                continue;
            }
            let Some(mdl) = model_id else { break };
            let label = first_nonempty(&[names.get(&slug).and_then(Value::as_str), LABELS.iter().find(|(a, _)| *a == slug).map(|(_, b)| *b), e.get("provider_name").and_then(Value::as_str), Some(slug.as_str())]);
            let ch = child(par, &slug, &label, children);
            let up = format!("{mid}@{tag}");
            let pin = if k == "embeddings" { mp.get("per_mtok").and_then(Value::as_f64).unwrap_or(0.0) } else { 0.0 };
            let g = |key: &str| e.get(key).cloned().unwrap_or(Value::Null);
            let mut v = Map::new();
            v.insert("price_in".into(), Value::from(pin));
            v.insert("price_out".into(), Value::from(0.0));
            v.insert("media_pricing".into(), Value::from(pyjson::dumps_opts(&mp, true, true)));
            v.insert("context_length".into(), g("context_length"));
            v.insert("quant".into(), Value::Null);
            v.insert("or_status".into(), g("status"));
            v.insert("or_uptime".into(), g("uptime_last_30m"));
            seen.insert(upsert(mdl, ch.i64("id"), &up, &v));
            bump(&mut res, k);
        }
        if model_id.is_some() {
            bump(&mut res, "media_models");
        }
    }
    let t = now();
    for r in db::q(
        "SELECT r.id, r.enabled, r.upstream_model FROM routes r JOIN providers p ON p.id=r.provider_id WHERE p.via_id=? AND r.media_pricing IS NOT NULL",
        &[&par.i64("id")],
    ) {
        if !seen.contains(&r.i64("id")) && r.bool("enabled") && !failed_models.contains(&split_up(r.str("upstream_model")).0) {
            db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&t, &r.i64("id")]);
        }
    }
    res
}
