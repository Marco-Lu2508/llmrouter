//! DeepInfra-Abgleich: Medien-Routen aus `GET /models/list` + `GET /models/<id>` (`in_schema`).
//! Preise mit 0 Cent werden nie angeboten (Grundregel: nie gratis, nie unter Kosten).
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use serde_json::{Map, Value};

use super::py::{bump, dep_ts, numv, py_str, truthy};
use super::schema::{di_pricing, slim_schema};
use super::synccommon::with_headers;
use super::{di_api, di_kind, dumps_sorted, DETAIL_EVERY, DI_TYPES};
use crate::db::{self, Row, RowExt};
use crate::media;
use crate::openrouter::util::now;

/// `"openai/foo-bar"` → `"openai: foo bar"` (Python `_pretty`).
pub fn pretty(mid: &str) -> String {
    match mid.split_once('/') {
        Some((a, b)) => format!("{}: {}", a.replace('-', " ").trim(), b.replace(['-', '_'], " ")),
        None => mid.to_string(),
    }
}

/// Python `_norm`: letzter Pfadteil, nur a-z0-9, klein.
pub fn norm(s: &str) -> String {
    s.to_lowercase().rsplit('/').next().unwrap_or("").chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect()
}

/// Wie `norm`, aber „3.0“ = „3“ und ein angehängtes „-video“/„-image“ zählt nicht (DeepInfra `Wan3.0-Video` =
/// OpenRouter `wan-3.0`, `Qwen-Image-3.0-Pro` = `qwen-image-3-pro`).
pub fn loose(s: &str, kind: &str) -> String {
    static DOT0: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"(\d)\.0(\D|$)").expect("regex"));
    let tail = s.to_lowercase().rsplit('/').next().unwrap_or("").to_string();
    let t = DOT0.replace_all(&tail, "$1$2");
    let mut k: String = t.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect();
    if ["video", "image"].contains(&kind)
        && let Some(cut) = k.strip_suffix(kind)
        && cut.len() > 2
    {
        k = cut.to_string();
    }
    k
}

/// Gleiches Modell (gleiche Art, gleicher normalisierter Name) → bestehendes Modell, sonst neu anlegen.
/// Gibt es den Slug schon als andere Art, nie umstempeln → None (überspringen).
fn model_for(item: &Value, kind: &str, desc: &str) -> Option<i64> {
    let mid = py_str(item.get("model_name").unwrap_or(&Value::Null));
    let (key, lkey) = (norm(&mid), loose(&mid, kind));
    let slug = mid.to_lowercase();
    // zusammengeführte Modelle: alter Slug lebt als Alias weiter
    let alias = db::q1(
        "SELECT id FROM models WHERE output_modalities=? AND ','||REPLACE(COALESCE(aliases,''),' ','')||',' LIKE ?",
        &[&kind, &format!("%,{slug},%")],
    );
    if let Some(a) = alias {
        return Some(a.i64("id"));
    }
    for m in db::q("SELECT id, slug FROM models WHERE output_modalities=?", &[&kind]) {
        if norm(m.str("slug")) == key || loose(m.str("slug"), kind) == lkey {
            return Some(m.i64("id"));
        }
    }
    if let Some(row) = db::q1("SELECT id, output_modalities FROM models WHERE slug=?", &[&slug]) {
        let om = row.str("output_modalities");
        return if (if om.is_empty() { "text" } else { om }) == kind { Some(row.i64("id")) } else { None };
    }
    let ins = match kind {
        "image" | "video" => "text,image",
        "speech" | "rerank" => "text",
        _ => "audio",
    };
    let created = item.get("create_ts").and_then(dep_ts).filter(|x| *x != 0.0).unwrap_or_else(now);
    Some(db::ex(
        "INSERT INTO models(slug, name, author, description, enabled, created_at, output_modalities, input_modalities) VALUES(?,?,?,?,1,?,?,?)",
        &[&slug, &pretty(&mid), &slug.split('/').next().unwrap_or(""), &super::py::head(desc, 4000), &created, &kind, &ins],
    ))
}

/// Detail eines Modells: (Item, Some(Detail)) | (Item, None) bei Fehler; `cached` = Schema aus der letzten Runde.
enum Detail {
    Cached(Value),
    Fresh(Value),
    Failed,
}

/// Detail eines Modells holen (aus dem Cache, wenn frisch genug). Eigene Funktion statt Closure: sonst scheitert
/// die Send-Prüfung bei `tokio::spawn` an der Lifetime-Inferenz.
async fn fetch_detail(
    client: &reqwest::Client,
    headers: &[(String, String)],
    base: &str,
    old: &HashMap<String, Row>,
    t_now: f64,
    it: &Value,
) -> Detail {
    let name = py_str(&it["model_name"]);
    let mp = old.get(&name).and_then(media::pricing);
    if let Some(mp) = &mp
        && mp.get("schema").is_some_and(truthy)
        && t_now - mp.get("di_ts").map(numv).unwrap_or(0.0) < DETAIL_EVERY
    {
        return Detail::Cached(mp["schema"].clone());
    }
    let rb = with_headers(client.get(format!("{base}/models/{name}")), headers).timeout(Duration::from_secs(30));
    match rb.send().await {
        Ok(r) if r.status().as_u16() == 200 => match crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await.and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())) {
            Ok(j) => Detail::Fresh(j),
            Err(_) => Detail::Failed,
        },
        _ => Detail::Failed,
    }
}

/// Medien-Routen eines DeepInfra-Providers abgleichen (wird stündlich von provider_sync aufgerufen).
pub async fn sync_deepinfra(client: &reqwest::Client, p: &Row, items: &[Value], headers: &[(String, String)]) -> Map<String, Value> {
    let mut res = Map::new();
    for (_, v) in DI_TYPES {
        res.insert((*v).into(), Value::from(0));
    }
    for k in ["new_models", "off", "skipped", "detail_failed"] {
        res.insert(k.into(), Value::from(0));
    }
    let media_items: Vec<&Value> = items
        .iter()
        .filter(|i| i.is_object() && i.get("type").and_then(Value::as_str).and_then(di_kind).is_some() && i.get("model_name").is_some_and(truthy))
        .collect();
    let pid = p.i64("id");
    let old: HashMap<String, Row> = db::q(
        "SELECT r.id, r.upstream_model, r.media_pricing, r.enabled, r.model_id FROM routes r WHERE r.provider_id=? AND r.media_pricing LIKE '%\"api\": \"deepinfra\"%'",
        &[&pid],
    )
    .into_iter()
    .map(|r| (r.str("upstream_model").to_string(), r))
    .collect();
    let t_now = now();
    let base = di_api();
    // Index statt Referenz im Stream-Item: vermeidet den rustc-Fehler „FnOnce is not general enough“ unter tokio::spawn
    let n_items = media_items.len();
    let fetched: Vec<Detail> = stream::iter(0..n_items)
        .map(|i| fetch_detail(client, headers, &base, &old, t_now, media_items[i]))
        .buffered(6)
        .collect()
        .await;
    let details: Vec<(&Value, Detail)> = media_items.iter().copied().zip(fetched).collect();
    let mut seen: HashSet<i64> = HashSet::new();
    for (it, d) in details {
        let kind = it.get("type").and_then(Value::as_str).and_then(di_kind).unwrap_or("");
        let name = py_str(&it["model_name"]);
        let dts = it.get("deprecated").and_then(dep_ts);
        if dts.is_some_and(|x| x != 0.0 && x <= t_now) {
            continue;
        }
        let prev = old.get(&name);
        let (schema, det_desc, cached) = match &d {
            Detail::Failed => {
                bump(&mut res, "detail_failed", 1);
                if let Some(pv) = prev {
                    seen.insert(pv.i64("id")); // Detail gerade nicht abrufbar → Route bleibt wie sie ist
                }
                continue;
            }
            Detail::Cached(s) => (s.clone(), Value::Null, true),
            Detail::Fresh(j) => (slim_schema(j.get("in_schema").unwrap_or(&Value::Null)), j.get("description").cloned().unwrap_or(Value::Null), false),
        };
        let Some(mut mp) = di_pricing(it, &schema) else {
            bump(&mut res, "skipped", 1); // 0 Cent / unbekannter Preistyp → nie neu anbieten
            if let Some(pv) = prev {
                seen.insert(pv.i64("id")); // gibt es noch, nur ohne lesbaren Preis → bisheriger Preis gilt weiter
            }
            continue;
        };
        let di_ts = if cached { prev.and_then(media::pricing).map(|m| m.get("di_ts").map(numv).filter(|x| *x != 0.0).unwrap_or(t_now)).unwrap_or(t_now) } else { t_now };
        if let Some(o) = mp.as_object_mut() {
            o.insert("di_ts".into(), Value::from(di_ts));
        }
        let pick = |v: &Value| if truthy(v) { py_str(v) } else { String::new() };
        let mut desc = pick(&det_desc);
        if desc.is_empty() {
            desc = pick(it.get("description").unwrap_or(&Value::Null));
        }
        let mut mid = prev.and_then(|pv| pv.opt_i64("model_id")).filter(|x| *x != 0);
        if mid.is_none() {
            let before = db::q1("SELECT COUNT(*) n FROM models", &[]).map(|r| r.i64("n")).unwrap_or(0);
            mid = model_for(it, kind, &desc);
            let Some(_) = mid else {
                bump(&mut res, "skipped", 1);
                continue;
            };
            let after = db::q1("SELECT COUNT(*) n FROM models", &[]).map(|r| r.i64("n")).unwrap_or(0);
            bump(&mut res, "new_models", i64::from(after > before));
        }
        let js = dumps_sorted(&mp);
        let dts_v: Option<f64> = dts;
        if let Some(pv) = prev {
            db::ex(
                "UPDATE routes SET media_pricing=?, enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL, deprecated_at=? WHERE id=?",
                &[&js, &dts_v, &pv.i64("id")],
            );
            seen.insert(pv.i64("id"));
        } else {
            let id = db::ex(
                "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, price_in, price_out, media_pricing) VALUES(?,?,?,0,1,0,0,?)",
                &[&mid, &pid, &name, &js],
            );
            seen.insert(id);
        }
        bump(&mut res, kind, 1);
    }
    // Fehlt plötzlich mehr als die Hälfte, ist die Liste kaputt und nicht das Angebot weg.
    let gone = old.values().filter(|r| r.bool("enabled") && !seen.contains(&r.i64("id"))).count();
    if gone > 3 && gone * 2 > old.values().filter(|r| r.bool("enabled")).count() {
        tracing::warn!("DeepInfra-Medien: {gone} Routen fehlen in der Liste – nichts abgeschaltet");
        return res;
    }
    for r in old.values() {
        if !seen.contains(&r.i64("id")) && r.bool("enabled") {
            db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&t_now, &r.i64("id")]);
            bump(&mut res, "off", 1);
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::loose;

    #[test]
    fn loose_matches_same_model_different_spelling() {
        assert_eq!(loose("Qwen/Qwen-Image-3.0-Pro", "image"), loose("qwen/qwen-image-3-pro", "image"));
        assert_eq!(loose("Wan-AI/Wan3.0-Video", "video"), loose("alibaba/wan-3.0", "video"));
        assert_eq!(loose("black-forest-labs/FLUX-1.0-dev", "image"), loose("black-forest-labs/flux-1-dev", "image"));
        // verschiedene Modelle bleiben verschieden
        assert_ne!(loose("Wan-AI/Wan2.6-T2V", "video"), loose("Wan-AI/Wan2.6-I2V", "video"));
        assert_ne!(loose("x/model-3.05", "image"), loose("x/model-3.5", "image"));
        assert_ne!(loose("x/model-30", "image"), loose("x/model-3", "image"));
        assert_eq!(loose("x/video", "video"), "video");
    }
}
