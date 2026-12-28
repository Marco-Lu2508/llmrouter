//! Gemeinsame Helfer der Provider-Abgleiche (Modell-Liste holen, Routen ausschalten, Zähler).
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use serde_json::{Map, Value};

use super::py::py_str;
use crate::db::{self, Row, RowExt};
use crate::openrouter::util::now;

/// Ergebnis-Zähler `{"routes": 0, "new_models": 0, "off": 0}`.
pub fn res0() -> Map<String, Value> {
    let mut m = Map::new();
    for k in ["routes", "new_models", "off"] {
        m.insert(k.into(), Value::from(0));
    }
    m
}

pub fn with_headers(mut rb: reqwest::RequestBuilder, h: &[(String, String)]) -> reqwest::RequestBuilder {
    for (k, v) in h {
        rb = rb.header(k.as_str(), v.as_str());
    }
    rb
}

/// `GET <base_url>/models` (OpenAI-Format) → Menge der Modell-IDs; None bei Fehler / Status ≠ 200.
pub async fn openai_style_ids(client: &reqwest::Client, p: &Row, headers: &[(String, String)]) -> Option<HashSet<String>> {
    let url = format!("{}/models", p.str("base_url").trim_end_matches('/'));
    let r = with_headers(client.get(url), headers).timeout(Duration::from_secs(30)).send().await.ok()?;
    if r.status().as_u16() != 200 {
        return None;
    }
    let j: Value = crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice(&b).ok())?;
    let data = j.as_object()?.get("data").filter(|v| super::py::truthy(v));
    let arr = data.and_then(Value::as_array).cloned().unwrap_or_default();
    Some(arr.iter().filter(|i| i.is_object()).map(|i| py_str(i.get("id").unwrap_or(&Value::Null))).collect())
}

/// Aktivierte Direkt-Provider (`via_id IS NULL`), die zur Adresse passen oder `provider_id` sind.
pub fn providers_like(like: &str, provider_id: Option<i64>) -> Vec<Row> {
    let pid = provider_id.filter(|x| *x != 0).unwrap_or(-1);
    let sql = format!("SELECT * FROM providers WHERE enabled=1 AND via_id IS NULL AND ({like} OR id=?)");
    db::q(&sql, &[&pid])
}

/// Route ausschalten (`enabled=0, sync_off=now`).
pub fn switch_off(id: i64) {
    db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&now(), &id]);
}

/// Bisherige Medien-Routen eines Providers mit `"api": "<api>"` → upstream_model → Zeile.
pub fn old_routes(provider_id: i64, api: &str) -> BTreeMap<String, Row> {
    let pat = format!("%\"api\": \"{api}\"%");
    db::q("SELECT id, upstream_model, enabled FROM routes WHERE provider_id=? AND media_pricing LIKE ?", &[&provider_id, &pat])
        .into_iter()
        .map(|r| (r.str("upstream_model").to_string(), r))
        .collect()
}

/// Nicht gesehene, noch aktive Routen ausschalten (res.off zählen).
pub fn off_unseen(old: &BTreeMap<String, Row>, seen: &HashSet<i64>, res: &mut Map<String, Value>) {
    for x in old.values() {
        if !seen.contains(&x.i64("id")) && x.bool("enabled") {
            switch_off(x.i64("id"));
            super::py::bump(res, "off", 1);
        }
    }
}

/// UPDATE einer bestehenden Medien-Route: Preis neu, wieder an falls vom Sync abgeschaltet.
pub fn update_media(id: i64, js: &str) {
    db::ex("UPDATE routes SET media_pricing=?, enabled=CASE WHEN sync_off IS NOT NULL THEN 1 ELSE enabled END, sync_off=NULL WHERE id=?", &[&js, &id]);
}

/// INSERT einer neuen Medien-Route (price_in/out = 0).
pub fn insert_media(model_id: i64, provider_id: i64, upstream: &str, js: &str) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, price_in, price_out, media_pricing) VALUES(?,?,?,0,1,0,0,?)",
        &[&model_id, &provider_id, &upstream, &js],
    )
}
