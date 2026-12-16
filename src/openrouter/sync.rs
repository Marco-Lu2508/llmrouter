//! Abgleich eines OpenRouter-Zugangs (Python `openrouter._sync_one`, `sync`, `start`, `loop`).
//! Text-Routen: `text.rs`, `:batch`/Aliase: `batch.rs`, Website-Namen: `webnames.rs`, Medien: `crate::media::sync`.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};

use super::batch::{sync_aliases, sync_batch};
use super::text::{text_routes, Ctx};
use super::util::{now, truthy};
use super::webnames::{web_names, NAMES_EVERY};
use super::{
    base, default_exclude, excluded, factor, fee_pct, get_json, host_path, min_models, model_ok, opts, site, split_up,
    CONCURRENCY, DIRECT_HOSTS, EVERY,
};
use crate::db::{self, Row, RowExt};
use crate::pyjson;
use crate::state::AppState;

/// Laufende Abgleiche: Eltern-ID → Startzeit (Python `_running`).
static RUNNING: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Abgleiche laufen nie doppelt (Python `_lock`).
static LOCK: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

/// OpenRouter-Slugs der direkt angebundenen Anbieter, die dieses Modell bei uns schon aktiv anbieten.
pub fn direct_slugs_for(model_id: Option<i64>) -> BTreeSet<String> {
    let Some(mid) = model_id.filter(|m| *m != 0) else { return BTreeSet::new() };
    let mut out = BTreeSet::new();
    for p in db::q(
        "SELECT p.base_url FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.model_id=? AND r.enabled=1 \
         AND p.enabled=1 AND p.via_id IS NULL AND p.type!='openrouter' AND p.owner_user_id IS NULL",
        &[&mid],
    ) {
        let hp = host_path(p.str("base_url"));
        for (key, slug) in DIRECT_HOSTS {
            if hp.contains(key) {
                out.insert(slug.to_string());
            }
        }
    }
    out
}

/// Eltern-Zugänge (type 'openrouter', via_id NULL) als Zeilen (Python `parents`).
pub fn parents(enabled_only: bool) -> Vec<Row> {
    db::q(&super::parents_sql(enabled_only), &[])
}

/// Abgleich eines Zugangs läuft gerade? → Startzeit (Python `running`).
pub fn running(pid: i64) -> Option<f64> {
    RUNNING.lock().get(&pid).copied()
}

/// Modellliste → Endpoint-Listen aller Modelle, parallel (begrenzt auf CONCURRENCY).
async fn fetch_endpoints(client: &reqwest::Client, models: Vec<Value>) -> Vec<(Value, Option<Vec<Value>>)> {
    stream::iter(models)
        .map(|m| async move {
            let path = m.get("links").and_then(|l| l.get("details")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
                .unwrap_or_else(|| format!("/api/v1/models/{}/endpoints", m.get("id").and_then(Value::as_str).unwrap_or("")));
            let url = if path.starts_with('/') { format!("{}{path}", site()) } else { path };
            let d = get_json(client, &url).await;
            let eps = d.as_ref().and_then(|d| d.get("data")).and_then(|d| d.get("endpoints")).and_then(Value::as_array).cloned();
            (m, eps)
        })
        .buffered(CONCURRENCY)
        .collect()
        .await
}

/// Zähler-Grundwerte des Ergebnisses.
fn new_result(par: &Row, t0: f64) -> Map<String, Value> {
    let mut res = Map::new();
    res.insert("ts".into(), Value::from(t0));
    res.insert("fee".into(), Value::from(fee_pct(par.opt_f64("fee_pct"))));
    for k in ["models", "models_failed", "routes", "new_routes", "price_changes", "off", "new_models"] {
        res.insert(k.into(), Value::from(0));
    }
    res.insert("providers".into(), Value::Object(Map::new()));
    res
}

/// Website-Namen: täglich alle, sonst nur neue Anbieter nachladen. → (Namen, Zeitstempel).
async fn web_names_step(client: &reqwest::Client, par: &Row, results: &[(Value, Option<Vec<Value>>)]) -> (Map<String, Value>, f64) {
    let prev: Value = serde_json::from_str(par.opt_str("or_stats").filter(|s| !s.is_empty()).unwrap_or("{}")).unwrap_or(Value::Null);
    let mut wn = prev.get("webnames").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut wts = prev.get("webnames_ts").and_then(Value::as_f64).unwrap_or(0.0);
    let slugs_now: BTreeSet<String> = results
        .iter()
        .flat_map(|(_, eps)| eps.iter().flatten())
        .filter_map(|e| e.get("tag").and_then(Value::as_str).filter(|t| !t.is_empty()))
        .map(|t| t.split('/').next().unwrap_or("").to_string())
        .collect();
    let all_due = now() - wts >= NAMES_EVERY;
    let todo: BTreeSet<String> = if all_due { slugs_now } else { slugs_now.into_iter().filter(|x| !wn.contains_key(x)).collect() };
    if !todo.is_empty() {
        wn.extend(web_names(client, &todo).await);
        if all_due {
            wts = now();
        }
    }
    (wn, wts)
}

/// Abgleich eines Eltern-Zugangs. → Ergebnis-Map (wird in or_stats gespeichert).
async fn sync_one(state: &AppState, par: &Row) -> Map<String, Value> {
    let client = &state.client;
    let t0 = now();
    let f = factor(par.opt_f64("fee_pct"));
    let excl = excluded(par);
    let soft: BTreeSet<String> = excl.intersection(&default_exclude()).cloned().collect(); // direkt angebunden → nur weglassen, wo wir das Modell direkt haben
    let hard: BTreeSet<String> = excl.difference(&soft).cloned().collect(); // im Admin abgewählt → nie
    let scope = par.opt_str("or_scope").filter(|s| !s.is_empty()).unwrap_or("all").to_string();
    let no4 = opts(par).get("no4bit").is_some_and(truthy);
    let pid = par.i64("id");
    let mut res = new_result(par, t0);

    let data = get_json(client, &format!("{}/models", base())).await;
    let all: Vec<Value> = data.as_ref().and_then(|d| d.get("data")).and_then(Value::as_array).cloned().unwrap_or_default();
    let models: Vec<Value> = all.iter().filter(|m| m.is_object() && model_ok(m)).cloned().collect();
    if models.len() < min_models() {
        res.insert("error".into(), Value::from(format!("OpenRouter-Modellliste unvollständig ({}) – nichts geändert", models.len())));
        db::ex("UPDATE providers SET or_stats=? WHERE id=?", &[&pyjson::dumps_opts(&Value::Object(res.clone()), false, false), &pid]);
        return res;
    }
    let pdata = get_json(client, &format!("{}/providers", base())).await;
    let pnames: HashMap<String, String> = pdata
        .as_ref()
        .and_then(|d| d.get("data"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let slug = p.get("slug").and_then(Value::as_str).filter(|s| !s.is_empty())?;
            Some((slug.to_string(), p.get("name").and_then(Value::as_str).unwrap_or("").to_string()))
        })
        .collect();
    let results = fetch_endpoints(client, models).await;
    let mut children: HashMap<String, Row> = db::q("SELECT * FROM providers WHERE via_id=?", &[&pid])
        .into_iter()
        .filter_map(|c| c.opt_str("or_slug").map(|s| (s.to_string(), c.clone())))
        .collect();
    let (wn, wts) = web_names_step(client, par, &results).await;
    res.insert("webnames".into(), Value::Object(wn.clone()));
    res.insert("webnames_ts".into(), Value::from(wts));

    let cx = Ctx { par, f, soft: &soft, hard: &hard, scope: &scope, no4 };
    let out = text_routes(&cx, &results, &pnames, &wn, &mut children, &mut res);
    // Gratis-Endpoints (`:free`) als Zusatz-Route unter dem normalen Modell, regulär abgerechnet
    let free_models: Vec<Value> = all.iter().filter(|m| super::free::free_model_ok(m)).cloned().collect();
    let free_listed: BTreeSet<String> = free_models.iter().filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_string)).collect();
    // eigene ID-URL: `links.details` eines :free-Modells zeigt auf die Endpoints des bezahlten Modells
    let free_models: Vec<Value> = free_models
        .into_iter()
        .map(|mut m| {
            if let Some(o) = m.as_object_mut() {
                o.remove("links");
            }
            m
        })
        .collect();
    let free_res = fetch_endpoints(client, free_models).await;
    let free_loaded: BTreeSet<String> =
        free_res.iter().filter(|(_, e)| e.is_some()).filter_map(|(m, _)| m.get("id").and_then(Value::as_str).map(str::to_string)).collect();
    let free_seen = super::free::free_routes(par, f, &free_res, &wn, &pnames, &hard, &mut children, &mut res);

    // Weg bei OpenRouter (Endpoint fehlt in vollständig geladener Liste / Modell nicht mehr gelistet) oder Anbieter
    // ausgeschlossen → Route aus (sync_off merkt, dass der Sync sie abgeschaltet hat)
    let now_ts = now();
    for r in db::q(
        "SELECT r.id, r.enabled, r.upstream_model, r.tier_rates, r.media_pricing, p.or_slug FROM routes r \
         JOIN providers p ON p.id=r.provider_id WHERE p.via_id=?",
        &[&pid],
    ) {
        let id = r.i64("id");
        let only_batch = r.opt_str("tier_rates").unwrap_or("").contains("\"_only\": \"batch\"");
        let media = r.opt_str("media_pricing").is_some_and(|s| !s.is_empty());
        if out.seen.contains(&id) || free_seen.contains(&id) || only_batch || media {
            continue; // nur-Batch-Routen verwaltet sync_batch, Medien media::sync
        }
        let orid = split_up(r.str("upstream_model")).0;
        let slug = r.opt_str("or_slug").unwrap_or("").to_string();
        if super::free::is_free_up(r.str("upstream_model")) {
            // Gratis-Route: weg, wenn OpenRouter den :free-Endpoint nicht mehr hat (oder kein regulärer Preis mehr)
            let gone = free_loaded.contains(&orid) || !free_listed.contains(&orid) || hard.contains(&slug);
            if gone && r.bool("enabled") {
                db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&now_ts, &id]);
                super::util::bump(&mut res, "off", 1);
            }
            continue;
        }
        if (out.loaded.contains(&orid) || !out.listed.contains(&orid) || hard.contains(&slug)) && r.bool("enabled") {
            db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&now_ts, &id]);
            super::util::bump(&mut res, "off", 1);
        }
    }
    for (slug, c) in &children {
        let on: i64 = if hard.contains(slug) { 0 } else { 1 };
        if c.i64("enabled") != on {
            db::ex("UPDATE providers SET enabled=? WHERE id=?", &[&on, &c.i64("id")]);
        }
    }
    res.insert("batch_routes".into(), Value::from(sync_batch(client, &all, par, f, &mut children, &wn, &hard, no4).await));
    res.insert("aliases".into(), Value::from(sync_aliases(&all)));
    // Bild, Video, TTS, STT, Rerank, Embeddings
    let media = crate::media::sync::sync(client, par, f, &mut children, &wn, &hard, &soft).await;
    res.insert("media".into(), Value::Object(media));
    for (slug, c) in &children {
        // Namen auch bei Anbietern ohne Route in diesem Lauf nachziehen
        if let Some(n) = wn.get(slug).and_then(Value::as_str).filter(|s| !s.is_empty())
            && c.str("label") != n
        {
            db::ex("UPDATE providers SET label=? WHERE id=?", &[&n, &c.i64("id")]);
        }
    }
    res.insert("routes".into(), Value::from(out.seen.len() as i64));
    res.insert("providers".into(), Value::Object(out.pst));
    res.insert("secs".into(), Value::from(((now() - t0) * 10.0).round() / 10.0));
    db::ex(
        "UPDATE providers SET or_stats=?, or_synced=? WHERE id=?",
        &[&pyjson::dumps_opts(&Value::Object(res.clone()), false, false), &now_ts, &pid],
    );
    res.entry("tier_variants").or_insert(Value::from(0));
    let mut audit = Map::new();
    for k in ["models", "models_failed", "routes", "new_routes", "price_changes", "off", "new_models", "tier_variants", "secs"] {
        audit.insert(k.into(), res.get(k).cloned().unwrap_or(Value::Null));
    }
    audit.insert("provider".into(), par.get("name").cloned().unwrap_or(Value::Null));
    db::audit("openrouter_sync", Value::Object(audit), None);
    if res.get("new_models").and_then(Value::as_i64).unwrap_or(0) != 0 {
        match crate::catalog::sync_models(state).await {
            Ok(_) => {
                crate::aa::apply(None);
            }
            Err(e) => {
                let msg: String = e.chars().take(200).collect();
                db::audit("openrouter_sync_error", json!({"step": "catalog/aa", "error": msg}), None);
            }
        }
    }
    res
}

/// Alle (bzw. einen) aktiven OpenRouter-Zugang abgleichen. Läuft nie doppelt (Python `sync`).
pub async fn sync(state: &AppState, parent_id: Option<i64>) -> Map<String, Value> {
    let _guard = LOCK.lock().await;
    let mut out = Map::new();
    for par in parents(true) {
        let pid = par.i64("id");
        if parent_id.is_some_and(|x| x != pid) {
            continue;
        }
        RUNNING.lock().insert(pid, now());
        let r = sync_one(state, &par).await;
        RUNNING.lock().remove(&pid);
        out.insert(pid.to_string(), Value::Object(r));
    }
    out
}

/// Abgleich im Hintergrund starten (Admin-Knopf / nach dem Speichern). → false, wenn schon läuft (Python `start`).
pub fn start(state: AppState, parent_id: i64) -> bool {
    if RUNNING.lock().contains_key(&parent_id) {
        return false;
    }
    RUNNING.lock().insert(parent_id, now());
    tokio::spawn(async move {
        RUNNING.lock().remove(&parent_id);
        let _ = sync(&state, Some(parent_id)).await;
    });
    true
}

/// Hintergrund-Schleife (Python `loop`): alle 10 min prüfen; Zugang abgleichen, wenn der letzte älter als EVERY ist.
pub async fn loop_(state: AppState) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        for par in parents(true) {
            let last = par.f64("or_synced");
            let has_key = par.opt_str("api_key_enc").is_some_and(|k| !k.is_empty());
            if now() - last >= EVERY && has_key {
                let _ = sync(&state, Some(par.i64("id"))).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(600)).await;
    }
}

