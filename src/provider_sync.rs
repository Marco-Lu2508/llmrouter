//! Port von app/provider_sync.py – Live-Abgleich von Provider-Preisen, die sich ohne Ankündigung ändern
//! (DeepInfra-Aktionen „x % off“).
//!
//! Quelle: https://api.deepinfra.com/models/list (dieselbe Liste wie das Dashboard, kostenlos).
//! Pro Route werden Listenpreis + aktueller Rabatt gespeichert. Der Rabatt gilt in der Abrechnung nur, solange der
//! letzte Abgleich höchstens 3 h alt ist (core.effective_prices) – fällt der Abgleich aus, gilt wieder der Listenpreis.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::direct_sync::{bump, truthy};
use crate::pyjson;
use crate::state::AppState;

pub const DI_LIST: &str = "https://api.deepinfra.com/models/list";
pub const EVERY: u64 = 3600;

/// Test-Override für `DI_LIST` (Python: `monkeypatch.setattr(provider_sync, "DI_LIST", …)`).
static DI_OVERRIDE: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

/// DeepInfra-Listen-URL (Python `DI_LIST`).
pub fn di_list() -> String {
    DI_OVERRIDE.lock().clone().unwrap_or_else(|| DI_LIST.to_string())
}

/// Nur für Tests: andere Listen-URL setzen (None = Standard).
pub fn set_di_list(v: Option<String>) {
    *DI_OVERRIDE.lock() = v;
}

/// DeepInfra `deprecated`: Unix-Zeit ODER ISO-Datum → Unix-Zeit; sonst None.
pub fn dep_ts(v: Option<&Value>) -> Option<f64> {
    let v = v?;
    match v {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => {
            let x = n.as_f64()?;
            (x > 0.0).then_some(x)
        }
        Value::String(s) => {
            if s.is_empty() {
                return None;
            }
            // Python datetime.fromisoformat: mit Zone exakt, ohne Zone/nur Datum als UTC (Server läuft in UTC)
            let norm = s.replace('Z', "+00:00");
            if let Ok(d) = chrono::DateTime::parse_from_rfc3339(&norm) {
                return Some(d.timestamp() as f64);
            }
            let t = norm.replace(' ', "T");
            for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M"] {
                if let Ok(n) = chrono::NaiveDateTime::parse_from_str(&t, f) {
                    return Some(n.and_utc().timestamp() as f64);
                }
            }
            chrono::NaiveDate::parse_from_str(&t, "%Y-%m-%d")
                .ok()
                .and_then(|d| d.and_hms_opt(0, 0, 0))
                .map(|n| n.and_utc().timestamp() as f64)
        }
        _ => None,
    }
}

/// Cent pro Token → $ pro 1M Tokens.
fn c2d(c: Option<&Value>) -> Option<f64> {
    c.and_then(Value::as_f64).map(|x| x * 1e4)
}

/// Discount nur gültig im Bereich (0, 1).
fn discount_of(pr: &Value) -> Option<f64> {
    let d = pr.get("discount").and_then(Value::as_f64)?;
    (d > 0.0 && d < 1.0).then_some(d)
}

/// Abkündigung (deprecated = Abschalt-Zeitpunkt, replaced_by = Nachfolger) und „Denken abschaltbar“ übernehmen.
/// Ist der Abschalt-Zeitpunkt erreicht, wird die Route deaktiviert – sonst liefen Requests ab dann in 404.
fn lifecycle(rt: &Row, it: Option<&Value>, now: f64, res: &mut Value) {
    let Some(it) = it.filter(|v| v.as_object().is_some_and(|o| !o.is_empty())) else { return };
    let dep = dep_ts(it.get("deprecated"));
    // Python: str(it.get("replaced_by") or "")
    let rep_s = match it.get("replaced_by") {
        Some(v) if truthy(Some(v)) => v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()),
        _ => String::new(),
    };
    let rep: Option<String> = (!rep_s.is_empty()).then_some(rep_s);
    let old_dep = rt.opt_f64("deprecated_at");
    let old_rep = rt.opt_str("replaced_by").map(str::to_string);
    if dep != old_dep || rep != old_rep {
        db::ex(
            "UPDATE routes SET deprecated_at=?, replaced_by=? WHERE id=?",
            &[&dep, &rep, &rt.i64("id")],
        );
    }
    if let Some(d) = dep
        && d <= now
        && rt.i64("enabled") != 0
    {
        db::ex("UPDATE routes SET enabled=0 WHERE id=?", &[&rt.i64("id")]);
        db::audit(
            "route_deprecated_off",
            json!({"route": rt.i64("id"), "model": rt.str("slug"), "upstream": rt.str("upstream_model"), "replaced_by": rep}),
            None,
        );
        bump(res, "deprecated_off");
    }
    let caps: Option<Value> = rt.opt_str("reasoning_caps").and_then(|s| serde_json::from_str(s).ok());
    if let Some(Value::Object(mut c)) = caps
        && c.contains_key("effort")
    {
        let off = truthy(it.get("tags").and_then(|t| t.as_array()).map(|a| {
            Value::Bool(a.iter().any(|x| x.as_str() == Some("can-disable-reasoning")))
        })
        .as_ref());
        if c.get("off").and_then(Value::as_bool) != Some(off) {
            c.insert("off".into(), json!(off));
            db::ex(
                "UPDATE routes SET reasoning_caps=? WHERE id=?",
                &[&pyjson::dumps(&Value::Object(c)), &rt.i64("id")],
            );
        }
    }
}

/// Provider-Header für reqwest (ungültige Namen/Werte überspringen).
async fn header_map(p: &Row) -> reqwest::header::HeaderMap {
    let mut hm = reqwest::header::HeaderMap::new();
    for (k, v) in crate::proxy::credentials::fixed_provider_headers(p).await {
        if let (Ok(n), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(&v),
        ) {
            hm.insert(n, val);
        }
    }
    hm
}

/// DeepInfra-Liste holen. None = Fehler oder keine Liste → alter Stand bleibt.
async fn fetch_list(client: &reqwest::Client, p: &Row) -> Option<Vec<Value>> {
    let r = client
        .get(di_list())
        .headers(header_map(p).await)
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .ok()?;
    if r.status().as_u16() != 200 {
        return None;
    }
    match crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await.ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok())? {
        Value::Array(a) => Some(a),
        _ => None,
    }
}

/// `it.get("pricing") or {}` (fehlt → Null, wird als „kein Preis“ behandelt).
fn by_pricing(it: &Value) -> Value {
    it.get("pricing").cloned().unwrap_or(Value::Null)
}

/// Chat-Modelle, die DeepInfra anbietet und die es bei uns schon gibt, aber noch ohne direkte Route → anlegen.
/// Nur exakter Slug-Treffer – keine geratenen Zuordnungen, keine neuen Modelle.
pub fn add_direct_chat(p: &Row, items: &[Value], now: f64) -> i64 {
    let mut have: HashSet<String> = db::q("SELECT upstream_model FROM routes WHERE provider_id=?", &[&p.i64("id")])
        .iter()
        .map(|r| r.str("upstream_model").to_string())
        .collect();
    let mut n = 0;
    for it in items {
        let Some(io) = it.as_object() else { continue };
        if io.get("type").and_then(Value::as_str) != Some("text-generation") || truthy(io.get("private")) {
            continue;
        }
        let name = io.get("model_name").and_then(Value::as_str).unwrap_or("").to_string();
        let pr = by_pricing(it);
        if name.is_empty()
            || have.contains(&name)
            || pr.get("type").and_then(Value::as_str) != Some("tokens")
            || dep_ts(io.get("deprecated")).is_some()
        {
            continue;
        }
        // ohne Preis nie anbieten (Python: `not pin` – 0 zählt als fehlend)
        let pin = c2d(pr.get("cents_per_input_token")).filter(|x| *x != 0.0);
        let pout = c2d(pr.get("cents_per_output_token"));
        let (Some(pin), Some(pout)) = (pin, pout) else { continue };
        let Some(m) = db::q1("SELECT id, slug FROM models WHERE lower(slug)=? AND enabled=1", &[&name.to_lowercase()]) else {
            continue;
        };
        let pcr = pr.get("rate_per_input_token_cached").and_then(Value::as_f64).map(|rc| pin * rc);
        let tags: Vec<String> = io
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|t| t.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let has = |t: &str| tags.iter().any(|x| x == t);
        let caps = has("reasoning").then(|| {
            pyjson::dumps(&json!({
                "effort": has("reasoning_effort") || has("reasoning-effort"),
                "reasoning": has("reasoning"),
                "off": has("can-disable-reasoning"),
            }))
        });
        let ctx = io.get("max_tokens").and_then(Value::as_i64);
        let d = discount_of(&pr);
        let quant = io.get("quantization").and_then(Value::as_str).map(str::to_string);
        db::ex(
            "INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, price_cache_read, context_length, \
             priority, enabled, reasoning_caps, quant, discount, discount_checked) VALUES(?,?,?,?,?,?,?,0,1,?,?,?,?)",
            &[&m.i64("id"), &p.i64("id"), &name, &pin, &pout, &pcr, &ctx, &caps, &quant, &d, &now],
        );
        db::audit(
            "deepinfra_route_added",
            json!({"model": m.str("slug"), "upstream": name, "in": pin, "out": pout}),
            None,
        );
        have.insert(name);
        n += 1;
    }
    n
}

/// Preise/Rabatte aller DeepInfra-Provider nachziehen (Listenpreis + Aktion), Abkündigungen übernehmen.
/// → Zusammenfassung wie Python `res` (providers, routes, discounts, price_changes, new_routes, deprecated_off).
pub async fn sync_deepinfra(state: &AppState) -> Value {
    let client = &state.0.client;
    let mut res = json!({"providers": 0, "routes": 0, "discounts": 0, "price_changes": 0});
    let provs = db::q("SELECT * FROM providers WHERE enabled=1 AND base_url LIKE '%deepinfra.com%'", &[]);
    for p in provs {
        let Some(items) = fetch_list(client, &p).await else { continue };
        let mut full: HashMap<String, Value> = HashMap::new();
        for i in &items {
            if let Some(k) = i.get("model_name").and_then(Value::as_str) {
                full.insert(k.to_string(), i.clone());
            }
        }
        // Medien (Bild/Video/TTS/STT/Rerank) über die native API; Summe über alle Provider in res["media"]
        let mres = crate::media_direct::sync_deepinfra(client, &p, &items, &crate::proxy::credentials::fixed_provider_headers(&p).await).await;
        let mut media = res.get("media").and_then(Value::as_object).cloned().unwrap_or_default();
        for (k, v) in mres {
            let sum = media.get(&k).and_then(Value::as_i64).unwrap_or(0) + v.as_i64().unwrap_or(0);
            media.insert(k, json!(sum));
        }
        res["media"] = Value::Object(media);
        let now = crate::core::now_ts();
        bump(&mut res, "providers");
        let rows = db::q(
            "SELECT r.id, r.upstream_model, r.price_in, r.price_out, r.price_cache_read, r.enabled, r.reasoning_caps, \
             r.deprecated_at, r.replaced_by, m.output_modalities om, m.slug FROM routes r JOIN models m ON m.id=r.model_id \
             WHERE r.provider_id=? AND COALESCE(r.media_pricing, '') NOT LIKE '%\"api\": \"deepinfra\"%'",
            &[&p.i64("id")],
        );
        for rt in rows {
            let up = rt.str("upstream_model").to_string();
            let it = full.get(&up);
            lifecycle(&rt, it, now, &mut res);
            let pr = by_pricing(it.unwrap_or(&Value::Null));
            let ty = pr.get("type").and_then(Value::as_str).unwrap_or("");
            if ty != "tokens" && ty != "input_tokens" {
                continue;
            }
            // 0 oder fehlend ist ein Fehler in der Liste, kein Gratis-Angebot: dann gilt der bisherige Preis weiter.
            let Some(pin) = c2d(pr.get("cents_per_input_token")).filter(|p| *p > 0.0) else { continue };
            let pout = if ty == "input_tokens" || rt.str("om") == "embeddings" {
                Some(0.0)
            } else {
                match c2d(pr.get("cents_per_output_token")).filter(|p| *p > 0.0) {
                    Some(p) => Some(p),
                    None => continue,
                }
            };
            let pcr = pr.get("rate_per_input_token_cached").and_then(Value::as_f64).map(|rc| pin * rc);
            let d = discount_of(&pr);
            let old = |k: &str| rt.opt_f64(k).unwrap_or(0.0);
            let changed = (old("price_in") - pin).abs() > 1e-9
                || (old("price_out") - pout.unwrap_or(0.0)).abs() > 1e-9
                || pcr.is_some_and(|c| (old("price_cache_read") - c).abs() > 1e-9);
            let mut tr = serde_json::Map::new();
            for (k, key) in [("fast", "rate_per_service_tier_priority"), ("flex", "rate_per_service_tier_flex")] {
                if let Some(v) = pr.get(key).and_then(Value::as_f64).filter(|v| *v > 0.0) {
                    tr.insert(k.into(), json!(v));
                }
            }
            let tier = (!tr.is_empty()).then(|| pyjson::dumps(&Value::Object(tr)));
            db::ex(
                "UPDATE routes SET price_in=?, price_out=?, price_cache_read=COALESCE(?, price_cache_read), discount=?, \
                 discount_checked=?, tier_rates=? WHERE id=?",
                &[&pin, &pout.unwrap_or(0.0), &pcr, &d, &now, &tier, &rt.i64("id")],
            );
            bump(&mut res, "routes");
            if d.is_some() {
                bump(&mut res, "discounts");
            }
            if changed {
                bump(&mut res, "price_changes");
            }
        }
        let added = add_direct_chat(&p, &items, now);
        let prev = res.get("new_routes").and_then(Value::as_i64).unwrap_or(0);
        res["new_routes"] = json!(prev + added);
    }
    let n = |k: &str| res.get(k).and_then(Value::as_i64).unwrap_or(0);
    let new_models = res.get("media").and_then(|m| m.get("new_models")).and_then(Value::as_i64).unwrap_or(0);
    if n("price_changes") + n("deprecated_off") + n("new_routes") + new_models != 0 {
        db::audit("provider_price_sync", &res, None);
    }
    res
}

/// Einen Schritt der Schleife in eigener Task ausführen (Panik = Python-Exception): Fehler wird als Audit
/// `action` (mit `provider`, falls gesetzt) gebucht. → true, wenn der Schritt ohne Panik lief.
async fn guarded<F>(action: &str, provider: Option<&str>, f: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    match tokio::spawn(f).await {
        Ok(()) => true,
        Err(e) => {
            let msg: String = format!("{e}").chars().take(300).collect();
            let mut d = json!({"error": msg});
            if let Some(p) = provider {
                d["provider"] = json!(p);
            }
            db::audit(action, d, None);
            false
        }
    }
}

/// Ein Durchlauf der Hintergrund-Schleife (provider_sync.loop ohne Schlafen): DeepInfra, direkte Provider,
/// Medien der direkten Provider (OpenAI, Google, Xiaomi, Meta – Fehler eines Providers stoppt die anderen nicht), danach
/// Direkt-Abgleich, Bedrock.
/// Fällt DeepInfra oder Bedrock aus, endet der Durchlauf (Python: `provider_sync_error`, dann schlafen).
pub async fn run_once(state: &AppState) {
    let client = state.0.client.clone();
    let st = state.clone();
    if !guarded("provider_sync_error", None, async move {
        let _ = sync_deepinfra(&st).await;
    })
    .await
    {
        return;
    }
    let c = client.clone();
    guarded("media_direct_sync_error", Some("openai"), async move {
        let _ = crate::media_direct::sync_openai(&c, None).await;
    })
    .await;
    let c = client.clone();
    guarded("media_direct_sync_error", Some("google"), async move {
        let _ = crate::media_direct::sync_google(&c, None).await;
    })
    .await;
    let c = client.clone();
    guarded("media_direct_sync_error", Some("xiaomi"), async move {
        let _ = crate::media_direct::sync_xiaomi(&c, None).await;
    })
    .await;
    let c = client.clone();
    guarded("media_direct_sync_error", Some("meta"), async move {
        let _ = crate::media_direct::sync_meta(&c, None).await;
    })
    .await;
    // Direkt-Abgleich nach den Medien-/Direkt-Text-Tabellen: deren Routen gelten dann als vorhanden und
    // tauchen nicht mehr als „offen“ in der Admin-Übersicht auf.
    let st = state.clone();
    guarded("direct_sync_error", None, async move {
        let _ = crate::direct_sync::sync(&st).await;
    })
    .await;
    let c = client.clone();
    guarded("vertex_sync_error", Some("vertex"), async move {
        crate::vertex::prices::refresh(&c, false).await;
        let _ = crate::vertex::sync();
    })
    .await;
    guarded("media_direct_sync_error", Some("qwen-tokenplan"), async move {
        let _ = crate::media_direct::dashscope::sync();
    })
    .await;
    guarded("provider_sync_error", None, async move {
        let _ = crate::bedrock::sync_prices(&client).await;
    })
    .await;
}

/// Hintergrund-Schleife (provider_sync.loop).
pub async fn run_loop(state: AppState) {
    loop {
        run_once(&state).await;
        tokio::time::sleep(Duration::from_secs(EVERY)).await;
    }
}
