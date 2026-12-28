//! Port von app/direct_sync.py – Abgleich der direkt angebundenen Provider mit ihrer eigenen Modell-Liste
//! (GET /models – kostenlos, kein Modell-Call).
//!
//! - Neu beim Provider, Modell gibt es bei uns schon (Katalog von OpenRouter) → direkte Route anlegen. Preis = Endpoint
//!   genau dieses Anbieters bei OpenRouter (offizieller Listenpreis, ohne OR-Gebühr), inkl. Langkontext/Zeittarif.
//! - Steht eine aktive Route nicht mehr in der Liste → abschalten (Provider hat das Modell eingestellt, sonst 404).
//! - Was nicht automatisch geht → Admin-Übersicht „Provider-Abgleich“ (Setting `direct_gaps`).

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::Duration;

use parking_lot::Mutex;
use regex::Regex;
use rusqlite::types::Value as SqlVal;
use serde_json::{Value, json};

use crate::admin_upstream::fetch_upstream_models;
use crate::db::{self, Row, RowExt};
use crate::openrouter::dec::Dec;

/// Plan pro Provider-Name: (Slug-Präfix bei uns, OpenRouter-Tags in Vorrangreihenfolge).
/// `qwen-tokenplan` hat kein festes Präfix (siehe `target`).
fn builtin_plan(name: &str) -> Option<(Option<&'static str>, &'static [&'static str])> {
    Some(match name {
        "openai" => (Some("openai"), &["openai"][..]),
        "google" | "google-ai-studio" | "aistudio" => (Some("google"), &["google-ai-studio"][..]),
        "meta" => (Some("meta"), &["meta"][..]),
        "xiaomi" => (Some("xiaomi"), &["xiaomi"][..]),
        "qwen-tokenplan" => (None, &[][..]),
        _ => return None,
    })
}

/// Vollständige Listen (fehlende Route = eingestellt). DeepInfra listet Medien separat → nicht hier.
const AUTHORITATIVE_BUILTIN: &[&str] = &["openai", "google", "meta", "xiaomi", "anthropic", "deepseek", "qwen-tokenplan"];

/// Overlay-Eintrag: (Präfix, Tags, autoritativ).
pub type PlanOverlay = (Option<String>, Vec<String>, bool);

/// Test-Overlay (Ersatz für Python-Monkeypatch von PLAN/AUTHORITATIVE). Name → (Präfix, Tags, autoritativ).
/// Im Betrieb leer; nur Tests schreiben hier hinein.
pub static EXTRA_PLAN: LazyLock<Mutex<HashMap<String, PlanOverlay>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Entspricht PLAN[name] (Overlay zuerst). None = Provider nicht im Plan.
fn plan_of(name: &str) -> Option<(Option<String>, Vec<String>)> {
    if let Some((pre, tags, _)) = EXTRA_PLAN.lock().get(name).cloned() {
        return Some((pre, tags));
    }
    builtin_plan(name).map(|(pre, tags)| (pre.map(str::to_string), tags.iter().map(|s| s.to_string()).collect()))
}

/// Entspricht `name in AUTHORITATIVE`.
fn is_authoritative(name: &str) -> bool {
    if let Some(e) = EXTRA_PLAN.lock().get(name) {
        return e.2;
    }
    AUTHORITATIVE_BUILTIN.contains(&name)
}

/// Qwen-Token-Plan: Modellfamilie → (Präfix, Autor, Anbieter-Tag)
const TP_FAMILY: &[(&str, &str, &str)] = &[
    ("glm-", "z-ai", "z-ai"),
    ("qwen", "qwen", "alibaba"),
    ("deepseek-", "deepseek", "deepseek"),
    ("kimi-", "moonshotai", "moonshotai"),
    ("minimax-", "minimax", "minimax"),
];

/// Übersprungene Qwen-Token-Plan-Modelle: auto/decision-model und Medien/Spezialmodelle (happywan = Video).
pub static TP_SKIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(auto|decision-model)$|^(qwen-audio|qwen-image|wan\d|happywan|qwen-tts|qwen-asr|qwen-omni)").expect("regex")
});

/// Datums-/Snapshot-Suffix: „-2026-01-01“ oder „-20260101“.
static SNAP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-(\d{4}-\d{2}-\d{2}|\d{8})$").expect("regex"));

/// Endpoint-Tier-Suffix, die nicht der Standard-Tarif sind.
static TIER_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/(flex|priority|fast|batch)\b").expect("regex"));

/// Preis-Schlüssel, die als reiner Token-Preis gelten (Rest: Bild/Audio/Request → nicht automatisch).
const PLAIN: &[&str] = &[
    "prompt",
    "completion",
    "input_cache_read",
    "input_cache_write",
    "internal_reasoning",
    "discount",
    "overrides",
    // Audio nur an audio_ok-Routen (proxy), Websuche nur über OpenRouter → hier egal
    "audio",
    "input_audio_cache",
    "web_search",
];

/// Mehr als 30 % „weg“ = Liste kaputt, nicht Modelle → nichts abschalten.
const MAX_GONE_SHARE: f64 = 0.3;

/// Spalten, die aus dem OpenRouter-Endpoint in die Route übernommen werden (Reihenfolge = Python COLS).
const COLS: &[&str] = &[
    "price_in",
    "price_out",
    "price_cache_read",
    "price_cache_write",
    "long_threshold",
    "price_in_long",
    "price_out_long",
    "price_cache_read_long",
    "price_cache_write_long",
    "context_length",
    "max_output",
    "time_pricing_route",
    "quant",
];

/// Python-Truthiness für JSON-Werte.
pub(crate) fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Python `float(v)` mit Fallback 0.0 (TypeError/ValueError → 0.0).
fn num(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

/// Nur Token-Preise (Text/Cache/Denken), Bild-Tokens nur zum Prompt-Preis. Eigene Bild-/Request-Preise kann eine
/// Textroute nicht abrechnen → nicht automatisch.
pub fn plain(e: &Value) -> bool {
    let Some(pr) = e.get("pricing").and_then(Value::as_object) else { return true };
    for (k, v) in pr {
        if PLAIN.contains(&k.as_str()) || num(Some(v)) == 0.0 {
            continue;
        }
        if k == "image" && (num(Some(v)) - num(pr.get("prompt"))).abs() < 1e-15 {
            continue;
        }
        return false;
    }
    true
}

/// Ziel-Slug und Tags für einen Upstream-Modellnamen. `None`-Slug = nicht zuordenbar.
pub fn target(pname: &str, up: &str) -> (Option<String>, Vec<String>) {
    if pname == "qwen-tokenplan" {
        let low = up.to_lowercase();
        for (start, author, vendor) in TP_FAMILY {
            if low.starts_with(start) {
                return (Some(format!("{author}/{up}").to_lowercase()), vec!["alibaba".into(), (*vendor).into()]);
            }
        }
        return (None, Vec::new());
    }
    let (pre, tags) = plan_of(pname).unwrap_or((None, Vec::new()));
    (pre.map(|p| format!("{p}/{up}").to_lowercase()), tags)
}

/// Endpoint des Anbieters bei OpenRouter. Standard-Tier, Region egal; Reihenfolge der Tags = Vorrang.
/// None bei Fehler (OpenRouter nicht erreichbar → nächster Lauf) und bei keinem Treffer.
async fn endpoint(client: &reqwest::Client, slug: &str, tags: &[String]) -> Option<Value> {
    let url = format!("{}/api/v1/models/{}/endpoints", crate::openrouter::site(), slug);
    let resp = client.get(&url).timeout(Duration::from_secs(30)).send().await.ok()?;
    let eps: Vec<Value> = if resp.status().as_u16() == 200 {
        let raw = crate::proxy::util::read_limited(resp, 16 * 1024 * 1024).await.ok()?;
        let d: Value = serde_json::from_slice(&raw).ok()?;
        d.get("data")
            .and_then(|x| x.get("endpoints"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    for t in tags {
        for e in &eps {
            let tag = e.get("tag").and_then(Value::as_str).unwrap_or("");
            let head = tag.split('/').next().unwrap_or("");
            if head == t && !truthy(e.get("service_tier")) && !TIER_SUFFIX.is_match(tag) {
                return Some(e.clone());
            }
        }
    }
    None
}

/// Endpoint → Routen-Spalten (Listenpreis ohne OR-Gebühr, wir zahlen direkt beim Anbieter).
fn values(e: &Value, om: Option<&str>) -> serde_json::Map<String, Value> {
    let mut v = crate::openrouter::values::route_values(e, Dec::new(1, 0));
    if v.get("price_out").is_none_or(Value::is_null) && om == Some("embeddings") {
        v.insert("price_out".into(), json!(0.0));
    }
    v
}

/// Python `v.get(k) or 0` als f64.
fn fv(m: &serde_json::Map<String, Value>, k: &str) -> f64 {
    m.get(k).and_then(Value::as_f64).unwrap_or(0.0)
}

/// Serde-Wert → SQLite-Parameter.
pub(crate) fn sql(v: Option<&Value>) -> SqlVal {
    match v {
        Some(Value::Number(n)) => match n.as_i64() {
            Some(i) if n.is_i64() => SqlVal::Integer(i),
            _ => SqlVal::Real(n.as_f64().unwrap_or(0.0)),
        },
        Some(Value::String(s)) => SqlVal::Text(s.clone()),
        Some(Value::Bool(b)) => SqlVal::Integer(i64::from(*b)),
        _ => SqlVal::Null,
    }
}

/// Preise der hier angelegten Routen (price_key 'or:<tag>') täglich nachziehen – Aktionen enden, Preise ändern sich.
async fn refresh(client: &reqwest::Client, p: &Row, res: &mut Value) {
    let rows = db::q(
        "SELECT r.id, r.upstream_model, r.price_key, r.price_in, r.price_out, r.price_cache_read, m.slug, m.output_modalities om \
         FROM routes r JOIN models m ON m.id=r.model_id WHERE r.provider_id=? AND r.price_key LIKE 'or:%'",
        &[&p.i64("id")],
    );
    for r in rows {
        let tag = r.str("price_key").get(3..).unwrap_or("").to_string();
        let head = tag.split('/').next().unwrap_or("").to_string();
        let Some(e) = endpoint(client, r.str("slug"), &[head]).await else { continue };
        if !plain(&e) {
            continue;
        }
        let om = r.opt_str("om").map(str::to_string);
        let v = values(&e, om.as_deref());
        if fv(&v, "price_in") == 0.0 || v.get("price_out").is_none_or(Value::is_null) {
            continue;
        }
        let old = |k: &str| r.opt_f64(k).unwrap_or(0.0);
        if ["price_in", "price_out", "price_cache_read"]
            .iter()
            .any(|k| (old(k) - fv(&v, k)).abs() > 1e-12)
        {
            db::audit(
                "direct_route_price",
                json!({"provider": p.str("name"), "model": r.str("slug"),
                        "old": [r.opt_f64("price_in"), r.opt_f64("price_out")],
                        "new": [v.get("price_in"), v.get("price_out")]}),
                None,
            );
            let n = res.get("price_changes").and_then(Value::as_i64).unwrap_or(0);
            res["price_changes"] = json!(n + 1);
        }
        let sets: Vec<String> = COLS.iter().map(|c| format!("{c}=?")).collect();
        let mut args: Vec<SqlVal> = COLS.iter().map(|c| sql(v.get(*c))).collect();
        args.push(SqlVal::Integer(r.i64("id")));
        let stmt = format!("UPDATE routes SET {} WHERE id=?", sets.join(", "));
        let params: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
        let _ = db::ex_count(&stmt, &params);
    }
}

/// Offene Punkte für die Admin-Übersicht sammeln.
fn gap(open: &mut Vec<Value>, provider: &str, upstream: &str, model: Option<&str>, why: &str) {
    let mut g = json!({"provider": provider, "upstream": upstream, "why": why});
    if let Some(m) = model {
        g["model"] = json!(m);
    }
    open.push(g);
}

/// Datums-Suffix entfernen (Alias ohne Snapshot-Datum).
fn snap(s: &str) -> String {
    SNAP.replace(s, "").into_owned()
}

/// Zähler in `res` um 1 erhöhen.
pub(crate) fn bump(res: &mut Value, key: &str) {
    let n = res.get(key).and_then(Value::as_i64).unwrap_or(0);
    res[key] = json!(n + 1);
}

/// Eingestellte Routen wieder anschalten, wenn das Modell zurück ist (nur die, die wir selbst abgeschaltet haben).
fn restore_back(p: &Row, routes: &[Row], ids: &HashSet<String>) {
    let listed: HashSet<String> = ids.iter().cloned().chain(ids.iter().map(|i| snap(i))).collect();
    for r in routes {
        let up = r.str("upstream_model");
        if r.i64("enabled") != 0 || !listed.contains(up) {
            continue;
        }
        let gone = db::q1(
            "SELECT 1 FROM audit WHERE action='route_upstream_gone' AND detail LIKE ?",
            &[&format!("%\"upstream\": \"{up}\"%")],
        );
        if gone.is_none() {
            continue;
        }
        let off = db::q1("SELECT sync_off FROM routes WHERE id=?", &[&r.i64("id")]);
        if !off.and_then(|o| o.opt_f64("sync_off")).is_some_and(|x| x != 0.0) {
            continue;
        }
        db::ex("UPDATE routes SET enabled=1, sync_off=NULL WHERE id=?", &[&r.i64("id")]);
        db::audit(
            "route_upstream_back",
            json!({"provider": p.str("name"), "model": r.str("slug"), "upstream": up}),
            None,
        );
    }
}

/// Autoritative Listen: fehlende Route = eingestellt → abschalten (Guard: > 30 % „weg“ = Liste kaputt).
fn mark_gone(p: &Row, routes: &[Row], ids: &HashSet<String>, res: &mut Value) {
    let listed: HashSet<String> = ids.iter().cloned().chain(ids.iter().map(|i| snap(i))).collect();
    let on: Vec<&Row> = routes
        .iter()
        .filter(|r| r.i64("enabled") != 0 && r.opt_str("media_pricing").is_none_or(str::is_empty))
        .collect();
    let gone: Vec<&Row> = on.iter().copied().filter(|r| !listed.contains(r.str("upstream_model"))).collect();
    if gone.is_empty() {
        return;
    }
    let limit = f64::max(2.0, MAX_GONE_SHARE * on.len() as f64);
    if gone.len() as f64 <= limit {
        for r in gone {
            db::ex("UPDATE routes SET enabled=0, sync_off=? WHERE id=?", &[&crate::core::now_ts(), &r.i64("id")]);
            db::audit(
                "route_upstream_gone",
                json!({"provider": p.str("name"), "model": r.str("slug"), "upstream": r.str("upstream_model")}),
                None,
            );
            bump(res, "gone_off");
        }
    } else {
        db::audit(
            "route_upstream_gone_skipped",
            json!({"provider": p.str("name"), "n": gone.len(), "of": on.len()}),
            None,
        );
    }
}

/// Neue Modelle des Providers mit offiziellem OpenRouter-Endpoint-Preis als direkte Route anlegen.
async fn add_new(
    p: &Row,
    name: &str,
    routes: &[Row],
    ids: &HashSet<String>,
    client: &reqwest::Client,
    res: &mut Value,
    open: &mut Vec<Value>,
) {
    let mut have: HashSet<String> = routes.iter().map(|r| r.str("upstream_model").to_string()).collect();
    let mut todo: Vec<&String> = ids.iter().filter(|i| !have.contains(*i)).collect();
    todo.sort();
    for up in todo {
        let base = snap(up);
        if base != *up && have.contains(&base) {
            continue; // datierter Snapshot eines Modells, das wir schon haben
        }
        if name == "qwen-tokenplan" && TP_SKIP.is_match(up) {
            continue; // auto (Preis unbekannt), Medien, Spezialmodelle
        }
        let (slug, tags) = target(name, up);
        let Some(m) = slug.as_deref().and_then(|s| {
            db::q1("SELECT id, slug, input_modalities im, output_modalities om FROM models WHERE lower(slug)=? AND enabled=1", &[&s])
        }) else {
            gap(open, name, up, None, "nicht im Katalog");
            continue;
        };
        let slug_s = m.str("slug").to_string();
        let om = m.opt_str("om").filter(|s| !s.is_empty()).unwrap_or("text").to_string();
        if om != "text" && om != "embeddings" {
            gap(open, name, up, Some(&slug_s), "Ausgabe Bild/Audio/Video – eigene Abrechnung");
            continue;
        }
        let Some(e) = endpoint(client, &slug_s, &tags).await else {
            gap(open, name, up, Some(&slug_s), "kein offizieller Preis bei OpenRouter");
            continue;
        };
        if !plain(&e) {
            gap(open, name, up, Some(&slug_s), "Preis mit Bild/Audio/Request-Anteil");
            continue;
        }
        let v = values(&e, Some(&om));
        if fv(&v, "price_in") == 0.0 || v.get("price_out").is_none_or(Value::is_null) {
            gap(open, name, up, Some(&slug_s), "Preis 0");
            continue;
        }
        let tag = e.get("tag").and_then(Value::as_str).unwrap_or("None").to_string();
        let qs = vec!["?"; COLS.len()].join(",");
        let stmt = format!(
            "INSERT INTO routes(model_id, provider_id, upstream_model, priority, enabled, price_key, {}) VALUES(?,?,?,0,1,?,{})",
            COLS.join(", "),
            qs
        );
        let mut args: Vec<SqlVal> = vec![
            SqlVal::Integer(m.i64("id")),
            SqlVal::Integer(p.i64("id")),
            SqlVal::Text(up.clone()),
            SqlVal::Text(format!("or:{tag}")),
        ];
        args.extend(COLS.iter().map(|c| sql(v.get(*c))));
        let params: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
        db::ex(&stmt, &params);
        db::audit(
            "direct_route_added",
            json!({"provider": name, "model": slug_s, "upstream": up, "in": fv(&v, "price_in"),
                    "out": fv(&v, "price_out"), "source": e.get("tag")}),
            None,
        );
        have.insert(up.clone());
        bump(res, "new_routes");
    }
}

/// direct_sync.sync(client): ein Lauf über alle direkten Provider. → Zusammenfassung inkl. `open`.
pub async fn sync(state: &crate::state::AppState) -> Value {
    let client = &state.0.client;
    let mut res = json!({"new_routes": 0, "gone_off": 0});
    let mut open: Vec<Value> = Vec::new();
    let provs = db::q(
        "SELECT * FROM providers WHERE enabled=1 AND via_id IS NULL AND type!='openrouter' AND owner_user_id IS NULL",
        &[],
    );
    for p in provs {
        let name = p.str("name").to_string();
        if plan_of(&name).is_none() && !is_authoritative(&name) {
            continue;
        }
        let (items, err) = fetch_upstream_models(state, &p).await;
        let ids: HashSet<String> = items
            .iter()
            .filter_map(|it| it.get("id").and_then(Value::as_str).map(str::to_string))
            .collect();
        if err.is_some() || ids.is_empty() {
            continue;
        }
        let routes = db::q(
            "SELECT r.id, r.upstream_model, r.enabled, r.media_pricing, m.slug FROM routes r JOIN models m ON m.id=r.model_id WHERE r.provider_id=?",
            &[&p.i64("id")],
        );
        restore_back(&p, &routes, &ids);
        if is_authoritative(&name) {
            mark_gone(&p, &routes, &ids, &mut res);
        }
        if plan_of(&name).is_none() {
            continue;
        }
        refresh(client, &p, &mut res).await;
        add_new(&p, &name, &routes, &ids, client, &mut res, &mut open).await;
    }
    db::set_setting("direct_gaps", &crate::pyjson::dumps_opts(&json!({"ts": crate::core::now_ts(), "open": open}), true, false));
    if res.get("new_routes").and_then(Value::as_i64).unwrap_or(0) != 0
        || res.get("gone_off").and_then(Value::as_i64).unwrap_or(0) != 0
    {
        db::audit("direct_sync", &res, None);
    }
    res["open"] = json!(open);
    res
}

/// Setting `direct_gaps` lesen (Admin-Übersicht). Kaputtes JSON → leeres Objekt.
pub fn open_gaps() -> Value {
    serde_json::from_str(&db::get_setting("direct_gaps")).unwrap_or_else(|_| json!({}))
}
