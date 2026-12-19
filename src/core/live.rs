//! Port von core.py: Live-Generierungen (im RAM), Serien für Modellseiten (Tokens/s, Tageswerte).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::Value;

use crate::core::now_ts;
use crate::core::stats::median;
use crate::db::{self, Row, RowExt};

/// Laufende Generierung (Feldnamen wie Python-Dict).
pub type Gen = Row;

static LIVE: LazyLock<Mutex<HashMap<String, Gen>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static RECENT: LazyLock<Mutex<Vec<Gen>>> = LazyLock::new(|| Mutex::new(Vec::new()));
/// Messpunkte (Zeit, Zeichen) je laufender Generierung für die aktuelle Rate (gleitendes Fenster).
type Samples = HashMap<String, VecDeque<(f64, i64)>>;
static SAMPLES: LazyLock<Mutex<Samples>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Fenster für „tok/s gerade“: Zeichen der letzten RATE_WIN Sekunden. Hängt ein Stream (Denkpause, Tool-Call),
/// fällt die Rate nach spätestens RATE_WIN s auf 0 – der Gesamtdurchsatz zeigt also, was wirklich gerade fließt.
pub const RATE_WIN: f64 = 5.0;

/// Start einer Generierung.
pub fn live_start(gen_id: &str, info: Row) {
    let mut g = Row::new();
    g.insert("id".into(), Value::from(gen_id));
    g.insert("started".into(), Value::from(now_ts()));
    g.insert("first".into(), Value::Null);
    g.insert("chars".into(), Value::from(0i64));
    g.insert("tokens".into(), Value::Null);
    g.extend(info);
    LIVE.lock().insert(gen_id.to_string(), g);
}

/// Zeichen-Zähler erhöhen; erster Zeichenblock setzt den Zeitpunkt des ersten Tokens.
pub fn live_tick(gen_id: &str, chars: i64) {
    if chars <= 0 {
        return;
    }
    let mut m = LIVE.lock();
    let Some(g) = m.get_mut(gen_id) else { return };
    if g.get("first").is_none_or(Value::is_null) {
        g.insert("first".into(), Value::from(now_ts()));
    }
    let c = g.i64("chars") + chars;
    g.insert("chars".into(), Value::from(c));
    drop(m);
    let now = now_ts();
    let mut sm = SAMPLES.lock();
    let q = sm.entry(gen_id.to_string()).or_default();
    match q.back_mut() {
        Some(last) if now - last.0 < 0.25 => last.1 = c, // dichte Chunks zusammenfassen (Zeit des Punkts bleibt)
        _ => q.push_back((now, c)),
    }
    // ältere Punkte weg, aber einen Anker vor dem Fenster behalten
    while q.len() > 2 && q[1].0 <= now - RATE_WIN {
        q.pop_front();
    }
}

/// Aktuelle Rate (Tokens/s, ≈ Zeichen/4) über die letzten RATE_WIN s. None, solange zu wenig Messzeit vorliegt.
fn rate_now(gen_id: &str, chars: i64, first: Option<f64>, now: f64) -> Option<f64> {
    let first = first?;
    let sm = SAMPLES.lock();
    let q = sm.get(gen_id)?;
    // Basis: letzter Punkt am/vor Fensteranfang, sonst der erste Token
    let (bt, bc) = q.iter().rev().find(|(t, _)| *t <= now - RATE_WIN).copied().unwrap_or((first, 0));
    let span = now - bt;
    if span < 1.0 {
        return None;
    }
    Some(((chars - bc).max(0) as f64 / 4.0) / span)
}

/// Generierung beenden → in die letzten 50 übernehmen.
pub fn live_end(gen_id: &str, fin: Row) {
    SAMPLES.lock().remove(gen_id);
    let Some(mut g) = LIVE.lock().remove(gen_id) else { return };
    g.extend(fin);
    g.insert("ended".into(), Value::from(now_ts()));
    let mut r = RECENT.lock();
    r.insert(0, g);
    r.truncate(50);
}

/// Sicht auf Live-Metadaten (R4-4): Anonym nur Aggregate, Eingeloggte sehen eigene Einträge voll
/// und fremde ohne Generations-IDs (private Provider fremder Nutzer gar nicht), Admin alles.
/// `viewer_uid`: None = anonym. `include_user`: Nutzer-Adressen zeigen (nur Admin-Sicht).
/// `private_provider_names`: Namen privater Provider (owner_user_id gesetzt), einmalig aus der DB geladen.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LiveView {
    Anon,
    User,
    Admin,
}

fn private_providers() -> std::collections::HashSet<String> {
    // Nach Katalog-Generation gecacht: Provider-Änderungen (gen_catalog) entwerten automatisch,
    // statt bei jedem Live-Snapshot die DB zu fragen.
    type ProvCache = Option<(u64, std::sync::Arc<std::collections::HashSet<String>>)>;
    static CACHE: LazyLock<Mutex<ProvCache>> = LazyLock::new(|| Mutex::new(None));
    let cgen = db::gen_catalog();
    {
        let g = CACHE.lock();
        if let Some((g0, set)) = &*g
            && *g0 == cgen
        {
            return (**set).clone();
        }
    }
    let set: std::sync::Arc<std::collections::HashSet<String>> =
        std::sync::Arc::new(db::q("SELECT name FROM providers WHERE owner_user_id IS NOT NULL", &[]).iter().map(|r| r.str("name").to_string()).collect());
    *CACHE.lock() = Some((cgen, set.clone()));
    (*set).clone()
}

/// Snapshot mit Sicht-Filterung (R4-4). `include_user` bleibt die Admin-Sicht (Nutzer-E-Mails).
pub fn live_snapshot_view(view: LiveView, viewer_uid: Option<i64>) -> Row {
    let include_user = view == LiveView::Admin;
    let uid = viewer_uid;
    let pub_only = view != LiveView::Admin;
    let priv_names = if pub_only { private_providers() } else { Default::default() };
    let now = now_ts();
    {
        let mut live = LIVE.lock();
        live.retain(|_, g| now - g.f64("started") <= 900.0);
        SAMPLES.lock().retain(|k, _| live.contains_key(k));
    }
    let view_fn = |g: &Gen, active: bool| -> Option<Value> {
        let g_uid = g.opt_i64("uid");
        let prov = g.get("provider").and_then(Value::as_str).unwrap_or("").to_string();
        let own = uid.is_some() && g_uid == uid;
        // Anonym: keine Einzel-Generierungen (nur Aggregate im Summary, s. u.)
        if view == LiveView::Anon {
            return None;
        }
        // Fremde Generierungen über private Provider anderer Nutzer ausblenden (R4-4)
        if pub_only && !own && priv_names.contains(&prov) {
            return None;
        }
        let first = g.opt_f64("first");
        let end = g.opt_f64("ended").unwrap_or(now);
        let el = first.map(|f| end - f).unwrap_or(0.0);
        let toks: i64 = g.opt_i64("tokens").unwrap_or_else(|| (g.i64("chars") as f64 / 4.0).round() as i64);
        let tps = if !active && g.opt_f64("tps").is_some_and(|x| x != 0.0) {
            g.opt_f64("tps")
        } else if el > 0.25 {
            Some(toks as f64 / el)
        } else {
            None
        };
        let mut d = Row::new();
        if own || view == LiveView::Admin {
            d.insert("id".into(), g.get("id").cloned().unwrap_or(Value::Null));
        }
        d.insert("model".into(), g.get("model").cloned().unwrap_or(Value::Null));
        d.insert("provider".into(), g.get("provider").cloned().unwrap_or(Value::Null));
        d.insert("active".into(), Value::from(active));
        d.insert("tokens".into(), Value::from(toks));
        d.insert("tps".into(), tps.map(|t| Value::from((t * 10.0).round() / 10.0)).unwrap_or(Value::Null));
        if active {
            let id = g.str("id");
            let now_r = rate_now(id, g.i64("chars"), first, now).or(tps);
            d.insert("tps_now".into(), now_r.map(|t| Value::from((t * 10.0).round() / 10.0)).unwrap_or(Value::Null));
        }
        d.insert("ttft_ms".into(), first.map(|f| Value::from(((f - g.f64("started")) * 1000.0) as i64)).unwrap_or(Value::Null));
        d.insert("age_s".into(), Value::from(((now - g.f64("started")) * 10.0).round() / 10.0));
        d.insert("stream".into(), g.get("stream").cloned().unwrap_or(Value::from(true)));
        d.insert("status".into(), g.get("status").cloned().unwrap_or(Value::Null));
        if include_user {
            d.insert("user".into(), g.get("user").cloned().unwrap_or(Value::Null));
        }
        Some(Value::Object(d))
    };
    let mut active: Vec<Value> = LIVE
        .lock()
        .values()
        .filter(|g| uid.is_none_or(|u| g.opt_i64("uid") == Some(u)) || view == LiveView::Admin)
        .filter_map(|g| view_fn(g, true))
        .collect();
    active.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let recent: Vec<Value> = RECENT
        .lock()
        .iter()
        .filter(|g| uid.is_none_or(|u| g.opt_i64("uid") == Some(u)) || view == LiveView::Admin)
        .take(20)
        .filter_map(|g| view_fn(g, false))
        .collect();
    // Anonyme Summary: nur Aggregate über öffentliche Einträge (ohne private Provider, ohne Einzel-IDs)
    let summ_src: Vec<Value> = if view == LiveView::Anon {
        LIVE.lock()
            .values()
            .filter(|g| !priv_names.contains(g.get("provider").and_then(Value::as_str).unwrap_or("")))
            .map(|g| {
                let mut d = Row::new();
                d.insert("model".into(), g.get("model").cloned().unwrap_or(Value::Null));
                d.insert("provider".into(), g.get("provider").cloned().unwrap_or(Value::Null));
                d.insert("tokens".into(), Value::from(g.opt_i64("tokens").unwrap_or_else(|| (g.i64("chars") as f64 / 4.0).round() as i64)));
                d.insert("ttft_ms".into(), g.opt_f64("first").map(|f| Value::from(((f - g.f64("started")) * 1000.0) as i64)).unwrap_or(Value::Null));
                Value::Object(d)
            })
            .collect()
    } else {
        active.clone()
    };
    let mut out = Row::new();
    out.insert("summary".into(), summarize(&summ_src, include_user));
    out.insert("active".into(), Value::Array(active));
    out.insert("recent".into(), Value::Array(recent));
    out.insert("now".into(), Value::from(now));
    out
}
/// Bestehender Aufruf-Vertrag: `live_snapshot(include_user, uid)` (Admin-Sicht wenn include_user).
pub fn live_snapshot(include_user: bool, uid: Option<i64>) -> Row {
    let view = if uid.is_some() {
        LiveView::User
    } else if include_user {
        LiveView::Admin
    } else {
        LiveView::Anon
    };
    live_snapshot_view(view, uid)
}


/// Zusammenfassung laufender Generierungen (z. B. ein Agent mit vielen Subagenten): Anzahl, Gesamtdurchsatz
/// (Summe der aktuellen Raten), Tokens; gruppiert je Modell (und für Admins je Nutzer).
pub fn summarize(active: &[Value], by_user: bool) -> Value {
    let r1 = |x: f64| (x * 10.0).round() / 10.0;
    let rate = |g: &Value| g.get("tps_now").and_then(Value::as_f64).or_else(|| g.get("tps").and_then(Value::as_f64)).unwrap_or(0.0);
    let waiting = |g: &Value| g.get("ttft_ms").is_none_or(Value::is_null);
    let toks = |g: &Value| g.get("tokens").and_then(Value::as_i64).unwrap_or(0);
    #[derive(Default)]
    struct Acc {
        n: i64,
        tokens: i64,
        tps: f64,
        waiting: i64,
        provs: Vec<String>,
    }
    let mut models: BTreeMap<String, Acc> = BTreeMap::new();
    let mut users: BTreeMap<String, Acc> = BTreeMap::new();
    let (mut tps, mut tokens, mut wait) = (0.0, 0i64, 0i64);
    for g in active {
        let (t, k, w) = (rate(g), toks(g), waiting(g));
        tps += t;
        tokens += k;
        wait += w as i64;
        let a = models.entry(g.get("model").and_then(Value::as_str).unwrap_or("").to_string()).or_default();
        a.n += 1;
        a.tokens += k;
        a.tps += t;
        a.waiting += w as i64;
        if let Some(p) = g.get("provider").and_then(Value::as_str)
            && !a.provs.iter().any(|x| x == p)
        {
            a.provs.push(p.to_string());
        }
        if by_user {
            let u = users.entry(g.get("user").and_then(Value::as_str).unwrap_or("").to_string()).or_default();
            u.n += 1;
            u.tokens += k;
            u.tps += t;
            u.waiting += w as i64;
        }
    }
    let list = |m: BTreeMap<String, Acc>, key: &str| -> Value {
        let mut v: Vec<(String, Acc)> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.n.cmp(&a.1.n).then(b.1.tps.total_cmp(&a.1.tps)).then(a.0.cmp(&b.0)));
        Value::Array(
            v.into_iter()
                .map(|(name, a)| {
                    let mut o = serde_json::Map::new();
                    o.insert(key.into(), Value::from(name));
                    o.insert("n".into(), Value::from(a.n));
                    o.insert("tokens".into(), Value::from(a.tokens));
                    o.insert("tps".into(), Value::from(r1(a.tps)));
                    o.insert("waiting".into(), Value::from(a.waiting));
                    if key == "model" {
                        o.insert("providers".into(), Value::from(a.provs));
                    }
                    Value::Object(o)
                })
                .collect(),
        )
    };
    let mut o = serde_json::Map::new();
    o.insert("n".into(), Value::from(active.len() as i64));
    o.insert("tps".into(), Value::from(r1(tps)));
    o.insert("tokens".into(), Value::from(tokens));
    o.insert("waiting".into(), Value::from(wait));
    o.insert("models".into(), list(models, "model"));
    if by_user {
        o.insert("users".into(), list(users, "user"));
    }
    Value::Object(o)
}

/// Tokens/s je Stunde der letzten `hours` Stunden (Modellseite).
pub fn tps_series(model_slug: &str, hours: i64) -> Vec<Row> {
    let now = now_ts();
    let rows = db::q(
        "SELECT ts, tps, provider, prompt_tokens+completion_tokens t FROM usage WHERE model=? AND ts>=? AND status<400",
        &[&model_slug, &(now - hours as f64 * 3600.0)],
    );
    let mut out = Vec::new();
    for i in (1..=hours).rev() {
        let start = now - i as f64 * 3600.0;
        let end = now - (i - 1) as f64 * 3600.0;
        let inb: Vec<&Row> = rows.iter().filter(|r| start <= r.f64("ts") && r.f64("ts") < end).collect();
        let tps: Vec<f64> = inb.iter().filter_map(|r| r.opt_f64("tps").filter(|x| *x != 0.0)).collect();
        let mut b = Row::new();
        b.insert("t".into(), Value::from(crate::core::local_hm(end)));
        b.insert("tps".into(), median(&tps).map(Value::from).unwrap_or(Value::Null));
        b.insert("tokens".into(), Value::from(inb.iter().map(|r| r.i64("t")).sum::<i64>()));
        b.insert("requests".into(), Value::from(inb.len() as i64));
        out.push(b);
    }
    out
}

/// Tokens je Modell der letzten `days` Tage (ohne manuelle Buchungen).
pub fn model_tokens(days: i64) -> Vec<(String, i64)> {
    db::q(
        "SELECT model, SUM(prompt_tokens+completion_tokens) t FROM usage WHERE ts>=? AND status<400 AND model!='manual' GROUP BY model",
        &[&(now_ts() - days as f64 * 86400.0)],
    )
    .iter()
    .map(|r| (r.str("model").to_string(), r.i64("t")))
    .collect()
}

/// Tageswerte (Anfragen, Tokens, Kosten) der letzten `days` Tage, lückenlos. Optional je Nutzer.
pub fn daily_series(days: i64, user_id: Option<i64>) -> Vec<Row> {
    let since = now_ts() - days as f64 * 86400.0;
    let rd = |r: &rusqlite::Row<'_>| Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?, r.get::<_, i64>(2)?));
    let rows: Vec<(f64, f64, i64)> = match user_id.filter(|u| *u != 0) {
        Some(uid) => db::scan("SELECT ts, cost, prompt_tokens+completion_tokens t FROM usage WHERE ts>=? AND status<400 AND user_id=?", &[&since, &uid], rd),
        None => db::scan("SELECT ts, cost, prompt_tokens+completion_tokens t FROM usage WHERE ts>=? AND status<400", &[&since], rd),
    };
    let mut keys: Vec<String> = (0..days).rev().map(|i| crate::core::local_day(now_ts() - i as f64 * 86400.0)).collect();
    keys.dedup();
    let mut buckets: HashMap<String, (i64, i64, f64)> = keys.iter().map(|k| (k.clone(), (0, 0, 0.0))).collect();
    // Tageszuordnung einmal je Tag-Fenster statt je Zeile (aufeinanderfolgende ts liegen meist am selben Tag)
    let mut last: Option<(i64, String)> = None;
    for (ts, cost, t) in &rows {
        let sec = ts.floor() as i64;
        let k = match &last {
            Some((s, k)) if *s / 60 == sec / 60 => k.clone(), // Tagesgrenzen liegen auf ganzen Minuten
            _ => {
                let k = crate::core::local_day(*ts);
                last = Some((sec, k.clone()));
                k
            }
        };
        if let Some(b) = buckets.get_mut(&k) {
            b.0 += 1;
            b.1 += *t;
            b.2 += *cost;
        }
    }
    keys.into_iter()
        .map(|k| {
            let (n, t, c) = buckets[&k];
            let mut m = Row::new();
            m.insert("day".into(), Value::from(k));
            m.insert("requests".into(), Value::from(n));
            m.insert("tokens".into(), Value::from(t));
            m.insert("cost".into(), Value::from(c));
            m
        })
        .collect()
}
