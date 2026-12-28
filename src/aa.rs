//! Port von app/aa.py – Artificial Analysis (artificialanalysis.ai): unabhängige Intelligence-/Coding-/Agentic-Indizes pro Modell.
//!
//! Free-API: GET /api/v2/language/models/free mit Header x-api-key, 100 Requests / 24 h, Antworten cachen,
//! Key nur serverseitig, Quellenangabe Pflicht. Wir holen die Liste höchstens 1× pro 12 h und ordnen sie unseren
//! Modellen über einen normalisierten Namen zu. Pro Modell gibt es mehrere Einträge je Reasoning-Stufe: wir nehmen den
//! höchsten Index.
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::db::{self, RowExt};
use crate::security::{decrypt, encrypt};
use crate::state::AppState;

/// AA-Endpunkt (Python: aa.URL). Tests setzen einen Fake-Upstream.
pub static URL: LazyLock<parking_lot::Mutex<String>> =
    LazyLock::new(|| parking_lot::Mutex::new("https://artificialanalysis.ai/api/v2/language/models/free".into()));
/// s – Liste höchstens alle 12 h holen
pub const REFRESH: f64 = 12.0 * 3600.0;

const INTEL: &str = "artificial_analysis_intelligence_index";
const CODING: &str = "artificial_analysis_coding_index";
const AGENTIC: &str = "artificial_analysis_agentic_index";

static EFFORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[-_ ](max|xhigh|high|medium|low|minimal|none|reasoning|non-reasoning|thinking|adaptive|nothink)$")
        .expect("regex")
});
static PAREN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(.*?\)").expect("regex"));
static DATE_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[-_@]?(20\d{6}|\d{4}-\d{2}-\d{2})$").expect("regex"));
static VARIANT_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_](it|instruct|contributor)$").expect("regex"));
static CLAUDE_REORDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^claude[-_ ](\d+)[-_. ](\d+)[-_ ](haiku|sonnet|opus)").expect("regex"));
static NON_ALNUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9]").expect("regex"));
static LOOSE_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_ ](\d{4}|1\.0|1-0|v1)$").expect("regex"));

/// Python-Wahrheitswert eines optionalen JSON-Werts (fehlend/null/false/0/""/leer → false).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Artificial-Analysis-Key verschlüsselt speichern (leer → entfernen).
pub fn set_key(raw: &str) {
    let t = raw.trim();
    let v = if t.is_empty() { String::new() } else { encrypt(t) };
    db::set_setting("aa_key_enc", &v);
}

pub fn has_key() -> bool {
    !db::get_setting("aa_key_enc").is_empty()
}

/// Entschlüsselter Key; None, wenn keiner hinterlegt ist.
pub fn _key() -> Option<String> {
    let v = db::get_setting("aa_key_enc");
    if v.is_empty() { None } else { Some(decrypt(Some(&v))) }
}

/// 'claude-opus-5-5' == 'claude-opus-5.5' == 'Claude Opus 5.5 (max)' → 'claudeopus55'.
pub fn norm(s: &str) -> String {
    let low = s.to_lowercase();
    let last = low.rsplit('/').next().unwrap_or("").trim().to_string();
    let mut s = PAREN.replace_all(&last, "").trim().to_string();
    for _ in 0..2 {
        s = EFFORT.replace_all(&s, "").trim_matches(['-', '_', ' ']).to_string();
    }
    // Datums-Suffix (claude-haiku-4-5-20251001)
    s = DATE_SUFFIX.replace(&s, "").into_owned();
    // gemma-4-31b-it, muse-spark-1.3-contributor = gleiches Modell
    s = VARIANT_SUFFIX.replace(&s, "").into_owned();
    // AA schreibt ältere Claude-Namen umgedreht: claude-4-5-haiku → claude-haiku-4-5
    s = CLAUDE_REORDER.replace(&s, "claude-${3}-${1}-${2}").into_owned();
    NON_ALNUM.replace_all(&s, "").into_owned()
}

/// Zweite Stufe: '-1.0' bzw. Snapshot-Suffix '-0813' weg (muse-ember-1.0 ≈ Muse Ember).
pub fn loose(s: &str) -> String {
    let low = s.to_lowercase();
    let base = low.rsplit('/').next().unwrap_or("");
    let no_paren = PAREN.replace_all(base, "");
    let t = LOOSE_SUFFIX.replace(no_paren.trim(), "");
    norm(&t)
}

/// AA „Cost per Task“ (USD) – aus dem Cache (Feld `cost_task`) oder aus dem Roh-Eintrag.
pub fn _cost_task(m: &Value) -> Option<f64> {
    if let Some(v) = m.get("cost_task") {
        return v.as_f64();
    }
    let c = m
        .get("artificial_analysis_intelligence_index_cost")?
        .get("cost_per_task")?
        .get("total_cost")?;
    c.as_f64()
}

fn ev(m: &Value, key: &str) -> Value {
    m.get("evaluations").and_then(|e| e.get(key)).cloned().unwrap_or(Value::Null)
}

fn text(m: &Value, key: &str) -> String {
    m.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

/// Bester AA-Eintrag für einen normalisierten Schlüssel.
#[derive(Clone, PartialEq)]
struct Best {
    intel: f64,
    coding: Option<f64>,
    agentic: Option<f64>,
    cost_task: Option<f64>,
    aa_slug: String,
    aa_name: String,
}

fn best_of(m: &Value, intel: f64) -> Best {
    Best {
        intel,
        coding: ev(m, CODING).as_f64(),
        agentic: ev(m, AGENTIC).as_f64(),
        cost_task: _cost_task(m),
        aa_slug: text(m, "slug"),
        aa_name: text(m, "name"),
    }
}

/// Scores aus (gecachter) AA-Liste auf unsere Modelle schreiben. → Anzahl zugeordnet.
pub fn apply(data: Option<Vec<Value>>) -> usize {
    let data: Vec<Value> = match data {
        Some(d) => d,
        None => serde_json::from_str(&db::get_setting("aa_raw")).unwrap_or_default(),
    };
    // Bester Eintrag je normalisiertem Slug/Name (höchster Intelligence-Index gewinnt)
    let mut best: std::collections::HashMap<String, Best> = std::collections::HashMap::new();
    for m in data.iter().filter(|m| m.is_object()) {
        let Some(ii) = ev(m, INTEL).as_f64() else { continue };
        for key in [norm(&text(m, "slug")), norm(&text(m, "name"))] {
            if key.is_empty() {
                continue;
            }
            if best.get(&key).is_none_or(|b| ii > b.intel) {
                best.insert(key, best_of(m, ii));
            }
        }
    }
    // lockere Schlüssel nur, wenn eindeutig (sonst würde 'gpt-6' auf irgendein GPT-6-Modell zeigen)
    let mut lo: std::collections::HashMap<String, Vec<Best>> = std::collections::HashMap::new();
    for m in data.iter().filter(|m| m.is_object() && !ev(m, INTEL).is_null()) {
        let k2 = loose(&text(m, "slug"));
        let Some(e) = best.get(&norm(&text(m, "slug"))).cloned() else { continue };
        if !k2.is_empty() {
            let lst = lo.entry(k2).or_default();
            if !lst.contains(&e) {
                lst.push(e);
            }
        }
    }
    // Alle Modelle, die AA überhaupt kennt – auch ohne Score (dann keine lockere Zuordnung auf Verwandte).
    let mut known: std::collections::HashSet<String> = std::collections::HashSet::new();
    for m in data.iter().filter(|m| m.is_object()) {
        for k in [norm(&text(m, "slug")), norm(&text(m, "name"))] {
            if !k.is_empty() {
                known.insert(k);
            }
        }
    }
    let mut n = 0usize;
    let now = db::now();
    for row in db::q("SELECT id, slug, name, aliases, aa_slug_override FROM models", &[]) {
        let ov = row.str("aa_slug_override").to_string();
        let cands: Vec<String> = if !ov.is_empty() {
            vec![ov.clone()]
        } else {
            let mut v = vec![row.str("slug").to_string(), row.str("name").to_string()];
            v.extend(row.str("aliases").split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()));
            v
        };
        let mut hit: Option<Best> = cands.iter().find_map(|c| best.get(&norm(c)).cloned());
        if hit.is_none() && ov.is_empty() && !cands.iter().any(|c| known.contains(&norm(c))) {
            for c in &cands {
                if let Some(lst) = lo.get(&loose(c)).filter(|l| l.len() == 1) {
                    hit = Some(lst[0].clone());
                    break;
                }
            }
        }
        let id = row.i64("id");
        match hit {
            Some(h) => {
                db::ex(
                    "UPDATE models SET aa_intel=?, aa_coding=?, aa_agentic=?, aa_slug=?, aa_name=?, aa_updated=?, aa_cost_task=? WHERE id=?",
                    &[&h.intel, &h.coding, &h.agentic, &h.aa_slug, &h.aa_name, &now, &h.cost_task, &id],
                );
                n += 1;
            }
            None => {
                db::ex(
                    "UPDATE models SET aa_intel=NULL, aa_coding=NULL, aa_agentic=NULL, aa_slug=NULL, aa_name=NULL, aa_cost_task=NULL WHERE id=?",
                    &[&id],
                );
            }
        }
    }
    db::set_setting("aa_last_fetch", &now.to_string());
    db::set_setting(
        "aa_last_result",
        &crate::pyjson::dumps(&serde_json::json!({"matched": n, "total": data.len()})),
    );
    n
}

/// Holt die AA-Liste (alle Seiten) und schreibt Scores an die Modelle. → (anzahl_zugeordnet, fehler)
pub async fn fetch(client: &reqwest::Client) -> (usize, Option<String>) {
    let Some(k) = _key() else {
        return (0, Some("Kein Artificial-Analysis-Key hinterlegt".into()));
    };
    let mut data: Vec<Value> = Vec::new();
    let url = URL.lock().clone();
    for page in 1..=10 {
        // AA paginiert (200/Seite); Free-Limit 100 Calls/Tag
        let r = match client
            .get(format!("{url}?page={page}"))
            .header("x-api-key", &k)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let name = if e.is_timeout() {
                    "TimeoutException"
                } else if e.is_connect() {
                    "ConnectError"
                } else {
                    "HTTPError"
                };
                return (0, Some(format!("Netzwerkfehler: {name}")));
            }
        };
        let st = r.status().as_u16();
        if st == 401 || st == 403 {
            return (0, Some("Key ungültig oder ohne Zugriff (401/403)".into()));
        }
        if st == 429 {
            return (0, Some("Tageslimit von Artificial Analysis erreicht – später erneut".into()));
        }
        if st >= 400 {
            return (0, Some(format!("HTTP {st}")));
        }
        let Ok(raw) = crate::proxy::util::read_limited(r, 16 * 1024 * 1024).await else {
            return (0, Some("Antwort zu groß oder fehlerhaft".into()));
        };
        let Ok(j) = serde_json::from_slice::<Value>(&raw) else {
            return (0, Some("Antwort ist kein JSON".into()));
        };
        let Some(chunk) = j.get("data").and_then(Value::as_array) else {
            return (0, Some("Unerwartetes Format".into()));
        };
        data.extend(chunk.iter().cloned());
        let more = truthy(j.get("pagination").and_then(|p| p.get("has_more")));
        if !more {
            break;
        }
    }
    // Rohliste cachen → Zuordnung kann ohne neuen API-Call neu laufen (Free-Limit 100/Tag)
    let cache: Vec<Value> = data
        .iter()
        .filter(|m| m.is_object())
        .map(|m| {
            let evals = serde_json::json!({
                INTEL: ev(m, INTEL),
                CODING: ev(m, CODING),
                AGENTIC: ev(m, AGENTIC),
            });
            serde_json::json!({
                "slug": m.get("slug").cloned().unwrap_or(Value::Null),
                "name": m.get("name").cloned().unwrap_or(Value::Null),
                "evaluations": evals,
                "cost_task": _cost_task(m).map_or(Value::Null, |f| serde_json::json!(f)),
            })
        })
        .collect();
    db::set_setting("aa_raw", &crate::pyjson::dumps(&Value::Array(cache)));
    (apply(Some(data)), None)
}

static TASK: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>> = parking_lot::Mutex::new(None);

/// Hintergrund-Schleife: höchstens alle REFRESH s holen, Fehler nur protokollieren.
async fn loop_(state: AppState) {
    loop {
        let last = db::get_setting("aa_last_fetch").parse::<f64>().unwrap_or(0.0);
        if has_key() && db::now() - last > REFRESH {
            let (_, err) = fetch(&state.client).await;
            if let Some(e) = err {
                db::audit("aa_error", serde_json::json!({"error": crate::proxy::util::redact_cut(&e, 200)}), None);
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1800)).await;
    }
}

/// aa.start(client): Schleife starten (idempotent).
pub fn start(state: AppState) {
    let mut t = TASK.lock();
    if t.as_ref().is_none_or(|h| h.is_finished()) {
        *t = Some(tokio::spawn(loop_(state)));
    }
}

/// aa.stop()
pub async fn stop() {
    let h = TASK.lock().take();
    if let Some(h) = h {
        h.abort();
    }
}
