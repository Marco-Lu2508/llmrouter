//! Port von app/funds.py – Guthaben der Anbieter-Konten (kostenlose Abfragen).
//! Leeres Konto → dessen Routen sind raus aus Routing, Modell-Liste und Katalog, bis wieder Geld drauf ist.
use std::collections::HashSet;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};
use crate::security;
use crate::state::AppState;

/// s – Guthaben-Abfrage aller Konten mit API
pub const CHECK_EVERY: u64 = 300;
/// s – Konten ohne API nach einem 402 höchstens so lange raus (Stufe 3, auch Rückfall nach Neustart)
pub const RETRY_S: f64 = 1800.0;
/// Sperrstufen ohne Guthaben-API: Metas Billing-Prüfung liefert vereinzelt 402 mitten zwischen lauter 200ern
/// (`billing_not_configured`). Eine halbe Stunde Sperre wegen eines Ausrutschers war zu hart → erst 2 min, bei
/// erneutem 402 innerhalb von STRIKE_WINDOW_S 10 min, danach RETRY_S.
pub const BLOCK_STEPS: [f64; 3] = [120.0, 600.0, RETRY_S];
pub const STRIKE_WINDOW_S: f64 = 900.0;
/// s – ein einzelner 402 wird sofort einmal wiederholt, wenn es der erste seit so langer Zeit ist
pub const TRANSIENT_GAP_S: f64 = 60.0;

/// je Anbieter: (Sperren in Folge, Ende der letzten Sperre), Sperre bis, letzter 402
static BLOCKS: std::sync::LazyLock<Mutex<std::collections::HashMap<i64, (usize, f64)>>> = std::sync::LazyLock::new(Default::default);
static UNTIL: std::sync::LazyLock<Mutex<std::collections::HashMap<i64, f64>>> = std::sync::LazyLock::new(Default::default);
static LAST_402: std::sync::LazyLock<Mutex<std::collections::HashMap<i64, f64>>> = std::sync::LazyLock::new(Default::default);

/// Sperr-/402-Zustand eines Anbieters vergessen (beim Löschen: SQLite vergibt die ID eines gelöschten Anbieters
/// u. U. neu – ein neuer Anbieter erbte sonst dessen Sperre).
pub fn forget(pid: i64) {
    BLOCKS.lock().remove(&pid);
    UNTIL.lock().remove(&pid);
    LAST_402.lock().remove(&pid);
}

/// Erster 402 eines Kontos ohne Guthaben-API seit TRANSIENT_GAP_S? → Request einmal wiederholen statt sperren.
/// Merkt sich den Zeitpunkt; der zweite 402 kurz danach sperrt dann regulär.
pub fn transient_402(route: &Row) -> bool {
    let via = route.opt_i64("via_id").filter(|v| *v != 0);
    let Some(pid) = via.or_else(|| route.opt_i64("provider_id")) else { return false };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]) else { return false };
    if has_api(&p) {
        return false;
    }
    let now = db::now();
    let mut l = LAST_402.lock();
    let first = l.get(&pid).is_none_or(|t| now - t > TRANSIENT_GAP_S);
    l.insert(pid, now);
    first
}

/// Sperrdauer für die nächste Sperre (eskaliert innerhalb STRIKE_WINDOW_S) und merken.
fn next_block(pid: i64, now: f64) -> f64 {
    // Fenster zählt ab ENDE der letzten Pause: ein dauerhaft kaputtes Konto bleibt auf der höchsten Stufe
    let mut b = BLOCKS.lock();
    let e = b.entry(pid).or_insert((0, 0.0));
    if now - e.1 > STRIKE_WINDOW_S {
        e.0 = 0;
    }
    let secs = BLOCK_STEPS[e.0.min(BLOCK_STEPS.len() - 1)];
    *e = (e.0 + 1, now + secs);
    secs
}
/// darunter gilt OpenRouter als leer
pub const MIN_USD: f64 = 0.01;

/// Anbieter-IDs mit laufender 402-Nachprüfung (Python: `_pending`).
static PENDING: Mutex<Option<HashSet<i64>>> = Mutex::new(None);

fn pending_insert(pid: i64) -> bool {
    PENDING.lock().get_or_insert_with(HashSet::new).insert(pid)
}

fn pending_remove(pid: i64) {
    if let Some(s) = PENDING.lock().as_mut() {
        s.remove(&pid);
    }
}

/// Python-Wahrheitswert eines JSON-Werts (fehlend/null/false/0/""/leer → false).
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

/// Python `str(x)` für die Anzeige.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        other => crate::pyjson::dumps(other),
    }
}

/// Python `float(x or 0)`: Fehler → Name der Python-Ausnahme (TypeError/ValueError).
fn py_float(v: Option<&Value>) -> Result<f64, &'static str> {
    if !truthy(v) {
        return Ok(0.0);
    }
    match v {
        Some(Value::Bool(_)) => Ok(1.0),
        Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()).ok_or("ValueError"),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()).ok_or("ValueError"),
        _ => Err("TypeError"),
    }
}

/// Netzfehler → Name wie Python-httpx (für die Info-Zeile).
fn err_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "TimeoutException"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "HTTPError"
    }
}

/// GET mit Bearer-Key, 20 s Timeout → (Status, Body-Text).
async fn get_text(client: &reqwest::Client, url: &str, key: &str) -> Result<(u16, String), &'static str> {
    let r = client
        .get(url)
        .header("Authorization", format!("Bearer {key}"))
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| err_name(&e))?;
    let status = r.status().as_u16();
    let text = String::from_utf8_lossy(&crate::proxy::util::read_limited(r, 2 * 1024 * 1024).await.map_err(|_| "read_limited")?).into_owned();
    Ok((status, text))
}

fn parse(text: &str) -> Result<Value, &'static str> {
    serde_json::from_str(text).map_err(|_| "JSONDecodeError")
}

/// → (ok, Info). ok=None: Anbieter hat keine Guthaben-API (oder Abfrage fehlgeschlagen).
pub async fn check(client: &reqwest::Client, p: &Row) -> (Option<bool>, String) {
    if p.str("api_key_enc").is_empty() {
        return (None, String::new());
    }
    let key = security::decrypt(p.opt_str("api_key_enc"));
    let base_raw = p.str("base_url");
    if p.str("type") == "openrouter" && !p.bool("via_id") {
        // Key nur an den echten OpenRouter-Host (Test-Schalter für Fake-Server ausgenommen).
        if !crate::net::public::base_host_is(base_raw, "openrouter.ai") && !crate::net::public::allow_private() {
            return (None, "Host ist nicht OpenRouter".into());
        }
        let url = format!("{}/credits", base_raw.trim_end_matches('/'));
        let (st, text) = match get_text(client, &url, &key).await {
            Ok(x) => x,
            Err(n) => return (None, n.into()),
        };
        if st != 200 {
            return (None, format!("credits {st}"));
        }
        let j = match parse(&text) {
            Ok(j) => j,
            Err(n) => return (None, n.into()),
        };
        let d = j.get("data").cloned().unwrap_or(Value::Null);
        let rest = match (py_float(d.get("total_credits")), py_float(d.get("total_usage"))) {
            (Ok(a), Ok(b)) => a - b,
            (Err(n), _) | (_, Err(n)) => return (None, n.into()),
        };
        return (Some(rest >= MIN_USD), format!("Guthaben {rest:.2} $"));
    }
    if crate::net::public::base_host_is(base_raw, "deepinfra.com") {
        let (st, text) = match get_text(client, "https://api.deepinfra.com/payment/checklist", &key).await {
            Ok(x) => x,
            Err(n) => return (None, n.into()),
        };
        if st != 200 {
            return (None, format!("checklist {st}"));
        }
        let d = match parse(&text) {
            Ok(j) => j,
            Err(n) => return (None, n.into()),
        };
        let suspended = truthy(d.get("suspended"));
        let info = if suspended {
            let reason = d
                .get("suspend_reason")
                .filter(|v| truthy(Some(*v)))
                .map(py_str)
                .unwrap_or_else(|| "?".into());
            format!("gesperrt: {reason}")
        } else {
            "aktiv".into()
        };
        return (Some(!suspended), info);
    }
    if crate::net::public::base_host_is(base_raw, "api.deepseek.com") {
        let (st, text) = match get_text(client, "https://api.deepseek.com/user/balance", &key).await {
            Ok(x) => x,
            Err(n) => return (None, n.into()),
        };
        if st != 200 {
            return (None, format!("balance {st}"));
        }
        let d = match parse(&text) {
            Ok(j) => j,
            Err(n) => return (None, n.into()),
        };
        // erster USD-Eintrag der balance_infos (Python: next(...)); fehlt total_balance → keine Info
        let bal = d
            .get("balance_infos")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|b| b.get("currency").and_then(Value::as_str) == Some("USD"))
            .map(|b| b.get("total_balance").cloned().unwrap_or(Value::Null));
        let info = match bal {
            Some(Value::Null) | None => String::new(),
            Some(b) => format!("Guthaben {} $", py_str(&b)),
        };
        return (Some(truthy(d.get("is_available"))), info);
    }
    (None, String::new())
}

/// Hat der Anbieter eine Guthaben-API? (Host-Erkennung per geparster URL, kein Substring.)
pub fn has_api(p: &Row) -> bool {
    let base = p.str("base_url");
    (p.str("type") == "openrouter" && !p.bool("via_id"))
        || crate::net::public::base_host_is(base, "deepinfra.com")
        || crate::net::public::base_host_is(base, "api.deepseek.com")
}

/// Schreibt den Guthaben-Status und protokolliert Wechsel (`funds_ok` / `funds_empty`).
pub fn mark(pid: i64, ok: Option<bool>, info: &str) {
    let old = db::q1("SELECT name, funds_ok FROM providers WHERE id=?", &[&pid]);
    let new_ok: Option<i64> = ok.map(|b| b as i64);
    let short: String = info.chars().take(200).collect();
    db::ex(
        "UPDATE providers SET funds_ok=?, funds_info=?, funds_checked=? WHERE id=?",
        &[&new_ok, &short, &db::now(), &pid],
    );
    if let Some(o) = old {
        let prev = o.opt_i64("funds_ok").unwrap_or(1);
        let cur = new_ok.unwrap_or(1);
        if prev != cur {
            let action = if ok == Some(false) { "empty" } else { "ok" };
            db::audit(&format!("funds_{action}"), json!({"provider": o.str("name"), "info": info}), None);
        }
    }
}

/// Einzelnes Konto prüfen und (falls Antwort vorhanden) speichern.
pub async fn refresh(client: &reqwest::Client, pid: i64) {
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]) else {
        return;
    };
    let (ok, info) = check(client, &p).await;
    if ok.is_some() {
        mark(pid, ok, &info);
    }
}

/// Ein Anbieter meldet „kein Guthaben“. Mit Guthaben-API: sofort nachfragen (OpenRouter: das Hauptkonto) → 0.
/// Ohne API: Konto gestaffelt sperren (BLOCK_STEPS) → Sperrdauer in s.
pub fn on_402(client: &reqwest::Client, route: &Row) -> f64 {
    let via = route.opt_i64("via_id").filter(|v| *v != 0);
    let Some(pid) = via.or_else(|| route.opt_i64("provider_id")) else {
        return 0.0;
    };
    let Some(p) = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]) else {
        return 0.0;
    };
    if has_api(&p) {
        if !pending_insert(pid) {
            return 0.0;
        }
        let client = client.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(async move {
                    refresh(&client, pid).await;
                    pending_remove(pid);
                });
            }
            Err(_) => pending_remove(pid),
        }
        return 0.0;
    }
    let now = db::now();
    let secs = next_block(pid, now);
    UNTIL.lock().insert(pid, now + secs);
    mark(pid, Some(false), &format!("402 vom Anbieter (kein Guthaben/Billing) – Pause {} min", (secs / 60.0).round()));
    // pünktlich wieder freigeben (der Tick läuft nur alle CHECK_EVERY s)
    if let Ok(h) = tokio::runtime::Handle::try_current() {
        h.spawn(async move {
            tokio::time::sleep(Duration::from_secs_f64(secs + 0.5)).await;
            release_due(pid);
        });
    }
    secs
}

fn release_due(pid: i64) {
    release_if_due(pid, db::now());
}

/// Ende der laufenden 402-Pause (nur Konten ohne Guthaben-API).
pub fn blocked_until(pid: i64) -> Option<f64> {
    UNTIL.lock().get(&pid).copied()
}

/// Pause zu `now` abgelaufen und Konto noch gesperrt → wieder freigeben. true = freigegeben.
pub fn release_if_due(pid: i64, now: f64) -> bool {
    let due = UNTIL.lock().get(&pid).is_some_and(|u| now >= *u);
    if due && db::q1("SELECT funds_ok FROM providers WHERE id=?", &[&pid]).and_then(|r| r.opt_i64("funds_ok")) == Some(0) {
        UNTIL.lock().remove(&pid);
        mark(pid, None, "erneuter Versuch erlaubt");
        return true;
    }
    false
}

/// Ein Durchlauf über alle aktiven Konten.
pub async fn tick(client: &reqwest::Client) {
    let now = db::now();
    for p in db::q(
        "SELECT * FROM providers WHERE enabled=1 AND api_key_enc IS NOT NULL AND (via_id IS NULL)",
        &[],
    ) {
        let pid = p.i64("id");
        if has_api(&p) {
            let (ok, info) = check(client, &p).await;
            if ok.is_some() {
                mark(pid, ok, &info);
            }
        } else if p.opt_i64("funds_ok") == Some(0) {
            let due = UNTIL.lock().get(&pid).is_some_and(|u| now >= *u);
            if due || now - p.opt_f64("funds_checked").unwrap_or(0.0) > RETRY_S {
                UNTIL.lock().remove(&pid);
                mark(pid, None, "erneuter Versuch erlaubt");
            }
        }
    }
}

/// Hintergrund-Schleife (funds.loop). Nie beenden – Fehler sind in `tick` abgefangen.
pub async fn run_loop(state: AppState) {
    tokio::time::sleep(Duration::from_secs(5)).await;
    loop {
        tick(&state.client).await;
        tokio::time::sleep(Duration::from_secs(CHECK_EVERY)).await;
    }
}
