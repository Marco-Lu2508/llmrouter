//! Port von app/billing_sync.py – Tagesabgleich mit den echten Anbieter-Kosten.
//!
//! Regel: Nutzer zahlen, was der Anbieter wirklich berechnet hat – gleich viel oder minimal mehr, nie weniger.
//! Pro Anbieter und Zeitfenster: real (Anbieter-Konto) − ours (bei uns verbuchte Upstream-Kosten) = diff.
//!   diff > 0  → Nachbuchung NUR bei den Nutzern, deren Requests unsicher waren (Abbruch/ohne usage),
//!               gedeckelt auf das, was diese Requests höchstens gekostet haben können. Ein darüber
//!               hinausgehender, unerklärter Rest wird NICHT anteilig auf gemessene Nutzer verteilt
//!               (keine Phantom-Buchungen auf perfekte Messungen) – er wird nur vermerkt und
//!               bleibt zur Prüfung durch den Admin stehen.
//!   diff < 0  → Gutschrift, höchstens bis zur Summe der unsicheren Beträge (gemessene Requests bleiben).
//! Quellen: OpenRouter (Zählerstand GET /key), OpenAI (GET /v1/organization/costs), Anthropic (GET /v1/organizations/cost_report).
//! Jedes Fenster wird genau einmal gebucht.

use std::collections::HashMap;

use indexmap::IndexMap;
use std::sync::LazyLock;
use std::time::Duration;

use parking_lot::Mutex;
use rusqlite::types::Value as SqlVal;
use serde_json::{Value, json};

use crate::core;
use crate::db::{self, Row, RowExt};
use crate::direct_sync::truthy;
use crate::security;
use crate::state::AppState;

pub const MIN_DIFF: f64 = 0.005; // $ – darunter wird nichts gebucht
pub const LAG: f64 = 30.0 * 3600.0; // Tag d frühestens d+1 06:00 UTC abgleichen
const DAYS_BACK: i64 = 10; // so weit zurück offene Tage nachholen
const PRICE_TOL: f64 = 0.15; // unerklärter Rest bis 15 % von ours gilt als Preisabweichung
const CAP_HEADROOM: f64 = 1.25; // Obergrenze für unsichere Requests: voller Preis ohne Cache × 1,25

/// Test-Overrides für die Kosten-API-URLs (OpenAI, Anthropic); Python-Tests nutzen einen Mock-Transport.
static COST_URLS: Mutex<(Option<String>, Option<String>)> = Mutex::new((None, None));

/// Nur für Tests: URLs der Kosten-APIs umlenken (None = Standard).
pub fn set_cost_urls(openai: Option<String>, anthropic: Option<String>) {
    *COST_URLS.lock() = (openai, anthropic);
}

fn openai_costs_url() -> String {
    COST_URLS.lock().0.clone().unwrap_or_else(|| "https://api.openai.com/v1/organization/costs".to_string())
}

fn anthropic_costs_url() -> String {
    COST_URLS.lock().1.clone().unwrap_or_else(|| "https://api.anthropic.com/v1/organizations/cost_report".to_string())
}

/// Python `float(x or 0)` für Zahl-/Zahlstring-Felder.
fn pyfloat(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0.0),
        _ => 0.0,
    }
}

/// Python `math.ceil(v * 1e8 - 1e-6) / 1e8`.
pub fn ceil8(v: f64) -> f64 {
    (v * 1e8 - 1e-6).ceil() / 1e8
}

/// Abgleich-Quelle eines Anbieters. None = keine (dort bleibt der Schätzer für seltene Abbrüche).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    OpenRouter,
    OpenAi,
    Anthropic,
}

/// billing_sync.kind(p). Host-Erkennung per geparster URL (kein Substring-Vergleich).
pub fn kind(p: Option<&Row>) -> Option<Kind> {
    let p = p?;
    let base = p.str("base_url");
    let ty = p.str("type");
    if ty == "openrouter" && p.opt_i64("via_id").unwrap_or(0) == 0 && p.opt_str("api_key_enc").is_some_and(|s| !s.is_empty()) {
        return Some(Kind::OpenRouter);
    }
    if !p.opt_str("billing_key_enc").is_some_and(|s| !s.is_empty()) {
        return None;
    }
    if ty == "openai" && crate::net::public::base_host_is(base, "api.openai.com") {
        return Some(Kind::OpenAi);
    }
    if ty == "anthropic" && crate::net::public::base_host_is(base, "api.anthropic.com") {
        return Some(Kind::Anthropic);
    }
    None
}

/// Cache für `has_daily`: provider_id → (Zeitpunkt, Ergebnis), 5 min gültig.
static KIND_CACHE: LazyLock<Mutex<HashMap<i64, (f64, bool)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Test-Hilfe: Cache leeren (Python `bs._kind_cache.clear()`).
pub fn clear_kind_cache() {
    KIND_CACHE.lock().clear();
}

/// billing_sync.has_daily(route): wird dieser (direkte) Anbieter täglich mit seinem Konto abgeglichen?
/// Dann bei Abbrüchen nichts schätzen. Unter-Anbieter von OpenRouter zählen über den Eltern-Zugang.
pub fn has_daily(route: &crate::core::Route) -> bool {
    let pid = route.provider_id;
    if pid == 0 {
        return false;
    }
    let now = core::now_ts();
    if let Some((t, v)) = KIND_CACHE.lock().get(&pid).copied()
        && now - t < 300.0
    {
        return v;
    }
    let mut p = db::q1("SELECT * FROM providers WHERE id=?", &[&pid]);
    if let Some(via) = p.as_ref().and_then(|p| p.opt_i64("via_id")).filter(|v| *v != 0) {
        p = db::q1("SELECT * FROM providers WHERE id=?", &[&via]);
    }
    let k = kind(p.as_ref()).is_some();
    KIND_CACHE.lock().insert(pid, (now, k));
    k
}

/// OpenRouter-Zählerstand (GET /key). None bei HTTP-Fehler/fehlendem Feld.
/// Der Key geht nur an den echten OpenRouter-Host (Test-Schalter für Fake-Server ausgenommen).
async fn or_total(client: &reqwest::Client, p: &Row) -> Option<f64> {
    if !crate::net::public::base_host_is(p.str("base_url"), "openrouter.ai") && !crate::net::public::allow_private() {
        return None;
    }
    let url = p.str("base_url").trim_end_matches('/').to_string() + "/key";
    let key = security::decrypt(p.opt_str("api_key_enc"));
    let r = client
        .get(&url)
        .header("Authorization", format!("Bearer {key}"))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .ok()?;
    if r.status().as_u16() != 200 {
        return None;
    }
    let raw = crate::proxy::util::read_limited(r, 4 * 1024 * 1024).await.ok()?;
    let d: Value = serde_json::from_slice(&raw).ok()?;
    let usage = d.get("data").and_then(|x| x.get("usage"));
    Some(pyfloat(usage))
}

/// OpenRouter-Zählerstände speichern (stündlich). Aus zwei Ständen ergibt sich exakt, was dazwischen anfiel.
pub async fn meter_tick(client: &reqwest::Client) -> i64 {
    let mut n = 0;
    let provs = db::q(
        "SELECT * FROM providers WHERE type='openrouter' AND via_id IS NULL AND enabled=1 AND api_key_enc IS NOT NULL",
        &[],
    );
    for p in provs {
        if let Some(tot) = or_total(client, &p).await {
            db::ex(
                "INSERT INTO provider_meter(provider_id, ts, total) VALUES(?,?,?)",
                &[&p.i64("id"), &core::now_ts(), &tot],
            );
            n += 1;
        }
    }
    n
}

/// OpenAI-Kosten eines Tages (GET /v1/organization/costs, Admin-Key). Fehler → Err mit Python-Text.
async fn openai_day(client: &reqwest::Client, p: &Row, d0: i64, d1: i64) -> Result<f64, String> {
    let key = security::decrypt(p.opt_str("billing_key_enc"));
    let url = format!("{}?start_time={d0}&end_time={d1}&bucket_width=1d&limit=1", openai_costs_url());
    let r = client
        .get(&url)
        .header("Authorization", format!("Bearer {key}"))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("HTTPError: {e}"))?;
    let status = r.status().as_u16();
    let raw = crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await.map_err(|e| format!("HTTPError: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    if status != 200 {
        let head: String = text.chars().take(200).collect();
        return Err(format!("RuntimeError: OpenAI /organization/costs {status}: {head}"));
    }
    let d: Value = serde_json::from_str(&text).map_err(|e| format!("JSONDecodeError: {e}"))?;
    let mut tot = 0.0;
    for b in d.get("data").and_then(Value::as_array).cloned().unwrap_or_default() {
        for res in b.get("results").and_then(Value::as_array).cloned().unwrap_or_default() {
            let a = res.get("amount").cloned().unwrap_or(Value::Null);
            tot += match &a {
                Value::Object(o) => pyfloat(o.get("value")),
                other => pyfloat(Some(other)),
            };
        }
    }
    Ok(tot)
}

/// UNSICHER: Requests ohne gemessene Kosten (Abbruch, Schätzung, Fehler mit Kosten).
const UNSURE: &str = "(u.cost_src IN ('pending','pending_day','est') OR u.status=499 OR (u.status>=400 AND u.cost>0))";

/// Aufschlag für OpenRouter-Gebühr (1 + fee_pct/100); direkte Anbieter ohne Gebühr.
/// Nutzt die EINZIGE `fee_pct`-Definition (`core::cost::fee_pct`, Standard 5,5 %, Klemmung 0–50 %) –
/// vorher nahm diese Stelle den Rohwert aus der DB (NULL → 0 %), was den Abgleich systematisch
/// gegen die sonst übliche 5,5-%-Gebühr verzog.
fn fee(p: &Row) -> f64 {
    if p.str("type") == "openrouter" {
        1.0 + crate::core::cost::fee_pct(p.opt_f64("fee_pct")) / 100.0
    } else {
        1.0
    }
}

/// SQL-Filter für die usage-Zeilen, die über diesen Anbieter(-Key) liefen (Python `_scope`).
fn scope(p: &Row) -> (&'static str, Vec<SqlVal>) {
    let id = SqlVal::Integer(p.i64("id"));
    if p.str("type") == "openrouter" {
        (
            "u.route_id IN (SELECT r.id FROM routes r JOIN providers pp ON pp.id=r.provider_id WHERE pp.id=? OR pp.via_id=?)",
            vec![id.clone(), id],
        )
    } else {
        ("u.route_id IN (SELECT id FROM routes WHERE provider_id=?)", vec![id])
    }
}

/// Parametrisierte Abfrage mit owned Parametern.
fn qp(sql: &str, args: &[SqlVal]) -> Vec<Row> {
    let ps: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
    db::q(sql, &ps)
}

/// Wie `qp`, aber nur die erste Zeile.
fn qp1(sql: &str, args: &[SqlVal]) -> Option<Row> {
    let ps: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
    db::q1(sql, &ps)
}

/// Bei uns verbuchte Upstream-Kosten im Fenster, ohne OpenRouter-Gebühr (wie das Anbieter-Konto zählt).
pub fn ours(p: &Row, t0: f64, t1: f64) -> f64 {
    let (w, mut a) = scope(p);
    a.push(SqlVal::Real(t0));
    a.push(SqlVal::Real(t1));
    let sum = qp1(
        &format!("SELECT SUM(COALESCE(u.upstream_cost, u.cost)) s FROM usage u WHERE {w} AND u.ts>=? AND u.ts<? AND u.model!='manual'"),
        &a,
    )
    .and_then(|r| r.opt_f64("s"))
    .unwrap_or(0.0);
    let booked = qp1(
        "SELECT SUM(cost) s FROM usage WHERE model='manual' AND cost_src='reconcile' AND provider=? AND ts>=? AND ts<?",
        &[SqlVal::Text(p.str("name").to_string()), SqlVal::Real(t0), SqlVal::Real(t1)],
    )
    .and_then(|r| r.opt_f64("s"))
    .unwrap_or(0.0);
    (sum + booked) / fee(p)
}

/// Eine unsichere Usage-Zeile (für Obergrenze und Verteilung).
struct Unsure {
    user_id: i64,
    cost: f64,
    prompt_tokens: f64,
    prompt_est: f64,
    completion_tokens: f64,
    price_in: f64,
    price_out: f64,
    /// Bereits verbuchte Tool-Gebühren dieser Zeile (E10): Teil von `cost`, aber die
    /// Obergrenze muss sie als eigenen, plausiblen Anteil mitzählen (Token-Cap allein
    /// unterschätzt Zeilen mit Gebühren systematisch).
    fees: f64,
}

/// Unsichere Requests im Fenster laden.
fn unsure_rows(p: &Row, t0: f64, t1: f64) -> Vec<Unsure> {
    let (w, mut a) = scope(p);
    a.push(SqlVal::Real(t0));
    a.push(SqlVal::Real(t1));
    let rows = qp(
        &format!(
            "SELECT u.user_id, u.cost, u.prompt_tokens, u.prompt_est, u.completion_tokens, r.price_in, r.price_out, \
             COALESCE(u.fee_cost, 0) AS fee_cost \
             FROM usage u JOIN routes r ON r.id=u.route_id WHERE {w} AND u.ts>=? AND u.ts<? AND u.model!='manual' AND {UNSURE}"
        ),
        &a,
    );
    let f = |r: &Row, k: &str| r.opt_f64(k).unwrap_or(0.0);
    rows.iter()
        .map(|r| Unsure {
            user_id: r.i64("user_id"),
            cost: f(r, "cost"),
            prompt_tokens: f(r, "prompt_tokens"),
            prompt_est: f(r, "prompt_est"),
            completion_tokens: f(r, "completion_tokens"),
            price_in: f(r, "price_in"),
            price_out: f(r, "price_out"),
            fees: f(r, "fee_cost"),
        })
        .collect()
}

/// Nachbuchung/Gutschrift je Nutzer als Buchungszeile (Aktivität zeigt sie als „Buchung“). users: uid → Betrag ohne Gebühr.
fn book(p: &Row, users: &IndexMap<i64, f64>, t_book: f64, label: &str) -> f64 {
    let f = fee(p);
    let mut tot = 0.0;
    for (uid, amt0) in users {
        let amt = if *amt0 > 0.0 { ceil8(amt0 * f) } else { -ceil8(-amt0 * f) };
        if amt.abs() < 1e-8 {
            continue;
        }
        let sign = if amt > 0.0 { '+' } else { '−' };
        let mut kw = db::Row::new();
        kw.insert("ts".into(), json!(t_book));
        kw.insert("user_id".into(), json!(uid));
        kw.insert("model".into(), json!("manual"));
        kw.insert("provider".into(), json!(p.str("name")));
        kw.insert("prompt_tokens".into(), json!(0));
        kw.insert("completion_tokens".into(), json!(0));
        kw.insert("cost".into(), json!(amt));
        kw.insert("status".into(), json!(200));
        kw.insert("route_why".into(), json!("reconcile"));
        kw.insert("cost_src".into(), json!("reconcile"));
        kw.insert("error".into(), json!(format!("Anbieter-Abgleich {label}: {sign}{:.4} $", amt.abs())));
        core::record_usage(kw);
        tot += amt;
    }
    tot
}

/// Anthropic-Kosten eines Tages (GET /v1/organizations/cost_report, Admin-Key). Nur USD zählt; Betrag in Cent.
async fn anthropic_day(client: &reqwest::Client, p: &Row, d0: i64, d1: i64) -> Result<f64, String> {
    let iso = |t: i64| {
        chrono::DateTime::from_timestamp(t, 0)
            .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_default()
    };
    let key = security::decrypt(p.opt_str("billing_key_enc"));
    let url = format!("{}?starting_at={}&ending_at={}&bucket_width=1d", anthropic_costs_url(), iso(d0), iso(d1));
    let r = client
        .get(&url)
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01")
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("HTTPError: {e}"))?;
    let status = r.status().as_u16();
    let raw = crate::proxy::util::read_limited(r, 8 * 1024 * 1024).await.map_err(|e| format!("HTTPError: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    if status != 200 {
        let head: String = text.chars().take(200).collect();
        return Err(format!("RuntimeError: Anthropic /cost_report {status}: {head}"));
    }
    let d: Value = serde_json::from_str(&text).map_err(|e| format!("JSONDecodeError: {e}"))?;
    let mut tot = 0.0;
    for b in d.get("data").and_then(Value::as_array).cloned().unwrap_or_default() {
        for res in b.get("results").and_then(Value::as_array).cloned().unwrap_or_default() {
            let a = res.get("amount").cloned().unwrap_or(Value::Null);
            let (v, cur) = match &a {
                Value::Object(o) => (
                    pyfloat(o.get("value")),
                    o.get("currency").filter(|c| truthy(Some(c))).and_then(Value::as_str).unwrap_or("USD").to_string(),
                ),
                other => (
                    pyfloat(Some(other)),
                    res.get("currency").filter(|c| truthy(Some(c))).and_then(Value::as_str).unwrap_or("USD").to_string(),
                ),
            };
            if cur.to_uppercase() == "USD" {
                tot += v / 100.0;
            }
        }
    }
    Ok(tot)
}

/// Ein Fenster abgleichen und buchen. → Ergebnis (real, ours, diff, booked, note).
pub fn settle(p: &Row, t0: f64, t1: f64, real: f64, label: &str) -> Value {
    let our = ours(p, t0, t1);
    let diff = real - our;
    let mut out = json!({"real": real, "ours": our, "diff": diff, "booked": 0.0, "note": ""});
    if diff.abs() < MIN_DIFF {
        out["note"] = json!("passt");
        return out;
    }
    let un = unsure_rows(p, t0, t1);
    let t_book = t1 - 1.0;
    let booked: f64;
    let note: String;
    if diff > 0.0 {
        // Obergrenze: was die unsicheren Requests höchstens gekostet haben können.
        // E10: Gebührenanteil (fee_cost) gehört zur Obergrenze – sonst bleibt der
        // Gebührenanteil unsicherer Zeilen als „nicht erklärbar" ungebucht.
        let f = fee(p);
        let cap: f64 = un
            .iter()
            .map(|r| {
                let tok = r.prompt_tokens.max(r.prompt_est);
                let full = (tok * r.price_in + r.completion_tokens * r.price_out) / 1e6 * CAP_HEADROOM
                    + r.fees / f.max(1e-9);
                (full - r.cost / f).max(0.0)
            })
            .sum();
        let part = diff.min(cap);
        let mut users: IndexMap<i64, f64> = IndexMap::new();
        if part > 0.0 {
            // Gewicht je Nutzer: Prompt-Preis × Prompt-Tokens
            let mut w: IndexMap<i64, f64> = IndexMap::new();
            for r in &un {
                let tok = if r.prompt_est != 0.0 { r.prompt_est } else { r.prompt_tokens };
                *w.entry(r.user_id).or_insert(0.0) += (tok * r.price_in / 1e6).max(1e-9);
            }
            let s: f64 = w.values().sum();
            for (uid, x) in &w {
                *users.entry(*uid).or_insert(0.0) += part * x / s;
            }
        }
        let rest = diff - part;
        let mut notes: Vec<String> = Vec::new();
        if rest >= MIN_DIFF {
            // P0: Der unerklärte Rest wird NICHT pro-rata auf gemessene (perfekte) Nutzer verteilt.
            // Phantom-Manual-Buchungen auf korrekt gemessene Requests würden die Abrechnung
            // verfälschen und underminieren das Vertrauen in die Messung. Der Rest wird nur
            // vermerkt (provider_days.note + Audit) und bleibt zur Admin-Prüfung stehen.
            if rest <= PRICE_TOL * our.max(1e-9) {
                notes.push(format!(
                    "{rest:.4} $ unerklärte Preisabweichung – NICHT verteilt, Admin-Prüfung nötig (gemessene Requests unverändert)"
                ));
                db::audit(
                    "billing_sync_unexplained",
                    json!({"provider": p.str("name"), "real": real, "ours": our, "diff": diff, "rest": rest, "label": label}),
                    None,
                );
            } else {
                notes.push(format!("{rest:.4} $ nicht erklärbar (Key woanders benutzt?) – nicht auf Nutzer verteilt"));
                db::audit(
                    "billing_sync_unexplained",
                    json!({"provider": p.str("name"), "real": real, "ours": our, "diff": diff, "rest": rest, "label": label}),
                    None,
                );
            }
        }
        booked = book(p, &users, t_book, label);
        note = if notes.is_empty() { "nachgebucht".into() } else { notes.join("; ") };
    } else {
        // Gutschrift: höchstens bis zur Summe der unsicheren Beträge
        let credit = (-diff).min(un.iter().map(|r| r.cost / fee(p)).sum());
        let mut users: IndexMap<i64, f64> = IndexMap::new();
        let s: f64 = un.iter().map(|r| r.cost).sum();
        if credit > 0.0 && s > 0.0 {
            for r in &un {
                *users.entry(r.user_id).or_insert(0.0) -= credit * r.cost / s;
            }
        }
        booked = book(p, &users, t_book, label);
        let kept = -diff - credit;
        note = "gutgeschrieben".to_string() + &if kept >= MIN_DIFF {
            format!("; {kept:.4} $ unter Listenpreis bleiben (gemessene Requests)")
        } else {
            String::new()
        };
    }
    out["booked"] = json!(booked);
    out["note"] = json!(note);
    out
}

/// Tagesabgleich eines Fensters in provider_days speichern (idempotent per INSERT OR REPLACE).
fn save(pid: i64, day: &str, r: &Value) {
    db::ex(
        "INSERT OR REPLACE INTO provider_days(provider_id, day, real, ours, diff, booked, note, done_at) VALUES(?,?,?,?,?,?,?,?)",
        &[
            &pid,
            &day,
            &r.get("real").and_then(Value::as_f64),
            &r.get("ours").and_then(Value::as_f64),
            &r.get("diff").and_then(Value::as_f64),
            &r.get("booked").and_then(Value::as_f64),
            &r.get("note").and_then(Value::as_str),
            &core::now_ts(),
        ],
    );
}

/// Erster Zählerstand ab t (höchstens 2 h danach).
fn meter_at(pid: i64, t: f64) -> Option<Row> {
    db::q1(
        "SELECT ts, total FROM provider_meter WHERE provider_id=? AND ts>=? AND ts<? ORDER BY ts LIMIT 1",
        &[&pid, &t, &(t + 7200.0)],
    )
}

/// Alle fälligen Tage aller Anbieter mit Quelle abgleichen. Idempotent (provider_days).
pub async fn run_once(client: &reqwest::Client, now: Option<f64>) -> Vec<(String, String, Value)> {
    let now = now.unwrap_or_else(core::now_ts);
    let mut done = Vec::new();
    let today0 = (now / 86400.0).floor() as i64 * 86400;
    for p in db::q("SELECT * FROM providers WHERE enabled=1", &[]) {
        let Some(k) = kind(Some(&p)) else { continue };
        for back in (1..=DAYS_BACK).rev() {
            let d0 = today0 - back * 86400;
            let d1 = d0 + 86400;
            let day = chrono::DateTime::from_timestamp(d0, 0)
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_default();
            if now < d1 as f64 + LAG {
                continue;
            }
            let pid = p.i64("id");
            if db::q1("SELECT 1 FROM provider_days WHERE provider_id=? AND day=?", &[&pid, &day]).is_some() {
                continue;
            }
            let label = format!("{} {}", p.opt_str("label").filter(|s| !s.is_empty()).unwrap_or(p.str("name")), chrono::DateTime::from_timestamp(d0, 0).map(|d| d.format("%d.%m.").to_string()).unwrap_or_default());
            let r = match k {
                Kind::OpenRouter => {
                    let a = meter_at(pid, d0 as f64);
                    let b = meter_at(pid, d1 as f64);
                    let (Some(a), Some(b)) = (a, b) else {
                        if now - d1 as f64 > 3.0 * 86400.0 {
                            save(pid, &day, &json!({"note": "keine Zählerstände"}));
                        }
                        continue;
                    };
                    let (ta, tb) = (a.f64("ts"), b.f64("ts"));
                    let (ua, ub) = (a.f64("total"), b.f64("total"));
                    settle(&p, ta, tb, ub - ua, &label)
                }
                Kind::OpenAi => match openai_day(client, &p, d0, d1).await {
                    Ok(v) => settle(&p, d0 as f64, d1 as f64, v, &label),
                    Err(e) => {
                        db::audit("billing_sync_error", json!({"provider": p.str("name"), "day": day, "error": crate::proxy::util::redact_cut(&e, 300)}), None);
                        continue;
                    }
                },
                Kind::Anthropic => match anthropic_day(client, &p, d0, d1).await {
                    Ok(v) => settle(&p, d0 as f64, d1 as f64, v, &label),
                    Err(e) => {
                        db::audit("billing_sync_error", json!({"provider": p.str("name"), "day": day, "error": crate::proxy::util::redact_cut(&e, 300)}), None);
                        continue;
                    }
                },
            };
            save(pid, &day, &r);
            let booked = r.get("booked").and_then(Value::as_f64).unwrap_or(0.0);
            if booked.abs() > 0.0 {
                db::audit(
                    "billing_sync",
                    json!({"provider": p.str("name"), "day": day,
                            "real": round6(&r, "real"), "ours": round6(&r, "ours"), "diff": round6(&r, "diff"), "booked": round6(&r, "booked"),
                            "note": r.get("note")}),
                    None,
                );
            }
            done.push((p.str("name").to_string(), day, r));
        }
    }
    done
}

/// Python `round(x, 6)` für ein Feld.
fn round6(r: &Value, k: &str) -> f64 {
    let x = r.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    (x * 1e6).round() / 1e6
}

/// Hintergrund-Schleife: Zählerstände stündlich, Tagesabgleich stündlich. Erste Runde nach 60 s.
pub async fn run_loop(state: AppState) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    let client = state.0.client.clone();
    loop {
        meter_tick(&client).await;
        let _ = run_once(&client, None).await;
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

