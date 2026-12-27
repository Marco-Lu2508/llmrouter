//! Abteilungsbudgets: Verbrauch einer Abteilung inkl. Unterabteilungen im laufenden Monat (5-s-Cache) und Prüfung
//! vor jedem Request (Abteilung des Nutzers und alle übergeordneten Abteilungen mit Limit).
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

use serde_json::Value;

use super::model;
use super::scope::sql_in;
use crate::core;
use crate::db::{self, RowExt};

const TTL: f64 = 5.0;
/// Abgerechnet werden nur Zeilen mit Status < 400 oder Completion-Tokens (wie core::month_usage).
pub const OK_ROWS: &str = "(status<400 OR completion_tokens>0)";

static INDEX_OK: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DeptUsage {
    pub cost: f64,
    pub tokens: i64,
    pub requests: i64,
}

/// (Abteilung, Monat) → (Zeitpunkt, Verbrauch)
type UsageCache = HashMap<(i64, String), (f64, DeptUsage)>;

static CACHE: LazyLock<Mutex<UsageCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Index auf usage(department_id, month) – erst nach der Migration möglich.
pub fn ensure_index() {
    if INDEX_OK.load(Ordering::Relaxed) {
        return;
    }
    if db::try_ex("CREATE INDEX IF NOT EXISTS lr_usage_dept_month ON usage(department_id, month, status, cost)", &[]).is_ok() {
        INDEX_OK.store(true, Ordering::Relaxed);
    }
}

/// Verbrauch einer Menge von Abteilungen in einem Monat (ohne Cache).
pub fn usage_of(depts: &[i64], month: &str) -> DeptUsage {
    ensure_index();
    let sql = format!(
        "SELECT COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n FROM usage \
         WHERE department_id IN {} AND month=? AND {OK_ROWS}",
        sql_in(depts)
    );
    db::q1(&sql, &[&month]).map(|r| DeptUsage { cost: r.f64("c"), tokens: r.i64("t"), requests: r.i64("n") }).unwrap_or_default()
}

/// Verbrauch einer Abteilung inkl. Unterabteilungen (5-s-Cache).
pub fn subtree_usage(dept: i64, month: &str) -> DeptUsage {
    let now = db::now();
    let k = (dept, month.to_string());
    if let Some((ts, u)) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&k).copied()
        && now - ts < TTL
    {
        return u;
    }
    let u = usage_of(&model::subtree(dept), month);
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if c.len() > 5000 {
        c.clear();
    }
    c.insert(k, (now, u));
    u
}

pub fn invalidate() {
    CACHE.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// Ist das Budget der Abteilung oder einer übergeordneten erschöpft (inkl. laufender In-Flight-Reservierungen)? → Meldung.
pub fn exceeded(dept: i64) -> Option<String> {
    exceeded_with(dept, 0.0, 0)
}

/// Wie `exceeded`, prüft zusätzlich `add_cost`/`add_tok` für einen neuen Request.
pub fn exceeded_with(dept: i64, add_cost: f64, add_tok: i64) -> Option<String> {
    let month = core::month_of(None);
    for d in model::ancestors(dept) {
        let Some(r) = model::get(d) else { continue };
        let lc = r.opt_f64("monthly_cost_limit").filter(|x| *x > 0.0);
        let lt = r.opt_i64("monthly_token_limit").filter(|x| *x > 0);
        if lc.is_none() && lt.is_none() {
            continue;
        }
        let u = subtree_usage(d, &month);
        let (in_c, in_t) = core::limits::dept_inflight(d);
        if let Some(lc) = lc
            && u.cost + in_c + add_cost >= lc
        {
            return Some(format!("Budget der Abteilung „{}“ für diesen Monat erreicht ({:.2} / {:.2} $)", r.str("name"), u.cost + in_c, lc));
        }
        if let Some(lt) = lt
            && u.tokens + in_t + add_tok >= lt
        {
            return Some(format!("Token-Budget der Abteilung „{}“ für diesen Monat erreicht", r.str("name")));
        }
    }
    None
}

/// Nach jedem record_usage: Cache-Einträge der betroffenen Abteilung fortschreiben (sonst bis zu 5 s alt).
pub fn on_usage(kw: &Value) {
    let Some(d) = kw.get("department_id").and_then(Value::as_i64) else {
        return;
    };
    let st = kw.get("status").and_then(Value::as_i64);
    let completion = kw.get("completion_tokens").and_then(Value::as_i64).unwrap_or(0);
    if !(matches!(st, Some(s) if s < 400) || completion > 0) {
        return;
    }
    let month = kw.get("month").and_then(Value::as_str).unwrap_or("").to_string();
    let cost = kw.get("cost").and_then(Value::as_f64).unwrap_or(0.0);
    let tokens = kw.get("prompt_tokens").and_then(Value::as_i64).unwrap_or(0) + completion;
    let anc = model::ancestors(d);
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    for a in anc {
        if let Some((_, u)) = c.get_mut(&(a, month.clone())) {
            u.cost += cost;
            u.tokens += tokens;
            u.requests += 1;
        }
    }
}
