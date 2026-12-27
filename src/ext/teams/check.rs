//! Durchsetzung (vom Proxy aufgerufen) + Usage-Hook + Team-Helfer (Python: teams.py, Abschnitt „Durchsetzung“).
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard};

use serde_json::Value;

use super::{OK_ROWS, TEAM_ROWS};
use crate::core;
use crate::db::{self, Row, RowExt};

const CACHE_TTL: f64 = 5.0;
const KEYTEAM_TTL: f64 = 60.0;

/// (Zeitstempel, Monat, Team-Zeile, Kosten, Tokens) je Team.
#[derive(Clone)]
pub struct TeamState {
    ts: f64,
    month: String,
    team: Option<Row>,
    cost: f64,
    tokens: i64,
}

#[derive(Default)]
struct Caches {
    team: HashMap<i64, TeamState>,
    /// (team_id, user_id) → (ts, Rolle)
    member: HashMap<(i64, i64), (f64, Option<String>)>,
    /// key_id → (ts, team_id)
    keyteam: HashMap<i64, (f64, Option<i64>)>,
}

static CACHE: LazyLock<Mutex<Caches>> = LazyLock::new(|| Mutex::new(Caches::default()));
static INDEX_OK: AtomicBool = AtomicBool::new(false);

fn caches() -> MutexGuard<'static, Caches> {
    CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Nutzungszahlen eines Teams in einem Monat (Python: team_usage).
pub struct TeamUsage {
    pub cost: f64,
    pub tokens: i64,
    pub requests: i64,
}

/// Index auf usage(team_id, month) – erst nach der Migration möglich (SCHEMA läuft vor MIGRATIONS).
pub fn ensure_index() {
    if INDEX_OK.load(Ordering::Relaxed) {
        return;
    }
    if db::try_ex("CREATE INDEX IF NOT EXISTS idx_usage_team_month ON usage(team_id, month)", &[]).is_ok() {
        INDEX_OK.store(true, Ordering::Relaxed);
    }
}

pub fn team_usage(tid: i64, month: Option<&str>) -> TeamUsage {
    ensure_index();
    let m = month.map(str::to_string).unwrap_or_else(|| core::month_of(None));
    let sql = format!(
        "SELECT COALESCE(SUM(cost),0) c, COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n FROM usage \
         WHERE {TEAM_ROWS} AND month=? AND {OK_ROWS}"
    );
    match db::q1(&sql, &[&tid, &tid, &m]) {
        Some(r) => TeamUsage { cost: r.f64("c"), tokens: r.i64("t"), requests: r.i64("n") },
        None => TeamUsage { cost: 0.0, tokens: 0, requests: 0 },
    }
}

/// Rolle eines Nutzers im Team, None wenn kein Mitglied.
pub fn member_role(tid: i64, uid: i64) -> Option<String> {
    db::q1("SELECT role FROM team_members WHERE team_id=? AND user_id=?", &[&tid, &uid])
        .and_then(|r| r.opt_str("role").map(str::to_string))
}

/// Anzahl der Owner eines Teams.
pub fn owners(tid: i64) -> i64 {
    db::q1("SELECT COUNT(*) n FROM team_members WHERE team_id=? AND role='owner'", &[&tid]).map(|r| r.i64("n")).unwrap_or(0)
}

/// Cache leeren (ganz oder für ein Team) – nach jeder Änderung an Team/Mitgliedern.
pub fn invalidate(tid: Option<i64>) {
    let mut c = caches();
    match tid {
        None => {
            c.team.clear();
            c.member.clear();
            c.keyteam.clear();
        }
        Some(t) => {
            c.team.remove(&t);
            c.member.retain(|k, _| k.0 != t);
        }
    }
}

/// Team-Zuordnung eines Keys aus dem Cache entfernen (nach Key-Neuanlage).
pub fn forget_key_team(kid: i64) {
    caches().keyteam.remove(&kid);
}

fn now() -> f64 {
    db::now()
}

/// Team-Zustand mit 5-s-Cache; neu berechnet bei Monatswechsel.
pub fn team_state(tid: i64) -> TeamState {
    let now = now();
    let month = core::month_of(None);
    if let Some(c) = caches().team.get(&tid).cloned()
        && now - c.ts < CACHE_TTL && c.month == month {
            return c;
        }
    let team = db::q1("SELECT id, name, monthly_cost_limit, monthly_token_limit FROM teams WHERE id=?", &[&tid]);
    let (cost, tokens) = if team.is_some() {
        let u = team_usage(tid, Some(&month));
        (u.cost, u.tokens)
    } else {
        (0.0, 0)
    };
    let st = TeamState { ts: now, month, team, cost, tokens };
    let mut c = caches();
    if c.team.len() > 5000 {
        c.team.clear();
    }
    c.team.insert(tid, st.clone());
    st
}

/// Mitgliedschaft mit 5-s-Cache (None = kein Mitglied).
fn member_cached(tid: i64, uid: i64) -> Option<String> {
    let now = now();
    if let Some((ts, role)) = caches().member.get(&(tid, uid)).cloned()
        && now - ts < CACHE_TTL {
            return role;
        }
    let role = member_role(tid, uid);
    let mut c = caches();
    if c.member.len() > 20000 {
        c.member.clear();
    }
    c.member.insert((tid, uid), (now, role.clone()));
    role
}

/// Tausenderpunkte wie Python `f"{v:,}".replace(",", ".")`.
pub fn fmt_tok(v: i64) -> String {
    let digits = v.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(ch);
    }
    if v < 0 { format!("-{out}") } else { out }
}

/// Team-Budget-Daten für atomare Reservierungsprüfung: (cost_limit, token_limit, used_cost, used_tokens).
pub fn team_limits(tid: i64) -> Option<(Option<f64>, Option<i64>, f64, i64)> {
    let st = team_state(tid);
    let team = st.team?;
    let lc = team.opt_f64("monthly_cost_limit").filter(|x| *x != 0.0);
    let lt = team.opt_i64("monthly_token_limit").filter(|x| *x != 0);
    Some((lc, lt, st.cost, st.tokens))
}

/// → (ok, http_status, meldung). Für Keys mit team_id: Team existiert, Nutzer ist noch Mitglied, Key nicht vom Team
/// gesperrt, Team-Monatsbudget (Kosten und/oder Tokens, laufender Monat) nicht erreicht. Andere Keys: (true, 200, "").
pub fn check(key: &Row, user: &Row) -> (bool, u16, String) {
    let tid = key.i64("team_id");
    if tid == 0 {
        return (true, 200, String::new());
    }
    if key.bool("team_disabled") {
        return (false, 403, "Key wurde vom Team deaktiviert".into());
    }
    let st = team_state(tid);
    let Some(team) = st.team else {
        return (false, 403, "Team existiert nicht mehr".into());
    };
    let uid = if user.i64("id") != 0 { user.i64("id") } else { key.i64("user_id") };
    if uid != 0 && member_cached(tid, uid).is_none() {
        return (false, 403, "Kein Mitglied dieses Teams mehr".into());
    }
    let (in_cost, in_tok) = core::limits::team_inflight(tid);
    if let Some(lc) = team.opt_f64("monthly_cost_limit").filter(|x| *x != 0.0)
        && st.cost + in_cost >= lc {
            return (false, 429, format!("Team-Budget erreicht ({:.2} / {:.2} $)", st.cost + in_cost, lc));
        }
    if let Some(lt) = team.opt_i64("monthly_token_limit").filter(|x| *x != 0)
        && st.tokens + in_tok >= lt {
            return (false, 429, format!("Team-Budget erreicht ({} / {} Tokens)", fmt_tok(st.tokens + in_tok), fmt_tok(lt)));
        }
    (true, 200, String::new())
}

/// Team eines Keys (60-s-Cache).
fn key_team(key_id: i64) -> Option<i64> {
    let now = now();
    if let Some((ts, tid)) = caches().keyteam.get(&key_id).copied()
        && now - ts < KEYTEAM_TTL {
            return tid;
        }
    let tid = db::q1("SELECT team_id FROM api_keys WHERE id=?", &[&key_id]).and_then(|r| r.opt_i64("team_id"));
    let mut c = caches();
    if c.keyteam.len() > 20000 {
        c.keyteam.clear();
    }
    c.keyteam.insert(key_id, (now, tid));
    tid
}

/// Falsy-Zahl aus JSON (None/0/fehlend → None), wie Python `x or 0`.
fn truthy_i64(v: Option<&Value>) -> Option<i64> {
    v.and_then(|x| x.as_i64()).filter(|n| *n != 0)
}

/// teams.on_usage(kw): Team-Zuordnung der Usage-Zeile setzen und den Team-Zähler fortschreiben.
pub fn on_usage(kw: &Value) {
    let (Some(key_id), Some(row_id)) = (truthy_i64(kw.get("key_id")), truthy_i64(kw.get("id"))) else {
        return;
    };
    let Some(tid) = key_team(key_id) else {
        return;
    };
    db::ex("UPDATE usage SET team_id=? WHERE id=?", &[&tid, &row_id]);
    let st = kw.get("status").and_then(Value::as_i64);
    let completion = kw.get("completion_tokens").and_then(Value::as_i64).unwrap_or(0);
    let counted = matches!(st, Some(s) if s < 400) || completion > 0;
    let month = kw.get("month").and_then(Value::as_str).unwrap_or("");
    let mut c = caches();
    if let Some(e) = c.team.get_mut(&tid)
        && e.month == month && counted {
            e.cost += kw.get("cost").and_then(Value::as_f64).unwrap_or(0.0);
            e.tokens += kw.get("prompt_tokens").and_then(Value::as_i64).unwrap_or(0) + completion;
        }
}
