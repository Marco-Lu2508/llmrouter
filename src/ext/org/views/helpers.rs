//! Gemeinsames für /org: Monats-Parameter, Datenschutz-Schalter, Formularzahlen, Budgets-Anzeige, 404/403.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::core;
use crate::db::{self, Row, RowExt};
use crate::ext::org::Scope;
use crate::ui::ReqInfo;

/// Gültiges `YYYY-MM` (Jahr 2000–2100)? Sonst aktueller Monat.
pub fn month_param(req: &ReqInfo) -> String {
    match req.query_param("m") {
        Some(m) if valid_month(m) => m.to_string(),
        _ => core::month_of(None),
    }
}

pub fn valid_month(m: &str) -> bool {
    let b = m.as_bytes();
    b.len() == 7
        && b[4] == b'-'
        && b.iter().enumerate().all(|(i, c)| i == 4 || c.is_ascii_digit())
        && m[..4].parse::<i64>().is_ok_and(|y| (2000..=2100).contains(&y))
        && m[5..].parse::<i64>().is_ok_and(|mo| (1..=12).contains(&mo))
}

/// Monatsliste, die in `month` endet (aufsteigend).
pub fn months_back(month: &str, n: usize) -> Vec<String> {
    core::month_range(month, n.saturating_sub(1), 0)
}

/// Darf dieser Bereich Einzelpersonen-Kosten zeigen? Einstellung `org_user_detail=0` schaltet das für
/// Nicht-Admin/Nicht-Finanzen aus (Datenschutz/Betriebsrat).
/// Nur anzeigbare Nutzerfelder an Templates (kein Passwort-Hash, keine Session-Epoche, keine Notizen).
pub fn public_user(r: &Row) -> serde_json::Value {
    const KEEP: &[&str] = &[
        "id", "email", "name", "role", "active", "department_id", "dept_src", "auth_source", "created_at",
        "last_login_at", "monthly_cost_limit", "monthly_token_limit",
    ];
    serde_json::Value::Object(r.iter().filter(|(k, _)| KEEP.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
}

/// Datenschutz-Modus: Abteilungen mit weniger Personen zeigen keine Zahlen (sonst wären Summen = Personen-Kosten).
/// 0 = keine Schwelle (Einzelauswertung erlaubt, oder Einstellung `org_min_group` ≤ 1).
pub fn min_group(scope: &Scope) -> i64 {
    if detail_allowed(scope) {
        return 0;
    }
    // Mit Kosten-Datenschutz (`privacy_hide_user_costs`) dürfen Admins/Abteilungsleitungen ihre Abteilungs-Summen
    // sehen, es sei denn `org_min_group` wurde explizit auf >= 2 gesetzt.
    let raw = db::get_setting("org_min_group");
    let v = if raw.trim().is_empty() && crate::ext::org::strict_cost_privacy() {
        0
    } else {
        raw.trim().parse::<i64>().unwrap_or(3)
    };
    if v <= 1 { 0 } else { v.min(1000) }
}

/// Personen in diesen Abteilungen.
pub fn members_in(sub: &[i64]) -> i64 {
    db::q1(&format!("SELECT COUNT(*) n FROM users WHERE department_id IN {}", crate::ext::org::scope::sql_in(sub)), &[])
        .map(|r| r.i64("n"))
        .unwrap_or(0)
}

/// Darf dieser Bereich Einzelpersonen-Kosten sehen?
/// Mit Kosten-Datenschutz (`privacy_hide_user_costs`) NIEMALS — weder Abteilungsleitung noch Finanzen noch Admins
/// (jeder sieht nur seine eigenen Kosten; Abteilungsleitungen ihre Abteilung; Admins alle Abteilungen + Gesamt).
pub fn detail_allowed(scope: &Scope) -> bool {
    if crate::ext::org::strict_cost_privacy() {
        return false;
    }
    scope.admin || scope.finance || db::get_setting("org_user_detail") != "0"
}

pub fn not_found(req: &ReqInfo, u: &Row, s: &crate::security::Session) -> Response {
    crate::pages::error_page(req, Some(u), Some(s), 404, "Nicht gefunden", "Diese Seite gibt es für dich nicht.")
}

pub fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "Kein Zugriff.").into_response()
}

/// Letzter Wert eines Formularfelds (wie `form.get`).
pub fn fget<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str())
}

pub fn fstr(f: &[(String, String)], k: &str) -> String {
    fget(f, k).unwrap_or("").to_string()
}

/// Kosten-Limit aus dem Formular: leer oder 0 → None (kein Limit, so zählt es auch die Prüfung), sonst bis max. Komma erlaubt.
pub fn opt_cost(s: &str, max: f64) -> Result<Option<f64>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.replace(',', ".").parse::<f64>() {
        Ok(v) if v.is_finite() && (0.0..=max).contains(&v) => Ok(Some(v).filter(|v| *v > 0.0)),
        _ => Err("Kosten-Limit ungültig".into()),
    }
}

/// Token-Limit aus dem Formular: leer oder 0 → None, sonst bis max.
pub fn opt_tokens(s: &str, max: i64) -> Result<Option<i64>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.parse::<i64>() {
        Ok(v) if (0..=max).contains(&v) => Ok(Some(v).filter(|v| *v > 0)),
        _ => Err("Token-Limit ungültig".into()),
    }
}

/// Warnschwelle 1–100; leer → bisheriger Wert.
pub fn warn_pct(s: &str, current: i64) -> Result<i64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(if current > 0 { current } else { 80 });
    }
    match t.parse::<i64>() {
        Ok(v) if (1..=100).contains(&v) => Ok(v),
        _ => Err("Warnschwelle muss zwischen 1 und 100 liegen".into()),
    }
}

/// Budget-Anzeige für eine Abteilungszeile + Verbrauch: Auslastung (%) und Warnung ab `budget_warn_pct`.
pub fn budget_view(dept: &Row, cost: f64, tokens: i64) -> Value {
    let lc = dept.opt_f64("monthly_cost_limit").filter(|x| *x > 0.0);
    let lt = dept.opt_i64("monthly_token_limit").filter(|x| *x > 0);
    let warn_at = dept.i64("budget_warn_pct");
    let warn_at = if warn_at > 0 { warn_at } else { 80 };
    let pct = match (lc, lt) {
        (Some(l), _) => Some(cost / l * 100.0),
        (_, Some(l)) => Some(tokens as f64 / l as f64 * 100.0),
        _ => None,
    };
    json!({
        "pct": pct,
        "bar": pct.map(|p| p.min(100.0)),
        "warn": pct.is_some_and(|p| p >= warn_at as f64),
        "limit_cost": lc, "limit_tokens": lt, "warn_pct": warn_at,
    })
}

/// Veränderung zum Vormonat in % (None, wenn der Vormonat 0 war).
pub fn delta_pct(cost: f64, prev: f64) -> Option<f64> {
    (prev > 0.0).then_some((cost - prev) / prev * 100.0)
}

pub fn arr(rows: Vec<Row>) -> Value {
    Value::Array(rows.into_iter().map(Value::Object).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0 heißt in der Prüfung „kein Limit“ und muss deshalb auch hier als entfernt gelten.
    #[test]
    fn zero_is_no_limit() {
        assert_eq!((opt_cost("0", 10.0), opt_cost("0,5", 10.0), opt_cost("", 10.0)), (Ok(None), Ok(Some(0.5)), Ok(None)));
        assert_eq!((opt_tokens("0", 10), opt_tokens("7", 10)), (Ok(None), Ok(Some(7))));
    }
}
