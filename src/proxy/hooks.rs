//! Erweiterungs-Hooks im Proxy-Pfad (Python: `ext.hook(...)`): `api_extra.inference_block`, `teams.check`, `gw_guard.check_input`.
use serde_json::Value;

use crate::db::Row;
use crate::state::AppState;

/// Fehlertext, wenn `key` ein Management-Key ist (→ keine Modell-Requests), sonst None.
pub fn inference_block(key: &Row) -> Option<&'static str> {
    crate::ext::api_extra::inference_block(Some(key))
}

/// → (ok, http_status, Meldung). Für Keys mit team_id: Team existiert, Nutzer ist Mitglied, Key nicht gesperrt,
/// Team-Monatsbudget (Kosten und/oder Tokens, laufender Monat) nicht erreicht. Andere Keys: (true, 200, "").
pub fn team_check(key: &Row, user: &Row) -> (bool, u16, String) {
    crate::ext::teams::check(key, user)
}

/// Fehler eines Guardrails (`{status, message, type}`).
pub struct GuardError {
    pub status: i64,
    pub message: String,
    pub kind: Option<String>,
}

/// gw_guard.check_input: Guardrails (PII maskieren/blocken, Wortlisten, Moderation + externe v3-Guardrails) auf einen Request anwenden.
pub async fn check_input(st: &AppState, user: &Row, key: &Row, body: Value, in_fmt: &str, endpoint: &str) -> (Value, Option<GuardError>) {
    let (mut out, ge) = crate::ext::gw_guard::check_input(st, Some(user), Some(key), body, in_fmt, endpoint).await;
    if ge.is_some() {
        return (out, ge);
    }
    let blocked = crate::ext::v3::ext_guardrails::check_all(user, key, &mut out).await.err();
    (out, blocked)
}
