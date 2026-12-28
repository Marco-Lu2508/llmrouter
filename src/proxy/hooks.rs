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
    let (out, ge) = crate::ext::gw_guard::check_input(st, Some(user), Some(key), body, in_fmt, endpoint).await;
    if ge.is_some() {
        return (out, ge);
    }
    // Optionale externe Guardrails (Presidio / Lakera / Azure Content Safety / Custom) — Fail-Closed laut on_error!
    let ext_rules = crate::db::q(
        "SELECT engine, url, secret_enc, on_error FROM external_guardrails WHERE enabled=1 AND (user_id IS NULL OR user_id=?)",
        &[&crate::db::RowExt::i64(user, "id")],
    );
    if !ext_rules.is_empty() {
        let probe_text = out
            .get("input")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| out.pointer("/messages/0/content").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| out.to_string());
        let clipped: String = probe_text.chars().take(8000).collect();
        for r in ext_rules {
            use crate::db::RowExt;
            let on_err = r.str("on_error");
            if let crate::ext::v3::ext_guardrails::ExtVerdict::Block(reason) =
                crate::ext::v3::ext_guardrails::check_external(r.str("engine"), r.str("url"), r.str("secret_enc"), on_err, &clipped).await
            {
                return (out, Some(GuardError { status: 400, message: format!("Externes Guardrail blockiert ({reason})"), kind: Some("guardrail".into()) }));
            }
        }
    }
    (out, None)
}
