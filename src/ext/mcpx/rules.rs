//! Werkzeug-Regeln je Server: Erlaubt-/Sperrliste (Globs, Sperre gewinnt) und Freigabe-Pflicht.
//!
//! Die Vorschlagswerte kommen aus den Annotations des Servers (`destructiveHint` →
//! bestimmt freigabepflichtig, `readOnlyHint` → lesend). Fremde Angaben lockern nie von
//! selbst: Ohne Admin-Eintrag zählt der Vorschlag, ein Server kann eine Freigabe nicht
//! wegdefinieren. Schreibt der Admin „nie“, senkt er bewusst die Stufe.

use serde_json::{Value, json};

use crate::autorouter::glob_match;
use crate::db::{self, Row, RowExt};

/// Stufe einer Regel: nie, nur wenn Vorschau (`destructiveHint`) sagt, oder immer fragen.
pub const LEVEL_NEVER: i64 = 0;
pub const LEVEL_SUGGESTED: i64 = 1;
pub const LEVEL_ALWAYS: i64 = 2;

/// Freigabe-Stufe eines Werkzeugs laut Annotations des Servers (nur Vorschlag).
pub fn suggested_level(tool: &Value) -> i64 {
    let ann = tool.get("annotations").cloned().unwrap_or(Value::Null);
    let destructive = ann.pointer("/destructiveHint") == Some(&Value::Bool(true));
    let readonly = ann.pointer("/readOnlyHint") == Some(&Value::Bool(true));
    let openworld = ann.pointer("/openWorldHint") == Some(&Value::Bool(true));
    if destructive || (openworld && !readonly) {
        LEVEL_SUGGESTED
    } else {
        LEVEL_NEVER
    }
}

/// Zerlegt ein Glob-Feld (eine Zeile oder Komma je Muster).
pub fn parse_globs(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in raw.split([',', '\n', ';']) {
        let p = p.trim().to_string();
        if !p.is_empty() && p.len() <= 200 && !p.chars().any(char::is_whitespace) && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Darf das Werkzeug nach Erlaubt-/Sperrliste laufen? `tool` = roher Name, `fq` = `alias__tool` bzw. `alias.tool`.
pub fn listed(allow: &[String], deny: &[String], tool: &str, fq: &str) -> bool {
    if deny.iter().any(|p| glob_match(p, tool) || glob_match(p, fq)) {
        return false;
    }
    allow.is_empty() || allow.iter().any(|p| glob_match(p, tool) || glob_match(p, fq))
}

/// Alle Regel-Zeilen eines Servers (neuste zuerst – Admin-Eintrag schlägt Vorschlag).
pub fn for_server(srv_id: i64) -> Vec<Row> {
    db::q("SELECT * FROM mcp_tool_rules WHERE srv_id=? ORDER BY id DESC", &[&srv_id])
}

/// Stufe aus der DB: Admin-Eintrag (jüngste Zeile je Muster), sonst Vorschlag aus den Annotations.
pub fn level_for(srv: &Row, tool_name: &str) -> i64 {
    let rows = for_server(srv.i64("id"));
    level_in(&rows, tool_name)
}

fn level_in(rows: &[Row], tool_name: &str) -> i64 {
    for r in rows {
        if glob_match(r.str("pattern"), tool_name) {
            return r.i64("approval_level").clamp(0, 2);
        }
    }
    LEVEL_NEVER
}

/// Muss dieser Aufruf freigegeben werden? Der Vorschlag wird nur herangezogen, wenn kein
/// Admin-Eintrag greift – der Aufrufer übergibt den Vorschlag aus den Annotations.
pub fn needs_approval(srv: &Row, tool_name: &str, suggested: i64) -> bool {
    let rows = for_server(srv.i64("id"));
    needs_with(&rows, tool_name, suggested)
}

fn needs_with(rows: &[Row], tool_name: &str, suggested: i64) -> bool {
    if let Some(r) = rows.iter().find(|r| glob_match(r.str("pattern"), tool_name)) {
        return r.i64("approval_level").clamp(0, 2) == LEVEL_ALWAYS;
    }
    // Kein Admin-Eintrag für dieses Werkzeug: der Vorschlag des Servers gilt.
    suggested == LEVEL_SUGGESTED
}

/// Einstellung je Server, ob Vorschläge aus den Annotations gelten:
/// `off` (nie), `admin` (nur Admin-Regeln), `suggested` (auch Vorschläge, Standard neu).
pub fn approval_mode(srv: &Row) -> String {
    let m = srv.str("approval_suggest");
    if m.is_empty() { "suggested".into() } else { m.to_string() }
}

/// Einmalige Prüfung für beide Wege (`/mcp` gebündelt und `/mcp/NAME` Durchreicher):
/// gibt `Ok` zurück, wenn der Aufruf laufen darf, `Err((approval_id, hash))` wenn der Mensch
/// erst freigeben muss. `def` = Werkzeug-Definition (für den Vorschlag aus den Annotations).
/// Die Einstellung am Server entscheidet, ob der Vorschlag überhaupt zählt:
/// `off` → nie fragen; `admin` → nur Admin-Regeln (Verhalten bestehender Server);
/// `suggested` → Admin-Regeln, sonst Vorschlag. Ein Admin-Eintrag `level=0` senkt bewusst.
pub fn check_approval(
    srv: &Row,
    tool_name: &str,
    def: &Value,
    approval_id: Option<&str>,
    args: &Value,
    user_id: i64,
) -> Result<(), (String, String)> {
    if !asks(srv, tool_name, def) {
        return Ok(());
    }
    if let Some(id) = approval_id.filter(|s| !s.is_empty())
        && crate::ext::mcpx::approval::take_approved(id, user_id, srv.i64("id"), tool_name, args)
    {
        return Ok(());
    }
    let (id, hash) = crate::ext::mcpx::approval::create(user_id, srv.i64("id"), tool_name, args);
    Err((id, hash))
}

/// Fragt dieses Werkzeug vor dem Aufruf nach? (Einstellung am Server, Admin-Regeln, Vorschlag aus den Annotations.)
pub fn asks(srv: &Row, tool_name: &str, def: &Value) -> bool {
    match approval_mode(srv).as_str() {
        "off" => false,
        "suggested" => needs_approval(srv, tool_name, suggested_level(def)),
        _ => needs_approval(srv, tool_name, LEVEL_NEVER),
    }
}

/// Erlaubtliste und Sperrliste eines Servers als (allow, deny).
pub fn lists_for(srv: &Row) -> (Vec<String>, Vec<String>) {
    (parse_globs(srv.str("tool_allow")), parse_globs(srv.str("tool_deny")))
}

/// Darf das Werkzeug `tool` (Alias-Form `fq`) auf diesem Server laufen?
pub fn allowed(srv: &Row, tool: &str, fq: &str) -> bool {
    let (a, d) = lists_for(srv);
    listed(&a, &d, tool, fq)
}

/// Schreiben (Admin). `pattern` = Werkzeugname oder Glob, `level` 0/1/2.
pub fn set_rule(srv_id: i64, pattern: &str, level: i64) {
    db::ex(
        "INSERT INTO mcp_tool_rules(srv_id, pattern, approval_level, created_at) VALUES(?,?,?,?)",
        &[&srv_id, &pattern, &level.clamp(0, 2), &db::now()],
    );
}

/// Für die Admin-Anzeige: Regeln eines Servers als JSON-Liste.
pub fn rules_json(srv_id: i64) -> Value {
    json!(for_server(srv_id)
        .iter()
        .map(|r| json!({"id": r.i64("id"), "pattern": r.str("pattern"), "level": r.i64("approval_level")}))
        .collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_from_annotations() {
        assert_eq!(suggested_level(&json!({"annotations": {"destructiveHint": true}})), LEVEL_SUGGESTED);
        assert_eq!(suggested_level(&json!({"annotations": {"readOnlyHint": true, "openWorldHint": true}})), LEVEL_NEVER);
        assert_eq!(suggested_level(&json!({"annotations": {"openWorldHint": true}})), LEVEL_SUGGESTED);
        assert_eq!(suggested_level(&json!({})), LEVEL_NEVER);
    }

    #[test]
    fn glob_lists_deny_wins() {
        assert!(listed(&[], &[], "a", "srv__a"));
        assert!(listed(&["read*".into()], &[], "read_x", "srv__read_x"));
        assert!(!listed(&["read*".into()], &["*delete*".into()], "read_delete", "srv__read_delete"));
        assert!(!listed(&["srv__read*".into()], &[], "write", "srv__write"));
        assert!(listed(&["srv__read*".into()], &[], "read_x", "srv__read_x"));
    }

    #[test]
    fn admin_level_beats_suggestion() {
        let rows = vec![{
            let mut r = Row::new();
            r.insert("pattern".into(), json!("rm_*"));
            r.insert("approval_level".into(), json!(LEVEL_NEVER));
            r
        }];
        // Admin senkt bewusst auf „nie“ – der Vorschlag des Servers gilt nicht mehr.
        assert!(!needs_with(&rows, "rm_file", LEVEL_SUGGESTED));
        assert!(needs_with(&rows, "other", LEVEL_SUGGESTED));
        assert_eq!(level_in(&rows, "rm_file"), LEVEL_NEVER);
    }
}
