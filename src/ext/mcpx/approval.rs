//! Menschliche Freigabe für heikle Werkzeug-Aufrufe.
//!
//! Der Aufruf liefert eine `approval_id` samt Hash über die Argumente; freigeben kann nur
//! der Mensch in der Oberfläche (oder per API mit Nutzer-Sitzung, nie mit dem Agenten-Key
//! allein). Einmalig, 10 Minuten gültig, an Nutzer, Werkzeug und Argumente gebunden –
//! Verbrauch per bedingtem UPDATE, damit ein zweites Einlösen nicht durchrutscht.

use sha2::{Digest, Sha256};
use serde_json::{Value, json};

use crate::db::{self, Row, RowExt};

/// Gültigkeit einer Freigabe in Sekunden.
pub const TTL_S: f64 = 600.0;

/// Stabile Form der Argumente für den Hash (Objekt-Schlüssel sortiert).
pub fn args_hash(args: &Value) -> String {
    fn canon(v: &Value) -> Value {
        match v {
            Value::Object(o) => {
                let mut keys: Vec<&String> = o.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for k in keys {
                    out.insert(k.clone(), canon(&o[k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(canon).collect()),
            other => other.clone(),
        }
    }
    let s = crate::pyjson::dumps(&canon(args));
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// Neue Freigabe anlegen → (ID, Hash). Argumente werden verschlüsselt und begrenzt
/// gespeichert, damit der Mensch sieht, was er freigibt (Anzeige in der Oberfläche);
/// nach Ablauf werden sie gelöscht (`purge_expired`).
pub fn create(user_id: i64, srv_id: i64, tool: &str, args: &Value) -> (String, String) {
    let id = format!("appr_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
    let hash = args_hash(args);
    let text = crate::pyjson::dumps(args);
    let short: String = text.chars().take(8192).collect();
    let enc = crate::security::encrypt(&short);
    db::ex(
        "INSERT INTO mcp_approvals(id, user_id, srv_id, tool, args_hash, args_enc, created_at, expires_at, status, est_usd) \
         VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[&id, &user_id, &srv_id, &tool, &hash, &enc, &db::now(), &(db::now() + TTL_S), &"open", &0.0],
    );
    (id, hash)
}

/// Wie `create`, mit geschätztem Preis (Anzeige „Kosten“ in der Oberfläche).
pub fn create_with_cost(user_id: i64, srv_id: i64, tool: &str, args: &Value, est_usd: f64) -> (String, String) {
    let id = format!("appr_{}", &uuid::Uuid::new_v4().simple().to_string()[..24]);
    let hash = args_hash(args);
    let text = crate::pyjson::dumps(args);
    let short: String = text.chars().take(8192).collect();
    let enc = crate::security::encrypt(&short);
    db::ex(
        "INSERT INTO mcp_approvals(id, user_id, srv_id, tool, args_hash, args_enc, created_at, expires_at, status, est_usd) \
         VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[&id, &user_id, &srv_id, &tool, &hash, &enc, &db::now(), &(db::now() + TTL_S), &"open", &est_usd],
    );
    (id, hash)
}

/// Entschlüsselte Argumente (Anzeige). Leer, wenn nicht gespeichert oder abgelaufen gelöscht.
pub fn args_text(r: &Row) -> String {
    crate::security::decrypt(r.opt_str("args_enc"))
}

/// Abgelaufene Freigaben als `expired` markieren und ihre Argumente löschen.
pub fn purge_expired() {
    db::ex(
        "UPDATE mcp_approvals SET status='expired', args_enc='' WHERE status IN ('open','approved') AND expires_at<=?",
        &[&db::now()],
    );
    db::ex("UPDATE mcp_approvals SET args_enc='' WHERE args_enc<>'' AND status IN ('used','denied','expired')", &[]);
}

/// Liegt eine unverbrauchte Freigabe für genau diesen Aufruf vor? Verbraucht sie nicht.
pub fn is_approved(id: &str, user_id: i64, srv_id: i64, tool: &str, args: &Value) -> bool {
    db::q1(
        "SELECT 1 FROM mcp_approvals WHERE id=? AND user_id=? AND srv_id=? AND tool=? AND args_hash=? AND status='approved' AND expires_at>?",
        &[&id, &user_id, &srv_id, &tool, &args_hash(args), &db::now()],
    )
    .is_some()
}

/// Offene Freigabe laden (nur für ihren Nutzer sichtbar).
pub fn get_open(id: &str, user_id: i64) -> Option<Row> {
    db::q1(
        "SELECT * FROM mcp_approvals WHERE id=? AND user_id=? AND status='open' AND expires_at>?",
        &[&id, &user_id, &db::now()],
    )
}

/// Alle offenen Freigaben eines Nutzers (Oberfläche).
pub fn open_for(user_id: i64) -> Vec<Row> {
    purge_expired();
    db::q(
        "SELECT * FROM mcp_approvals WHERE user_id=? AND status='open' ORDER BY created_at DESC LIMIT 50",
        &[&user_id],
    )
}

/// Einmalig verbrauchen: nur wenn ID, Nutzer, Werkzeug, Hash und Ablauf passen.
pub fn consume(id: &str, user_id: i64, srv_id: i64, tool: &str, args: &Value) -> bool {
    let hash = args_hash(args);
    db::ex_count(
        "UPDATE mcp_approvals SET status='used', used_at=? \
         WHERE id=? AND user_id=? AND srv_id=? AND tool=? AND args_hash=? AND status='open' AND expires_at>?",
        &[&db::now(), &id, &user_id, &srv_id, &tool, &hash, &db::now()],
    ) == 1
}

/// Freigeben oder ablehnen (Mensch). `approve=true` setzt auf `approved` (noch nicht verbraucht).
pub fn decide(id: &str, user_id: i64, allowed: bool) -> bool {
    db::ex_count(
        "UPDATE mcp_approvals SET status=?, decided_at=? WHERE id=? AND user_id=? AND status='open' AND expires_at>?",
        &[&(if allowed { "approved" } else { "denied" }), &db::now(), &id, &user_id, &db::now()],
    ) == 1
}

/// `approved` → einmalig verbrauchen (zweiter Schritt nach der Entscheidung des Menschen).
pub fn take_approved(id: &str, user_id: i64, srv_id: i64, tool: &str, args: &Value) -> bool {
    let hash = args_hash(args);
    db::ex_count(
        "UPDATE mcp_approvals SET status='used', used_at=? \
         WHERE id=? AND user_id=? AND srv_id=? AND tool=? AND args_hash=? AND status='approved' AND expires_at>?",
        &[&db::now(), &id, &user_id, &srv_id, &tool, &hash, &db::now()],
    ) == 1
}

/// Anzeige-Form einer Freigabe: Server-Name, Werkzeug, geschätzte Kosten und Argumente.
pub fn row_json(r: &Row) -> Value {
    let srv_name = crate::db::q1("SELECT name FROM mcp_servers WHERE id=?", &[&r.i64("srv_id")]).map(|s| s.str("name").to_string()).unwrap_or_default();
    json!({
        "id": r.str("id"), "srv_id": r.i64("srv_id"), "server": srv_name, "tool": r.str("tool"),
        "args": args_text(r), "est_usd": r.f64("est_usd"),
        "created_at": r.f64("created_at"), "expires_at": r.f64("expires_at"), "status": r.str("status"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_stable_across_key_order() {
        let a = json!({"b": 2, "a": 1});
        let b = json!({"a": 1, "b": 2});
        assert_eq!(args_hash(&a), args_hash(&b));
        assert_ne!(args_hash(&a), args_hash(&json!({"a": 1})));
    }
}
