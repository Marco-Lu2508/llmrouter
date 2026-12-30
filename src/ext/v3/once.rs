//! Einmal-Kennungen: 2FA-Anmeldungen, OIDC-States, Passkey-Challenges und Cluster-Nachrichten dürfen nur einmal zählen.
//!
//! Liegt in SQLite, übersteht also einen Neustart, und geht über den Cluster-Bus an die anderen Knoten (Abgleich alle 2 s).
//! Gespeichert wird nur der Hash. Entfernt werden ausschließlich abgelaufene Einträge.

use crate::{db, security};

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS once_tokens(
  kind TEXT NOT NULL,
  k TEXT NOT NULL,
  expires_at REAL NOT NULL,
  PRIMARY KEY(kind, k)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_once_tokens_exp ON once_tokens(expires_at);";

/// Mehr gleichzeitig gültige Einträge gibt es nur bei einem Angriff; dann werden neue abgelehnt statt alte vergessen.
const MAX_LIVE: i64 = 200_000;

/// Verbraucht `token`. `false`: schon benutzt – oder der Speicher ist nicht verfügbar (dann lieber ablehnen).
pub fn consume(kind: &str, token: &str, expires_at: f64) -> bool {
    let k = security::hash_key(token);
    if !store(kind, &k, expires_at) {
        return false;
    }
    super::pg_cluster::broadcast_event("token_used", &serde_json::json!({"kind": kind, "k": k, "exp": expires_at}).to_string());
    true
}

pub fn is_used(kind: &str, token: &str) -> bool {
    db::try_q1("SELECT 1 FROM once_tokens WHERE kind=? AND k=?", &[&kind, &security::hash_key(token)]).map_or(true, |r| r.is_some())
}

/// Auf einem anderen Knoten verbraucht.
pub fn consumed_remote(payload: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else { return };
    if let (Some(kind), Some(k), Some(exp)) = (v["kind"].as_str(), v["k"].as_str(), v["exp"].as_f64()) {
        store(kind, k, exp);
    }
}

fn store(kind: &str, k: &str, expires_at: f64) -> bool {
    db::ex("DELETE FROM once_tokens WHERE expires_at <= ?", &[&db::now()]);
    db::ex_count(
        "INSERT OR IGNORE INTO once_tokens(kind, k, expires_at) SELECT ?, ?, ? WHERE (SELECT COUNT(*) FROM once_tokens) < ?",
        &[&kind, &k, &expires_at, &MAX_LIVE],
    ) == 1
}
