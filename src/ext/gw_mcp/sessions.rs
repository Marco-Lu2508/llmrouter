//! Wem gehört welche MCP-Session? Pro Server genau dem Nutzer, der sie eröffnet hat (R4-9).
//!
//! In SQLite, damit die Zuordnung einen Neustart übersteht; über den Cluster-Bus kennen sie auch die anderen Knoten.
//! Die Session-ID selbst steht nur als Hash in der Tabelle.

use serde_json::{Value, json};

use crate::db::{self, RowExt};
use crate::security;

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS mcp_sessions(
  srv_id INTEGER NOT NULL,
  sid_hash TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  seen_at REAL NOT NULL,
  PRIMARY KEY(srv_id, sid_hash)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_mcp_sessions_user ON mcp_sessions(user_id, seen_at);";

const TTL_S: f64 = 12.0 * 3600.0;
/// Letzten Zugriff höchstens so oft schreiben.
const TOUCH_S: f64 = 600.0;
/// Je Nutzer; darüber fallen seine eigenen ältesten Sessions weg, nie die anderer Nutzer.
const MAX_PER_USER: i64 = 500;

pub fn owner(srv_id: i64, sid: &str) -> Option<i64> {
    let (h, now) = (security::hash_key(sid), db::now());
    let r = db::q1("SELECT user_id, seen_at FROM mcp_sessions WHERE srv_id=? AND sid_hash=? AND seen_at>?", &[&srv_id, &h, &(now - TTL_S)])?;
    let uid = r.i64("user_id");
    if now - r.f64("seen_at") > TOUCH_S {
        put(srv_id, &h, uid, now);
        announce(json!({"srv": srv_id, "h": h, "uid": uid, "at": now}));
    }
    Some(uid)
}

/// Bindet eine Session an `uid`. `false`: Sie gehört schon einem anderen Nutzer.
pub fn bind(srv_id: i64, sid: &str, uid: i64) -> bool {
    if owner(srv_id, sid) == Some(uid) {
        return true;
    }
    let (h, now) = (security::hash_key(sid), db::now());
    if !put(srv_id, &h, uid, now) {
        return false;
    }
    db::ex(
        "DELETE FROM mcp_sessions WHERE (srv_id, sid_hash) IN \
         (SELECT srv_id, sid_hash FROM mcp_sessions WHERE user_id=? ORDER BY seen_at DESC LIMIT -1 OFFSET ?)",
        &[&uid, &MAX_PER_USER],
    );
    announce(json!({"srv": srv_id, "h": h, "uid": uid, "at": now}));
    true
}

fn put(srv_id: i64, h: &str, uid: i64, at: f64) -> bool {
    db::ex("DELETE FROM mcp_sessions WHERE seen_at <= ?", &[&(db::now() - TTL_S)]);
    db::ex_count(
        "INSERT INTO mcp_sessions(srv_id, sid_hash, user_id, seen_at) VALUES(?,?,?,?) \
         ON CONFLICT(srv_id, sid_hash) DO UPDATE SET seen_at=MAX(seen_at, excluded.seen_at) WHERE user_id=excluded.user_id",
        &[&srv_id, &h, &uid, &at],
    ) == 1
}

/// Session beendet.
pub fn unbind(srv_id: i64, sid: &str) {
    let h = security::hash_key(sid);
    db::ex("DELETE FROM mcp_sessions WHERE srv_id=? AND sid_hash=?", &[&srv_id, &h]);
    announce(json!({"srv": srv_id, "h": h, "end": true}));
}

/// Server gelöscht oder geändert: alle seine Sessions vergessen.
pub fn clear_server(srv_id: i64) {
    db::ex("DELETE FROM mcp_sessions WHERE srv_id=?", &[&srv_id]);
    announce(json!({"srv": srv_id, "end": true}));
}

fn announce(v: Value) {
    crate::ext::v3::pg_cluster::broadcast_event("mcp_session", &v.to_string());
}

/// Änderung von einem anderen Knoten.
pub fn apply_remote(payload: &str) {
    let Ok(v) = serde_json::from_str::<Value>(payload) else { return };
    let Some(srv) = v["srv"].as_i64() else { return };
    match (v["h"].as_str(), v["end"] == json!(true)) {
        (Some(h), true) => {
            db::ex("DELETE FROM mcp_sessions WHERE srv_id=? AND sid_hash=?", &[&srv, &h]);
        }
        (None, true) => {
            db::ex("DELETE FROM mcp_sessions WHERE srv_id=?", &[&srv]);
        }
        (Some(h), false) => {
            if let (Some(uid), Some(at)) = (v["uid"].as_i64(), v["at"].as_f64()) {
                put(srv, h, uid, at);
            }
        }
        _ => {}
    }
}
