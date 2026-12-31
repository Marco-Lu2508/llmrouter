//! Wem gehört welche MCP-Session? Pro Server genau dem Nutzer, der sie eröffnet hat (R4-9).
//!
//! In SQLite, damit die Zuordnung einen Neustart übersteht; über den Cluster-Bus kennen sie auch die anderen Knoten.
//! Die Session-ID selbst steht nur als Hash in der Tabelle.
//!
//! Sub-Keys sind zusätzlich an ihren `key_hash` gebunden (`owner_hash`): Weder der Parent noch ein anderer
//! Sub-Key dürfen diese Sessions nutzen oder löschen. Altsitzungen normaler Keys haben `owner_hash=''` und
//! bleiben über `user_id` gebunden.

use serde_json::{Value, json};

use crate::db::{self, RowExt};
use crate::security;

/// Additive Migration: Sub-Key-Bindung (`''` = normaler Key, Altsitzungen bleiben gültig)
/// plus konkrete Key-ID (0 = unbekannt, für die gebündelte `/mcp`-Sitzung).
pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("mcp_sessions", "owner_hash", "TEXT NOT NULL DEFAULT ''"),
    ("mcp_sessions", "key_id", "INTEGER NOT NULL DEFAULT 0"),
];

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

/// Schlüssel, an den eine Session gebunden ist: Sub-Key-Hash oder `""` für normale Keys.
fn owner_hash_of(key_hash: &str) -> String {
    if key_hash.is_empty()
        || db::q1(
            "SELECT 1 FROM ephemeral_keys WHERE key_hash=?",
            &[&key_hash],
        )
        .is_none()
    {
        String::new()
    } else {
        key_hash.to_string()
    }
}

/// Nutzer der Session, sofern sie genau diesem Schlüssel gehört.
pub fn owner(srv_id: i64, sid: &str, key_hash: &str) -> Option<i64> {
    let (h, oh, now) = (security::hash_key(sid), owner_hash_of(key_hash), db::now());
    let r = db::q1(
        "SELECT user_id, seen_at FROM mcp_sessions WHERE srv_id=? AND sid_hash=? AND owner_hash=? AND seen_at>?",
        &[&srv_id, &h, &oh, &(now - TTL_S)],
    )?;
    let uid = r.i64("user_id");
    if now - r.f64("seen_at") > TOUCH_S {
        put(srv_id, &h, uid, &oh, now);
        announce(json!({"srv": srv_id, "h": h, "uid": uid, "oh": oh, "at": now}));
    }
    Some(uid)
}

/// Wie `owner`, aber zusätzlich an die konkrete `api_keys`-ID gebunden (für die
/// gebündelte `/mcp`-Sitzung: ein zweiter Key desselben Nutzers darf sie nicht nutzen).
/// Normale Keys haben `owner_hash=''`; hier vergleichen wir die Key-ID aus der Tabelle,
/// deshalb wird sie beim Binden in die Session gelegt (siehe `bind_key`).
pub fn owner_key(srv_id: i64, sid: &str, key_hash: &str, key_id: i64) -> Option<i64> {
    let uid = owner(srv_id, sid, key_hash)?;
    // Key-ID aus der DB: die Session wurde mit `bind_key` an genau diesen Key gebunden.
    let h = security::hash_key(sid);
    let oh = owner_hash_of(key_hash);
    let kid = db::q1(
        "SELECT key_id FROM mcp_sessions WHERE srv_id=? AND sid_hash=? AND owner_hash=?",
        &[&srv_id, &h, &oh],
    )?
    .opt_i64("key_id")
    .unwrap_or(0);
    (kid == key_id).then_some(uid)
}

/// Session an Nutzer, Schlüssel und konkrete Key-ID binden (für `/mcp`).
pub fn bind_key(srv_id: i64, sid: &str, uid: i64, key_hash: &str, key_id: i64) -> bool {
    if owner_key(srv_id, sid, key_hash, key_id) == Some(uid) {
        return true;
    }
    let (h, oh, now) = (security::hash_key(sid), owner_hash_of(key_hash), db::now());
    db::ex(
        "DELETE FROM mcp_sessions WHERE seen_at <= ?",
        &[&(now - TTL_S)],
    );
    let ok = db::ex_count(
        "INSERT INTO mcp_sessions(srv_id, sid_hash, user_id, seen_at, owner_hash, key_id) VALUES(?,?,?,?,?,?) \
         ON CONFLICT(srv_id, sid_hash) DO UPDATE SET seen_at=MAX(seen_at, excluded.seen_at), key_id=excluded.key_id \
         WHERE user_id=excluded.user_id AND owner_hash=excluded.owner_hash AND (key_id=0 OR key_id=excluded.key_id)",
        &[&srv_id, &h, &uid, &now, &oh, &key_id],
    ) == 1;
    if ok {
        announce(json!({"srv": srv_id, "h": h, "uid": uid, "oh": oh, "at": now}));
    }
    ok
}

/// Bindet eine Session an Nutzer und Schlüssel. `false`: Sie gehört schon jemand anderem.
pub fn bind(srv_id: i64, sid: &str, uid: i64, key_hash: &str) -> bool {
    if owner(srv_id, sid, key_hash) == Some(uid) {
        return true;
    }
    let (h, oh, now) = (security::hash_key(sid), owner_hash_of(key_hash), db::now());
    if !put(srv_id, &h, uid, &oh, now) {
        return false;
    }
    db::ex(
        "DELETE FROM mcp_sessions WHERE (srv_id, sid_hash) IN \
         (SELECT srv_id, sid_hash FROM mcp_sessions WHERE user_id=? ORDER BY seen_at DESC LIMIT -1 OFFSET ?)",
        &[&uid, &MAX_PER_USER],
    );
    announce(json!({"srv": srv_id, "h": h, "uid": uid, "oh": oh, "at": now}));
    true
}

fn put(srv_id: i64, h: &str, uid: i64, oh: &str, at: f64) -> bool {
    db::ex(
        "DELETE FROM mcp_sessions WHERE seen_at <= ?",
        &[&(db::now() - TTL_S)],
    );
    db::ex_count(
        "INSERT INTO mcp_sessions(srv_id, sid_hash, user_id, seen_at, owner_hash) VALUES(?,?,?,?,?) \
         ON CONFLICT(srv_id, sid_hash) DO UPDATE SET seen_at=MAX(seen_at, excluded.seen_at) \
         WHERE user_id=excluded.user_id AND owner_hash=excluded.owner_hash",
        &[&srv_id, &h, &uid, &at, &oh],
    ) == 1
}

/// Session beendet. Wirkt nur mit dem Schlüssel, dem sie gehört.
pub fn unbind(srv_id: i64, sid: &str, key_hash: &str) {
    let (h, oh) = (security::hash_key(sid), owner_hash_of(key_hash));
    remove(srv_id, &h, &oh);
    announce(json!({"srv": srv_id, "h": h, "oh": oh, "end": true}));
}

fn remove(srv_id: i64, h: &str, oh: &str) {
    db::ex(
        "DELETE FROM mcp_sessions WHERE srv_id=? AND sid_hash=? AND owner_hash=?",
        &[&srv_id, &h, &oh],
    );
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
    let Ok(v) = serde_json::from_str::<Value>(payload) else {
        return;
    };
    let Some(srv) = v["srv"].as_i64() else { return };
    let oh = v["oh"].as_str().unwrap_or("");
    match (v["h"].as_str(), v["end"] == json!(true)) {
        (Some(h), true) => remove(srv, h, oh),
        (None, true) => {
            db::ex("DELETE FROM mcp_sessions WHERE srv_id=?", &[&srv]);
        }
        (Some(h), false) => {
            if let (Some(uid), Some(at)) = (v["uid"].as_i64(), v["at"].as_f64()) {
                put(srv, h, uid, oh, at);
            }
        }
        _ => {}
    }
}
