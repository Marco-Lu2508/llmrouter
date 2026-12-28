//! Automatische Virtual-Key-Rotation mit konfigurierbarer Grace-Period.
//!
//! Atomar per `BEGIN IMMEDIATE`: Der neue Key wird sofort aktiv, der alte Key bleibt in
//! `key_rotations` bis `grace_until` gültig und wird danach automatisch abgelehnt.

use rusqlite::TransactionBehavior;

use crate::{db, security};

#[derive(Debug, Clone, serde::Serialize)]
pub struct RotationResult {
    pub old_key_id: i64,
    pub new_key_id: i64,
    pub new_key_raw: String,
    pub grace_until: f64,
}

/// Rotiert einen normalen API-Key atomar mit Grace-Period in Sekunden.
pub fn rotate_key(key_id: i64, user_id: i64, grace_seconds: f64) -> Result<RotationResult, String> {
    let grace = if grace_seconds.is_finite() { grace_seconds } else { 0.0 }.clamp(0.0, 30.0 * 86400.0);
    let now = db::now();
    let grace_until = now + grace;
    let new_raw = security::new_api_key();
    let new_hash = security::hash_key(&new_raw);
    let prefix = format!("{}…{}", new_raw.chars().take(13).collect::<String>(), &new_raw[new_raw.len().saturating_sub(4)..]);

    let mut conn = db::conn().map_err(|e| e.to_string())?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    let old = tx
        .query_row(
            "SELECT name, limit_cost, limit_reset, allowed_models, required_geo, ip_allowlist, is_mgmt, expires_at \
             FROM api_keys WHERE id=? AND user_id=? AND active=1",
            rusqlite::params![key_id, user_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<f64>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<f64>>(7)?,
                ))
            },
        )
        .map_err(|_| "Key nicht gefunden oder inaktiv".to_string())?;

    tx.execute(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, \
         limit_cost, limit_reset, allowed_models, required_geo, ip_allowlist, is_mgmt, expires_at) \
         VALUES(?,?,?,?,1,?,?,?,?,?,?,?,?,?)",
        rusqlite::params![user_id, old.0, prefix, new_hash, now, now, old.1, old.2, old.3, old.4, old.5, old.6, old.7],
    )
    .map_err(|e| e.to_string())?;
    let new_key_id = tx.last_insert_rowid();

    // Alter Key erhält Ablaufdatum = grace_until (so bleibt er während der Grace-Period nutzbar).
    let old_exp = old.7.map(|e| e.min(grace_until)).unwrap_or(grace_until);
    tx.execute("UPDATE api_keys SET expires_at=?, updated_at=? WHERE id=?", rusqlite::params![old_exp, now, key_id])
        .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO key_rotations(old_key_id, new_key_id, user_id, grace_until, created_at) VALUES(?,?,?,?,?)",
        rusqlite::params![key_id, new_key_id, user_id, grace_until, now],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(RotationResult { old_key_id: key_id, new_key_id, new_key_raw: new_raw, grace_until })
}
