//! Automatische Virtual-Key-Rotation mit konfigurierbarer Grace-Period.
//!
//! Atomar per `BEGIN IMMEDIATE`: Kopiert **alle** Sperr-, Team- und Limit-Spalten
//! (`admin_disabled`, `org_disabled`, `team_disabled`, `team_id`, `rpm`, `tpm`,
//! `limit_tokens`, `no_fallback`, `limit_cost`, `limit_reset`, `allowed_models`,
//! `required_geo`, `ip_allowlist`, `expires_at`). Gesperrte Keys dürfen nie rotiert werden!

use rusqlite::TransactionBehavior;

use crate::{db, security};

#[derive(Debug, Clone, serde::Serialize)]
pub struct RotationResult {
    pub old_key_id: i64,
    pub new_key_id: i64,
    pub new_key_raw: String,
    pub grace_until: f64,
}

/// Rotiert einen aktiven, ungesperrten API-Key atomar mit Grace-Period in Sekunden.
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
            "SELECT name, limit_cost, limit_reset, allowed_models, required_geo, ip_allowlist, is_mgmt, expires_at, \
                    admin_disabled, org_disabled, team_disabled, team_id, rpm, tpm, limit_tokens, no_fallback \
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
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, Option<i64>>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                    r.get::<_, Option<i64>>(13)?,
                    r.get::<_, Option<i64>>(14)?,
                    r.get::<_, i64>(15)?,
                ))
            },
        )
        .map_err(|_| "Key nicht gefunden oder inaktiv".to_string())?;
    if old.8 != 0 || old.9 != 0 || old.10 != 0 {
        return Err("Gesperrte Keys (admin/org/team_disabled) dürfen nicht rotiert werden".into());
    }
    if old.7.is_some_and(|e| e.is_finite() && now >= e) {
        return Err("Abgelaufene Keys dürfen nicht rotiert werden".into());
    }
    // MAX_KEYS_PER_USER prüfen (keine endlose Klon-Flut!)
    let active_keys: i64 = tx
        .query_row("SELECT COUNT(*) FROM api_keys WHERE user_id=? AND active=1 AND (expires_at IS NULL OR expires_at > ?)", rusqlite::params![user_id, now], |r| r.get(0))
        .unwrap_or(0);
    if active_keys >= crate::ext::api_extra::MAX_KEYS {
        return Err(format!("Maximal {} aktive Keys pro Nutzer erlaubt", crate::ext::api_extra::MAX_KEYS));
    }
    // Budget-Reset verhindern: bisherigen Verbrauch auf das Limit anrechnen!
    let carried_limit: Option<f64> = old.1.map(|lim| {
        if lim <= 0.0 {
            return lim;
        }
        let reset = old.2.as_deref().unwrap_or("never");
        let since = if reset == "daily" {
            now - (now % 86400.0)
        } else if reset == "monthly" {
            now - 30.0 * 86400.0
        } else {
            0.0
        };
        let spent: f64 = tx
            .query_row("SELECT COALESCE(SUM(cost), 0) FROM usage WHERE key_id=? AND ts >= ?", rusqlite::params![key_id, since], |r| r.get(0))
            .unwrap_or(0.0);
        (lim - spent).max(0.0)
    });

    tx.execute(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, \
         limit_cost, limit_reset, allowed_models, required_geo, ip_allowlist, is_mgmt, expires_at, \
         admin_disabled, org_disabled, team_disabled, team_id, rpm, tpm, limit_tokens, no_fallback) \
         VALUES(?,?,?,?,1,?,?,?,?,?,?,?,?,?,0,0,0,?,?,?,?,?)",
        rusqlite::params![
            user_id, old.0, prefix, new_hash, now, now,
            carried_limit, old.2, old.3, old.4, old.5, old.6, old.7,
            old.11, old.12, old.13, old.14, old.15
        ],
    )
    .map_err(|e| e.to_string())?;
    let new_key_id = tx.last_insert_rowid();

    let old_exp = old.7.map(|e| e.min(grace_until)).unwrap_or(grace_until);
    tx.execute("UPDATE api_keys SET expires_at=?, updated_at=? WHERE id=?", rusqlite::params![old_exp, now, key_id])
        .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO key_rotations(old_key_id, new_key_id, user_id, grace_until, created_at) VALUES(?,?,?,?,?)",
        rusqlite::params![key_id, new_key_id, user_id, grace_until, now],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    db::bump(true);
    Ok(RotationResult { old_key_id: key_id, new_key_id, new_key_raw: new_raw, grace_until })
}
