//! Automatische Virtual-Key-Rotation mit konfigurierbarer Grace-Period.
//!
//! Atomar per `BEGIN IMMEDIATE`: Kopiert **alle** Sperr-, Team- und Limit-Spalten
//! (`admin_disabled`, `org_disabled`, `team_disabled`, `team_id`, `rpm`, `tpm`,
//! `limit_tokens`, `no_fallback`, `limit_cost`, `limit_reset`, `allowed_models`,
//! `required_geo`, `ip_allowlist`, `expires_at`) und alles, was ohne eigene Spalte an der Key-ID hängt: Access Group,
//! Guardrails, A2A-Freigaben, Budgets und Boosts. Gesperrte Keys dürfen nie rotiert werden!

use rusqlite::TransactionBehavior;

use crate::{db, security};

#[derive(Debug, Clone, serde::Serialize)]
pub struct RotationResult {
    pub old_key_id: i64,
    pub new_key_id: i64,
    pub new_key_raw: String,
    pub grace_until: f64,
}

/// Regeln übernehmen, die nur über die Key-ID zugeordnet sind. Fehlt eine, wäre der neue Key freier als der alte –
/// deshalb bricht jeder Fehler die Rotation ab.
fn copy_policies(tx: &rusqlite::Transaction<'_>, old: i64, new: i64, now: f64) -> rusqlite::Result<()> {
    tx.execute("UPDATE api_keys SET endpoints=(SELECT endpoints FROM api_keys WHERE id=?1) WHERE id=?2", [old, new])?;
    tx.execute(
        "INSERT OR REPLACE INTO settings(k, v) SELECT 'access_group_key_' || ?2, v FROM settings WHERE k='access_group_key_' || ?1",
        [old, new],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO guardrails(scope, config, updated_at, by_admin, updated_by) \
         SELECT 'key:' || ?2, config, updated_at, by_admin, updated_by FROM guardrails WHERE scope='key:' || ?1",
        [old, new],
    )?;
    tx.execute("INSERT OR IGNORE INTO a2a_grants(agent_id, key_id) SELECT agent_id, ?2 FROM a2a_grants WHERE key_id=?1", [old, new])?;
    tx.execute(
        "INSERT INTO temp_budget_boosts(scope, extra_cost, expires_at, note, created_at) \
         SELECT 'key:' || ?2, extra_cost, expires_at, note, created_at FROM temp_budget_boosts WHERE scope='key:' || ?1 AND expires_at > ?3",
        rusqlite::params![old, new, now],
    )?;
    Ok(())
}

/// Rotiert einen aktiven, ungesperrten API-Key atomar mit Grace-Period in Sekunden.
pub fn rotate_key(key_id: i64, user_id: i64, grace_seconds: f64) -> Result<RotationResult, String> {
    let grace = if grace_seconds.is_finite() { grace_seconds } else { 0.0 }.clamp(0.0, 30.0 * 86400.0);
    let now = db::now();
    let grace_until = now + grace;
    let new_raw = security::new_api_key();
    let new_hash = security::hash_key(&new_raw);
    let prefix = format!("{}…{}", new_raw.chars().take(13).collect::<String>(), &new_raw[new_raw.len().saturating_sub(4)..]);

    // User + Abteilungs-/Setting-Key-Limit VOR der Transaktion laden (kein r2d2-Pool-Deadlock!).
    let user_row = db::q1("SELECT * FROM users WHERE id=?", &[&user_id]).ok_or("Nutzer nicht gefunden")?;
    let (allowed, why, dept_max) = crate::core::geo::key_create_allowed(&user_row);
    if !allowed && user_row.get("role").and_then(serde_json::Value::as_str) != Some("admin") {
        return Err(why);
    }
    let effective_max = match dept_max {
        Some(m) => m.min(crate::ext::api_extra::MAX_KEYS),
        None => crate::ext::api_extra::MAX_KEYS,
    };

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

    // Echter Periodenstart über core::key::key_period_start (inkl. daily/weekly/monthly/never!).
    let reset = old.2.as_deref().unwrap_or("never");
    let is_periodic = matches!(reset, "daily" | "weekly" | "monthly");
    let since = crate::core::key::key_period_start(reset, Some(now));
    let has_model_budgets: bool = tx
        .query_row("SELECT 1 FROM model_budgets WHERE key_id=? LIMIT 1", rusqlite::params![key_id], |_| Ok(()))
        .is_ok();
    let mut has_finite_limit = has_model_budgets;
    let mut carry_cost = 0.0f64;
    let mut carry_tokens = 0i64;

    let prev_carry: (f64, i64) = tx
        .query_row(
            "SELECT carry_cost, carry_tokens FROM key_carry WHERE key_id=? AND period_start>=?",
            rusqlite::params![key_id, since],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0.0, 0));
    let arch_spent: (f64, i64) = if !is_periodic {
        tx.query_row(
            "SELECT COALESCE(SUM(cost), 0), COALESCE(SUM(prompt_tokens + completion_tokens), 0) FROM usage_archive_monthly WHERE key_id=?",
            rusqlite::params![key_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0.0, 0))
    } else {
        (0.0, 0)
    };

    let new_limit_cost: Option<f64> = match old.1 {
        Some(lim) if lim > 0.0 => {
            has_finite_limit = true;
            let live_spent: f64 = tx
                .query_row("SELECT COALESCE(SUM(cost), 0) FROM usage WHERE key_id=? AND ts >= ?", rusqlite::params![key_id, since], |r| r.get(0))
                .unwrap_or(0.0);
            let spent = live_spent + prev_carry.0 + arch_spent.0;
            if spent >= lim {
                return Err("Key-Kostenlimit ist erschöpft; Rotation abgelehnt".into());
            }
            if is_periodic {
                carry_cost = spent;
                Some(lim) // volles Perioden-Limit behalten!
            } else {
                Some(lim - spent) // never: Restbetrag > 0.0
            }
        }
        other => other,
    };
    let new_limit_tokens: Option<i64> = match old.14 {
        Some(lim_tok) if lim_tok > 0 => {
            has_finite_limit = true;
            let live_tok: i64 = tx
                .query_row(
                    "SELECT COALESCE(SUM(COALESCE(prompt_tokens, 0) + COALESCE(completion_tokens, 0)), 0) FROM usage WHERE key_id=? AND ts >= ?",
                    rusqlite::params![key_id, since],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let spent_tok = live_tok + prev_carry.1 + arch_spent.1;
            if spent_tok >= lim_tok {
                return Err("Key-Tokenlimit ist erschöpft; Rotation abgelehnt".into());
            }
            if is_periodic {
                carry_tokens = spent_tok;
                Some(lim_tok) // volles Perioden-Limit behalten!
            } else {
                Some(lim_tok - spent_tok) // never: Restbetrag > 0
            }
        }
        other => other,
    };

    // Bei has_finite_limit wird der alte Key sofort in derselben TX deaktiviert → effektive Zahl nach Rotation ist active_keys!
    let active_keys: i64 = tx
        .query_row("SELECT COUNT(*) FROM api_keys WHERE user_id=? AND active=1 AND (expires_at IS NULL OR expires_at > ?)", rusqlite::params![user_id, now], |r| r.get(0))
        .unwrap_or(0);
    let projected_keys = if has_finite_limit { active_keys } else { active_keys + 1 };
    if projected_keys > effective_max {
        return Err(format!("Maximal {effective_max} aktive Keys pro Nutzer erlaubt"));
    }

    let new_key_id = db::ids::next(&tx, db::ids::Kind::Key).map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO api_keys(id, user_id, name, prefix, key_hash, active, created_at, updated_at, \
         limit_cost, limit_reset, allowed_models, required_geo, ip_allowlist, is_mgmt, expires_at, \
         admin_disabled, org_disabled, team_disabled, team_id, rpm, tpm, limit_tokens, no_fallback) \
         VALUES(?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,0,0,0,?,?,?,?,?)",
        rusqlite::params![
            new_key_id, user_id, old.0, prefix, new_hash, now, now,
            new_limit_cost, old.2, old.3, old.4, old.5, old.6, old.7,
            old.11, old.12, old.13, new_limit_tokens, old.15
        ],
    )
    .map_err(|e| e.to_string())?;
    copy_policies(&tx, key_id, new_key_id, now).map_err(|e| e.to_string())?;

    // Perioden-Verbrauch getrennt in key_carry ablegen (NIEMALS als Fake-Zeile in usage → keine Doppelabbuchung!).
    if is_periodic && (carry_cost > 0.0 || carry_tokens > 0) {
        tx.execute(
            "INSERT INTO key_carry(key_id, period_start, carry_cost, carry_tokens) VALUES(?,?,?,?)",
            rusqlite::params![new_key_id, since, carry_cost, carry_tokens],
        )
        .map_err(|e| e.to_string())?;
    }
    // Pro-Modell-Budgets (model_budgets) + Tagesverbrauch (model_budget_carry) atomar mitklonen!
    let day_start = now - (now % 86400.0);
    let mb_rows: Vec<(String, f64)> = tx
        .prepare("SELECT model_slug, max_daily_cost FROM model_budgets WHERE key_id=?")
        .and_then(|mut s| s.query_map(rusqlite::params![key_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .map_err(|e| e.to_string())?;
    for (slug, lim) in mb_rows {
        tx.execute(
            "INSERT OR REPLACE INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(?,?,?)",
            rusqlite::params![new_key_id, slug, lim],
        )
        .map_err(|e| e.to_string())?;
        let live_ms: f64 = tx
            .query_row(
                "SELECT COALESCE(SUM(cost), 0) FROM usage WHERE key_id=? AND model=? AND ts >= ?",
                rusqlite::params![key_id, slug, day_start],
                |r| r.get(0),
            )
            .unwrap_or(0.0);
        let prev_mc: f64 = tx
            .query_row(
                "SELECT carry_cost FROM model_budget_carry WHERE key_id=? AND model_slug=? AND day_start >= ?",
                rusqlite::params![key_id, slug, day_start],
                |r| r.get(0),
            )
            .unwrap_or(0.0);
        let total_mc = live_ms + prev_mc;
        if total_mc > 0.0 {
            tx.execute(
                "INSERT OR REPLACE INTO model_budget_carry(key_id, model_slug, day_start, carry_cost) VALUES(?,?,?,?)",
                rusqlite::params![new_key_id, slug, day_start, total_mc],
            )
            .map_err(|e| e.to_string())?;
        }
    }

    // Bei limitierten Keys keine parallele Grace-Period (sonst Budget-Verdopplung!) — alten Key sofort abschalten.
    let (old_active, eff_grace_until, old_exp) = if has_finite_limit {
        (0i64, now, now)
    } else {
        (1i64, grace_until, old.7.map(|e| e.min(grace_until)).unwrap_or(grace_until))
    };
    tx.execute("UPDATE api_keys SET active=?, expires_at=?, updated_at=? WHERE id=?", rusqlite::params![old_active, old_exp, now, key_id])
        .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO key_rotations(old_key_id, new_key_id, user_id, grace_until, created_at) VALUES(?,?,?,?,?)",
        rusqlite::params![key_id, new_key_id, user_id, eff_grace_until, now],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    // Die Transaktion lief an den Schreib-Helfern vorbei: Einstellungen und Guardrails neu lesen lassen.
    db::clear_settings_cache();
    crate::ext::gw_guard::store::invalidate();
    db::bump(true);
    Ok(RotationResult { old_key_id: key_id, new_key_id, new_key_raw: new_raw, grace_until: eff_grace_until })
}
