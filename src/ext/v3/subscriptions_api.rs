//! Subscriptions / Abo-Pläne (Upgrade/Downgrade & atomarer Kontingent-Reset).

use rusqlite::TransactionBehavior;

use crate::db::{self, RowExt};

/// Stand des Abos eines Nutzers in der laufenden Periode.
pub struct Sub {
    pub plan: String,
    /// 0 = kein Kontingent (unbegrenzt)
    pub quota: f64,
    pub used: f64,
}

impl Sub {
    pub fn exhausted(&self) -> bool {
        self.quota > 0.0 && self.used >= self.quota
    }
}

/// Abo eines Nutzers; ist die Periode abgelaufen, beginnt sie vorher neu.
pub fn current(user_id: i64) -> Option<Sub> {
    let load = || db::q1("SELECT plan_name, quota_usd, used_usd, reset_at FROM user_subscriptions WHERE user_id=?", &[&user_id]);
    let mut r = load()?;
    let now = db::now();
    if r.f64("reset_at") <= now {
        reset_due(now);
        r = load()?;
    }
    Some(Sub { plan: r.str("plan_name").to_string(), quota: r.f64("quota_usd"), used: r.f64("used_usd") })
}

/// Weist einem User einen Abo-Plan atomar zu (`BEGIN IMMEDIATE`).
pub fn assign_plan(user_id: i64, plan_name: &str, monthly_quota_usd: f64, period_days: f64) -> Result<f64, String> {
    if !monthly_quota_usd.is_finite() || monthly_quota_usd < 0.0 || !period_days.is_finite() || !(1.0..=366.0).contains(&period_days) {
        return Err("Ungültige Plan-Parameter".into());
    }
    let now = db::now();
    let reset_at = now + period_days * 86_400.0;
    let mut conn = db::conn().map_err(|e| e.to_string())?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO user_subscriptions(user_id, plan_name, quota_usd, used_usd, reset_at, period_days, updated_at) VALUES(?,?,?,0,?,?,?) \
         ON CONFLICT(user_id) DO UPDATE SET plan_name=excluded.plan_name, quota_usd=excluded.quota_usd, reset_at=excluded.reset_at, period_days=excluded.period_days, updated_at=excluded.updated_at",
        rusqlite::params![user_id, plan_name, monthly_quota_usd, reset_at, period_days, now],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(reset_at)
}

/// Setzt abgelaufene Abo-Perioden atomar zurück.
pub fn reset_due(now: f64) -> usize {
    let mut conn = match db::conn() {
        Ok(c) => c,
        Err(_) => return 0,
    };
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(_) => return 0,
    };
    let n = tx
        .execute(
            // Nächster Termin im eigenen Rhythmus des Plans; verpasste Perioden (Server war aus) werden übersprungen.
            "UPDATE user_subscriptions SET used_usd=0, \
             reset_at = reset_at + period_days*86400.0*(1 + CAST((?1 - reset_at) / (period_days*86400.0) AS INTEGER)) \
             WHERE reset_at <= ?1",
            rusqlite::params![now],
        )
        .unwrap_or(0);
    let _ = tx.commit();
    n
}
