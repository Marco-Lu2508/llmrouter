//! Nutzer-Bezeichnung für Exporte (Port von `_user` aus observe.py).
//! Ohne E-Mail-Schalter: user_id als Text. Mit Schalter `obs_send_email`: E-Mail-Adresse (5 min gecacht), sonst user_id.
use std::sync::LazyLock;


use crate::bounded::Bounded;
use crate::db::{self, RowExt};

const EMAIL_TTL_SECS: f64 = 300.0;

static EMAIL_CACHE: LazyLock<Bounded<i64, String>> = LazyLock::new(|| Bounded::new(10_000));

/// E-Mail-Cache leeren (nach Speichern der Datenschutz-Einstellung).
pub fn clear_cache() {
    EMAIL_CACHE.clear();
}

/// Anzeige-Bezeichnung eines Nutzers für Exporte, wenn der E-Mail-Schalter aktiv ist.
pub fn label(uid: i64) -> String {
    let now = db::now();
    if let Some(em) = EMAIL_CACHE.fresh(&uid, EMAIL_TTL_SECS, now) {
        return em;
    }
    let em = match db::try_q1("SELECT email FROM users WHERE id=?", &[&uid]) {
        Ok(Some(r)) => r.str("email").to_string(),
        _ => uid.to_string(),
    };
    EMAIL_CACHE.put(uid, em.clone(), now);
    em
}
