//! Nutzer-Bezeichnung für Exporte (Port von `_user` aus observe.py).
//! Ohne E-Mail-Schalter: user_id als Text. Mit Schalter `obs_send_email`: E-Mail-Adresse (5 min gecacht), sonst user_id.
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Instant;

use parking_lot::Mutex;

use crate::db::{self, RowExt};

const EMAIL_TTL_SECS: f64 = 300.0;

static EMAIL_CACHE: LazyLock<Mutex<HashMap<i64, (Instant, String)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// E-Mail-Cache leeren (nach Speichern der Datenschutz-Einstellung).
pub fn clear_cache() {
    EMAIL_CACHE.lock().clear();
}

/// Anzeige-Bezeichnung eines Nutzers für Exporte, wenn der E-Mail-Schalter aktiv ist.
pub fn label(uid: i64) -> String {
    if let Some((ts, em)) = EMAIL_CACHE.lock().get(&uid)
        && ts.elapsed().as_secs_f64() < EMAIL_TTL_SECS
    {
        return em.clone();
    }
    let em = match db::try_q1("SELECT email FROM users WHERE id=?", &[&uid]) {
        Ok(Some(r)) => r.str("email").to_string(),
        _ => uid.to_string(),
    };
    EMAIL_CACHE.lock().insert(uid, (Instant::now(), em.clone()));
    em
}
