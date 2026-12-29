//! Automatischer Channel-Health-Tracker (Auto-Disable bei N Fehlern, Auto-Recovery).

use std::sync::LazyLock;

use crate::bounded::Bounded;

#[derive(Debug, Clone, Default)]
struct State {
    consecutive_failures: u32,
    consecutive_successes: u32,
    disabled_until: f64,
}

static STATES: LazyLock<Bounded<i64, State>> = LazyLock::new(|| Bounded::new(4096));

/// Meldet das Ergebnis eines Health-Checks oder Requests für `provider_id`.
/// Liefert `true`, falls der Kanal gerade automatisch deaktiviert wurde.
pub fn record(provider_id: i64, ok: bool, fail_threshold: u32, cooldown_s: f64, now: f64) -> bool {
    STATES.update(provider_id, now, |st| {
        if ok {
            st.consecutive_failures = 0;
            st.consecutive_successes = st.consecutive_successes.saturating_add(1);
            if st.consecutive_successes >= 2 {
                st.disabled_until = 0.0;
            }
            return false;
        }
        st.consecutive_successes = 0;
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if st.consecutive_failures >= fail_threshold.max(1) {
            st.disabled_until = now + if cooldown_s.is_finite() { cooldown_s } else { 60.0 }.clamp(15.0, 3600.0);
            return true;
        }
        false
    })
}

/// Von einem anderen Knoten als gestört gemeldet.
pub fn disable_until(provider_id: i64, until: f64, now: f64) {
    if until > now {
        STATES.update(provider_id, now, |st| st.disabled_until = st.disabled_until.max(until));
    }
}

/// Prüft, ob ein Provider aktuell im Auto-Disable-Cooldown ist.
pub fn is_auto_disabled(provider_id: i64, now: f64) -> bool {
    STATES.get(&provider_id).is_some_and(|(_, s)| s.disabled_until > now)
}

/// Setzt den Zustand zurück (Tests / Admin).
pub fn reset(provider_id: i64) {
    STATES.remove(&provider_id);
}
