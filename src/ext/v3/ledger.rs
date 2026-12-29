//! Laufende Kosten-Reservierungen (In-Flight) für alle v3-Budgets: Tag, Modell, Projekt, Abo, Ephemeral Key, Shadow.
//!
//! Reihenfolge überall: erst reservieren, dann den gebuchten Stand aus der DB lesen, dann entscheiden. Die Buchung
//! schreibt zuerst in die DB und gibt danach die Reservierung frei. Ein parallel laufender Request steht damit immer in
//! mindestens einer der beiden Zahlen – Budgets lassen sich nicht durch Gleichzeitigkeit überziehen.
use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;

static INFLIGHT: LazyLock<Mutex<HashMap<String, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Reservierungen eines Requests; `Drop` gibt sie frei.
#[derive(Default)]
#[must_use = "ohne Halter ist die Reservierung sofort wieder frei"]
pub struct Hold(Vec<(String, f64)>);

impl Hold {
    /// Reserviert `amount` auf `account` und liefert, was andere Requests dort gerade reserviert haben.
    pub fn add(&mut self, account: String, amount: f64) -> f64 {
        let amount = clean(amount);
        let mut m = INFLIGHT.lock();
        let others = m.get(&account).copied().unwrap_or(0.0);
        if amount > 0.0 {
            *m.entry(account.clone()).or_insert(0.0) += amount;
            self.0.push((account, amount));
        }
        others
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if self.0.is_empty() {
            return;
        }
        let mut m = INFLIGHT.lock();
        for (k, a) in self.0.drain(..) {
            if let Some(v) = m.get_mut(&k) {
                *v -= a;
                if *v <= 1e-9 {
                    m.remove(&k);
                }
            }
        }
    }
}

/// NaN, ±∞ und negative Schätzungen zählen als 0.
pub fn clean(x: f64) -> f64 {
    if x.is_finite() && x > 0.0 { x } else { 0.0 }
}

/// Aktuell reservierter Betrag (Anzeige/Tests).
pub fn inflight(account: &str) -> f64 {
    INFLIGHT.lock().get(account).copied().unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_add_up_and_release_on_drop() {
        let (mut a, mut b) = (Hold::default(), Hold::default());
        assert_eq!(a.add("t:x".into(), 1.5), 0.0);
        assert_eq!(b.add("t:x".into(), 2.0), 1.5);
        assert_eq!(b.add("t:x".into(), f64::NAN), 3.5);
        drop(a);
        assert_eq!(inflight("t:x"), 2.0);
        drop(b);
        assert_eq!(inflight("t:x"), 0.0);
    }
}
