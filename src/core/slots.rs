//! Gleichzeitig offene Verbindungen je Nutzer begrenzen.
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Zähler mit fester Obergrenze je Nutzer.
pub struct Slots {
    max: usize,
    open: Mutex<BTreeMap<i64, usize>>,
}

/// Ein belegter Platz; gibt ihn beim Verwerfen frei. Bei einem Strom gehört er in den Strom, nicht in den Handler.
pub struct Slot {
    of: &'static Slots,
    uid: i64,
}

impl Slots {
    pub const fn new(max: usize) -> Slots {
        Slots { max, open: Mutex::new(BTreeMap::new()) }
    }

    /// `None` = Obergrenze erreicht.
    pub fn take(&'static self, uid: i64) -> Option<Slot> {
        let mut m = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(uid).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(Slot { of: self, uid })
    }

    pub fn max(&self) -> usize {
        self.max
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = self.of.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.uid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_per_user_and_come_back() {
        static S: Slots = Slots::new(2);
        let (a, _b) = (S.take(1), S.take(1));
        assert!(a.is_some() && S.take(1).is_none() && S.take(2).is_some());
        drop(a);
        assert!(S.take(1).is_some());
    }
}
