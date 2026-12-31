//! Kleiner In-Memory-Cache mit fester Obergrenze. Ersetzt die vielen Kopien von „HashMap + Zeitstempel + bei
//! Überlauf aufräumen“: Beim Überschreiten fliegen die ältesten Einträge raus, nie alle auf einmal.
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

use parking_lot::Mutex;

pub struct Bounded<K, V> {
    cap: usize,
    map: Mutex<HashMap<K, (f64, V)>>,
}

impl<K: Eq + Hash + Clone, V: Clone> Bounded<K, V> {
    pub fn new(cap: usize) -> Self {
        Bounded { cap: cap.max(1), map: Mutex::new(HashMap::new()) }
    }

    /// Eintrag samt Zeitstempel (Alter entscheidet der Aufrufer).
    pub fn get<Q: Eq + Hash + ?Sized>(&self, k: &Q) -> Option<(f64, V)>
    where
        K: Borrow<Q>,
    {
        self.map.lock().get(k).cloned()
    }

    /// Eintrag, wenn er höchstens `max_age` Sekunden alt ist.
    pub fn fresh<Q: Eq + Hash + ?Sized>(&self, k: &Q, max_age: f64, now: f64) -> Option<V>
    where
        K: Borrow<Q>,
    {
        self.get(k).filter(|(t, _)| now - t < max_age).map(|(_, v)| v)
    }

    pub fn put(&self, k: K, v: V, now: f64) {
        let mut m = self.map.lock();
        self.make_room(&mut m, &k);
        m.insert(k, (now, v));
    }

    /// Eintrag in-place ändern (fehlt er, wird er mit `V::default()` angelegt).
    pub fn update<T>(&self, k: K, now: f64, f: impl FnOnce(&mut V) -> T) -> T
    where
        V: Default,
    {
        let mut m = self.map.lock();
        self.make_room(&mut m, &k);
        let e = m.entry(k).or_insert_with(|| (now, V::default()));
        e.0 = now;
        f(&mut e.1)
    }

    /// Eintrag lesen, ohne ihn zu kopieren.
    pub fn read<Q: Eq + Hash + ?Sized, T>(&self, k: &Q, f: impl FnOnce(&V) -> T) -> Option<T>
    where
        K: Borrow<Q>,
    {
        self.map.lock().get(k).map(|(_, v)| f(v))
    }

    /// Einträge verwerfen, die älter als `max_age` Sekunden sind.
    pub fn purge(&self, max_age: f64, now: f64) {
        self.map.lock().retain(|_, (t, _)| now - *t <= max_age);
    }

    /// Vorhandenen Eintrag ändern, ohne sein Alter zurückzusetzen; fehlt er, passiert nichts.
    pub fn edit<Q: Eq + Hash + ?Sized>(&self, k: &Q, f: impl FnOnce(&mut V))
    where
        K: Borrow<Q>,
    {
        if let Some((_, v)) = self.map.lock().get_mut(k) {
            f(v);
        }
    }

    pub fn remove<Q: Eq + Hash + ?Sized>(&self, k: &Q)
    where
        K: Borrow<Q>,
    {
        self.map.lock().remove(k);
    }

    pub fn clear(&self) {
        self.map.lock().clear();
    }

    pub fn len(&self) -> usize {
        self.map.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Alle Schlüssel (für Schnappschüsse der adaptiven Verteilung).
    pub fn keys(&self) -> Vec<K> {
        self.map.lock().keys().cloned().collect()
    }

    /// Alle Einträge (für Schnappschüsse der adaptiven Verteilung).
    pub fn entries(&self) -> Vec<(K, V)> {
        self.map.lock().iter().map(|(k, (_, v))| (k.clone(), v.clone())).collect()
    }

    /// Bei voller Karte das älteste Achtel verwerfen – so kostet das Aufräumen pro Eintrag im Schnitt fast nichts.
    fn make_room(&self, m: &mut HashMap<K, (f64, V)>, k: &K) {
        if m.len() < self.cap || m.contains_key(k) {
            return;
        }
        let drop_n = (self.cap / 8).max(1).min(m.len());
        let mut ages: Vec<(f64, K)> = m.iter().map(|(k, (t, _))| (*t, k.clone())).collect();
        ages.select_nth_unstable_by(drop_n - 1, |a, b| a.0.total_cmp(&b.0));
        for (_, k) in ages.into_iter().take(drop_n) {
            m.remove(&k);
        }
    }
}

impl<K: Eq + Hash + Clone> Bounded<K, ()> {
    /// Drossel: `true` höchstens einmal je `every` Sekunden und Schlüssel (prüft und merkt atomar).
    pub fn once_per(&self, k: K, every: f64, now: f64) -> bool {
        let mut m = self.map.lock();
        if m.get(&k).is_some_and(|(t, ())| now - t < every) {
            return false;
        }
        self.make_room(&mut m, &k);
        m.insert(k, (now, ()));
        true
    }
}

/// Höchstens `max` gleichzeitige Vorgänge je Nutzer, damit einer allein nicht alle Plätze belegt.
pub struct PerUser {
    max: usize,
    running: Mutex<HashMap<i64, usize>>,
}

/// Belegter Platz, frei beim Fallenlassen.
pub struct Slot {
    of: &'static PerUser,
    uid: i64,
}

impl PerUser {
    pub fn new(max: usize) -> Self {
        Self { max, running: Mutex::new(HashMap::new()) }
    }

    pub fn acquire(&'static self, uid: i64) -> Option<Slot> {
        let mut m = self.running.lock();
        let n = m.entry(uid).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(Slot { of: self, uid })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = self.of.running.lock();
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
    fn evicts_oldest_and_never_exceeds_cap() {
        let c: Bounded<i64, i64> = Bounded::new(16);
        for i in 0..1000 {
            c.put(i, i, i as f64);
            assert!(c.len() <= 16);
        }
        assert_eq!(c.get(&999).map(|x| x.1), Some(999));
        assert!(c.get(&0).is_none());
        assert_eq!(c.fresh(&999, 5.0, 1003.0), Some(999));
        assert_eq!(c.fresh(&999, 5.0, 1004.0), None);
        // Überschreiben verdrängt niemanden
        let n = c.len();
        c.put(999, 1, 1000.0);
        assert_eq!(c.len(), n);
    }

    #[test]
    fn throttle_allows_once_per_window() {
        let c: Bounded<i64, ()> = Bounded::new(4);
        assert!(c.once_per(1, 60.0, 100.0));
        assert!(!c.once_per(1, 60.0, 159.0));
        assert!(c.once_per(1, 60.0, 160.0));
    }
}
