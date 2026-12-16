//! Prozessweiter Speicher der Denkspuren (Port von `_store`/`_put`/`recall` aus app/thoughts.py).
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::{MAX_BYTES, MAX_ENTRIES, TTL};

type Key = (Option<i64>, String);

struct Slot {
    seq: u64,
    ts: f64,
    entry: Value,
    sz: i64,
}

/// Prozessweiter Speicher. `order` hält die Einfügereihenfolge (wie Python OrderedDict); ersetzte Einträge bleiben
/// als veraltete Queue-Köpfe stehen und werden beim Evict übersprungen (Seq-Vergleich).
#[derive(Default)]
struct Store {
    seq: u64,
    map: HashMap<Key, Slot>,
    order: VecDeque<(u64, Key)>,
    bytes: i64,
}

static STORE: OnceLock<Mutex<Store>> = OnceLock::new();

fn lock() -> MutexGuard<'static, Store> {
    STORE.get_or_init(|| Mutex::new(Store::default())).lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Grobe Größe für die Speichergrenze (Python: len(repr(e))); nicht Byte-genau, nur Obergrenze.
fn size_of(e: &Value) -> i64 {
    serde_json::to_string(e).map(|s| s.len() as i64).unwrap_or(0)
}

pub(super) fn put(key: Key, entry: Value) {
    let mut st = lock();
    if let Some(old) = st.map.remove(&key) {
        st.bytes -= old.sz;
    }
    let sz = size_of(&entry);
    st.seq += 1;
    let seq = st.seq;
    let t = now();
    st.bytes += sz;
    st.order.push_back((seq, key.clone()));
    st.map.insert(key, Slot { seq, ts: t, entry, sz });
    loop {
        // veraltete Queue-Köpfe (ersetzt oder entfernt) verwerfen
        while let Some((s, k)) = st.order.front() {
            if st.map.get(k).map(|x| x.seq) == Some(*s) {
                break;
            }
            st.order.pop_front();
        }
        let Some((_, front)) = st.order.front().cloned() else { break };
        let front_ts = st.map.get(&front).map(|x| x.ts).unwrap_or(0.0);
        let over = st.map.len() > MAX_ENTRIES || st.bytes > MAX_BYTES || front_ts < t - TTL as f64;
        if !over {
            break;
        }
        st.order.pop_front();
        if let Some(old) = st.map.remove(&front) {
            st.bytes -= old.sz;
        }
    }
}

/// Gedächtnis-Eintrag zu einer Tool-Call-ID des Nutzers; `None` bei unbekannt oder abgelaufen.
pub fn recall(uid: Option<i64>, tool_id: &str) -> Option<Value> {
    if tool_id.is_empty() {
        return None;
    }
    let st = lock();
    let slot = st.map.get(&(uid, tool_id.to_string()))?;
    if slot.ts < now() - TTL as f64 {
        return None;
    }
    Some(slot.entry.clone())
}

pub fn clear() {
    let mut st = lock();
    st.map.clear();
    st.order.clear();
    st.bytes = 0;
}
