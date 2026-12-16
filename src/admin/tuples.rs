//! Tupel-Schlüssel für Templates (`paid.get((uid, month))`, `bills[(uid, month)]`). minijinja kennt nur
//! String-Schlüssel in Maps; ein Tupel `(a, b)` wird intern als `"a|b"` abgelegt und beim Lookup genauso aufgelöst.
//! Templates bleiben unverändert.

use std::collections::BTreeMap;
use std::sync::Arc;

use minijinja::Value as MjValue;
use minijinja::value::{Enumerator, Object, ObjectRepr};

use crate::db::Row;
use crate::ui;

/// Map mit Tupel-Schlüsseln `(i64, Monat)` → Wert.
#[derive(Debug, Default)]
pub struct Pairs(pub BTreeMap<String, MjValue>);

impl Pairs {
    /// Eintrag für `(uid, month)` setzen.
    pub fn set(&mut self, uid: i64, month: &str, v: MjValue) {
        self.0.insert(format!("{uid}|{month}"), v);
    }

    /// Als Template-Wert (Objekt mit Map-Repräsentation).
    pub fn into_value(self) -> MjValue {
        MjValue::from_object(self)
    }
}

/// Tupel-Key (Seq der Länge 2) → interner String-Schlüssel. Andere Keys → None.
fn pair_key(key: &MjValue) -> Option<String> {
    let mut it = key.try_iter().ok()?;
    let a = it.next()?;
    let b = it.next()?;
    if it.next().is_some() {
        return None;
    }
    Some(format!("{a}|{b}"))
}

impl Object for Pairs {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Map
    }

    fn get_value(self: &Arc<Self>, key: &MjValue) -> Option<MjValue> {
        self.0.get(&pair_key(key)?).cloned()
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Values(self.0.keys().map(|k| MjValue::from(k.as_str())).collect())
    }
}

/// Map mit Integer-IDs als Schlüssel (Python `{p.id: …}`): `orinfo[p.id]` löst im Template auch mit Zahl-Schlüssel auf
/// (JSON-Objekte haben nur String-Schlüssel; fehlender Eintrag → undefined wie in Jinja).
#[derive(Debug, Default)]
pub struct IdMap(pub BTreeMap<String, MjValue>);

impl IdMap {
    /// Aus JSON-Objekt (Schlüssel = ID als Text) bauen.
    pub fn from_json(m: serde_json::Map<String, serde_json::Value>) -> MjValue {
        MjValue::from_object(IdMap(m.into_iter().map(|(k, v)| (k, ui::json_value(v))).collect()))
    }
}

impl Object for IdMap {
    fn repr(self: &Arc<Self>) -> ObjectRepr {
        ObjectRepr::Map
    }

    fn get_value(self: &Arc<Self>, key: &MjValue) -> Option<MjValue> {
        self.0.get(&key.to_string()).cloned()
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Values(self.0.keys().map(|k| MjValue::from(k.as_str())).collect())
    }
}

/// Kontext-Map (JSON-Zeile) → minijinja-Werte, damit eigene Objekte mit ins selbe Dict dürfen.
pub fn ctx_mj(c: Row) -> BTreeMap<String, MjValue> {
    c.into_iter().map(|(k, v)| (k, ui::json_value(v))).collect()
}
