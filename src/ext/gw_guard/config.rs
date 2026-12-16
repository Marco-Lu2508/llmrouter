//! Guardrail-Konfiguration: Normalisierung, Ebenen-Auflösung (Admin überschreibt, Nutzer verschärft) – Port aus gw_guard.py.
//! Ebenen: global → user:<id> → key:<id>. Admin-Ebenen (und global) ersetzen je Feld, Nutzer-Ebenen nur verschärfen.
use indexmap::IndexMap;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

use super::pii::{KINDS, kind_label};
use crate::db::{Row, RowExt};
use crate::proxy::util::pystr;

/// Stufen: aus=0, maskieren=1, blockieren=2 (MOD: aus=0, block=1).
pub fn level(s: &str) -> Option<u8> {
    match s {
        "off" => Some(0),
        "mask" => Some(1),
        "block" => Some(2),
        _ => None,
    }
}

fn mod_level(s: &str) -> Option<u8> {
    match s {
        "off" => Some(0),
        "block" => Some(1),
        _ => None,
    }
}

/// Normalisierte Roh-Konfiguration einer Ebene. `None` = Feld nicht gesetzt (vererbt).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Cfg {
    pub pii: Option<IndexMap<String, String>>,
    pub moderation: Option<String>,
    pub blocked_terms: Option<Vec<String>>,
    pub max_input_chars: Option<i64>,
}

/// Wirksame Konfiguration (alle Felder vorhanden, wie Python-`_merge`).
#[derive(Clone, Debug, PartialEq)]
pub struct Eff {
    pub pii: IndexMap<String, String>,
    pub moderation: String,
    pub blocked_terms: Vec<String>,
    pub max_input_chars: Option<i64>,
}

impl Default for Eff {
    fn default() -> Self {
        Eff { pii: IndexMap::new(), moderation: "off".into(), blocked_terms: Vec::new(), max_input_chars: None }
    }
}

impl Cfg {
    pub fn is_empty(&self) -> bool {
        self.pii.is_none() && self.moderation.is_none() && self.blocked_terms.is_none() && self.max_input_chars.is_none()
    }

    /// Zurück in das JSON-Format der Tabelle (Reihenfolge wie Python: pii, moderation, blocked_terms, max_input_chars).
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(p) = &self.pii {
            m.insert("pii".into(), Value::Object(p.iter().map(|(k, v)| (k.clone(), Value::from(v.as_str()))).collect()));
        }
        if let Some(x) = &self.moderation {
            m.insert("moderation".into(), Value::from(x.as_str()));
        }
        if let Some(t) = &self.blocked_terms {
            m.insert("blocked_terms".into(), Value::Array(t.iter().map(|x| Value::from(x.as_str())).collect()));
        }
        if let Some(n) = self.max_input_chars {
            m.insert("max_input_chars".into(), Value::from(n));
        }
        Value::Object(m)
    }
}

/// Python `int(v)` für das Längenlimit: Zahlen (abgeschnitten), numerische Strings, Bool; sonst None.
fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)),
        Value::Bool(b) => Some(*b as i64),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Akzeptiert {"pii": "mask", "pii_kinds": [...]} oder {"pii": {"email": "mask", …}}. Leere Felder fallen weg.
pub fn normalize(cfg: &Value) -> Cfg {
    let mut out = Cfg::default();
    let Some(o) = cfg.as_object() else { return out };
    match o.get("pii") {
        Some(Value::String(lvl)) if level(lvl).is_some() => {
            let kinds: Vec<String> = match o.get("pii_kinds") {
                Some(Value::Array(a)) if !a.is_empty() => a.iter().map(pystr).collect(),
                _ => KINDS.iter().map(|k| k.to_string()).collect(),
            };
            let m: IndexMap<String, String> = kinds
                .into_iter()
                .filter(|k| KINDS.contains(&k.as_str()))
                .map(|k| (k, lvl.clone()))
                .collect();
            out.pii = Some(m);
        }
        Some(Value::Object(p)) => {
            let m: IndexMap<String, String> = p
                .iter()
                .filter(|(k, v)| KINDS.contains(&k.as_str()) && v.as_str().and_then(level).is_some())
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("off").to_string()))
                .collect();
            if !m.is_empty() {
                out.pii = Some(m);
            }
        }
        _ => {}
    }
    if let Some(Value::String(m)) = o.get("moderation")
        && mod_level(m).is_some() {
            out.moderation = Some(m.clone());
        }
    let raw: Vec<String> = match o.get("blocked_terms") {
        Some(Value::String(s)) => s.lines().map(String::from).collect(),
        Some(Value::Array(a)) => a.iter().map(pystr).collect(),
        _ => Vec::new(),
    };
    let t: BTreeSet<String> = raw
        .iter()
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(|x| x.chars().take(200).collect())
        .collect();
    if !t.is_empty() {
        out.blocked_terms = Some(t.into_iter().take(500).collect());
    }
    let mc = match o.get("max_input_chars") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(v) => py_int(v),
    };
    if let Some(n) = mc.filter(|n| *n > 0) {
        out.max_input_chars = Some(n);
    }
    out
}

/// Eine Ebene über `base` legen. `override_` (Admin/global): Felder ersetzen; sonst nur verschärfen.
pub fn merge(base: Eff, layer: &Cfg, override_: bool) -> Eff {
    let mut out = base;
    if let Some(p) = &layer.pii {
        for (k, v) in p {
            let cur = out.pii.get(k).map(String::as_str).unwrap_or("off").to_string();
            let new = if override_ || level(v).unwrap_or(0) > level(&cur).unwrap_or(0) { v.clone() } else { cur };
            out.pii.insert(k.clone(), new);
        }
    }
    if let Some(m) = &layer.moderation {
        let cur = out.moderation.clone();
        let better = mod_level(m).unwrap_or(0) > mod_level(&cur).unwrap_or(0);
        out.moderation = if override_ || better { m.clone() } else { cur };
    }
    if let Some(t) = layer.blocked_terms.as_ref().filter(|t| !t.is_empty()) {
        let set: BTreeSet<String> = out.blocked_terms.iter().chain(t.iter()).cloned().collect();
        out.blocked_terms = set.into_iter().collect();
    }
    if let Some(mc) = layer.max_input_chars.filter(|m| *m > 0) {
        out.max_input_chars = match out.max_input_chars {
            _ if override_ => Some(mc),
            None | Some(0) => Some(mc),
            Some(cur) => Some(cur.min(mc)),
        };
    }
    out
}

/// Wirksame Konfiguration aus Ebenen-Liste (Scope, Layer, by_admin).
pub fn resolve(rows: &super::store::Rows, scopes: &[String]) -> Eff {
    let mut cfg = Eff::default();
    for sc in scopes {
        if let Some((layer, by_admin)) = rows.get(sc) {
            cfg = merge(cfg, layer, *by_admin || sc == "global");
        }
    }
    cfg
}

pub fn active(cfg: &Eff) -> bool {
    cfg.pii.values().any(|v| v != "off")
        || cfg.moderation != "off"
        || !cfg.blocked_terms.is_empty()
        || cfg.max_input_chars.is_some_and(|m| m > 0)
}

/// Wirksame Werte für Nutzer/Key (Felder immer vorhanden).
pub fn effective(user: Option<&Row>, key: Option<&Row>) -> Eff {
    let rows = super::store::rows();
    let mut scopes = vec!["global".to_string()];
    if let Some(u) = user {
        scopes.push(format!("user:{}", u.i64("id")));
    }
    if let Some(k) = key {
        scopes.push(format!("key:{}", k.i64("id")));
    }
    resolve(&rows, &scopes)
}

/// Was oberhalb einer Ebene gilt (Anzeige „du kannst nur verschärfen“).
pub fn parent_effective(scope: &str, user_id: Option<i64>) -> Eff {
    let rows = super::store::rows();
    let mut scopes = vec!["global".to_string()];
    if scope.starts_with("key:")
        && let Some(uid) = user_id.filter(|u| *u != 0) {
            scopes.push(format!("user:{uid}"));
        }
    resolve(&rows, &scopes)
}

/// Eine wirksame Konfiguration als Cfg (für `summary`): pii/moderation immer, Begriffe nur wenn gesetzt.
pub fn eff_as_cfg(e: &Eff) -> Cfg {
    Cfg {
        pii: Some(e.pii.clone()),
        moderation: Some(e.moderation.clone()),
        blocked_terms: (!e.blocked_terms.is_empty()).then(|| e.blocked_terms.clone()),
        max_input_chars: e.max_input_chars,
    }
}

/// Kurztext einer Ebene für Tabellen.
pub fn summary(cfg: &Cfg) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(pii) = &cfg.pii {
        for (lvl, name) in [("block", "blockieren"), ("mask", "maskieren"), ("off", "aus")] {
            let ks: Vec<&str> = KINDS.iter().filter(|k| pii.get(**k).map(String::as_str) == Some(lvl)).map(|k| kind_label(k)).collect();
            if !ks.is_empty() {
                parts.push(format!("{}: {name}", ks.join(", ")));
            }
        }
    }
    if let Some(m) = &cfg.moderation {
        parts.push(format!("Moderation {}", if m == "block" { "an" } else { "aus" }));
    }
    if let Some(t) = cfg.blocked_terms.as_ref().filter(|t| !t.is_empty()) {
        parts.push(format!("{} gesperrte Begriffe", t.len()));
    }
    if let Some(n) = cfg.max_input_chars.filter(|n| *n > 0) {
        parts.push(format!("max. {n} Zeichen"));
    }
    if parts.is_empty() { "nichts festgelegt".to_string() } else { parts.join(" · ") }
}
