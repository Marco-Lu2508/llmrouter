//! `Meter`: misst TTFT/Generierungszeit/Tokens während eines Streams.
use serde_json::{Map, Value};

use crate::translate::resp::cache_counts;
use crate::translate::util::{as_int, pystr, sget, truthy};

/// Zeitwerte in Sekunden (`f64`).
#[derive(Debug, Default, Clone)]
pub struct Meter {
    pub t0: f64,
    pub start: Option<f64>,
    pub first: Option<f64>,
    pub last: Option<f64>,
    pub chars: i64,
    pub pt: i64,
    pub ct: i64,
    pub got_usage: bool,
    pub finish: Option<String>,
    pub tools: i64,
    pub cached: i64,
    pub cache_write: i64,
    pub cache_write_1h: i64,
    pub upstream_cost: Option<f64>,
    pub or_fee: Option<f64>,
    pub tier: Option<String>,
    /// Letzte gesehene Usage (ent-fees: Gebühren auch bei Abbruch buchen).
    pub usage: Option<Value>,
    /// Request-Body für Gebühren/Geo (ent-fees).
    pub fee_body: Option<Value>,
    /// K4: gesehene `server_tool_use`-Blöcke (web_search/code_execution) als Untergrenze
    /// bei Abbruch ohne kumulative Usage – Zähler je Tool-Name.
    pub server_tool_blocks: std::collections::HashMap<String, i64>,
    /// K4: alle gesehenen Iterationen (Anhang/Deduplizierung über `caches`).
    pub iterations_seen: Vec<Value>,
}

/// Python `float(x)` auf JSON-Werten (Zahl, Bool, numerischer String); sonst `None` (TypeError/ValueError → pass).
fn pyfloat(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// Gebühren-Felder zweier Usage-Objekte verschmelzen (K4): `server_tool_use`-Zähler als
/// Maximum (kumulativ je Event, nie die Summe – sonst Doppelzählung), `iterations` anhängen
/// und gegen bereits akkumulierte deduplizieren. Leeres `{}` überschreibt nie eine gefüllte
/// Usage (test `meter_empty_usage_never_overwrites_filled`). Feldweise für alle anderen
/// Schlüssel gilt: das neuere Event gewinnt (Input-/Output-Zähler sind kumulativ).
fn merge_usage_into(dst: &mut Map<String, Value>, src: &Map<String, Value>, seen: &mut Vec<Value>) {
    for (k, v) in src {
        match k.as_str() {
            "server_tool_use" => {
                let Some(sv) = v.as_object() else { continue };
                let cur = dst.entry(k.clone()).or_insert_with(|| Value::Object(Map::new()));
                let Some(co) = cur.as_object_mut() else { continue };
                for (ck, cv) in sv {
                    let n = as_int(Some(cv));
                    let old = co.get(ck).map_or(0, |v| as_int(Some(v)));
                    if n > old {
                        co.insert(ck.clone(), cv.clone());
                    }
                }
            }
            "iterations" => {
                // Anhängen + deduplizieren: dieselbe Iteration (z. B. kumulativ im
                // message_delta) zählt nur einmal.
                concat_iterations(dst, v, seen);
            }
            _ => {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
}

/// `iterations` aus `src` in `dst["iterations"]` anhängen (Dedupe über `seen` =
/// bereits akkumulierte Iterationen dieses Streams).
fn concat_iterations(dst: &mut Map<String, Value>, src_iters: &Value, seen: &mut Vec<Value>) {
    let Some(arr) = src_iters.as_array() else { return };
    let entry = dst.entry("iterations".to_string()).or_insert_with(|| Value::Array(Vec::new()));
    let Some(out) = entry.as_array_mut() else { return };
    for it in arr {
        if seen.iter().any(|s| s == it) {
            continue;
        }
        seen.push(it.clone());
        out.push(it.clone());
    }
}

/// Hat diese Usage echte Input-Zähler? (`input_tokens`/`prompt_tokens` > 0 oder Cache-Anteile.)
/// M5: `got_usage` nur damit setzen – eine leere `message_start`-Usage darf die Schätzung
/// nicht umgehen (Anthropic-Zweig wie OpenAI-Zweig behandle).
pub fn has_input_counters(u: &Value) -> bool {
    let Some(o) = u.as_object() else { return false };
    ["input_tokens", "prompt_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"]
        .iter()
        .any(|k| o.get(*k).is_some_and(|v| as_int(Some(v)) > 0))
}

/// Usage als Objekt bearbeiten – fehlt sie oder ist sie keines, beginnt ein leeres.
fn with_obj(u: &mut Option<Value>, f: impl FnOnce(&mut Map<String, Value>)) {
    let mut m = match u.take() {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    f(&mut m);
    *u = Some(Value::Object(m));
}

impl Meter {
    pub fn new(t0: f64) -> Self {
        Meter { t0, ..Default::default() }
    }

    /// `caches(u)`: Speed-Tier, Upstream-Kosten und Cache-Zähler aus einem Usage-Objekt übernehmen.
    /// Entfernt – wie Python – Einkaufspreis-Felder **im übergebenen Objekt**, damit sie nicht an Clients gehen.
    pub fn caches(&mut self, u: Option<&mut Value>) {
        let Some(u) = u.filter(|v| v.is_object()) else {
            return; // cache_counts(None) = (0, 0, 0) → nichts zu setzen
        };
        if truthy(sget(u, "speed")) {
            self.tier = Some(pystr(sget(u, "speed").unwrap_or(&Value::Null)));
        }
        if sget(u, "estimated_cost").is_some_and(|v| !v.is_null()) {
            self.upstream_cost = sget(u, "estimated_cost").and_then(pyfloat);
            if let Some(o) = u.as_object_mut() {
                o.shift_remove("estimated_cost"); // Einkaufspreis nicht an Clients durchreichen
            }
        }
        if let Some(fee) = self.or_fee {
            if let Some(c) = sget(u, "cost").filter(|v| !v.is_null()).and_then(pyfloat) {
                self.upstream_cost = Some(c * fee);
            }
            if let Some(o) = u.as_object_mut() {
                for k in ["cost", "cost_details", "is_byok"] {
                    o.shift_remove(k); // OpenRouters Einkaufspreis bleibt intern
                }
            }
        }
        // K4: Gebühren-Felder akkumulieren statt überschreiben – leeres {} löscht nie
        // eine gefüllte Usage, server_tool_use zählt als Maximum, iterations appenden.
        if let Some(src) = u.as_object() {
            with_obj(&mut self.usage, |dst| merge_usage_into(dst, src, &mut self.iterations_seen));
        }
        // K4 (Block-Untergrenze): gesehene server_tool_use-Zähler nie unter die Anzahl
        // bereits gestarteter Blöcke fallen lassen (Abbruch vor dem kumulativen Delta).
        self.apply_block_floor();
        let (rd, w5, w1) = cache_counts(Some(u));
        if rd != 0 || w5 != 0 || w1 != 0 {
            self.cached = rd;
            self.cache_write = w5;
            self.cache_write_1h = w1;
        }
    }

    /// `out(n)`: n Zeichen Ausgabe gemessen (TTFT beim ersten sichtbaren Token).
    pub fn out(&mut self, n: i64, now: f64) {
        if n <= 0 {
            return;
        }
        if self.first.is_none() {
            self.first = Some(now);
        }
        self.last = Some(now);
        self.chars += n;
    }

    /// Einen `server_tool_use`-Block aus `content_block_start` zählen (K4-Untergrenze).
    pub fn on_server_tool_block(&mut self, name: &str) {
        let key = match name {
            "web_search" => "web_search_requests",
            "code_execution" => "code_execution_requests",
            "web_fetch" => "web_fetch_requests",
            other => {
                if other.is_empty() {
                    return;
                }
                // Unbekannter Server-Tool-Name: wie web_search konservativ mitzählen
                // (Server-Tools sind gebührenpflichtig oder tokenbasiert im Zähler).
                "web_search_requests"
            }
        };
        *self.server_tool_blocks.entry(key.to_string()).or_insert(0) += 1;
        self.apply_block_floor();
    }

    /// Die in `self.usage` stehenden `server_tool_use`-Zähler nie unter die gesehenen
    /// Blöcke fallen lassen (Abbruch-Untergrenze, K4).
    fn apply_block_floor(&mut self) {
        if self.server_tool_blocks.is_empty() {
            return;
        }
        let blocks = &self.server_tool_blocks;
        with_obj(&mut self.usage, |u| {
            let stu = u.entry("server_tool_use".to_string()).or_insert_with(|| Value::Object(Map::new()));
            let Some(stu_o) = stu.as_object_mut() else { return };
            for (k, floor) in blocks {
                let cur = stu_o.get(k).map_or(0, |v| as_int(Some(v)));
                if *floor > cur {
                    stu_o.insert(k.clone(), Value::from(*floor));
                }
            }
        });
    }
}
