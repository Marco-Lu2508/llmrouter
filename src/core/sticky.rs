//! Port von core.py: Gesprächs-Zustand – conv_key (Fingerabdruck), Sticky-Anbieter (Speicher + DB), Pausen je Nutzer+Modell,
//! conv_context. Die Gesamtrechnung selbst steht in `conv.rs`.

use std::collections::HashMap;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde_json::Value;

use crate::core::conv::{conv_turn, Ctx, CONV_KEEP, EXPLICIT_TTL, STICKY_TTL};
use crate::core::now_ts;
use crate::db::{self, RowExt};

type UserGaps = HashMap<(i64, String), HashMap<i64, f64>>;
pub(crate) static ULAST: LazyLock<Mutex<UserGaps>> = LazyLock::new(|| Mutex::new(HashMap::new()));
pub(crate) static STICKY: LazyLock<Mutex<HashMap<String, (i64, f64)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Fingerabdruck eines Gesprächs (Nutzer + Modell + System + erste Nachricht) für Cache-Treue.
pub fn conv_key(user_id: Option<i64>, slug: &str, body: Option<&Value>, endpoint: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let body = body.filter(|b| b.as_object().is_some_and(|o| !o.is_empty()) && endpoint != "embeddings")?;
    let get = |k: &str| body.get(k).cloned().unwrap_or(Value::Null);
    let head = if endpoint == "responses" {
        let inp = get("input");
        let first = match &inp {
            Value::Array(a) => Value::Array(a.iter().take(1).cloned().collect()),
            other => other.clone(),
        };
        Value::Array(vec![get("instructions"), first])
    } else {
        let msgs: Vec<&Value> = body.get("messages").and_then(Value::as_array).map(|a| a.iter().filter(|m| m.is_object()).collect()).unwrap_or_default();
        let role = |m: &Value| m.get("role").and_then(Value::as_str).map(str::to_string);
        let sysm: Vec<Value> = msgs
            .iter()
            .take(3)
            .filter(|m| matches!(role(m).as_deref(), Some("system" | "developer")))
            .take(1)
            .map(|m| (*m).clone())
            .collect();
        let first_user = msgs.iter().find(|m| role(m).as_deref() == Some("user")).map(|m| (*m).clone()).unwrap_or(Value::Null);
        Value::Array(vec![get("system"), Value::Array(sysm), first_user])
    };
    let raw: String = crate::pyjson::dumps(&head).chars().take(20000).collect();
    let digest = Sha256::digest(format!("{}|{}|{}", user_id.unwrap_or(0), slug, raw).as_bytes());
    Some(hex::encode(digest)[..32].to_string())
}

/// Sticky-Anbieter nur innerhalb STICKY_TTL (Prompt-Caches halten typischerweise ≥ 5 min).
pub fn sticky_get(ck: Option<&str>) -> Option<i64> {
    let ck = ck.filter(|c| !c.is_empty())?;
    let mem = STICKY.lock().get(ck).copied();
    let v = match mem {
        Some(v) => v,
        None => {
            let row = db::q1("SELECT route_id, ts FROM sticky WHERE ck=?", &[&ck])?;
            (row.i64("route_id"), row.f64("ts"))
        }
    };
    (now_ts() - v.1 < STICKY_TTL).then_some(v.0)
}

/// Sticky-Anbieter eines Gesprächs (route_id, Zeitpunkt) – bis CONV_KEEP, Speicher-Cache + DB.
pub fn sticky_info(ck: Option<&str>) -> Option<(i64, f64)> {
    let ck = ck?;
    let now = now_ts();
    // Lock vor dem `match` freigeben: der Scrutinee-Temporary würde sonst im None-Zweig den zweiten `lock()` blockieren
    let mem = STICKY.lock().get(ck).copied();
    let v = match mem {
        Some(v) => v,
        None => {
            let row = db::q1("SELECT route_id, ts FROM sticky WHERE ck=?", &[&ck])?;
            let v = (row.i64("route_id"), row.f64("ts"));
            STICKY.lock().insert(ck.to_string(), v);
            v
        }
    };
    (now - v.1 < CONV_KEEP).then_some(v)
}

/// Letzte DB-Schreibzeit je Gespräch (für die 60-s-Drossel in `sticky_set`).
pub(crate) static STICKY_LAST_WRITE: LazyLock<Mutex<HashMap<String, f64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Sticky setzen (Speicher + DB), gelegentlich alte Einträge räumen.
/// Die DB-Schreibzeit wird auf einmal je 60 s je Gespräch gedrosselt: der Speicher-Cache ist sofort
/// wirksam, die DB ist nur Persistenz über Neustarts hinweg – so löst nicht jeder Inference-Request
/// einen synchronen WAL-Schreibzugriff (fsync) aus.
pub fn sticky_set(ck: Option<&str>, route_id: i64) {
    let Some(ck) = ck.filter(|c| !c.is_empty()) else { return };
    let now = now_ts();
    let big = {
        let mut g = STICKY.lock();
        g.insert(ck.to_string(), (route_id, now));
        g.len() > 20000
    };
    let due = {
        let mut w = STICKY_LAST_WRITE.lock();
        if w.len() > 20000 {
            w.retain(|_, t| now - *t < CONV_KEEP);
            if w.len() > 20000 {
                w.clear();
            }
        }
        match w.get(ck) {
            Some(last) if now - *last < 60.0 => false,
            _ => {
                w.insert(ck.to_string(), now);
                true
            }
        }
    };
    if due {
        db::ex(
            "INSERT INTO sticky(ck, route_id, ts) VALUES(?,?,?) ON CONFLICT(ck) DO UPDATE SET route_id=excluded.route_id, ts=excluded.ts",
            &[&ck, &route_id, &now],
        );
    }
    if big || now as i64 % 97 == 0 {
        let cut = now - CONV_KEEP;
        db::ex("DELETE FROM sticky WHERE ts<?", &[&cut]);
        STICKY.lock().retain(|_, v| v.1 >= cut);
        STICKY_LAST_WRITE.lock().retain(|_, t| *t >= cut);
    }
}

/// Sekunden seit letztem erfolgreichen Request dieses Nutzers mit diesem Modell je Route.
pub fn user_route_gaps(uid: Option<i64>, slug: Option<&str>) -> HashMap<i64, f64> {
    let (Some(uid), Some(slug)) = (uid, slug.filter(|s| !s.is_empty())) else { return HashMap::new() };
    let k = (uid, slug.to_string());
    let d = {
        let g = ULAST.lock();
        g.get(&k).cloned()
    };
    let d = match d {
        Some(d) => d,
        None => {
            let rows = db::q(
                "SELECT route_id, MAX(ts) t FROM usage WHERE user_id=? AND model=? AND ts>=? AND status<400 AND route_id IS NOT NULL GROUP BY route_id",
                &[&uid, &slug, &(now_ts() - CONV_KEEP)],
            );
            let m: HashMap<i64, f64> = rows.iter().map(|r| (r.i64("route_id"), r.f64("t"))).collect();
            ULAST.lock().insert(k, m.clone());
            m
        }
    };
    let now = now_ts();
    d.into_iter().map(|(rid, t)| (rid, now - t)).collect()
}

/// Enthält `v` irgendwo im Baum das Paar (`key`: `val`), z. B. `cache_control: {ttl: "1h"}`?
/// Reiner Wert-Baum-Lauf ohne Serialisierung (vorher wurde der ganze Body zu einem String gemacht
/// und per Substring-Suche geprüft – bei großen Requests der teuerste Teil der Kontext-Ermittlung).
fn json_tree_has_pair(v: &Value, key: &str, val: &str) -> bool {
    match v {
        Value::Object(o) => {
            if matches!(o.get(key), Some(Value::String(s)) if s == val) {
                return true;
            }
            o.values().any(|x| json_tree_has_pair(x, key, val))
        }
        Value::Array(a) => a.iter().any(|x| json_tree_has_pair(x, key, val)),
        _ => false,
    }
}

/// Gesprächs-Kontext: warmer Anbieter + Pause, Pausen je Anbieter des Nutzers, Turn, Cache-TTL.
pub fn conv_context(uid: Option<i64>, slug: Option<&str>, body: Option<&Value>, endpoint: &str, ck: Option<&str>) -> Ctx {
    let st = sticky_info(ck);
    // Explizite 1-h-Cache-TTL irgendwo im Request („ttl“: „1h“) → längere Cache-Kurve fürs Routing.
    let has_1h = body.is_some_and(|b| json_tree_has_pair(b, "ttl", "1h"));
    let cc_ttl = if has_1h { 3600.0 } else { EXPLICIT_TTL };
    Ctx {
        warm: st.map(|s| s.0),
        gap: st.map(|s| now_ts() - s.1),
        ur: user_route_gaps(uid, slug),
        turn: conv_turn(body, endpoint),
        cc_ttl,
    }
}

/// Merkt die Nutzung einer Route (für user_route_gaps ohne DB-Abfrage).
pub fn note_use(uid: Option<i64>, slug: Option<&str>, route_id: i64) {
    let (Some(uid), Some(slug)) = (uid, slug.filter(|s| !s.is_empty())) else { return };
    let mut g = ULAST.lock();
    g.entry((uid, slug.to_string())).or_default().insert(route_id, now_ts());
    if g.len() > 5000 {
        g.clear();
    }
}
