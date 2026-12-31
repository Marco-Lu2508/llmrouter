//! Port von app/rcache.py: Antwort-Cache wie bei LiteLLM – gleiche (oder sehr ähnliche) Requests → gespeicherte
//! Antwort, kostenlos und sofort.
//!
//! Einschalten pro Request (Admin-Einstellung `response_cache`: off | optin (Standard) | on):
//! Header `X-LLMRouter-Cache: true` (TTL: `X-LLMRouter-Cache-TTL: 600`), Body `"cache": true | {…}`.
//! Nur pro Nutzer, nur Chat. Exakt: Schlüssel = Hash aus Nutzer, API-Format, Modell und allen Parametern (ohne
//! stream/metadata/provider). Semantisch: Embedding der letzten Nutzer-Nachricht, Treffer ab Kosinus ≥ threshold.

use axum::http::HeaderMap;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::core::now_ts;
use crate::db::{self, Row, RowExt};
use crate::pyjson::dumps_opts;
use crate::transforms::{get, truthy};

pub const DEFAULT_TTL: i64 = 3600;
pub const MAX_TTL: i64 = 30 * 86400;
/// R5-8: Einträge über dieser Größe (serialisierte Antwort) werden nicht gespeichert.
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
/// R5-8: höchstens so viele Einträge pro Nutzer (älteste fliegen raus).
pub const MAX_ENTRIES_PER_USER: i64 = 500;
pub const EMBED_MODEL: &str = "openai/text-embedding-3-small";
/// Diese Body-Felder zählen nicht zum Cache-Schlüssel (`provider`, `models`, `transforms` zählen mit,
/// da sie die Zielwahl bzw. den Prompt/Output verändern können).
const IGNORE: [&str; 7] = [
    "stream",
    "stream_options",
    "cache",
    "metadata",
    "user",
    "service_tier",
    "store",
];

/// Cache-Optionen für einen Request (Python-Dict aus `wanted`).
#[derive(Clone, Debug, PartialEq)]
pub struct Opts {
    pub ttl: i64,
    pub semantic: bool,
    pub threshold: f64,
    pub read: bool,
    pub write: bool,
    /// Eigener Bereich (Namespace) je Anfrage; leer = Standardbereich des Nutzers.
    /// Wird in den Policy-Fingerprint des Schlüssels gemischt und im Eintrag mitgespeichert.
    pub namespace: String,
}

/// Namespace säubern: nur `[A-Za-z0-9_-]`, höchstens 64 Zeichen, sonst leer (Standardbereich).
pub fn clean_namespace(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(64)
        .collect();
    cleaned
}

/// Admin-Grenzen für die Cache-Steuerung je Anfrage (schärfer als der Wunsch, nie lockerer).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_ttl: i64,
    pub min_threshold: f64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_ttl: MAX_TTL, min_threshold: 0.8 }
    }
}

/// Grenzen aus den Einstellungen lesen (`rcache_max_ttl_s`, `rcache_min_threshold`).
pub fn limits() -> Limits {
    let max_ttl = db::get_setting("rcache_max_ttl_s")
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|v| *v >= 10)
        .unwrap_or(MAX_TTL)
        .min(MAX_TTL);
    let min_threshold = db::get_setting("rcache_min_threshold")
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 0.9999)
        .unwrap_or(0.8);
    Limits { max_ttl, min_threshold: min_threshold.max(0.8) }
}

/// Python `str(v).strip().lower() in ("1","true","yes","on")` für beliebige JSON-Werte.
fn truthy_str(v: &Value) -> bool {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => "None".to_string(),
        other => dumps_opts(other, false, false),
    };
    matches!(s.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// Header-Wert (klein, getrimmt) oder "".
fn header(headers: &HeaderMap, name: &str) -> String {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_lowercase()
}

/// Python `int(x)` für ttl-Werte: ganze Zahl oder Ganzzahl-String, sonst None.
fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        Value::Bool(b) => Some(i64::from(*b)),
        _ => None,
    }
}

/// Python `float(x)` für threshold-Werte, sonst None.
fn float_of(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
}

/// Cache-Optionen oder None (Python `wanted`). `mode` = Einstellung `response_cache` (off|optin|on).
pub fn wanted_with(mode: &str, headers: &HeaderMap, body: &Value, endpoint: &str) -> Option<Opts> {
    wanted_with_limits(mode, headers, body, endpoint, &Limits::default())
}

/// Wie [`wanted_with`], zusätzlich mit Admin-Grenzen (TTL-Deckel, Schwellen-Untergrenze).
/// Der Nutzer darf die Grenzen nie lockern; geschärft werden sie still angewendet.
pub fn wanted_with_limits(mode: &str, headers: &HeaderMap, body: &Value, endpoint: &str, lim: &Limits) -> Option<Opts> {
    if endpoint != "chat" {
        return None;
    }
    let mode = mode.to_lowercase();
    if mode == "off" {
        return None;
    }
    let h = header(headers, "x-llmrouter-cache");
    let c = get(body, "cache").filter(|v| !v.is_null());
    let mut opt: Map<String, Value> = Map::new();
    let on = match c {
        Some(Value::Object(o)) => {
            opt = o.clone();
            !opt.get("no-cache").is_some_and(truthy) || !opt.get("no-store").is_some_and(truthy)
        }
        Some(v) => truthy_str(v),
        // Header `no-store` schaltet nur das Schreiben ab (Lesen bleibt); `no-cache`
        // bleibt wie bisher komplett aus (Parität zum Python-Verhalten, siehe Fixtures).
        None if h == "no-store" => true,
        None if !h.is_empty() => !matches!(h.as_str(), "no-cache" | "0" | "false" | "off" | "no"),
        None => mode == "on",
    };
    if !on || (mode != "on" && c.is_none() && h.is_empty()) {
        return None;
    }
    // `opt.get("ttl") or header or DEFAULT` – falsy Werte fallen durch, unlesbare → Standard
    let ttl_raw = opt
        .get("ttl")
        .filter(|v| truthy(v))
        .cloned()
        .or_else(|| {
            let t = header(headers, "x-llmrouter-cache-ttl");
            if t.is_empty() { None } else { Some(Value::String(t)) }
        });
    let ttl = ttl_raw.as_ref().and_then(int_of).unwrap_or(DEFAULT_TTL);
    let thr = opt
        .get("threshold")
        .filter(|v| truthy(v))
        .and_then(float_of)
        .filter(|t| t.is_finite()) // "NaN" ließe sich nicht begrenzen und schaltete den semantischen Cache still ab
        .unwrap_or(0.95);
    let semantic = opt.get("semantic").is_some_and(truthy) || truthy_str(&Value::String(header(headers, "x-llmrouter-cache-semantic")));
    // Explizite read/write-Schalter (Body oder Header) schärfer als no-cache/no-store:
    // `cache: {read: false}` = nur schreiben, `{write: false}` = nur lesen.
    let bool_opt = |names: &[&str], hdr: &str| -> Option<bool> {
        for n in names {
            if let Some(v) = opt.get(*n) {
                return Some(truthy(v));
            }
        }
        let hv = header(headers, hdr);
        if hv.is_empty() {
            None
        } else {
            Some(truthy_str(&Value::String(hv)))
        }
    };
    // Reihenfolge der Schalter: explizites `read`/`write` im Body gewinnt, dann
    // `no-cache`/`no-store` im Body, dann die Header read/write, dann `x-llmrouter-cache`.
    let read = if let Some(v) = opt.get("read") {
        truthy(v)
    } else if opt.get("no-cache").is_some_and(truthy) {
        false
    } else {
        bool_opt(&[], "x-llmrouter-cache-read").unwrap_or(true)
    };
    let write = if let Some(v) = opt.get("write") {
        truthy(v)
    } else if opt.get("no-store").is_some_and(truthy) || h == "no-store" {
        false
    } else {
        bool_opt(&[], "x-llmrouter-cache-write").unwrap_or(true)
    };
    let ns_raw = opt
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            let hv = header(headers, "x-llmrouter-cache-namespace");
            (!hv.is_empty()).then_some(hv)
        })
        .unwrap_or_default();
    Some(Opts {
        ttl: ttl.clamp(10, lim.max_ttl.min(MAX_TTL)),
        semantic,
        threshold: thr.clamp(lim.min_threshold, 0.9999),
        read,
        write,
        namespace: clean_namespace(&ns_raw),
    })
}

/// Wie `wanted`, Modus aus der Datenbank.
pub fn wanted(headers: &HeaderMap, body: &Value, endpoint: &str) -> Option<Opts> {
    let mode = db::get_setting("response_cache");
    let mode = if mode.is_empty() { "optin".to_string() } else { mode };
    wanted_with_limits(&mode, headers, body, endpoint, &limits())
}
/// Body ohne Felder, die nicht zum Schlüssel zählen (Python `_norm`).
fn norm(body: &Value) -> Value {
    let mut out = Map::new();
    if let Some(o) = body.as_object() {
        for (k, v) in o {
            if !IGNORE.contains(&k.as_str()) && !k.starts_with("_lr") {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(out)
}

/// Text der letzten Nutzer-Nachricht → (Index, Text, ist_multimodal).
/// Blöcke: nur `type == "text"` zusammengefügt; sobald Nicht-Text-Blöcke (Bilder/Dateien/Audio/Video)
/// enthalten sind, wird `is_multimodal = true` geliefert, damit der semantische Cache nicht kollidiert.
fn last_user(body: &Value) -> (Option<usize>, String, bool) {
    let msgs = get(body, "messages").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    for i in (0..msgs.len()).rev() {
        let m = &msgs[i];
        if get(m, "role").and_then(Value::as_str) != Some("user") {
            continue;
        }
        match get(m, "content") {
            Some(Value::String(s)) => return (Some(i), s.clone(), false),
            Some(Value::Array(bs)) => {
                let multimodal = bs.iter().any(|b| {
                    matches!(
                        get(b, "type").and_then(Value::as_str),
                        Some("image" | "image_url" | "input_image" | "file" | "input_file" | "audio" | "input_audio" | "video" | "video_url" | "document")
                    )
                });
                let parts: Vec<String> = bs
                    .iter()
                    .filter(|b| get(b, "type").and_then(Value::as_str) == Some("text"))
                    .map(|b| get(b, "text").and_then(Value::as_str).unwrap_or("").to_string())
                    .collect();
                return (Some(i), parts.join("\n"), multimodal);
            }
            _ => {}
        }
    }
    (None, String::new(), false)
}

/// Hash über `[user_id, in_fmt, policy, body]` mit sortierten Schlüsseln (Python `json.dumps(sort_keys=True)` + sha256).
fn hash_of(user_id: i64, in_fmt: &str, policy: &str, body: &Value) -> String {
    let s = if policy.is_empty() {
        dumps_opts(&serde_json::json!([user_id, in_fmt, body]), false, true)
    } else {
        dumps_opts(&serde_json::json!([user_id, in_fmt, policy, body]), false, true)
    };
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// → (exakter Schlüssel, Scope für die semantische Suche, Text der letzten Nutzer-Nachricht).
/// Der Scope ersetzt die letzte Nutzer-Nachricht durch einen Platzhalter, damit ähnliche Fragen im selben Scope liegen.
/// Bei multimodalen Nachrichten bleibt der semantische Text leer (kein Cross-Image-Fehltreffer).
pub fn keys(user_id: i64, in_fmt: &str, body: &Value) -> (String, String, String) {
    keys_with_policy(user_id, in_fmt, body, "")
}

/// Wie [`keys`], zusätzlich mit einem Policy-Fingerprint (Key-/Geo-/Endpoint-/Guardrail-Kontext).
pub fn keys_with_policy(user_id: i64, in_fmt: &str, body: &Value, policy: &str) -> (String, String, String) {
    let n = norm(body);
    let k = hash_of(user_id, in_fmt, policy, &n);
    let (i, txt, multimodal) = last_user(&n);
    if multimodal {
        return (k, String::new(), String::new());
    }
    let mut n2 = n.clone();
    if let (Some(i), Some(msgs)) = (i, n2.get_mut("messages").and_then(Value::as_array_mut)) {
        msgs[i] = serde_json::json!({"role": "user", "content": "<<frage>>"});
    }
    let scope = hash_of(user_id, in_fmt, policy, &n2);
    (k, scope, txt)
}

/// Treffer per exaktem Schlüssel (zählt `hits` hoch). Python `get`.
pub fn get_exact(k: &str) -> Option<Row> {
    let now = now_ts();
    let r = db::q1("SELECT * FROM response_cache WHERE k=? AND expires_at>?", &[&k, &now])?;
    db::ex("UPDATE response_cache SET hits=hits+1 WHERE k=?", &[&k]);
    Some(r)
}

/// Kosinus-Ähnlichkeit; 0.0 bei leeren, ungleich langen oder Null-Vektoren.
pub fn cos(a: &[f64], b: &[f64]) -> f64 {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let dot: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f64>().sqrt();
    let nb = b.iter().map(|y| y * y).sum::<f64>().sqrt();
    if na != 0.0 && nb != 0.0 { dot / (na * nb) } else { 0.0 }
}

/// Embedding aus der gespeicherten JSON-Spalte (Zahlenliste); sonst None.
fn parse_emb(s: &str) -> Option<Vec<f64>> {
    match serde_json::from_str::<Value>(s).ok()? {
        Value::Array(a) => a.iter().map(Value::as_f64).collect(),
        _ => None,
    }
}

/// Ähnlichster gültiger Eintrag im Scope (höchstens 500 neueste). Ab `threshold` Treffer. Python `find_similar`.
pub fn find_similar(scope: &str, vec: &[f64], threshold: f64) -> (Option<Row>, f64) {
    let now = now_ts();
    let rows = db::q(
        "SELECT * FROM response_cache WHERE scope=? AND expires_at>? AND emb IS NOT NULL ORDER BY created_at DESC LIMIT 500",
        &[&scope, &now],
    );
    let mut best: Option<Row> = None;
    let mut score = 0.0_f64;
    for r in rows {
        let Some(e) = parse_emb(r.str("emb")) else { continue };
        let s = cos(vec, &e);
        if s > score {
            best = Some(r);
            score = s;
        }
    }
    match best {
        Some(b) if score >= threshold => {
            db::ex("UPDATE response_cache SET hits=hits+1 WHERE k=?", &[&b.str("k")]);
            (Some(b), score)
        }
        _ => (None, score),
    }
}
/// Erster Schlüssel `a`, sonst `b` (Python `u.get(a, u.get(b))`).
fn pick<'a>(u: &'a Value, a: &str, b: &str) -> Option<&'a Value> {
    match get(u, a) {
        Some(v) => Some(v),
        None => get(u, b),
    }
}

/// Ganzzahl aus einem JSON-Zahlwert, sonst None.
fn num_i(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        _ => None,
    }
}

/// Fließkommazahl aus einem JSON-Zahlwert, sonst None.
fn num_f(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// Antwort speichern (Python `put`). `emb` wird als JSON-Liste abgelegt, leer → NULL. Alle paar Sekunden abgelaufene
/// Einträge löschen (Python: bei `int(now) % 50 == 0`).
/// Felder eines Cache-Eintrags für [`put`] (zusammengefasst, damit die Signatur klein bleibt).
/// Kandidat 3: `route_geo` der tatsächlich genutzten Route wird mitgespeichert, damit ein
/// Treffer nur gilt, wenn die Route zur Geo-Pflicht/Host des aktuellen Requests passt.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub k: &'a str,
    pub scope: &'a str,
    pub user_id: i64,
    pub slug: &'a str,
    pub in_fmt: &'a str,
    pub ttl: i64,
    pub emb: Option<&'a [f64]>,
    pub route_geo: Option<&'a str>,
    /// Namespace der Anfrage; leerer Bereich speichert kein Feld (Alt-Einträge bleiben lesbar).
    pub namespace: &'a str,
}

pub fn put(e: Entry<'_>, data: &Value) {
    let Entry { k, scope, user_id, slug, in_fmt, ttl, emb, route_geo, namespace } = e;
    let empty = Value::Object(Map::new());
    let u = get(data, "usage").filter(|v| truthy(v)).unwrap_or(&empty);
    let pt = num_i(pick(u, "prompt_tokens", "input_tokens"));
    let ct = num_i(pick(u, "completion_tokens", "output_tokens"));
    let cost = num_f(get(u, "cost"));
    let now = now_ts();
    // Kandidat 3: Geo wird im Antwort-JSON (`_lr_geo`) mitgespeichert – keine Schema-Änderung nötig.
    // Trefferprüfung in `handle.rs` wertet sie aus und entfernt sie vor der Ausgabe.
    let mut stored = data.clone();
    if let Some(o) = stored.as_object_mut() {
        match route_geo {
            Some(g) => { o.insert("_lr_geo".into(), Value::String(g.to_string())); }
            None => { o.remove("_lr_geo"); }
        }
        // Namespace im Eintrag festhalten (wie Geo): ein Treffer gilt nur im selben Bereich.
        if namespace.is_empty() {
            o.remove("_lr_ns");
        } else {
            o.insert("_lr_ns".into(), Value::String(namespace.to_string()));
        }
    }
    let resp = dumps_opts(&stored, false, false);
    // R5-8: übergroße Einträge gar nicht speichern (sonst wächst die DB unbegrenzt).
    if resp.len() > MAX_ENTRY_BYTES {
        return;
    }
    let emb_s: Option<String> = emb
        .filter(|e| !e.is_empty())
        .map(|e| dumps_opts(&Value::Array(e.iter().map(|x| Value::from(*x)).collect()), false, false));
    let exp = now + ttl as f64;
    db::ex(
        "INSERT OR REPLACE INTO response_cache(k, scope, user_id, model, endpoint, in_fmt, response, emb, prompt_tokens, \
         completion_tokens, cost, hits, created_at, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?,?)",
        &[&k, &scope, &user_id, &slug, &"chat", &in_fmt, &resp, &emb_s, &pt, &ct, &cost, &now, &exp],
    );
    if (now as i64) % 50 == 0 {
        db::ex("DELETE FROM response_cache WHERE expires_at<?", &[&now]);
    }
    // R5-8: Gesamtzahl pro Nutzer deckeln (älteste zuerst weg).
    let cnt = db::q1("SELECT COUNT(*) n FROM response_cache WHERE user_id=?", &[&user_id]).map(|r| r.i64("n")).unwrap_or(0);
    if cnt > MAX_ENTRIES_PER_USER {
        let over = cnt - MAX_ENTRIES_PER_USER;
        let old: Vec<i64> = db::q(
            "SELECT rowid FROM response_cache WHERE user_id=? ORDER BY created_at ASC LIMIT ?",
            &[&user_id, &over],
        )
        .iter()
        .map(|r| r.i64("rowid"))
        .collect();
        for id in old {
            db::ex("DELETE FROM response_cache WHERE rowid=?", &[&id]);
        }
    }
}

/// Treffer bekommt eine neue ID (Clients deduplizieren sonst) und `usage.cost = 0` (Python `fresh_ids`).
pub fn fresh_ids(data: &Value, in_fmt: &str) -> Value {
    let mut d = data.clone();
    // Kandidat 3: interne Geo-Markierungen nie an den Client.
    if let Some(o) = d.as_object_mut() {
        o.remove("_lr_geo");
        o.remove("_lr_geo_also");
        o.remove("_lr_ns");
    }
    let prefix = if in_fmt == "anthropic" { "msg_" } else { "gen-" };
    let hex = uuid::Uuid::new_v4().simple().to_string();
    if let Some(o) = d.as_object_mut() {
        o.insert("id".into(), Value::String(format!("{prefix}{}", &hex[..24])));
        if in_fmt != "anthropic" {
            o.insert("created".into(), Value::from(now_ts() as i64));
        }
    }
    if let Some(u) = d.get_mut("usage").and_then(Value::as_object_mut) {
        u.insert("cost".into(), Value::from(0.0));
        u.insert("is_cache_hit".into(), Value::Bool(true));
    }
    d
}
/// Ausspielen als OpenAI-Chat-Stream (Python `sse_openai`).
pub fn sse_openai(d: &Value) -> Vec<Vec<u8>> {
    use crate::translate::sse;
    let mut base = Map::new();
    base.insert("id".into(), get(d, "id").cloned().unwrap_or(Value::Null));
    base.insert("object".into(), Value::from("chat.completion.chunk"));
    let created = get(d, "created").filter(|v| truthy(v)).cloned().unwrap_or_else(|| Value::from(now_ts() as i64));
    base.insert("created".into(), created);
    base.insert("model".into(), get(d, "model").cloned().unwrap_or(Value::Null));
    let ch = get(d, "choices").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap_or(Value::Object(Map::new()));
    let msg = get(&ch, "message").cloned().unwrap_or(Value::Object(Map::new()));
    let chunk = |delta: Value, finish: Value| -> Value {
        let mut c = base.clone();
        c.insert("choices".into(), serde_json::json!([{"index": 0, "delta": delta, "finish_reason": finish}]));
        Value::Object(c)
    };
    let mut out = vec![sse(
        &chunk(serde_json::json!({"role": "assistant", "content": ""}), Value::Null),
        None,
    )];
    if truthy(&get(&msg, "reasoning").cloned().unwrap_or(Value::Null)) {
        out.push(sse(&chunk(serde_json::json!({"reasoning": get(&msg, "reasoning")}), Value::Null), None));
    }
    if truthy(&get(&msg, "content").cloned().unwrap_or(Value::Null)) {
        out.push(sse(&chunk(serde_json::json!({"content": get(&msg, "content")}), Value::Null), None));
    }
    if let Some(tcs) = get(&msg, "tool_calls").and_then(Value::as_array) {
        for (i, tc) in tcs.iter().enumerate() {
            let mut t = tc.as_object().cloned().unwrap_or_default();
            t.insert("index".into(), Value::from(i as i64));
            out.push(sse(&chunk(serde_json::json!({"tool_calls": [Value::Object(t)]}), Value::Null), None));
        }
    }
    let finish = get(&ch, "finish_reason").filter(|v| truthy(v)).cloned().unwrap_or(Value::from("stop"));
    out.push(sse(&chunk(serde_json::json!({}), finish), None));
    if get(d, "usage").is_some_and(truthy) {
        let mut c = base.clone();
        c.insert("choices".into(), Value::Array(vec![]));
        c.insert("usage".into(), get(d, "usage").cloned().unwrap_or(Value::Null));
        out.push(sse(&Value::Object(c), None));
    }
    out.push(b"data: [DONE]\n\n".to_vec());
    out
}
/// Ausspielen als Anthropic-Messages-Stream (Python `sse_anthropic`).
pub fn sse_anthropic(d: &Value) -> Vec<Vec<u8>> {
    use crate::translate::sse;
    let u: Map<String, Value> = get(d, "usage").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut start: Map<String, Value> = d
        .as_object()
        .map(|o| o.iter().filter(|(k, _)| !matches!(k.as_str(), "content" | "stop_reason" | "stop_sequence")).map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    let mut usage_start = u.clone();
    usage_start.insert("output_tokens".into(), Value::from(1));
    start.insert("content".into(), Value::Array(vec![]));
    start.insert("stop_reason".into(), Value::Null);
    start.insert("stop_sequence".into(), Value::Null);
    start.insert("usage".into(), Value::Object(usage_start));
    let mut out = vec![sse(
        &serde_json::json!({"type": "message_start", "message": Value::Object(start)}),
        Some("message_start"),
    )];
    let blocks = get(d, "content").and_then(Value::as_array).cloned().unwrap_or_default();
    for (i, b) in blocks.iter().enumerate() {
        let t = get(b, "type").and_then(Value::as_str).unwrap_or("");
        match t {
            "text" => {
                out.push(sse(
                    &serde_json::json!({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}}),
                    Some("content_block_start"),
                ));
                let txt = get(b, "text").filter(|v| truthy(v)).cloned().unwrap_or(Value::from(""));
                out.push(sse(
                    &serde_json::json!({"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": txt}}),
                    Some("content_block_delta"),
                ));
            }
            "tool_use" => {
                let mut cb = b.as_object().cloned().unwrap_or_default();
                cb.insert("input".into(), Value::Object(Map::new()));
                out.push(sse(
                    &serde_json::json!({"type": "content_block_start", "index": i, "content_block": Value::Object(cb)}),
                    Some("content_block_start"),
                ));
                let input = get(b, "input").filter(|v| truthy(v)).cloned().unwrap_or(Value::Object(Map::new()));
                out.push(sse(
                    &serde_json::json!({"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": dumps_opts(&input, false, false)}}),
                    Some("content_block_delta"),
                ));
            }
            "thinking" => {
                out.push(sse(
                    &serde_json::json!({"type": "content_block_start", "index": i, "content_block": {"type": "thinking", "thinking": ""}}),
                    Some("content_block_start"),
                ));
                let th = get(b, "thinking").filter(|v| truthy(v)).cloned().unwrap_or(Value::from(""));
                out.push(sse(
                    &serde_json::json!({"type": "content_block_delta", "index": i, "delta": {"type": "thinking_delta", "thinking": th}}),
                    Some("content_block_delta"),
                ));
                if let Some(sig) = get(b, "signature").filter(|v| truthy(v)) {
                    out.push(sse(
                        &serde_json::json!({"type": "content_block_delta", "index": i, "delta": {"type": "signature_delta", "signature": sig}}),
                        Some("content_block_delta"),
                    ));
                }
            }
            _ => out.push(sse(
                &serde_json::json!({"type": "content_block_start", "index": i, "content_block": b}),
                Some("content_block_start"),
            )),
        }
        out.push(sse(&serde_json::json!({"type": "content_block_stop", "index": i}), Some("content_block_stop")));
    }
    let stop = get(d, "stop_reason").filter(|v| truthy(v)).cloned().unwrap_or(Value::from("end_turn"));
    let stop_seq = get(d, "stop_sequence").cloned().unwrap_or(Value::Null);
    let out_tok = get(&Value::Object(u), "output_tokens").cloned().unwrap_or(Value::from(0));
    out.push(sse(
        &serde_json::json!({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": stop_seq}, "usage": {"output_tokens": out_tok}}),
        Some("message_delta"),
    ));
    out.push(sse(&serde_json::json!({"type": "message_stop"}), Some("message_stop")));
    out
}
