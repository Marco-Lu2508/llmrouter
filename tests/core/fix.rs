//! Fixtures für die core-Tests: Provider/Modelle/Routen/Usage direkt per `db::ex` (wie die Python-Fixtures in
//! tests/test_conv_routing.py, test_pin_first.py, test_routing_learn.py). Alle Tests teilen eine DB und die
//! prozessweiten Caches → jeder Test hält `serial()` und setzt die Caches zurück.
#![allow(dead_code)]

use std::collections::HashMap;

use llmrouter::core::conv::{Ctx, EXPLICIT_TTL};
use llmrouter::core::routing::routes_for;
use llmrouter::core::stats::Profile;
use llmrouter::core::{month_of, now_ts, reset_caches, Route};
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use parking_lot::{Mutex, MutexGuard};

static SERIAL: Mutex<()> = Mutex::new(());

/// Test-Sperre + frische Caches (Python: `_reset()` bzw. `core._stats_cache.clear()` …).
pub fn serial() -> MutexGuard<'static, ()> {
    crate::common::init_env();
    let g = SERIAL.lock();
    reset_caches();
    g
}

/// Provider anlegen (vorher gleichnamigen löschen; Routen fallen per CASCADE mit).
pub fn prov(name: &str, base: &str, pin: i64) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name, label, type, base_url, api_key_enc, key_hint, enabled, created_at, pin_first)\
         VALUES(?,?,?,?,?,?,1,?,?)",
        &[&name, &name.to_uppercase(), &"openai", &base, &security::encrypt("sk-test"), &"…t", &now_ts(), &pin],
    )
}

/// Modell holen oder anlegen.
pub fn model(slug: &str, name: &str, author: &str) -> i64 {
    match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)", &[&slug, &name, &author, &now_ts()]),
    }
}

/// Route anlegen: (Modell, Provider, Upstream-Modell, Preise in/out, Cache-Read, Cache-Write).
pub fn route(mid: i64, pid: i64, up: &str, p: (f64, f64), cache: (Option<f64>, Option<f64>)) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,price_cache_read,price_cache_write,enabled)\
         VALUES(?,?,?,?,?,?,?,1)",
        &[&mid, &pid, &up, &p.0, &p.1, &cache.0, &cache.1],
    )
}

/// Nutzer holen oder anlegen (exempt, aktiv).
pub fn user(email: &str) -> i64 {
    match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &now_ts()],
        ),
    }
}

pub fn routes(mid: i64) -> Vec<Route> {
    routes_for(mid, None, None)
}

pub fn find(rs: &[Route], route_id: i64) -> Route {
    rs.iter().find(|r| r.route_id == route_id).cloned().unwrap_or_else(|| panic!("Route {route_id} fehlt"))
}

/// Profil wie `PROF` im Python-Test (100k Prompt, 99k Präfix, 300 Output, Quote 0,95).
pub fn prof(cc: bool) -> Profile {
    Profile { prompt: 100_000, prefix: 99_000, out: 300, cc, rate: 0.95, rate_src: "", raw: 0 }
}

pub fn ctx(warm: Option<i64>, gap: Option<f64>, ur: &[(i64, f64)], turn: i64) -> Ctx {
    Ctx { warm, gap, ur: ur.iter().copied().collect::<HashMap<_, _>>(), turn, cc_ttl: EXPLICIT_TTL }
}

/// Eine usage-Zeile (Python: `INSERT INTO usage(...)` in den Tests); `ago` = Sekunden vor jetzt.
#[derive(Default)]
pub struct U<'a> {
    pub uid: i64,
    pub model: &'a str,
    pub route: i64,
    pub provider: &'a str,
    pub status: i64,
    pub ago: f64,
    pub prompt: i64,
    pub completion: i64,
    pub cached: i64,
    pub latency: i64,
    pub conv: Option<(&'a str, i64, Option<f64>)>,
}

pub fn add_usage(u: &U) -> i64 {
    let ts = now_ts() - u.ago;
    let month = month_of(Some(ts));
    let (ck, turn, gap) = match u.conv {
        Some((k, t, g)) => (Some(k), Some(t), g),
        None => (None, None, None),
    };
    db::ex(
        "INSERT INTO usage(ts, month, user_id, model, route_id, provider, prompt_tokens, completion_tokens, cached_tokens,\
         cost, status, latency_ms, conv_key, conv_turn, conv_gap) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        &[&ts, &month, &u.uid, &u.model, &u.route, &u.provider, &u.prompt, &u.completion, &u.cached, &0i64, &u.status, &u.latency, &ck, &turn, &gap],
    )
}
