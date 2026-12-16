//! Kleine Fixture-Helfer für die gleichnamigen Python-Tests (Gegenstücke zu _prov/_use/env in tests/test_billing_sync.py).
use llmrouter::core::{self, Route};
use llmrouter::db::{self, RowExt};
use llmrouter::openrouter::util::now;
use llmrouter::security;
use serde_json::{Value, json};

use super::dump::reset_db;

pub const D0: f64 = 1_795_392_000.0; // 2026-11-23 00:00 UTC
pub const D1: f64 = D0 + 86400.0;

pub fn prov(name: &str, ty: &str, base: &str, via: Option<i64>, fee: Option<f64>, bk: Option<&str>) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    let (k, b) = (security::encrypt("sk-bs"), bk.map(security::encrypt));
    db::ex(
        "INSERT INTO providers(name, label, type, base_url, api_key_enc, key_hint, enabled, created_at, via_id, fee_pct, billing_key_enc) \
         VALUES(?,?,?,?,?,?,1,?,?,?,?)",
        &[&name, &name.to_uppercase(), &ty, &base, &k, &"…bs", &now(), &via, &fee, &b],
    )
}

pub fn user(email: &str) -> i64 {
    db::q1("SELECT id FROM users WHERE email=?", &[&email]).map(|r| r.i64("id")).unwrap_or_else(|| {
        db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &now()],
        )
    })
}

pub fn model(slug: &str, om: &str) -> i64 {
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities) VALUES(?,?,?,1,?,?)",
        &[&slug, &slug, &slug.split('/').next().unwrap_or(""), &now(), &om],
    )
}

pub fn route(mid: i64, pid: i64, up: &str, pin: f64, pout: f64) -> i64 {
    db::ex(
        "INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)",
        &[&mid, &pid, &up, &pin, &pout],
    )
}

/// Umgebung wie die pytest-Fixture `env`: Anbieter, Routen, zwei Nutzer; vorher alles leeren.
#[allow(dead_code)]
pub struct Env {
    pub mid: i64,
    pub or: i64,
    pub sub: i64,
    pub oai: i64,
    pub di: i64,
    pub r_sub: i64,
    pub r_oai: i64,
    pub r_di: i64,
    pub u: [i64; 2],
}

pub fn env() -> Env {
    crate::common::init_env();
    reset_db();
    let mid = model("bs/model", "text");
    let or = prov("bs-or", "openrouter", "http://127.0.0.1:9/bs-or/api/v1", None, Some(5.5), None);
    let sub = prov("bs-sub", "openrouter", "http://127.0.0.1:9/bs-or/api/v1", Some(or), None, None);
    let oai = prov("bs-oai", "openai", "https://api.openai.com/v1", None, None, Some("sk-admin-bs"));
    let di = prov("bs-direct", "openai", "http://127.0.0.1:9/bs-direct/v1", None, None, None);
    Env {
        mid,
        or,
        sub,
        oai,
        di,
        r_sub: route(mid, sub, "m", 1.0, 2.0),
        r_oai: route(mid, oai, "m", 1.0, 2.0),
        r_di: route(mid, di, "m", 1.0, 2.0),
        u: [user("bs1@example.org"), user("bs2@example.org")],
    }
}

pub fn route_of(e: &Env, rid: i64) -> Route {
    llmrouter::core::routing::routes_for(e.mid, None, None).into_iter().find(|r| r.route_id == rid).expect("Route")
}

pub fn provider_row(id: i64) -> db::Row {
    db::q1("SELECT * FROM providers WHERE id=?", &[&id]).expect("Provider")
}

/// `_use(env, k, uid, cost, …)`.
#[allow(clippy::too_many_arguments)]
pub fn use_(e: &Env, rid: i64, pname: &str, uid: i64, cost: f64, up: Option<f64>, status: i64, src: Option<&str>, pt: i64, est: Option<i64>) {
    let mut kw = db::Row::new();
    let mut put = |k: &str, v: Value| {
        kw.insert(k.into(), v);
    };
    put("ts", json!(D0 + 3600.0));
    put("user_id", json!(uid));
    put("model", json!("bs/model"));
    put("route_id", json!(rid));
    put("provider", json!(pname));
    put("prompt_tokens", json!(pt));
    put("completion_tokens", json!(10));
    put("cost", json!(cost));
    put("upstream_cost", json!(up));
    put("status", json!(status));
    put("cost_src", json!(src));
    put("prompt_est", json!(est));
    let _ = e;
    core::record_usage(kw);
}

/// Buchungszeilen (`model='manual'`) je Nutzer summiert (`_manual`).
pub fn manual(prov: &str) -> std::collections::HashMap<i64, f64> {
    db::q("SELECT user_id, SUM(cost) c FROM usage WHERE model='manual' AND provider=? GROUP BY 1", &[&prov])
        .iter()
        .map(|r| (r.i64("user_id"), r.f64("c")))
        .collect()
}
