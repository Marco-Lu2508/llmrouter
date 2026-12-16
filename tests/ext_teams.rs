//! Tests für ext::teams + ext::gateway_extra (Port von tests/test_ext_teams.py und den gateway_extra-Teilen von
//! tests/test_ext_gateway_extra.py). Die Python-Tests bauen aufeinander auf (gemeinsamer Zustand `T`); hier läuft jeder
//! Test über `run_upto(n)`, das die Stufen in Python-Reihenfolge genau einmal ausführt – unabhängig von der Testreihenfolge.
//! Fake-OIDC-Anbieter und App laufen auf 127.0.0.1, keine echten Netz-Calls.
mod common;
#[path = "ext_teams/client.rs"]
mod client;
#[path = "ext_teams/keys.rs"]
mod keys;
#[path = "ext_teams/stages_a.rs"]
mod stages_a;
#[path = "ext_teams/stages_b.rs"]
mod stages_b;

// SSO/OIDC-Tests stehen in tests/ext_idp.rs (mehrere Anbieter).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use client::{C, R};
use common::{PW, TestApp};
use llmrouter::db::{self, RowExt};
use llmrouter::security;

/// Gemeinsamer Zustand zwischen den Stufen (Python `T`).
static T: LazyLock<Mutex<HashMap<String, i64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn t_set(k: &str, v: i64) {
    T.lock().unwrap_or_else(|e| e.into_inner()).insert(k.to_string(), v);
}

pub fn t_get(k: &str) -> i64 {
    T.lock().unwrap_or_else(|e| e.into_inner()).get(k).copied().unwrap_or(0)
}

pub struct Env {
    pub app: TestApp,
    pub c: C,
}

impl Env {
    pub async fn new() -> Env {
        let app = TestApp::spawn().await;
        let c = C::new(&app.base_url);
        Env { app, c }
    }
}

pub fn mkuser(email: &str, role: &str) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return r.i64("id");
    }
    let name = email.split('@').next().unwrap_or("");
    db::ex(
        "INSERT INTO users(email, pw_hash, name, role, created_at) VALUES(?,?,?,?,?)",
        &[&email, &security::hash_password(PW), &name, &role, &db::now()],
    )
}

pub fn uid(email: &str) -> i64 {
    db::q1("SELECT id FROM users WHERE email=?", &[&email]).map(|r| r.i64("id")).unwrap_or(0)
}

pub async fn login(c: &C, email: &str) {
    c.clear();
    c.post("/login", &[("email", email), ("password", PW)]).await;
}

/// `post(c, url, data, page)`: CSRF-Token von `page` holen (Standard `/settings/teams`), dann POST ohne Redirect-Folgen.
pub async fn post(c: &C, url: &str, data: &[(&str, &str)], page: Option<&str>) -> R {
    let html = c.get(page.unwrap_or("/settings/teams")).await.text;
    let tok = TestApp::csrf_of(&html).unwrap_or_default();
    let mut f: Vec<(&str, &str)> = vec![("csrf", tok.as_str())];
    f.extend_from_slice(data);
    c.post(url, &f).await
}

/// Roh-Key aus `<code id="nk">…</code>`.
pub fn raw_key(html: &str) -> String {
    let re = regex::Regex::new(r#"<code id="nk">([^<]+)</code>"#).expect("regex");
    re.captures(html).map(|m| m[1].to_string()).unwrap_or_default()
}

pub fn team_id_of(loc: &str) -> i64 {
    let re = regex::Regex::new(r"/settings/teams/(\d+)").expect("regex");
    re.captures(loc).and_then(|m| m[1].parse().ok()).unwrap_or(0)
}

/// Stufen in Python-Reihenfolge; jede läuft genau einmal (in dem Test, der sie als Erster braucht).
static DONE: tokio::sync::Mutex<usize> = tokio::sync::Mutex::const_new(0);

pub async fn run_upto(n: usize) {
    let mut done = DONE.lock().await;
    while *done < n {
        let env = Env::new().await;
        match *done {
            0 => stages_a::test_team_crud_and_rights(&env).await,
            1 => stages_a::test_team_keys_budget_and_usage_hook(&env).await,
            2 => stages_a::test_team_stats_current_and_previous_month(&env).await,
            3 => stages_b::test_admin_teams_page_and_delete(&env).await,
            4 => stages_b::test_pages_csp_links_and_docs(&env).await,
            _ => stages_b::test_docs_section(&env).await,
        }
        *done += 1;
    }
}

macro_rules! staged {
    ($($n:expr => $name:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $name() {
            run_upto($n).await;
        }
    )*};
}

staged! {
    1 => test_team_crud_and_rights,
    2 => test_team_keys_budget_and_usage_hook,
    3 => test_team_stats_current_and_previous_month,
    4 => test_admin_teams_page_and_delete,
    5 => test_pages_csp_links_and_docs,
    6 => test_docs_section,
}

// gateway_extra-Teile aus test_ext_gateway_extra.py (unabhängig vom Teams-Zustand)
#[tokio::test]
async fn test_check_input_no_config_is_noop() {
    stages_b::gx_check_input_no_config_is_noop().await;
}

#[tokio::test]
async fn test_links_and_docs() {
    stages_b::gx_links_and_docs().await;
}
