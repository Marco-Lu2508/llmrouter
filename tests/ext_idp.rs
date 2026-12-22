//! Tests für ext::idp: OIDC mit mehreren Anbietern, IdP-Admin, Login-Seite, Passwort-Gate ohne Orakel,
//! Konto-Verknüpfung. Fake-OIDC-Anbieter (und Fake-Graph) auf 127.0.0.1 – keine echten Netz-Calls.
//! Die Tests bauen aufeinander auf (gemeinsame DB, Stufen laufen in Reihenfolge genau einmal).
mod common;
#[path = "ext_idp/client.rs"]
mod client;
#[path = "ext_idp/keys.rs"]
mod keys;
#[path = "ext_idp/oidc.rs"]
mod oidc;
#[path = "ext_idp/flow.rs"]
mod flow;
#[path = "ext_idp/cases.rs"]
mod cases;
#[path = "ext_idp/ou.rs"]
mod ou;

use client::{C, R};
use common::{FakeUpstream, PW, TestApp};
use llmrouter::db::{self, Row, RowExt};
use llmrouter::security;

static DONE: tokio::sync::Mutex<usize> = tokio::sync::Mutex::const_new(0);

pub struct Env {
    pub app: TestApp,
    pub c: C,
    pub up: String,
    _fake: FakeUpstream,
}

impl Env {
    pub async fn new() -> Env {
        let app = TestApp::spawn().await;
        // Modul Anmeldung & SSO an (ohne Identitätsanbieter wären die Admin-Seiten sonst aus)
        db::set_setting("mod_sso", "1");
        let fake = FakeUpstream::spawn(oidc::router()).await;
        let c = C::new(&app.base_url);
        // Basis-Nutzer: Admin + Mitglied + lokaler Nutzer (werden in Stufe 0 angelegt, falls fehlend)
        Env { up: fake.base.clone(), app, c, _fake: fake }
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

pub fn user_by_email(email: &str) -> Row {
    db::q1("SELECT * FROM users WHERE email=?", &[&email]).expect("user")
}

pub async fn login(c: &C, email: &str) {
    c.clear();
    c.post("/login", &[("email", email), ("password", PW)]).await;
}

/// CSRF von `page` holen (Standard: die Seite selbst), dann POST ohne Redirect-Folgen.
pub async fn post(c: &C, url: &str, data: &[(&str, &str)], page: Option<&str>) -> R {
    let html = c.get(page.unwrap_or(url)).await.text;
    let tok = TestApp::csrf_of(&html).unwrap_or_default();
    // Admin-Seiten tragen das Token als erstes csrf-Feld; kleinere Seiten (Account) ebenso.
    let mut f: Vec<(&str, &str)> = vec![("csrf", tok.as_str())];
    f.extend_from_slice(data);
    c.post(url, &f).await
}

async fn run_upto(n: usize) {
    let mut done = DONE.lock().await;
    while *done < n {
        let env = Env::new().await;
        match *done {
            0 => {
                mkuser("idpadmin@t.org", "admin");
                mkuser("idpmem@t.org", "user");
                cases::t_admin(&env).await;
            }
            1 => cases::t_login(&env).await,
            2 => cases::t_groups(&env).await,
            3 => cases::t_entra(&env).await,
            4 => cases::t_bad_tokens(&env).await,
            5 => cases::t_link_and_existing(&env).await,
            6 => cases::t_gate(&env).await,
            7 => ou::t_ou(&env).await,
            8 => ou::t_ou_no_dn_claim(&env).await,
            _ => cases::t_legacy(&env).await,
        }
        *done += 1;
    }
}

macro_rules! staged {
    ($($n:expr => $name:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $name() {
            // Die Stufen teilen sich DB + Fake-Anbieter → nacheinander laufen lassen (kein Parallel-Lärm).
            static SEQ: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
            let _g = SEQ.lock().await;
            run_upto($n).await;
        }
    )*};
}

staged! {
    1 => test_idp_admin_pages,
    2 => test_idp_login_two_providers,
    3 => test_idp_groups_to_department,
    4 => test_idp_entra_overage_and_oid,
    5 => test_idp_rejects_bad_tokens,
    6 => test_idp_link_existing_and_unlink,
    7 => test_idp_password_gate_no_oracle,
    8 => test_idp_ou_dn_claim_and_graph,
    9 => test_idp_ou_no_dn_claim_ignored,
    10 => test_idp_legacy_sso_alias,
}
