//! /docs/admin (Admin-Anleitung): nur Admins sehen die Seite (200), Nicht-Admins und
//! Anonyme erhalten 404; der Link steht nur für Admins in /docs und in der Admin-Navigation.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use llmrouter::db::{self, RowExt};

use common::{PW, TestApp};

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

fn mkuser(email: &str, role: &str) -> i64 {
    match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => {
            db::ex("UPDATE users SET role=?, active=1, exempt=1 WHERE id=?", &[&role, &u.i64("id")]);
            u.i64("id")
        }
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &llmrouter::security::hash_password(PW), &role, &fix::now()],
        ),
    }
}

async fn client_for(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert_eq!(st(&r), 303, "Login {email}");
    c
}

async fn text(c: &reqwest::Client, app: &TestApp, path: &str) -> (u16, String) {
    let r = c.get(app.url(path)).send().await.expect("GET");
    let code = st(&r);
    (code, r.text().await.unwrap_or_default())
}

fn assert_no_internals(html: &str, kontext: &str) {
    // Keine internen Hosts/Netze im gerenderten HTML (Namen/Domains prüft zusätzlich der Export-Scan)
    for bad in [".internal", ".home/", ".lan/", "192.168.", "10.0.", "172.16."] {
        assert!(!html.contains(bad), "{kontext} enthält internen Wert {bad:?}");
    }
}

#[tokio::test]
async fn test_docs_admin_only_for_admins() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    mkuser("docs-admin@example.org", "admin");
    mkuser("docs-user@example.org", "user");

    // Admin: Seite 200 mit Inhalt, Nav-Link in /docs und in der Admin-Navigation.
    let admin = client_for(&app, "docs-admin@example.org").await;
    let (code, html) = text(&admin, &app, "/docs/admin").await;
    assert_eq!(code, 200);
    for needle in ["Admin-Anleitung", "Anbieter einrichten", "Azure", "Vertex", "Bedrock", "SSO", "Abteilungen", "Datenresidenz", "Tool-Gebühren", "Background"] {
        assert!(html.contains(needle), "/docs/admin fehlt {needle:?}");
    }
    assert_no_internals(&html, "/docs/admin");
    let (_, docs) = text(&admin, &app, "/docs").await;
    assert!(docs.contains("/docs/admin"), "Admin sieht Link auf /docs nicht");
    assert!(docs.contains("Datenresidenz"), "/docs fehlt Datenresidenz");
    assert_no_internals(&docs, "/docs (Admin)");
    let (_, admin_page) = text(&admin, &app, "/admin").await;
    assert!(admin_page.contains("/docs/admin"), "Admin-Navigation ohne Link zur Admin-Anleitung");

    // Normale Nutzer: 404 auf der Seite, kein Link auf /docs.
    let user = client_for(&app, "docs-user@example.org").await;
    let (code, _) = text(&user, &app, "/docs/admin").await;
    assert_eq!(code, 404, "Nicht-Admin darf /docs/admin nicht sehen");
    let (_, docs) = text(&user, &app, "/docs").await;
    assert!(!docs.contains("/docs/admin"), "Nicht-Admin darf den Link nicht sehen");

    // Anonym: 404 (kein Login-Redirect, Existenz wird nicht verraten).
    let anon = app.new_client(false);
    let (code, _) = text(&anon, &app, "/docs/admin").await;
    assert_eq!(code, 404, "Anonymer darf /docs/admin nicht sehen");
    let (_, docs) = text(&anon, &app, "/docs").await;
    assert!(!docs.contains("/docs/admin"), "Anonymer darf den Link nicht sehen");
}
