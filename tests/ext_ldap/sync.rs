//! Abgleich-Tests: Offboarding, Gruppenwechsel, Server-Ausfall, 30-%-Schutzschwelle, Admin-Route.
use super::*;
use crate::fake::{self, Directory, Entry, FakeLdap};

fn force_due(idp: &Idp) {
    db::ex("DELETE FROM settings WHERE k=?", &[&format!("ldap_sync_{}", idp.id)]);
}

async fn login_ok(app: &common::TestApp, slug: &str, user: &str, pw: &str) {
    let r = app.post_form(&format!("/auth/ldap/{slug}"), &[("username", user), ("password", pw), ("next", "/")]).await;
    assert_eq!(location(&r), "/", "Login {user} über {slug}: {}", location(&r));
}

fn add_user(mut d: Directory, name: &str, pw: &str) -> Directory {
    let (e, dn) = ad_user(name, pw);
    d.entries.push(e);
    d.passwords.insert(fake::normalize_dn(&dn), pw.to_string());
    d
}

#[tokio::test]
async fn sync_updates_groups_then_deactivates_removed() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(single_user_dir("sara", "sara-pw")).await;
    let idp = mk_idp("ldap-s1", ad_config(&fake.ldap_url()), SVC_PW);
    let dept = model::create("Sync-Abteilung (Test)", None, None).expect("dept");
    db::ex(
        "INSERT INTO group_maps(idp_id, ext_group, department_id, priority, created_at) VALUES(?,?,?,?,?)",
        &[&idp.id, &"LLM Users", &dept, &1, &db::now()],
    );
    let app = common::TestApp::spawn().await;
    login_ok(&app, "ldap-s1", "sara", "sara-pw").await;
    assert_eq!(user_by_email("sara@firma.local").opt_i64("department_id"), Some(dept));

    // Gruppe geändert → Abteilung wird beim Abgleich zurückgenommen
    {
        let mut d = fake.dir.lock().expect("dir");
        d.entry_mut(&user_dn("sara")).expect("sara").set("memberOf", &[&group_dn("Andere")]);
    }
    force_due(&idp);
    llmrouter::ext::idp::ldap::sync_all().await;
    let u = user_by_email("sara@firma.local");
    assert!(u.bool("active"), "noch aktiv");
    assert_eq!(u.opt_i64("department_id"), None, "Abteilung nach Gruppenwechsel weg");

    // Person entfernt → gesperrt
    {
        let mut d = fake.dir.lock().expect("dir");
        d.remove_dn(&user_dn("sara"));
    }
    force_due(&idp);
    llmrouter::ext::idp::ldap::sync_all().await;
    let u = user_by_email("sara@firma.local");
    assert!(!u.bool("active"), "entfernter Nutzer gesperrt");
    assert_eq!(u.str("deact_src"), idp.source());
    let st = llmrouter::ext::idp::ldap::status_json(&idp);
    assert_eq!(st.get("ok").and_then(|v| v.as_bool()), Some(true), "{st}");
    assert!(st.get("deact").and_then(|v| v.as_i64()).unwrap_or(0) >= 1, "{st}");
    assert!(st.get("ts_text").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()), "{st}");
}

#[tokio::test]
async fn sync_server_down_changes_nothing() {
    let _g = SERIAL.lock().await;
    let dir = add_user(test_dir(), "erin", "erin-pw");
    let mut fake = FakeLdap::spawn(dir).await;
    let idp = mk_idp("ldap-s2", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    login_ok(&app, "ldap-s2", "erin", "erin-pw").await;
    fake.stop();
    force_due(&idp);
    llmrouter::ext::idp::ldap::sync_all().await;
    assert!(user_by_email("erin@firma.local").bool("active"), "Server weg → nichts gesperrt");
    let st = llmrouter::ext::idp::ldap::status_json(&idp);
    assert_eq!(st.get("ok").and_then(|v| v.as_bool()), Some(false), "{st}");
    assert!(!st.get("err").and_then(|v| v.as_str()).unwrap_or("").is_empty(), "{st}");
}

#[tokio::test]
async fn sync_guard_blocks_mass_deactivation() {
    let _g = SERIAL.lock().await;
    let mut dir = Directory::new(SVC_DN, SVC_PW).add(Entry::new(SVC_DN).attr("objectClass", &["user"]));
    let mut saved: Vec<Entry> = Vec::new();
    for i in 0..10 {
        let name = format!("guardu{i:02}");
        let (e, dn) = ad_user(&name, "");
        saved.push(e.clone());
        dir = dir.add(e).with_password(&dn, &format!("pw-{name}"));
    }
    let fake = FakeLdap::spawn(dir).await;
    let idp = mk_idp("ldap-s3", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    for i in 0..10 {
        let name = format!("guardu{i:02}");
        login_ok(&app, "ldap-s3", &name, &format!("pw-{name}")).await;
    }
    // 4 von 10 entfernt (> 30 %) → Schutzschwelle, nichts wird geändert
    {
        let mut d = fake.dir.lock().expect("dir");
        for i in 0..4 {
            d.remove_dn(&user_dn(&format!("guardu{i:02}")));
        }
    }
    force_due(&idp);
    llmrouter::ext::idp::ldap::sync_all().await;
    for i in 0..10 {
        let name = format!("guardu{i:02}");
        assert!(user_by_email(&format!("{name}@firma.local")).bool("active"), "{name} darf nicht gesperrt sein");
    }
    let st = llmrouter::ext::idp::ldap::status_json(&idp);
    assert_eq!(st.get("ok").and_then(|v| v.as_bool()), Some(false), "{st}");
    assert!(st.get("err").and_then(|v| v.as_str()).unwrap_or("").contains("Schutzschwelle"), "{st}");
    let audit = db::q1("SELECT detail FROM audit WHERE action='ldap_sync_guard' ORDER BY ts DESC LIMIT 1", &[]).expect("audit");
    assert!(audit.str("detail").contains(&idp.id.to_string()), "Audit: {}", audit.str("detail"));

    // Drei Einträge zurück → nur noch einer fehlt (≤ 30 %) → genau dieser wird gesperrt
    {
        let mut d = fake.dir.lock().expect("dir");
        for e in &saved[1..4] {
            d.entries.push(e.clone());
        }
    }
    force_due(&idp);
    llmrouter::ext::idp::ldap::sync_all().await;
    assert!(!user_by_email("guardu00@firma.local").bool("active"), "der Entfernte wird gesperrt");
    assert!(user_by_email("guardu05@firma.local").bool("active"), "alle anderen bleiben aktiv");
}

#[tokio::test]
async fn sync_now_route_admin_only() {
    let _g = SERIAL.lock().await;
    let dir = add_user(test_dir(), "frank", "frank-pw");
    let fake = FakeLdap::spawn(dir).await;
    let idp = mk_idp("ldap-s4", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    login_ok(&app, "ldap-s4", "frank", "frank-pw").await;
    {
        let mut d = fake.dir.lock().expect("dir");
        d.remove_dn(&user_dn("frank"));
    }
    // Admin per DB + Passwort-Login (eigener Client)
    let hash = llmrouter::security::hash_password_async("admin-pw-123".to_string()).await.unwrap();
    db::ex(
        "INSERT INTO users(email, pw_hash, name, role, created_at) VALUES(?,?,?,?,?)",
        &[&"syncadmin@firma.local", &hash, &"Sync Admin", &"admin", &db::now()],
    );
    let admin = app.new_client(false);
    let r = admin.post(app.url("/login")).form(&[("email", "syncadmin@firma.local"), ("password", "admin-pw-123")]).send().await.expect("login");
    assert_eq!(location(&r), "/", "Admin-Login");
    let html = admin.get(app.url("/settings/account")).send().await.expect("GET").text().await.expect("text");
    let csrf = common::TestApp::csrf_of(&html).expect("csrf");
    let r = admin.post(app.url(&format!("/admin/idp/{}/ldap-sync", idp.id))).form(&[("csrf", csrf.as_str())]).send().await.expect("sync");
    assert_eq!(r.status(), 303);
    assert!(location(&r).contains("Abgleich%20fertig"), "{}", location(&r));
    assert!(!user_by_email("frank@firma.local").bool("active"), "sofortiger Abgleich sperrt");

    // Nicht-Admin → 403
    let hash2 = llmrouter::security::hash_password_async("user-pw-123".to_string()).await.unwrap();
    db::ex(
        "INSERT INTO users(email, pw_hash, name, role, created_at) VALUES(?,?,?,?,?)",
        &[&"syncuser@firma.local", &hash2, &"Sync User", &"user", &db::now()],
    );
    let client = app.new_client(false);
    client.post(app.url("/login")).form(&[("email", "syncuser@firma.local"), ("password", "user-pw-123")]).send().await.expect("login2");
    let html = client.get(app.url("/settings/account")).send().await.expect("GET2").text().await.expect("text2");
    let csrf2 = common::TestApp::csrf_of(&html).expect("csrf2");
    let r = client
        .post(app.url(&format!("/admin/idp/{}/ldap-sync", idp.id)))
        .form(&[("csrf", csrf2.as_str())])
        .send()
        .await
        .expect("sync2");
    assert_eq!(r.status(), 403, "Nicht-Admin wird abgelehnt");
}
