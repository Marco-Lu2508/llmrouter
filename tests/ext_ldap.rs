//! Tests für LDAP/LDAPS-Anmeldung gegen einen Fake-LDAP-Server (127.0.0.1, ldap3_proto::LdapCodec).
//! Abgleich-Tests in `sync.rs`. Tests teilen eine DB → serialisierte Ausführung, eigene IdP-Slugs/Nutzer je Test.
mod common;
#[path = "ext_ldap/fake.rs"]
mod fake;
#[path = "ext_ldap/sync.rs"]
mod sync;
#[path = "ext_ldap/ou.rs"]
mod ou;

use fake::{Directory, Entry, FakeLdap, fake_guid};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::idp::{self, Idp};
use llmrouter::ext::org::model;
use serde_json::{Value, json};

/// Tests teilen DB und Drossel-Zähler → nacheinander (async-Mutex, kein Guard über await-Punkte hinweg im Clippy-Sinn).
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub const SVC_DN: &str = "CN=svc-llm,OU=Service,DC=firma,DC=local";
pub const SVC_PW: &str = "svc-geheim";
pub const BASE: &str = "DC=firma,DC=local";
pub const PEOPLE: &str = "OU=People,DC=firma,DC=local";
pub const GROUPS_OU: &str = "OU=Gruppen,DC=firma,DC=local";

pub fn user_dn(name: &str) -> String {
    format!("CN={name}, {PEOPLE}")
}

pub fn group_dn(cn: &str) -> String {
    format!("CN={cn},{GROUPS_OU}")
}

/// Standard-Nutzer-Eintrag (AD-artig).
pub fn ad_user(name: &str, pw: &str) -> (Entry, String) {
    let dn = user_dn(name);
    let display = format!("{name} Nachname");
    let e = Entry::new(&dn)
        .attr("objectClass", &["top", "person", "organizationalPerson", "user"])
        .attr("objectCategory", &["person"])
        .attr_bytes("objectGUID", vec![fake_guid(&format!("guid-{name}"))])
        .attr("sAMAccountName", &[name])
        .attr("userPrincipalName", &[&format!("{name}@firma.local")])
        .attr("mail", &[&format!("{name}@firma.local")])
        .attr("displayName", &[&display])
        .attr("department", &["Einkauf"])
        .attr("userAccountControl", &["512"]);
    let _ = pw;
    (e, dn)
}

pub fn test_dir() -> Directory {
    let mut d = Directory::new(SVC_DN, SVC_PW);
    // alice – direkte LLM-Users-Mitgliedschaft
    let (mut alice, adn) = ad_user("alice", "alice-pw");
    alice = alice.attr("memberOf", &[&group_dn("LLM Users")]);
    d = d.add(alice).with_password(&adn, "alice-pw");
    // bob – AD-gesperrt (UAC 514 = disabled + normal)
    let (mut bob, bdn) = ad_user("bob", "bob-pw");
    bob = bob.attr("userAccountControl", &["514"]);
    d = d.add(bob).with_password(&bdn, "bob-pw");
    // carol – nur über verschachtelte Gruppe: LLM Users ← Alle Mitarbeiter ← carol
    let (carol, cdn) = ad_user("carol", "carol-pw");
    d = d.add(carol).with_password(&cdn, "carol-pw");
    // dup – zwei Einträge mit gleichem sAMAccountName
    for (cn, mail) in [("Dup Eins", "dup1@firma.local"), ("Dup Zwei", "dup2@firma.local")] {
        let dn = user_dn(cn);
        let e = Entry::new(&dn)
            .attr("objectClass", &["user"])
            .attr_bytes("objectGUID", vec![fake_guid(&format!("guid-{cn}"))])
            .attr("sAMAccountName", &["dup"])
            .attr("userPrincipalName", &[mail])
            .attr("mail", &[mail])
            .attr("displayName", &[cn])
            .attr("userAccountControl", &["512"]);
        d = d.add(e).with_password(&dn, "dup-pw");
    }
    // Service-Nutzer + Gruppen
    let svc = Entry::new(SVC_DN).attr("objectClass", &["user"]).attr("sAMAccountName", &["svc-llm"]);
    d = d.add(svc);
    d = d.add(
        Entry::new(&group_dn("Alle Mitarbeiter"))
            .attr("objectClass", &["group"])
            .attr("cn", &["Alle Mitarbeiter"])
            .attr("member", &[&cdn]),
    );
    d = d.add(
        Entry::new(&group_dn("LLM Users"))
            .attr("objectClass", &["group"])
            .attr("cn", &["LLM Users"])
            .attr("member", &[&group_dn("Alle Mitarbeiter"), &adn]),
    );
    d.with_password(SVC_DN, SVC_PW)
}


/// Verzeichnis mit genau einem Nutzer (eindeutiger Name je Test – die DB ist pro Testdatei geteilt).
pub fn single_user_dir(name: &str, pw: &str) -> Directory {
    let (e, dn) = ad_user(name, pw);
    Directory::new(SVC_DN, SVC_PW)
        .add(Entry::new(SVC_DN).attr("objectClass", &["user"]))
        .add(e.attr("memberOf", &[&group_dn("LLM Users")]))
        .with_password(&dn, pw)
        .with_password(SVC_DN, SVC_PW)
}

pub fn ad_config(url: &str) -> Value {
    json!({
        "url": url, "starttls": false, "tls_insecure": false, "tls_ca_pem": "", "allow_plain": true,
        "bind_dn": SVC_DN, "bind_template": "", "base_dn": BASE,
        "user_filter": "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={u})(userPrincipalName={u})(mail={u})))",
        "group_base_dn": "", "nested_groups": true, "group_name": "cn",
        "attr_subject": "objectGUID", "attr_email": "mail", "attr_email_fallback": "userPrincipalName",
        "attr_name": "displayName", "attr_dept": "department", "attr_groups": "memberOf",
        "ad_disabled_check": true, "timeout_s": 5, "sync_minutes": 5
    })
}

pub fn mk_idp(slug: &str, cfg: Value, secret: &str) -> Idp {
    common::init_env();
    let id = idp::create("ldap", "ad", &format!("LDAP {slug}"), slug).expect("idp anlegen");
    let enc = if secret.is_empty() { String::new() } else { llmrouter::security::encrypt(secret) };
    db::ex("UPDATE idps SET enabled=1, config=?, secret_enc=? WHERE id=?", &[&cfg.to_string(), &enc, &id]);
    idp::by_id(id).expect("idp")
}

pub fn user_by_email(email: &str) -> llmrouter::db::Row {
    db::q1("SELECT * FROM users WHERE email=?", &[&email]).unwrap_or_else(|| panic!("user {email}"))
}

pub fn location(resp: &reqwest::Response) -> String {
    resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

#[tokio::test]
async fn login_ok_groups_and_department() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(single_user_dir("alicia", "alicia-pw")).await;
    let idp = mk_idp("ldap-a1", ad_config(&fake.ldap_url()), SVC_PW);
    // Abteilung über Gruppen-Zuordnung auf CN „LLM Users“
    let dept = model::create("IT (LDAP-Test)", None, Some("4711")).expect("dept");
    db::ex(
        "INSERT INTO group_maps(idp_id, ext_group, department_id, priority, created_at) VALUES(?,?,?,?,?)",
        &[&idp.id, &"LLM Users", &dept, &1, &db::now()],
    );
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-a1", &[("username", "alicia"), ("password", "alicia-pw"), ("next", "/settings/account")]).await;
    assert_eq!(r.status(), 303, "Login alice");
    assert_eq!(location(&r), "/settings/account");
    let u = user_by_email("alicia@firma.local");
    assert!(u.bool("active"));
    assert_eq!(u.str("auth_source"), idp.source());
    assert_eq!(u.opt_i64("department_id"), Some(dept), "Gruppen-Zuordnung greift");
    let ident = db::q1("SELECT * FROM user_identities WHERE idp_id=? AND user_id=?", &[&idp.id, &u.i64("id")]).expect("identität");
    let groups: Vec<String> = serde_json::from_str(ident.str("groups")).unwrap_or_default();
    assert!(groups.contains(&group_dn("LLM Users")), "DN in Gruppen: {groups:?}");
    assert!(groups.iter().any(|g| g == "LLM Users"), "CN in Gruppen: {groups:?}");
    // Session funktioniert
    let page = app.get_text("/settings/account").await;
    assert!(page.contains("alicia@firma.local"), "Session aktiv");
}

#[tokio::test]
async fn empty_password_never_binds() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let _idp = mk_idp("ldap-a2", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-a2", &[("username", "alice"), ("password", ""), ("next", "/")]).await;
    assert_eq!(r.status(), 303);
    assert!(location(&r).contains("Benutzername%20oder%20Passwort%20falsch"), "{}", location(&r));
    let binds = fake.binds.lock().expect("binds").clone();
    assert!(binds.is_empty(), "kein einziger Bind (auch kein anonymer): {binds:?}");
}

#[tokio::test]
async fn wrong_password_and_unknown_same_message() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let _idp = mk_idp("ldap-a3", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    let r1 = app.post_form("/auth/ldap/ldap-a3", &[("username", "alice"), ("password", "falsch"), ("next", "/")]).await;
    let l1 = location(&r1);
    let r2 = app.post_form("/auth/ldap/ldap-a3", &[("username", "nosuchuser"), ("password", "falsch"), ("next", "/")]).await;
    let l2 = location(&r2);
    assert_eq!(l1, l2, "gleiche Meldung für falsch/unbekannt: {l1} vs {l2}");
    assert!(l1.contains("Benutzername%20oder%20Passwort%20falsch"));
}

#[tokio::test]
async fn filter_injection_finds_nothing() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let mut cfg = ad_config(&fake.ldap_url());
    cfg["user_filter"] = json!("(&(objectClass=user)(sAMAccountName={u}))");
    let _idp = mk_idp("ldap-a4", cfg, SVC_PW);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-a4", &[("username", "*)(sAMAccountName=*"), ("password", "alice-pw"), ("next", "/")]).await;
    assert!(location(&r).contains("Benutzername%20oder%20Passwort%20falsch"), "{}", location(&r));
    // Nur der Service-Bind kam am Server an – kein Nutzer-Bind mit dem injizierten Namen
    let binds = fake.binds.lock().expect("binds").clone();
    assert!(!binds.is_empty() && binds.iter().all(|b| b == SVC_DN), "nur Service-Bind: {binds:?}");
}

#[tokio::test]
async fn ambiguous_user_rejected() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let _idp = mk_idp("ldap-a5", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-a5", &[("username", "dup"), ("password", "dup-pw"), ("next", "/")]).await;
    assert!(location(&r).contains("Benutzername%20oder%20Passwort%20falsch"), "{}", location(&r));
    assert!(db::q1("SELECT 1 x FROM users WHERE email='dup1@firma.local'", &[]).is_none());
    assert!(db::q1("SELECT 1 x FROM users WHERE email='dup2@firma.local'", &[]).is_none());
}

#[tokio::test]
async fn ad_disabled_no_login() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let _idp = mk_idp("ldap-a6", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-a6", &[("username", "bob"), ("password", "bob-pw"), ("next", "/")]).await;
    assert!(location(&r).contains("Kein%20Zugang"), "Provisioning-Meldung: {}", location(&r));
    assert!(db::q1("SELECT 1 x FROM users WHERE email='bob@firma.local'", &[]).is_none(), "kein Account für Gesperrten");
}

#[tokio::test]
async fn nested_groups_via_chain() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let idp = mk_idp("ldap-a7", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-a7", &[("username", "carol"), ("password", "carol-pw"), ("next", "/")]).await;
    assert_eq!(r.status(), 303, "carol login");
    let u = user_by_email("carol@firma.local");
    let ident = db::q1("SELECT * FROM user_identities WHERE idp_id=? AND user_id=?", &[&idp.id, &u.i64("id")]).expect("identität");
    let groups: Vec<String> = serde_json::from_str(ident.str("groups")).unwrap_or_default();
    assert!(groups.iter().any(|g| g == "LLM Users"), "oberste Gruppe per In-Chain: {groups:?}");
    assert!(groups.contains(&group_dn("Alle Mitarbeiter")), "Zwischengruppe: {groups:?}");
}

#[tokio::test]
async fn ldaps_with_own_ca_and_without_rejected() {
    let _g = SERIAL.lock().await;
    let (fake, ca_pem) = FakeLdap::spawn_tls(single_user_dir("lars", "lars-pw")).await;
    let mut cfg = ad_config(&fake.ldaps_url());
    cfg["tls_ca_pem"] = json!(ca_pem);
    let _idp = mk_idp("ldap-a8", cfg, SVC_PW);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-a8", &[("username", "lars"), ("password", "lars-pw"), ("next", "/")]).await;
    assert_eq!(location(&r), "/", "LDAPS mit eigener CA: {}", location(&r));

    // ohne CA → TLS-Ablehnung, generische Meldung
    let _idp2 = mk_idp("ldap-a9", ad_config(&fake.ldaps_url()), SVC_PW);
    let client = app.new_client(false);
    let r2 = client
        .post(app.url("/auth/ldap/ldap-a9"))
        .form(&[("username", "lars"), ("password", "lars-pw"), ("next", "/")])
        .send()
        .await
        .expect("POST");
    assert!(location(&r2).contains("Benutzername%20oder%20Passwort%20falsch"), "ohne CA abgelehnt: {}", location(&r2));
}


#[tokio::test]
async fn starttls_with_own_ca() {
    let _g = SERIAL.lock().await;
    let (fake, ca_pem) = FakeLdap::spawn_starttls(single_user_dir("stefan", "stefan-pw")).await;
    let mut cfg = ad_config(&fake.ldap_url());
    cfg["starttls"] = json!(true);
    cfg["tls_ca_pem"] = json!(ca_pem);
    let _idp = mk_idp("ldap-b6", cfg, SVC_PW);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-b6", &[("username", "stefan"), ("password", "stefan-pw"), ("next", "/")]).await;
    assert_eq!(location(&r), "/", "StartTLS mit eigener CA: {}", location(&r));
}

#[tokio::test]
async fn direct_bind_template_upn() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(single_user_dir("dirk", "dirk-pw")).await;
    let mut cfg = ad_config(&fake.ldap_url());
    cfg["bind_dn"] = json!("");
    cfg["bind_template"] = json!("{u}@firma.local");
    cfg["nested_groups"] = json!(false);
    let _idp = mk_idp("ldap-b1", cfg, "");
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-b1", &[("username", "dirk"), ("password", "dirk-pw"), ("next", "/")]).await;
    assert_eq!(location(&r), "/", "Direkt-Bind per UPN-Vorlage: {}", location(&r));
    let binds = fake.binds.lock().expect("binds").clone();
    assert!(binds.iter().any(|b| b == "dirk@firma.local"), "UPN-Bind am Server: {binds:?}");
}

#[tokio::test]
async fn link_flow() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(single_user_dir("lena", "lena-pw")).await;
    let idp = mk_idp("ldap-b2", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    // lokaler Nutzer direkt in der DB, dann per Passwort einloggen
    let hash = llmrouter::security::hash_password_async("local-pw-123".to_string()).await.unwrap();
    let uid = db::ex(
        "INSERT INTO users(email, pw_hash, name, role, created_at) VALUES(?,?,?,?,?)",
        &[&"linkme@firma.local", &hash, &"Link Nutzer", &"user", &db::now()],
    );
    let r = app.post_form("/login", &[("email", "linkme@firma.local"), ("password", "local-pw-123")]).await;
    assert_eq!(location(&r), "/", "lokales Login");
    let html = app.get_text("/settings/account").await;
    let csrf = common::TestApp::csrf_of(&html).expect("csrf");
    let r = app.post_form("/auth/ldap/ldap-b2/link", &[("csrf", &csrf), ("username", "lena"), ("password", "lena-pw")]).await;
    assert!(location(&r).contains("msg=Verkn%C3%BCpft"), "verknüpft: {}", location(&r));
    let ident = db::q1("SELECT * FROM user_identities WHERE idp_id=? AND user_id=?", &[&idp.id, &uid]).expect("identität verknüpft");
    assert!(!ident.str("subject").is_empty());
}

#[tokio::test]
async fn throttle_after_failures() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let _idp = mk_idp("ldap-b3", ad_config(&fake.ldap_url()), SVC_PW);
    let app = common::TestApp::spawn().await;
    for _ in 0..8 {
        let r = app.post_form("/auth/ldap/ldap-b3", &[("username", "alice"), ("password", "falsch"), ("next", "/")]).await;
        assert!(location(&r).contains("Benutzername%20oder%20Passwort%20falsch"));
    }
    let r = app.post_form("/auth/ldap/ldap-b3", &[("username", "alice"), ("password", "alice-pw"), ("next", "/")]).await;
    assert!(location(&r).contains("Zu%20viele"), "Drossel greift auch bei richtigem Passwort: {}", location(&r));
}

#[tokio::test]
async fn connection_test_ok_and_bad_bind() {
    let _g = SERIAL.lock().await;
    let fake = FakeLdap::spawn(test_dir()).await;
    let idp = mk_idp("ldap-b4", ad_config(&fake.ldap_url()), SVC_PW);
    let msg = llmrouter::ext::idp::ldap::test(&idp).await.expect("test ok");
    assert!(msg.contains("Bind ok"), "{msg}");
    assert!(msg.contains("LDAP"), "{msg}");
    let bad = mk_idp("ldap-b5", ad_config(&fake.ldap_url()), "falsches-svc-pw");
    let err = llmrouter::ext::idp::ldap::test(&bad).await.expect_err("falsches Bind-Passwort");
    assert!(err.contains("Bind"), "{err}");
    assert!(!err.contains("falsches-svc-pw"), "kein Geheimnis in der Meldung: {err}");
}

fn base_form(url: &str) -> Vec<(String, String)> {
    [
        ("ldap_url", url),
        ("ldap_bind_dn", SVC_DN),
        ("ldap_bind_password", "geheim"),
        ("ldap_base_dn", BASE),
        ("ldap_user_filter", "(&(objectClass=user)(sAMAccountName={u}))"),
        ("ldap_attr_subject", "objectGUID"),
        ("ldap_attr_email", "mail"),
        ("ldap_attr_email_fallback", "userPrincipalName"),
        ("ldap_attr_name", "displayName"),
        ("ldap_attr_dept", "department"),
        ("ldap_attr_groups", "memberOf"),
        ("ldap_group_name", "cn"),
        ("ldap_timeout_s", "10"),
        ("ldap_sync_minutes", "60"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}


fn set_field(f: &mut [(String, String)], k: &str, v: &str) {
    if let Some(p) = f.iter_mut().find(|(n, _)| n == k) {
        p.1 = v.to_string();
    }
}

#[test]
fn parse_form_rules() {
    // Plain ohne allow_plain → Fehler
    let e = llmrouter::ext::idp::ldap::parse_form(&base_form("ldap://dc.example.local:389"), None).expect_err("plain");
    assert!(e.contains("Unverschlüsselt"), "{e}");
    // mit Haken ok
    let mut f = base_form("ldap://dc.example.local:389");
    f.push(("ldap_allow_plain".into(), "on".into()));
    assert!(llmrouter::ext::idp::ldap::parse_form(&f, None).is_ok());
    // Loopback ohne Haken ok
    assert!(llmrouter::ext::idp::ldap::parse_form(&base_form("ldap://127.0.0.1:389"), None).is_ok());
    // LDAPS ok
    assert!(llmrouter::ext::idp::ldap::parse_form(&base_form("ldaps://dc.example.local:636"), None).is_ok());
    // defekte Konfigurationen
    let mut bad = base_form("ldaps://dc.example.local:636");
    set_field(&mut bad, "ldap_user_filter", "(uid=x)");
    assert!(llmrouter::ext::idp::ldap::parse_form(&bad, None).is_err(), "ohne u-Platzhalter");
    let mut bad = base_form("ldaps://dc.example.local:636");
    set_field(&mut bad, "ldap_user_filter", "(&(uid={u})");
    assert!(llmrouter::ext::idp::ldap::parse_form(&bad, None).is_err(), "Klammern");
    let mut bad = base_form("ldaps://dc.example.local:636");
    set_field(&mut bad, "ldap_attr_subject", "1guid");
    assert!(llmrouter::ext::idp::ldap::parse_form(&bad, None).is_err(), "Attributname");
    let mut bad = base_form("ldaps://dc.example.local:636");
    set_field(&mut bad, "ldap_sync_minutes", "3");
    assert!(llmrouter::ext::idp::ldap::parse_form(&bad, None).is_err(), "sync 3");
    let mut bad = base_form("ldaps://dc.example.local:636");
    set_field(&mut bad, "ldap_timeout_s", "1");
    assert!(llmrouter::ext::idp::ldap::parse_form(&bad, None).is_err(), "timeout 1");
    let mut bad = base_form("ldaps://dc.example.local:636");
    bad.push(("ldap_tls_ca_pem".into(), "kein pem".into()));
    assert!(llmrouter::ext::idp::ldap::parse_form(&bad, None).is_err(), "CA-Müll");
    // gültige CA
    let (ca_pem, _acc) = fake::make_tls();
    let mut okf = base_form("ldaps://dc.example.local:636");
    okf.push(("ldap_tls_ca_pem".into(), ca_pem));
    assert!(llmrouter::ext::idp::ldap::parse_form(&okf, None).is_ok(), "CA ok");
    // Bind-Passwort-Regeln
    let (_, secret) = llmrouter::ext::idp::ldap::parse_form(&base_form("ldaps://dc.example.local:636"), None).expect("ok");
    assert_eq!(secret.as_deref(), Some("geheim"));
    let mut f = base_form("ldaps://dc.example.local:636");
    set_field(&mut f, "ldap_bind_password", "");
    let (_, secret) = llmrouter::ext::idp::ldap::parse_form(&f, None).expect("ok");
    assert_eq!(secret, None, "leer = unverändert");
    f.push(("ldap_bind_password_remove".into(), "on".into()));
    let (_, secret) = llmrouter::ext::idp::ldap::parse_form(&f, None).expect("ok");
    assert_eq!(secret.as_deref(), Some(""), "Haken = entfernen");
}
