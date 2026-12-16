//! OU-Tests über LDAP: Login legt die Abteilungs-Hierarchie aus der DN an,
//! der Abgleich verschiebt den Nutzer bei OU-Wechsel (gleicher GUID-Subject).
use super::*;

use crate::fake::{Directory, Entry, FakeLdap};

fn ou_user(name: &str, pw: &str) -> (Entry, String) {
    let (mut e, dn) = ad_user(name, pw);
    e = e.attr("memberOf", &[&group_dn("LLM Users")]);
    (e, dn)
}

fn dept_id_by_key(k: &str) -> Option<i64> {
    db::q1("SELECT id FROM departments WHERE ext_key=?", &[&k]).map(|r| r.i64("id"))
}

#[tokio::test]
async fn ldap_login_creates_hierarchy_from_dn() {
    let _g = SERIAL.lock().await;
    // Nutzer in OU=Vertrieb OU9 unter OU=Firma OU9 (statt People)
    let dn = "CN=otto,OU=Vertrieb OU9,OU=Firma OU9,DC=firma,DC=local";
    let (mut e, _) = ad_user("otto", "otto-pw");
    e.dn = dn.to_string();
    e = e.attr("memberOf", &[&group_dn("LLM Users")]);
    let dir = Directory::new(SVC_DN, SVC_PW)
        .add(Entry::new(SVC_DN).attr("objectClass", &["user"]))
        .add(e)
        .with_password(dn, "otto-pw")
        .with_password(SVC_DN, SVC_PW);
    let fake = FakeLdap::spawn(dir).await;
    let mut cfg = ad_config(&fake.ldap_url());
    cfg["dept_from_ou"] = json!(true);
    let idp = mk_idp("ldap-ou9", cfg, SVC_PW);
    // OU-Automatik braucht die globale Abteilungs-Anlage
    db::ex("UPDATE idps SET dept_autocreate=1 WHERE id=?", &[&idp.id]);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-ou9", &[("username", "otto"), ("password", "otto-pw"), ("next", "/")]).await;
    assert_eq!(location(&r), "/", "Login: {}", location(&r));
    let u = user_by_email("otto@firma.local");
    let vertrieb = dept_id_by_key("ou:ou=vertrieb ou9,ou=firma ou9,dc=firma,dc=local").expect("Vertrieb OU9");
    let firma = dept_id_by_key("ou:ou=firma ou9,dc=firma,dc=local").expect("Firma OU9");
    assert_eq!(u.opt_i64("department_id"), Some(vertrieb), "tiefste OU-Ebene");
    assert_eq!(model::get(vertrieb).and_then(|r| r.opt_i64("parent_id")), Some(firma));
    let ident = db::q1("SELECT groups FROM user_identities WHERE idp_id=? AND user_id=?", &[&idp.id, &u.i64("id")]).expect("ident");
    let groups: Vec<String> = serde_json::from_str(ident.str("groups")).unwrap_or_default();
    assert!(groups.iter().any(|g| g == "ou=vertrieb ou9,ou=firma ou9,dc=firma,dc=local"), "OU in Gruppen: {groups:?}");
}

#[tokio::test]
async fn ldap_sync_moves_user_on_dn_change() {
    let _g = SERIAL.lock().await;
    let (e, dn) = ou_user("pia", "pia-pw");
    let dir = Directory::new(SVC_DN, SVC_PW)
        .add(Entry::new(SVC_DN).attr("objectClass", &["user"]))
        .add(e)
        .with_password(&dn, "pia-pw")
        .with_password(SVC_DN, SVC_PW);
    let fake = FakeLdap::spawn(dir).await;
    let mut cfg = ad_config(&fake.ldap_url());
    cfg["dept_from_ou"] = json!(true);
    let idp = mk_idp("ldap-ou10", cfg, SVC_PW);
    db::ex("UPDATE idps SET dept_autocreate=1 WHERE id=?", &[&idp.id]);
    let app = common::TestApp::spawn().await;
    let r = app.post_form("/auth/ldap/ldap-ou10", &[("username", "pia"), ("password", "pia-pw"), ("next", "/")]).await;
    assert_eq!(location(&r), "/", "Login pia: {}", location(&r));
    let before = user_by_email("pia@firma.local").opt_i64("department_id").expect("People-Abteilung");
    // OU-Wechsel im Verzeichnis (DN ändern, GUID bleibt)
    {
        let mut d = fake.dir.lock().expect("dir");
        for en in d.entries.iter_mut() {
            if en.dn == dn {
                en.dn = "CN=pia,OU=Vertrieb OU10,OU=Firma OU10,DC=firma,DC=local".to_string();
            }
        }
    }
    db::ex("DELETE FROM settings WHERE k=?", &[&format!("ldap_sync_{}", idp.id)]);
    llmrouter::ext::idp::ldap::sync_all().await;
    let u = user_by_email("pia@firma.local");
    let vertrieb = dept_id_by_key("ou:ou=vertrieb ou10,ou=firma ou10,dc=firma,dc=local").expect("Vertrieb OU10");
    assert_eq!(u.opt_i64("department_id"), Some(vertrieb), "Nutzer ist mitgewandert");
    assert_ne!(u.opt_i64("department_id"), Some(before));
}
