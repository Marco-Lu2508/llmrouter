//! OU per OIDC: DN aus einem Claim (`dn_claim`, z. B. Keycloak-LDAP-Mapper) und
//! per Microsoft Graph (`graph_dn`, Entra hybrid) → Abteilungs-Hierarchie.
use llmrouter::db::{self, RowExt};
use llmrouter::ext::idp;
use llmrouter::ext::org::model;
use serde_json::json;

use crate::cases::claims;
use crate::flow::{Flow, logged_in_as, oidc_flow, setup_idp};
use crate::oidc::OIDC;
use crate::{Env, user_by_email};

fn dept_by_key(k: &str) -> Option<i64> {
    db::q1("SELECT id FROM departments WHERE ext_key=?", &[&k]).map(|r| r.i64("id"))
}

pub async fn t_ou(env: &Env) {
    let c = &env.c;
    // (a) dn_claim: Abteilung aus der OU im Claim
    let id = setup_idp(env, "ou-claim", "oidc-a", &[("oidc_dn_claim", "ldap_entry_dn"), ("dept_from_ou", "1")]).await;
    db::ex("UPDATE idps SET dept_autocreate=1 WHERE id=?", &[&id]);
    // dept_from_ou steht in config (Checkbox im Formular) – setup_idp kennt das Feld nicht,
    // daher direkt in der Config setzen:
    {
        let cur = idp::by_slug("ou-claim").expect("idp");
        let mut m = cur.config.clone();
        m.insert("dept_from_ou".into(), json!(true));
        m.insert("dn_claim".into(), json!("ldap_entry_dn"));
        db::ex("UPDATE idps SET config=? WHERE id=?", &[&serde_json::Value::Object(m).to_string(), &id]);
    }
    c.clear();
    let r = oidc_flow(env, c, "ou-claim", "oidc-a", "/auth/oidc/ou-claim/start", "ouclaim@test.org", Flow {
        claims: claims(json!({"ldap_entry_dn": "CN=Max,OU=Innendienst OU11,OU=Vertrieb OU11,OU=Firma OU11,DC=firma,DC=local"})),
        ..Default::default()
    }).await;
    assert!(r.err().is_empty(), "{}", r.err());
    let u = user_by_email("ouclaim@test.org");
    let leaf = dept_by_key("ou:ou=innendienst ou11,ou=vertrieb ou11,ou=firma ou11,dc=firma,dc=local").expect("Innendienst");
    assert_eq!(u.opt_i64("department_id"), Some(leaf), "OU aus dn_claim");
    let mid = dept_by_key("ou:ou=vertrieb ou11,ou=firma ou11,dc=firma,dc=local").expect("Vertrieb");
    assert_eq!(model::get(leaf).and_then(|r| r.opt_i64("parent_id")), Some(mid));

    // (b) Graph-DN (Entra hybrid): onPremisesDistinguishedName über den abgesicherten Graph-Client
    let id2 = setup_idp(env, "ou-graph", "oidc-a", &[("oidc_graph_dn", "1"), ("oidc_graph_base", format!("{}/", env.up.trim_end_matches('/')).leak() as &str)]).await;
    db::ex("UPDATE idps SET dept_autocreate=1 WHERE id=?", &[&id2]);
    {
        let cur = idp::by_slug("ou-graph").expect("idp");
        let mut m = cur.config.clone();
        m.insert("dept_from_ou".into(), json!(true));
        m.insert("graph_dn".into(), json!(true));
        db::ex("UPDATE idps SET config=? WHERE id=?", &[&serde_json::Value::Object(m).to_string(), &id2]);
    }
    {
        let mut st = OIDC.lock().unwrap_or_else(|e| e.into_inner());
        st.graph_dn = Some("CN=Anna,OU=Innendienst OU12,OU=Vertrieb OU12,OU=Firma OU12,DC=firma,DC=local".into());
    }
    let seen_before = OIDC.lock().unwrap_or_else(|e| e.into_inner()).graph_dn_seen;
    c.clear();
    let r = oidc_flow(env, c, "ou-graph", "oidc-a", "/auth/oidc/ou-graph/start", "ougraph@test.org", Flow::default()).await;
    assert!(r.err().is_empty(), "{}", r.err());
    assert_eq!(logged_in_as(c).as_deref(), Some("ougraph@test.org"));
    let seen_after = OIDC.lock().unwrap_or_else(|e| e.into_inner()).graph_dn_seen;
    assert!(seen_after > seen_before, "Graph-DN wurde nicht abgerufen");
    let u = user_by_email("ougraph@test.org");
    let leaf = dept_by_key("ou:ou=innendienst ou12,ou=vertrieb ou12,ou=firma ou12,dc=firma,dc=local").expect("Innendienst");
    assert_eq!(u.opt_i64("department_id"), Some(leaf), "OU aus Graph-DN");
    // Graph liefert nichts → kein DN, Login trotzdem ok, keine Abteilung aus OU
    {
        let mut st = OIDC.lock().unwrap_or_else(|e| e.into_inner());
        st.graph_dn = None;
    }
    c.clear();
    let r = oidc_flow(env, c, "ou-graph", "oidc-a", "/auth/oidc/ou-graph/start", "ougraph2@test.org", Flow::default()).await;
    assert!(r.err().is_empty(), "{}", r.err());
    assert_eq!(user_by_email("ougraph2@test.org").opt_i64("department_id"), None);
}

pub async fn t_ou_no_dn_claim(env: &Env) {
    let c = &env.c;
    // Ohne dn_claim bleibt ein DN-Claim wirkungslos (keine Abteilung aus OU)
    let id = setup_idp(env, "ou-noclaim", "oidc-a", &[]).await;
    db::ex("UPDATE idps SET dept_autocreate=1 WHERE id=?", &[&id]);
    {
        let cur = idp::by_slug("ou-noclaim").expect("idp");
        let mut m = cur.config.clone();
        m.insert("dept_from_ou".into(), json!(true));
        db::ex("UPDATE idps SET config=? WHERE id=?", &[&serde_json::Value::Object(m).to_string(), &id]);
    }
    c.clear();
    let r = oidc_flow(env, c, "ou-noclaim", "oidc-a", "/auth/oidc/ou-noclaim/start", "ounoclaim@test.org", Flow {
        claims: claims(json!({"ldap_entry_dn": "CN=X,OU=Ignoriert OU13,DC=firma,DC=local"})),
        ..Default::default()
    }).await;
    assert!(r.err().is_empty(), "{}", r.err());
    assert_eq!(user_by_email("ounoclaim@test.org").opt_i64("department_id"), None);
    assert!(dept_by_key("ou:ou=ignoriert ou13,dc=firma,dc=local").is_none());
}
