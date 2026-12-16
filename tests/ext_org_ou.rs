//! OU → Abteilung: DN-Zerlegung, Hierarchie aus der OU-Kette, OU in Gruppen-Zuordnungen,
//! Vorrang explizite Zuordnung > OU-Automatik > Attribut, manuelle Abteilung bleibt, Tiefe ≤ 20.
//! Keine Netz-Calls; die DB ist pro Testdatei geteilt → serialisierte DB-Tests, eindeutige Namen je Test.
mod common;

use std::sync::{Mutex, MutexGuard};

use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::idp::{self, Idp};
use llmrouter::ext::org::ou;
use llmrouter::ext::org::{ExtIdentity, Purpose, model, provision};
use serde_json::Value;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    common::init_env();
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn mk_idp(slug: &str, cfg: Value, cols: &str) -> Idp {
    common::init_env();
    let id = idp::create("oidc", "generic", &format!("OU {slug}"), slug).expect("idp");
    db::ex("UPDATE idps SET enabled=1 WHERE id=?", &[&id]);
    if !cols.is_empty() {
        db::ex(&format!("UPDATE idps SET {cols} WHERE id=?"), &[&id]);
    }
    if let Value::Object(p) = cfg {
        let mut m = idp::by_id(id).expect("idp").config;
        for (k, v) in p {
            m.insert(k, v);
        }
        db::ex("UPDATE idps SET config=? WHERE id=?", &[&Value::Object(m).to_string(), &id]);
    }
    idp::by_id(id).expect("idp")
}

fn ext(sub: &str, email: &str, dn: &str) -> ExtIdentity {
    ExtIdentity {
        subject: sub.into(),
        email: Some(email.into()),
        email_verified: Some(true),
        name: Some("OU Test".into()),
        dn: (!dn.is_empty()).then(|| dn.to_string()),
        ..Default::default()
    }
}

fn dept_by_key(k: &str) -> Option<Row> {
    db::q1("SELECT * FROM departments WHERE ext_key=?", &[&k])
}

fn by_ext_key(dn_norm: &str) -> String {
    format!("ou:{dn_norm}")
}

#[test]
fn dn_parsing_escapes_and_case() {
    let a = ou::ou_ancestors("CN=Max\\, Mustermann,OU=Innen\\+Dienst,OU=Vertrieb,OU=Firma,DC=firma,DC=local");
    assert_eq!(a.len(), 3, "{a:?}");
    assert_eq!(a[0].0, "ou=innen\\+dienst,ou=vertrieb,ou=firma,dc=firma,dc=local");
    assert_eq!(a[0].1, "Innen+Dienst");
    assert_eq!(a[1].1, "Vertrieb");
    assert_eq!(a[2].1, "Firma");
    // Hex-Escape \2C = Komma im Wert
    let b = ou::ou_ancestors("CN=X,OU=Vertrieb\\2C West,DC=Firma,DC=local");
    assert_eq!(b[0].1, "Vertrieb, West", "{b:?}");
    assert!(b[0].0.contains("vertrieb\\, west"), "{}", b[0].0);
    // Groß/Klein + Leerzeichen um = und ,
    assert_eq!(ou::normalize_dn("OU = Vertrieb , DC = Firma"), "ou=vertrieb,dc=firma");
    assert_eq!(ou::normalize_dn("cn=Max\\, M,ou=Vertrieb,dc=X"), "cn=max\\, m,ou=vertrieb,dc=x");
    // Keine OU → keine Ebenen (CN=Users zählt nicht)
    assert!(ou::ou_ancestors("CN=Max,CN=Users,DC=firma,DC=local").is_empty());
    assert!(ou::ou_ancestors("").is_empty());
    // Kette unterhalb einer Wurzel (oberste zuerst), Wurzel selbst ausgeschlossen
    let low = ou::chain_below_root("CN=X,OU=Innendienst,OU=Vertrieb,OU=Firma,DC=firma,DC=local", None);
    assert_eq!(low.iter().map(|l| l.1.as_str()).collect::<Vec<_>>(), vec!["Firma", "Vertrieb", "Innendienst"]);
    let cut = ou::chain_below_root("CN=X,OU=Innendienst,OU=Vertrieb,OU=Firma,DC=firma,DC=local", Some("OU=Vertrieb,OU=Firma,DC=firma,DC=local"));
    assert_eq!(cut.len(), 1);
    assert_eq!(cut[0].1, "Innendienst");
    assert_eq!(cut[0].0, "ou=innendienst,ou=vertrieb,ou=firma,dc=firma,dc=local");
    // DN nicht unter der Wurzel → keine Kette
    assert!(ou::chain_below_root("CN=X,OU=A,DC=andere,DC=local", Some("OU=Firma,DC=firma,DC=local")).is_empty());
    // Wurzel = eigene OU → leer
    assert!(ou::chain_below_root("CN=X,OU=Firma,DC=firma,DC=local", Some("ou=firma,dc=firma,dc=local")).is_empty());
}

#[test]
fn group_matching_normalizes_dns() {
    assert!(provision::group_matches("OU=Vertrieb, OU=Firma, DC=firma, DC=local", "ou=vertrieb,ou=firma,dc=firma,dc=local"));
    assert!(provision::group_matches("ou=vertrieb,ou=firma,dc=firma,dc=local", "OU=Vertrieb,OU=Firma,DC=firma,DC=local"));
    assert!(!provision::group_matches("OU=Vertrieb,OU=Firma,DC=firma,DC=local", "ou=innendienst,ou=vertrieb,ou=firma,dc=firma,dc=local"));
    assert!(provision::group_matches("CN=GG-Vertrieb,*", "cn=gg-vertrieb,ou=x,dc=y"));
    assert!(!provision::group_matches("OU=Vertrieb,DC=firma,DC=local", "ou=vertrieb,ou=firma,dc=firma,dc=local"), "anderer Pfad");
    // bisheriges Verhalten bleibt
    assert!(provision::group_matches("LLM-*", "llm-admins"));
    assert!(!provision::group_matches("*", "anything"));
}

#[test]
fn ou_login_creates_hierarchy_and_user_in_leaf() {
    let _g = serial();
    let i = mk_idp("ou-hier", serde_json::json!({"dept_from_ou": true}), "dept_autocreate=1");
    let dn = "CN=Max OU3,OU=Innendienst OU3,OU=Vertrieb OU3,OU=Firma OU3,DC=firma,DC=local";
    let u = provision::provision(&i, &ext("s-ou3", "ou3@firma.de", dn), Purpose::Login).expect("login");
    let leaf = dept_by_key(&by_ext_key("ou=innendienst ou3,ou=vertrieb ou3,ou=firma ou3,dc=firma,dc=local")).expect("Innendienst");
    assert_eq!(leaf.str("name"), "Innendienst OU3");
    let mid = dept_by_key(&by_ext_key("ou=vertrieb ou3,ou=firma ou3,dc=firma,dc=local")).expect("Vertrieb");
    assert_eq!(leaf.opt_i64("parent_id"), Some(mid.i64("id")));
    let top = dept_by_key(&by_ext_key("ou=firma ou3,dc=firma,dc=local")).expect("Firma");
    assert_eq!(mid.opt_i64("parent_id"), Some(top.i64("id")));
    assert_eq!(top.opt_i64("parent_id"), None);
    assert_eq!(u.opt_i64("department_id"), Some(leaf.i64("id")), "tiefste Ebene");
    assert_eq!(u.str("dept_src"), i.source());
    // OU-DNs landen in den zuletzt gelieferten Gruppen (anklickbar im Admin)
    let ident = db::q1("SELECT groups FROM user_identities WHERE idp_id=? AND subject=?", &[&i.id, &"s-ou3"]).expect("ident");
    let groups: Vec<String> = serde_json::from_str(ident.str("groups")).unwrap_or_default();
    assert!(groups.iter().any(|g| g == "ou=innendienst ou3,ou=vertrieb ou3,ou=firma ou3,dc=firma,dc=local"), "{groups:?}");
    assert!(groups.iter().any(|g| g == "ou=firma ou3,dc=firma,dc=local"), "{groups:?}");
}

#[test]
fn ou_root_limits_chain() {
    let _g = serial();
    let i = mk_idp("ou-root", serde_json::json!({"dept_from_ou": true, "ou_root": "OU=Firma OU4,DC=firma,DC=local"}), "dept_autocreate=1");
    let dn = "CN=Max OU4,OU=Innendienst OU4,OU=Vertrieb OU4,OU=Firma OU4,DC=firma,DC=local";
    let u = provision::provision(&i, &ext("s-ou4", "ou4@firma.de", dn), Purpose::Login).expect("login");
    assert!(dept_by_key(&by_ext_key("ou=firma ou4,dc=firma,dc=local")).is_none(), "Wurzel selbst wird keine Abteilung");
    let mid = dept_by_key(&by_ext_key("ou=vertrieb ou4,ou=firma ou4,dc=firma,dc=local")).expect("Vertrieb");
    assert_eq!(mid.opt_i64("parent_id"), None, "oberste OU unter der Wurzel = oberste Abteilung");
    let leaf = dept_by_key(&by_ext_key("ou=innendienst ou4,ou=vertrieb ou4,ou=firma ou4,dc=firma,dc=local")).expect("Innendienst");
    assert_eq!(u.opt_i64("department_id"), Some(leaf.i64("id")));
}

#[test]
fn ou_without_autocreate_uses_existing_and_deepest_found() {
    let _g = serial();
    let top = model::create("Firma OU5", None, None).expect("top");
    let mid = model::create("Vertrieb OU5", Some(top), None).expect("mid");
    let i = mk_idp("ou-noauto", serde_json::json!({"dept_from_ou": true}), "dept_autocreate=0");
    // unbekannte tiefste OU → tiefste gefundene Ebene (per Name auf derselben Ebene)
    let u = provision::provision(&i, &ext("s-ou5a", "ou5a@firma.de", "CN=A,OU=Innendienst OU5,OU=Vertrieb OU5,OU=Firma OU5,DC=firma,DC=local"), Purpose::Login).expect("a");
    assert_eq!(u.opt_i64("department_id"), Some(mid));
    assert!(dept_by_key(&by_ext_key("ou=innendienst ou5,ou=vertrieb ou5,ou=firma ou5,dc=firma,dc=local")).is_none(), "nichts angelegt");
    // ganz unbekannte Kette → keine Abteilung
    let u = provision::provision(&i, &ext("s-ou5b", "ou5b@firma.de", "CN=B,OU=Fremd OU5,OU=Andere OU5,DC=firma,DC=local"), Purpose::Login).expect("b");
    assert_eq!(u.opt_i64("department_id"), None);
    // vorhandene Abteilung per ext_key wird auch ohne Autocreate gefunden (vorher per OU angelegt)
    let j = mk_idp("ou-auto6", serde_json::json!({"dept_from_ou": true}), "dept_autocreate=1");
    provision::provision(&j, &ext("s-ou5c", "ou5c@firma.de", "CN=C,OU=Support OU5,OU=Firma OU5,DC=firma,DC=local"), Purpose::Login).expect("c");
    let k = mk_idp("ou-noauto6", serde_json::json!({"dept_from_ou": true}), "dept_autocreate=0");
    // gleicher DN-Pfad, aber anderer IdP: ext_key findet die Abteilung wieder
    let u = provision::provision(&k, &ext("s-ou5d", "ou5d@firma.de", "CN=D,OU=Support OU5,OU=Firma OU5,DC=firma,DC=local"), Purpose::Login).expect("d");
    assert!(u.opt_i64("department_id").is_some(), "per ext_key gefunden");
}

#[test]
fn ou_group_map_beats_automatic_with_role_and_team() {
    let _g = serial();
    let i = mk_idp("ou-map", serde_json::json!({"dept_from_ou": true}), "dept_autocreate=1");
    let target = model::create("Eskalation OU6", None, None).expect("ziel");
    let mgr_dept = model::create("Leitung OU6", None, None).expect("leitung");
    let tid = db::ex("INSERT INTO teams(name, slug, created_at) VALUES(?,?,?)", &[&"Team OU6", &"team-ou6", &db::now()]);
    let dn_base = "OU=Vertrieb OU6,OU=Firma OU6,DC=firma,DC=local";
    let _ = dn_base;
    // explizite Zuordnung (mit Leerzeichen/Großschreibung) schlägt die OU-Automatik
    db::ex("INSERT INTO group_maps(idp_id, ext_group, department_id, priority, created_at) VALUES(?,?,?,?,?)",
        &[&i.id, &"OU = Vertrieb OU6, OU=Firma OU6, DC=firma, DC=local", &target, &10, &db::now()]);
    // tiefere OU-Zuordnung mit Abteilungsrolle + Team
    db::ex("INSERT INTO group_maps(idp_id, ext_group, department_id, role, priority, created_at) VALUES(?,?,?,?,?,?)",
        &[&i.id, &"OU=Innendienst OU6,OU=Vertrieb OU6,OU=Firma OU6,DC=firma,DC=local", &mgr_dept, &"dept_manager", &0, &db::now()]);
    db::ex("INSERT INTO group_maps(idp_id, ext_group, team_id, team_role, priority, created_at) VALUES(?,?,?,?,?,?)",
        &[&i.id, &"OU=Innendienst OU6,OU=Vertrieb OU6,OU=Firma OU6,DC=firma,DC=local", &tid, &"member", &0, &db::now()]);
    let u = provision::provision(&i, &ext("s-ou6", "ou6@firma.de", "CN=X,OU=Innendienst OU6,OU=Vertrieb OU6,OU=Firma OU6,DC=firma,DC=local"), Purpose::Login).expect("login");
    assert_eq!(u.opt_i64("department_id"), Some(target), "explizite OU-Zuordnung gewinnt über OU-Automatik");
    assert!(db::q1("SELECT 1 x FROM dept_roles WHERE user_id=? AND department_id=? AND role='manager'", &[&u.i64("id"), &mgr_dept]).is_some(), "OU-Zuordnung mit Rolle");
    assert!(db::q1("SELECT 1 x FROM team_members WHERE user_id=? AND team_id=?", &[&u.i64("id"), &tid]).is_some(), "OU-Zuordnung mit Team");
}

#[test]
fn ou_manual_department_stays_and_dn_change_moves_user() {
    let _g = serial();
    let i = mk_idp("ou-move", serde_json::json!({"dept_from_ou": true}), "dept_autocreate=1");
    let u = provision::provision(&i, &ext("s-ou7", "ou7@firma.de", "CN=X,OU=Alt OU7,OU=Firma OU7,DC=firma,DC=local"), Purpose::Login).expect("alt");
    let alt = u.opt_i64("department_id").expect("alt dept");
    assert_eq!(model::get(alt).expect("d").str("name"), "Alt OU7");
    // Umzug in eine andere OU (z. B. beim Abgleich) → neue tiefste Ebene
    let u = provision::provision(&i, &ext("s-ou7", "ou7@firma.de", "CN=X,OU=Neu OU7,OU=Firma OU7,DC=firma,DC=local"), Purpose::Sync).expect("neu");
    let neu = u.opt_i64("department_id").expect("neu dept");
    assert_eq!(model::get(neu).expect("d").str("name"), "Neu OU7");
    // manuell gesetzte Abteilung wird nie überschrieben
    let manual = model::create("Manuell OU7", None, None).expect("manuell");
    model::set_user_dept(u.i64("id"), Some(manual), "manual");
    let u = provision::provision(&i, &ext("s-ou7", "ou7@firma.de", "CN=X,OU=Dritte OU7,OU=Firma OU7,DC=firma,DC=local"), Purpose::Sync).expect("dritte");
    assert_eq!(u.opt_i64("department_id"), Some(manual));
    assert_eq!(u.str("dept_src"), "manual");
}

#[test]
fn ou_deep_chain_capped_at_20() {
    let _g = serial();
    let i = mk_idp("ou-deep", serde_json::json!({"dept_from_ou": true}), "dept_autocreate=1");
    let mut parts: Vec<String> = vec!["CN=Tief".into()];
    for n in (1..=25).rev() {
        parts.push(format!("OU=Ebene{n:02} OU8"));
    }
    parts.push("DC=firma".into());
    parts.push("DC=local".into());
    let dn = parts.join(",");
    let u = provision::provision(&i, &ext("s-ou8", "ou8@firma.de", &dn), Purpose::Login).expect("tief");
    let d = u.opt_i64("department_id").expect("dept");
    assert_eq!(model::ancestors(d).len(), 20, "höchstens 20 Ebenen");
    assert_eq!(model::get(d).expect("d").str("name"), "Ebene20 OU8");
}
