//! Tests für das Enterprise-Gerüst: ext::org (Provisioning, Gruppen → Abteilung/Rolle, Geltungsbereich, Budgets,
//! Usage-Stempel, SSO-Frische) auf der Test-DB. Keine Netz-Calls.
//! Jeder Test arbeitet mit eigenen E-Mails/Subjects/Abteilungsnamen (die DB ist pro Testdatei geteilt).
mod common;

use std::sync::{Mutex, MutexGuard};

use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::idp::{self, Idp};
use llmrouter::ext::org::{self, ExtIdentity, Purpose, model, provision};
use serde_json::json;

/// Tests dieser Datei teilen eine DB und prüfen globale Regeln (letzter Admin) → nacheinander ausführen.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    common::init_env(); // jeder Test kann der erste sein
    g
}

fn mk_idp(slug: &str, sets: &str) -> Idp {
    common::init_env();
    let id = idp::create("oidc", "generic", &format!("IdP {slug}"), slug).expect("idp anlegen");
    db::ex("UPDATE idps SET enabled=1 WHERE id=?", &[&id]);
    if !sets.is_empty() {
        db::ex(&format!("UPDATE idps SET {sets} WHERE id=?"), &[&id]);
    }
    idp::by_id(id).expect("idp")
}

fn ext(sub: &str, email: &str, groups: &[&str]) -> ExtIdentity {
    ExtIdentity {
        subject: sub.into(),
        email: Some(email.into()),
        email_verified: Some(true),
        name: Some(format!("Name {sub}")),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        ..Default::default()
    }
}

fn user(email: &str) -> Row {
    db::q1("SELECT * FROM users WHERE email=?", &[&email]).expect("user")
}

fn local_user(email: &str, role: &str) -> i64 {
    common::init_env();
    db::ex("INSERT INTO users(email, pw_hash, name, role, created_at) VALUES(?,?,?,?,?)", &[&email, &"x$y$z", &"Lokal", &role, &db::now()])
}

fn add_map(idp_id: Option<i64>, group: &str, dept: Option<i64>, role: Option<&str>, prio: i64) {
    db::ex(
        "INSERT INTO group_maps(idp_id, ext_group, department_id, role, priority, created_at) VALUES(?,?,?,?,?,?)",
        &[&idp_id, &group, &dept, &role, &prio, &db::now()],
    );
}

#[test]
fn group_matching_rules() {
    let _g = serial();
    assert!(provision::group_matches("LLM-Users", "llm-users"));
    assert!(provision::group_matches("LLM-*", "llm-admins"));
    assert!(!provision::group_matches("LLM-*", "xllm-admins"));
    assert!(!provision::group_matches("*", "anything"));
    assert!(!provision::group_matches("", "a"));
}

#[test]
fn autocreate_then_same_identity() {
    let _g = serial();
    let i = mk_idp("p-auto", "");
    let u = provision(&i, &ext("s-auto", "auto@firma.de", &[]), Purpose::Login).expect("anlegen");
    assert_eq!(u.str("role"), "user");
    assert_eq!(u.str("auth_source"), i.source());
    assert!(u.opt_f64("sso_login_at").is_some());
    assert!(!llmrouter::security::verify_password("", Some(u.str("pw_hash"))));
    let u2 = provision(&i, &ext("s-auto", "auto@firma.de", &[]), Purpose::Login).expect("wieder");
    assert_eq!(u.i64("id"), u2.i64("id"));
    let n = db::q1("SELECT COUNT(*) n FROM user_identities WHERE idp_id=?", &[&i.id]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n, 1);
    // kein autocreate → Fehler
    let j = mk_idp("p-noauto", "autocreate=0");
    let e = provision(&j, &ext("s-x", "nobody@firma.de", &[]), Purpose::Login).unwrap_err();
    assert!(e.contains("Kein Account"), "{e}");
}

#[test]
fn existing_local_account_needs_explicit_link() {
    let _g = serial();
    let i = mk_idp("p-link", "");
    let uid = local_user("local@firma.de", "user");
    let e = provision(&i, &ext("s-local", "local@firma.de", &[]), Purpose::Login).unwrap_err();
    assert!(e.contains("Einstellungen → Account"), "{e}");
    // Verknüpfen aus der eingeloggten Session
    let u = provision(&i, &ext("s-local", "local@firma.de", &[]), Purpose::Link(uid)).expect("link");
    assert_eq!(u.i64("id"), uid);
    // zweites Konto desselben IdP an denselben Account → abgelehnt
    let e = provision(&i, &ext("s-local-2", "local@firma.de", &[]), Purpose::Link(uid)).unwrap_err();
    assert!(e.contains("schon mit einem anderen"), "{e}");
    // dieselbe Identität an einen anderen Account → abgelehnt
    let other = local_user("other@firma.de", "user");
    let e = provision(&i, &ext("s-local", "local@firma.de", &[]), Purpose::Link(other)).unwrap_err();
    assert!(e.contains("anderen Account"), "{e}");
}

#[test]
fn link_by_email_only_verified_and_never_admin() {
    let _g = serial();
    let i = mk_idp("p-mail", "link_by_email=1");
    local_user("mailuser@firma.de", "user");
    let mut x = ext("s-mail-1", "mailuser@firma.de", &[]);
    x.email_verified = None; // nicht bestätigt, trust_unverified aus
    assert!(provision(&i, &x, Purpose::Login).is_err());
    x.email_verified = Some(true);
    let u = provision(&i, &x, Purpose::Login).expect("per Mail");
    assert_eq!(u.str("email"), "mailuser@firma.de");
    // Admin-Account nie per E-Mail
    local_user("mailadmin@firma.de", "admin");
    let e = provision(&i, &ext("s-mail-2", "mailadmin@firma.de", &[]), Purpose::Login).unwrap_err();
    assert!(e.contains("Passwort"), "{e}");
}

#[test]
fn same_idp_account_links_by_email() {
    let _g = serial();
    let i = mk_idp("p-scim", "autocreate=0");
    // vom IdP angelegt (z. B. SCIM mit anderem Subject) → Login mit neuem Subject verknüpft sicher
    let src = i.source();
    db::ex("INSERT INTO users(email, pw_hash, name, role, created_at, auth_source) VALUES(?,?,?,?,?,?)", &[&"scim@firma.de", &"sso$x", &"S", &"user", &db::now(), &src]);
    let u = provision(&i, &ext("oidc-sub", "scim@firma.de", &[]), Purpose::Login).expect("link same idp");
    assert_eq!(u.str("email"), "scim@firma.de");
}

#[test]
fn disabled_and_required_groups() {
    let _g = serial();
    let i = mk_idp("p-gate", "required_groups='LLM-Users'");
    let e = provision(&i, &ext("s-gate", "gate@firma.de", &["Other"]), Purpose::Login).unwrap_err();
    assert!(e.contains("Gruppe"), "{e}");
    let u = provision(&i, &ext("s-gate", "gate@firma.de", &["llm-users"]), Purpose::Login).expect("in Gruppe");
    assert!(u.bool("active"));
    // aus der Gruppe entfernt → gesperrt (vom IdP)
    assert!(provision(&i, &ext("s-gate", "gate@firma.de", &[]), Purpose::Sync).is_err());
    let u = user("gate@firma.de");
    assert!(!u.bool("active"));
    assert_eq!(u.str("deact_src"), i.source());
    // zurück in der Gruppe → wieder aktiv
    let u = provision(&i, &ext("s-gate", "gate@firma.de", &["LLM-Users"]), Purpose::Sync).expect("zurück");
    assert!(u.bool("active"));
    // vom Admin gesperrt → bleibt gesperrt
    db::ex("UPDATE users SET active=0, deact_src=NULL WHERE id=?", &[&u.i64("id")]);
    let e = provision(&i, &ext("s-gate", "gate@firma.de", &["LLM-Users"]), Purpose::Login).unwrap_err();
    assert!(e.contains("gesperrt"), "{e}");
    // disabled-Flag
    let mut d = ext("s-dis", "dis@firma.de", &["LLM-Users"]);
    provision(&i, &d, Purpose::Sync).expect("anlegen");
    d.disabled = true;
    assert!(provision(&i, &d, Purpose::Sync).is_err());
    assert!(!user("dis@firma.de").bool("active"));
}

#[test]
fn groups_to_department_role_and_dept_roles() {
    let _g = serial();
    let i = mk_idp("p-groups", "");
    let it = model::create("IT (Test)", None, Some("4711")).expect("dept");
    let dev = model::create("Entwicklung (Test)", Some(it), None).expect("dept");
    let sales = model::create("Vertrieb (Test)", None, None).expect("dept");
    add_map(Some(i.id), "grp-it", Some(it), None, 1);
    add_map(Some(i.id), "grp-dev", Some(dev), None, 5);
    add_map(Some(i.id), "grp-sales-lead", Some(sales), Some("dept_manager"), 0);
    // IdP-übergreifende Zuordnung (idp_id=None) darf kein dept_manager vergeben.
    add_map(None, "grp-cross-lead", Some(it), Some("dept_manager"), 0);
    add_map(Some(i.id), "grp-llm-admins", None, Some("admin"), 0);
    let u = provision(&i, &ext("s-g1", "g1@firma.de", &["grp-it", "grp-dev", "grp-sales-lead", "grp-cross-lead"]), Purpose::Login).expect("g1");
    assert_eq!(u.opt_i64("department_id"), Some(dev), "höchste Priorität gewinnt");
    assert_eq!(u.str("dept_src"), i.source());
    let roles = db::q("SELECT department_id, role, source FROM dept_roles WHERE user_id=?", &[&u.i64("id")]);
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].i64("department_id"), sales);
    assert_eq!(roles[0].str("role"), "manager");
    // Gruppen weg → Abteilung und Rolle weg (beides vom IdP gesetzt)
    let u = provision(&i, &ext("s-g1", "g1@firma.de", &[]), Purpose::Login).expect("g1 leer");
    assert_eq!(u.opt_i64("department_id"), None);
    assert!(db::q("SELECT 1 x FROM dept_roles WHERE user_id=?", &[&u.i64("id")]).is_empty());
    // manuell gesetzte Abteilung bleibt
    model::set_user_dept(u.i64("id"), Some(sales), "manual");
    let u = provision(&i, &ext("s-g1", "g1@firma.de", &["grp-it"]), Purpose::Login).expect("manuell");
    assert_eq!(u.opt_i64("department_id"), Some(sales));
    // Admin per Gruppe, danach wieder weg (vom IdP verwaltet) – ein anderer aktiver Admin muss existieren
    let keeper = local_user("keeper-groups@firma.de", "admin");
    db::ex("UPDATE users SET active=1 WHERE id=?", &[&keeper]);
    let u = provision(&i, &ext("s-g1", "g1@firma.de", &["grp-llm-admins"]), Purpose::Login).expect("admin");
    assert_eq!(u.str("role"), "admin");
    let u = provision(&i, &ext("s-g1", "g1@firma.de", &[]), Purpose::Login).expect("kein admin");
    assert_eq!(u.str("role"), "user");
}

#[test]
fn local_admin_never_demoted_and_last_admin_kept() {
    let _g = serial();
    let i = mk_idp("p-adm", "link_by_email=0");
    let uid = local_user("boss@firma.de", "admin");
    provision(&i, &ext("s-boss", "boss@firma.de", &[]), Purpose::Link(uid)).expect("link");
    let u = provision(&i, &ext("s-boss", "boss@firma.de", &[]), Purpose::Login).expect("login");
    assert_eq!(u.str("role"), "admin", "lokaler Admin bleibt Admin");
    // IdP-verwalteter einziger Admin: Herabstufen verweigert, solange kein anderer aktiver Admin existiert
    db::ex("UPDATE users SET role_src=? WHERE id=?", &[&i.source(), &uid]);
    let others: Vec<i64> = db::q("SELECT id FROM users WHERE role='admin' AND active=1 AND id!=?", &[&uid]).iter().map(|r| r.i64("id")).collect();
    db::ex("UPDATE users SET active=0 WHERE role='admin' AND id!=?", &[&uid]);
    let u = provision(&i, &ext("s-boss", "boss@firma.de", &[]), Purpose::Login).expect("login 2");
    assert_eq!(u.str("role"), "admin", "letzter Admin bleibt");
    for o in others {
        db::ex("UPDATE users SET active=1 WHERE id=?", &[&o]);
    }
}

#[test]
fn dept_attribute_autocreate() {
    let _g = serial();
    let i = mk_idp("p-attr", "dept_attr=1, dept_autocreate=1");
    let mut x = ext("s-attr", "attr@firma.de", &[]);
    x.department = Some("Controlling (Attr)".into());
    let u = provision(&i, &x, Purpose::Login).expect("attr");
    let d = u.opt_i64("department_id").expect("dept gesetzt");
    assert_eq!(model::get(d).expect("dept").str("name"), "Controlling (Attr)");
    // gleicher Wert anders geschrieben → dieselbe Abteilung
    x.department = Some("controlling (attr)".into());
    let u = provision(&i, &x, Purpose::Login).expect("attr 2");
    assert_eq!(u.opt_i64("department_id"), Some(d));
}

#[test]
fn scope_rules() {
    let _g = serial();
    let root = model::create("Bereich Technik (Scope)", None, None).expect("d");
    let child = model::create("Team Plattform (Scope)", Some(root), None).expect("d");
    let other = model::create("Einkauf (Scope)", None, None).expect("d");
    let mgr = local_user("mgr-scope@firma.de", "user");
    db::ex("INSERT INTO dept_roles(user_id, department_id, role, created_at) VALUES(?,?, 'manager', ?)", &[&mgr, &root, &db::now()]);
    let s = org::scope(&user("mgr-scope@firma.de"));
    assert!(s.can_view(root) && s.can_view(child) && !s.can_view(other));
    assert!(s.can_manage(child) && !s.can_manage(other));
    let member = local_user("member-scope@firma.de", "user");
    model::set_user_dept(member, Some(child), "manual");
    assert!(s.can_manage_user(&user("member-scope@firma.de")));
    // sich selbst und Admins nie
    model::set_user_dept(mgr, Some(child), "manual");
    assert!(!s.can_manage_user(&user("mgr-scope@firma.de")));
    let viewer = local_user("viewer-scope@firma.de", "user");
    db::ex("INSERT INTO dept_roles(user_id, department_id, role, created_at) VALUES(?,?, 'viewer', ?)", &[&viewer, &child, &db::now()]);
    let v = org::scope(&user("viewer-scope@firma.de"));
    assert!(v.can_view(child) && !v.can_view(root) && !v.can_manage(child));
    let fin = local_user("fin-scope@firma.de", "finance");
    let f = org::scope(&user("fin-scope@firma.de"));
    assert!(f.all && f.can_view(other) && !f.can_manage(other) && f.can_set_budget());
    let _ = fin;
    assert!(org::has_scope(&user("viewer-scope@firma.de")));
    assert!(!org::has_scope(&user("member-scope@firma.de")));
    // gesperrter Nutzer hat keinen Bereich
    db::ex("UPDATE users SET active=0 WHERE id=?", &[&viewer]);
    assert!(!org::scope(&user("viewer-scope@firma.de")).any());
}

fn usage_row(uid: i64, cost: f64) -> i64 {
    let mut kw = Row::new();
    kw.insert("user_id".into(), json!(uid));
    kw.insert("model".into(), json!("t/budget"));
    kw.insert("provider".into(), json!("t"));
    kw.insert("cost".into(), json!(cost));
    kw.insert("status".into(), json!(200));
    kw.insert("prompt_tokens".into(), json!(10));
    kw.insert("completion_tokens".into(), json!(5));
    llmrouter::core::record_usage(kw)
}

#[test]
fn usage_stamp_backfill_and_budget() {
    let _g = serial();
    let top = model::create("Holding (Budget)", None, None).expect("d");
    let d = model::create("Labor (Budget)", Some(top), None).expect("d");
    let uid = local_user("budget@firma.de", "user");
    let early = usage_row(uid, 1.0); // vor der Zuordnung → NULL
    let old = usage_row(uid, 7.0); // älterer Monat (vor der Mitgliedschaft)
    db::ex("UPDATE usage SET month='2020-01' WHERE id=?", &[&old]);
    assert_eq!(db::q1("SELECT department_id FROM usage WHERE id=?", &[&early]).and_then(|r| r.opt_i64("department_id")), None);
    model::set_user_dept(uid, Some(d), "manual"); // erstes Zuordnen → laufender Monat nachgestempelt
    assert_eq!(db::q1("SELECT department_id FROM usage WHERE id=?", &[&early]).and_then(|r| r.opt_i64("department_id")), Some(d));
    // ältere Monate bleiben ohne Abteilung (Abteilungs-Admins sehen keine Zeit vor der Mitgliedschaft)
    assert_eq!(db::q1("SELECT department_id FROM usage WHERE id=?", &[&old]).and_then(|r| r.opt_i64("department_id")), None);
    let id = usage_row(uid, 2.0);
    assert_eq!(db::q1("SELECT department_id FROM usage WHERE id=?", &[&id]).and_then(|r| r.opt_i64("department_id")), Some(d));
    let key = db::q1("SELECT 0 org_disabled", &[]).expect("row");
    let u = user("budget@firma.de");
    assert!(org::key_check(&key, &u).0);
    // Budget der übergeordneten Abteilung greift (Teilbaum)
    db::ex("UPDATE departments SET monthly_cost_limit=2.5 WHERE id=?", &[&top]);
    org::budget::invalidate();
    let (ok, st, msg) = org::key_check(&key, &u);
    assert!(!ok && st == 402 && msg.contains("Holding (Budget)"), "{st} {msg}");
    // Admins sind ausgenommen
    let mut adm = u.clone();
    adm.insert("role".into(), json!("admin"));
    assert!(org::key_check(&key, &adm).0);
    // gesperrter Key
    let k2 = db::q1("SELECT 1 org_disabled", &[]).expect("row");
    db::ex("UPDATE departments SET monthly_cost_limit=NULL WHERE id=?", &[&top]);
    org::budget::invalidate();
    assert_eq!(org::key_check(&k2, &u).1, 403);
    // Wechsel: neue Zeilen in der neuen Abteilung, alte bleiben
    let d2 = model::create("Werk 2 (Budget)", None, None).expect("d");
    model::set_user_dept(uid, Some(d2), "manual");
    let id2 = usage_row(uid, 0.5);
    assert_eq!(db::q1("SELECT department_id FROM usage WHERE id=?", &[&id2]).and_then(|r| r.opt_i64("department_id")), Some(d2));
    assert_eq!(db::q1("SELECT department_id FROM usage WHERE id=?", &[&id]).and_then(|r| r.opt_i64("department_id")), Some(d));
}

#[test]
fn sso_freshness_pauses_keys() {
    let _g = serial();
    let i = mk_idp("p-fresh", "key_max_age_days=7");
    let u = provision(&i, &ext("s-fresh", "fresh@firma.de", &[]), Purpose::Login).expect("login");
    let key = db::q1("SELECT 0 org_disabled", &[]).expect("row");
    assert!(org::key_check(&key, &u).0);
    db::ex("UPDATE users SET sso_login_at=? WHERE id=?", &[&(db::now() - 8.0 * 86400.0), &u.i64("id")]);
    let u = user("fresh@firma.de");
    let (ok, st, msg) = org::key_check(&key, &u);
    assert!(!ok && st == 401 && msg.contains("7 Tage"), "{st} {msg}");
    // Sync setzt den Login-Zeitstempel NICHT
    provision(&i, &ext("s-fresh", "fresh@firma.de", &[]), Purpose::Sync).expect("sync");
    assert!(!org::key_check(&key, &user("fresh@firma.de")).0);
    provision(&i, &ext("s-fresh", "fresh@firma.de", &[]), Purpose::Login).expect("login");
    assert!(org::key_check(&key, &user("fresh@firma.de")).0);
}

#[test]
fn department_tree_and_delete() {
    let _g = serial();
    let a = model::create("A (Baum)", None, None).expect("d");
    let b = model::create("B (Baum)", Some(a), None).expect("d");
    let c = model::create("C (Baum)", Some(b), None).expect("d");
    let mut t = model::subtree(a);
    t.sort();
    assert_eq!(t, vec![a, b, c]);
    assert_eq!(model::ancestors(c), vec![c, b, a]);
    assert!(model::set_parent(a, Some(c)).is_err(), "Zyklus");
    let uid = local_user("tree@firma.de", "user");
    model::set_user_dept(uid, Some(b), "manual");
    model::delete(b);
    assert_eq!(model::get(c).and_then(|r| r.opt_i64("parent_id")), Some(a));
    assert_eq!(user("tree@firma.de").opt_i64("department_id"), None);
    assert!(model::create("  ", None, None).is_err());
    assert!(model::create("X", Some(999_999), None).is_err());
}

// --- Review R7/R8 --------------------------------------------------------------------------------------------------

#[test]
fn global_roles_only_from_own_idp_maps() {
    let _g = serial();
    let a = mk_idp("p-own-a", "");
    let b = mk_idp("p-own-b", "");
    // IdP-übergreifende Admin-Zuordnung (am Formular vorbei direkt in der DB) vergibt KEINE globalen Rechte
    add_map(None, "grp-any-admins", None, Some("admin"), 100);
    let u = provision(&b, &ext("s-own-1", "own1@firma.de", &["grp-any-admins"]), Purpose::Login).expect("login");
    assert_eq!(user("own1@firma.de").str("role"), "user", "fremder IdP darf über NULL-Zuordnung kein Admin machen");
    // Zuordnung genau dieses IdP → Admin
    add_map(Some(a.id), "grp-a-admins", None, Some("admin"), 0);
    provision(&a, &ext("s-own-2", "own2@firma.de", &["grp-a-admins"]), Purpose::Login).expect("login");
    assert_eq!(user("own2@firma.de").str("role"), "admin");
    let _ = u;
}

#[test]
fn team_role_highest_and_cross_idp_only_member() {
    let _g = serial();
    let i = mk_idp("p-team-r", "");
    let other = mk_idp("p-team-o", "");
    let tid = db::ex("INSERT INTO teams(name, slug, created_at) VALUES(?,?,?)", &[&"Team Rollen", &"team-rollen", &db::now()]);
    let ins = |idp: Option<i64>, g: &str, role: &str, prio: i64| {
        db::ex(
            "INSERT INTO group_maps(idp_id, ext_group, team_id, team_role, priority, created_at) VALUES(?,?,?,?,?,?)",
            &[&idp, &g, &tid, &role, &prio, &db::now()],
        );
    };
    ins(Some(i.id), "grp-t-member", "member", 50);
    ins(Some(i.id), "grp-t-owner", "owner", -10);
    ins(None, "grp-t-any-owner", "owner", 99);
    provision(&i, &ext("s-team-1", "team1@firma.de", &["grp-t-member", "grp-t-owner"]), Purpose::Login).expect("login");
    let uid = user("team1@firma.de").i64("id");
    let role = |uid: i64| db::q1("SELECT role FROM team_members WHERE team_id=? AND user_id=?", &[&tid, &uid]).map(|r| r.str("role").to_string());
    assert_eq!(role(uid).as_deref(), Some("owner"), "höchste Team-Rolle gewinnt, unabhängig von der Priorität");
    provision(&other, &ext("s-team-2", "team2@firma.de", &["grp-t-any-owner"]), Purpose::Login).expect("login");
    assert_eq!(role(user("team2@firma.de").i64("id")).as_deref(), Some("member"), "IdP-übergreifend höchstens member");
}

#[test]
fn link_by_email_needs_verified_claim_even_with_trust_unverified() {
    let _g = serial();
    let i = mk_idp("p-trust", "link_by_email=1, trust_unverified=1, autocreate=1");
    let uid = local_user("victim@firma.de", "user");
    let mut e = ext("s-trust-1", "victim@firma.de", &[]);
    e.email_verified = None; // Entra & Co. liefern kein email_verified
    assert!(provision(&i, &e, Purpose::Login).is_err(), "unbestätigte E-Mail darf kein bestehendes Konto übernehmen");
    assert!(db::q1("SELECT 1 x FROM user_identities WHERE idp_id=? AND user_id=?", &[&i.id, &uid]).is_none());
    // neue Konten mit trust_unverified weiterhin möglich
    let mut n = ext("s-trust-2", "newbie@firma.de", &[]);
    n.email_verified = None;
    provision(&i, &n, Purpose::Login).expect("neues Konto");
    // ausdrücklich bestätigt → Verknüpfung
    let mut v = ext("s-trust-3", "victim@firma.de", &[]);
    v.email_verified = Some(true);
    assert_eq!(provision(&i, &v, Purpose::Login).expect("link").i64("id"), uid);
}

#[test]
fn scim_and_login_identity_coexist() {
    let _g = serial();
    let i = mk_idp("p-scim-oidc", "");
    // SCIM legt an (Subject scim:…), danach meldet sich dieselbe Person per OIDC beim selben IdP an
    let s = provision(&i, &ext("scim:mia", "mia@firma.de", &[]), Purpose::Sync).expect("scim");
    let l = provision(&i, &ext("oid-mia", "mia@firma.de", &[]), Purpose::Login).expect("login nach SCIM");
    assert_eq!(s.i64("id"), l.i64("id"));
    // umgekehrt: erst Login, dann SCIM
    let l2 = provision(&i, &ext("oid-tom", "tom@firma.de", &[]), Purpose::Login).expect("login");
    let s2 = provision(&i, &ext("scim:tom", "tom@firma.de", &[]), Purpose::Sync).expect("scim nach Login");
    assert_eq!(l2.i64("id"), s2.i64("id"));
    // zweite Anmelde-Identität desselben IdP für dasselbe Konto bleibt verboten
    assert!(provision(&i, &ext("oid-tom-2", "tom@firma.de", &[]), Purpose::Login).is_err());
}

#[test]
fn department_depth_limit() {
    let _g = serial();
    let mut parent = None;
    let mut ids = vec![];
    for n in 0..20 {
        let id = model::create(&format!("Ebene {n} (Tiefe)"), parent, None).expect("Ebene");
        ids.push(id);
        parent = Some(id);
    }
    assert!(model::create("Ebene 21 (Tiefe)", parent, None).is_err(), "21. Ebene abgelehnt");
    // Umhängen, das den Baum zu tief machen würde
    let side = model::create("Seitenast (Tiefe)", None, None).expect("d");
    let _leaf = model::create("Blatt (Tiefe)", Some(side), None).expect("d");
    assert!(model::set_parent(side, Some(ids[18])).is_err(), "19+1+1+1 > 20");
    assert!(model::set_parent(side, Some(ids[17])).is_ok(), "18+1+1 = 20");
}
