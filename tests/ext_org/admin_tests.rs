//! /admin/org (nur Admin), Gruppen-Zuordnung über provision, Nutzerverwaltung (Abteilung/Rolle/Filter/Buchung).

use llmrouter::db::{self, RowExt};
use llmrouter::ext::idp;
use llmrouter::ext::org::{ExtIdentity, Purpose, model, provision};

use crate::common::TestApp;
use crate::{cast, csrf, email, fix, get, login, post, user_row};

#[tokio::test]
async fn org_admin_pages_and_user_admin() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let c = cast("s5");
    let admin = login(&app, &email("s5", "admin")).await;

    let (st, html) = get(&admin, &app, "/admin/org").await;
    assert_eq!(st, 200);
    assert!(html.contains("OrgA s5"));
    assert!(html.contains("Gruppen-Zuordnungen"));
    assert!(html.contains("Abteilungsrollen"));
    let t = csrf(&html);

    let mgr = login(&app, &email("s5", "mgr")).await;
    let (st, _) = get(&mgr, &app, "/admin/org").await;
    assert_eq!(st, 403, "nur Admin");

    // Abteilung anlegen + Nutzer zuordnen (per Auswahl)
    let (st, loc) = post(&admin, &app, "/admin/org/depts",
        &[("csrf", &t), ("name", "OrgNeu s5"), ("parent_id", &c.dept_a.to_string()), ("cost_center", "KS-N")]).await;
    assert_eq!(st, 303, "{loc}");
    let neu = db::q1("SELECT id FROM departments WHERE name=?", &[&"OrgNeu s5"]).expect("neu").i64("id");
    let plain_s = c.plain.to_string();
    let (st, _) = post(&admin, &app, &format!("/admin/org/depts/{neu}/members"),
        &[("csrf", &t), ("user_id", &plain_s), ("email", "")]).await;
    assert_eq!(st, 303);
    assert_eq!(user_row(c.plain).opt_i64("department_id"), Some(neu));

    // Manuelle Abteilungsrolle: vergeben + löschen geht
    let (st, _) = post(&admin, &app, "/admin/org/roles",
        &[("csrf", &t), ("user_id", &plain_s), ("department_id", &c.dept_b.to_string()), ("role", "viewer")]).await;
    assert_eq!(st, 303);
    assert!(db::q1("SELECT 1 x FROM dept_roles WHERE user_id=? AND department_id=? AND role='viewer' AND source='manual'", &[&c.plain, &c.dept_b]).is_some());
    let (st, _) = post(&admin, &app, "/admin/org/roles/delete",
        &[("csrf", &t), ("user_id", &plain_s), ("department_id", &c.dept_b.to_string()), ("role", "viewer")]).await;
    assert_eq!(st, 303);
    assert!(db::q1("SELECT 1 x FROM dept_roles WHERE user_id=? AND department_id=?", &[&c.plain, &c.dept_b]).is_none());

    // IdP-Rolle: hier nicht löschbar
    db::ex("INSERT INTO dept_roles(user_id, department_id, role, source, created_at) VALUES(?,?, 'manager', 'idp:999', ?)",
        &[&c.mem_a, &c.dept_b, &db::now()]);
    let (st, loc) = post(&admin, &app, "/admin/org/roles/delete",
        &[("csrf", &t), ("user_id", &c.mem_a.to_string()), ("department_id", &c.dept_b.to_string()), ("role", "manager")]).await;
    assert_eq!(st, 303);
    assert!(loc.contains("err="), "{loc}");
    assert!(db::q1("SELECT 1 x FROM dept_roles WHERE user_id=? AND department_id=? AND source='idp:999'", &[&c.mem_a, &c.dept_b]).is_some());

    // Gruppen-Zuordnung wirkt über provision (Abteilung + Abteilungsrolle)
    let idp_id = idp::create("oidc", "generic", "Org IdP s5", "org-s5").expect("idp");
    db::ex("UPDATE idps SET enabled=1 WHERE id=?", &[&idp_id]);
    let (st, loc) = post(&admin, &app, "/admin/org/maps",
        &[("csrf", &t), ("idp_id", &idp_id.to_string()), ("ext_group", "grp-s5"), ("department_id", &c.dept_a.to_string()),
          ("role", ""), ("team_id", ""), ("team_role", "member"), ("priority", "5"), ("note", "Test")]).await;
    assert_eq!(st, 303, "{loc}");
    let (st, _) = post(&admin, &app, "/admin/org/maps",
        &[("csrf", &t), ("idp_id", &idp_id.to_string()), ("ext_group", "grp-s5"), ("department_id", &c.dept_a.to_string()),
          ("role", "dept_manager"), ("team_id", ""), ("team_role", "member"), ("priority", "3"), ("note", "")]).await;
    assert_eq!(st, 303);
    let idp = idp::by_id(idp_id).expect("idp");
    let ext = ExtIdentity {
        subject: "sub-s5".into(),
        email: Some("prov-s5@firma.de".into()),
        email_verified: Some(true),
        name: Some("Prov s5".into()),
        groups: vec!["grp-s5".into()],
        ..Default::default()
    };
    let u = provision(&idp, &ext, Purpose::Login).expect("provision");
    assert_eq!(u.opt_i64("department_id"), Some(c.dept_a), "Abteilung aus Gruppen-Zuordnung");
    assert!(db::q1("SELECT 1 x FROM dept_roles WHERE user_id=? AND department_id=? AND role='manager'", &[&u.i64("id"), &c.dept_a]).is_some(),
        "Abteilungsrolle aus Gruppen-Zuordnung");
    let (st, html) = get(&admin, &app, "/admin/org").await;
    assert_eq!(st, 200);
    assert!(html.contains("grp-s5"), "zuletzt gelieferte Gruppen / Zuordnung sichtbar");

    // Nutzerliste: Abteilung + Filter ?dept=
    let (st, html) = get(&admin, &app, &format!("/admin/users?dept={}", c.dept_a)).await;
    assert_eq!(st, 200);
    assert!(html.contains(&email("s5", "mema2")), "Mitglied direkt in Abteilung A im Filter");
    assert!(!html.contains(&email("s5", "memb")), "Filter grenzt auf Abteilung A ein");

    // Nutzerdetail: Abteilung setzen + globale Rolle finance (role_src wird lokal)
    let (_, html) = get(&admin, &app, &format!("/admin/users/{}", c.plain)).await;
    assert!(html.contains("Finanzen (alle Kosten lesen"), "Finance-Option im Formular");
    let t2 = csrf(&html);
    let (st, loc) = post(&admin, &app, &format!("/admin/users/{}", c.plain),
        &[("csrf", &t2), ("name", "plain-s5"), ("role", "finance"), ("monthly_fee", "0"),
          ("monthly_token_limit", ""), ("monthly_cost_limit", ""), ("note", ""), ("active", "1"),
          ("department_id", &c.dept_b.to_string())]).await;
    assert_eq!(st, 303, "{loc}");
    let pu = user_row(c.plain);
    assert_eq!(pu.str("role"), "finance");
    assert_eq!(pu.opt_str("role_src"), None);
    assert_eq!(pu.opt_i64("department_id"), Some(c.dept_b));
    assert_eq!(pu.str("dept_src"), "manual");

    // Selbst-Degradierung bleibt verboten
    let (_, html) = get(&admin, &app, &format!("/admin/users/{}", c.admin)).await;
    let ta = csrf(&html);
    let (st, loc) = post(&admin, &app, &format!("/admin/users/{}", c.admin),
        &[("csrf", &ta), ("name", "admin-s5"), ("role", "user"), ("monthly_fee", "0"),
          ("monthly_token_limit", ""), ("monthly_cost_limit", ""), ("note", ""), ("active", "1")]).await;
    assert_eq!(st, 303);
    assert!(loc.contains("err="), "{loc}");
    assert_eq!(user_row(c.admin).str("role"), "admin");

    // IdP-verwaltete Abteilung: „manuell festlegen“ übernimmt
    db::ex("UPDATE users SET dept_src='idp:999' WHERE id=?", &[&c.plain]);
    let (_, html) = get(&admin, &app, &format!("/admin/users/{}", c.plain)).await;
    assert!(html.contains("Manuell festlegen"), "Knopf bei IdP-Abteilung");
    let t3 = csrf(&html);
    let (st, loc) = post(&admin, &app, &format!("/admin/users/{}", c.plain),
        &[("csrf", &t3), ("dept_manual", "1"), ("department_id", &c.dept_a.to_string())]).await;
    assert_eq!(st, 303, "{loc}");
    let pu = user_row(c.plain);
    assert_eq!(pu.opt_i64("department_id"), Some(c.dept_a));
    assert_eq!(pu.str("dept_src"), "manual");
    assert_eq!(pu.str("role"), "finance", "manuell festlegen fasst übrige Felder nicht an");

    // Manuelle Buchung trägt die Abteilung mit
    let (st, _) = post(&admin, &app, &format!("/admin/users/{}/adjust", c.mem_a),
        &[("csrf", &t), ("amount", "2"), ("currency", "usd"), ("rate", ""), ("note", "Org-Test")]).await;
    assert_eq!(st, 303);
    let row = db::q1("SELECT department_id FROM usage WHERE user_id=? AND model='manual' ORDER BY id DESC LIMIT 1", &[&c.mem_a]).expect("buchung");
    assert_eq!(row.opt_i64("department_id"), Some(c.dept_child));

    // Einstellung internal über /admin/settings speichern
    let (_, html) = get(&admin, &app, "/admin/settings").await;
    let ts = csrf(&html);
    let (st, _) = post(&admin, &app, "/admin/settings",
        &[("csrf", &ts), ("site_name", "Test"), ("billing_mode", "internal"), ("grace_days", "7"),
          ("fee_currency", "€"), ("price_currency", "$"), ("default_sort", "price"), ("public_url", ""),
          ("route_cache_rate", "95"), ("vat_pct", "19"), ("vat_from", "2026-01")]).await;
    assert_eq!(st, 303);
    assert_eq!(db::get_setting("billing_mode"), "internal");
    let (_, html) = get(&admin, &app, "/admin/settings").await;
    assert!(html.contains("value=\"internal\" checked"), "Kostenstellen-Abrechnung ausgewählt");
    db::set_setting("billing_mode", "postpaid");
    let _ = model::get(c.dept_a);
}

/// Review R7-1/R8-12: globale Rollen nicht IdP-übergreifend zuordnen; Rollen-Herkunft bleibt beim Speichern erhalten.
#[tokio::test]
async fn org_admin_map_roles_need_idp_and_role_src_kept() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let c = cast("s10");
    let admin = login(&app, &email("s10", "admin")).await;
    let (_, html) = get(&admin, &app, "/admin/org").await;
    let t = csrf(&html);
    let before = db::q1("SELECT COUNT(*) n FROM group_maps", &[]).map(|r| r.i64("n")).unwrap_or(0);
    let tid = db::ex("INSERT INTO teams(name, slug, created_at) VALUES(?,?,?)", &[&"Team s10", &"team-s10", &db::now()]).to_string();
    for (role, trole) in [("admin", "member"), ("finance", "member"), ("", "owner")] {
        let (st, loc) = post(&admin, &app, "/admin/org/maps",
            &[("csrf", &t), ("idp_id", ""), ("ext_group", "grp-s10"), ("department_id", ""), ("role", role),
              ("team_id", if trole == "owner" { tid.as_str() } else { "" }), ("team_role", trole), ("priority", "0"), ("note", "")]).await;
        assert!(st == 303 && loc.contains("err="), "{role}/{trole}: {st} {loc}");
    }
    assert_eq!(db::q1("SELECT COUNT(*) n FROM group_maps", &[]).map(|r| r.i64("n")).unwrap_or(0), before, "nichts angelegt");

    // Rolle kam vom IdP: Speichern ohne Rollenwechsel lässt die Herkunft stehen (IdP kann später herabstufen)
    db::ex("UPDATE users SET role='admin', role_src='idp:4242' WHERE id=?", &[&c.plain]);
    let (_, html) = get(&admin, &app, &format!("/admin/users/{}", c.plain)).await;
    let t2 = csrf(&html);
    let form = |role: &'static str| {
        vec![("csrf", t2.clone()), ("name", "plain-s10".to_string()), ("role", role.to_string()), ("monthly_fee", "0".into()),
             ("monthly_token_limit", "".into()), ("monthly_cost_limit", "5".into()), ("note", "".into()), ("active", "1".into())]
    };
    let f1 = form("admin");
    let f1: Vec<(&str, &str)> = f1.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (st, loc) = post(&admin, &app, &format!("/admin/users/{}", c.plain), &f1).await;
    assert_eq!(st, 303, "{loc}");
    assert_eq!(user_row(c.plain).opt_str("role_src"), Some("idp:4242"), "Herkunft bleibt ohne Rollenwechsel");
    let f2 = form("user");
    let f2: Vec<(&str, &str)> = f2.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (st, _) = post(&admin, &app, &format!("/admin/users/{}", c.plain), &f2).await;
    assert_eq!(st, 303);
    let pu = user_row(c.plain);
    assert_eq!((pu.str("role"), pu.opt_str("role_src")), ("user", None), "manueller Rollenwechsel → lokal");
}
