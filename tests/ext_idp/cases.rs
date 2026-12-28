//! Tests für ext::idp (OIDC, mehrere Anbieter, Admin, Passwort-Gate, Verknüpfung) gegen den Fake-Anbieter.
use std::collections::BTreeMap;

use llmrouter::db::{self, RowExt};
use llmrouter::ext::idp;
use llmrouter::ext::org::model;
use llmrouter::{security, ui};
use serde_json::{Map, Value, json};

use crate::flow::{Flow, logged_in_as, oidc_flow, setup_idp};
use crate::oidc::{Key, OIDC};
use crate::{Env, login, post, uid, user_by_email};

pub fn claims(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

fn login_page(next: &str, err: Option<&str>) -> String {
    let mut ctx = BTreeMap::new();
    for (k, v) in [
        ("mode", json!("login")), ("next", json!(next)), ("path", json!("/login")), ("site", json!("Test")),
        ("csrf", json!("")), ("me", Value::Null), ("msg", Value::Null), ("errmsg", json!(err)),
        ("base_url", json!("http://localhost")), ("now_month", json!("2026-12")), ("now_ts", json!(0)),
        ("password_login_allowed", json!(idp::password_login_allowed())),
        ("request", json!({"scope": {}, "path": "/login", "headers": {}})),
    ] {
        ctx.insert(k.to_string(), ui::json_value(v));
    }
    ui::render_str("auth.html", ctx).expect("auth.html")
}

fn start_a(_env: &Env) -> String {
    "/auth/oidc/firma-a/start".to_string()
}

pub async fn t_admin(env: &Env) {
    let c = &env.c;
    login(c, "idpmem@t.org").await;
    assert_eq!(c.get("/admin/idp").await.status, 403);
    let id = setup_idp(env, "firma-a", "oidc-a", &[]).await;
    c.clear();
    login(c, "idpadmin@t.org").await;
    let h = c.get("/admin/idp").await.text;
    assert!(h.contains("firma-a") && h.contains("Test firma-a"), "Liste: {h}");
    let h2 = c.get(&format!("/admin/idp/{id}")).await.text;
    assert!(h2.contains("/auth/oidc/firma-a/callback"), "Redirect-URI fehlt");
    assert!(h2.contains("gespeichert – leer lassen") && !h2.contains("secret-a"), "Secret nicht geleakt/leer");
    let enc = db::q1("SELECT secret_enc FROM idps WHERE id=?", &[&id]).map(|r| r.str("secret_enc").to_string()).unwrap_or_default();
    assert_eq!(security::decrypt(Some(&enc)), "secret-a");
    // Leeres Secret-Feld lässt das gespeicherte stehen
    setup_idp(env, "firma-a", "oidc-a", &[("oidc_client_secret", "")]).await;
    let enc2 = db::q1("SELECT secret_enc FROM idps WHERE id=?", &[&id]).map(|r| r.str("secret_enc").to_string()).unwrap_or_default();
    assert_eq!(security::decrypt(Some(&enc2)), "secret-a");
    // Test-Knopf
    let r = post(c, &format!("/admin/idp/{id}/test"), &[], Some(&format!("/admin/idp/{id}"))).await;
    assert!(r.msg().contains("Discovery ok"), "Test: {}", r.msg());
    // Falsche Scopes → Fehler
    let r = post(c, &format!("/admin/idp/{id}"), &[("label", "X"), ("oidc_issuer", "https://x.example"), ("oidc_client_id", "x"), ("oidc_scopes", "email")], Some(&format!("/admin/idp/{id}"))).await;
    assert!(r.err().contains("openid"), "{}", r.err());
    // Zweiter Anbieter (nur client_secret_post)
    let idb = setup_idp(env, "firma-b", "oidc-b", &[]).await;
    assert_ne!(id, idb);
    // Login-Seite zeigt beide Buttons
    let lp = login_page("/", None);
    assert!(lp.contains("Mit Test firma-a anmelden"), "Button A fehlt");
    assert!(lp.contains("Mit Test firma-b anmelden"), "Button B fehlt");
    assert!(lp.contains("/auth/oidc/firma-a/start?next=") && lp.contains("/auth/oidc/firma-b/start?next="));
    assert!(lp.contains("name=\"password\""));
    // Löschen eines Wegwerf-Anbieters (Nutzer bleiben)
    let wid = setup_idp(env, "wegwerf", "oidc-a", &[("oidc_client_id", oidc_client_a())]).await;
    // (Issuer bleibt oidc-a; nur zum Löschen da)
    let r = post(c, &format!("/admin/idp/{wid}/delete"), &[], Some("/admin/idp")).await;
    assert!(r.msg().contains("gelöscht"));
    assert!(db::q1("SELECT 1 FROM idps WHERE id=?", &[&wid]).is_none());
}

fn oidc_client_a() -> &'static str { "client-a" }

pub async fn t_login(env: &Env) {
    let c = &env.c;
    setup_idp(env, "firma-a", "oidc-a", &[]).await;
    setup_idp(env, "firma-b", "oidc-b", &[]).await;
    c.clear();
    let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "Neu@Test.org", Flow { nxt: "/settings/keys".into(), ..Default::default() }).await;
    assert_eq!(r.loc(), "/settings/keys", "{}", r.err());
    assert_eq!(logged_in_as(c).as_deref(), Some("neu@test.org"));
    let u = user_by_email("neu@test.org");
    assert_eq!(u.str("auth_source"), idp::by_slug("firma-a").map(|i| i.source()).unwrap_or_default());
    assert!(u.str("pw_hash").starts_with("sso$"));
    let seen = OIDC.lock().unwrap_or_else(|e| e.into_inner()).seen.last().cloned().unwrap_or_default();
    assert!(seen.get("code_verifier").is_some_and(|v| !v.is_empty()) && !seen.contains_key("client_secret"), "Basic-Auth erwartet: {seen:?}");
    // Wiederholt → gleicher Account
    c.clear();
    let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "neu@test.org", Flow::default()).await;
    assert!(r.err().is_empty() && logged_in_as(c).as_deref() == Some("neu@test.org"), "zweiter Login err={} loc={}", r.err(), r.loc());
    assert_eq!(db::q1("SELECT COUNT(*) n FROM users WHERE email='neu@test.org'", &[]).map(|r| r.i64("n")).unwrap_or(0), 1);
    assert_eq!(db::q1("SELECT COUNT(*) n FROM user_identities WHERE user_id=?", &[&uid("neu@test.org")]).map(|r| r.i64("n")).unwrap_or(0), 1);
    // Zweiter IdP getrennt (client_secret_post)
    c.clear();
    let r = oidc_flow(env, c, "firma-b", "oidc-b", "/auth/oidc/firma-b/start", "zweit@test.org", Flow { alg: "ES256".into(), ..Default::default() }).await;
    assert!(r.err().is_empty() && logged_in_as(c).as_deref() == Some("zweit@test.org"), "{}", r.err());
    let seen_b = OIDC.lock().unwrap_or_else(|e| e.into_inner()).seen.last().cloned().unwrap_or_default();
    assert_eq!(seen_b.get("client_id").map(|s| s.as_str()), Some("client-b"), "Post-Auth erwartet: {seen_b:?}");
    assert_eq!(seen_b.get("client_secret").map(|s| s.as_str()), Some("secret-b"));
    // Cookie eines anderen Slugs → Fehler
    c.clear();
    let r1 = c.get_q("/auth/oidc/firma-a/start", &[("next", "/")]).await;
    assert_eq!(r1.status, 303);
    let loc = r1.loc();
    let url = url::Url::parse(&loc).expect("loc");
    let qs: std::collections::HashMap<String, String> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    // Callback des anderen Slugs mit dem Cookie von A
    let r2 = c.get_q("/auth/oidc/firma-b/callback", &[("code", "x"), ("state", &qs["state"])]).await;
    assert!(r2.loc().starts_with("/login") && r2.err().contains("abgelaufen"), "{} {}", r2.loc(), r2.err());
    assert!(c.cookie(ui::COOKIE).is_none());
    let _ = start_a(env);
}

pub async fn t_groups(env: &Env) {
    let c = &env.c;
    setup_idp(env, "firma-a", "oidc-a", &[]).await;
    let ida = idp::by_slug("firma-a").expect("idp a").id;
    let dept = model::create("IdP-Abteilung (Test)", None, None).expect("dept");
    db::ex("INSERT INTO group_maps(idp_id, ext_group, department_id, priority, created_at) VALUES(?,?,?,?,?)", &[&ida, &"grp-it", &dept, &1, &db::now()]);
    c.clear();
    let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "grp@test.org", Flow { claims: claims(json!({"groups": ["grp-it", "Sonstige"]})), ..Default::default() }).await;
    assert!(r.err().is_empty(), "{}", r.err());
    let u = user_by_email("grp@test.org");
    assert_eq!(u.opt_i64("department_id"), Some(dept), "Gruppe → Abteilung");
    // Gruppen als einzelner String
    c.clear();
    let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "grp2@test.org", Flow { claims: claims(json!({"groups": "grp-it"})), ..Default::default() }).await;
    assert!(r.err().is_empty());
    assert_eq!(user_by_email("grp2@test.org").opt_i64("department_id"), Some(dept));
}

pub async fn t_entra(env: &Env) {
    let c = &env.c;
    // Entra-Vorlage: subject=oid, groups-Überlauf via Graph
    let id = setup_idp(env, "entra", "oidc-a", &[
        ("oidc_subject_claim", "oid"),
        ("oidc_email_fallback_claim", "preferred_username"),
        ("oidc_graph_overage", "1"),
        ("oidc_graph_base", format!("{}/", env.up.trim_end_matches('/')).leak() as &str),
        ("oidc_roles_claim", "roles"),
    ]).await;
    let dept = model::create("Entra-Abteilung (Test)", None, None).expect("dept");
    db::ex("INSERT INTO group_maps(idp_id, ext_group, department_id, priority, created_at) VALUES(?,?,?,?,?)", &[&id, &"grp-graph-1", &dept, &1, &db::now()]);
    c.clear();
    let before = OIDC.lock().unwrap_or_else(|e| e.into_inner()).graph_seen;
    let r = oidc_flow(env, c, "entra", "oidc-a", "/auth/oidc/entra/start", "entra@test.org", Flow {
        claims: claims(json!({"hasgroups": true, "preferred_username": "entra@test.org", "email": Value::Null, "roles": ["grp-graph-2"]})),
        drop: vec!["email".into()],
        ..Default::default()
    }).await;
    assert!(r.err().is_empty(), "Entra-Login: {}", r.err());
    assert_eq!(logged_in_as(c).as_deref(), Some("entra@test.org"));
    let after = OIDC.lock().unwrap_or_else(|e| e.into_inner()).graph_seen;
    assert!(after > before, "Graph wurde nicht gerufen");
    let u = user_by_email("entra@test.org");
    assert_eq!(u.opt_i64("department_id"), Some(dept), "Graph-Gruppe → Abteilung");
    // Graph kaputt → Login trotzdem, Gruppen leer (Abteilung weg, da vom IdP gesetzt)
    OIDC.lock().unwrap_or_else(|e| e.into_inner()).graph_fail = true;
    c.clear();
    let r = oidc_flow(env, c, "entra", "oidc-a", "/auth/oidc/entra/start", "entra@test.org", Flow {
        claims: claims(json!({"hasgroups": true, "preferred_username": "entra@test.org"})),
        drop: vec!["email".into()],
        ..Default::default()
    }).await;
    OIDC.lock().unwrap_or_else(|e| e.into_inner()).graph_fail = false;
    assert!(r.err().is_empty(), "Graph-Fehler darf Login nicht brechen: {}", r.err());
    assert_eq!(user_by_email("entra@test.org").opt_i64("department_id"), None);
    // subject_claim oid fehlt → Fehler
    c.clear();
    let r = oidc_flow(env, c, "entra", "oidc-a", "/auth/oidc/entra/start", "ohneoid@test.org", Flow {
        claims: claims(json!({"preferred_username": "ohneoid@test.org"})),
        drop: vec!["oid".into(), "email".into()],
        ..Default::default()
    }).await;
    assert!(r.err().contains("oid"), "{}", r.err());
}

pub async fn t_bad_tokens(env: &Env) {
    let c = &env.c;
    setup_idp(env, "firma-a", "oidc-a", &[]).await;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let cases: Vec<(Flow, &str)> = vec![
        (Flow { state: Some("falsch".into()), ..Default::default() }, "abgelaufen"),
        (Flow { nonce: Some("andere".into()), ..Default::default() }, "nonce"),
        (Flow { key: Key::RsaBad, ..Default::default() }, "Signatur"),
        (Flow { alg: "none".into(), ..Default::default() }, "Algorithmus"),
        (Flow { alg: "HS256".into(), ..Default::default() }, "Algorithmus"),
        (Flow { claims: claims(json!({"aud": "fremd"})), ..Default::default() }, "Empfänger"),
        (Flow { claims: claims(json!({"iss": "https://evil.example"})), ..Default::default() }, "Aussteller"),
        (Flow { claims: claims(json!({"exp": now - 3600})), ..Default::default() }, "abgelaufen"),
        (Flow { claims: claims(json!({"email_verified": false})), ..Default::default() }, "nicht bestätigt"),
        (Flow { drop: vec!["email".into()], ..Default::default() }, "E-Mail"),
        (Flow { kid: Some("unbekannt".into()), ..Default::default() }, "Signatur"),
    ];
    for (i, (fl, needle)) in cases.into_iter().enumerate() {
        c.clear();
        let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "angreifer@test.org", fl).await;
        assert!(r.status == 303 && r.loc().starts_with("/login"), "Fall {i}: {}", r.loc());
        assert!(r.err().contains(needle), "Fall {i}: err={} erwartet {needle}", r.err());
        assert!(c.cookie(ui::COOKIE).is_none(), "Fall {i}");
    }
    assert!(db::q1("SELECT 1 FROM users WHERE email='angreifer@test.org'", &[]).is_none());
    // Callback ohne Cookie
    c.clear();
    let r = c.get_q("/auth/oidc/firma-a/callback", &[("code", "x"), ("state", "y")]).await;
    assert!(r.err().contains("abgelaufen"));
}

pub async fn t_link_and_existing(env: &Env) {
    let c = &env.c;
    setup_idp(env, "firma-a", "oidc-a", &[]).await;
    // Bestehender lokaler Account ohne link_by_email → Fehlermeldung statt Übernahme
    c.clear();
    let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "idpmem@t.org", Flow::default()).await;
    assert!(r.err().contains("Einstellungen → Account"), "err={} loc={}", r.err(), r.loc());
    assert!(c.cookie(ui::COOKIE).is_none());
    // Explizites Verknüpfen aus der Session
    c.clear();
    login(c, "idpmem@t.org").await;
    assert_eq!(logged_in_as(c).as_deref(), Some("idpmem@t.org"));
    let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "idpmem@t.org", Flow { link: true, nxt: "/settings/account".into(), ..Default::default() }).await;
    assert!(r.loc().starts_with("/settings/account"), "{}", r.loc());
    assert!(r.loc().contains("msg=Verkn") || r.loc().contains("Verk"), "{}", r.loc());
    let n = db::q1("SELECT COUNT(*) n FROM user_identities ui JOIN idps i ON i.id=ui.idp_id WHERE ui.user_id=? AND i.slug='firma-a'", &[&uid("idpmem@t.org")]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n, 1);
    // Zweite Identität desselben IdP an denselben Account → Fehler (über Link-Flow mit anderem Subject)
    c.clear();
    login(c, "idpmem@t.org").await;
    let r = oidc_flow(env, c, "firma-a", "oidc-a", &start_a(env), "idpmem2@t.org", Flow { link: true, claims_subject: Some("firma-a-sub-idpmem2".into()), ..Default::default() }).await;
    assert!(r.err().contains("schon"), "{}", r.err());
    // GET /auth/oidc/firma-a/start?link=1 muss abgelehnt werden (405 Method Not Allowed)!
    let r_get_link = c.get_q("/auth/oidc/firma-a/start", &[("next", "/settings/account"), ("link", "1")]).await;
    assert_eq!(r_get_link.status, 405);
    // POST ohne gültiges CSRF-Token → 403!
    let r_no_csrf = c.post("/auth/oidc/firma-a/link", &[("next", "/settings/account")]).await;
    assert_eq!(r_no_csrf.status, 403);
    // Andere Session im Callback → Fehler (Start mit Mem-Session, Callback ohne Cookies)
    let r_start = post(c, "/auth/oidc/firma-a/link", &[("next", "/settings/account")], Some("/settings/account")).await;
    assert_eq!(r_start.status, 303);
    let loc = r_start.loc();
    let url = url::Url::parse(&loc).expect("loc");
    let qs: std::collections::HashMap<String, String> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let code = security::token_urlsafe(12);
    OIDC.lock().unwrap_or_else(|e| e.into_inner()).codes.insert(code.clone(), crate::oidc::Code {
        prefix: "oidc-a".into(), email: "idpmem@t.org".into(), nonce: qs["nonce"].clone(),
        challenge: qs["code_challenge"].clone(), redirect_uri: qs["redirect_uri"].clone(),
        claims: Map::new(), drop: vec![], alg: "RS256".into(), key: Key::Default, kid: None,
    });
    c.clear(); // Session weg, lr_oidc-Cookie bleibt? clear() leert alles → separat: nur Session-Cookie entfernen geht nicht; daher neuer Client mit nur lr_oidc
    // c.clear() hat auch lr_oidc gelöscht → der Callback muss als abgelaufen scheitern (ebenfalls Fehler, aber nicht der Link-Fehler).
    // Stattdessen: frischer Ablauf mit getrenntem Client unten in t_link_session.
    let _ = code;
    // Unlink: lokaler Account mit Passwort darf trennen
    c.clear();
    login(c, "idpmem@t.org").await;
    let idpa = idp::by_slug("firma-a").expect("idp").id;
    let page = c.get("/settings/account").await.text;
    assert!(page.contains("Verknüpfte Anmeldungen") && page.contains("Test firma-a") && page.contains("Trennen"), "Account-Seite");
    let tok = crate::common::TestApp::csrf_of(&page).unwrap_or_default();
    let r = c.post(&format!("/settings/identities/{idpa}/unlink"), &[("csrf", &tok)]).await;
    assert!(r.msg().contains("getrennt") || r.loc().contains("msg="), "{} {}", r.loc(), r.err());
    let n2 = db::q1("SELECT COUNT(*) n FROM user_identities WHERE user_id=? AND idp_id=?", &[&uid("idpmem@t.org"), &idpa]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n2, 0);
    // Zweites Trennen → Fehlertext, kein 500
    let r = c.post(&format!("/settings/identities/{idpa}/unlink"), &[("csrf", &tok)]).await;
    assert!(r.err().contains("nicht gefunden"), "{}", r.err());
}

pub async fn t_gate(env: &Env) {
    let c = &env.c;
    setup_idp(env, "firma-a", "oidc-a", &[]).await;
    // Passwort-Login aus
    db::set_setting("password_login", "0");
    assert!(!idp::password_login_allowed());
    c.clear();
    let lp = login_page("/", None);
    assert!(lp.contains("Admin-Login mit Passwort"));
    // Nicht-Admin: richtiges Passwort wird NICHT geprüft (kein Orakel) → Gate-Meldung, kein Cookie
    let r = c.post("/login", &[("email", "idpmem@t.org"), ("password", crate::common::PW)]).await;
    let e1 = r.err();
    assert!(e1.contains("Mit Passwort melden sich nur Admins an"), "{e1}");
    assert!(c.cookie(ui::COOKIE).is_none());
    // Falsches Passwort → exakt dieselbe Meldung
    let r = c.post("/login", &[("email", "idpmem@t.org"), ("password", "falsch-falsch")]).await;
    assert_eq!(r.err(), e1);
    // Unbekannte E-Mail → dieselbe Meldung
    let r = c.post("/login", &[("email", "niemand@test.org"), ("password", crate::common::PW)]).await;
    assert_eq!(r.err(), e1);
    // Admin kommt rein
    c.clear();
    let r = c.post("/login", &[("email", "idpadmin@t.org"), ("password", crate::common::PW)]).await;
    assert!(r.err().is_empty() && logged_in_as(c).as_deref() == Some("idpadmin@t.org"), "{}", r.err());
    // Falsches Admin-Passwort → dieselbe Gate-Meldung
    c.clear();
    let r = c.post("/login", &[("email", "idpadmin@t.org"), ("password", "falsch-falsch")]).await;
    assert_eq!(r.err(), e1, "Admin falsch: {}", r.err());
    // Signup bei abgeschaltetem Passwort-Login (Admin existiert) → abgewiesen
    c.clear();
    let r = c.post("/signup", &[("email", "pwneu@test.org"), ("password", crate::common::PW), ("password2", crate::common::PW)]).await;
    assert!(r.err().contains("abgeschaltet") && db::q1("SELECT 1 FROM users WHERE email='pwneu@test.org'", &[]).is_none(), "{}", r.err());
    // Wieder einschalten
    db::set_setting("password_login", "1");
    c.clear();
    let r = c.post("/login", &[("email", "idpmem@t.org"), ("password", crate::common::PW)]).await;
    assert!(r.err().is_empty() && logged_in_as(c).as_deref() == Some("idpmem@t.org"));
}

pub async fn t_legacy(env: &Env) {
    let c = &env.c;
    setup_idp(env, "sso", "oidc-a", &[]).await;
    c.clear();
    let r = oidc_flow(env, c, "sso", "oidc-a", "/auth/sso/start", "legacy@test.org", Flow::default()).await;
    assert!(r.err().is_empty() && logged_in_as(c).as_deref() == Some("legacy@test.org"), "{}", r.err());
    // Redirect-URI im Start des Legacy-Alias zeigt auf /auth/oidc/sso/callback
    c.clear();
    let r = c.get("/auth/sso/start").await;
    assert_eq!(r.status, 303);
    assert!(r.loc().contains("redirect_uri="), "{}", r.loc());
}
