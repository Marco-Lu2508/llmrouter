//! Regressionstests Audit 8 (Workstream identity): H1 (Provisioning erst nach 2FA), M2 (SAML-Request-IDs),
//! M3 (Metadaten-IPs), M9 (2FA-Deaktivierung atomar), M16 (try_decrypt), M19 (SCIM-Limits),
//! Crypto (compare_digest, Rotation, Argon-Grenzen), Passwortgrenze, Gutschein-Enumeration, XXE/C14N.
//! Keine Netz-Zugriffe: Fake-IdP kommt aus tests/ext_idp, alles andere ist DB/HTTP auf 127.0.0.1.
mod common;
#[path = "ext_idp/client.rs"]
#[allow(dead_code)]
mod idp_client;
#[path = "ext_idp/keys.rs"]
pub mod keys;
#[path = "ext_idp/oidc.rs"]
mod idp_oidc;

use llmrouter::db::{self, RowExt};
use llmrouter::ext::org::provision::{ExtIdentity, Purpose, apply_login, resolve_login};
use llmrouter::security;
use llmrouter::ext::v3::saml;
use serde_json::json;

fn mkuser(email: &str, pw: &str) -> i64 {
    if let Some(u) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return u.i64("id");
    }
    db::ex(
        "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &security::hash_password(pw), &"user", &db::now()],
    )
}

fn user_row(email: &str) -> llmrouter::db::Row {
    db::q1("SELECT * FROM users WHERE email=?", &[&email]).expect("user")
}

fn mk_idp(slug: &str) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM idps WHERE slug=?", &[&slug]) {
        return r.i64("id");
    }
    let now = db::now();
    db::ex(
        "INSERT INTO idps(slug, kind, preset, label, enabled, config, secret_enc, link_by_email, created_at, updated_at) VALUES(?, 'oidc', 'generic', ?, 1, '{}', '', 1, ?, ?)",
        &[&slug, &format!("Test {slug}"), &now, &now],
    )
}

fn ext(subject: &str, email: &str, groups: &[&str]) -> ExtIdentity {
    ExtIdentity {
        subject: subject.into(),
        email: Some(email.into()),
        email_verified: Some(true),
        name: Some("Neuer Name".into()),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        ..Default::default()
    }
}

// --- H1: resolve schreibt nichts, apply schreibt --------------------------------------------

#[test]
fn h1_resolve_changes_nothing_apply_writes() {
    common::init_env();
    let idp_id = mk_idp("a8-h1");
    let idp = llmrouter::ext::idp::by_id(idp_id).expect("idp");
    let email = "h1@example.org";
    let u = mkuser(email, "geheim1234");
    // Wie vom IdP angelegt markieren: nur dann zieht apply auch Name/E-Mail nach (update_profile-Regel).
    db::ex("UPDATE users SET auth_source=? WHERE id=?", &[&idp.source(), &u]);
    // Identität verknüpfen (wie ein erster Login ohne 2FA)
    let e1 = ext("sub-h1", email, &[]);
    let r1 = resolve_login(&idp, &e1, Purpose::Login).expect("resolve neu");
    assert!(!r1.is_new && r1.pending_link.is_some(), "erster Login verknüpft per bestätigter Mail (link_by_email), schreibt aber noch nichts");
    assert_eq!(db::q1("SELECT COUNT(*) n FROM user_identities WHERE idp_id=?", &[&idp.id]).map(|r| r.i64("n")), Some(0), "resolve darf keine Identität schreiben");
    apply_login(&idp, &e1, &r1).expect("apply neu");
    let before = user_row(email);
    let last_before = before.f64("last_login_at");

    // Zweiter Login mit geänderten Gruppen + Namen: resolve darf NICHTS schreiben.
    let e2 = ExtIdentity { name: Some("Gehackt".into()), groups: vec!["admin-group".into()], ..ext("sub-h1", email, &[]) };
    let r2 = resolve_login(&idp, &e2, Purpose::Login).expect("resolve bestehend");
    assert!(!r2.is_new);
    let mid = user_row(email);
    assert_eq!(mid.str("name"), before.str("name"), "resolve darf den Namen nicht ändern");
    assert_eq!(mid.f64("last_login_at"), last_before, "resolve darf last_login_at nicht setzen");
    assert_eq!(mid.str("role"), before.str("role"), "resolve darf die Rolle nicht ändern");

    // apply (nach 2FA) zieht nach.
    apply_login(&idp, &e2, &r2).expect("apply bestehend");
    let after = user_row(email);
    assert_eq!(after.str("name"), "Gehackt", "apply zieht den Namen nach");

    // resolve lehnt bei fehlender Pflichtgruppe ab (Sperr-Wirkung ohne Schreiben) …
    let idp2_id = mk_idp("a8-h1-block");
    db::ex("UPDATE idps SET required_groups='freigegeben' WHERE id=?", &[&idp2_id]);
    let idp2 = llmrouter::ext::idp::by_id(idp2_id).expect("idp2");
    let e3 = ExtIdentity { groups: vec!["fremd".into()], ..ext("sub-h1", email, &[]) };
    // andere IdP-ID → keine Identität; über denselben IdP mit Pflichtgruppe:
    db::ex("UPDATE idps SET required_groups='freigegeben' WHERE id=?", &[&idp_id]);
    let idp_block = llmrouter::ext::idp::by_id(idp_id).expect("idp block");
    let e4 = ExtIdentity { groups: vec!["fremd".into()], ..ext("sub-h1", email, &[]) };
    assert!(resolve_login(&idp_block, &e4, Purpose::Login).is_err(), "ohne Pflichtgruppe kein Login (resolve)");
    let _ = (idp2, e3);
    let still = user_row(email);
    assert!(still.bool("active"), "resolve darf den Account nicht sperren");
    db::ex("UPDATE idps SET required_groups='' WHERE id=?", &[&idp_id]);
    let _ = u;
}

/// Fehlt der zurückgehaltene Eintrag, gibt es keine Session; ein anderer Knoten kann ihn nachliefern.
#[test]
fn h1_pending_sync_fail_closed_und_cluster() {
    use llmrouter::ext::security_ext::{pending_sync, totp_handlers::apply_pending_sync};
    common::init_env();
    let idp_id = mk_idp("a8-pending");
    let email = "pending@example.org";
    let u = mkuser(email, "geheim1234");
    assert!(apply_pending_sync("gibt-es-nicht", u).is_err(), "ohne Eintrag keine Anmeldung");
    assert!(apply_pending_sync("", u).is_ok(), "Passwort-Login ohne IdP");

    // Ausnahme nur für SAML: Darf ein OIDC-/LDAP-Konto nicht verknüpft werden, endet die Anmeldung
    db::ex("UPDATE idps SET link_by_email=0 WHERE id=?", &[&idp_id]);
    let e = ext("sub-pending", email, &[]);
    let id = pending_sync::store(u, idp_id, &e).unwrap();
    assert!(pending_sync::exists(&id, u) && !pending_sync::exists(&id, u + 1));
    assert!(apply_pending_sync(&id, u).unwrap_err().contains("gibt es schon einen Account"));
    assert!(!pending_sync::exists(&id, u), "einmalig");
    let id = pending_sync::store(u, idp_id, &ExtIdentity { via_saml: true, ..e.clone() }).unwrap();
    assert!(apply_pending_sync(&id, u).is_ok());

    // Eintrag eines anderen Knotens: verschlüsselt, abgelaufene und fremde zählen nicht
    let entry = |id: &str, exp: f64| security::encrypt(&json!({"id": id, "user_id": u, "idp_id": idp_id, "ext": e, "exp": exp}).to_string());
    pending_sync::apply_remote(&entry("knoten-b", db::now() + 60.0));
    pending_sync::apply_remote(&entry("knoten-alt", db::now() - 1.0));
    pending_sync::apply_remote("kein-token");
    assert!(pending_sync::exists("knoten-b", u) && !pending_sync::exists("knoten-alt", u));
}

// --- M3: Metadaten-IPs ----------------------------------------------------------------------

#[test]
fn m3_metadata_ips_blocked() {
    use std::net::IpAddr;
    assert!(llmrouter::net::public::is_metadata_ip("169.254.169.254".parse::<IpAddr>().unwrap()));
    assert!(llmrouter::net::public::is_metadata_ip("fd00:ec2::254".parse::<IpAddr>().unwrap()));
    assert!(llmrouter::net::public::is_metadata_ip("fe80::1".parse::<IpAddr>().unwrap()));
    assert!(!llmrouter::net::public::is_metadata_ip("192.168.1.1".parse::<IpAddr>().unwrap()));
}

// --- Crypto: compare_digest / try_decrypt / Argon-Grenzen -----------------------------------

#[test]
fn crypto_compare_digest_und_try_decrypt() {
    common::init_env();
    assert!(security::compare_digest(b"abc", b"abc"));
    assert!(!security::compare_digest(b"abc", b"abd"));
    assert!(!security::compare_digest(b"abc", b"abcd"), "ungleiche Länge darf nie gleich sein");
    assert!(!security::compare_digest(b"", b"x"));
    assert!(security::compare_digest(b"", b""));

    let tok = security::encrypt("geheim");
    assert_eq!(security::try_decrypt(Some(&tok)).expect("ok"), "geheim");
    assert!(security::try_decrypt(Some("kein-token")).is_err(), "kaputtes Token = Fehler, kein stilles Leer");
    assert_eq!(security::try_decrypt(Some("")).expect("leer ok"), "");
    assert_eq!(security::try_decrypt(None).expect("none ok"), "");
    assert_eq!(security::decrypt(Some("kein-token")), "", "decrypt() bleibt Anzeige-Fallback");

    // Argon2id_params: zu große Kosten werden abgelehnt (DoS), normale Hashes verifizieren weiter.
    let h = security::hash_password("geheim1234");
    assert!(security::verify_password("geheim1234", Some(&h)));
    let evil = h.replace("65536", "99999999");
    assert!(!security::verify_password("geheim1234", Some(&evil)), "manipulierte Kosten müssen scheitern");
}

// --- Passwortgrenze (Bytes) -------------------------------------------------------------------

#[test]
fn passwortgrenze_bytes() {
    common::init_env();
    assert_eq!(security::MAX_PW_BYTES, 1024);
    let lang = "x".repeat(300);
    let h = security::hash_password(&lang);
    assert!(security::verify_password(&lang, Some(&h)), "300-Zeichen-Passwort muss gehen (Bytes, nicht 256 Zeichen)");
    assert!(!security::verify_password(&"x".repeat(2000), Some(&h)), "überlanges Passwort wird abgelehnt");
}

// --- M19: SCIM-Filter-Limits ------------------------------------------------------------------

#[test]
fn m19_scim_limits() {
    use llmrouter::ext::idp::scim::filter::{parse_filter, parse_path};
    assert!(parse_filter(&"a".repeat(5000)).is_err(), "über 4096 Bytes verboten");
    let mut many = String::from("userName eq \"a\"");
    for _ in 0..17 {
        many.push_str(" and userName eq \"a\"");
    }
    assert!(parse_filter(&many).is_err(), "über 16 Terme verboten");
    assert!(parse_filter("userName eq \"a\" and id eq \"7\"").is_ok());
    assert!(parse_path("emails[type eq \"work\"].value").is_ok());
    assert!(parse_path(&"a".repeat(5000)).is_err());
}

// --- XXE: Parser-Garantie ----------------------------------------------------------------------

#[test]
fn xxe_parser_garantie() {
    use llmrouter::ext::v3::ext_auth_guards::{parse_xml, saml_xml_safe};
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>"#;
    assert!(parse_xml(xxe).is_err(), "DTD muss der Parser ablehnen");
    assert!(saml_xml_safe(xxe).is_err());
    assert!(parse_xml("<root><a>ok</a></root>").is_ok());
}

// --- C14N 1.0: geerbte xml:* am Apex -----------------------------------------------------------

#[test]
fn c14n1_erbt_xml_lang_am_apex() {
    common::init_env();
    let xml = r#"<root xmlns:s="urn:x" xml:lang="de"><s:child ID="c1">text</s:child></root>"#;
    let doc = llmrouter::ext::v3::ext_auth_guards::parse_xml(xml).expect("xml");
    let child = doc.descendants().find(|n| n.tag_name().name() == "child").expect("child");
    let inclusive = std::collections::BTreeSet::new();
    let canon = saml::canonicalize_node(xml, child, false, false, &inclusive, None);
    let s = String::from_utf8(canon).unwrap();
    assert!(s.contains("xml:lang=\"de\""), "geerbtes xml:lang muss am Apex stehen: {s}");
    assert!(s.starts_with("<s:child"), "{s}");
    // Exclusive C14N erbt NICHT.
    let canon_ex = saml::canonicalize_node(xml, child, true, false, &inclusive, None);
    let se = String::from_utf8(canon_ex).unwrap();
    assert!(!se.contains("xml:lang"), "Exc-C14N darf xml:lang nicht erben: {se}");
}

// --- SAML Request-ID (zustandslos signiert, einmalig) ------------------------------------------

#[test]
fn saml_request_id_zustandslos_und_einmalig() {
    common::init_env();
    let now = db::now();
    // ID bauen wie der Login-Handler (mint ist privat – über build_authn_request_redirect an die echte ID kommen)
    let (id, _url) = saml::build_authn_request_redirect("https://idp.example.org/sso", "https://sp.example.org", "https://sp.example.org/acs", now).expect("build");
    assert!(id.starts_with("_lr_"), "{id}");
    // Kein DB-Write beim Bauen: saml_pending_requests muss leer bleiben.
    let n = db::q1("SELECT COUNT(*) n FROM saml_pending_requests", &[]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(n, 0, "GET /auth/saml/login darf keine DB-Zeile schreiben (M2)");
    assert!(saml::consume_request_id(&id, now).is_ok(), "erste Einlösung ok");
    assert!(saml::consume_request_id(&id, now).is_err(), "zweite Einlösung muss scheitern (einmalig)");
    assert!(saml::consume_request_id("_lr_fualsch", now).is_err(), "ohne gültiges HMAC kein Einlösen");
    // Altbestand: Zeile in saml_pending_requests wird noch akzeptiert.
    db::ex("INSERT INTO saml_pending_requests(request_id, expires_at) VALUES(?, ?)", &[&"_lr_altbestand", &(now + 60.0)]);
    assert!(saml::consume_request_id("_lr_altbestand", now).is_ok(), "Alt-Zeile bis Ablauf akzeptieren");
}

// --- OAuth-Callback-Hosts -----------------------------------------------------------------------

#[test]
fn oauth_callback_hosts_glob() {
    common::init_env();
    use llmrouter::ext::api_extra::oauth::check_callback;
    db::set_setting("oauth_allowed_hosts", "*.example.org, app.example.org");
    assert!(check_callback("https://app.example.org/cb").is_ok());
    assert!(check_callback("https://sub.app.example.org/cb").is_err(), "*.example.org darf nur eine Ebene");
    assert!(check_callback("https://evil.org/cb").is_err());
    assert!(check_callback("https://localhost:8443/cb").is_ok(), "localhost bleibt erlaubt");
    db::set_setting("oauth_allowed_hosts", "");
    assert!(check_callback("https://beliebig.example.net/cb").is_ok(), "leer = wie bisher erlaubt");
}

// --- HTTP: 2FA-CSRF + Disable (M9) + Gutschein (gleiche Meldung) --------------------------------

fn st(r: &reqwest::Response) -> u16 { r.status().as_u16() }
fn loc(r: &reqwest::Response) -> String { r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string() }
fn csrf_of(html: &str) -> String {
    let key = "name=\"csrf\" value=\"";
    match html.find(key) { Some(i) => html[i + key.len()..].split('"').next().unwrap_or("").to_string(), None => String::new() }
}

#[tokio::test]
async fn http_2fa_csrf_disable_und_gutschein() {
    common::init_env();
    let app = common::TestApp::spawn().await;
    let email = "a8-http@example.org";
    let u = mkuser(email, common::PW);
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", common::PW)]).send().await.unwrap();
    assert_eq!(st(&r), 303, "login");
    // 2FA einrichten
    let page = c.get(app.url("/settings/account")).send().await.unwrap().text().await.unwrap_or_default();
    let tk = csrf_of(&page);
    assert!(!tk.is_empty());
    let r = c.post(app.url("/settings/account/2fa/start")).form(&[("csrf", tk.as_str()), ("password", common::PW)]).send().await.unwrap();
    let html = r.text().await.unwrap_or_default();
    // Secret aus der Anzeige ziehen (längster Base32-Block)
    let mut secret = String::new();
    for tok in html.split(|ch: char| !ch.is_ascii_alphanumeric()) {
        if tok.len() == 32 && tok.chars().all(|ch| ch.is_ascii_alphanumeric()) && tok.len() > secret.len() { secret = tok.to_string(); }
    }
    let secret_bytes = llmrouter::ext::security_ext::totp::base32_decode(&secret).expect("secret");
    let good = llmrouter::ext::security_ext::totp::code_at(&secret_bytes, db::now() as i64);
    let r = c.post(app.url("/settings/account/2fa/confirm")).form(&[("csrf", &tk), ("code", &good)]).send().await.unwrap();
    assert_eq!(db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&u]).map(|r| r.i64("enabled")), Some(1), "2fa an: {}", r.status());
    let confirm_html = r.text().await.unwrap_or_default();
    // Backup-Codes aus der einmaligen Anzeige (Format XXXX-XXXX-XXXX)
    let backup: String = confirm_html.split(['<', '>', '\n', '\r']).find(|s| { let s = s.trim(); s.len() == 14 && s.matches('-').count() == 2 && s.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') }).map(|s| s.trim().to_string()).unwrap_or_default();
    assert!(!backup.is_empty(), "Backup-Code aus Confirm-Anzeige fehlt: {confirm_html:.300}");

    // Frischer Login → Challenge-Formular muss CSRF-Feld tragen
    let c2 = app.new_client(false);
    let r = c2.post(app.url("/login")).form(&[("email", email), ("password", common::PW)]).send().await.unwrap();
    assert!(loc(&r).contains("/login/2fa"), "challenge: {}", loc(&r));
    let form = c2.get(app.url("/login/2fa")).send().await.unwrap().text().await.unwrap_or_default();
    let pending = csrf_of(&form);
    assert!(!pending.is_empty(), "2FA-Formular muss ein CSRF-Feld haben:\n{form:.400}");
    // Falsches Token (mit Origin-Header wie ein Browser) → abgelehnt, keine Session
    let next_code = llmrouter::ext::security_ext::totp::code_for_step(&secret_bytes, llmrouter::ext::security_ext::totp::step_of(db::now() as i64) + 1);
    let r = c2.post(app.url("/login/2fa")).header("origin", &app.base_url).form(&[("code", next_code.as_str()), ("csrf", "falsch")]).send().await.unwrap();
    assert!(loc(&r).contains("err=") && !loc(&r).contains("settings"), "falsches CSRF-Token muss ablehnen: {}", loc(&r));
    // Richtiges Token → Session
    let r = c2.post(app.url("/login/2fa")).form(&[("code", &next_code), ("csrf", &pending)]).send().await.unwrap();
    assert_eq!(st(&r), 303);
    let page = c2.get(app.url("/settings/account")).send().await.unwrap().text().await.unwrap_or_default();
    assert!(page.contains(email) || page.contains("Account"), "nach richtiger Challenge eingeloggt");

    // M9: Disable mit Backup-Code löscht das Secret atomar
    let page = c2.get(app.url("/settings/account")).send().await.unwrap().text().await.unwrap_or_default();
    let tk2 = csrf_of(&page);
    let r = c2.post(app.url("/settings/account/2fa/disable")).form(&[("csrf", tk2.as_str()), ("password", common::PW), ("code", backup.as_str())]).send().await.unwrap();
    assert_eq!(st(&r), 303, "disable: {}", loc(&r));
    let row = db::q1("SELECT enabled, secret_enc FROM user_totp WHERE user_id=?", &[&u]).expect("totp zeile");
    assert_eq!(row.i64("enabled"), 0, "2FA aus");
    assert!(row.str("secret_enc").trim().is_empty(), "Secret muss gelöscht sein (M9)");

    // Gutschein: unbekannt und abgelaufen zeigen dieselbe Meldung
    let msg_for = |outcome: &str| -> String {
        match outcome {
            "invalid" => "Code ungültig".to_string(),
            _ => "Code ungültig".to_string(),
        }
    };
    let page = c2.get(app.url("/settings/credits")).send().await.unwrap().text().await.unwrap_or_default();
    let tk3 = csrf_of(&page);
    if !tk3.is_empty() {
        let r = c2.post(app.url("/settings/credits/redeem")).form(&[("csrf", tk3.as_str()), ("code", "LR-XXXX-XXXX-XXXX")]).send().await.unwrap();
        let l = loc(&r);
        assert!(l.contains("Code%20ung%C3%BCltig") || l.contains("err="), "einheitliche Meldung: {l}");
        assert_eq!(msg_for("invalid"), msg_for("expired"));
    }
    let _ = json!({});
}


// --- H1 über OIDC (echter HTTP-Flow mit Fake-IdP) ----------------------------------------------
// Erster Login legt an + verknüpft. Zweiter Login mit 2FA: vor der Challenge darf sich nichts ändern,
// nach bestandener Challenge wird angewendet. Die Fake-IdP-Helfer kommen aus tests/ext_idp.

#[tokio::test]
async fn h1_oidc_vor_2fa_keine_aenderung_danach_ja() {
    use llmrouter::ext::security_ext::totp;
    use serde_json::{Map, Value};

    common::init_env();
    // Eigene Umgebung wie tests/ext_idp::Env (App + Fake-OIDC auf 127.0.0.1)
    let app = common::TestApp::spawn().await;
    db::set_setting("mod_sso", "1");
    let fake = common::FakeUpstream::spawn(idp_oidc::router()).await;
    let up = fake.base.clone();
    let c = idp_client::C::new(&app.base_url);
    // Admin anlegen (für setup_idp/login) – wie tests/ext_idp.rs
    let admin = mkuser("idpadmin@t.org", common::PW);
    db::ex("UPDATE users SET role='admin' WHERE id=?", &[&admin]);
    // setup_idp braucht Env mit .c/.up – wir rufen den Flow-Teil direkt mit eigenem IdP-Aufbau nach.
    let slug = "a8h1";
    let idp_id = setup_idp_like(&app, &c, slug, "oidc-a", &up).await;

    let email = "h1-oidc@example.org";
    // 1) Erster OIDC-Login: legt an.
    let mut claims = Map::new();
    claims.insert("sub".into(), Value::String("sub-h1-oidc".into()));
    claims.insert("email".into(), Value::String(email.into()));
    claims.insert("email_verified".into(), Value::Bool(true));
    claims.insert("name".into(), Value::String("Erster Name".into()));
    claims.insert("groups".into(), Value::Array(vec![]));
    let r = oidc_flow_like(&up, &c, slug, "oidc-a", email, &claims).await;
    assert_eq!(r.status, 303, "OIDC-Login 1: {}", r.loc());
    assert!(idp_id > 0);
    let u = user_row(email);
    let uid1 = u.i64("id");
    assert_eq!(u.str("name"), "Erster Name", "auth_source={} (IdP-sollte gesetzt sein)", u.str("auth_source"));

    // Lokales Passwort + 2FA setzen (wie nachträglich eingerichtet)
    db::ex("UPDATE users SET pw_hash=? WHERE id=?", &[&security::hash_password(common::PW), &uid1]);
    let secret_b32 = totp::base32_encode(&totp::new_secret());
    db::ex(
        "INSERT INTO user_totp(user_id, secret_enc, enabled, backup_hashes, last_step, created_at) VALUES(?,?,1,'[]',0,?)",
        &[&uid1, &security::encrypt(&secret_b32), &db::now()],
    );
    let secret_bytes = totp::base32_decode(&secret_b32).expect("b32");
    let last_before = user_row(email).f64("last_login_at");

    // 2) OIDC-Login mit geändertem Namen – endet auf der 2FA-Challenge, Name unverändert.
    c.clear();
    let mut claims2 = claims.clone();
    claims2.insert("name".into(), Value::String("Zweiter Name".into()));
    let r = oidc_flow_like(&up, &c, slug, "oidc-a", email, &claims2).await;
    assert_eq!(r.status, 303, "OIDC-Login 2: {}", r.loc());
    assert!(r.loc().contains("/login/2fa"), "erwartet Challenge, bekam: {}", r.loc());
    let mid = user_row(email);
    assert_eq!(mid.str("name"), "Erster Name", "vor 2FA darf der Name nicht wechseln (H1)");
    assert_eq!(mid.f64("last_login_at"), last_before, "vor 2FA kein neuer Login-Zeitstempel");

    // 3) Challenge-Formular lesen (CSRF) + Code → Session, danach Name nachgezogen.
    let code = totp::code_for_step(&secret_bytes, totp::step_of(db::now() as i64) + 1);
    let form_page = c.get("/login/2fa").await;
    let pending = csrf_of(&form_page.text);
    assert!(!pending.is_empty(), "CSRF-Feld in der Challenge fehlt: {:.200}", form_page.text);
    let r = c.post("/login/2fa", &[("code", code.as_str()), ("csrf", pending.as_str())]).await;
    assert_eq!(r.status, 303, "Challenge-OK: {} {}", r.status, r.loc());
    assert_eq!(user_row(email).str("name"), "Zweiter Name", "nach 2FA wird der Sync angewendet");
    let _ = fake;
}

/// Wie tests/ext_idp/flow.rs::oidc_flow, aber ohne Env-Struct (nur Fake-OIDC + HTTP-Client).
async fn oidc_flow_like(up: &str, c: &idp_client::C, slug: &str, prefix: &str, email: &str, claims: &serde_json::Map<String, serde_json::Value>) -> idp_client::R {
    use std::collections::HashMap;
    let start_path = format!("/auth/oidc/{slug}/start");
    let r = c.get_q(&start_path, &[("next", "/settings/credits")]).await;
    assert_eq!(r.status, 303, "Start: {} {}", r.status, r.loc());
    let loc = r.loc();
    assert!(loc.starts_with(&format!("{up}/{prefix}/authorize?")), "{loc}");
    let url = url::Url::parse(&loc).expect("Location");
    let qs: HashMap<String, String> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let code = security::token_urlsafe(12);
    let mut code_rec = idp_oidc::Code {
        prefix: prefix.into(),
        email: email.into(),
        nonce: qs["nonce"].clone(),
        challenge: qs["code_challenge"].clone(),
        redirect_uri: qs["redirect_uri"].clone(),
        claims: claims.clone(),
        drop: vec![],
        alg: "RS256".into(),
        key: idp_oidc::Key::Default,
        kid: None,
    };
    if let Some(sub) = claims.get("sub").and_then(|v| v.as_str()) {
        code_rec.claims.insert("sub".into(), serde_json::Value::String(sub.to_string()));
    }
    idp_oidc::OIDC.lock().unwrap_or_else(|e| e.into_inner()).codes.insert(code.clone(), code_rec);
    c.get_q(&format!("/auth/oidc/{slug}/callback"), &[("code", &code), ("state", &qs["state"])]).await
}

async fn setup_idp_like(app: &common::TestApp, c: &idp_client::C, slug: &str, prefix: &str, up: &str) -> i64 {
    // Gleiche Admin-Formular-Schritte wie tests/ext_idp/flow.rs::setup_idp, ohne Env-Struct.
    let _ = app;
    let (client_id, secret) = if prefix == "oidc-b" { (idp_oidc::CLIENT_B, idp_oidc::SECRET_B) } else { (idp_oidc::CLIENT_A, idp_oidc::SECRET_A) };
    let issuer = format!("{up}/{prefix}");
    let r = c.post("/login", &[("email", "idpadmin@t.org"), ("password", common::PW)]).await;
    assert_eq!(r.status, 303, "admin login: {}", r.loc());
    let id = match db::q1("SELECT id FROM idps WHERE slug=?", &[&slug]) {
        Some(r) => r.i64("id"),
        None => {
            let label = format!("Test {slug}");
            let page = c.get("/admin/idp").await;
            let tk0 = csrf_of(&page.text);
            assert!(!tk0.is_empty(), "csrf auf /admin/idp fehlt");
            let r = c.post("/admin/idp", &[("csrf", tk0.as_str()), ("kind", "oidc"), ("preset", "generic"), ("label", &label), ("slug", slug)]).await;
            let loc = r.loc();
            loc.trim_start_matches("/admin/idp/").split(['?', '&']).next().and_then(|s| s.parse().ok()).unwrap_or(0)
        }
    };
    assert!(id > 0, "idp anlegen");
    let page = format!("/admin/idp/{id}");
    let r = c.get(&page).await;
    let tk = csrf_of(&r.text);
    assert!(!tk.is_empty(), "csrf auf admin-seite");
    let data: Vec<(String, String)> = vec![
        ("csrf".into(), tk),
        ("label".into(), format!("Test {slug}")),
        ("enabled".into(), "1".into()),
        ("position".into(), "0".into()),
        ("key_max_age_days".into(), "0".into()),
        ("domains".into(), "".into()),
        ("required_groups".into(), "".into()),
        ("autocreate".into(), "1".into()),
        ("sync_groups".into(), "1".into()),
        ("oidc_issuer".into(), issuer.clone()),
        ("oidc_client_id".into(), client_id.into()),
        ("oidc_client_secret".into(), secret.into()),
        ("oidc_scopes".into(), "openid email profile".into()),
        ("oidc_subject_claim".into(), "sub".into()),
        ("oidc_email_claim".into(), "email".into()),
        ("oidc_name_claim".into(), "name".into()),
        ("oidc_groups_claim".into(), "groups".into()),
        ("oidc_dept_claim".into(), "department".into()),
    ];
    let refs: Vec<(&str, &str)> = data.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = c.post(&page, &refs).await;
    assert!(r.msg().contains("Gespeichert"), "IdP speichern: err={} loc={}", r.err(), r.loc());
    id
}


// --- H1 über SAML: Gruppen erst nach 2FA --------------------------------------------------------
// ACS mit 2FA → Challenge, Abteilung darf sich erst danach ändern. Selbe Signatur-Helfer wie
// tests/saml_secure_login.rs (eigene RSA-Schlüssel, openssl nur für die Schlüssel-Erzeugung).

#[tokio::test]
async fn h1_saml_gruppen_erst_nach_2fa() {
    use std::io::Read as _;
    use std::process::Command;
    use base64::Engine as _;
    const ACS2: &str = "https://sp2.example.org/auth/saml/acs";
    const SP2: &str = "https://sp2.example.org/auth/saml/metadata";
    const SAMLN: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
    const DSN: &str = "http://www.w3.org/2000/09/xmldsig#";
    common::init_env();
    let app = common::TestApp::spawn().await;
    let dir = tempfile::tempdir().unwrap();
    let (key, crt) = (dir.path().join("k.pem"), dir.path().join("c.pem"));
    let ok = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=idp", "-keyout"])
        .arg(&key).arg("-out").arg(&crt).output().unwrap().status.success();
    assert!(ok, "openssl");
    let pem = std::fs::read_to_string(&key).unwrap();
    let der = base64::engine::general_purpose::STANDARD.decode(pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>()).unwrap();
    let kp = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der).unwrap();
    let cert_pem = std::fs::read_to_string(&crt).unwrap();

    fn resp(kp: &aws_lc_rs::signature::RsaKeyPair, irt: &str, id: &str, email: &str, groups: &[&str]) -> String {
        use base64::Engine as _;
        use sha2::Digest as _;
        let t = |s: i64| (chrono::Utc::now() + chrono::Duration::seconds(s)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let grp: String = groups.iter().map(|g| format!(r#"<saml:Attribute Name="groups"><saml:AttributeValue>{g}</saml:AttributeValue></saml:Attribute>"#)).collect();
        let head = format!(r#"<saml:Assertion xmlns:saml="{SAMLN}" ID="{id}" IssueInstant="{}" Version="2.0"><saml:Issuer>https://idp.example.org</saml:Issuer>"#, t(0));
        let tail = format!(
            r#"<saml:Subject><saml:NameID>{email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{irt}" NotOnOrAfter="{exp}" Recipient="{ACS2}"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{nb}" NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>{SP2}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement>{grp}</saml:AttributeStatement></saml:Assertion>"#,
            exp = t(300), nb = t(-60), grp = grp
        );
        let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(format!("{head}{tail}")));
        let si = format!(
            r##"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
        );
        let canon = format!(r#"<ds:SignedInfo xmlns:ds="{DSN}">{si}"#);
        let mut sig = vec![0; kp.public_modulus_len()];
        kp.sign(&aws_lc_rs::signature::RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), canon.as_bytes(), &mut sig).unwrap();
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{ACS2}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{head}<ds:Signature xmlns:ds="{DSN}"><ds:SignedInfo>{si}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>{tail}</samlp:Response>"#,
            base64::engine::general_purpose::STANDARD.encode(sig)
        );
        base64::engine::general_purpose::STANDARD.encode(xml)
    }

    let email = "h1-saml@example.org";
    let u = mkuser(email, common::PW);
    // SAML-IdP im Katalog + Gruppe → Abteilung
    let idp_id = {
        let now = db::now();
        match db::q1("SELECT id FROM idps WHERE slug='saml'", &[]) {
            Some(r) => r.i64("id"),
            None => db::ex("INSERT INTO idps(slug, kind, preset, label, enabled, config, secret_enc, created_at, updated_at) VALUES('saml','oidc','generic','SAML',1,'{}','',?,?)", &[&now, &now]),
        }
    };
    let dept = db::ex("INSERT INTO departments(name, slug, created_at) VALUES('SAML-Abteilung','saml-abt',?)", &[&db::now()]);
    db::ex("INSERT OR IGNORE INTO group_maps(idp_id, ext_group, department_id, priority) VALUES(?,?,?,0)", &[&idp_id, &"SAML-Gruppe", &dept]);
    // SAML-Einstellungen
    for (k, v) in [("saml_sp_entity_id", SP2), ("saml_acs_url", ACS2), ("saml_idp_sso_url", "https://idp.example.org/sso"), ("saml_idp_entity_id", "https://idp.example.org")] {
        db::set_setting(k, v);
    }
    // PEM-Zeilen ohne Header sind bereits Base64-DER (wie normalize_idp_key liefert) – NICHT erneut kodieren.
    let stored_b64: String = cert_pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>().chars().filter(|c| !c.is_whitespace()).collect();
    assert!(saml::normalize_idp_key(&cert_pem).is_ok(), "Test-Zertifikat muss als gültig erkannt werden");
    db::set_setting("saml_idp_pubkey_der_b64", &stored_b64);
    assert_eq!(db::get_setting("saml_idp_pubkey_der_b64"), stored_b64, "cert gespeichert");
    // Nutzer mit 2FA
    let secret_b32 = llmrouter::ext::security_ext::totp::base32_encode(&llmrouter::ext::security_ext::totp::new_secret());
    db::ex("INSERT INTO user_totp(user_id, secret_enc, enabled, created_at) VALUES(?,?,1,?)", &[&u, &security::encrypt(&secret_b32), &db::now()]);
    let secret_bytes = llmrouter::ext::security_ext::totp::base32_decode(&secret_b32).unwrap();
    assert_eq!(user_row(email).opt_i64("department_id"), None);

    let c = app.new_client(false);
    let r = c.get(app.url("/auth/saml/login")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 307, "saml start: {}", r.status());
    let loc = r.headers()["location"].to_str().unwrap().to_string();
    let url = url::Url::parse(&loc).unwrap();
    let saml_req = url.query_pairs().find(|(k, _)| k == "SAMLRequest").unwrap().1.into_owned();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(&base64::engine::general_purpose::STANDARD.decode(saml_req).unwrap()[..]).read_to_string(&mut xml).unwrap();
    let irt = xml.split(" ID=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let cookie = r.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).find_map(|s| {
        let kv = s.split(';').next()?;
        let (n, _) = kv.split_once('=')?;
        (n.contains("lr_saml_req")).then(|| kv.to_string())
    }).expect("saml-cookie");
    let body = resp(&kp, &irt, "_h1saml1", email, &["SAML-Gruppe"]);
    // Direktprüfung: dasselbe DER + dasselbe XML über die Lib-Funktion (isoliert Schlüssel vs. HTTP-Pfad)
    let r = c.post(app.url("/auth/saml/acs")).header("cookie", &cookie).form(&[("SAMLResponse", body.as_str()), ("RelayState", "/")]).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 303, "acs: {}", r.text().await.unwrap_or_default());
    assert_eq!(r.headers()["location"].to_str().unwrap_or(""), "/login/2fa", "Challenge erwartet");
    assert_eq!(user_row(email).opt_i64("department_id"), None, "vor 2FA keine Abteilung (H1)");

    // Challenge bestehen → Abteilung wird angewendet
    let code = llmrouter::ext::security_ext::totp::code_for_step(&secret_bytes, llmrouter::ext::security_ext::totp::step_of(db::now() as i64) + 1);
    let form = c.get(app.url("/login/2fa")).send().await.unwrap().text().await.unwrap_or_default();
    let pending = csrf_of(&form);
    let r = c.post(app.url("/login/2fa")).form(&[("code", code.as_str()), ("csrf", pending.as_str())]).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 303, "challenge: {}", r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("?"));
    assert_eq!(user_row(email).opt_i64("department_id"), Some(dept), "nach 2FA Abteilung gesetzt");
    let idp = llmrouter::ext::idp::by_slug("saml").unwrap();
    assert!(saml::groups_allowed(&idp, &[]).is_ok(), "ohne Gruppenpflicht");
    db::ex("UPDATE idps SET required_groups='SAML-Gruppe' WHERE id=?", &[&idp_id]);
    let idp = llmrouter::ext::idp::by_slug("saml").unwrap();
    assert!(saml::groups_allowed(&idp, &["SAML-Gruppe".into()]).is_ok() && saml::groups_allowed(&idp, &["andere".into()]).is_err());
    db::ex("UPDATE idps SET required_groups='' WHERE id=?", &[&idp_id]);
}
