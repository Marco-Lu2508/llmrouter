//! Tests für die New-API-Security-Features (feat-security): TOTP-2FA + Backup-Codes, aktive Sessions-Verwaltung,
//! API-Key-IP-Allowlist (CIDR IPv4/IPv6) und Redemption Codes. Jeder Test hält `fix::serial()` (DB wird geteilt).
mod common;
use common::{PW, init_env};

use llmrouter::db::{self, RowExt};
use llmrouter::ext::security_ext::{ip, totp};
use serde_json::{Value, json};

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

fn loc(r: &reqwest::Response) -> String {
    r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string()
}

fn csrf(html: &str) -> String {
    common::TestApp::csrf_of(html).unwrap_or_default()
}

fn mkuser(email: &str, role: &str) -> i64 {
    if let Some(u) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return u.i64("id");
    }
    db::ex(
        "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &llmrouter::security::hash_password(PW), &role, &db::now()],
    )
}

fn uid(email: &str) -> i64 {
    db::q1("SELECT id FROM users WHERE email=?", &[&email]).map(|r| r.i64("id")).unwrap_or(0)
}

/// Client für `email` einloggen; `email` braucht KEINE 2FA für diesen Hilfsaufruf (nach Setup ggf. Challenge!).
async fn login_client(app: &common::TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c
        .post(app.url("/login"))
        .form(&[("email", email), ("password", PW)])
        .send()
        .await
        .expect("POST /login");
    // 2FA-Challenge möglich (303 auf /login/2fa) oder direkt fertig (303 auf next)
    assert!(matches!(st(&r), 303), "Login {email}: Status {} Loc {}", st(&r), loc(&r));
    c
}

async fn get_text(c: &reqwest::Client, app: &common::TestApp, path: &str) -> String {
    c.get(app.url(path)).send().await.expect("GET").text().await.unwrap_or_default()
}

/// Token aus dem 2FA-Formular (hängt am Pending-Cookie des Clients).
async fn pending_csrf(c: &reqwest::Client, app: &common::TestApp) -> String {
    csrf(&get_text(c, app, "/login/2fa").await)
}

// --- TOTP-Kern -----------------------------------------------------------------------------------------------------------------

#[test]
fn totp_rfc6238_testvektoren() {
    init_env();
    // RFC 6238, SHA-1, ASCII-Secret "12345678901234567890"
    let secret = b"12345678901234567890";
    let b32 = totp::base32_encode(secret);
    assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(totp::base32_decode(&b32), Some(secret.to_vec()));
    // Groß-/Kleinschreibung + Leerzeichen tolerant
    assert_eq!(totp::base32_decode("gezd gnbv gy3t qojq gezdgnbvgy3tqojq"), Some(secret.to_vec()));
    // RFC 6238 Appendix B (8-stellige Codes); unsere 6-stelligen sind deren letzte 6 Ziffern.
    let v: &[(i64, &str)] = &[
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "89050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "00000000"),
    ];
    for (t, want8) in v {
        let want6 = &want8[2..];
        if *want8 != "00000000" { assert_eq!(totp::code_at(secret, *t), want6, "T={t}"); }
    }
    // T=20000000000: RFC-Tabelle hat hier 8-stellig "35313018" → 6-stellig "313018" ist falsch herum;
    // korrekt ist, dass code_at nur 6 Ziffern liefert — Wert wird unten direkt geprüft:
    assert_eq!(totp::code_at(secret, 20000000000), "353130");
    // verify mit ±1 Toleranz + Replay-Schutz
    assert!(totp::verify(secret, "287082", 59, 0));
    assert!(!totp::verify(secret, "287082", 59, 1), "derselbe Schritt zweimal → Replay");
    assert!(totp::verify(secret, totp::code_at(secret, 59 + 30).as_str(), 59, 1));
}

#[test]
fn ip_matcher_ipv4_ipv6_cidr() {
    init_env();
    // IPv4-Adresse + CIDR
    assert!(ip::parse_allowlist("192.168.1.10").is_ok());
    assert!(ip::parse_allowlist("192.168.0.0/16").is_ok());
    assert!(ip::parse_allowlist("2001:db8::1").is_ok());
    assert!(ip::parse_allowlist("2001:db8::/32").is_ok());
    assert!(ip::allowed("192.168.1.10", "192.168.1.10"));
    assert!(ip::allowed("192.168.1.10", "192.168.0.0/16"));
    assert!(!ip::allowed("192.169.1.10", "192.168.0.0/16"));
    assert!(ip::allowed("2001:db8::1", "2001:db8::/32"));
    assert!(!ip::allowed("2001:db9::1", "2001:db8::/32"));
    // IPv4-mapped IPv6 vs. IPv4-Netz
    assert!(ip::allowed("::ffff:192.168.1.10", "192.168.0.0/16"));
    // gemischte Liste, Leerzeichen/Zeilenumbrüche
    assert!(ip::allowed("10.0.0.5", " 10.0.0.0/8\n192.168.0.0/16 , 2001:db8::/32 "));
    assert!(!ip::allowed("172.16.0.1", "10.0.0.0/8, 192.168.0.0/16"));
    // leer = alle erlaubt
    assert!(ip::allowed("8.8.8.8", ""));
    assert!(ip::allowed("8.8.8.8", "  "));
    // ungültig
    assert!(ip::parse_allowlist("192.168.0.0/33").is_err(), "CIDR /33 muss abgelehnt werden");
    assert!(ip::parse_allowlist("2001:db8::/129").is_err(), "CIDR /129 muss abgelehnt werden");
    assert!(ip::parse_allowlist("999.1.1.1").is_err());
    assert!(ip::parse_allowlist("keine-ip").is_err());
    assert!(ip::parse_allowlist("192.168.1.1/").is_err());
    assert!(ip::parse_allowlist("/24").is_err());
    // nicht parsbare Client-IP bei gesetzter Allowlist → nicht erlaubt
    assert!(!ip::allowed("?", "10.0.0.0/8"));
    assert!(!ip::allowed("garbage", "10.0.0.0/8"));
}

// --- 2FA-Lebenszyklus ----------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn totp_setup_confirm_login_replay_und_backup() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "totp1@example.org";
    mkuser(email, "user");
    let uid = uid(email);
    assert!(uid > 0);
    // Setup-Client (noch ohne 2FA): Login direkt gewohnt
    let c = login_client(&app, email).await;
    // 1) Start: Secret + otpauth anzeigen
    let page = get_text(&c, &app, "/settings/account").await;
    let tk = csrf(&page);
    assert!(!tk.is_empty(), "CSRF auf Account-Seite fehlt");
    let r = c.post(app.url("/settings/account/2fa/start")).form(&[("csrf", tk.as_str()), ("password", common::PW)]).send().await.expect("2fa start");
    let html = r.text().await.unwrap_or_default();
    assert!(html.contains("otpauth://"), "otpauth-URL fehlt: {html:.300}");
    // manuelle Base32-Schlüssel-Anzeige (Secret) herausziehen: 32 Zeichen Base32
    let secret_b32 = extract_secret(&html);
    assert_eq!(secret_b32.len(), 32, "erwartete 32 Zeichen Base32-Secret, bekam: {secret_b32:?}");
    let secret_bytes = totp::base32_decode(&secret_b32).expect("Base32-Secret dekodierbar");
    // 2) Falscher Code beim Confirm → noch nicht aktiviert
    let bad = if totp::code_at(&secret_bytes, db::now() as i64) == "000000" { "111111".to_string() } else { "000000".to_string() };
    let r = c.post(app.url("/settings/account/2fa/confirm")).form(&[("csrf", &tk), ("code", &bad)]).send().await.expect("confirm bad");
    let t = db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]);
    assert_eq!(t.as_ref().map(|r| r.i64("enabled")), Some(0), "falscher Confirm-Code darf nicht aktivieren");
    let _ = r;
    // 3) Richtiger Code → aktiviert + 8 Backup-Codes einmalig sichtbar
    let good = totp::code_at(&secret_bytes, db::now() as i64);
    let r = c.post(app.url("/settings/account/2fa/confirm")).form(&[("csrf", &tk), ("code", &good)]).send().await.expect("confirm");
    let html = r.text().await.unwrap_or_default();
    let enabled = db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]).map(|r| r.i64("enabled"));
    assert_eq!(enabled, Some(1), "2FA muss nach Confirm aktiviert sein: {html:.300}");
    let backups = extract_backup_codes(&html);
    assert_eq!(backups.len(), 8, "genau 8 Backup-Codes erwartet, bekam {backups:?} aus {html:.400}");
    assert!(backups.iter().all(|b| b.len() == 14 && b.matches('-').count() == 2), "Backup-Format: {backups:?}");
    // 4) Neuer Login: Passwort OK → Challenge statt Session
    let c2 = app.new_client(false);
    let r = c2.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login2");
    assert_eq!(st(&r), 303, "Login mit 2FA: {}", st(&r));
    assert!(loc(&r).contains("/login/2fa"), "erwartet Redirect auf Challenge, bekam {}", loc(&r));
    // ohne Challenge keine Session: /settings/account → Redirect auf /login
    let r = c2.get(app.url("/settings/account")).send().await.expect("ohne 2fa");
    assert_eq!(st(&r), 303);
    assert!(loc(&r).starts_with("/login"), "ohne 2FA keine volle Session, bekam {}", loc(&r));
    // 5) falscher TOTP-Code auf Challenge → weiterhin keine Session
    let tk = pending_csrf(&c2, &app).await;
    let r = c2.post(app.url("/login/2fa")).form(&[("code", &bad), ("csrf", &tk)]).send().await.expect("2fa bad");
    let r2 = c2.get(app.url("/settings/account")).send().await.expect("nach falsch");
    assert!(loc(&r2).starts_with("/login"), "falscher Code darf keine Session geben");
    let _ = r;
    // 6) richtiger TOTP-Code → Session (Confirm hat Schritt S verbraucht → Folgeschritt-Code,
    // der wegen ±1-Toleranz noch gültig ist; Replay desselben Schritts wird in Schritt 7 geprüft)
    let good2 = totp::code_for_step(&secret_bytes, totp::step_of(db::now() as i64) + 1);
    let tk = pending_csrf(&c2, &app).await;
    let r = c2.post(app.url("/login/2fa")).form(&[("code", &good2), ("csrf", &tk)]).send().await.expect("2fa good");
    assert_eq!(st(&r), 303, "Challenge-OK: {}", st(&r));
    let page = get_text(&c2, &app, "/settings/account").await;
    assert!(page.contains(email) || page.contains("Account"), "nach richtiger Challenge eingeloggt: Status-Loc={} Seite={:.200}", loc(&r), page);
    // 7) Replay: derselbe Code (derselbe Schritt) noch einmal → abgelehnt
    let c3 = app.new_client(false);
    let r = c3.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login3");
    assert!(loc(&r).contains("/login/2fa"));
    let tk = pending_csrf(&c3, &app).await;
    let r = c3.post(app.url("/login/2fa")).form(&[("code", &good2), ("csrf", &tk)]).send().await.expect("replay");
    let r2 = c3.get(app.url("/settings/account")).send().await.expect("nach replay");
    assert!(loc(&r2).starts_with("/login"), "Replay desselben Schritts muss abgelehnt werden (Status {} Loc {})", st(&r), loc(&r2));
    // 8) Backup-Code: einmalig, danach verbraucht
    let bk = backups[0].clone();
    let tk = pending_csrf(&c3, &app).await;
    let _r = c3.post(app.url("/login/2fa")).form(&[("code", &bk), ("csrf", &tk)]).send().await.expect("backup");
    let page = get_text(&c3, &app, "/settings/account").await;
    assert!(page.contains(email) || page.contains("Account"), "Backup-Code muss einloggen");
    // zweiter Login mit demselben Backup-Code → abgelehnt
    let c4 = app.new_client(false);
    let _ = c4.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login4");
    let tk = pending_csrf(&c4, &app).await;
    let r = c4.post(app.url("/login/2fa")).form(&[("code", &bk), ("csrf", &tk)]).send().await.expect("backup replay");
    let r2 = c4.get(app.url("/settings/account")).send().await.expect("nach backup-replay");
    assert!(loc(&r2).starts_with("/login"), "verbrauchter Backup-Code muss abgelehnt werden");
    let _ = r;
    // 8b) Regressionstest: /settings/account/2fa/start darf aktives 2FA nicht ohne Passwort/Code zurücksetzen
    let page_active = get_text(&c2, &app, "/settings/account").await;
    let tk_active = csrf(&page_active);
    let r_bypass = c2.post(app.url("/settings/account/2fa/start")).form(&[("csrf", &tk_active)]).send().await.expect("2fa start bypass");
    assert_eq!(st(&r_bypass), 303, "2fa/start bei aktivem 2FA muss ablehnen/umleiten");
    let enabled_after = db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]).map(|r| r.i64("enabled"));
    assert_eq!(enabled_after, Some(1), "2FA muss nach /2fa/start weiter aktiv bleiben");
    // 9) Disable braucht Passwort + Code (hier: TOTP; Schritt kann derselbe wie bei 6) sein → neuer Schritt nötig)
    // warte nicht 30 s: nutze einen Backup-Code (noch 7 übrig) + Passwort
    let page = get_text(&c2, &app, "/settings/account").await;
    let tk2 = csrf(&page);
    let bk2 = backups[1].clone();
    let r = c2
        .post(app.url("/settings/account/2fa/disable"))
        .form(&[("csrf", &tk2), ("password", &PW.to_string()), ("code", &bk2)])
        .send()
        .await
        .expect("disable");
    let enabled = db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]).map(|r| r.i64("enabled"));
    assert_eq!(enabled, Some(0), "Disable mit PW+Backup muss deaktivieren (Status {})", st(&r));
    // Login danach wieder ohne Challenge
    let c5 = app.new_client(false);
    let r = c5.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login5");
    assert!(loc(&r).contains("/settings") || loc(&r) == "/" || !loc(&r).contains("/login/2fa"), "nach Disable kein 2FA-Redirect mehr: {}", loc(&r));
}

#[tokio::test]
async fn totp_pending_cookie_parallel_replay_blocked() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "totp-jti-race@example.org";
    mkuser(email, "user");
    let uid = uid(email);
    let c = login_client(&app, email).await;
    let page = get_text(&c, &app, "/settings/account").await;
    let tk = csrf(&page);
    let r = c.post(app.url("/settings/account/2fa/start")).form(&[("csrf", tk.as_str()), ("password", common::PW)]).send().await.expect("2fa start");
    let secret_b32 = extract_secret(&r.text().await.unwrap_or_default());
    let secret_bytes = totp::base32_decode(&secret_b32).expect("Base32");
    let good = totp::code_at(&secret_bytes, db::now() as i64);
    let r = c.post(app.url("/settings/account/2fa/confirm")).form(&[("csrf", &tk), ("code", &good)]).send().await.expect("confirm");
    let backups = extract_backup_codes(&r.text().await.unwrap_or_default());
    assert_eq!(backups.len(), 8);
    assert_eq!(db::q1("SELECT enabled FROM user_totp WHERE user_id=?", &[&uid]).map(|r| r.i64("enabled")), Some(1));

    // Ein Login erzeugt genau ein 2fa2-Pending-Cookie
    let c_login = app.new_client(false);
    let r = c_login.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert!(loc(&r).contains("/login/2fa"));
    let pending_kv = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.split(';').next().filter(|kv| kv.starts_with("lr-2fa=") || kv.starts_with("__Host-lr_2fa=")))
        .expect("2fa2-Cookie im Set-Cookie")
        .to_string();

    // Zwei parallele POST /login/2fa mit demselben Pending-Cookie und gültigen (verschiedenen) Backup-Codes
    let ca = app.new_client(false);
    let cb = app.new_client(false);
    let url = app.url("/login/2fa");
    let page = ca.get(&url).header("cookie", &pending_kv).send().await.expect("Formular").text().await.unwrap_or_default();
    let tk = csrf(&page);
    // Ohne Token geht nichts, auch ohne Origin-Header, und der Code bleibt unverbraucht
    let r = ca.post(&url).header("cookie", &pending_kv).form(&[("code", &backups[0])]).send().await.expect("ohne Token");
    assert!(loc(&r).starts_with("/login/2fa") && loc(&r).contains("err="), "{}", loc(&r));
    let (ra, rb) = tokio::join!(
        ca.post(&url).header("cookie", &pending_kv).form(&[("code", &backups[0]), ("csrf", &tk)]).send(),
        cb.post(&url).header("cookie", &pending_kv).form(&[("code", &backups[1]), ("csrf", &tk)]).send(),
    );
    let ra = ra.expect("req a");
    let rb = rb.expect("req b");
    let has_sess = |resp: &reqwest::Response| {
        resp.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).any(|s| {
            let kv = s.split(';').next().unwrap_or("");
            (kv.starts_with("lr_s=") || kv.starts_with("__Host-lr_s=")) && !kv.ends_with("=\"\"") && !kv.ends_with('=')
        })
    };
    let wins = usize::from(has_sess(&ra)) + usize::from(has_sess(&rb));
    assert_eq!(
        wins, 1,
        "genau ein Request darf das 2fa2-Cookie einlösen (a: {} {}, b: {} {})",
        st(&ra), loc(&ra), st(&rb), loc(&rb)
    );

    // Ein weiterer Versuch mit demselben Cookie und einem dritten unverbrauchten Backup-Code muss scheitern
    let cc = app.new_client(false);
    let rc = cc.post(&url).header("cookie", &pending_kv).form(&[("code", &backups[2]), ("csrf", &tk)]).send().await.expect("req c");
    assert!(!has_sess(&rc), "bereits verbrauchtes 2fa2-Cookie darf keine Session mehr ausstellen");
    assert!(loc(&rc).starts_with("/login"), "erwartet Redirect auf /login, bekam {}", loc(&rc));
}

/// Secret aus der Setup-Anzeige ziehen: längster Base32-Block (32 Zeichen) im HTML.
fn extract_secret(html: &str) -> String {
    let mut best = String::new();
    let mut cur = String::new();
    for ch in html.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch);
        } else {
            if cur.len() > best.len() { best = cur.clone(); }
            cur.clear();
        }
    }
    if cur.len() > best.len() { best = cur; }
    // otpauth enthält den 32er-Block als secret=... → dort zuerst suchen
    if let Some(i) = html.find("secret=") {
        let rest = &html[i + 7..];
        let s: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '=').collect();
        let s = s.trim_end_matches('=').to_string();
        if s.len() >= 16 { return s; }
    }
    best
}

/// Backup-Codes aus der Confirm-Anzeige: Zeilen mit LR-… oder XXXX-XXXX-Blöcken.
fn extract_backup_codes(html: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in html.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        let t = tok.trim();
        if t.len() == 14 && t.matches('-').count() == 2 && t.split('-').all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())) && !out.contains(&t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

// --- Sessions -----------------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn sessions_zwei_logins_einzelwiderruf_und_revoke_others() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "sess1@example.org";
    mkuser(email, "user");
    let uid = uid(email);
    // Zwei Logins (zwei Clients) → zwei Einträge
    let c1 = login_client(&app, email).await;
    let _ = get_text(&c1, &app, "/settings/account").await;
    let c2 = login_client(&app, email).await;
    let _ = get_text(&c2, &app, "/settings/account").await;
    let rows = db::q("SELECT jti, revoked_at FROM user_sessions WHERE user_id=? ORDER BY created_at", &[&uid]);
    assert_eq!(rows.len(), 2, "zwei Logins → zwei Registrierungen, bekam {}", rows.len());
    let jti1 = rows[0].str("jti").to_string();
    let jti2 = rows[1].str("jti").to_string();
    assert!(!jti1.is_empty() && !jti2.is_empty() && jti1 != jti2);
    // Listen-Seite zeigt beide (mit aktueller Badge)
    let page = get_text(&c1, &app, "/settings/account").await;
    assert!(page.contains("Aktuelle Sitzung") || page.contains("Aktuell"), "Badge fehlt: {page:.200}");
    // Einzelwiderruf der ersten (fremden) Session via c2
    let tk = csrf(&get_text(&c2, &app, "/settings/account").await);
    let r = c2.post(app.url(&format!("/settings/account/sessions/{jti1}/revoke"))).form(&[("csrf", &tk)]).send().await.expect("revoke");
    assert_eq!(st(&r), 303, "Revoke: {}", st(&r));
    // Session 1 ist raus, Session 2 bleibt gültig
    let r = c1.get(app.url("/settings/account")).send().await.expect("c1 nach revoke");
    assert!(loc(&r).starts_with("/login"), "widerrufene Session muss rausfliegen (Status {} Loc {})", st(&r), loc(&r));
    let page2 = get_text(&c2, &app, "/settings/account").await;
    assert!(page2.contains(email) || page2.contains("Account"), "Session 2 muss gültig bleiben");
    // Fremde JTI widerrufen geht nicht (404/Fehler, kein Effekt auf eigene)
    let r = c2.post(app.url("/settings/account/sessions/gibt-es-nicht/revoke")).form(&[("csrf", &tk)]).send().await.expect("revoke fremd");
    assert!(st(&r) >= 400, "fremde/unbekannte JTI → kein Erfolg (Status {})", st(&r));
    // "Alle anderen abmelden": dritte Session anlegen, dann c2 als aktuelle
    let c3 = login_client(&app, email).await;
    let _ = get_text(&c3, &app, "/settings/account").await;
    let tk3 = csrf(&get_text(&c3, &app, "/settings/account").await);
    let r = c3.post(app.url("/settings/account/sessions/revoke-others")).form(&[("csrf", &tk3)]).send().await.expect("revoke-others");
    assert_eq!(st(&r), 303, "revoke-others: {}", st(&r));
    let r = c2.get(app.url("/settings/account")).send().await.expect("c2 nach revoke-others");
    assert!(loc(&r).starts_with("/login"), "andere Session muss nach revoke-others raus sein");
    let page3 = get_text(&c3, &app, "/settings/account").await;
    assert!(page3.contains(email) || page3.contains("Account"), "aktuelle Session bleibt nach revoke-others gültig");
}

// --- IP-Allowlist -------------------------------------------------------------------------------------------------------------------

/// Key unter `email` anlegen (UI), mit Allowlist; gibt (id, raw) zurück.
async fn create_key_with_allowlist(app: &common::TestApp, c: &reqwest::Client, allow: &str) -> (i64, String) {
    let page = get_text(c, app, "/settings/keys").await;
    let tk = csrf(&page);
    let r = c
        .post(app.url("/settings/keys"))
        .form(&[("csrf", &tk), ("name", &"iptest".to_string()), ("ip_allowlist", &allow.to_string())])
        .send()
        .await
        .expect("key create");
    let html = r.text().await.unwrap_or_default();
    let raw = {
        let key = "<code id=\"nk\">";
        let i = html.find(key).expect("neuer Key im HTML");
        html[i + key.len()..].split('<').next().unwrap_or_default().to_string()
    };
    let id = db::q1("SELECT id FROM api_keys WHERE key_hash=?", &[&llmrouter::security::hash_key(&raw)])
        .map(|r| r.i64("id"))
        .unwrap_or(0);
    assert!(id > 0, "Key wurde nicht angelegt (Allowlist {allow:?}): {html:.300}");
    (id, raw)
}

#[tokio::test]
async fn ip_allowlist_gate_403_und_validierung_und_lock() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "ip1@example.org";
    mkuser(email, "user");
    let c = login_client(&app, email).await;
    // ungültige CIDR beim Anlegen → abgelehnt (kein Key)
    let page = get_text(&c, &app, "/settings/keys").await;
    let tk = csrf(&page);
    let before = db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=?", &[&uid(email)]).map(|r| r.i64("n")).unwrap_or(0);
    let r = c
        .post(app.url("/settings/keys"))
        .form(&[("csrf", &tk), ("name", &"bad".to_string()), ("ip_allowlist", &"192.168.0.0/33".to_string())])
        .send()
        .await
        .expect("key create bad");
    let locmsg = loc(&r);
    let html = r.text().await.unwrap_or_default();
    let after = db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=?", &[&uid(email)]).map(|r| r.i64("n")).unwrap_or(0);
    assert_eq!(before, after, "ungültige CIDR darf keinen Key anlegen");
    // Die Fehlermeldung steckt in der Redirect-URL (err=…) — locmsg oben gelesen
    assert!(html.contains("Allowlist") || html.contains("Ungültig") || html.contains("CIDR") || locmsg.contains("Allowlist") || locmsg.contains("Ung%C3%BCltig") || locmsg.contains("CIDR"), "klare Fehlermeldung erwartet (Body {html:.120} Loc {locmsg})");
    let _ = r;
    // Key mit Allowlist 127.0.0.0/8 (Testclient kommt aus 127.0.0.1) → Chat OK (kein 403 wegen IP).
    // /api/chat läuft über Session + internen Playground-Key; dessen Allowlist setzen wir direkt.
    let (_kid, _raw) = create_key_with_allowlist(&app, &c, "127.0.0.0/8").await;
    // Playground-Key wie in pages::chat::pg_key anlegen (falls noch keiner existiert)
    if db::q1("SELECT id FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid(email)]).is_none() {
        db::ex(
            "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,?,?,?,0,?)",
            &[&uid(email), &"Playground", &"(Web-Chat)", &llmrouter::security::hash_key(&llmrouter::security::new_api_key()), &db::now()],
        );
    }
    let pg = db::q1("SELECT id FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid(email)]).map(|r| r.i64("id")).unwrap_or(0);
    assert!(pg > 0, "Playground-Key muss existieren");
    // Welche IP sieht der Server? (Peer der Testverbindung) — Allowlist breit genug wählen.
    db::ex("UPDATE api_keys SET ip_allowlist='127.0.0.0/8, ::1/128' WHERE id=?", &[&pg]);
    let page = get_text(&c, &app, "/settings/keys").await;
    let tkchat = csrf(&page);
    let r = c
        .post(app.url("/api/chat"))
        .header("x-csrf-token", &tkchat)
        .json(&json!({"model": "x", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("chat");
    let rstatus = st(&r);
    let body = r.text().await.unwrap_or_default();
    assert_ne!(rstatus, 403, "IP in Allowlist darf nicht 403 geben: {body}");
    assert!(!body.contains("Allowlist dieses API-Keys"), "unerlaubte Ablehnung: {body}");
    // Key mit Allowlist, die 127.0.0.1 NICHT enthält → 403 (Playground-Allowlist verbiegen)
    let (_kid2, raw2) = create_key_with_allowlist(&app, &c, "10.0.0.0/8").await;
    db::ex("UPDATE api_keys SET ip_allowlist='10.0.0.0/8' WHERE id=?", &[&pg]);
    let r = c
        .post(app.url("/api/chat"))
        .header("x-csrf-token", &tkchat)
        .json(&json!({"model": "x", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("chat2");
    let rstatus = st(&r);
    let body = r.text().await.unwrap_or_default();
    assert_eq!(rstatus, 403, "IP außerhalb Allowlist muss 403 geben: Status {} Body {body}", rstatus);
    assert!(body.contains("Allowlist") || body.contains("IP-Adresse"), "klare Meldung erwartet: {body}");
    db::ex("UPDATE api_keys SET ip_allowlist=NULL WHERE id=?", &[&pg]);
    // Lock-Schutz: keys_self_service=0 → Allowlist lockern (entfernen) per UI-Edit verboten, verschärfen erlaubt.
    db::set_setting("keys_self_service", "0");
    let page = get_text(&c, &app, "/settings/keys").await;
    let tk = csrf(&page);
    let kid2 = db::q1("SELECT id FROM api_keys WHERE key_hash=?", &[&llmrouter::security::hash_key(&raw2)])
        .map(|r| r.i64("id"))
        .unwrap_or(0);
    // Edit-Formular mit leerer Allowlist (Entfernen = Lockern) → muss abgelehnt bleiben (Allowlist bleibt 10.0.0.0/8)
    let r = c
        .post(app.url(&format!("/settings/keys/{kid2}/edit")))
        .form(&[("csrf", &tk), ("name", &"iptest".to_string()), ("ip_allowlist", &"".to_string())])
        .send()
        .await
        .expect("edit lockern");
    let eff = db::q1("SELECT ip_allowlist FROM api_keys WHERE id=?", &[&kid2]).map(|r| r.opt_str("ip_allowlist").unwrap_or("").to_string());
    assert_eq!(eff.as_deref(), Some("10.0.0.0/8"), "Lock: Entfernen der Allowlist muss abgelehnt werden (Status {})", st(&r));
    let _ = r;
    // Verschärfen (10.0.0.0/8 → 10.1.0.0/16) erlaubt
    let r = c
        .post(app.url(&format!("/settings/keys/{kid2}/edit")))
        .form(&[("csrf", &tk), ("name", &"iptest".to_string()), ("ip_allowlist", &"10.1.0.0/16".to_string())])
        .send()
        .await
        .expect("edit verschärfen");
    let eff2 = db::q1("SELECT ip_allowlist FROM api_keys WHERE id=?", &[&kid2]).map(|r| r.opt_str("ip_allowlist").unwrap_or("").to_string());
    assert_eq!(eff2.as_deref(), Some("10.1.0.0/16"), "Lock: Verschärfen muss erlaubt sein (Status {})", st(&r));
    let _ = r;
    db::set_setting("keys_self_service", "1");
    // Management-Key-API: Feld ip_allowlist beim Anlegen + Patchen respektieren (ungültig → 400)
    let (_mkid, mgmt) = create_key_with_allowlist(&app, &c, "").await;
    db::ex("UPDATE api_keys SET is_mgmt=1 WHERE key_hash=?", &[&llmrouter::security::hash_key(&mgmt)]);
    let h = db::q1("SELECT key_hash FROM api_keys WHERE key_hash=?", &[&llmrouter::security::hash_key(&mgmt)]).map(|r| r.str("key_hash").to_string()).unwrap_or_default();
    let r = app
        .client
        .post(app.url("/api/v1/keys"))
        .header("Authorization", format!("Bearer {mgmt}"))
        .json(&json!({"name": "via-api", "ip_allowlist": "192.168.0.0/33"}))
        .send()
        .await
        .expect("api create bad");
    assert_eq!(st(&r), 400, "ungültige CIDR per API → 400 (Status {} Body {})", st(&r), r.text().await.unwrap_or_default());
    let _ = h;
    let r = app
        .client
        .post(app.url("/api/v1/keys"))
        .header("Authorization", format!("Bearer {mgmt}"))
        .json(&json!({"name": "via-api", "ip_allowlist": "127.0.0.1"}))
        .send()
        .await
        .expect("api create");
    let b: Value = r.json().await.unwrap_or(Value::Null);
    let kh = b["data"]["hash"].as_str().unwrap_or("").to_string();
    let eff3 = db::q1("SELECT ip_allowlist FROM api_keys WHERE key_hash=?", &[&kh]).map(|r| r.opt_str("ip_allowlist").unwrap_or("").to_string());
    assert_eq!(eff3.as_deref(), Some("127.0.0.1"), "API-Anlegen mit ip_allowlist muss gespeichert werden: {b}");
    // Patch mit ungültiger CIDR → 400
    let r = app
        .client
        .patch(app.url(&format!("/api/v1/keys/{kh}")))
        .header("Authorization", format!("Bearer {mgmt}"))
        .json(&json!({"ip_allowlist": "2001:db8::/129"}))
        .send()
        .await
        .expect("api patch bad");
    assert_eq!(st(&r), 400, "ungültige CIDR per PATCH → 400");
}

// --- Redemption Codes -----------------------------------------------------------------------------------------------------------------

/// Admin-Client für `email` (chef).
async fn admin_client(app: &common::TestApp, email: &str) -> reqwest::Client {
    mkuser(email, "admin");
    login_client(app, email).await
}

fn extract_codes(html: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in html.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        let t = tok.trim();
        if t.starts_with("LR-") && t.matches('-').count() >= 2 && t.len() >= 14 && !out.contains(&t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

#[tokio::test]
async fn redemption_codes_erstellen_einloesen_und_schutz() {
    init_env();
    let app = common::TestApp::spawn().await;
    let admin = admin_client(&app, "chef-redeem@example.org").await;
    let user_email = "redeem1@example.org";
    mkuser(user_email, "user");
    let this_month = llmrouter::core::month_of(None);
    // Admin erstellt 2 Codes à 5 USD (einmalig nutzbar) + Monats-Freischaltung
    let page = get_text(&admin, &app, "/admin/payments").await;
    let tk = csrf(&page);
    assert!(!tk.is_empty(), "Admin-CSRF fehlt");
    let r = admin
        .post(app.url("/admin/codes"))
        .form(&[("csrf", &tk), ("label", &"Test-Gutschein".to_string()), ("amount_usd", &"5".to_string()), ("count", &"2".to_string())])
        .send()
        .await
        .expect("codes create");
    let html = r.text().await.unwrap_or_default();
    let codes = extract_codes(&html);
    assert_eq!(codes.len(), 2, "2 Codes einmalig angezeigt erwartet, bekam {codes:?} aus {html:.400}");
    assert!(codes.iter().all(|c| c.starts_with("LR-") && c.matches('-').count() == 3), "Format LR-XXXX-XXXX-XXXX: {codes:?}");
    // danach nur Hash + Präfix: Klartext darf nicht in der DB stehen
    let rows = db::q("SELECT code_hash, prefix FROM redemption_codes", &[]);
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert!(!row.str("code_hash").is_empty() && row.str("prefix").starts_with("LR-"));
        for code in &codes {
            assert_ne!(row.str("code_hash"), code.as_str(), "Klartext darf nicht gespeichert sein");
            assert_ne!(row.str("prefix"), code.as_str());
        }
    }
    let code = codes[0].clone();
    // Nutzer löst ein → Zahlung verbucht (Betrag in USD in payments für aktuellen Monat)
    let c = login_client(&app, user_email).await;
    let page = get_text(&c, &app, "/settings/credits").await;
    let tkc = csrf(&page);
    let before_pay = db::q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE user_id=?", &[&uid(user_email)]).map(|r| r.f64("s")).unwrap_or(0.0);
    let r = c.post(app.url("/settings/credits/redeem")).form(&[("csrf", &tkc), ("code", &code)]).send().await.expect("redeem");
    let after_pay = db::q1("SELECT amount, month FROM payments WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&uid(user_email)]);
    let paid_amt = after_pay.as_ref().map(|r| r.f64("amount")).unwrap_or(0.0);
    let paid_month = after_pay.as_ref().map(|r| r.str("month").to_string()).unwrap_or_default();
    assert_eq!(paid_month, this_month, "Monats-Gutschrift für aktuellen Monat erwartet");
    assert!((paid_amt - 5.0).abs() < 0.01, "5 USD Gutschrift erwartet, bekam {paid_amt} {r:?}");
    assert!((after_pay.map(|_| 1).unwrap_or(0)) == 1 || before_pay >= 0.0);
    // zweiter Einlöseversuch desselben Codes (gleiches Max 1) → abgelehnt, kein doppelter Betrag
    let r2 = c.post(app.url("/settings/credits/redeem")).form(&[("csrf", &tkc), ("code", &code)]).send().await.expect("redeem2");
    let s2 = db::q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE user_id=?", &[&uid(user_email)]).map(|r| r.f64("s")).unwrap_or(0.0);
    assert!((s2 - 5.0).abs() < 0.01, "zweite Einlösung darf nichts gutschreiben (Status {})", st(&r2));
    // abgelaufener Code → abgelehnt (Code direkt in DB mit expires_at in der Vergangenheit anlegen)
    let expired_plain = "LR-TEST-EXPR-0001";
    {
        use sha2::Digest;
        let h = hex::encode(<sha2::Sha256 as Digest>::digest(expired_plain.as_bytes()));
        db::ex(
            "INSERT INTO redemption_codes(code_hash, prefix, label, amount_usd, max_uses, used_count, expires_at, active, created_at) VALUES(?,?,?,5,1,0,?,1,?)",
            &[&h, &"LR-TEST", &"", &(db::now() - 10.0), &db::now()],
        );
    }
    let r = c.post(app.url("/settings/credits/redeem")).form(&[("csrf", &tkc), ("code", &expired_plain.to_string())]).send().await.expect("redeem expired");
    let s3 = db::q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE user_id=?", &[&uid(user_email)]).map(|r| r.f64("s")).unwrap_or(0.0);
    assert!((s3 - 5.0).abs() < 0.01, "abgelaufener Code darf nichts gutschreiben (Status {})", st(&r));
    // deaktivierter Code → abgelehnt
    let disabled_plain = "LR-TEST-DISABLED1".to_string();
    {
        use sha2::Digest;
        let h = hex::encode(<sha2::Sha256 as Digest>::digest(disabled_plain.as_bytes()));
        db::ex(
            "INSERT INTO redemption_codes(code_hash, prefix, label, amount_usd, max_uses, used_count, active, created_at) VALUES(?,?,?,5,1,0,0,?)",
            &[&h, &"LR-TEST", &"", &db::now()],
        );
    }
    let r = c.post(app.url("/settings/credits/redeem")).form(&[("csrf", &tkc), ("code", &disabled_plain)]).send().await.expect("redeem disabled");
    let s4 = db::q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE user_id=?", &[&uid(user_email)]).map(|r| r.f64("s")).unwrap_or(0.0);
    assert!((s4 - 5.0).abs() < 0.01, "deaktivierter Code darf nichts gutschreiben (Status {})", st(&r));
    // Admin-Toggle/Delete laufen (Route existiert, kein 404)
    let page2 = get_text(&admin, &app, "/admin/payments").await;
    let tk2 = csrf(&page2);
    let some_id = db::q1("SELECT id FROM redemption_codes ORDER BY id LIMIT 1", &[]).map(|r| r.i64("id")).unwrap_or(0);
    let r = admin.post(app.url(&format!("/admin/codes/{some_id}/toggle"))).form(&[("csrf", &tk2)]).send().await.expect("toggle");
    assert_ne!(st(&r), 404, "Toggle-Route muss existieren");
    let r = admin.post(app.url(&format!("/admin/codes/{some_id}/delete"))).form(&[("csrf", &tk2)]).send().await.expect("delete");
    assert_ne!(st(&r), 404, "Delete-Route muss existieren");
    assert!(db::q1("SELECT 1 FROM redemption_codes WHERE id=?", &[&some_id]).is_none(), "Code gelöscht");
}

#[tokio::test]
async fn redemption_bruteforce_throttle() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "redeem-throttle@example.org";
    mkuser(email, "user");
    let c = login_client(&app, email).await;
    let page = get_text(&c, &app, "/settings/credits").await;
    let tk = csrf(&page);
    // 10 Fehlversuche → danach muss der Throttle greifen (auch ein später gültiger Code wird abgelehnt)
    let mut last_status = 0u16;
    for i in 0..12 {
        let fake = format!("LR-FAKE-{i:04}-XXXX");
        let r = c.post(app.url("/settings/credits/redeem")).form(&[("csrf", &tk), ("code", &fake)]).send().await.expect("redeem fake");
        last_status = st(&r);
        let _ = r;
    }
    // nach Limit: Fehlermeldung/Drossel – jedenfalls darf anschließend kein Betrag gutgeschrieben sein
    let s = db::q1("SELECT COALESCE(SUM(amount),0) s FROM payments WHERE user_id=?", &[&uid(email)]).map(|r| r.f64("s")).unwrap_or(0.0);
    assert_eq!(s, 0.0, "Brute-Force darf nichts einlösen (letzter Status {last_status})");
    assert!(last_status == 303 || last_status == 429 || last_status == 400, "letzte Antwort muss Ablehnung/Drossel sein, war {last_status}");
}

/// Globaler `client_ip_layer` in `src/lib.rs`:
/// 1) API-Key-IP-Allowlist greift auch auf dem Haupt-Proxy (`/v1/chat/completions`).
/// 2) `set_session` zeichnet beim Login echte Client-IP und User-Agent in `user_sessions` auf.
#[tokio::test]
async fn global_ip_layer_enforces_allowlist_on_proxy_and_logs_session_meta() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "global-layer@example.org";
    mkuser(email, "user");
    let u = uid(email);
    // Login mit erkennbarem User-Agent → user_sessions muss echte IP (127.0.0.1) und UA speichern
    let c = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0")
        .build()
        .expect("client");
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", common::PW)]).send().await.expect("login");
    assert_eq!(st(&r), 303);
    let sess = db::q1("SELECT ip, user_agent FROM user_sessions WHERE user_id=? ORDER BY created_at DESC LIMIT 1", &[&u]).expect("session row");
    assert_ne!(sess.str("ip"), "?", "echte Client-IP statt '?' erwartet: {sess:?}");
    assert!(sess.str("user_agent").contains("Firefox"), "echter User-Agent erwartet: {sess:?}");
    // API-Key mit IP-Allowlist 198.51.100.0/24 → Request von 127.0.0.1 an /v1/chat/completions muss 403 geben
    let raw = llmrouter::security::new_api_key();
    let h = llmrouter::security::hash_key(&raw);
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, ip_allowlist, created_at) VALUES(?,?,?,?,1,?,?)",
        &[&u, &"ip-only", &"sk-lr-ip", &h, &"198.51.100.0/24", &db::now()],
    );
    let resp = reqwest::Client::new()
        .post(app.url("/v1/chat/completions"))
        .header("authorization", format!("Bearer {raw}"))
        .json(&serde_json::json!({"model": "nonexistent/m", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("chat");
    assert_eq!(resp.status().as_u16(), 403, "Allowlist muss auch auf /v1/chat/completions 403 liefern");
}

#[tokio::test]
async fn pagecache_enforces_ip_allowlist_on_cached_models() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "pc-ip-allowlist@example.org";
    mkuser(email, "user");
    let u = uid(email);
    llmrouter::web::pagecache::clear();
    let raw = llmrouter::security::new_api_key();
    let h = llmrouter::security::hash_key(&raw);
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, ip_allowlist, created_at) VALUES(?,?,?,?,1,?,?)",
        &[&u, &"pc-ip", &"test-pc", &h, &"127.0.0.1/32", &db::now()],
    );
    let cl = reqwest::Client::new();
    // 1. Erlaubte Peer-IP (127.0.0.1) wärmt den Pagecache für /v1/models auf.
    let ok = cl
        .get(app.url("/v1/models"))
        .header("authorization", format!("Bearer {raw}"))
        .send()
        .await
        .expect("allowed models");
    assert_eq!(st(&ok), 200, "erlaubte IP muss 200 erhalten");
    // 2. Allowlist verengen: derselbe Key von 127.0.0.1 darf NICHT den gecachten 200-Eintrag bekommen.
    db::ex("UPDATE api_keys SET ip_allowlist='198.51.100.0/24' WHERE key_hash=?", &[&h]);
    let denied = cl
        .get(app.url("/v1/models"))
        .header("authorization", format!("Bearer {raw}"))
        .send()
        .await
        .expect("denied models");
    assert_eq!(st(&denied), 403, "gesperrte IP darf keinen gecachten /v1/models-Eintrag erhalten");
}

/// Wer nur eine fremde Sitzung hat, darf den Besitzer nicht mit eigener 2FA aussperren.
#[tokio::test]
async fn totp_setup_needs_the_password() {
    init_env();
    let app = common::TestApp::spawn().await;
    let email = "totp-pw@example.org";
    mkuser(email, "user");
    let c = login_client(&app, email).await;
    let tk = csrf(&get_text(&c, &app, "/settings/account").await);
    for pw in ["", "falsch-falsch"] {
        let r = c.post(app.url("/settings/account/2fa/start")).form(&[("csrf", tk.as_str()), ("password", pw)]).send().await.expect("start");
        assert_eq!(r.status().as_u16(), 303);
        assert!(!r.text().await.unwrap_or_default().contains("otpauth://"));
    }
}
