//! Tests für die überarbeiteten Kernfunktionen (v2.3):
//! 1) Organisationsmodus an/aus + strikte Kosten-Isolation (Nutzer = eigene Kosten,
//!    Abteilungsleiter = nur eigene Abteilung, Admin = nur Abteilungen + Gesamt, keine Einzelkosten).
//! 2) Echte serverseitige DE/EN-Übersetzung (`GET /lang/{de|en}` + Cookie `lr_lang` + `Accept-Language`).
//! 3) Google AI Studio vs. Google Vertex AI als klar getrennte Provider (inkl. Vertex-UI-Setup).
//! 4) Enterprise-Doku (`/docs` inkl. Hermes Agent + Endpunkt-Referenz, `/docs/admin`).

mod common;
#[path = "proxy/fix.rs"]
mod fix;

use llmrouter::db::{self, RowExt};

use common::{PW, TestApp};
use fix::serial;

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

async fn login(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert_eq!(st(&r), 303, "Login {email}");
    c
}

async fn csrf(c: &reqwest::Client, app: &TestApp, path: &str) -> String {
    let html = c.get(app.url(path)).send().await.expect("get").text().await.unwrap_or_default();
    let needle = "<meta name=\"csrf\" content=\"";
    let start = html.find(needle).expect("csrf meta") + needle.len();
    let rest = &html[start..];
    rest[..rest.find('"').expect("csrf end")].to_string()
}

fn mkuser(email: &str, role: &str, dept_id: Option<i64>) -> i64 {
    let id = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &llmrouter::security::hash_password(PW), &role, &fix::now()],
        ),
    };
    db::ex("UPDATE users SET department_id=?, role=? WHERE id=?", &[&dept_id, &role, &id]);
    id
}

#[tokio::test]
async fn test_company_setup_from_individual_settings_and_strict_cost_isolation() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let admin_id = mkuser("admin@v23.test", "admin", None);
    let c_admin = login(&app, "admin@v23.test").await;

    // 1) Ab Werk (alle Module aus): /org ist 404, keine Abteilungs- und SSO-Navigation
    for k in ["mod_teams", "mod_departments", "mod_sso"] {
        db::set_setting(k, "0");
    }
    db::set_setting("billing_mode", "postpaid");
    db::set_setting("codes_enabled", "1");
    db::set_setting("privacy_hide_user_costs", "0");
    llmrouter::web::pagecache::clear();
    let r = c_admin.get(app.url("/org")).send().await.expect("org off");
    assert_eq!(st(&r), 404, "Ohne Abteilungs-Modul muss /org 404 liefern");
    let admin_html = c_admin.get(app.url("/admin")).send().await.expect("admin off").text().await.unwrap();
    assert!(!admin_html.contains("href=\"/org\""), "Ohne Abteilungs-Modul kein /org-Link in Sidebar");
    assert!(!admin_html.contains("href=\"/admin/idp\""), "Ohne SSO-Modul kein SSO-Link in Sidebar");
    assert!(!admin_html.contains("href=\"/admin/org\""), "Ohne Abteilungs-Modul kein Organisations-Link");

    // 2) Abteilungen + Nutzer + Nutzung anlegen
    let eng_id = db::ex(
        "INSERT INTO departments(name,slug,cost_center,created_at) VALUES('Engineering','eng','CC-100',?)",
        &[&fix::now()],
    );
    let sales_id = db::ex(
        "INSERT INTO departments(name,slug,cost_center,created_at) VALUES('Sales','sales','CC-200',?)",
        &[&fix::now()],
    );
    let alice_id = mkuser("alice-secret@v23.test", "user", Some(eng_id));
    let boss_eng_id = mkuser("boss-eng@v23.test", "user", Some(eng_id));
    let bob_id = mkuser("bob-secret@v23.test", "user", Some(sales_id));
    db::ex(
        "INSERT OR IGNORE INTO dept_roles(user_id,department_id,role,source,created_at) VALUES(?,?,'manager','manual',?)",
        &[&boss_eng_id, &eng_id, &fix::now()],
    );
    let m = llmrouter::core::month_of(None);
    let now = fix::now();
    // Alice (Eng): $12.34, Bob (Sales): $45.67
    db::ex(
        "INSERT INTO usage(ts,month,user_id,department_id,model,provider,prompt_tokens,completion_tokens,cost,status) VALUES(?,?,?,?,?,?,?,?,?,200)",
        &[&now, &m, &alice_id, &eng_id, &"openai/gpt-5", &"openai", &1000i64, &500i64, &12.34f64],
    );
    db::ex(
        "INSERT INTO usage(ts,month,user_id,department_id,model,provider,prompt_tokens,completion_tokens,cost,status) VALUES(?,?,?,?,?,?,?,?,?,200)",
        &[&now, &m, &bob_id, &sales_id, &"openai/gpt-5", &"openai", &2000i64, &1000i64, &45.67f64],
    );
    let _ = admin_id;

    // 3) Firmen-Zusammenstellung über das Einstellungsformular: Module, Kostenstellen, Kosten-Datenschutz,
    //    Einlösecodes aus (fehlender Schalter im vollen Formular = aus)
    let tok = csrf(&c_admin, &app, "/admin/settings").await;
    let r = c_admin
        .post(app.url("/admin/settings"))
        .form(&[
            ("csrf", tok.as_str()),
            ("form_v", "2"),
            ("site_name", "EnterpriseRouter"),
            ("keys_self_service", "1"),
            ("billing_mode", "internal"),
            ("mod_teams", "1"),
            ("mod_departments", "1"),
            ("mod_sso", "1"),
            ("privacy_hide_user_costs", "1"),
            ("org_min_group", "1"),
        ])
        .send()
        .await
        .expect("save settings");
    assert_eq!(st(&r), 303);
    assert_eq!(db::get_setting("billing_mode"), "internal");
    assert_eq!(db::get_setting("privacy_hide_user_costs"), "1");
    assert_eq!(db::get_setting("codes_enabled"), "0", "fehlender Schalter im vollen Formular = aus");
    assert_eq!(db::get_setting("mod_sso"), "1");
    assert_eq!(db::get_setting("org_mode"), "", "org_mode gibt es nicht mehr");

    // 3a) Normaler Nutzer (Alice): sieht nur eigene Kosten unter /settings/credits, KEINE Einlösecodes im Firmenmodus, /org ist 404
    let c_alice = login(&app, "alice-secret@v23.test").await;
    let alice_credits = c_alice.get(app.url("/settings/credits")).send().await.unwrap().text().await.unwrap();
    assert!(alice_credits.contains("12.34") || alice_credits.contains("12,34"), "Alice sieht ihre eigenen Kosten");
    assert!(!alice_credits.contains("/settings/credits/redeem"), "Im Firmenmodus KEIN Einlösecode-Formular für Entwickler!");
    assert!(!alice_credits.contains("Einlöse-Code"), "Im Firmenmodus KEIN Einlösecode-Block!");
    assert!(alice_credits.contains("Mein Verbrauch") || alice_credits.contains("Kostenstelle"), "Firmenmodus zeigt Mein Verbrauch & Kostenstelle");
    assert_eq!(st(&c_alice.get(app.url("/org")).send().await.unwrap()), 404, "Normaler Nutzer hat kein /org");
    // Serverseitige Sperre für Einlösecodes im Firmenmodus
    let alice_tok = csrf(&c_alice, &app, "/settings/account").await;
    let redeem_r = c_alice.post(app.url("/settings/credits/redeem")).form(&[("csrf", alice_tok.as_str()), ("code", "LR-AAAA-BBBB-CCCC")]).send().await.unwrap();
    assert_eq!(st(&redeem_r), 303);
    assert!(redeem_r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").contains("err="), "Redeem-POST im Firmenmodus abgewiesen");

    // 3b) Abteilungsleiter (boss_eng): sieht NUR Engineering-Summe, NICHT Sales, NICHT Alice-Einzelkosten!
    let c_boss = login(&app, "boss-eng@v23.test").await;
    let boss_org = c_boss.get(app.url("/org")).send().await.unwrap().text().await.unwrap();
    assert!(boss_org.contains("Engineering"), "Abteilungsleiter sieht seine Abteilung");
    assert!(boss_org.contains("12.34") || boss_org.contains("12,34"), "Abteilungsleiter sieht Abteilungskosten");
    assert!(!boss_org.contains("Sales"), "Abteilungsleiter darf fremde Abteilung Sales nicht sehen");
    assert!(!boss_org.contains("45.67"), "Abteilungsleiter darf fremde Kosten nicht sehen");
    assert_eq!(st(&c_boss.get(app.url(&format!("/org/u/{alice_id}"))).send().await.unwrap()), 404, "Keine Personen-Detailseite für Abteilungsleiter");
    let boss_dept = c_boss.get(app.url(&format!("/org/d/{eng_id}"))).send().await.unwrap().text().await.unwrap();
    assert!(!boss_dept.contains("alice-secret@v23.test"), "Abteilungsseite darf im Org-Modus keine Mitarbeiter-Einzelkosten zeigen");
    let boss_csv = c_boss.get(app.url(&format!("/org/export.csv?m={m}"))).send().await.unwrap().text().await.unwrap();
    assert!(!boss_csv.contains("E-Mail"), "Org-CSV darf im Org-Modus keine E-Mail-Spalte haben");
    assert!(!boss_csv.contains("Sales"), "Abteilungsleiter-CSV darf kein Sales enthalten");

    // 3c) Admin: sieht Kosten aller Abteilungen + Gesamtkosten, aber KEINE Einzelkosten einzelner Personen!
    let admin_org = c_admin.get(app.url("/org")).send().await.unwrap().text().await.unwrap();
    assert!(admin_org.contains("Engineering") && admin_org.contains("Sales"), "Admin sieht alle Abteilungen");
    assert!(admin_org.contains("58.01") || admin_org.contains("58,01"), "Admin sieht Gesamtkosten (12.34 + 45.67)");
    assert_eq!(st(&c_admin.get(app.url(&format!("/org/u/{alice_id}"))).send().await.unwrap()), 404, "Auch Admin sieht im Org-Modus keine /org/u/-Einzelkosten");

    let admin_ov = c_admin.get(app.url("/admin")).send().await.unwrap().text().await.unwrap();
    assert!(admin_ov.contains("Kosten nach Abteilung"), "Admin-Dashboard zeigt Kosten nach Abteilung statt Top-Nutzer");
    assert!(!admin_ov.contains("alice-secret@v23.test"), "Admin-Dashboard darf im Org-Modus keine Nutzer-Einzelkosten zeigen");
    assert!(!admin_ov.contains("bob-secret@v23.test"));
    assert!(!admin_ov.contains("href=\"/admin/payments\""), "Admin-Sidebar im Firmenmodus OHNE Abrechnung & Einlösecodes!");
    let admin_pay = c_admin.get(app.url("/admin/payments")).send().await.unwrap().text().await.unwrap();
    assert!(!admin_pay.contains("action=\"/admin/codes\""), "Auf /admin/payments im Firmenmodus KEINE Einlösecode-Erzeugung!");
    // Auch auf der Startseite und im eigenen Admin-Profil im Firmenmodus KEINE Privatrechnung/Monatsfreigaben!
    let admin_home = c_admin.get(app.url("/")).send().await.unwrap().text().await.unwrap();
    assert!(!admin_home.contains("Eine Rechnung im Monat"), "Startseite im Firmenmodus ohne Privat-Rechnungsversprechen");
    assert!(!admin_home.contains("Credits & Abrechnung"), "Account-Dropdown im Firmenmodus sagt Mein Verbrauch & Budget");
    let admin_self = c_admin.get(app.url("/admin/users/1")).send().await.unwrap().text().await.unwrap();
    assert!(!admin_self.contains("Monatsfreigaben") && !admin_self.contains("Rechnung "), "Eigenes Admin-Profil im Firmenmodus ohne Privatrechnung/Monatsfreigaben");
    // POST /admin/payments/toggle im Firmenmodus serverseitig blockiert
    let adm_tok = csrf(&c_admin, &app, "/admin/settings").await;
    let pay_r = c_admin.post(app.url("/admin/payments/toggle")).form(&[("csrf", adm_tok.as_str()), ("user_id", "2"), ("month", "2026-12")]).send().await.unwrap();
    assert_eq!(st(&pay_r), 303);
    assert!(pay_r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").contains("err="), "POST /admin/payments/toggle im Firmenmodus abgewiesen");

    let admin_user_alice = c_admin.get(app.url(&format!("/admin/users/{alice_id}"))).send().await.unwrap().text().await.unwrap();
    assert!(admin_user_alice.contains("Kosten-Datenschutz ist an"), "Admin-User-Detail blendet Einzelkosten mit Kosten-Datenschutz aus");
    assert!(!admin_user_alice.contains("12.34"), "Keine Einzelkosten von Alice auf /admin/users/{alice_id}");

    let admin_logs = c_admin.get(app.url("/admin/logs")).send().await.unwrap().text().await.unwrap();
    assert!(!admin_logs.contains("alice-secret@v23.test"), "Admin-Logs anonymisieren Nutzer im Org-Modus");
    assert!(!admin_logs.contains("bob-secret@v23.test"));
    let admin_csv = c_admin.get(app.url("/admin/logs.csv")).send().await.unwrap().text().await.unwrap();
    assert!(!admin_csv.contains("nutzer"), "Admin-Logs-CSV im Org-Modus ohne nutzer-Spalte");
    assert!(!admin_csv.contains("alice-secret@v23.test"));
}

#[tokio::test]
async fn test_server_side_i18n_de_en() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    mkuser("admin@i18n.test", "admin", None);
    let c = login(&app, "admin@i18n.test").await;

    // Wechsel auf EN setzt Cookie lr_lang=en und leitet zurück
    let r = c.get(app.url("/lang/en?next=/models")).send().await.expect("lang en");
    assert_eq!(st(&r), 303);
    assert_eq!(r.headers().get("location").and_then(|v| v.to_str().ok()), Some("/models"));

    let models_en = c.get(app.url("/models")).send().await.unwrap().text().await.unwrap();
    assert!(models_en.contains("<html lang=\"en\">"), "HTML lang=en serverseitig");
    assert!(models_en.contains("<h1>Models</h1>"), "EN Titel serverseitig");
    assert!(models_en.contains("Model type") && models_en.contains("Cheapest"), "EN Filter & Presets serverseitig");

    let admin_en = c.get(app.url("/admin")).send().await.unwrap().text().await.unwrap();
    assert!(admin_en.contains("Analytics") && admin_en.contains("Spend Distribution"), "Admin EN serverseitig");
    assert!(admin_en.contains("AVERAGE RPM") && admin_en.contains("Administration"), "Sidebar & KPIs EN serverseitig");

    // Zurück auf DE
    let r2 = c.get(app.url("/lang/de?next=/admin")).send().await.expect("lang de");
    assert_eq!(st(&r2), 303);
    let admin_de = c.get(app.url("/admin")).send().await.unwrap().text().await.unwrap();
    assert!(admin_de.contains("<html lang=\"de\">") && admin_de.contains("Analysen"));
}

#[tokio::test]
async fn test_google_aistudio_and_vertex_are_distinct_providers() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    mkuser("admin@goog.test", "admin", None);
    let c = login(&app, "admin@goog.test").await;
    let tok = csrf(&c, &app, "/admin/providers").await;

    // 1) Google AI Studio anlegen (API-Key)
    let r1 = c
        .post(app.url("/admin/providers"))
        .form(&[
            ("csrf", tok.as_str()),
            ("name", "google-ai-studio"),
            ("label", "Google AI Studio"),
            ("type", "openai"),
            ("base_url", "https://generativelanguage.googleapis.com/v1beta/openai"),
            ("api_key", "AIzaSyDemoKeyForUnitTestOnly12345"),
            ("token_field", "max_tokens"),
            ("enabled", "1"),
        ])
        .send()
        .await
        .expect("aistudio");
    assert_eq!(st(&r1), 303);

    // 2) Google Vertex AI anlegen (GCP Service Account, EU; synthetisches Test-PEM zusammengesetzt)
    let hdr = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    let ftr = ["-----END ", "PRIVATE KEY-----"].concat();
    let sa = format!(
        r#"{{"type":"service_account","project_id":"demo-eu-proj","client_email":"sa@demo-eu-proj.iam.gserviceaccount.com","private_key":"{hdr}\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n{ftr}\n"}}"#
    );
    let r2 = c
        .post(app.url("/admin/providers/vertex"))
        .form(&[
            ("csrf", tok.as_str()),
            ("region", "eu"),
            ("service_account_json", sa.as_str()),
        ])
        .send()
        .await
        .expect("vertex");
    assert_eq!(st(&r2), 303);

    // Beide existieren getrennt in DB und UI mit unterschiedlichen Badges & Logos!
    assert!(db::q1("SELECT id FROM providers WHERE name='google-ai-studio'", &[]).is_some());
    assert!(db::q1("SELECT id FROM providers WHERE name='vertex-eu'", &[]).is_some());
    assert_eq!(db::q("SELECT type FROM providers WHERE name LIKE 'vertex%-eu'", &[]).iter().map(|r| r.str("type").to_string()).collect::<Vec<_>>(), ["vertex"], "ein Eintrag für alles");
    assert_ne!(
        llmrouter::logos::logo_file(Some("google-ai-studio"), true),
        llmrouter::logos::logo_file(Some("vertex-eu"), true),
        "AI Studio und Vertex AI haben verschiedene Logos"
    );

    let html = c.get(app.url("/admin/providers")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("AI Studio") && html.contains("Vertex AI"), "Klare getrennte Badges AI Studio vs. Vertex AI");
    assert!(html.contains("aiplatform.eu.rep.googleapis.com"), "EU Vertex-Endpoint angelegt");
}

#[tokio::test]
async fn test_enterprise_docs_and_hermes_guide() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    mkuser("admin@docs.test", "admin", None);
    let c = login(&app, "admin@docs.test").await;

    let docs = c.get(app.url("/docs")).send().await.unwrap().text().await.unwrap();
    assert!(docs.contains("id=\"hermes\"") && docs.contains("Hermes Agent"), "/docs hat eigenen Hermes-Agent-Abschnitt");
    assert!(docs.contains("anthropic_messages") && docs.contains("codex_responses"), "Hermes-Doku deckt alle api_modes ab");
    assert!(docs.contains("id=\"endpoints\"") && docs.contains("GET /v1/responses (WebSocket)"), "Vollständige Endpunkt-Referenz in /docs");

    let admin_docs = c.get(app.url("/docs/admin")).send().await.unwrap().text().await.unwrap();
    assert!(admin_docs.contains("id=\"betriebsmodi\"") && admin_docs.contains("Wer sieht welche Kosten"), "Admin-Doku erklärt Funktionen & Kosten-Isolation");
    assert!(admin_docs.contains("mod_departments") && admin_docs.contains("privacy_hide_user_costs"), "Admin-Doku nennt die Einzel-Schalter");
    assert!(admin_docs.contains("id=\"google-providers\"") && admin_docs.contains("Google AI Studio") && admin_docs.contains("Google Vertex AI"));
    assert!(admin_docs.contains("id=\"enterprise-ops\"") && admin_docs.contains("WAL-sicheres Backup"));
}

/// Jede frühere Organisationsmodus-Funktion ist einzeln schaltbar: Kosten-Datenschutz ohne Kostenstellen,
/// Einlösecodes aus bei Rechnung nach Monatsende, Abteilungs-Modul ohne Kosten-Datenschutz, Modul-Sperre bei Daten.
#[tokio::test]
async fn test_each_former_org_feature_switches_alone() {
    let _g = serial().await;
    // Schalter wie im Formular: Einstellung setzen und Seiten-Cache leeren
    let set = |k: &str, v: &str| {
        db::set_setting(k, v);
        llmrouter::web::pagecache::clear();
    };
    let app = TestApp::spawn().await;
    let _admin = mkuser("admin2@v23.test", "admin", None);
    let c_admin = login(&app, "admin2@v23.test").await;
    let carol = mkuser("carol-solo@v23.test", "user", None);
    let m = llmrouter::core::month_of(None);
    db::ex(
        "INSERT INTO usage(ts,month,user_id,model,provider,prompt_tokens,completion_tokens,cost,status) VALUES(?,?,?,?,?,?,?,?,200)",
        &[&fix::now(), &m, &carol, &"openai/gpt-5", &"openai", &100i64, &50i64, &3.21f64],
    );
    for k in ["mod_teams", "mod_departments", "mod_sso"] {
        set(k, "0");
    }
    db::ex("DELETE FROM departments", &[]);
    set("billing_mode", "postpaid");
    set("codes_enabled", "1");

    // a) Nur Kosten-Datenschutz: Abrechnung bleibt privat (Zahlungen + Codes da), Admin sieht keine Personen-Kosten
    set("privacy_hide_user_costs", "1");
    let ov = c_admin.get(app.url("/admin")).send().await.unwrap().text().await.unwrap();
    assert!(!ov.contains("carol-solo@v23.test"), "Kosten-Datenschutz: keine Personen im Dashboard");
    assert!(ov.contains("href=\"/admin/payments\""), "private Abrechnung bleibt");
    let pay = c_admin.get(app.url("/admin/payments")).send().await.unwrap().text().await.unwrap();
    assert!(pay.contains("action=\"/admin/codes\""), "Codes bleiben an");
    assert_eq!(st(&c_admin.get(app.url("/org")).send().await.unwrap()), 404, "ohne Abteilungs-Modul kein /org");
    set("privacy_hide_user_costs", "0");
    let ov = c_admin.get(app.url("/admin")).send().await.unwrap().text().await.unwrap();
    db::ex("DELETE FROM usage WHERE user_id=?", &[&carol]);
    assert!(ov.contains("carol-solo@v23.test"), "ohne Kosten-Datenschutz sieht der Admin Personen");

    // b) Nur Einlösecodes aus: Zahlungen bleiben, Codes weg – auch serverseitig
    set("codes_enabled", "0");
    let pay = c_admin.get(app.url("/admin/payments")).send().await.unwrap().text().await.unwrap();
    assert!(!pay.contains("action=\"/admin/codes\""), "Codes aus: kein Erzeugen-Formular");
    assert!(pay.contains("/admin/settings#billing"), "Hinweis zum Einschalten");
    let tok = csrf(&c_admin, &app, "/admin/settings").await;
    let r = c_admin.post(app.url("/admin/codes")).form(&[("csrf", tok.as_str()), ("label", "x"), ("amount_usd", "5"), ("count", "1")]).send().await.unwrap();
    assert!(r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").contains("err="), "Codes-POST abgewiesen");
    let c_carol = login(&app, "carol-solo@v23.test").await;
    let ctok = csrf(&c_carol, &app, "/settings/account").await;
    let r = c_carol.post(app.url("/settings/credits/redeem")).form(&[("csrf", ctok.as_str()), ("code", "LR-AAAA-BBBB-CCCC")]).send().await.unwrap();
    assert!(r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").contains("err="), "Einlösen abgewiesen");
    set("codes_enabled", "1");

    // c) Nur das Abteilungs-Modul: /org und Admin-Seite da, Abrechnung bleibt privat, kein Kosten-Datenschutz
    set("mod_departments", "1");
    assert_eq!(st(&c_admin.get(app.url("/org")).send().await.unwrap()), 200, "Admin sieht /org");
    let ov = c_admin.get(app.url("/admin")).send().await.unwrap().text().await.unwrap();
    assert!(ov.contains("href=\"/admin/org\"") && ov.contains("href=\"/admin/payments\""), "Organisation + private Abrechnung zugleich");
    assert!(!ov.contains("href=\"/admin/idp\""), "SSO bleibt aus");
    // ausgeschaltet → Admin landet bei den Einstellungen
    set("mod_departments", "0");
    let resp = c_admin.get(app.url("/admin/org")).send().await.unwrap();
    let loc = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert_eq!(st(&resp), 303, "ausgeschaltetes Modul → Weiterleitung");
    assert!(loc.starts_with("/admin/settings?msg=") && loc.ends_with("#modules"), "zu den Modul-Schaltern: {loc}");
    assert_eq!(st(&c_admin.get(app.url("/org")).send().await.unwrap()), 404, "/org ohne Modul: 404");

    // d) Modul mit Einträgen bleibt an, auch wenn das Formular es ausschaltet
    let d = db::ex("INSERT INTO departments(name,slug,created_at) VALUES('Labor','labor',?)", &[&fix::now()]);
    let tok = csrf(&c_admin, &app, "/admin/settings").await;
    let r = c_admin.post(app.url("/admin/settings")).form(&[("csrf", tok.as_str()), ("form_v", "2"), ("site_name", "X"), ("keys_self_service", "1"), ("billing_mode", "postpaid"), ("codes_enabled", "1")]).send().await.unwrap();
    assert_eq!(st(&r), 303);
    assert!(llmrouter::core::features::module_on(llmrouter::core::features::Module::Departments), "Abteilungen vorhanden → Modul bleibt an");
    let set = c_admin.get(app.url("/admin/settings")).send().await.unwrap().text().await.unwrap();
    assert!(set.contains("Bleibt an, solange es Einträge gibt"), "Hinweis bei gesperrtem Schalter");
    db::ex("DELETE FROM departments WHERE id=?", &[&d]);
    assert!(!llmrouter::core::features::module_on(llmrouter::core::features::Module::Departments));
}

/// Migration: das alte `org_mode` wird einmalig in die Einzel-Schalter übersetzt (Verhalten bleibt gleich).
#[test]
fn test_org_mode_migrates_to_individual_settings() {
    let mk = |org: Option<&str>, depts: bool| {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT); CREATE TABLE departments(id INTEGER PRIMARY KEY); CREATE TABLE idps(id INTEGER PRIMARY KEY);").unwrap();
        for (k, v) in [("mod_teams", "1"), ("mod_departments", "0"), ("mod_sso", "0"), ("codes_enabled", "1"), ("privacy_hide_user_costs", "0"), ("billing_mode", "postpaid")] {
            c.execute("INSERT INTO settings VALUES(?,?)", [k, v]).unwrap();
        }
        if let Some(o) = org {
            c.execute("INSERT INTO settings VALUES('org_mode', ?)", [o]).unwrap();
        }
        if depts {
            c.execute("INSERT INTO departments(id) VALUES(1)", []).unwrap();
        }
        llmrouter::core::features::migrate(&c).unwrap();
        let g = |k: &str| c.query_row("SELECT v FROM settings WHERE k=?", [k], |r| r.get::<_, String>(0)).unwrap();
        (g("mod_departments"), g("mod_sso"), g("mod_teams"), g("billing_mode"), g("codes_enabled"), g("privacy_hide_user_costs"), g("features_v1"))
    };
    let s = |a: &str| a.to_string();
    assert_eq!(mk(Some("1"), false), (s("1"), s("1"), s("1"), s("internal"), s("0"), s("1"), s("1")), "explizit an");
    assert_eq!(mk(None, true), (s("1"), s("1"), s("1"), s("internal"), s("0"), s("0"), s("1")), "automatisch an (Daten)");
    assert_eq!(mk(Some("0"), true), (s("0"), s("0"), s("1"), s("postpaid"), s("1"), s("0"), s("1")), "explizit aus (Teams bleibt Standard an)");
    assert_eq!(mk(None, false), (s("0"), s("0"), s("1"), s("postpaid"), s("1"), s("0"), s("1")), "privat");
}
