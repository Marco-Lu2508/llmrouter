//! HTTP-Tests für /org und /admin/org (echte Logins, Rollen per DB): Geltungsbereich/IDOR, Limits/Keys/Budgets,
//! Datenschutz-Schalter, CSV (Umfang + Injektion), Admin-Seiten, Nutzerverwaltung, Budget-402 und interner Modus.
//! Alle Tests teilen eine Temp-DB → serialisiert über `fix::serial()`, jede Szene mit eigenem Tag (eindeutige
//! Namen/E-Mails/Abteilungen).
mod common;
#[path = "proxy/fix.rs"]
mod fix;
#[path = "ext_org/admin_tests.rs"]
mod admin_tests;
#[path = "ext_org/csv_tests.rs"]
mod csv_tests;
#[path = "ext_org/proxy.rs"]
mod proxy_tests;

use llmrouter::core;
use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::org::model;
use llmrouter::security;
use serde_json::json;

use common::{PW, TestApp};

pub struct Cast {
    pub dept_a: i64,
    pub dept_child: i64,
    pub dept_b: i64,
    pub admin: i64,
    pub finance: i64,
    pub mgr_a: i64,
    pub viewer_a: i64,
    pub mem_a: i64,
    pub mem_a2: i64,
    pub mem_b: i64,
    pub plain: i64,
    pub key_mem_a: i64,
    pub key_mem_b: i64,
}

pub fn email(tag: &str, who: &str) -> String {
    format!("{who}-{tag}@firma.de")
}

pub fn mkuser(tag: &str, who: &str, role: &str) -> i64 {
    db::ex(
        "INSERT INTO users(email, pw_hash, name, role, active, exempt, created_at) VALUES(?,?,?,?,1,1,?)",
        &[&email(tag, who), &security::hash_password(PW), &format!("{who}-{tag}"), &role, &db::now()],
    )
}

pub fn mkkey(uid: i64) -> i64 {
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"OrgKey", &&raw[raw.len() - 4..], &security::hash_key(&raw), &db::now()],
    )
}

pub fn seed_usage(uid: i64, cost: f64, model_name: &str) {
    let mut kw = Row::new();
    kw.insert("user_id".into(), json!(uid));
    kw.insert("model".into(), json!(model_name));
    kw.insert("provider".into(), json!("t"));
    kw.insert("cost".into(), json!(cost));
    kw.insert("status".into(), json!(200));
    kw.insert("prompt_tokens".into(), json!(100));
    kw.insert("completion_tokens".into(), json!(50));
    core::record_usage(kw);
}

pub fn cast(tag: &str) -> Cast {
    common::init_env();
    db::set_setting("billing_mode", "postpaid");
    db::set_setting("org_user_detail", "1");
    let dept_a = model::create(&format!("OrgA {tag}"), None, Some("KS-A")).expect("dept a");
    let dept_child = model::create(&format!("OrgAChild {tag}"), Some(dept_a), None).expect("dept child");
    let dept_b = model::create(&format!("OrgB {tag}"), None, None).expect("dept b");
    let admin = mkuser(tag, "admin", "admin");
    let finance = mkuser(tag, "finance", "finance");
    let mgr_a = mkuser(tag, "mgr", "user");
    let viewer_a = mkuser(tag, "viewer", "user");
    let mem_a = mkuser(tag, "mema", "user");
    let mem_a2 = mkuser(tag, "mema2", "user");
    let mem_b = mkuser(tag, "memb", "user");
    let plain = mkuser(tag, "plain", "user");
    for (uid, did, role) in [(mgr_a, dept_a, "manager"), (viewer_a, dept_child, "viewer")] {
        db::ex("INSERT INTO dept_roles(user_id, department_id, role, created_at) VALUES(?,?,?,?)", &[&uid, &did, &role, &db::now()]);
    }
    model::set_user_dept(mem_a, Some(dept_child), "manual");
    model::set_user_dept(mem_a2, Some(dept_a), "manual");
    model::set_user_dept(mem_b, Some(dept_b), "manual");
    let key_mem_a = mkkey(mem_a);
    let key_mem_b = mkkey(mem_b);
    seed_usage(mem_a, 3.25, "test/org-a");
    seed_usage(mem_a2, 1.0, "test/org-a");
    seed_usage(mem_b, 9.0, "test/org-b-secret");
    Cast { dept_a, dept_child, dept_b, admin, finance, mgr_a, viewer_a, mem_a, mem_a2, mem_b, plain, key_mem_a, key_mem_b }
}

/// Frischer Client, eingeloggt als `email`.
pub async fn login(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert!(r.status() == 303 || r.status() == 200, "Login {email} -> {}", r.status());
    c
}

pub async fn get(c: &reqwest::Client, app: &TestApp, path: &str) -> (u16, String) {
    let r = c.get(app.url(path)).send().await.expect("GET");
    let st = r.status().as_u16();
    (st, r.text().await.unwrap_or_default())
}

pub async fn post(c: &reqwest::Client, app: &TestApp, path: &str, form: &[(&str, &str)]) -> (u16, String) {
    let r = c.post(app.url(path)).form(form).send().await.expect("POST");
    let st = r.status().as_u16();
    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    (st, loc)
}

pub fn csrf(html: &str) -> String {
    if let Some(t) = TestApp::csrf_of(html) {
        return t;
    }
    // Unterseiten ohne POST-Formular (z. B. Viewer-Ansicht) führen das Token im Meta-Tag der Kopfzeile.
    let key = "name=\"csrf\" content=\"";
    let i = html.find(key).expect("csrf im HTML") + key.len();
    html[i..].split('"').next().expect("csrf-wert").to_string()
}

pub fn user_row(uid: i64) -> Row {
    db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user")
}

#[tokio::test]
async fn org_scope_idor() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let c = cast("s1");

    // Ohne Login: Redirect zur Anmeldung, kein /org-Inhalt
    let anon = app.new_client(false);
    let (st, _) = get(&anon, &app, "/org").await;
    assert_eq!(st, 303);

    let mgr = login(&app, &email("s1", "mgr")).await;
    let (st, html) = get(&mgr, &app, "/org").await;
    assert_eq!(st, 200);
    assert!(html.contains("OrgA s1"), "eigene Abteilung sichtbar");
    assert!(!html.contains("OrgB s1"), "fremde Abteilung darf nicht erscheinen");
    assert!(!html.contains("Ohne Abteilung"), "Manager sieht keine Ohne-Abteilung-Karte");
    let (st, _) = get(&mgr, &app, &format!("/org/d/{}", c.dept_b)).await;
    assert_eq!(st, 404, "fremde Abteilung -> 404");
    let (st, _) = get(&mgr, &app, &format!("/org/u/{}", c.mem_b)).await;
    assert_eq!(st, 404, "fremder Nutzer -> 404");
    let (st, html) = get(&mgr, &app, &format!("/org/d/{}", c.dept_child)).await;
    assert_eq!(st, 200);
    assert!(html.contains(&email("s1", "mema")), "Mitglied der Unterabteilung sichtbar");
    let (st, html) = get(&mgr, &app, &format!("/org/u/{}?m=kaputt", c.mem_a)).await;
    assert_eq!(st, 200, "ungültiger Monat fällt auf aktuellen zurück");
    assert!(html.contains("test/org-a"));

    let viewer = login(&app, &email("s1", "viewer")).await;
    let (st, _) = get(&viewer, &app, &format!("/org/d/{}", c.dept_a)).await;
    assert_eq!(st, 404, "Viewer der Unterabteilung sieht die Wurzel nicht");
    let (st, _) = get(&viewer, &app, &format!("/org/d/{}", c.dept_child)).await;
    assert_eq!(st, 200);

    let plain = login(&app, &email("s1", "plain")).await;
    let (st, _) = get(&plain, &app, "/org").await;
    assert_eq!(st, 404, "ohne Rolle kein /org");

    let fin = login(&app, &email("s1", "finance")).await;
    let (st, html) = get(&fin, &app, &format!("/org/d/{}", c.dept_b)).await;
    assert_eq!(st, 200);
    assert!(html.contains(&email("s1", "memb")));
    let (st, html) = get(&fin, &app, "/org").await;
    assert_eq!(st, 200);
    assert!(html.contains("Ohne Abteilung"), "Finanzen sieht zusätzlich „ohne Abteilung“");
}

#[tokio::test]
async fn org_manage_limits_keys_budget_csrf() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let c = cast("s2");
    let mgr = login(&app, &email("s2", "mgr")).await;
    let (_, html) = get(&mgr, &app, &format!("/org/u/{}", c.mem_a)).await;
    let t = csrf(&html);

    // Limits setzen (eigenes Mitglied)
    let (st, loc) = post(&mgr, &app, &format!("/org/u/{}/limits", c.mem_a),
        &[("csrf", &t), ("monthly_cost_limit", "5"), ("monthly_token_limit", "12345")]).await;
    assert_eq!(st, 303, "{loc}");
    let u = user_row(c.mem_a);
    assert_eq!(u.opt_f64("monthly_cost_limit"), Some(5.0));
    assert_eq!(u.opt_i64("monthly_token_limit"), Some(12345));

    // Fremdes Mitglied: 404, DB unverändert
    let (st, _) = post(&mgr, &app, &format!("/org/u/{}/limits", c.mem_b),
        &[("csrf", &t), ("monthly_cost_limit", "7"), ("monthly_token_limit", "5")]).await;
    assert_eq!(st, 404);
    assert_eq!(user_row(c.mem_b).opt_f64("monthly_cost_limit"), None);

    // Ohne CSRF: 403
    let (st, _) = post(&mgr, &app, &format!("/org/u/{}/limits", c.mem_a),
        &[("monthly_cost_limit", "8"), ("monthly_token_limit", "")]).await;
    assert_eq!(st, 403);
    assert_eq!(user_row(c.mem_a).opt_f64("monthly_cost_limit"), Some(5.0));

    // Zu groß: Fehler-Redirect, unverändert (Kosten-Limit 0–1e6)
    let (st, loc) = post(&mgr, &app, &format!("/org/u/{}/limits", c.mem_a),
        &[("csrf", &t), ("monthly_cost_limit", "2000000"), ("monthly_token_limit", "")]).await;
    assert_eq!(st, 303);
    assert!(loc.contains("err="), "{loc}");
    assert_eq!(user_row(c.mem_a).opt_f64("monthly_cost_limit"), Some(5.0));

    // Viewer darf nichts ändern
    let viewer = login(&app, &email("s2", "viewer")).await;
    let (_, html) = get(&viewer, &app, &format!("/org/u/{}", c.mem_a)).await;
    let tv = csrf(&html);
    let (st, _) = post(&viewer, &app, &format!("/org/u/{}/limits", c.mem_a),
        &[("csrf", &tv), ("monthly_cost_limit", "9"), ("monthly_token_limit", "")]).await;
    assert_eq!(st, 403);
    assert_eq!(user_row(c.mem_a).opt_f64("monthly_cost_limit"), Some(5.0));

    // Finanzen: Budgets ja, Mitglieder-Limits nein
    let fin = login(&app, &email("s2", "finance")).await;
    let (_, html) = get(&fin, &app, &format!("/org/u/{}", c.mem_a)).await;
    let tf = csrf(&html);
    let (st, _) = post(&fin, &app, &format!("/org/u/{}/limits", c.mem_a),
        &[("csrf", &tf), ("monthly_cost_limit", "9"), ("monthly_token_limit", "")]).await;
    assert_eq!(st, 403);
    assert_eq!(user_row(c.mem_a).opt_f64("monthly_cost_limit"), Some(5.0));

    // Key-Sperre durch Manager
    let (st, _) = post(&mgr, &app, &format!("/org/keys/{}/toggle", c.key_mem_a), &[("csrf", &t)]).await;
    assert_eq!(st, 303);
    let k = db::q1("SELECT org_disabled FROM api_keys WHERE id=?", &[&c.key_mem_a]).expect("key");
    assert!(k.bool("org_disabled"));
    let (st, _) = post(&mgr, &app, &format!("/org/keys/{}/toggle", c.key_mem_a), &[("csrf", &t)]).await;
    assert_eq!(st, 303);
    let k = db::q1("SELECT org_disabled FROM api_keys WHERE id=?", &[&c.key_mem_a]).expect("key");
    assert!(!k.bool("org_disabled"));
    // Fremder Key: 404, unverändert
    let (st, _) = post(&mgr, &app, &format!("/org/keys/{}/toggle", c.key_mem_b), &[("csrf", &t)]).await;
    assert_eq!(st, 404);
    let k = db::q1("SELECT org_disabled FROM api_keys WHERE id=?", &[&c.key_mem_b]).expect("key");
    assert!(!k.bool("org_disabled"));

    // Budget durch Finanzen setzen
    let (_, html) = get(&fin, &app, &format!("/org/d/{}", c.dept_a)).await;
    let tf2 = csrf(&html);
    let (st, loc) = post(&fin, &app, &format!("/org/d/{}/budget", c.dept_a),
        &[("csrf", &tf2), ("monthly_cost_limit", "42.5"), ("monthly_token_limit", "999"), ("budget_warn_pct", "70"), ("cost_center", "KS-NEU")]).await;
    assert_eq!(st, 303, "{loc}");
    let d = model::get(c.dept_a).expect("dept");
    assert_eq!(d.opt_f64("monthly_cost_limit"), Some(42.5));
    assert_eq!(d.opt_i64("monthly_token_limit"), Some(999));
    assert_eq!(d.i64("budget_warn_pct"), 70);
    assert_eq!(d.str("cost_center"), "KS-NEU");

    // Manager: fremde Abteilung 404, eigene ohne Budget-Recht 403
    let (_, html) = get(&mgr, &app, &format!("/org/d/{}", c.dept_a)).await;
    let tm = csrf(&html);
    let (st, _) = post(&mgr, &app, &format!("/org/d/{}/budget", c.dept_b),
        &[("csrf", &tm), ("monthly_cost_limit", "1"), ("monthly_token_limit", ""), ("budget_warn_pct", "80"), ("cost_center", "")]).await;
    assert_eq!(st, 404);
    assert_eq!(model::get(c.dept_b).expect("b").opt_f64("monthly_cost_limit"), None);
    let (st, _) = post(&mgr, &app, &format!("/org/d/{}/budget", c.dept_a),
        &[("csrf", &tm), ("monthly_cost_limit", "1"), ("monthly_token_limit", ""), ("budget_warn_pct", "80"), ("cost_center", "")]).await;
    assert_eq!(st, 403);
    assert_eq!(model::get(c.dept_a).expect("a").opt_f64("monthly_cost_limit"), Some(42.5));

    // Ungültige Warnschwelle bei Finanzen: Fehler, unverändert
    let (st, loc) = post(&fin, &app, &format!("/org/d/{}/budget", c.dept_a),
        &[("csrf", &tf2), ("monthly_cost_limit", "42.5"), ("monthly_token_limit", "999"), ("budget_warn_pct", "0"), ("cost_center", "KS-NEU")]).await;
    assert_eq!(st, 303);
    assert!(loc.contains("err="), "{loc}");
    assert_eq!(model::get(c.dept_a).expect("a").i64("budget_warn_pct"), 70);
}
