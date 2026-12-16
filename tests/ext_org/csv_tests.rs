//! CSV-Export (Umfang, Datenschutz ohne Personen, Injektion) und Einzelauswertung-Schalter.

use llmrouter::core;
use llmrouter::db;

use crate::common::TestApp;
use crate::{cast, email, fix, get, login, seed_usage};

#[tokio::test]
async fn org_detail_off_no_person_costs() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let c = cast("s3");
    db::set_setting("org_user_detail", "0");
    let mgr = login(&app, &email("s3", "mgr")).await;
    let (st, html) = get(&mgr, &app, &format!("/org/d/{}", c.dept_child)).await;
    assert_eq!(st, 200);
    assert!(html.contains("Einzelauswertung ausgeschaltet"), "Hinweis muss sichtbar sein");
    assert!(!html.contains(&email("s3", "mema")), "keine Personen-E-Mails bei ausgeschalteter Einzelauswertung");
    let (st, _) = get(&mgr, &app, &format!("/org/u/{}", c.mem_a)).await;
    assert_eq!(st, 404, "Einzelansicht aus -> 404 für Manager");

    let m = core::month_of(None);
    let (st, body) = get(&mgr, &app, &format!("/org/export.csv?m={m}")).await;
    assert_eq!(st, 200);
    assert!(!body.contains(&email("s3", "mema")), "CSV ohne Personen bei Schalter aus");
    assert!(body.contains("Abteilung;Kostenstelle;Modell;"), "CSV-Kopf ohne Personen-Spalten");

    // Finanzen/Admin sehen weiterhin Einzelpersonen
    let fin = login(&app, &email("s3", "finance")).await;
    let (st, html) = get(&fin, &app, &format!("/org/u/{}", c.mem_a)).await;
    assert_eq!(st, 200);
    assert!(html.contains("test/org-a"));
    db::set_setting("org_user_detail", "1");
}

#[tokio::test]
async fn org_csv_scope_and_injection() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let c = cast("s4");
    seed_usage(c.mem_a, 1.0, "=org-evil");
    let m = core::month_of(None);
    let mgr = login(&app, &email("s4", "mgr")).await;

    let r = mgr.get(app.url(&format!("/org/export.csv?m={m}"))).send().await.expect("export");
    assert_eq!(r.status().as_u16(), 200);
    let disp = r.headers().get("content-disposition").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(disp.contains("attachment"), "{disp}");
    let bytes = r.bytes().await.expect("bytes");
    assert_eq!(&bytes[..3], b"\xef\xbb\xbf", "UTF-8-BOM");
    let body = String::from_utf8_lossy(&bytes).to_string();
    assert!(body.contains("Abteilung;Kostenstelle;E-Mail;Name;Modell;Requests;Prompt-Tokens;Completion-Tokens;Kosten USD;Kosten EUR"), "Kopfzeile");
    assert!(body.contains(&email("s4", "mema")), "eigenes Mitglied im Export");
    assert!(!body.contains(&email("s4", "memb")), "fremdes Mitglied nicht im Export");
    assert!(!body.contains("org-b-secret"), "fremdes Modell nicht im Export");
    assert!(body.contains("'=org-evil"), "CSV-Injektion mit ' entschärft: {body}");
    assert!(body.contains("KS-A"), "Kostenstelle im Export");

    // Abteilungs-Filter fremd -> 404, eigen -> nur diese Abteilung
    let (st, _) = get(&mgr, &app, &format!("/org/export.csv?m={m}&d={}", c.dept_b)).await;
    assert_eq!(st, 404);
    let (_, body) = get(&mgr, &app, &format!("/org/export.csv?m={m}&d={}", c.dept_child)).await;
    assert!(body.contains(&email("s4", "mema")));
    assert!(!body.contains(&email("s4", "mema2")), "Unterabteilungs-Export ohne Wurzel-Mitglied");

    // Finanzen sieht alles
    let fin = login(&app, &email("s4", "finance")).await;
    let (_, body) = get(&fin, &app, &format!("/org/export.csv?m={m}")).await;
    assert!(body.contains(&email("s4", "memb")));
    assert!(body.contains("org-b-secret"));
}

/// Datenschutz-Modus: zu kleine Abteilungen ohne Zahlen (Summe = Einzelperson), keine Personen-Aktionen.
#[tokio::test]
async fn org_privacy_min_group_masks_small_departments() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    let c = cast("s9");
    db::set_setting("org_user_detail", "0");
    db::set_setting("org_min_group", "3");
    let mgr = login(&app, &email("s9", "mgr")).await;

    let (st, html) = get(&mgr, &app, "/org").await;
    assert_eq!(st, 200);
    assert!(html.contains("zu wenige für eine Auswertung"), "kleine Abteilungen verdeckt");
    assert!(html.contains("deshalb auch keine Gesamtsumme"), "Gesamtsumme verdeckt");
    let (st, html) = get(&mgr, &app, &format!("/org/d/{}", c.dept_child)).await;
    assert_eq!(st, 200);
    assert!(html.contains("nicht ausgewertet"), "Detailseite verdeckt");
    assert!(!html.contains("test/org-a"), "keine Top-Modelle einer Ein-Personen-Abteilung");

    let m = core::month_of(None);
    let (_, body) = get(&mgr, &app, &format!("/org/export.csv?m={m}")).await;
    assert!(!body.contains("test/org-a"), "CSV ohne Zeilen kleiner Abteilungen: {body}");
    assert!(body.contains("ausgelassen"), "Hinweis auf ausgelassene Zeilen");

    // Personen-Aktionen wie die Personen-Ansicht: 404
    let tok = crate::csrf(&get(&mgr, &app, "/org").await.1);
    let (st, _) = crate::post(&mgr, &app, &format!("/org/u/{}/limits", c.mem_a), &[("csrf", &tok), ("monthly_cost_limit", "1")]).await;
    assert_eq!(st, 404, "Limits setzen ohne Einzelauswertung");
    let (st, _) = crate::post(&mgr, &app, &format!("/org/keys/{}/toggle", c.key_mem_a), &[("csrf", &tok)]).await;
    assert_eq!(st, 404, "Key sperren ohne Einzelauswertung");

    // Schwelle aus → Zahlen wieder sichtbar
    db::set_setting("org_min_group", "0");
    let (_, html) = get(&mgr, &app, &format!("/org/d/{}", c.dept_child)).await;
    assert!(html.contains("test/org-a"), "ohne Schwelle wieder Top-Modelle");
    db::set_setting("org_user_detail", "1");
    db::set_setting("org_min_group", "3");
}
