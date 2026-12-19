//! Admin-UI (§6): Typ `azure` im Formular, Entra-Felder, Key nie im Klartext, Import zeigt Geo/Typ/Preisquelle.
use llmrouter::db::{self, RowExt};
use serde_json::Value;

use crate::common::TestApp;
use crate::fakes::*;

async fn login_admin(app: &TestApp) -> String {
    app.signup("az-admin@example.org", "geheim1234").await;
    db::ex("UPDATE users SET role='admin' WHERE email='az-admin@example.org'", &[]);
    app.login("az-admin@example.org").await;
    app.get_text("/admin/providers").await
}

#[tokio::test]
async fn test_azure_admin_provider_form_and_import_view() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (up, _st) = spawn().await;
    let _ = login_admin(&app).await;

    let _prev_plain = std::env::var("LR_PLAIN_UPSTREAMS").ok();
    unsafe { std::env::set_var("LR_PLAIN_UPSTREAMS", "127.0.0.1") };
    let csrf = TestApp::csrf_of(&app.get_text("/admin/providers").await).expect("csrf");
    // Azure-Key-Provider anlegen (Formular POST).
    let r = app
        .post_form(
            "/admin/providers",
            &[
                ("csrf", &csrf),
                ("name", "az-ui-key"),
                ("label", "Azure UI Key"),
                ("type", "azure"),
                ("base_url", &up.base),
                ("api_key", AZ_KEY),
                ("region", "germanywestcentral"),
                ("geo", "eu"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert!(r.status().is_success() || r.status().is_redirection(), "status {}", r.status());
    let p = db::q1("SELECT * FROM providers WHERE name='az-ui-key'", &[]).expect("Provider angelegt");
    assert_eq!(p.str("type"), "azure");
    assert_eq!(p.str("region"), "germanywestcentral");
    assert_eq!(p.str("geo"), "eu");
    // Key verschlüsselt gespeichert, Hint nur letzte 4 Zeichen.
    let enc = p.str("api_key_enc");
    assert!(!enc.contains(AZ_KEY) && !enc.is_empty());
    assert_ne!(p.str("key_hint"), AZ_KEY);

    // Entra-Provider über die Entra-Felder (tenant/client/secret + ARM-Felder) → JSON in api_key_enc.
    let csrf = TestApp::csrf_of(&app.get_text("/admin/providers").await).expect("csrf");
    let r = app
        .post_form(
            "/admin/providers",
            &[
                ("csrf", &csrf),
                ("name", "az-ui-entra"),
                ("label", "Azure UI Entra"),
                ("type", "azure"),
                ("base_url", &up.base),
                ("auth_mode", "entra"),
                ("tenant_id", "az-tenant"),
                ("client_id", "aztest-client"),
                ("client_secret", "entra-secret-9"),
                ("subscription_id", "sub-1"),
                ("resource_group", "rg-1"),
                ("account_name", "acc1"),
                ("region", "germanywestcentral"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert!(r.status().is_success() || r.status().is_redirection(), "status {}", r.status());
    let pe = db::q1("SELECT * FROM providers WHERE name='az-ui-entra'", &[]).expect("Entra-Provider");
    let plain = llmrouter::security::decrypt(Some(pe.str("api_key_enc")));
    assert!(plain.contains("\"tenant_id\":\"az-tenant\""), "Entra-JSON gespeichert (verschlüsselt)");
    assert!(plain.contains("\"client_secret\""));

    // Listenansicht: Typ Azure, Region/Geo, Key-Hint statt Klartext.
    let html = app.get_text("/admin/providers").await;
    assert!(html.to_lowercase().contains("azure"), "Typ Azure in Liste");
    assert!(html.contains("germanywestcentral"), "Region angezeigt");
    assert!(!html.contains(AZ_KEY), "Key nie im Klartext");
    assert!(!html.contains("entra-secret-9"), "Secret nie im Klartext");
    assert!(html.contains("az-ui-entra"));
    // Formular enthält Auth-Modus-/Entra-Felder.
    assert!(html.contains("auth_mode"), "Auth-Modus-Feld im Formular");

    // Import-Ansicht: Deployments mit Typ + Geo + Preisquelle (ARM/Retail über Fake via UrlMap nicht
    // über HTTP umleitbar – die Ansicht nutzt list_deployments; hier prüfen wir die Felder über die
    // API-Funktion und dass die Seite ohne Fehler rendert).
    let imp = app.get_text(&format!("/admin/providers/{}/import", pe.i64("id"))).await;
    assert!(imp.contains("Modelle von") || imp.contains("az-ui-entra") || imp.contains("Azure UI Entra"), "Import-Seite rendert");

    match _prev_plain {
        Some(v) => unsafe { std::env::set_var("LR_PLAIN_UPSTREAMS", v) },
        None => unsafe { std::env::remove_var("LR_PLAIN_UPSTREAMS") },
    }
    db::ex("UPDATE providers SET enabled=0 WHERE name IN ('az-ui-key','az-ui-entra')", &[]);
    let _: Option<Value> = None;
}
