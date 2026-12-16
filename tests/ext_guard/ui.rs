//! test_guardrail_ui, test_links_and_docs (nur die Guard-/Realtime-Teile)
use crate::{LOCK, client_for, clear_guardrails, get, k, no_inline, post, setup, u, ADMIN, OTHER, USER};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::gw_guard::effective;
use llmrouter::ui::COOKIE;
use serde_json::Value;

fn csrf(html: &str) -> String {
    crate::TestApp::csrf_of(html).unwrap_or_default()
}

fn row(scope: &str) -> Option<db::Row> {
    db::q1("SELECT * FROM guardrails WHERE scope=?", &[&scope])
}

#[tokio::test]
async fn test_guardrail_ui() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    clear_guardrails();
    let _ = COOKIE;
    let cu = client_for(USER);
    assert_eq!(get(app, &cu, "/admin/guardrails").await.0, 403);
    let (st, html) = get(app, &cu, "/settings/guardrails").await;
    assert!(st == 200 && html.contains("Dein Account") && html.contains("verschärfen"), "{st}");
    no_inline(&html);
    let t = csrf(&html);
    let me = format!("user:{}", env.user);
    assert_eq!(post(app, &cu, "/settings/guardrails/save", &[("csrf", "x"), ("scope", &me)]).await.0, 403);
    post(app, &cu, "/settings/guardrails/save", &[
        ("csrf", &t), ("scope", &me), ("pii_email", "mask"), ("pii_iban", "block"), ("moderation", "inherit"),
        ("blocked_terms", "geheim\nintern"), ("max_input_chars", ""),
    ]).await;
    let r = row(&me).expect("Zeile");
    assert_eq!(r.i64("by_admin"), 0);
    let cfg: Value = serde_json::from_str(r.str("config")).expect("json");
    assert_eq!(cfg["pii"], serde_json::json!({"email": "mask", "iban": "block"}));
    assert_eq!(cfg["blocked_terms"], serde_json::json!(["geheim", "intern"]));
    assert!(cfg.get("moderation").is_none());
    // fremden Key / fremden Account nicht
    let okid = db::q1("SELECT id FROM api_keys WHERE user_id=?", &[&env.other]).expect("key").i64("id");
    let ok_scope = format!("key:{okid}");
    let (_, loc) = post(app, &cu, "/settings/guardrails/save", &[("csrf", &t), ("scope", &ok_scope), ("pii_email", "block")]).await;
    assert!(loc.contains("err=") && row(&ok_scope).is_none(), "{loc}");
    let (_, loc) = post(app, &cu, "/settings/guardrails/save", &[("csrf", &t), ("scope", "global"), ("pii_email", "off")]).await;
    assert!(loc.contains("err="), "{loc}");
    // eigener Key
    let own = format!("key:{}", env.ukey_id);
    post(app, &cu, "/settings/guardrails/save", &[("csrf", &t), ("scope", &own), ("pii_secret", "block")]).await;
    let e = effective(Some(&u(env.user)), Some(&k(env.ukey_id)));
    let got: Vec<(&str, &str)> = e.pii.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    for want in [("email", "mask"), ("iban", "block"), ("secret", "block")] {
        assert!(got.contains(&want), "{got:?}");
    }
    assert_eq!(got.len(), 3);
    // Admin
    let ca = client_for(ADMIN);
    let (st, a) = get(app, &ca, "/admin/guardrails").await;
    assert!(st == 200 && a.contains("gwuser@example.org") && a.contains("Nutzer (nur strenger)"), "{st}");
    no_inline(&a);
    let t = csrf(&a);
    post(app, &ca, "/admin/guardrails/save", &[("csrf", &t), ("scope", "global"), ("pii_phone", "mask"), ("moderation", "off")]).await;
    assert_eq!(effective(None, None).pii.get("phone").map(String::as_str), Some("mask"));
    let target = me.clone();
    post(app, &ca, "/admin/guardrails/save", &[("csrf", &t), ("scope", "new"), ("target", &target), ("pii_email", "off"), ("moderation", "inherit")]).await;
    let r = row(&me).expect("Zeile");
    assert_eq!(r.i64("by_admin"), 1);
    let cfg: Value = serde_json::from_str(r.str("config")).expect("json");
    assert_eq!(cfg["pii"], serde_json::json!({"email": "off"}));
    let (_, loc) = post(app, &ca, "/admin/guardrails/save", &[("csrf", &t), ("scope", "new"), ("target", "user:999999")]).await;
    assert!(loc.contains("err="), "{loc}");
    // Nutzer darf Admin-Override nicht ändern/löschen
    let (_, html) = get(app, &cu, "/settings/guardrails").await;
    let t2 = csrf(&html);
    assert!(html.contains("Admin eigene Guardrails"));
    let (_, loc) = post(app, &cu, "/settings/guardrails/save", &[("csrf", &t2), ("scope", &me), ("pii_email", "block")]).await;
    assert!(loc.contains("err="), "{loc}");
    let (_, loc) = post(app, &cu, "/settings/guardrails/delete", &[("csrf", &t2), ("scope", &me)]).await;
    assert!(loc.contains("err=") && row(&me).is_some(), "{loc}");
    let (_, loc) = post(app, &cu, "/settings/guardrails/delete", &[("csrf", &t2), ("scope", &own)]).await;
    assert!(loc.contains("msg="), "{loc}");
    let (_, a) = get(app, &ca, "/admin/guardrails").await;
    let t = csrf(&a);
    post(app, &ca, "/admin/guardrails/delete", &[("csrf", &t), ("scope", &me)]).await;
    assert!(row(&me).is_none());
    post(app, &ca, "/admin/guardrails/moderation", &[("csrf", &t), ("provider", "gw-privat")]).await;
    assert_eq!(db::get_setting("gw_moderation_provider"), "gw-openai"); // private Provider nicht wählbar
    post(app, &ca, "/admin/guardrails/moderation", &[("csrf", &t), ("provider", "gw-openai")]).await;
    let _ = OTHER;
    clear_guardrails();
}

#[tokio::test]
async fn test_links_and_docs() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let app = &env.app;
    let ca = client_for(ADMIN);
    // /admin gehört zu w6-admin (Stub) – die Navigation steht auf jeder Admin-Seite
    let (_, a) = get(app, &ca, "/admin/guardrails").await;
    for u in ["/admin/guardrails", "/admin/mcp", "/admin/realtime"] {
        assert!(a.contains(&format!("href=\"{u}\"")), "{u}");
    }
    for p in ["/admin/guardrails", "/admin/realtime", "/settings/guardrails"] {
        let (st, h) = get(app, &ca, p).await;
        assert_eq!(st, 200, "{p}");
        no_inline(&h);
    }
}
