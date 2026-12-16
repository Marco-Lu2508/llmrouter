//! Provider anlegen/ändern/ausblenden, Import, Zeittarif-Preset, tie_prefer (Gegenstücke zu tests/test_app.py).
use llmrouter::db::{self, RowExt};

use crate::fix;
use crate::h::*;

#[tokio::test]
async fn test_admin_setup_providers_and_import() {
    let _g = fix::serial().await;
    let app = crate::common::TestApp::spawn().await;
    reset_db();
    let up = upstream().await;
    let (c, t) = admin(&app).await;
    let r = post(&c, &app, "/admin/providers", &[("csrf", "falsch"), ("name", "x"), ("base_url", "http://x")]).await;
    assert_eq!(st(&r), 403);
    let an_url = format!("{}/an/v1", up.base);
    let oa_url = format!("{}/oa/v1", up.base);
    let down_url = format!("{}/down/v1", up.base);
    post(&c, &app, "/admin/providers", &[("csrf", &t), ("name", "anthropic"), ("label", "Anthropic"), ("type", "anthropic"), ("base_url", &an_url), ("api_key", "***"), ("stream_usage", "1")]).await;
    post(&c, &app, "/admin/providers", &[("csrf", &t), ("name", "openai"), ("label", "OpenAI"), ("type", "openai"), ("base_url", &oa_url), ("api_key", "sk-oa-secret"), ("stream_usage", "1")]).await;
    post(&c, &app, "/admin/providers", &[("csrf", &t), ("name", "kaputt"), ("type", "openai"), ("base_url", &down_url), ("api_key", "k-123456")]).await;
    let page = text(&c, &app, "/admin/providers").await;
    assert!(!page.contains("***") && page.contains("…cret"), "Key-Hint fehlt/Klartext");
    let enc = db::q1("SELECT api_key_enc FROM providers WHERE name='anthropic'", &[]).expect("anthropic");
    assert!(!enc.str("api_key_enc").contains("sk-ant"));

    let an = db::q1("SELECT id FROM providers WHERE name='anthropic'", &[]).expect("an").i64("id");
    let oa = db::q1("SELECT id FROM providers WHERE name='openai'", &[]).expect("oa").i64("id");
    let imp = text(&c, &app, &format!("/admin/providers/{an}/import")).await;
    assert!(imp.contains("anthropic/claude-sonnet-4.5") && imp.contains("✓ Katalog"), "Datum-Suffix normalisiert → Katalog-Treffer");
    let cid = "claude-sonnet-4-5-20250929";
    let (s1, s2, s3, s4, s5) = (format!("slug::{cid}"), format!("pin::{cid}"), format!("pout::{cid}"), format!("ctx::{cid}"), format!("max::{cid}"));
    post(&c, &app, &format!("/admin/providers/{an}/import"), &[("csrf", &t), ("mid", cid), (&s1, "anthropic/claude-sonnet-4.5"),
        (&s2, "3"), (&s3, "15"), (&s4, "1000000"), (&s5, "64000")]).await;
    let imp = text(&c, &app, &format!("/admin/providers/{oa}/import")).await;
    assert!(imp.contains("+ Provider zu bestehendem Modell"));
    post(&c, &app, &format!("/admin/providers/{oa}/import"), &[("csrf", &t),
        ("mid", "gpt-x"), ("mid", "claude-sonnet-4-5"), ("mid", "text-embedding-3-small"),
        ("slug::gpt-x", "openai/gpt-x"), ("pin::gpt-x", "1"), ("pout::gpt-x", "2"),
        ("slug::claude-sonnet-4-5", "anthropic/claude-sonnet-4.5"), ("pin::claude-sonnet-4-5", "4"), ("pout::claude-sonnet-4-5", "16"),
        ("slug::text-embedding-3-small", "openai/text-embedding-3-small"), ("pin::text-embedding-3-small", "0.02")]).await;
    let m = db::q1("SELECT * FROM models WHERE slug='anthropic/claude-sonnet-4.5'", &[]).expect("Modell");
    assert_eq!(m.str("description"), "Bestes Coding-Modell.");
    assert!(m.str("input_modalities").contains("image"));
    assert_eq!(db::q1("SELECT COUNT(*) n FROM routes WHERE model_id=?", &[&m.i64("id")]).unwrap().i64("n"), 2);
    // kaputter Provider als zusätzliche, billigste Route vor gpt-x
    let gx = db::q1("SELECT id FROM models WHERE slug='openai/gpt-x'", &[]).expect("gpt-x").i64("id");
    let kp = db::q1("SELECT id FROM providers WHERE name='kaputt'", &[]).expect("kaputt").i64("id");
    post(&c, &app, &format!("/admin/models/{gx}/routes"), &[("csrf", &t), ("provider_id", &kp.to_string()), ("upstream_model", "gpt-x"), ("price_in", "0.1"), ("price_out", "0.1")]).await;
    assert_eq!(db::q1("SELECT COUNT(*) n FROM routes WHERE model_id=?", &[&gx]).unwrap().i64("n"), 2);
}

#[tokio::test]
async fn test_import_skips_zero_price() {
    let _g = fix::serial().await;
    let app = crate::common::TestApp::spawn().await;
    reset_db();
    fix::provider("openai", "openai", "http://127.0.0.1:9/oa/v1", "sk-oa-secret");
    let (c, t) = admin(&app).await;
    let pid = db::q1("SELECT id FROM providers WHERE name='openai'", &[]).expect("openai").i64("id");
    let r = post(&c, &app, &format!("/admin/providers/{pid}/import"), &[("csrf", &t), ("mid", "gratis-x"), ("slug::gratis-x", "x/gratis-x"),
        ("pin::gratis-x", "0"), ("pout::gratis-x", "0")]).await;
    let l = loc(&r);
    assert!(l.contains("ohne%20Preis") || l.contains("ohne Preis"), "{l}");
    assert!(db::q1("SELECT 1 FROM models WHERE slug='x/gratis-x'", &[]).is_none());
}

#[tokio::test]
async fn test_import_many_fields() {
    let _g = fix::serial().await;
    let app = crate::common::TestApp::spawn().await;
    reset_db();
    fix::provider("openai", "openai", "http://127.0.0.1:9/oa/v1", "sk-oa-secret");
    ensure_users(&app).await;
    let c = login(&app, ADMIN).await;
    let pid = db::q1("SELECT id FROM providers ORDER BY id LIMIT 1", &[]).expect("Provider").i64("id");
    let t = csrf(&text(&c, &app, "/admin/providers").await);
    let mut data: Vec<(String, String)> = vec![("csrf".into(), t), ("margin".into(), "0".into())];
    for i in 0..200 {
        // 200 Zeilen × 6 Felder > 1000
        for k in ["slug", "name", "ctx", "maxout", "pin", "pout"] {
            data.push((format!("{k}::m{i}"), "1".into()));
        }
    }
    let r = c.post(app.url(&format!("/admin/providers/{pid}/import"))).form(&data).send().await.expect("POST");
    assert_eq!(st(&r), 303, "{} {}", st(&r), data.len());
}
