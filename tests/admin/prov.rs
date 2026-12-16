//! Provider-Tests: Zeittarif-Preset, Toggle/Löschen, tie_prefer (Gegenstücke zu tests/test_app.py).
use llmrouter::core::routing::{OrderOpts, order_routes, routes_for};
use llmrouter::db::{self, RowExt};

use crate::common::TestApp;
use crate::fix;
use crate::h::*;

#[tokio::test]
async fn test_deepseek_preset_sets_peak() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let (c, t) = admin(&app).await;
    post(&c, &app, "/admin/providers", &[("csrf", &t), ("name", "deepseek"), ("label", "DeepSeek"), ("type", "openai"),
        ("base_url", "http://127.0.0.1:9/oa/v1"), ("api_key", "x")]).await;
    let p = db::q1("SELECT * FROM providers WHERE name='deepseek'", &[]).expect("Provider");
    let tp = llmrouter::core::timepricing::parse_time_pricing(&serde_json::Value::String(p.str("time_pricing").to_string())).expect("Zeittarif");
    assert_eq!(tp.f64("factor"), 2.0);
    let id = p.i64("id").to_string();
    let r = post(&c, &app, "/admin/providers", &[("csrf", &t), ("id", &id), ("name", "deepseek"), ("base_url", "http://127.0.0.1:9/oa/v1"),
        ("enabled", "1"), ("time_pricing", "kaputt")]).await;
    assert!(loc(&r).contains("err="), "{}", loc(&r));
    assert!(text(&c, &app, "/admin/providers").await.contains("Zeittarif"));
}

#[tokio::test]
async fn test_provider_toggle_and_delete() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let (c, t) = admin(&app).await;
    post(&c, &app, "/admin/providers", &[("csrf", &t), ("name", "wegdamit"), ("type", "openai"), ("base_url", "http://127.0.0.1:9/oa/v1"), ("api_key", "x")]).await;
    let pid = db::q1("SELECT id FROM providers WHERE name='wegdamit'", &[]).expect("Provider").i64("id");
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('wegdamit/x','X','wegdamit',1,0)", &[]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'x',1,1,1)", &[&mid, &pid]);
    let h = text(&c, &app, "/admin/providers").await;
    assert!(h.contains(&format!("id=\"pedit{pid}\"")) && h.contains(&format!("/admin/providers/{pid}/delete")));
    post(&c, &app, &format!("/admin/providers/{pid}/toggle"), &[("csrf", &t)]).await;
    assert_eq!(db::q1("SELECT enabled FROM providers WHERE id=?", &[&pid]).unwrap().i64("enabled"), 0);
    assert_eq!(st(&post(&c, &app, &format!("/admin/providers/{pid}/delete"), &[("csrf", "falsch")]).await), 403);
    post(&c, &app, &format!("/admin/providers/{pid}/delete"), &[("csrf", &t)]).await;
    assert!(db::q1("SELECT 1 FROM providers WHERE id=?", &[&pid]).is_none());
    assert!(db::q1("SELECT 1 FROM models WHERE slug='wegdamit/x'", &[]).is_none());
}

fn order(mid: i64) -> Vec<String> {
    let o = OrderOpts { sort: Some("price"), ..Default::default() };
    order_routes(routes_for(mid, None, None), &o).0.into_iter().map(|r| r.pname).collect()
}

/// Gleicher Preis → Provider mit tie_prefer zuerst; billiger gewinnt immer; Float-Rauschen = gleich.
#[tokio::test]
async fn test_tie_prefer_on_equal_price() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    reset_db();
    let (c, _t0) = admin(&app).await;
    let now = fix::now();
    let a = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('tie-a','A','openai','http://a/v1','x',1,?)", &[&now]);
    let t = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('tie-abo','Abo','openai','http://t/v1','x',1,?)", &[&now]);
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('qwen/tie-x','Tie X','qwen',1,?)", &[&now]);
    let ra = db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'x',0.32,1.28,1)", &[&mid, &a]);
    let rt = db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'x',0.32000000000000006,1.28,1)", &[&mid, &t]);
    llmrouter::core::reset_caches();
    assert_eq!(order(mid), ["tie-a", "tie-abo"]); // ohne Flag: ältere Route zuerst
    let page = text(&c, &app, "/admin/providers").await;
    assert!(page.contains("name=\"tie_prefer\"") && page.contains("data-tie=\"1\""));
    let tid = t.to_string();
    let mut f: Vec<(&str, &str)> = vec![("csrf", ""), ("id", &tid), ("name", "tie-abo"), ("label", "Abo"), ("type", "openai"), ("base_url", "http://t/v1"),
        ("token_field", "max_tokens"), ("enabled", "1"), ("tie_prefer", "1"), ("batch_api", "local"), ("batch_factor", "1")];
    let tok = csrf(&page);
    f[0].1 = &tok;
    post(&c, &app, "/admin/providers", &f).await;
    assert_eq!(db::q1("SELECT tie_prefer FROM providers WHERE id=?", &[&t]).unwrap().i64("tie_prefer"), 1);
    llmrouter::core::reset_caches();
    assert_eq!(order(mid), ["tie-abo", "tie-a"]); // gleich teuer (trotz Float-Rauschen) → Abo zuerst
    assert!(text(&c, &app, "/admin/providers").await.contains("bevorzugt bei gleichem Preis"));
    db::ex("UPDATE routes SET price_in=0.31 WHERE id=?", &[&ra]);
    llmrouter::core::reset_caches();
    assert_eq!(order(mid), ["tie-a", "tie-abo"]); // anderer Provider billiger → der gewinnt
    db::ex("UPDATE routes SET price_in=0.32, priority=-1 WHERE id=?", &[&ra]);
    llmrouter::core::reset_caches();
    assert_eq!(order(mid), ["tie-a", "tie-abo"]); // explizite Routen-Prio schlägt den Provider-Vorzug
    db::ex("UPDATE routes SET priority=0 WHERE id=?", &[&ra]);
    llmrouter::core::reset_caches();
    let o = OrderOpts { sort: Some("price"), ..Default::default() };
    assert_eq!(order_routes(routes_for(mid, None, None), &o).0[0].route_id, rt);
    let tbl = llmrouter::stats::model_routes_table(mid, "p50", "price", None);
    assert_eq!(tbl[0]["r"]["pname"], "tie-abo"); // Modellseite zeigt dieselbe Reihenfolge
    let fl: Vec<(&str, &str)> = f.iter().copied().filter(|(k, _)| *k != "tie_prefer").collect();
    post(&c, &app, "/admin/providers", &fl).await;
    assert_eq!(db::q1("SELECT tie_prefer FROM providers WHERE id=?", &[&t]).unwrap().i64("tie_prefer"), 0);
}
