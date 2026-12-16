//! Abrechnung, Preisplan, Modell-Merge, Beschreibungen (tests/test_app.py).
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::fix::serial_sync;
use crate::pricing::row;

fn now() -> f64 {
    core::now_ts()
}

#[test]
fn test_scheduled_price_change() {
    let _g = serial_sync();
    let r = row(json!({"price_in": 2.0, "price_out": 10.0, "price_cache_read": 0.1, "price_cache_write": null, "ptype": "openai",
        "price_change_at": 2000.0, "price_in_next": 4.0, "price_out_next": 20.0, "price_cache_read_next": null,
        "long_threshold": 200000, "price_in_long": 4.0, "price_out_long": 18.0}));
    let before = core::effective_prices(&r, 0, Some(1999.0), false, None);
    let after = core::effective_prices(&r, 0, Some(2001.0), false, None);
    assert!(before.f64("in") == 2.0 && after.f64("in") == 4.0 && after.f64("out") == 20.0 && (after.f64("cache_read") - 0.2).abs() < 1e-12);
    assert_eq!(core::effective_prices(&r, 300000, Some(2001.0), false, None).f64("in"), 8.0); // Langer Kontext zieht mit
    let mut r2 = r.clone();
    r2.insert("price_in_next".into(), Value::Null);
    assert_eq!(core::effective_prices(&r2, 0, Some(2001.0), false, None).f64("in"), 2.0);
}

#[test]
fn test_clean_desc() {
    use llmrouter::ui::fmt::clean_desc;
    let d = "Claude Fable 5 is a Mythos-class model from Anthropic, built for autonomous work. It supports text, image, and file inputs with reasoning support and...";
    assert_eq!(clean_desc(d), "Claude Fable 5 is a Mythos-class model from Anthropic, built for autonomous work.");
    assert_eq!(clean_desc("Kurz."), "Kurz.");
    assert!(clean_desc("Ohne Satzende und viel Text dazu aber kein Punkt...").ends_with(" …"));
}

#[test]
fn test_postpaid_billing() {
    let _g = serial_sync();
    let keys = ["billing_mode", "grace_days", "eur_usd"];
    let old: Vec<String> = keys.iter().map(|k| db::get_setting(k)).collect();
    let run = || {
        db::set_setting("billing_mode", "postpaid");
        db::set_setting("eur_usd", "1.25");
        db::set_setting("grace_days", "0");
        db::ex("DELETE FROM users WHERE email='pp@x.de'", &[]);
        let uid = db::ex("INSERT INTO users(email, pw_hash, role, active, created_at) VALUES('pp@x.de','x','user',1,?)", &[&(now() - 90.0 * 86400.0)]);
        let u = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
        assert!(core::access_state(&u).0); // neu, nichts offen
        let (cur, prev) = (core::month_of(None), core::prev_month(&core::month_of(None)));
        let ins = "INSERT INTO usage(ts, month, user_id, model, cost, status) VALUES(?,?,?,'x',?,200)";
        db::ex(ins, &[&now(), &cur, &uid, &5.0f64]);
        assert!(core::access_state(&u).0); // laufender Monat blockiert nie
        db::ex(ins, &[&(now() - 40.0 * 86400.0), &prev, &uid, &2.501f64]);
        let b = core::month_bill(&u, &prev);
        assert!(b.f64("eur") == 2.01 && b.f64("total") == 2.01, "{b:?}"); // 2.501 $ / 1.25 = 2.0008 → aufgerundet
        assert_eq!(core::open_months(&u), vec![prev.clone()]);
        let (ok, why) = core::access_state(&u);
        assert!(!ok && why.contains("noch nicht bezahlt"), "{why}");
        db::set_setting("grace_days", "31");
        assert!(core::access_state(&u).0); // innerhalb der Frist
        db::set_setting("grace_days", "0");
        db::ex("INSERT INTO payments(user_id, month, amount, created_at) VALUES(?,?,?,?)", &[&uid, &prev, &b.f64("total"), &now()]);
        assert!(core::access_state(&u).0 && core::open_months(&u).is_empty());
        db::ex("UPDATE users SET monthly_fee=3 WHERE id=?", &[&uid]);
        let u = db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user");
        let b = core::month_bill(&u, &cur); // MwSt gilt ab Einführungsmonat (= jetzt)
        assert!(b.f64("net") == 4.0 && b.f64("vat_pct") == 19.0 && b.f64("vat") == 0.76 && b.f64("total") == 4.0 + 0.76 + 3.0, "{b:?}");
        assert_eq!(core::month_bill(&u, &prev).f64("vat"), 0.0); // schon gestellte Monate bleiben netto
        assert!(!core::open_months(&u).is_empty()); // Beitrag für ältere Monate offen
        // Aufrunden auf den Cent: nie weniger als 19 %
        db::ex(ins, &[&now(), &cur, &uid, &0.0101f64]);
        let b = core::month_bill(&u, &cur);
        assert!(b.f64("net") == 4.01 && b.f64("vat") == 0.77 && b.f64("vat") >= b.f64("net") * 0.19, "{b:?}");
        db::set_setting("vat_pct", "7,5"); // Komma erlaubt
        assert_eq!(core::month_bill(&u, &cur).f64("vat"), 0.31);
        db::set_setting("vat_pct", "0");
        assert_eq!(core::month_bill(&u, &cur).f64("total"), 4.01 + 3.0);
    };
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    db::set_setting("vat_pct", "19");
    for (k, v) in keys.iter().zip(old) {
        db::set_setting(k, &v);
    }
    if let Err(e) = res {
        std::panic::resume_unwind(e);
    }
}

#[test]
fn test_merge_models() {
    let _g = serial_sync();
    let t = now();
    for (n, p) in [("mm-a", "https://a"), ("mm-b", "https://b")] {
        db::ex("DELETE FROM providers WHERE name=?", &[&n]);
        db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,'openai',?,'x',1,?)", &[&n, &n, &p, &t]);
    }
    let pid = |n: &str| db::q1("SELECT id FROM providers WHERE name=?", &[&n]).expect("prov").i64("id");
    let (p1, p2) = (pid("mm-a"), pid("mm-b"));
    db::ex("DELETE FROM models WHERE slug IN ('x/merge-a','x/merge-b')", &[]);
    let a = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('x/merge-a','A','x',1,?)", &[&t]);
    let b = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('x/merge-b','B','x',1,?)", &[&t]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'up-a',1,2,1)", &[&a, &p1]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'up-b',1,2,1)", &[&b, &p2]);
    // Python nimmt user_id=1; hier eigener Nutzer, damit andere Tests (Rechnungen) keinen Fremdverbrauch sehen
    db::ex("DELETE FROM users WHERE email='mm@x.de'", &[]);
    let mu = db::ex("INSERT INTO users(email, pw_hash, role, active, created_at) VALUES('mm@x.de','x','user',1,?)", &[&t]);
    db::ex("INSERT INTO usage(ts,month,user_id,model,cost,status) VALUES(?,?,?,'x/merge-a',0.5,200)", &[&t, &core::month_of(None), &mu]);
    let (moved, _dropped) = core::models::merge_models(a, b).expect("merge");
    assert!(moved == 1 && db::q1("SELECT 1 FROM models WHERE id=?", &[&a]).is_none());
    assert_eq!(db::q1("SELECT COUNT(*) n FROM routes WHERE model_id=?", &[&b]).expect("n").i64("n"), 2);
    assert!(db::q1("SELECT aliases FROM models WHERE id=?", &[&b]).expect("m").str("aliases").contains("x/merge-a"));
    assert_eq!(core::models::resolve_model("x/merge-a").expect("alias").0.i64("id"), b); // alter Name funktioniert weiter
    assert!(db::q1("SELECT COUNT(*) n FROM usage WHERE model='x/merge-b'", &[]).expect("n").i64("n") >= 1);
}
