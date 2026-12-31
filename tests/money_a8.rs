//! Regressionstests Workstream money (Audit 8): H5, H10, M4, M15, Stripe-Idempotenz, SEPA-Pfad,
//! plus eigene Funde (negative Erstattung, Preiswechsel Schreibpreis, doppelte Reservierungslücken).
mod common;

use common::{TestApp, init_env};
use hmac::{Hmac, KeyInit, Mac};
use llmrouter::bedrock;
use llmrouter::core::fees::estimate_fee;
use llmrouter::core::{Route, prices};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::payment_providers::{self, PpHdr};
use llmrouter::media_api::bill::reserve;
use llmrouter::proxy::billing::an_fees;
use llmrouter::security;
use serde_json::{Value, json};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn hmac_hex(secret: &str, data: &[u8]) -> String {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    m.update(data);
    hex::encode(m.finalize().into_bytes())
}

fn stripe_sig(secret: &str, payload: &[u8]) -> String {
    let now = db::now() as i64;
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    m.update(format!("{now}.").as_bytes());
    m.update(payload);
    format!("t={now},v1={}", hex::encode(m.finalize().into_bytes()))
}

// Saubere Helfer (echte Insert-Syntax):
fn user(email: &str, role: &str) -> i64 {
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &security::hash_password(common::PW), &role, &db::now()],
    )
}
fn key(uid: i64, limit: Option<f64>) -> i64 {
    let lim: Option<f64> = limit;
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, limit_cost, created_at) VALUES(?,'t','test',?,1,?,?)",
        &[&uid, &security::hash_key(&format!("k-{uid}-{limit:?}")), &lim, &db::now()],
    )
}
fn get_user(uid: i64) -> llmrouter::db::Row { db::q1("SELECT * FROM users WHERE id=?", &[&uid]).unwrap() }
fn get_key(kid: i64) -> llmrouter::db::Row { db::q1("SELECT * FROM api_keys WHERE id=?", &[&kid]).unwrap() }

#[tokio::test]
async fn stripe_session_idempotency_and_old_event_alias() {
    init_env();
    let app = TestApp::spawn().await;
    let secret = "whsec-money-a8";
    db::set_setting("stripe_webhook_secret_enc", &security::encrypt(secret));
    let uid = user("stripe-a8@example.org", "user");
    let mk = |evt: &str, typ: &str| {
        let body = serde_json::to_vec(&json!({
            "id": evt, "type": typ,
            "data": {"object": {"id": "cs_test_a8", "payment_intent": "pi_a8", "payment_status": "paid",
                "currency": "usd", "amount_total": 1000, "metadata": {"user_id": uid}}}
        })).unwrap();
        let sig = stripe_sig(secret, &body);
        (body, sig)
    };
    let (b1, s1) = mk("evt_a8_1", "checkout.session.completed");
    let r1 = app.client.post(app.url("/api/v1/webhooks/stripe")).header("stripe-signature", &s1).body(b1).send().await.unwrap();
    assert_eq!(r1.status().as_u16(), 200, "erste Buchung");
    let bal1 = db::q1("SELECT amount FROM payments WHERE user_id=?", &[&uid]).map(|r| r.f64("amount")).unwrap_or(0.0);
    assert!((bal1 - 10.0).abs() < 1e-9, "10 $ gutgeschrieben, war {bal1}");
    // Zweites Event (async_payment_succeeded), andere Event-ID, gleiche Session → Duplikat.
    let (b2, s2) = mk("evt_a8_2", "checkout.session.async_payment_succeeded");
    let r2 = app.client.post(app.url("/api/v1/webhooks/stripe")).header("stripe-signature", &s2).body(b2).send().await.unwrap();
    let v2: Value = r2.json().await.unwrap();
    assert_eq!(v2["duplicate"], true, "zweites Event zur Session darf nicht doppelt buchen: {v2}");
    let bal2 = db::q1("SELECT amount FROM payments WHERE user_id=?", &[&uid]).map(|r| r.f64("amount")).unwrap_or(0.0);
    assert!((bal2 - 10.0).abs() < 1e-9, "weiter 10 $, war {bal2}");
    // Alte Version: Buchung lag unter Event-ID → neue Version darf nicht erneut buchen.
    let uid2 = user("stripe-old@example.org", "user");
    db::ex("INSERT INTO payment_events(event_id, user_id, amount_usd, provider, created_at) VALUES(?,?,?,?,?)",
        &[&"stripe:evt_old".to_string(), &uid2, &5.0, &"stripe".to_string(), &db::now()]);
    db::ex("INSERT INTO payments(user_id, month, amount, note, created_at) VALUES(?,?,?,?,?)",
        &[&uid2, &llmrouter::core::month_of(None), &5.0, &"stripe (stripe:evt_old)".to_string(), &db::now()]);
    let body = serde_json::to_vec(&json!({
        "id": "evt_old", "type": "checkout.session.completed",
        "data": {"object": {"id": "cs_old", "payment_status": "paid", "currency": "usd",
            "amount_total": 500, "metadata": {"user_id": uid2}}}
    })).unwrap();
    let sig = stripe_sig(secret, &body);
    let r3 = app.client.post(app.url("/api/v1/webhooks/stripe")).header("stripe-signature", &sig).body(body).send().await.unwrap();
    let v3: Value = r3.json().await.unwrap();
    assert_eq!(v3["duplicate"], true, "alte Event-Buchung muss als Alias gelten: {v3}");
    let bal3 = db::q1("SELECT amount FROM payments WHERE user_id=?", &[&uid2]).map(|r| r.f64("amount")).unwrap_or(0.0);
    assert!((bal3 - 5.0).abs() < 1e-9, "weiter 5 $, war {bal3}");
}

#[tokio::test]
async fn sepa_strict_path_and_namespace() {
    init_env();
    let app = TestApp::spawn().await;
    let secret = "sepa-money-a8";
    db::set_setting("sepa_webhook_secret_enc", &security::encrypt(secret));
    db::set_setting("sepa_eur_to_usd_rate", "1.0");
    let uid = user("sepa-a8@example.org", "user");
    let ntry = |e2e: &str| format!("<Ntry><Amt Ccy=\"USD\">4.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><NtryDtls><TxDtls><Refs><EndToEndId>{e2e}</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-{uid}</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry>");
    async fn post_sepa(app: &TestApp, secret: &str, xml: String) -> reqwest::Response {
        let ts = db::now() as i64;
        let signed = format!("{ts}.{xml}");
        let sig = format!("sha256={}", hmac_hex(secret, signed.as_bytes()));
        app.client.post(app.url("/api/v1/webhooks/sepa")).header("x-lr-timestamp", ts.to_string()).header("x-lr-signature", &sig).body(xml).send().await.unwrap()
    }
    // Echter camt.053 mit Namespace → bucht.
    let good = format!("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.02\"><BkToCstmrStmt><Stmt>{}</Stmt></BkToCstmrStmt></Document>", ntry("e2e-good-a8"));
    let r = post_sepa(&app, secret, good).await;
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["credited"], 4.0, "echter camt.053-Pfad bucht: {v}");
    // Falscher Namespace → bucht nichts (200 ignored, kein credited).
    let bad_ns = format!("<Document xmlns=\"urn:evil\"><BkToCstmrStmt><Stmt>{}</Stmt></BkToCstmrStmt></Document>", ntry("e2e-badns-a8"));
    let r = post_sepa(&app, secret, bad_ns).await;
    let v: Value = r.json().await.unwrap();
    assert!(v.get("credited").is_none(), "fremder Namespace darf nicht buchen: {v}");
    // Stmt an falscher Stelle (unter anderem Elternelement) → nichts.
    let bad_path = format!("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.02\"><BkToCstmrStmt><Wrap><Stmt>{}</Stmt></Wrap></BkToCstmrStmt></Document>", ntry("e2e-badpath-a8"));
    let r = post_sepa(&app, secret, bad_path).await;
    let v: Value = r.json().await.unwrap();
    assert!(v.get("credited").is_none(), "Stmt abseits BkToCstmrStmt darf nicht buchen: {v}");
    // Kein Namespace → nichts (alte Fixtures ohne NS buchen ab jetzt nicht mehr).
    let no_ns = format!("<Document><BkToCstmrStmt><Stmt>{}</Stmt></BkToCstmrStmt></Document>", ntry("e2e-nons-a8"));
    let r = post_sepa(&app, secret, no_ns).await;
    let v: Value = r.json().await.unwrap();
    assert!(v.get("credited").is_none(), "ohne camt.053-Namespace darf nicht buchen: {v}");
}

#[test]
fn paypal_local_checks() {
    init_env();
    let now = db::now();
    let fmt = |t: f64| chrono::DateTime::from_timestamp(t as i64, 0).unwrap().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let ok = PpHdr {
        auth_algo: "SHA256withRSA".into(),
        cert_url: "https://api.paypal.com/v1/notifications/certs/CERT-1".into(),
        transmission_id: "11111111-2222-3333-4444-555555555555".into(),
        transmission_sig: "abc".into(),
        transmission_time: fmt(now),
    };
    assert!(payment_providers::paypal_headers_sane(&ok));
    assert!(payment_providers::paypal_time_ok(&fmt(now), now));
    assert!(payment_providers::paypal_time_ok(&fmt(now - 2.0 * 86400.0), now), "2 Tage alt (Retry) muss zählen");
    assert!(!payment_providers::paypal_time_ok(&fmt(now - 5.0 * 86400.0), now), "5 Tage alt muss abgelehnt sein");
    assert!(!payment_providers::paypal_time_ok("kein-datum", now));
    assert!(payment_providers::paypal_cert_ok("https://api.paypal.com/v1/notifications/certs/CERT-1", false));
    assert!(payment_providers::paypal_cert_ok("https://api-m.sandbox.paypal.com/v1/notifications/certs/CERT-1", true));
    assert!(!payment_providers::paypal_cert_ok("https://api.sandbox.paypal.com/v1/notifications/certs/CERT-1", false), "Sandbox-Cert in Live-Umgebung");
    assert!(!payment_providers::paypal_cert_ok("https://evil.example/v1/notifications/certs/CERT-1", false));
    assert!(!payment_providers::paypal_cert_ok("http://api.paypal.com/v1/notifications/certs/CERT-1", false));
    assert!(!payment_providers::paypal_cert_ok("https://evil.example/bedrock-runtime.amazonaws.com", false));
    for u in ["CERT-1?x=1", "CERT-1#x", "CERT-1/..", "../certs/CERT-1", "%2e%2e/CERT-1", "", "CERT-1/x"] {
        let u = format!("https://api.paypal.com/v1/notifications/certs/{u}");
        assert!(!payment_providers::paypal_cert_ok(&u, false), "{u}");
    }
    for (start, path) in [("https://api.paypal.com:8443", "v1/notifications"), ("https://a@api.paypal.com", "v1/notifications"), ("https://api.paypal.com", "x"), (" https://api.paypal.com", "v1/notifications")] {
        let u = format!("{start}/{path}/certs/C");
        assert!(!payment_providers::paypal_cert_ok(&u, false), "{u}");
    }
    let cert = payment_providers::PaypalCert::from_pem(include_str!("fixtures/paypal_webhook_cert.txt")).unwrap();
    assert!(cert.valid_at(1_830_000_000.0) && !cert.valid_at(1_700_000_000.0) && !cert.valid_at(2_200_000_000.0), "Gültigkeit des Zertifikats");
    // Lokale RSA-Prüfung mit synthetischem Vektor.
    let der = payment_providers::pem_to_der(include_str!("fixtures/paypal_webhook_cert.txt")).unwrap();
    let spki = payment_providers::spki_from_x509_der(&der).expect("SPKI aus Testzertifikat");
    let h = PpHdr {
        auth_algo: "SHA256withRSA".into(),
        cert_url: "https://api.paypal.com/v1/notifications/certs/CERT-TEST".into(),
        transmission_id: "test-trans-1".into(),
        transmission_sig: include_str!("fixtures/paypal_webhook_sig.txt").trim().to_string(),
        transmission_time: "2026-12-31T00:43:51Z".into(),
    };
    assert!(payment_providers::verify_paypal_local(&spki, &h, "WH-TEST-ID", include_bytes!("fixtures/paypal_webhook_body.json")), "gültige Signatur muss bestehen");
    assert!(!payment_providers::verify_paypal_local(&spki, &h, "WH-TEST-ID", b"{}"), "falscher Body muss fallen");
}

/// Ein abgelaufenes Zertifikat ist eine Ablehnung (401). Ohne Zertifikat fragt der Router PayPal – hier ohne Zugangsdaten: 503.
#[tokio::test]
async fn paypal_expired_cert_never_asks_paypal() {
    init_env();
    let app = TestApp::spawn().await;
    db::set_setting("paypal_webhook_id", "WH-ABGELAUFEN");
    let url = "https://api.paypal.com/v1/notifications/certs/CERT-abgelaufen";
    let mut cert = payment_providers::PaypalCert::from_pem(include_str!("fixtures/paypal_webhook_cert.txt")).unwrap();
    cert.valid.1 = db::now() as i64 - 60;
    payment_providers::cache_cert_for_test(url, cert);
    let evt = json!({"event_type": "PAYMENT.CAPTURE.COMPLETED", "resource": {"status": "COMPLETED", "amount": {"currency_code": "USD", "value": "5.00"}}});
    let r = app
        .client
        .post(app.url("/api/v1/webhooks/paypal"))
        .header("paypal-auth-algo", "SHA256withRSA")
        .header("paypal-cert-url", url)
        .header("paypal-transmission-id", "t-1")
        .header("paypal-transmission-sig", "AAAA")
        .header("paypal-transmission-time", chrono::Utc::now().to_rfc3339())
        .json(&evt)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "{}", r.text().await.unwrap_or_default());
    db::set_setting("paypal_webhook_id", "");
}

#[test]
fn bedrock_host_parsing() {
    for (u, yes) in [
        ("https://bedrock-runtime.eu-central-1.amazonaws.com", true),
        ("https://bedrock-runtime.eu-central-1.amazonaws.com/anthropic/v1", true),
        ("https://bedrock-runtime-fips.us-east-1.amazonaws.com", true),
        ("https://bedrock-runtime.cn-north-1.amazonaws.com.cn", true),
        ("https://vpce-0ab1-2cd3.bedrock-runtime.eu-west-1.vpce.amazonaws.com", true),
        ("https://vpce-0ab1-2cd3.s3.eu-west-1.vpce.amazonaws.com", false),
        ("https://evil.example/bedrock-runtime.amazonaws.com", false),
        ("https://bedrock-runtime.eu-central-1.amazonaws.com.attacker.example", false),
        ("https://example.com/bedrock-runtime.eu-central-1.amazonaws.com", false),
        ("https://q.us-east-1.amazonaws.com", false),
    ] {
        assert_eq!(bedrock::is_bedrock(u), yes, "{u}: erwartet {yes}");
    }
    assert_eq!(bedrock::region_of_base("https://bedrock-runtime.eu-central-1.amazonaws.com"), Some("eu-central-1".to_string()));
    assert_eq!(bedrock::region_of_base("https://bedrock-runtime.cn-north-1.amazonaws.com.cn"), Some("cn-north-1".to_string()));
    assert_eq!(bedrock::region_of_base("https://vpce-0ab1-2cd3.bedrock-runtime.eu-west-1.vpce.amazonaws.com"), Some("eu-west-1".to_string()));
    assert_eq!(bedrock::region_of_base("bedrock-runtime.us-west-2.amazonaws.com"), Some("us-west-2".to_string()), "ohne Schema toleriert");
    assert_eq!(bedrock::region_of("https://evil.example"), "eu-central-1".to_string());
}

#[test]
fn advisor_price_same_provider_only() {
    init_env();
    // Zwei Anbieter, gleiche Advisor-Modellnummer, verschiedene Preise: nur der eigene zählt.
    let _ = db::ex("DELETE FROM providers WHERE name IN ('a8-adv-a','a8-adv-b')", &[]);
    let pa = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('a8-adv-a','A','anthropic','https://api.anthropic.com/v1',?,1,?)",
        &[&security::encrypt("sk-a"), &db::now()]);
    let pb = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('a8-adv-b','B','anthropic','https://api.anthropic.com/v1',?,1,?)",
        &[&security::encrypt("sk-b"), &db::now()]);
    let m_exec = db::ex("INSERT INTO models(slug,name,enabled,created_at) VALUES('a8/exec','Exec',1,?)", &[&db::now()]);
    let m_adv = db::ex("INSERT INTO models(slug,name,enabled,created_at) VALUES('a8/adv','Adv',1,?)", &[&db::now()]);
    let ins = |mid: i64, pid: i64, up: &str, pin: f64, pout: f64| {
        db::ex("INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, enabled, priority) VALUES(?,?,?,?,?,?,0)",
            &[&mid, &pid, &up.to_string(), &pin, &pout, &1i64])
    };
    // Executor Sonnet-ähnlich billig (3/15), Advisor Opus-ähnlich teuer (15/75) nur bei A; bei B billiger Irrweg.
    ins(m_exec, pa, "exec-a8", 3.0, 15.0);
    ins(m_adv, pa, "adv-a8", 15.0, 75.0);
    ins(m_exec, pb, "exec-a8", 1.0, 5.0);
    ins(m_adv, pb, "adv-a8", 1.0, 5.0);
    let row = db::q1("SELECT r.*, r.id route_id, p.name pname, p.label plabel, p.type pkind, \
        CASE WHEN p.type='bedrock' THEN 'openai' ELSE p.type END ptype, p.base_url base_url, p.api_key_enc api_key_enc, \
        p.extra_headers, p.token_field, p.stream_usage, p.cache_key, p.time_pricing, p.batch_api, p.batch_factor, \
        p.owner_user_id powner, p.via_id, p.region pregion, COALESCE(r.geo,p.geo) pgeo, m.slug mslug, m.reasoning_info \
        FROM routes r JOIN providers p ON p.id=r.provider_id JOIN models m ON m.id=r.model_id \
        WHERE r.provider_id=? AND r.upstream_model='exec-a8'", &[&pa]).unwrap();
    let route = Route::from_row(&row);
    assert_eq!(route.provider_id, pa);
    let usage = json!({"iterations": [
        {"type": "advisor_message", "model": "adv-a8", "input_tokens": 1_000_000, "output_tokens": 1_000_000}
    ]});
    let req = json!({"model": "exec-a8", "tools": [{"type": "advisor_20260301", "model": "adv-a8"}]});
    let f = an_fees(&route, Some(&usage), Some(&req), None, 1.0);
    // Manuell: 1M × $15 + 1M × $75 = $90 (Anbieter A). Mit Provider B (1/5) wären es $6.
    assert!(f.advisor_calls == 1 && (f.total - 90.0).abs() < 1e-6, "Advisor-Gebühr {} (erwartet 90)", f.total);
}

#[test]
fn estimate_fee_uses_provider_max_for_unknown_advisor() {
    init_env();
    let _ = db::ex("DELETE FROM providers WHERE name='a8-est'", &[]);
    let pid = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('a8-est','E','anthropic','https://api.anthropic.com/v1',?,1,?)",
        &[&security::encrypt("sk-e"), &db::now()]);
    let mid = db::ex("INSERT INTO models(slug,name,enabled,created_at) VALUES('a8/est','Est',1,?)", &[&db::now()]);
    db::ex("INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, enabled, priority) VALUES(?,?,?,?,?,?,0)",
        &[&mid, &pid, &"exec-est".to_string(), &3.0, &15.0, &1i64]);
    db::ex("INSERT INTO routes(model_id, provider_id, upstream_model, price_in, price_out, enabled, priority) VALUES(?,?,?,?,?,?,0)",
        &[&mid, &pid, &"opus-est".to_string(), &15.0, &75.0, &1i64]);
    let row = db::q1("SELECT * FROM routes WHERE provider_id=? AND upstream_model='exec-est'", &[&pid]).unwrap();
    let mut route = Route::from_row(&row);
    route.provider_id = pid;
    route.upstream_model = "exec-est".into();
    route.ptype = "anthropic".into();
    route.pname = "a8-est".into();
    route.base_url = "https://api.anthropic.com/v1".into();
    let body = json!({"model": "exec-est", "messages": [{"role": "user", "content": "x"}],
        "tools": [{"type": "advisor_20260301", "name": "advisor", "model": "unbekannt-a8"}]});
    let est = estimate_fee(&body, Some(&route));
    // Unbekanntes Advisor-Modell → teuerste Rate (15/75): mind. 5k×15 + 4k×75 = 0.375 $
    assert!(est >= 0.37, "Schätzung {} muss Opus-Rate nutzen", est);
}

#[test]
fn admin_key_limit_in_media_reserve() {
    init_env();
    let uid = user("admin-limit-a8@example.org", "admin");
    let kid = key(uid, Some(1.0));
    // Verbrauch bereits am Limit.
    db::ex("INSERT INTO usage(user_id, key_id, month, cost, ts, status) VALUES(?,?,?,?,?,200)",
        &[&uid, &kid, &llmrouter::core::month_of(None), &1.5, &db::now()]);
    let (ok, why, _g) = reserve(&get_user(uid), &get_key(kid), 0.10);
    assert!(!ok && why.contains("Limit dieses Keys"), "voller Admin-Key muss blocken: ok={ok} why={why}");
    // Freier Admin-Key ohne Limit bleibt frei (Admin-Bonus unverändert).
    let kid2 = key(uid, None);
    let (ok2, _, _g2) = reserve(&get_user(uid), &get_key(kid2), 0.10);
    assert!(ok2, "Admin ohne Key-Limit bleibt frei");
    // Zwei gleichzeitige Aufträge: Der erste belegt das Limit, bis er fertig ist.
    let uid = user("admin-parallel-a8@example.org", "admin");
    let k = get_key(key(uid, Some(1.0)));
    let (ok, _, first) = reserve(&get_user(uid), &k, 0.7);
    assert!(ok && !reserve(&get_user(uid), &k, 0.7).0, "zusammen über dem Limit");
    drop(first);
    assert!(reserve(&get_user(uid), &k, 0.7).0);
}

#[test]
fn scheduled_write_price_moves() {
    let r = Route {
        price_in: 3.0, price_out: 15.0,
        price_cache_write: Some(3.75),
        price_change_at: Some(1000.0), price_in_next: Some(6.0),
        price_cache_write_next: Some(7.5),
        ..Default::default()
    };
    let p = prices::effective_prices_r(&r, 0, Some(2000.0), false, None);
    assert!((p.cache_write - 7.5).abs() < 1e-9, "Write-next muss 7.5 sein, war {}", p.cache_write);
    // Ohne Write-next bleibt die Skalierung über den Input-Faktor (3.75 × 2 = 7.5).
    let r2 = Route { price_cache_write_next: None, ..r.clone() };
    let p2 = prices::effective_prices_r(&r2, 0, Some(2000.0), false, None);
    assert!((p2.cache_write - 7.5).abs() < 1e-9, "Fallback-Skalierung 7.5, war {}", p2.cache_write);
}
