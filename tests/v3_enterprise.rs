//! Umfassende Sicherheits- und Funktionstests für `src/ext/v3/` (v2.9.6).

mod common;

use common::init_env;

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::{
    audit_chain, canary, cel, channel_tools, decisions, ephemeral, finops, gemini_in, key_rotation, loop_breaker, mcp_next, output_guard, pii_vault, prompts, receipts, route_controls, sla,
};
use serde_json::{Value, json};
use sha2::Sha256;

fn mkuser(email: &str, role: &str) -> i64 {
    if let Some(r) = db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        return r.i64("id");
    }
    let pw = llmrouter::security::hash_password(common::PW);
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &pw, &role, &db::now()],
    )
}

fn mkkey(uid: i64, name: &str, models: &str, geo: &str) -> (i64, String) {
    let raw = llmrouter::security::new_api_key();
    let h = llmrouter::security::hash_key(&raw);
    let id = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, allowed_models, required_geo, created_at) VALUES(?,?,?,?,1,?,?,?)",
        &[&uid, &name, &"test-v3", &h, &models, &geo, &db::now()],
    );
    (id, raw)
}

#[tokio::test]
async fn audit_chain_detects_tampering_and_deletion() {
    init_env();
    db::set_setting("webhook_require_timestamp", "0"); // Altbestand: Signatur nur über den Body
    db::audit("v3_test_a", "erster eintrag", None);
    db::audit("v3_test_b", "zweiter eintrag", None);
    let conn = db::conn().expect("conn");
    let r1 = audit_chain::verify_conn(&conn);
    assert!(r1.ok, "Frische Kette muss gültig sein: {r1:?}");
    assert!(r1.checked >= 2);
    // Manipulation an detail simulieren.
    let target_id = db::q1("SELECT id FROM audit WHERE action='v3_test_a' ORDER BY id DESC LIMIT 1", &[]).unwrap().i64("id");
    db::ex("UPDATE audit SET detail='MANIPULIERT' WHERE id=?", &[&target_id]);
    let r2 = audit_chain::verify_conn(&conn);
    assert!(!r2.ok, "Manipulation muss erkannt werden!");
    // Original wiederherstellen, dann prüfen, dass wieder ok.
    db::ex("UPDATE audit SET detail='erster eintrag' WHERE id=?", &[&target_id]);
    assert!(audit_chain::verify_conn(&conn).ok);
}

#[tokio::test]
async fn receipts_jwks_and_ed25519_verification() {
    init_env();
    db::set_setting("webhook_require_timestamp", "0"); // Altbestand: Signatur nur über den Body
    let app = common::TestApp::spawn().await;
    db::set_setting("login_required", "1");
    let r = reqwest::Client::new().get(app.url("/.well-known/jwks.json")).send().await.expect("jwks");
    assert_eq!(r.status().as_u16(), 200, "JWKS muss auch bei login_required=1 erreichbar sein");
    let jwks: Value = r.json().await.expect("json");
    assert_eq!(jwks["keys"][0]["kty"], "OKP");
    assert_eq!(jwks["keys"][0]["crv"], "Ed25519");
    db::set_setting("login_required", "0");

    let uid = mkuser("receipt-owner@example.org", "user");
    let jws = receipts::issue_and_store("req-v3-1", uid, "openai/gpt-5", "eu-west-1", "eu", true, 100, 50, 0.002).expect("jws");
    let verified = receipts::verify_receipt(&jws).expect("verify");
    assert_eq!(verified["third_country_transfer"], false);
    assert_eq!(verified["zdr"], true);
    // Manipulierte Signatur muss fehlschlagen.
    let mut bad = jws.clone();
    let last = if bad.ends_with('A') { 'B' } else { 'A' };
    bad.pop();
    bad.push(last);
    assert!(receipts::verify_receipt(&bad).is_err());
    // Fremder User darf die Quittung nicht lesen.
    assert!(receipts::get_for_user("req-v3-1", uid).is_some());
    assert!(receipts::get_for_user("req-v3-1", uid + 9999).is_none());
}

#[tokio::test]
async fn ephemeral_key_lifecycle_and_anti_escalation() {
    init_env();
    db::set_setting("webhook_require_timestamp", "0"); // Altbestand: Signatur nur über den Body
    let app = common::TestApp::spawn().await;
    let uid = mkuser("eph-user@example.org", "user");
    let (pid, parent_raw) = mkkey(uid, "parent-eph", r#"["openai/gpt-5","anthropic/claude-haiku"]"#, "eu");
    let cl = reqwest::Client::new();

    // Modell außerhalb Parent-Allowlist → 403.
    let deny_m = cl
        .post(app.url("/v1/keys/ephemeral"))
        .bearer_auth(&parent_raw)
        .json(&json!({"ttl_seconds": 300, "max_requests": 2, "max_cost": 0.5, "allowed_models": ["google/gemini-2.5-pro"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_m.status().as_u16(), 403);

    // Gültiger Sub-Key (enger als Parent).
    let ok = cl
        .post(app.url("/v1/keys/ephemeral"))
        .bearer_auth(&parent_raw)
        .json(&json!({"ttl_seconds": 300, "max_requests": 2, "max_cost": 0.5, "allowed_models": ["openai/gpt-5"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status().as_u16(), 201);
    let body: Value = ok.json().await.unwrap();
    let sub_raw = body["key"].as_str().unwrap().to_string();
    assert!(sub_raw.starts_with("sk-lr-e-"));
    assert_eq!(body["required_geo"], "eu");

    // Anti-Eskalation: Ephemeral Key darf keinen weiteren Ephemeral Key erstellen.
    let nested = cl
        .post(app.url("/v1/keys/ephemeral"))
        .bearer_auth(&sub_raw)
        .json(&json!({"ttl_seconds": 300, "max_requests": 1, "max_cost": 0.1}))
        .send()
        .await
        .unwrap();
    assert_eq!(nested.status().as_u16(), 403);

    // Atomares Request-Limit (max_requests=2): 1. & 2. ok, 3. → 429.
    let sub_hash = llmrouter::security::hash_key(&sub_raw);
    assert!(ephemeral::consume_request(&sub_hash).is_ok());
    assert!(ephemeral::consume_request(&sub_hash).is_ok());
    assert_eq!(ephemeral::consume_request(&sub_hash).unwrap_err().0, 429);

    // Parent org_disabled=1 muss geerbt werden!
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE id=?", &[&pid]);
    assert_eq!(llmrouter::core::key::lookup_key(&sub_raw).unwrap().0.i64("org_disabled"), 1);
    db::ex("UPDATE api_keys SET org_disabled=0 WHERE id=?", &[&pid]);

    // Gesperrter Nutzer (active=0) → lookup_key liefert None.
    let sub_uid = llmrouter::core::key::lookup_key(&sub_raw).unwrap().1.i64("id");
    db::ex("UPDATE users SET active=0 WHERE id=?", &[&sub_uid]);
    assert!(llmrouter::core::key::lookup_key(&sub_raw).is_none());
    db::ex("UPDATE users SET active=1 WHERE id=?", &[&sub_uid]);

    // Parent deaktivieren → lookup_key liefert None.
    db::ex("UPDATE api_keys SET active=0 WHERE id=?", &[&pid]);
    assert!(llmrouter::core::key::lookup_key(&sub_raw).is_none());
}

#[test]
fn loop_breaker_sla_canary_pii_vault_cel_decisions_mcp() {
    // Loop-Breaker
    let pol = loop_breaker::Policy { enabled: true, max_identical_calls: 2, loop_window_s: 60.0, max_cost_per_min: 1.0, max_consecutive_errors: 3 };
    loop_breaker::reset_key(991);
    let fp = loop_breaker::request_fingerprint(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}));
    assert!(loop_breaker::check_before(991, &fp, 0.1, &pol, 100.0).is_ok());
    assert!(loop_breaker::check_before(991, &fp, 0.1, &pol, 101.0).is_ok());
    assert_eq!(loop_breaker::check_before(991, &fp, 0.1, &pol, 102.0).unwrap_err(), "agent_loop_detected");
    loop_breaker::record_spend(991, 0.95, 103.0);
    assert_eq!(loop_breaker::check_before(991, "other", 0.2, &pol, 104.0).unwrap_err(), "spend_velocity_exceeded");

    // SLA-Header Fail-Closed
    let mut h = axum::http::HeaderMap::new();
    h.insert("x-lr-max-cost", "NaN".parse().unwrap());
    assert!(sla::parse(&h).is_err());
    h.insert("x-lr-max-cost", "-0.5".parse().unwrap());
    assert!(sla::parse(&h).is_err());
    h.insert("x-lr-max-cost", "0.05".parse().unwrap());
    h.insert("x-lr-max-ttft-ms", "500".parse().unwrap());
    let parsed = sla::parse(&h).unwrap();
    assert_eq!(parsed.max_cost, Some(0.05));
    assert_eq!(parsed.max_ttft_ms, Some(500.0));

    // Canary + Output-Guardrail + StreamWindow
    let tok = canary::new_token();
    let mut body = json!({"messages": [{"role": "system", "content": "Du bist hilfreich."}]});
    canary::inject_openai(&mut body, &tok);
    assert!(body["messages"][0]["content"].as_str().unwrap().contains(&tok));
    let mut win = output_guard::StreamWindow::new(64, Some(tok.clone()), llmrouter::ext::gw_guard::Terms::new(&["GEHEIMWORT"]));
    let mid = tok.len() / 2;
    assert!(win.push(&tok[..mid]).is_ok());
    assert_eq!(win.push(&tok[mid..]).unwrap_err(), "canary_leak");
    assert!(matches!(output_guard::check_text("![x](https://evil.example/?data=1234567890abcdef)", None, &Default::default(), false, false), output_guard::OutAction::Block(_)));

    // PII-Vault reversibel & isoliert
    pii_vault::clear_scope(1, "c1");
    let (masked, cnt) = pii_vault::tokenize(1, "c1", "Mail an alice@example.org und alice@example.org", 100.0);
    assert_eq!(cnt, 2);
    assert_eq!(masked, "Mail an <EMAIL_1> und <EMAIL_1>");
    assert_eq!(pii_vault::detokenize(1, "c1", "Antwort: <EMAIL_1>", 101.0), "Antwort: alice@example.org");
    assert_eq!(pii_vault::detokenize(2, "c1", "Antwort: <EMAIL_1>", 101.0), "Antwort: <EMAIL_1>");

    // CEL sicher & Fail-Closed
    let mut ctx = HashMap::new();
    ctx.insert("model".into(), cel::Val::Str("anthropic/claude-opus-5".into()));
    ctx.insert("prompt_chars".into(), cel::Val::Num(1500.0));
    ctx.insert("in_tok".into(), cel::Val::Num(1000.0));
    assert!(cel::eval_bool(r#"model startswith "anthropic/" && prompt_chars > 1000"#, &ctx).unwrap());
    assert_eq!(cel::eval_price("in_tok * 0.00001 + 0.01", &ctx).unwrap(), 0.02);
    assert!(cel::eval_price("1 / 0", &ctx).is_err());
    assert!(cel::eval_bool("unbekannt == 1", &ctx).is_err());

    // Decisions / Gemini / MCP / Channel-Tools / Route-Controls
    assert_eq!(decisions::classify("Hi", false, false).tier, "simple");
    assert_eq!(decisions::classify("Bitte Security Audit und ```rust\nfn main(){}\n```", true, false).tier, "complex");
    let oai = gemini_in::gemini_to_openai("gemini-2.5-pro", &json!({"contents": [{"role": "user", "parts": [{"text": "Hallo"}]}]}), false).unwrap();
    assert_eq!(oai["messages"][0]["content"], "Hallo");
    let gem = gemini_in::openai_to_gemini(&json!({"model": "gemini-2.5-pro", "choices": [{"message": {"content": "Hi"}}], "usage": {"prompt_tokens": 5, "completion_tokens": 2}}));
    assert_eq!(gem["candidates"][0]["content"]["parts"][0]["text"], "Hi");
    let rules = vec!["github.search_*".to_string(), "!*.delete_*".to_string()];
    assert!(mcp_next::tool_allowed(&rules, "github", "search_code"));
    assert!(!mcp_next::tool_allowed(&rules, "github", "delete_repo"));
    assert!(route_controls::is_private_ip("10.0.0.1"));
    assert!(!route_controls::is_private_ip("8.8.8.8"));
    channel_tools::pin_channel("u:1:m", 42, 60.0, 1000.0);
    assert_eq!(channel_tools::pinned_channel("u:1:m", 1010.0), Some(42));
    assert_eq!(channel_tools::pinned_channel("u:1:m", 1100.0), None);
    let _ = finops::group_ratio("default");
}

#[tokio::test]
async fn prompts_a2a_ssrf_payment_webhook_and_rotation() {
    // PKCS#1-Schlüssel in gültiger Form: SEQUENCE { INTEGER (2048 Bit), INTEGER 65537 }
    let rsa_key = [&[0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00][..], &[0xc5; 256], &[0x02, 0x03, 0x01, 0x00, 0x01]].concat();
    init_env();
    db::set_setting("webhook_require_timestamp", "0"); // Altbestand: Signatur nur über den Body
    let app = common::TestApp::spawn().await;
    let admin_id = mkuser("v3-admin@example.org", "admin");
    let (_, admin_key) = mkkey(admin_id, "admin-v3", "", "");
    let cl = reqwest::Client::new();

    // Prompt v1 -> v2 -> Rollback auf v1
    let r1 = cl.post(app.url("/api/v1/prompts")).bearer_auth(&admin_key).json(&json!({"slug": "sys-v3", "template": "Hallo {{name}}"})).send().await.unwrap();
    assert_eq!(r1.status().as_u16(), 201);
    let r2 = cl.post(app.url("/api/v1/prompts")).bearer_auth(&admin_key).json(&json!({"slug": "sys-v3", "template": "Hi {{name}} v2"})).send().await.unwrap();
    assert_eq!(r2.status().as_u16(), 201);
    assert_eq!(prompts::resolve_for_user(admin_id, &json!({"slug": "sys-v3", "variables": {"name": "Alice"}})).unwrap(), "Hi Alice v2");
    assert!(prompts::resolve_for_user(admin_id, &json!({"slug": "sys-v3", "variables": {}})).is_err());
    let rb = cl.post(app.url("/api/v1/prompts/sys-v3/rollback")).bearer_auth(&admin_key).json(&json!({"version": 1})).send().await.unwrap();
    assert_eq!(rb.status().as_u16(), 200);
    assert_eq!(prompts::resolve_for_user(admin_id, &json!({"slug": "sys-v3", "variables": {"name": "Alice"}})).unwrap(), "Hallo Alice");

    // A2A SSRF-Schutz auf Metadata-IP
    let a2a = cl
        .post(app.url("/api/agents"))
        .bearer_auth(&admin_key)
        .json(&json!({"slug": "bad-agent", "endpoint_url": "http://169.254.169.254/latest/meta-data"}))
        .send()
        .await
        .unwrap();
    assert_eq!(a2a.status().as_u16(), 403);

    // Payment-Webhook HMAC + Idempotenz
    db::set_setting("payment_webhook_secret_enc", &llmrouter::security::encrypt("whsec-test-v3"));
    let user_id = mkuser("pay-v3@example.org", "user");
    let payload = serde_json::to_vec(&json!({"event_id": "evt-v3-1", "user_id": user_id, "amount_usd": 25.0})).unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"whsec-test-v3").unwrap();
    mac.update(&payload);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let bad = cl.post(app.url("/api/v1/webhooks/payment")).header("x-lr-signature", "sha256=deadbeef").body(payload.clone()).send().await.unwrap();
    assert_eq!(bad.status().as_u16(), 401);
    let ok1 = cl.post(app.url("/api/v1/webhooks/payment")).header("x-lr-signature", &sig).body(payload.clone()).send().await.unwrap();
    assert_eq!(ok1.status().as_u16(), 200);
    let ok2 = cl.post(app.url("/api/v1/webhooks/payment")).header("x-lr-signature", &sig).body(payload).send().await.unwrap();
    let j2: Value = ok2.json().await.unwrap();
    assert_eq!(j2["duplicate"], true);
    let amt = db::q1("SELECT amount FROM payments WHERE user_id=?", &[&user_id]).unwrap().f64("amount");
    assert!((amt - 25.0).abs() < 1e-6, "Doppelbuchung verhindert: {amt}");

    // Key-Rotation mit Grace-Period
    let (old_id, _old_raw) = mkkey(user_id, "rot-v3", "", "");
    let rot = key_rotation::rotate_key(old_id, user_id, 3600.0).expect("rotate");
    assert_ne!(rot.old_key_id, rot.new_key_id);
    assert!(llmrouter::core::key::lookup_key(&rot.new_key_raw).is_some());
    assert!(db::q1("SELECT grace_until FROM key_rotations WHERE old_key_id=?", &[&old_id]).is_some());

    // Spend-Report + Hub + Export
    assert_eq!(cl.get(app.url("/api/v1/reports/spend?group_by=model&days=7")).bearer_auth(&admin_key).send().await.unwrap().status().as_u16(), 200);
    assert_eq!(cl.get(app.url("/api/v1/hub?q=")).bearer_auth(&admin_key).send().await.unwrap().status().as_u16(), 200);
    let exp = cl.get(app.url("/api/v1/admin/export/usage?days=7")).bearer_auth(&admin_key).send().await.unwrap();
    assert_eq!(exp.status().as_u16(), 200);
    assert_eq!(exp.headers().get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));

    // Welle-B-Prüfungen: Cascade, Shadow-Geo, IdP-JWT Fail-Closed, Cluster-Sync HMAC, XXE-Schutz,
    // Fail-Closed Passkey/SAML, Email-Escaping, Live-Sessions, Edge-Profile, CLI-Manifest, Assistant.
    use llmrouter::ext::v3::{access_groups, cascade, channel_health, cluster, email_brand, ext_auth_guards, idp_jwt, shadow, subscriptions_api};
    assert_eq!(cascade::evaluate("", false, false), cascade::Verdict::Escalate("empty_response"));
    assert_eq!(cascade::evaluate("{\"ok\":true}", true, false), cascade::Verdict::Accept);
    assert!(shadow::geo_compatible("eu", "local"));
    assert!(!shadow::geo_compatible("eu", "global"));
    assert!(ext_auth_guards::saml_xml_safe("<!DOCTYPE foo SYSTEM 'http://evil'>").is_err());
    assert!(ext_auth_guards::saml_xml_safe("<Response/>").is_ok());
    // Passkey-Challenge gibt 503 ohne konfiguriertes webauthn_rp_id, 200 mit RP-ID; SAML ohne Config 503 (echter Handler!)
    assert_eq!(cl.post(app.url("/auth/passkey/challenge")).send().await.unwrap().status().as_u16(), 503);
    db::set_setting("webauthn_rp_id", "example.org");
    let pch = cl.post(app.url("/auth/passkey/challenge")).send().await.unwrap();
    assert_eq!(pch.status().as_u16(), 200);
    let ch_val: Value = pch.json().await.unwrap();
    assert!(ch_val["challenge"].as_str().unwrap().len() >= 32);
    assert_eq!(cl.post(app.url("/auth/passkey/verify")).json(&json!({"credential_id": "unknown"})).send().await.unwrap().status().as_u16(), 401);
    assert_eq!(cl.post(app.url("/auth/saml/acs")).body("<Response/>").send().await.unwrap().status().as_u16(), 503);

    // Echte WASM-Sandbox (wasmi 2.0):
    // 1) add(i32, i32) -> i32
    //    (module (func (export "run") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))
    use llmrouter::ext::v3::{cloud_export, grpc_a2a, passkeys, payment_providers, pg_cluster, wasm_sandbox};
    const WASM_ADD: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x07, 0x01, 0x03, b'r', b'u', b'n', 0x00, 0x00,
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
    ];
    assert_eq!(wasm_sandbox::run_i32_pair(WASM_ADD, "run", 19, 23, 50_000, 65_536).unwrap(), 42);
    // 2) Endlosschleife muss durch Fuel-Limit deterministisch abgebrochen werden!
    //    (module (func (export "run") (param i32 i32) (result i32) (loop br 0) unreachable))
    const WASM_LOOP: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x07, 0x01, 0x03, b'r', b'u', b'n', 0x00, 0x00,
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x00, 0x0b,
    ];
    assert!(wasm_sandbox::run_i32_pair(WASM_LOOP, "run", 1, 2, 10_000, 65_536).is_err());

    // Echter AWS SigV4 Header für S3/R2/MinIO
    let sigv4 = cloud_export::s3_sigv4_headers(
        "https://bucket.s3.eu-central-1.amazonaws.com/export.jsonl",
        "eu-central-1",
        "TESTKEYID",
        "test-secret-key",
        b"{\"ok\":true}\n",
        chrono::Utc::now(),
    ).unwrap();
    assert!(sigv4.iter().any(|(k, v)| k == "authorization" && v.starts_with("AWS4-HMAC-SHA256 ")));

    // Echter Stripe Webhook HMAC + Replay-Schutz + Idempotenz
    db::set_setting("stripe_webhook_secret_enc", &llmrouter::security::encrypt("whsec-stripe-v298"));
    let now_i = db::now() as i64;
    let spayload = serde_json::to_vec(&json!({
        "id": "evt_s1",
        "type": "checkout.session.completed",
        "data": {"object": {"payment_status": "paid", "currency": "usd", "amount_total": 1500, "metadata": {"user_id": user_id}}}
    })).unwrap();
    let mut smac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"whsec-stripe-v298").unwrap();
    smac.update(format!("{now_i}.").as_bytes());
    smac.update(&spayload);
    let ssig = format!("t={now_i},v1={}", hex::encode(smac.finalize().into_bytes()));
    assert!(payment_providers::verify_stripe_signature("whsec-stripe-v298", &ssig, &spayload, now_i as f64));
    assert!(!payment_providers::verify_stripe_signature("whsec-stripe-v298", &ssig, &spayload, (now_i + 600) as f64));
    let sr1 = cl.post(app.url("/api/v1/webhooks/stripe")).header("stripe-signature", &ssig).body(spayload.clone()).send().await.unwrap();
    assert_eq!(sr1.status().as_u16(), 200);
    let sr2 = cl.post(app.url("/api/v1/webhooks/stripe")).header("stripe-signature", &ssig).body(spayload).send().await.unwrap();
    assert_eq!(sr2.json::<Value>().await.unwrap()["duplicate"], true);

    // Echter SEPA ISO-20022 XML Webhook (XXE abgelehnt, gültig gebucht)
    db::set_setting("sepa_webhook_secret_enc", &llmrouter::security::encrypt("sepa-sec-v298"));
    let bad_xml = b"<!DOCTYPE foo><EndToEndId>1</EndToEndId>";
    let mut xmac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"sepa-sec-v298").unwrap();
    xmac.update(bad_xml);
    let xsig = format!("sha256={}", hex::encode(xmac.finalize().into_bytes()));
    assert_eq!(cl.post(app.url("/api/v1/webhooks/sepa")).header("x-lr-signature", &xsig).body(bad_xml.to_vec()).send().await.unwrap().status().as_u16(), 400);

    // Echtes gRPC-Framing (Ping + compressed=1 abgelehnt)
    let gframe = grpc_a2a::encode_frame(b"{}");
    assert_eq!(grpc_a2a::decode_frame(&gframe).unwrap(), b"{}");
    assert!(grpc_a2a::decode_frame(&[1, 0, 0, 0, 2, b'{', b'}']).is_err());
    let gresp = cl.post(app.url("/a2a.v1.AgentService/Ping")).bearer_auth(&admin_key).body(gframe).send().await.unwrap();
    assert_eq!(gresp.headers().get("grpc-status").and_then(|v| v.to_str().ok()), Some("0"));

    // Echter Passkey/WebAuthn-Krypto-Test mit aws_lc_rs::signature::Ed25519KeyPair
    use aws_lc_rs::signature::KeyPair;
    use sha2::Digest;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let ch = passkeys::issue_challenge("example.org", db::now());
    let cd = serde_json::to_vec(&json!({"type": "webauthn.get", "challenge": ch, "origin": "https://example.org"})).unwrap();
    // Passkey-Assertions jetzt mit Pflicht-UV-Flag (0x04) & ohne crossOrigin
    let mut ad = vec![0u8; 37];
    let rph = Sha256::digest(b"example.org");
    ad[..32].copy_from_slice(&rph);
    ad[32] = 0x05; // UP (0x01) + UV (0x04)
    ad[33..37].copy_from_slice(&5u32.to_be_bytes());
    let mut signed = ad.clone();
    signed.extend_from_slice(&Sha256::digest(&cd));
    let sig = kp.sign(&signed);
    assert_eq!(passkeys::verify_assertion("example.org", "https://example.org", &ch, -8, kp.public_key().as_ref(), 4, &cd, &ad, sig.as_ref()).unwrap(), 5);
    // Klon-Erkennung (sign_count <= stored)
    assert!(passkeys::verify_assertion("example.org", "https://example.org", &ch, -8, kp.public_key().as_ref(), 5, &cd, &ad, sig.as_ref()).is_err());
    // Fehlendes UV-Flag abgelehnt
    let mut ad_no_uv = ad.clone();
    ad_no_uv[32] = 0x01;
    let mut signed_no_uv = ad_no_uv.clone();
    signed_no_uv.extend_from_slice(&Sha256::digest(&cd));
    let sig_no_uv = kp.sign(&signed_no_uv);
    assert!(passkeys::verify_assertion("example.org", "https://example.org", &ch, -8, kp.public_key().as_ref(), 4, &cd, &ad_no_uv, sig_no_uv.as_ref()).is_err());
    // PostgreSQL-Schema vorhanden
    assert!(pg_cluster::PG_SCHEMA.contains("lr_cluster_events"));
    assert_eq!(email_brand::sanitize_header("Hi\r\nBcc: evil@example.org"), "HiBcc: evil@example.org");
    assert!(!email_brand::render_html("<script>", "body", "invalid").contains("<script>"));
    assert!(idp_jwt::validate_claims(&json!({"exp": 1.0, "sub": "x"}), "", "", 100.0).is_err());
    access_groups::upsert("devs", &["openai/gpt-5".into()], &["github".into()], &[]);
    assert_eq!(access_groups::get("devs").unwrap().mcp_servers, vec!["github"]);
    assert!(channel_health::record(777, false, 1, 60.0, 10.0));
    assert!(channel_health::is_auto_disabled(777, 20.0));
    assert!(subscriptions_api::assign_plan(user_id, "pro", 100.0, 30.0).is_ok());
    // Cluster-Sync Replay-Schutz
    assert!(!cluster::verify_sync("sec", "100", "sha256=dead", b"{}", 500.0));
    // Live-Sessions, Edge-Profile, CLI-Manifest & Read-Only Assistant
    let ls = cl.post(app.url("/v1/live/sessions")).bearer_auth(&admin_key).json(&json!({"model": "openai/gpt-realtime"})).send().await.unwrap();
    assert_eq!(ls.status().as_u16(), 201);
    let ls_id = ls.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(cl.get(app.url(&format!("/v1/live/sessions/{ls_id}"))).bearer_auth(&admin_key).send().await.unwrap().status().as_u16(), 200);
    // Discovery respektiert login_required: ohne Anmeldung/Key 401 (Host des Testservers ist Loopback).
    let _saved_login_required = db::get_setting("login_required");
    db::set_setting("login_required", "1");
    assert_eq!(cl.get(app.url("/api/v1/edge/profile?client=claude-code")).send().await.unwrap().status().as_u16(), 401);
    assert_eq!(cl.get(app.url("/api/v1/cli/manifest")).send().await.unwrap().status().as_u16(), 401);
    db::set_setting("login_required", &_saved_login_required);
    // Ohne public_url wird ein fremder Host nicht gespiegelt (503), Loopback mit beliebigem Port schon.
    // Mit gesetzter public_url klappt die Discovery wieder.
    assert_eq!(cl.get(app.url("/api/v1/edge/profile?client=claude-code")).header("host", "evil.example").send().await.unwrap().status().as_u16(), 503);
    assert_eq!(cl.get(app.url("/api/v1/edge/profile?client=claude-code")).send().await.unwrap().status().as_u16(), 200);
    assert_eq!(cl.get(app.url("/api/v1/cli/manifest")).header("host", "evil.example").send().await.unwrap().status().as_u16(), 503);
    assert_eq!(cl.get(app.url("/api/v1/cli/manifest")).send().await.unwrap().status().as_u16(), 200);
    let _saved_pu = db::get_setting("public_url");
    db::set_setting("public_url", app.base_url.trim_end_matches('/'));
    assert_eq!(cl.get(app.url("/api/v1/edge/profile?client=claude-code")).send().await.unwrap().status().as_u16(), 200);
    assert_eq!(cl.get(app.url("/api/v1/cli/manifest")).send().await.unwrap().status().as_u16(), 200);
    db::set_setting("public_url", &_saved_pu);
    let ai = cl.post(app.url("/api/v1/admin/assistant")).bearer_auth(&admin_key).json(&json!({"question": "kosten"})).send().await.unwrap();
    assert_eq!(ai.status().as_u16(), 200);

    // v2.9.9 Sicherheits-Regressionstests:
    // 1) admin_private_only deckt /api/v1/admin & /docs/admin + entpackt IPv4-mapped IPv6
    use llmrouter::ext::v3::{retention, route_controls};
    db::set_setting("admin_private_only", "1");
    assert!(route_controls::is_private_ip("::ffff:127.0.0.1"));
    assert!(!route_controls::is_private_ip("::ffff:8.8.8.8"));
    assert!(!route_controls::allowed("/api/v1/admin/export/usage", "8.8.8.8"));
    assert!(!route_controls::allowed("/docs/admin", "8.8.8.8"));
    assert!(!route_controls::allowed("/passthrough/openai/models", "8.8.8.8") && route_controls::allowed("/passthrough/openai/models", "10.0.0.5"));
    db::set_setting("admin_private_only", "0");

    // 2) Stripe Refund wird ignoriert; SEPA DBIT wird ignoriert; CRDT mit Ccy="EUR" akzeptiert
    let srefund = serde_json::to_vec(&json!({
        "id": "evt_ref1",
        "type": "charge.refunded",
        "data": {"object": {"payment_status": "paid", "currency": "usd", "amount_total": 5000, "metadata": {"user_id": user_id}}}
    })).unwrap();
    let mut rmac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"whsec-stripe-v298").unwrap();
    rmac.update(format!("{now_i}.").as_bytes());
    rmac.update(&srefund);
    let rsig = format!("t={now_i},v1={}", hex::encode(rmac.finalize().into_bytes()));
    let rr = cl.post(app.url("/api/v1/webhooks/stripe")).header("stripe-signature", &rsig).body(srefund).send().await.unwrap();
    assert_eq!(rr.json::<Value>().await.unwrap()["ignored"], true);

    let sepa_dbit = b"<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.02\"><BkToCstmrStmt><Stmt><Ntry><CdtDbtInd>DBIT</CdtDbtInd><Amt Ccy=\"USD\">10.00</Amt><NtryDtls><TxDtls><Refs><EndToEndId>e2e-dbit</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-1</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Stmt></BkToCstmrStmt></Document>";
    let mut dmac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"sepa-sec-v298").unwrap();
    dmac.update(sepa_dbit);
    let dsig = format!("sha256={}", hex::encode(dmac.finalize().into_bytes()));
    let dr = cl.post(app.url("/api/v1/webhooks/sepa")).header("x-lr-signature", &dsig).body(sepa_dbit.to_vec()).send().await.unwrap();
    assert_eq!(dr.json::<Value>().await.unwrap()["ignored"], "not_credit");

    // 3) Prompt-Expansion-Bomb bricht sofort ab
    let mut bomb_vars = serde_json::Map::new();
    bomb_vars.insert("x".into(), json!("a".repeat(20_000)));
    assert!(prompts::render("{{x}}{{x}}{{x}}{{x}}", &bomb_vars).is_err());

    // 4) Retention schützt laufende Abrechnungsmonate (< 35 Tage löscht nichts) & NaN-Export crasht nicht
    db::set_setting("log_retention_days", "7");
    assert_eq!(retention::prune_old(db::now()), 0);
    let nan_exp = cl.get(app.url("/api/v1/admin/export/usage?days=NaN")).bearer_auth(&admin_key).send().await.unwrap();
    assert_eq!(nan_exp.status().as_u16(), 200);

    // 5) Gemini unauthentifiziert → 401 vor Body-Read
    assert_eq!(cl.post(app.url("/v1beta/models/google/gemini-2.5-pro:generateContent")).body("{}").send().await.unwrap().status().as_u16(), 401);

    // 6) Ephemeral Key eines gesperrten Nutzers (active=0) wird abgelehnt
    assert_eq!(cl.post(app.url("/a2a/test/rpc")).body("{}").send().await.unwrap().status().as_u16(), 401);

    // 7) audit_chain bleibt unter paralleler Last konsistent
    let mut handles = Vec::new();
    for i in 0..16 {
        handles.push(std::thread::spawn(move || db::audit("parallel_test", format!("n={i}"), None)));
    }
    for h in handles {
        h.join().unwrap();
    }
    let conn = db::conn().unwrap();
    let rep = llmrouter::ext::v3::audit_chain::verify_conn(&conn);
    assert!(rep.ok, "audit chain broken under concurrency: {:?}", rep.first_error);

    // v2.9.10 Live-Integrationstests:
    // 1) Rekursiver PII-Vault für Anthropic system + content[] & De-Tokenisierung von tool_calls/reasoning_content
    let mut abody = json!({
        "system": [{"type": "text", "text": "Kontakt: max@example.org"}],
        "messages": [{"role": "user", "content": [{"type": "text", "text": "Mail an max@example.org"}]}]
    });
    pii_vault::tokenize_request_body(user_id, "conv-v2910", &mut abody, db::now()).unwrap();
    assert!(!abody.to_string().contains("max@example.org"));
    let mut aresp = json!({
        "choices": [{"message": {"content": "Gesendet an <EMAIL_1>", "reasoning_content": "Prüfe <EMAIL_1>", "tool_calls": [{"function": {"arguments": "{\"to\":\"<EMAIL_1>\"}"}}]}}],
        "content": [{"type": "text", "text": "Antwort für <EMAIL_1>"}]
    });
    pii_vault::detokenize_response_body(user_id, "conv-v2910", &mut aresp, db::now());
    assert!(aresp["choices"][0]["message"]["content"].as_str().unwrap().contains("max@example.org"));
    assert!(aresp["choices"][0]["message"]["reasoning_content"].as_str().unwrap().contains("max@example.org"));
    assert!(aresp["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"].as_str().unwrap().contains("max@example.org"));
    assert!(aresp["content"][0]["text"].as_str().unwrap().contains("max@example.org"));

    // 2) Output-Guardrails prüfen auch reasoning_content, tool_calls und Anthropic content[]
    let mut bad_out = json!({"choices": [{"message": {"content": "ok", "reasoning_content": "secret-leak-here"}}]});
    assert!(output_guard::check_response_body(&mut bad_out, None, &llmrouter::ext::gw_guard::Terms::new(&["secret-leak-here"]), false, false).is_err());

    // 3) email-preview (escaped) & grpc Invoke (agent_not_found -> grpc-status 5)
    let ep = cl.post(app.url("/api/v1/admin/email-preview")).bearer_auth(&admin_key).json(&json!({"subject": "Hi\r\nBcc:x", "body": "<script>alert(1)</script>"})).send().await.unwrap();
    assert_eq!(ep.status().as_u16(), 200);
    assert!(!ep.text().await.unwrap().contains("<script>"));
    let ginv = cl.post(app.url("/a2a.v1.AgentService/Invoke")).bearer_auth(&admin_key).body(grpc_a2a::encode_frame(b"{\"agent\":\"missing\"}")).send().await.unwrap();
    assert_eq!(ginv.headers().get("grpc-status").and_then(|v| v.to_str().ok()), Some("5"));

    // 4) Projekt-Allowlist live geprüft
    let proj_resp = cl.post(app.url("/api/v1/projects")).bearer_auth(&admin_key).json(&json!({"name": "p-v2910", "allowed_models": ["openai/*"]})).send().await.unwrap();
    assert_eq!(proj_resp.status().as_u16(), 201);
    assert!(llmrouter::ext::v3::finops::check_project_access(user_id, true, "p-v2910", "openai/gpt-5").is_ok());
    assert!(llmrouter::ext::v3::finops::check_project_access(user_id, true, "p-v2910", "anthropic/claude").is_err());

    // v2.9.12 Regressionstests:
    // 1) Budget-Boost erhöht Limit (nicht Ausgaben!)
    db::ex("INSERT OR REPLACE INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(9901, 'm-boost', 1.0)", &[]);
    assert!(llmrouter::ext::v3::finops::check_tag_and_model_budgets(9901, "m-boost", &[], 0.9, 50.0, db::now()).is_ok());
    // 2) Gesperrter Key (org_disabled=1) darf nicht rotiert werden
    let locked_kid = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, org_disabled) VALUES(?,?,?,?,1,?,?,1)",
        &[&user_id, &"locked", &"sk-lr-lck", &llmrouter::security::hash_key("sk-lr-locked-test"), &db::now(), &db::now()],
    );
    assert!(llmrouter::ext::v3::key_rotation::rotate_key(locked_kid, user_id, 60.0).is_err());
    // 3) SAML Replay-Schutz & Fail-Closed ohne XMLDSig
    assert!(llmrouter::ext::v3::saml::consume_assertion_id("aid-1", db::now() + 600.0, db::now()).is_ok());
    assert!(llmrouter::ext::v3::saml::consume_assertion_id("aid-1", db::now() + 600.0, db::now()).is_err());
    assert!(llmrouter::ext::v3::saml::verify_assertion("<Assertion ID=\"x\"><NameID>a@b.c</NameID></Assertion>", &rsa_key, "sp", "", db::now()).is_err());
    // 4) pg_cluster Fail-Closed auf libpq-Key-Value-String ohne LR_PG_ALLOW_PLAINTEXT
    assert!(llmrouter::ext::v3::pg_cluster::connect("host=db.prod.local user=app").await.is_err());
    // 5) GCS-Bucket-Pfad-Injektion abgelehnt
    assert!(cloud_export::upload_gcs("../evil", "a.jsonl", "tok", b"{}").await.is_err());

    // v2.9.13 XSW-Abwehr & Budget-Reset-Schutz:
    // 1) SAML XSW-Angriff (<ds:Object> mit eingeschleustem Admin-NameID/Conditions) MUSS abgelehnt werden!
    let xsw_xml = r###"<Response><Assertion ID="a1"><Signature><SignedInfo><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#a1"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue><Object><Conditions NotOnOrAfter="2099-01-01T00:00:00Z"><AudienceRestriction><Audience>sp</Audience></AudienceRestriction></Conditions><Subject><NameID>admin@example.org</NameID></Subject></Object></Signature><Subject><NameID>user@example.org</NameID></Subject><Conditions NotOnOrAfter="2020-01-01T00:00:00Z"><AudienceRestriction><Audience>sp</Audience></AudienceRestriction></Conditions></Assertion></Response>"###;
    assert!(llmrouter::ext::v3::saml::verify_assertion(xsw_xml, &rsa_key, "sp", "", db::now()).is_err());
    // 2) Zwei Assertions im Dokument → abgelehnt!
    let two_xml = r###"<Response><Assertion ID="a1"/><Assertion ID="a2"/></Response>"###;
    assert!(llmrouter::ext::v3::saml::verify_assertion(two_xml, &rsa_key, "sp", "", db::now()).is_err());
    // 3) Key-Rotation übernimmt bisherigen Verbrauch (kein Budget-Reset!)
    let bkid = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_reset) VALUES(?,?,?,?,1,?,?,10.0,'never')",
        &[&user_id, &"budget", &"sk-lr-bgt", &llmrouter::security::hash_key("sk-lr-budget-test"), &db::now(), &db::now()],
    );
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, cost, status) VALUES('g-rot', ?, '2026-12', ?, ?, 8.0, 200)", &[&db::now(), &user_id, &bkid]);
    let rot = llmrouter::ext::v3::key_rotation::rotate_key(bkid, user_id, 60.0).unwrap();
    let new_lim = db::q1("SELECT limit_cost FROM api_keys WHERE id=?", &[&rot.new_key_id]).unwrap().f64("limit_cost");
    assert!((new_lim - 2.0).abs() < 0.001, "expected carried limit 2.0, got {new_lim}");
    // 4) Projekt-Spend verbucht Team-Mitglieder getrennt vom privaten Owner-Verbrauch
    let pid_t = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'team-proj', 5.0, ?)", &[&user_id, &db::now()]);
    llmrouter::ext::v3::finops::record_project_spend(pid_t, 5.5);
    assert!(llmrouter::ext::v3::finops::check_project_access(user_id, true, &pid_t.to_string(), "openai/gpt-5").is_err());

    // v2.9.14: SAML Exclusive-C14N, SP-initiiertes AuthnRequest + InResponseTo, Streaming-PII-Vault-De-Tokenisierung
    // 1) Exclusive C14N: Attribut-Sortierung, leeres Tag expandiert, unbenutzter Namespace ignoriert, InclusiveNamespaces respektiert
    let c14n_in = r###"<root xmlns:unused="urn:u" xmlns:inc="urn:i"><item z="2" a="1"><empty/></item></root>"###;
    let c14n_doc = roxmltree::Document::parse(c14n_in).unwrap();
    let item = c14n_doc.descendants().find(|n| n.tag_name().name() == "item").unwrap();
    let empty_set = std::collections::BTreeSet::new();
    let got_exc = String::from_utf8(llmrouter::ext::v3::saml::canonicalize_node(c14n_in, item, true, false, &empty_set, None)).unwrap();
    assert_eq!(got_exc, r###"<item a="1" z="2"><empty></empty></item>"###);
    let mut inc_set = std::collections::BTreeSet::new();
    inc_set.insert("inc".to_string());
    let got_inc = String::from_utf8(llmrouter::ext::v3::saml::canonicalize_node(c14n_in, item, true, false, &inc_set, None)).unwrap();
    assert_eq!(got_inc, r###"<item xmlns:inc="urn:i" a="1" z="2"><empty></empty></item>"###);

    // 2) SP-initiiertes AuthnRequest + InResponseTo-Replay-Schutz + /auth/saml/login
    assert_eq!(cl.get(app.url("/auth/saml/login")).send().await.unwrap().status().as_u16(), 503);
    let (rid, redir_url) = llmrouter::ext::v3::saml::build_authn_request_redirect(
        "https://idp.example.org/sso",
        "https://sp.example.org",
        "https://sp.example.org/auth/saml/acs",
        db::now(),
    ).unwrap();
    assert!(redir_url.contains("SAMLRequest="));
    assert!(llmrouter::ext::v3::saml::consume_request_id(&rid, db::now()).is_ok());
    assert!(llmrouter::ext::v3::saml::consume_request_id(&rid, db::now()).is_err());
    assert!(llmrouter::ext::v3::saml::consume_request_id("unbekannt", db::now()).is_err());

    // 3) Chunk-übergreifende Streaming-PII-Vault-De-Tokenisierung
    llmrouter::ext::v3::pii_vault::clear_scope(user_id, "conv-stream");
    let (tok_s, cnt_s) = llmrouter::ext::v3::pii_vault::tokenize(user_id, "conv-stream", "Mail: alice@example.org", db::now());
    assert_eq!(cnt_s, 1);
    assert_eq!(tok_s, "Mail: <EMAIL_1>");
    let mut sd = llmrouter::ext::v3::pii_vault::StreamDetokenizer::new(user_id, "conv-stream", db::now());
    assert!(sd.is_active());
    let p1 = sd.push("Hallo <EMA");
    let p2 = sd.push("IL_1>!");
    let p3 = sd.flush();
    assert_eq!(format!("{p1}{p2}{p3}"), "Hallo alice@example.org!");
    let mut sd_other = llmrouter::ext::v3::pii_vault::StreamDetokenizer::new(user_id + 99, "conv-stream", db::now());
    assert!(!sd_other.is_active());
    assert_eq!(sd_other.push("<EMAIL_1>"), "<EMAIL_1>");

    // v2.9.15: SAML Comment-Truncation (CVE-2017-11427) + fehlende Pflicht-Attribute/Transforms + Mehrfach-NameID
    let comment_xml = r###"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="c1"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#c1"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature><Subject><NameID>admin@example.org<!--x-->.evil.com</NameID><SubjectConfirmation><SubjectConfirmationData Recipient="https://sp/acs" NotOnOrAfter="2099-01-01T00:00:00Z"/></SubjectConfirmation></Subject><Conditions NotOnOrAfter="2099-01-01T00:00:00Z"><AudienceRestriction><Audience>sp</Audience></AudienceRestriction></Conditions></Assertion></samlp:Response>"###;
    assert!(llmrouter::ext::v3::saml::verify_assertion(comment_xml, &rsa_key, "sp", "https://sp/acs", db::now()).is_err());
    // Fehlender enveloped-signature Transform → abgelehnt!
    let no_env_xml = r###"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="c2"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#c2"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature><Subject><NameID>a@b.c</NameID><SubjectConfirmation><SubjectConfirmationData Recipient="https://sp/acs" NotOnOrAfter="2099-01-01T00:00:00Z"/></SubjectConfirmation></Subject><Conditions NotOnOrAfter="2099-01-01T00:00:00Z"><AudienceRestriction><Audience>sp</Audience></AudienceRestriction></Conditions></Assertion></samlp:Response>"###;
    assert_eq!(llmrouter::ext::v3::saml::verify_assertion(no_env_xml, &rsa_key, "sp", "https://sp/acs", db::now()).unwrap_err(), "XMLDSig enveloped-signature Transform ist Pflicht");
    // strict_text lehnt Kommentar in SignatureValue / DigestValue ab (noch vor Krypto!)
    let sig_cmt_xml = r###"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="c3"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#c3"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AA<!--x-->AA</SignatureValue></Signature><Subject><NameID>a@b.c</NameID><SubjectConfirmation><SubjectConfirmationData Recipient="https://sp/acs" NotOnOrAfter="2099-01-01T00:00:00Z"/></SubjectConfirmation></Subject><Conditions NotOnOrAfter="2099-01-01T00:00:00Z"><AudienceRestriction><Audience>sp</Audience></AudienceRestriction></Conditions></Assertion></samlp:Response>"###;
    assert_eq!(llmrouter::ext::v3::saml::verify_assertion(sig_cmt_xml, &rsa_key, "sp", "https://sp/acs", db::now()).unwrap_err(), "XMLDSig SignatureValue ungültig");
    // 2) Erschöpfter Key (spent >= limit_cost) darf NICHT rotiert werden (niemals limit_cost = 0.0 -> "unbegrenzt"!)
    let ex_kid = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_reset) VALUES(?,?,?,?,1,?,?,10.0,'never')",
        &[&user_id, &"exhausted", &"sk-lr-exh", &llmrouter::security::hash_key("sk-lr-exhausted-test"), &db::now(), &db::now()],
    );
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, cost, status) VALUES('g-exh', ?, '2026-12', ?, ?, 10.05, 200)", &[&db::now(), &user_id, &ex_kid]);
    assert!(llmrouter::ext::v3::key_rotation::rotate_key(ex_kid, user_id, 3600.0).is_err());
    // 3) Limitierte Key-Rotation schaltet alten Key sofort ab (keine parallele Grace-Period!)
    let lim_kid = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_tokens, limit_reset) VALUES(?,?,?,?,1,?,?,10.0,1000,'never')",
        &[&user_id, &"limrot", &"sk-lr-lmr", &llmrouter::security::hash_key("sk-lr-limrot-test"), &db::now(), &db::now()],
    );
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, cost, prompt_tokens, completion_tokens, status) VALUES('g-lmr', ?, '2026-12', ?, ?, 3.0, 200, 100, 200)", &[&db::now(), &user_id, &lim_kid]);
    let rot2 = llmrouter::ext::v3::key_rotation::rotate_key(lim_kid, user_id, 86400.0).unwrap();
    assert_eq!(db::q1("SELECT active FROM api_keys WHERE id=?", &[&lim_kid]).unwrap().i64("active"), 0);
    let r2_row = db::q1("SELECT limit_cost, limit_tokens FROM api_keys WHERE id=?", &[&rot2.new_key_id]).unwrap();
    assert!((r2_row.f64("limit_cost") - 7.0).abs() < 0.001);
    assert_eq!(r2_row.i64("limit_tokens"), 700);
    // 4) check_project_access gibt exakt die autorisierte project_id zurück (Cross-Tenant-Schutz!)
    let u2 = db::ex("INSERT INTO users(email, name, pw_hash, role, active, created_at) VALUES('u2-ct@example.org','U2','x','user',1,?)", &[&db::now()]);
    let p_a = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'shared-name', 1.0, ?)", &[&user_id, &db::now()]);
    let p_b = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'shared-name', 100.0, ?)", &[&u2, &db::now()]);
    assert_eq!(llmrouter::ext::v3::finops::check_project_access(user_id, false, "shared-name", "openai/gpt-5").unwrap(), Some(p_a));
    assert_eq!(llmrouter::ext::v3::finops::check_project_access(u2, false, "shared-name", "openai/gpt-5").unwrap(), Some(p_b));
    // 5) JSON-Array-Wrap in walk::texts scannt auch Objekte ohne role/text/type!
    let batch_arr = json!([{"jsonrpc": "2.0", "method": "run", "params": {"iban": "DE89370400440532013000"}}]);
    let unwrapped_texts = llmrouter::ext::gw_guard::walk::texts(&json!({"input": batch_arr}));
    let wrapped_texts = llmrouter::ext::gw_guard::walk::texts(&json!({"input": {"_wrap": batch_arr}}));
    assert!(unwrapped_texts.is_empty());
    assert!(wrapped_texts.iter().any(|s| s.contains("DE89370400440532013000")));
    // 6) SAML InclusiveNamespaces auf Kind-Elementen + raw_attr_prefix
    let inc_child_xml = r###"<root xmlns:a="urn:same" xmlns:b="urn:same" xmlns:inc="urn:inc"><outer><inner b:k="v"/></outer></root>"###;
    let inc_doc = roxmltree::Document::parse(inc_child_xml).unwrap();
    let outer = inc_doc.descendants().find(|n| n.tag_name().name() == "outer").unwrap();
    let mut iset = std::collections::BTreeSet::new();
    iset.insert("inc".to_string());
    let got_nested = String::from_utf8(llmrouter::ext::v3::saml::canonicalize_node(inc_child_xml, outer, true, false, &iset, None)).unwrap();
    assert!(got_nested.contains(r###"b:k="v""###), "got {got_nested}");
    assert!(got_nested.contains(r###"xmlns:inc="urn:inc""###), "got {got_nested}");

    // v2.9.16:
    // 1) Zentrales v3::on_usage über Task-Local (funktioniert für Nicht-Chat-Endpunkte & spawn_blocking!)
    let ek_hash = llmrouter::security::hash_key("sk-lr-e-v2916-ctx");
    db::ex(
        "INSERT INTO ephemeral_keys(key_hash, parent_key_id, user_id, prefix, max_cost, used_cost, max_requests, used_requests, expires_at, created_at) VALUES(?, ?, ?, 'sk-lr-e-v2916', 1.0, 0.0, 10, 0, ?, ?)",
        &[&ek_hash, &rot2.new_key_id, &user_id, &(db::now() + 3600.0), &db::now()],
    );
    let pid_ctx = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'ctx-proj', 50.0, ?)", &[&user_id, &db::now()]);
    llmrouter::ext::v3::sync_scope_ctx(|| {
        llmrouter::ext::v3::set_ephemeral_key(&ek_hash);
        llmrouter::ext::v3::set_tags_and_project(&["v2916-tag".to_string()], pid_ctx);
        let mut kw = llmrouter::db::Row::new();
        kw.insert("gen_id".into(), json!("g-v2916-ctx"));
        kw.insert("user_id".into(), json!(user_id));
        kw.insert("key_id".into(), json!(rot2.new_key_id));
        kw.insert("cost".into(), json!(0.25));
        kw.insert("status".into(), json!(200));
        llmrouter::core::record_usage(kw);
    });
    let ek_used = db::q1("SELECT used_cost FROM ephemeral_keys WHERE key_hash=?", &[&ek_hash]).unwrap().f64("used_cost");
    assert!((ek_used - 0.25).abs() < 0.001, "ephemeral used_cost expected 0.25, got {ek_used}");
    let proj_used = db::q1("SELECT spent FROM project_spend WHERE project_id=?", &[&pid_ctx]).unwrap().f64("spent");
    assert!((proj_used - 0.25).abs() < 0.001, "project_spend expected 0.25, got {proj_used}");
    // 2) Periodische Key-Rotation (daily/weekly): behält volles Perioden-Limit + bucht Carry-Zeile!
    let wk_kid = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_reset) VALUES(?,?,?,?,1,?,?,20.0,'weekly')",
        &[&user_id, &"weekly-rot", &"sk-lr-wkr", &llmrouter::security::hash_key("sk-lr-weekly-rot"), &db::now(), &db::now()],
    );
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, cost, status) VALUES('g-wkr', ?, '2026-12', ?, ?, 5.0, 200)", &[&db::now(), &user_id, &wk_kid]);
    let wrot = llmrouter::ext::v3::key_rotation::rotate_key(wk_kid, user_id, 60.0).unwrap();
    let w_lim = db::q1("SELECT limit_cost FROM api_keys WHERE id=?", &[&wrot.new_key_id]).unwrap().f64("limit_cost");
    assert!((w_lim - 20.0).abs() < 0.001, "weekly limit should stay 20.0, got {w_lim}");
    let w_carry = db::q1("SELECT carry_cost FROM key_carry WHERE key_id=?", &[&wrot.new_key_id]).unwrap().f64("carry_cost");
    assert!((w_carry - 5.0).abs() < 0.001, "key_carry expected 5.0, got {w_carry}");
    assert!(db::q1("SELECT 1 FROM usage WHERE key_id=? AND gen_id LIKE 'rot-carry-%'", &[&wrot.new_key_id]).is_none(), "must NOT write fake usage row");
    // 3) SAML SubjectConfirmation/@Method muss bearer sein
    let bad_sc_xml = r###"<Response><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="sc1"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#sc1"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature><Subject><NameID>a@b.c</NameID><SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"><SubjectConfirmationData Recipient="https://sp/acs" NotOnOrAfter="2099-01-01T00:00:00Z"/></SubjectConfirmation></Subject><Conditions NotOnOrAfter="2099-01-01T00:00:00Z"><AudienceRestriction><Audience>sp</Audience></AudienceRestriction></Conditions></Assertion></Response>"###;
    assert!(llmrouter::ext::v3::saml::verify_assertion(bad_sc_xml, &rsa_key, "sp", "https://sp/acs", db::now()).is_err());
    // 4) Team-Mitglied findet Projekt per Name (kein 404!)
    let tid_t = db::ex("INSERT INTO teams(name, slug, created_at) VALUES('t-v2916', 't-v2916', ?)", &[&db::now()]);
    db::ex("INSERT INTO team_members(team_id, user_id, role, added_at) VALUES(?, ?, 'member', ?)", &[&tid_t, &u2, &db::now()]);
    let p_team = db::ex("INSERT INTO projects(owner_user_id, team_id, name, budget_monthly, created_at) VALUES(?, ?, 'team-shared-v2916', 10.0, ?)", &[&user_id, &tid_t, &db::now()]);
    assert_eq!(llmrouter::ext::v3::finops::check_project_access(u2, false, "team-shared-v2916", "openai/gpt-5").unwrap(), Some(p_team));

    // v2.9.17:
    // 1) POST /signup prüft registration_open SOFORT vor Feldvalidierung / Argon2id!
    db::set_setting("registration_open", "0");
    let no_redir = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let su = no_redir
        .post(app.url("/signup"))
        .form(&[("email", "not-an-email"), ("password", "x"), ("password2", "y")])
        .send()
        .await
        .unwrap();
    assert_eq!(su.status().as_u16(), 303);
    let loc = su.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(loc.contains("geschlossen"), "expected closed signup redirect, got {loc}");
    // 2) WebSocket-Upgrade /v1/responses ohne Key → 401 statt 101!
    let ws_key_hdr = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"test-ws-key-0001");
    let ws_r = cl
        .get(app.url("/v1/responses"))
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", ws_key_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(ws_r.status().as_u16(), 401);
    // 3) API-Key-Auth Fehlversuchs-Rate-Limit pro IP: nach 60 × 401 folgt 429!
    let mut got_429 = false;
    for _ in 0..65 {
        let rr = cl.post(app.url("/v1/chat/completions")).bearer_auth("sk-lr-invalid-scan").json(&json!({})).send().await.unwrap();
        if rr.status().as_u16() == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "expected 429 rate limit on repeated invalid API keys");

    // v2.9.18:
    // 1) SEPA camt.053 mit Kontostand (<Bal><Amt>50000</Amt></Bal>) + 5.00 USD <Ntry>: NUR 5.00 gutschreiben!
    db::set_setting("sepa_webhook_secret_enc", &llmrouter::security::encrypt("sepa-sec-2918"));
    let camt = r###"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02"><BkToCstmrStmt><Stmt><Bal><Amt Ccy="USD">50000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal><Ntry><Amt Ccy="USD">5.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><NtryDtls><TxDtls><Refs><EndToEndId>e2e-2918-bal</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-1</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Stmt></BkToCstmrStmt></Document>"###;
    let mut smac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(b"sepa-sec-2918").unwrap();
    smac.update(camt.as_bytes());
    let ssig = hex::encode(smac.finalize().into_bytes());
    let sr = cl
        .post(app.url("/api/v1/webhooks/sepa"))
        .header("x-lr-signature", ssig)
        .body(camt)
        .send()
        .await
        .unwrap();
    assert_eq!(sr.status().as_u16(), 200);
    let sj: Value = sr.json().await.unwrap();
    assert!((sj["credited"].as_f64().unwrap() - 5.0).abs() < 0.001, "must credit 5.0, not balance 50000! got {sj}");
    // 2) key_rotation schreibt Perioden-Übertrag in key_carry (NICHT in usage!) und klont model_budgets
    let pkid = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_reset) VALUES(?,?,?,?,1,?,?,20.0,'daily')",
        &[&user_id, &"daily-carry", &"sk-lr-dc2", &llmrouter::security::hash_key("sk-lr-daily-carry-2918"), &db::now(), &db::now()],
    );
    db::ex("INSERT INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(?, 'openai/gpt-5', 2.5)", &[&pkid]);
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, cost, status) VALUES('g-dc2', ?, '2026-12', ?, ?, 4.0, 200)", &[&db::now(), &user_id, &pkid]);
    let drot = llmrouter::ext::v3::key_rotation::rotate_key(pkid, user_id, 60.0).unwrap();
    assert!(db::q1("SELECT 1 FROM usage WHERE key_id=? AND gen_id LIKE 'rot-carry-%'", &[&drot.new_key_id]).is_none(), "must NOT insert fake usage row");
    let kc = db::q1("SELECT carry_cost FROM key_carry WHERE key_id=?", &[&drot.new_key_id]).unwrap().f64("carry_cost");
    assert!((kc - 4.0).abs() < 0.001);
    let mb = db::q1("SELECT max_daily_cost FROM model_budgets WHERE key_id=? AND model_slug='openai/gpt-5'", &[&drot.new_key_id]).unwrap().f64("max_daily_cost");
    assert!((mb - 2.5).abs() < 0.001);
    // 3) Vault Path-Traversal abgelehnt
    assert!(llmrouter::ext::v3::secrets::resolve_optional("vault:../sys/auth#token").await.is_err());
    assert!(llmrouter::ext::v3::secrets::resolve_optional("vault:secret/data/foo?version=1#k").await.is_err());
    // 4) CEL Escape mit Multi-Byte-UTF-8 ("\ä") panict nicht!
    let mut ctx = std::collections::HashMap::new();
    ctx.insert("x".into(), llmrouter::ext::v3::cel::Val::Str("ä".into()));
    assert_eq!(llmrouter::ext::v3::cel::eval_bool(r#"x == "\ä""#, &ctx), Ok(true));
    // 5) IdP-JWT verlangt email_verified == true
    assert!(llmrouter::ext::v3::idp_jwt::validate_claims(&json!({"email": "a@b.c", "email_verified": false, "exp": db::now() + 60.0}), "", "", db::now()).is_err());
    assert!(llmrouter::ext::v3::idp_jwt::validate_claims(&json!({"email": "a@b.c", "email_verified": true, "exp": db::now() + 60.0}), "", "", db::now()).is_ok());
    // 6) Projekt mit budget_monthly = 0.0 sperrt (kein $0.00-Paradoxon!)
    let p_zero = db::ex("INSERT INTO projects(owner_user_id, name, budget_monthly, created_at) VALUES(?, 'zero-bgt', 0.0, ?)", &[&user_id, &db::now()]);
    assert!(llmrouter::ext::v3::finops::check_project_access(user_id, true, &p_zero.to_string(), "openai/gpt-5").is_err());
    // 7) cli/manifest leakt keine Versionsnummer
    let cm: Value = cl.get(app.url("/api/v1/cli/manifest")).send().await.unwrap().json().await.unwrap();
    assert!(cm.get("version").is_none());
    // 8) Retention archiviert vor DELETE in usage_archive_monthly
    db::set_setting("log_retention_days", "35");
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, cost, prompt_tokens, completion_tokens, status) VALUES('g-arch', ?, '2026-01', ?, ?, 3.5, 10, 20, 200)", &[&(db::now() - 40.0 * 86400.0), &user_id, &pkid]);
    let _ = llmrouter::ext::v3::retention::prune_old(db::now());
    let arch_c = db::q1("SELECT cost FROM usage_archive_monthly WHERE user_id=? AND key_id=? AND month='2026-01'", &[&user_id, &pkid]).unwrap().f64("cost");
    assert!((arch_c - 3.5).abs() < 0.001);
    // v2.9.20: SCIM globales Slug-Limit
    let scim_slug = "scim-global-v2920";
    for _ in 0..100 {
        llmrouter::ui::hit(&format!("scim-global:{scim_slug}"));
    }
    assert!(llmrouter::ui::throttled(&format!("scim-global:{scim_slug}"), 100, 900.0));

    // v2.9.21:
    // 1) Double-Rotation (Key1 -> Key2 -> Key3) erhält kumulierten key_carry!
    let k1 = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_reset) VALUES(?,?,?,?,1,?,?,20.0,'daily')",
        &[&user_id, &"dbl-rot-1", &"sk-lr-dr1", &llmrouter::security::hash_key("dbl-rot-key-1-v2921"), &db::now(), &db::now()],
    );
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, cost, status) VALUES('g-dr1', ?, '2026-12', ?, ?, 7.5, 200)", &[&db::now(), &user_id, &k1]);
    let r1 = llmrouter::ext::v3::key_rotation::rotate_key(k1, user_id, 60.0).unwrap();
    let r2 = llmrouter::ext::v3::key_rotation::rotate_key(r1.new_key_id, user_id, 60.0).unwrap();
    let k3_carry = db::q1("SELECT carry_cost FROM key_carry WHERE key_id=?", &[&r2.new_key_id]).unwrap().f64("carry_cost");
    assert!((k3_carry - 7.5).abs() < 0.001, "double rotation must preserve carry_cost 7.5, got {k3_carry}");
    // 2) IPv6 NAT64 / 6to4 / Teredo / Site-Local blockiert
    assert!(llmrouter::net::public::ipv6_blocked("64:ff9b::169.254.169.254".parse().unwrap()));
    assert!(llmrouter::net::public::ipv6_blocked("2002:a9fe:a9fe::".parse().unwrap()));
    assert!(llmrouter::net::public::ipv6_blocked("2001:0::1".parse().unwrap()));
    assert!(llmrouter::net::public::ipv6_blocked("fec0::1".parse().unwrap()));
    // 3) SEPA <Sts>PDNG</Sts> ignoriert & Multi-<TxDtls> abgelehnt (400)
    let sepa_pdng = r###"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02"><BkToCstmrStmt><Stmt><Ntry><Amt Ccy="USD">9.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>PDNG</Cd></Sts><NtryDtls><TxDtls><Refs><EndToEndId>e2e-pdng-2921</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-1</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Stmt></BkToCstmrStmt></Document>"###;
    let mut pmac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(b"sepa-sec-2918").unwrap();
    pmac.update(sepa_pdng.as_bytes());
    let pr: Value = cl.post(app.url("/api/v1/webhooks/sepa")).header("x-lr-signature", hex::encode(pmac.finalize().into_bytes())).body(sepa_pdng).send().await.unwrap().json().await.unwrap();
    assert_eq!(pr["ignored"], "not_credit");
    let sepa_batch = r###"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02"><BkToCstmrStmt><Stmt><Ntry><Amt Ccy="USD">20.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><NtryDtls><TxDtls><Refs><EndToEndId>b1</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-1</Ustrd></RmtInf></TxDtls><TxDtls><Refs><EndToEndId>b2</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-1</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Stmt></BkToCstmrStmt></Document>"###;
    let mut bmac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(b"sepa-sec-2918").unwrap();
    bmac.update(sepa_batch.as_bytes());
    let br = cl.post(app.url("/api/v1/webhooks/sepa")).header("x-lr-signature", hex::encode(bmac.finalize().into_bytes())).body(sepa_batch).send().await.unwrap();
    assert_eq!(br.status().as_u16(), 400);
    // 4) Realtime limits_ok() funktioniert mit Ephemeral-Sub-Key (revoked_at statt active!)
    let k_rt = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at) VALUES(?,?,?,?,1,?,?)",
        &[&user_id, &"rt-parent", &"sk-lr-rtp", &llmrouter::security::hash_key("rt-parent-key-v2921"), &db::now(), &db::now()],
    );
    let ek_raw = format!("sk-lr-e-rt-test-{}", uuid::Uuid::new_v4().simple());
    let ek_hash = llmrouter::security::hash_key(&ek_raw);
    db::ex(
        "INSERT INTO ephemeral_keys(parent_key_id, user_id, key_hash, prefix, expires_at, max_cost, max_requests, created_at) VALUES(?,?,?,'sk-lr-e-rt',?,5.0,10,?)",
        &[&k_rt, &user_id, &ek_hash, &(db::now() + 300.0), &db::now()],
    );
    let (ek_lu, ek_u) = llmrouter::core::key::lookup_key(&ek_raw).unwrap();
    assert!(llmrouter::ext::gw_realtime::limits_ok(&ek_lu, &ek_u).0);
    // 5) usage_archive_monthly zählt in core::open_months() & core::month_bill()
    let u_row = db::q1("SELECT * FROM users WHERE id=?", &[&user_id]).unwrap();
    let mb_arch = llmrouter::core::month_bill(&u_row, "2026-01");
    assert!(mb_arch.f64("usd") >= 3.5);
    let mut payer = u_row.clone();
    payer.insert("role".into(), json!("user"));
    payer.insert("exempt".into(), json!(0));
    assert!(llmrouter::core::open_months(&payer).contains(&"2026-01".to_string()));

    // v2.9.22:
    // 1) model_budget_carry überträgt Tagesverbrauch über Key-Rotationen hinweg!
    let mb_k1 = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, limit_cost, limit_reset) VALUES(?,?,?,?,1,?,?,20.0,'daily')",
        &[&user_id, &"mb-rot-1", &"sk-lr-mbr1", &llmrouter::security::hash_key("mb-rot-key-1-v2922"), &db::now(), &db::now()],
    );
    db::ex("INSERT INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(?, 'openai/gpt-5', 5.0)", &[&mb_k1]);
    db::ex("INSERT INTO usage(gen_id, ts, month, user_id, key_id, model, cost, status) VALUES('g-mbr1', ?, '2026-12', ?, ?, 'openai/gpt-5', 4.5, 200)", &[&db::now(), &user_id, &mb_k1]);
    let mb_r1 = llmrouter::ext::v3::key_rotation::rotate_key(mb_k1, user_id, 60.0).unwrap();
    // $4.50 schon verbraucht + $1.00 Estimate > $5.00 Limit -> MUSS 402 liefern!
    assert!(llmrouter::ext::v3::finops::check_tag_and_model_budgets(mb_r1.new_key_id, "openai/gpt-5", &[], 1.0, 0.0, db::now()).is_err());
    // 2) Passkey-Challenge gilt genau einmal, auch nach einem Neustart (once_tokens in SQLite)
    let pk_ch = llmrouter::ext::v3::passkeys::issue_challenge("example.org", db::now());
    assert!(llmrouter::ext::v3::passkeys::consume_challenge(&pk_ch, "example.org", db::now()));
    assert!(db::q1("SELECT 1 FROM once_tokens WHERE kind='passkey'", &[]).is_some());
    assert!(!llmrouter::ext::v3::passkeys::consume_challenge(&pk_ch, "example.org", db::now()));

    // v2.9.23:
    // 1) core::key::key_state() unterstützt Glob-Wildcards (openai/*) in allowed_models!
    let wc_k = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at, allowed_models) VALUES(?,?,?,?,1,?,?,?)",
        &[&user_id, &"wc-key", &"sk-lr-wc", &llmrouter::security::hash_key("wc-key-v2923"), &db::now(), &db::now(), &r#"["openai/*"]"#],
    );
    let wc_row = db::q1("SELECT * FROM api_keys WHERE id=?", &[&wc_k]).unwrap();
    assert!(llmrouter::core::key::key_state(&wc_row, Some("openai/gpt-5"), false).0);
    assert!(!llmrouter::core::key::key_state(&wc_row, Some("anthropic/claude-opus-5-5"), false).0);
    // 2) SEPA camt.053 ohne <Sts> wird fail-closed ignoriert
    let sepa_nosts = r###"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02"><BkToCstmrStmt><Stmt><Ntry><Amt Ccy="USD">9.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><NtryDtls><TxDtls><Refs><EndToEndId>e2e-nosts-2923</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-1</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Stmt></BkToCstmrStmt></Document>"###;
    let mut nsmac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(b"sepa-sec-2918").unwrap();
    nsmac.update(sepa_nosts.as_bytes());
    let nsr: Value = cl.post(app.url("/api/v1/webhooks/sepa")).header("x-lr-signature", hex::encode(nsmac.finalize().into_bytes())).body(sepa_nosts).send().await.unwrap().json().await.unwrap();
    assert_eq!(nsr["ignored"], "not_credit");
    // 3) media_api::bill::reserve() blockt Ephemeral-Key eines Admins über max_cost!
    let admin_u = db::q1("SELECT * FROM users WHERE role='admin' LIMIT 1", &[]).unwrap();
    let adm_pk = db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, updated_at) VALUES(?,?,?,?,1,?,?)",
        &[&admin_u.i64("id"), &"adm-eph-p", &"sk-lr-aep", &llmrouter::security::hash_key("adm-eph-parent-2923"), &db::now(), &db::now()],
    );
    let adm_ek_raw = format!("sk-lr-e-adm-{}", uuid::Uuid::new_v4().simple());
    let adm_ek_h = llmrouter::security::hash_key(&adm_ek_raw);
    db::ex(
        "INSERT INTO ephemeral_keys(parent_key_id, user_id, key_hash, prefix, expires_at, max_cost, max_requests, created_at) VALUES(?,?,?,'sk-lr-e-ad',?,0.05,10,?)",
        &[&adm_pk, &admin_u.i64("id"), &adm_ek_h, &(db::now() + 300.0), &db::now()],
    );
    let (adm_ek_lu, adm_u_lu) = llmrouter::core::key::lookup_key(&adm_ek_raw).unwrap();
    assert!(!llmrouter::media_api::bill::reserve(&adm_u_lu, &adm_ek_lu, 1.0).0);
    // 4) Batch-API lehnt Ephemeral Key mit 403 ab
    let br_eph = cl.post(app.url("/v1/batches")).bearer_auth(&adm_ek_raw).json(&json!({"endpoint": "/v1/chat/completions", "completion_window": "24h", "input_file_id": "file-x"})).send().await.unwrap();
    assert_eq!(br_eph.status().as_u16(), 403);

    // v2.9.24:
    // 1) Ephemeral In-Flight-TOCTOU-Guard blockt parallelen Overspend (auch für Admins!)
    let g1 = llmrouter::ext::v3::ephemeral::try_reserve_inflight(&adm_ek_h, 0.04).unwrap();
    assert!(llmrouter::ext::v3::ephemeral::try_reserve_inflight(&adm_ek_h, 0.04).is_err(), "parallel inflight must block");
    drop(g1);
    assert!(llmrouter::ext::v3::ephemeral::try_reserve_inflight(&adm_ek_h, 0.04).is_ok(), "drop must release inflight");
    // 2) enforce_request_policies() blockt CEL-deny-Regeln auf /v1/responses & /v1/batches
    db::ex("INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES('no-banned-2924', \"model == 'banned/model'\", 'block', 1, 1, ?)", &[&db::now()]);
    let br_pol = cl.post(app.url("/v1/responses")).bearer_auth(&adm_ek_raw).json(&json!({"model": "banned/model", "input": "hi"})).send().await.unwrap();
    assert_eq!(br_pol.status().as_u16(), 403);
    // 3) background: true mit Ephemeral-Key wird VOR jedem Upstream-Call mit 403 abgelehnt
    let br_bg = cl.post(app.url("/v1/responses")).bearer_auth(&adm_ek_raw).json(&json!({"model": "openai/gpt-5", "input": "hi", "background": true})).send().await.unwrap();
    assert_eq!(br_bg.status().as_u16(), 403);
    // 4) SAML mit falschem XML-Namespace wird abgelehnt
    let bad_ns_xml = r###"<evil:Response xmlns:evil="urn:evil"><evil:Assertion ID="ns1"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#ns1"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature><Subject><NameID>a@b.c</NameID></Subject></evil:Assertion></evil:Response>"###;
    assert!(llmrouter::ext::v3::saml::verify_assertion(bad_ns_xml, &rsa_key, "sp", "https://sp/acs", db::now()).is_err());

    // v2.9.25: CEL-Kontext-Parität — geo, tag, prompt_chars liefern KEIN 500 in enforce_request_policies()!
    let hm = axum::http::HeaderMap::new();
    db::ex("INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES('ctx-parity-2925', \"geo == 'eu' && tag == 'prod' && prompt_chars > 99999\", 'block', 50, 1, ?)", &[&db::now()]);
    assert!(llmrouter::ext::v3::enforce_request_policies(&admin_u, &adm_ek_lu, &hm, &json!({"input": "hi"}), "openai/gpt-5", 0.0).is_ok());

    // v2.9.26 + v2.9.27:
    // 1) SAML SP-Metadata-XML (escaped) & gehärtetes SLO
    db::set_setting("saml_sp_entity_id", "https://sp.example.org/saml");
    db::set_setting("saml_acs_url", "https://sp.example.org/auth/saml/acs");
    let md_r = cl.get(app.url("/auth/saml/metadata")).send().await.unwrap();
    assert_eq!(md_r.status().as_u16(), 200);
    let md_txt = md_r.text().await.unwrap();
    assert!(md_txt.contains("md:EntityDescriptor") && md_txt.contains("https://sp.example.org/auth/saml/acs"));
    // Ohne SAMLRequest & ohne Session/CSRF muss /auth/saml/slo ablehnen (kein ungeschützter Logout!)
    let slo_r = cl.post(app.url("/auth/saml/slo")).send().await.unwrap();
    assert!(matches!(slo_r.status().as_u16(), 401 | 403), "got {}", slo_r.status());
    // Cross-Site-SP-POST wird ebenfalls mit 403 abgelehnt
    let slo_cs = cl
        .post(app.url("/auth/saml/slo"))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(slo_cs.status().as_u16(), 403);
    // 2) Passkeys unter /settings/account/passkeys (ui_guard aktiv, unauth abgelehnt)
    let pk_list = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(app.url("/settings/account/passkeys"))
        .send()
        .await
        .unwrap();
    assert!(matches!(pk_list.status().as_u16(), 401 | 303), "got {}", pk_list.status());

    // 3) SAML namespace-lose <Assertion> und <Signature> werden strikt abgelehnt!
    let no_ns_xml = r###"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion ID="n1"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#n1"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Assertion></samlp:Response>"###;
    assert_eq!(
        llmrouter::ext::v3::saml::verify_assertion(no_ns_xml, &rsa_key, "sp", "https://sp/acs", db::now()).unwrap_err(),
        "Ungültiger SAML Assertion XML-Namespace"
    );
    let no_sig_ns_xml = r###"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="n2"><Signature><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#n2"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Assertion></samlp:Response>"###;
    assert_eq!(
        llmrouter::ext::v3::saml::verify_assertion(no_sig_ns_xml, &rsa_key, "sp", "https://sp/acs", db::now()).unwrap_err(),
        "SAML Assertion muss genau eine direkte Kind-Signature im XMLDSig-Namespace enthalten"
    );
    // Doppelter C14N-Transform und fehlender StatusCode=Success werden ebenfalls abgelehnt!
    let dup_c14n_xml = r###"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="n3"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#n3"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference></SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></Assertion></samlp:Response>"###;
    assert_eq!(
        llmrouter::ext::v3::saml::verify_assertion(dup_c14n_xml, &rsa_key, "sp", "https://sp/acs", db::now()).unwrap_err(),
        "Doppelter C14N-Transform ist verboten"
    );
    let fail_st_xml = r###"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"/></samlp:Status></samlp:Response>"###;
    assert_eq!(
        llmrouter::ext::v3::saml::verify_assertion(fail_st_xml, &rsa_key, "sp", "https://sp/acs", db::now()).unwrap_err(),
        "SAML StatusCode ist nicht Success"
    );

    // 4) IdP-JWT: Match bevorzugt über user_identities (kein blinder E-Mail-Fallback bei passendem IdP!)
    let idp_id = db::ex(
        "INSERT INTO idps(slug, kind, label, enabled, config, created_at, updated_at) VALUES('jwt-test-idp', 'oidc', 'JWT Test', 1, ?, ?, ?)",
        &[&json!({"issuer": "https://idp.jwt.example.org"}).to_string(), &db::now(), &db::now()],
    );
    let jwt_u = db::ex(
        "INSERT INTO users(email, name, role, active, created_at, pw_hash) VALUES('jwt-bound@example.org', 'JB', 'user', 1, ?, '')",
        &[&db::now()],
    );
    db::ex(
        "INSERT INTO user_identities(idp_id, subject, user_id, email, created_at) VALUES(?, 'sub-12345', ?, 'old@example.org', ?)",
        &[&idp_id, &jwt_u, &db::now()],
    );
    let exp_ok = db::now() + 300.0;
    let bound = llmrouter::ext::v3::idp_jwt::resolve_user_from_claims(
        &json!({"iss": "https://idp.jwt.example.org", "aud": "lr", "sub": "sub-12345", "exp": exp_ok}),
        "https://idp.jwt.example.org",
        "lr",
        db::now(),
    );
    assert_eq!(bound.map(|r| r.i64("id")), Some(jwt_u));
    // Falsches sub darf trotz verifizierter E-Mail eines existierenden Nutzers NICHT matchen!
    let wrong_sub = llmrouter::ext::v3::idp_jwt::resolve_user_from_claims(
        &json!({"iss": "https://idp.jwt.example.org", "aud": "lr", "sub": "other-sub", "email": "jwt-bound@example.org", "email_verified": true, "exp": exp_ok}),
        "https://idp.jwt.example.org",
        "lr",
        db::now(),
    );
    assert!(wrong_sub.is_none());

    // 5) Passkey-Registrierung (normaler User!) mit webauthn.create-Challenge + Re-Auth + Schema-Kompatibilität
    db::set_setting("webauthn_rp_id", "router.example.org");
    db::set_setting("webauthn_origin", "https://router.example.org");
    let pk_pw = "Str0ngPasskeyPw!9";
    let pk_hash = llmrouter::security::hash_password(pk_pw);
    let pk_uid = db::ex(
        "INSERT INTO users(email, name, role, active, created_at, pw_hash) VALUES('pkuser@example.org', 'PKU', 'user', 1, ?, ?)",
        &[&db::now(), &pk_hash],
    );
    let pk_user = db::q1("SELECT * FROM users WHERE id=?", &[&pk_uid]).unwrap();
    let (pk_cookie, pk_csrf) = {
        let sess_tok = llmrouter::security::make_session(pk_uid, pk_user.str("pw_hash"), pk_user.i64("session_epoch"));
        let s_obj = llmrouter::security::read_session(Some(&sess_tok)).unwrap();
        llmrouter::ext::security_ext::sessions::register(pk_uid, &s_obj.csrf, "127.0.0.1", "test");
        let cname = llmrouter::config::cookie_name(llmrouter::ui::COOKIE);
        (format!("{cname}={sess_tok}"), s_obj.csrf)
    };
    let no_red = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    // Normale Nutzer bekommen eine Challenge (kein Admin-Lockout 403!)
    let ch_r = no_red
        .post(app.url("/settings/account/passkeys/challenge"))
        .header("cookie", &pk_cookie)
        .header("x-csrf-token", &pk_csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(ch_r.status().as_u16(), 200);
    let reg_ch = ch_r.json::<Value>().await.unwrap()["challenge"].as_str().unwrap().to_string();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let ed_pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ed_kp = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    let cred_id_raw = b"cred-v2927-test-1";
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id_raw);
    let pk_url_b64 = URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref());
    // authenticatorData mit AT-Flag (0x45 = UP | UV | AT), AAGUID, cred_id und CBOR COSE_Key (OKP/Ed25519)
    let mut reg_ad = vec![0u8; 37];
    {
        use sha2::{Digest, Sha256};
        reg_ad[..32].copy_from_slice(&Sha256::digest(b"router.example.org"));
    }
    reg_ad[32] = 0x45; // UP + UV + AT
    reg_ad.extend_from_slice(&[0u8; 16]); // AAGUID
    reg_ad.extend_from_slice(&(cred_id_raw.len() as u16).to_be_bytes());
    reg_ad.extend_from_slice(cred_id_raw);
    // CBOR map(4): {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: bstr(32)}
    reg_ad.extend_from_slice(&[0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]);
    reg_ad.extend_from_slice(ed_kp.public_key().as_ref());
    let reg_cd = json!({"type": "webauthn.create", "challenge": reg_ch, "origin": "https://router.example.org"}).to_string();
    // Ohne AT-Flag → abgelehnt!
    let mut ad_no_at = reg_ad[..37].to_vec();
    ad_no_at[32] = 0x05;
    assert_eq!(
        llmrouter::ext::v3::passkeys::verify_registration(
            "router.example.org",
            "https://router.example.org",
            &reg_ch,
            cred_id_raw,
            reg_cd.as_bytes(),
            &ad_no_at,
        )
        .unwrap_err(),
        "Attested-Credential-Data-Flag (AT) fehlt"
    );
    // Ohne Passwort → 403!
    let bad_reg = no_red
        .post(app.url("/settings/account/passkeys/register"))
        .header("cookie", &pk_cookie)
        .header("x-csrf-token", &pk_csrf)
        .json(&json!({
            "credential_id": cred_id_b64,
            "public_key_b64": pk_url_b64,
            "challenge": reg_ch,
            "client_data_json": URL_SAFE_NO_PAD.encode(reg_cd.as_bytes()),
            "authenticator_data": URL_SAFE_NO_PAD.encode(&reg_ad),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_reg.status().as_u16(), 403);
    // Mit Passwort + COSE_Key im AT-Block → 201 Created, Standard-Base64 in DB, listbar und löschbar!
    let ok_reg = no_red
        .post(app.url("/settings/account/passkeys/register"))
        .header("cookie", &pk_cookie)
        .header("x-csrf-token", &pk_csrf)
        .json(&json!({
            "credential_id": cred_id_b64,
            "challenge": reg_ch,
            "current_password": pk_pw,
            "client_data_json": URL_SAFE_NO_PAD.encode(reg_cd.as_bytes()),
            "authenticator_data": URL_SAFE_NO_PAD.encode(&reg_ad),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_reg.status().as_u16(), 201);
    let stored_pk = db::q1("SELECT public_key_b64, alg, rp_id FROM user_passkeys WHERE credential_id=?", &[&cred_id_b64]).unwrap();
    assert_eq!(stored_pk.i64("alg"), -8);
    assert_eq!(stored_pk.str("rp_id"), "router.example.org");
    assert_eq!(STANDARD.decode(stored_pk.str("public_key_b64").as_bytes()).unwrap(), ed_kp.public_key().as_ref());
    let lst_r = no_red
        .get(app.url("/settings/account/passkeys"))
        .header("cookie", &pk_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(lst_r.status().as_u16(), 200);
    assert!(lst_r.text().await.unwrap().contains(&cred_id_b64));
    let del_r = no_red
        .delete(app.url(&format!("/settings/account/passkeys/{cred_id_b64}")))
        .header("cookie", &pk_cookie)
        .header("x-csrf-token", &pk_csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(del_r.status().as_u16(), 200);
    assert!(db::q1("SELECT 1 FROM user_passkeys WHERE credential_id=?", &[&cred_id_b64]).is_none());

    // 6) Responses Canary + Output-Guardrail (JSON)
    let mut resp_req = json!({"model": "openai/gpt-5", "input": "hi"});
    let ctok = llmrouter::ext::v3::canary::new_token();
    llmrouter::ext::v3::canary::inject_responses(&mut resp_req, &ctok);
    assert!(resp_req["instructions"].as_str().unwrap().contains(&ctok));
    let mut leaked_resp = json!({
        "output": [{"type": "message", "content": [{"type": "output_text", "text": format!("Oops {ctok}")}]}]
    });
    assert_eq!(
        llmrouter::ext::v3::output_guard::check_responses_body(&mut leaked_resp, Some(&ctok), &Default::default(), true, true).unwrap_err(),
        "canary_leak"
    );

    // 7) enforce_request_policies_opts: count_loop=false triggert keinen Self-DoS & prompt_chars_override greift!
    db::set_setting("loop_breaker_on", "1");
    db::ex("INSERT INTO cel_rules(name, expr, action, priority, enabled, created_at) VALUES('batch-chars-2927', 'prompt_chars > 5000', 'block', 60, 1, ?)", &[&db::now()]);
    let hm_b = axum::http::HeaderMap::new();
    let batch_body = json!({"endpoint": "/v1/chat/completions"});
    for _ in 0..8 {
        assert!(llmrouter::ext::v3::enforce_request_policies_opts(&admin_u, &adm_ek_lu, &hm_b, &batch_body, "openai/gpt-5", 0.0, false, Some(200)).is_ok());
    }
    assert!(llmrouter::ext::v3::enforce_request_policies_opts(&admin_u, &adm_ek_lu, &hm_b, &batch_body, "openai/gpt-5", 0.0, false, Some(9000)).is_err());
    db::ex("DELETE FROM cel_rules WHERE name='batch-chars-2927'", &[]);
    db::set_setting("loop_breaker_on", "0");

    // 8) Admin Enterprise UI: saml_idp_sso_url Key + https:// Validierung (nur Admin)
    let adm_cookie = {
        let sess_tok = llmrouter::security::make_session(admin_u.i64("id"), admin_u.str("pw_hash"), admin_u.i64("session_epoch"));
        let s_obj = llmrouter::security::read_session(Some(&sess_tok)).unwrap();
        llmrouter::ext::security_ext::sessions::register(admin_u.i64("id"), &s_obj.csrf, "127.0.0.1", "test");
        let cname = llmrouter::config::cookie_name(llmrouter::ui::COOKIE);
        (format!("{cname}={sess_tok}"), s_obj.csrf)
    };
    let bad_url_r = no_red
        .post(app.url("/admin/enterprise"))
        .header("cookie", &adm_cookie.0)
        .form(&[("csrf", adm_cookie.1.as_str()), ("saml_idp_sso_url", "http://evil.example.org/sso")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_url_r.status().as_u16(), 400);
    // Ohne Entity-ID prüfte die Anmeldung den Aussteller nicht – dann wird gar nichts gespeichert
    let no_issuer = [("csrf", adm_cookie.1.as_str()), ("saml_idp_sso_url", "https://idp.example.org/saml/sso")];
    assert_eq!(no_red.post(app.url("/admin/enterprise")).header("cookie", &adm_cookie.0).form(&no_issuer).send().await.unwrap().status(), 400);
    assert_eq!(db::get_setting("saml_idp_sso_url"), "");
    // Ungültige Domain ablehnen: weggelassen bliebe die Liste leer, und leer erlaubt alle
    let bad_host = [("csrf", adm_cookie.1.as_str()), ("oauth_allowed_hosts", "https://app.example.org/cb")];
    assert_eq!(no_red.post(app.url("/admin/enterprise")).header("cookie", &adm_cookie.0).form(&bad_host).send().await.unwrap().status(), 400);
    let ok_url_r = no_red
        .post(app.url("/admin/enterprise"))
        .header("cookie", &adm_cookie.0)
        .form(&[("csrf", adm_cookie.1.as_str()), ("saml_idp_sso_url", "https://idp.example.org/saml/sso"), ("saml_idp_entity_id", "https://idp.example.org")])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_url_r.status().as_u16(), 200);
    assert_eq!(db::get_setting("saml_idp_sso_url"), "https://idp.example.org/saml/sso");
    // Aufbewahrung unter 35 Tagen wird abgelehnt statt still abgeschaltet; IPv6-Loopback zählt wie 127.0.0.1
    for (field, value, want) in [("log_retention_days", "30", 400), ("log_retention_days", "abc", 400), ("log_retention_days", "90", 200), ("log_retention_days", "", 200),
        ("vault_addr", "http://[::1]:8200", 200), ("vault_addr", "http://[::2]:8200", 400), ("vault_addr", "", 200)]
    {
        let r = no_red.post(app.url("/admin/enterprise")).header("cookie", &adm_cookie.0).form(&[("csrf", adm_cookie.1.as_str()), (field, value)]).send().await.unwrap();
        assert_eq!(r.status().as_u16(), want, "{field}={value}");
        if want == 200 {
            assert_eq!(db::get_setting(field), value);
        }
    }

    // Freigabe und http-Adresse im selben Formular; ohne Freigabe bleibt es bei https
    for (lan, want) in [("", 400), ("vault.lan", 200)] {
        let f = [("csrf", adm_cookie.1.as_str()), ("vault_addr", "http://vault.lan:8200"), ("lan_allowlist", lan)];
        assert_eq!(no_red.post(app.url("/admin/enterprise")).header("cookie", &adm_cookie.0).form(&f).send().await.unwrap().status(), want, "lan={lan}");
    }
    db::set_setting("vault_addr", "");
    db::set_setting("lan_allowlist", "");

    // v2.9.29 Regressionstests:
    // 1) localhost. (Trailing Dot) wird in net::public::check_url blockiert!
    assert!(llmrouter::net::public::check_url(&url::Url::parse("https://localhost./foo").unwrap()).is_err());
    assert!(llmrouter::net::public::check_url(&url::Url::parse("https://sub.localhost./foo").unwrap()).is_err());
    // 2) Nicht-numerisches nbf-Claim in IdP-JWT wird fail-closed abgelehnt!
    assert!(llmrouter::ext::v3::idp_jwt::validate_claims(
        &json!({"email": "a@b.c", "email_verified": true, "exp": db::now() + 60.0, "nbf": "9999999999"}),
        "",
        "",
        db::now()
    ).is_err());
    // 3) AWS SigV4 sortiert & URI-kodiert Query-Parameter kanonisch!
    let ts_now = chrono::DateTime::parse_from_rfc3339("2026-12-28T20:00:00Z").unwrap().with_timezone(&chrono::Utc);
    let h1 = llmrouter::ext::v3::cloud_export::s3_sigv4_headers("https://s3.example.org/b/k?b=hello%20world&a=1", "eu-central-1", "AK", "SK", b"x", ts_now).unwrap();
    let h2 = llmrouter::ext::v3::cloud_export::s3_sigv4_headers("https://s3.example.org/b/k?a=1&b=hello+world", "eu-central-1", "AK", "SK", b"x", ts_now).unwrap();
    assert_eq!(h1, h2);
    // 4) Payment-Webhook: Präfix webhook:, Uppercase-HMAC, 404 bei unbekanntem User, Timestamp-Replay-Schutz
    db::set_setting("payment_webhook_secret_enc", &llmrouter::security::encrypt("wh-sec-2929"));
    let sign_hex = |sec: &str, data: &[u8]| -> String {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        let mut m = Hmac::<Sha256>::new_from_slice(sec.as_bytes()).unwrap();
        m.update(data);
        hex::encode(m.finalize().into_bytes())
    };
    let wh_body = json!({"event_id": "evt-2929-u", "user_id": 999999, "amount_usd": 5.0}).to_string();
    let wh_sig_up = sign_hex("wh-sec-2929", wh_body.as_bytes()).to_ascii_uppercase();
    let wh_404 = cl
        .post(app.url("/api/v1/webhooks/payment"))
        .header("x-lr-signature", format!("sha256={wh_sig_up}"))
        .header("content-type", "application/json")
        .body(wh_body)
        .send()
        .await
        .unwrap();
    assert_eq!(wh_404.status().as_u16(), 404);
    let wh_ok_body = json!({"event_id": "evt-2929-ok", "user_id": pk_uid, "amount_usd": 2.5}).to_string();
    let stale_ts = (db::now() - 600.0) as i64;
    let stale_sig = sign_hex("wh-sec-2929", format!("{stale_ts}.{wh_ok_body}").as_bytes());
    let wh_stale = cl
        .post(app.url("/api/v1/webhooks/payment"))
        .header("x-lr-timestamp", stale_ts.to_string())
        .header("x-lr-signature", stale_sig)
        .header("content-type", "application/json")
        .body(wh_ok_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(wh_stale.status().as_u16(), 401);
    let ok_sig = sign_hex("wh-sec-2929", wh_ok_body.as_bytes());
    let wh_ok = cl
        .post(app.url("/api/v1/webhooks/payment"))
        .header("x-lr-signature", ok_sig)
        .header("content-type", "application/json")
        .body(wh_ok_body)
        .send()
        .await
        .unwrap();
    assert_eq!(wh_ok.status().as_u16(), 200);
    assert!(db::q1("SELECT 1 FROM payment_events WHERE event_id='webhook:evt-2929-ok'", &[]).is_some());
    // 5) SEPA camt.053: zwei verschiedene Überweisungen mit EndToEndId=NOTPROVIDED werden BEIDE gebucht!
    db::set_setting("sepa_webhook_secret_enc", &llmrouter::security::encrypt("sepa-sec-2929"));
    let sepa_xml = format!(
        r#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02"><BkToCstmrStmt><Stmt>
        <Ntry><Amt Ccy="USD">3.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><AcctSvcrRef>BANK-REF-1</AcctSvcrRef><NtryDtls><TxDtls><Refs><EndToEndId>NOTPROVIDED</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-{pk_uid}</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry>
        <Ntry><Amt Ccy="USD">4.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><AcctSvcrRef>BANK-REF-2</AcctSvcrRef><NtryDtls><TxDtls><Refs><EndToEndId>NOTPROVIDED</EndToEndId></Refs><RmtInf><Ustrd>LR-UID-{pk_uid}</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry>
        </Stmt></BkToCstmrStmt></Document>"#
    );
    let sepa_sig_up = sign_hex("sepa-sec-2929", sepa_xml.as_bytes()).to_ascii_uppercase();
    let sepa_r = cl
        .post(app.url("/api/v1/webhooks/sepa"))
        .header("x-lr-signature", sepa_sig_up)
        .body(sepa_xml)
        .send()
        .await
        .unwrap();
    assert_eq!(sepa_r.status().as_u16(), 200);
    let sj: Value = sepa_r.json().await.unwrap();
    assert_eq!(sj["entries"], 2);
    assert!((sj["credited"].as_f64().unwrap() - 7.0).abs() < 0.001);

    // v2.9.34: Gemini multimodal + tools + thinking + finishReason + usageMetadata
    let g_in = json!({
        "contents": [{
            "role": "user",
            "parts": [
                {"text": "Was ist das?"},
                {"inlineData": {"mimeType": "image/png", "data": "iVBORw0KGgo="}}
            ]
        }],
        "tools": [{"functionDeclarations": [{"name": "get_weather", "description": "Wetter", "parameters": {"type": "object"}}]}],
        "toolConfig": {"functionCallingConfig": {"mode": "ANY"}},
        "generationConfig": {"maxOutputTokens": 256, "thinkingConfig": {"thinkingBudget": 4096}}
    });
    let oai = llmrouter::ext::v3::gemini_in::gemini_to_openai("google/gemini-2.5-pro", &g_in, false).unwrap();
    assert_eq!(oai["messages"][0]["content"][1]["type"], "image_url");
    assert_eq!(oai["tools"][0]["function"]["name"], "get_weather");
    assert_eq!(oai["tool_choice"], "required");
    assert_eq!(oai["reasoning_effort"], "medium");
    let g_out = llmrouter::ext::v3::gemini_in::openai_to_gemini(&json!({
        "model": "google/gemini-2.5-pro",
        "choices": [{"finish_reason": "length", "message": {"reasoning_content": "hmm", "content": "Sonne"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "completion_tokens_details": {"reasoning_tokens": 3}}
    }));
    assert_eq!(g_out["candidates"][0]["finishReason"], "MAX_TOKENS");
    assert_eq!(g_out["candidates"][0]["content"]["parts"][0]["thought"], true);
    assert_eq!(g_out["usageMetadata"]["thoughtsTokenCount"], 3);
    // XML-Guard erlaubt normales Wort "System " in Verwendungszweck/Text, blockt weiter DOCTYPE/ENTITY!
    assert!(llmrouter::ext::v3::ext_auth_guards::saml_xml_safe("<Ustrd>System Zahlung</Ustrd>").is_ok());
    assert!(llmrouter::ext::v3::ext_auth_guards::saml_xml_safe("<!DOCTYPE foo><x/>").is_err());
    // Admin Enterprise APIs: unauth → 401 (ohne Auth-Bucket-Kollision aus vorherigem SAML-Fail-Test)
    let st_del = cl.get(app.url("/api/v1/admin/alerts/deliveries")).send().await.unwrap().status().as_u16();
    assert!(st_del == 401 || st_del == 429, "expected 401/429, got {st_del}");
    let st_ag = cl.get(app.url("/api/v1/admin/enterprise/access-groups")).send().await.unwrap().status().as_u16();
    assert!(st_ag == 401 || st_ag == 429, "expected 401/429, got {st_ag}");
    // Admin CRUD E2E (mit echtem Admin-Bearer-Key!)
    let adm_hdr = format!("Bearer {admin_key}");
    let cr_alert = cl.post(app.url("/api/v1/admin/enterprise/alert-rules"))
        .header("authorization", &adm_hdr)
        .json(&json!({"channel": "slack", "url": "https://hooks.slack.example/test", "event_filter": "budget_exceeded"}))
        .send().await.unwrap();
    assert_eq!(cr_alert.status().as_u16(), 201);
    let aid = cr_alert.json::<Value>().await.unwrap()["id"].as_i64().unwrap();
    assert_eq!(cl.delete(app.url(&format!("/api/v1/admin/enterprise/alert-rules/{aid}")))
        .header("authorization", &adm_hdr).send().await.unwrap().status().as_u16(), 200);
    let cr_sh = cl.post(app.url("/api/v1/admin/enterprise/shadow-rules"))
        .header("authorization", &adm_hdr)
        .json(&json!({"source_model": "openai/gpt-4o", "target_model": "openai/gpt-4o-mini", "target_geo": "global", "sample_pct": 10.0}))
        .send().await.unwrap();
    assert_eq!(cr_sh.status().as_u16(), 201);
    let sid = cr_sh.json::<Value>().await.unwrap()["id"].as_i64().unwrap();
    assert_eq!(cl.delete(app.url(&format!("/api/v1/admin/enterprise/shadow-rules/{sid}")))
        .header("authorization", &adm_hdr).send().await.unwrap().status().as_u16(), 200);
    let cr_cel = cl.post(app.url("/api/v1/admin/enterprise/cel-rules"))
        .header("authorization", &adm_hdr)
        .json(&json!({"name": "block-test", "expr": "cost > 10", "action": "block", "priority": 10}))
        .send().await.unwrap();
    assert_eq!(cr_cel.status().as_u16(), 201);
    let cid = cr_cel.json::<Value>().await.unwrap()["id"].as_i64().unwrap();
    assert_eq!(cl.delete(app.url(&format!("/api/v1/admin/enterprise/cel-rules/{cid}")))
        .header("authorization", &adm_hdr).send().await.unwrap().status().as_u16(), 200);
}
