//! test_check_input_no_config_is_noop, test_check_input_mask_block_terms_length,
//! test_merge_user_only_tightens_admin_overrides, test_check_input_moderation
use crate::{LOCK, clear_guardrails, k, mod_last, mod_len, setup, u};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::gw_guard::{add_openai_host, check_input, effective, normalize, remove_openai_host, store};
use serde_json::{Value, json};

fn secret_akia() -> String {
    format!("key {}", "AKIAIOSFODNN7EXAMPLE")
}

fn text_of(v: &Value) -> String {
    v.to_string()
}

#[tokio::test]
async fn test_check_input_no_config_is_noop() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    clear_guardrails();
    let body = json!({"model": "x", "messages": [{"role": "user", "content": format!("a@b.de sk-{}", "proj-abcdefghijklmnopqrstuvwxyz")}]});
    let (out, e) = check_input(&env.app.state, Some(&u(env.user)), Some(&k(env.ukey_id)), body.clone(), "openai", "chat").await;
    assert_eq!(out, body);
    assert!(e.is_none());
}

#[tokio::test]
async fn test_check_input_mask_block_terms_length() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    clear_guardrails();
    let (us, ks) = (u(env.user), k(env.ukey_id));
    let st = &env.app.state;
    db::ex("DELETE FROM guardrail_events", &[]);
    store::save(
        "global",
        &json!({"pii": {"email": "mask", "phone": "mask", "secret": "block"}, "blocked_terms": ["Projekt Phoenix"]}),
        true,
        Some(env.admin),
    );
    let body = json!({"model": "x", "messages": [{"role": "user", "content": [{"type": "text", "text": "Schreib an a@b.de oder 0171 1234567"}]}]});
    let (out, e) = check_input(st, Some(&us), Some(&ks), body.clone(), "openai", "chat").await;
    assert!(e.is_none());
    assert_eq!(out["messages"][0]["content"][0]["text"], "Schreib an [EMAIL] oder [TELEFON]");
    assert!(body["messages"][0]["content"][0]["text"].as_str().unwrap_or("").starts_with("Schreib an a@b.de"));
    let (_, e) = check_input(st, Some(&us), Some(&ks), json!({"model": "x", "messages": [{"role": "user", "content": secret_akia()}]}), "openai", "chat").await;
    let e = e.expect("Blockade");
    assert_eq!(e.status, 400);
    assert_eq!(e.kind.as_deref(), Some("guardrail"));
    assert!(e.message.contains("API-Keys"), "{}", e.message);
    let (_, e) = check_input(st, Some(&us), Some(&ks), json!({"model": "x", "system": "Interna zu projekt phoenix", "messages": []}), "anthropic", "messages").await;
    assert!(e.expect("Begriff").message.contains("gesperrten Begriff"));
    let (_, e) = check_input(st, Some(&us), Some(&ks), json!({"model": "x", "input": "Phoenixe fliegen"}), "responses", "responses").await;
    assert!(e.is_none()); // ganze Wörter
    let ev = db::q("SELECT kind, action, detail FROM guardrail_events ORDER BY id", &[]);
    let kinds: Vec<(String, String)> = ev.iter().map(|r| (r.str("kind").to_string(), r.str("action").to_string())).collect();
    assert_eq!(kinds, vec![("pii".into(), "mask".into()), ("pii".into(), "block".into()), ("terms".into(), "block".into())]);
    assert_eq!(ev[0].str("detail"), "email:1,phone:1");
    assert!(!text_of(&json!(ev.iter().map(|r| Value::Object(r.clone())).collect::<Vec<_>>())).contains("a@b.de"));
    // Längenlimit pro Key (vom Nutzer gesetzt → verschärft)
    store::save(&format!("key:{}", ks.i64("id")), &json!({"max_input_chars": 10}), false, Some(env.user));
    let long = json!({"model": "x", "messages": [{"role": "user", "content": "x".repeat(11)}]});
    let (_, e) = check_input(st, Some(&us), Some(&ks), long.clone(), "openai", "chat").await;
    assert!(e.expect("zu lang").message.contains("zu lang"));
    let (_, e) = check_input(st, Some(&us), None, long, "openai", "chat").await;
    assert!(e.is_none()); // gilt nur für diesen Key
    clear_guardrails();
}

#[tokio::test]
async fn test_merge_user_only_tightens_admin_overrides() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    clear_guardrails();
    let (us, ks) = (u(env.user), k(env.ukey_id));
    store::save("global", &json!({"pii": {"email": "block"}, "moderation": "block", "max_input_chars": 100, "blocked_terms": ["a"]}), true, Some(env.admin));
    // Nutzer will lockern → bleibt streng
    store::save(
        &format!("user:{}", us.i64("id")),
        &json!({"pii": {"email": "off", "iban": "mask"}, "moderation": "off", "max_input_chars": 1000, "blocked_terms": ["b"]}),
        false,
        Some(us.i64("id")),
    );
    let eff = effective(Some(&us), Some(&ks));
    assert_eq!(eff.pii.get("email").map(String::as_str), Some("block"));
    assert_eq!(eff.pii.get("iban").map(String::as_str), Some("mask"));
    assert_eq!(eff.moderation, "block");
    assert_eq!(eff.max_input_chars, Some(100));
    assert_eq!(eff.blocked_terms, vec!["a", "b"]);
    // Admin-Override für den Key lockert bewusst
    store::save(&format!("key:{}", ks.i64("id")), &json!({"pii": {"email": "off"}, "moderation": "off", "max_input_chars": 5000}), true, Some(env.admin));
    let eff = effective(Some(&us), Some(&ks));
    assert_eq!(eff.pii.get("email").map(String::as_str), Some("off"));
    assert_eq!(eff.moderation, "off");
    assert_eq!(eff.max_input_chars, Some(5000));
    assert_eq!(eff.pii.get("iban").map(String::as_str), Some("mask"));
    assert_eq!(eff.blocked_terms, vec!["a", "b"]);
    // anderer Nutzer: nur global
    let o = effective(Some(&u(env.other)), None);
    assert_eq!(o.pii.len(), 1);
    assert_eq!(o.pii.get("email").map(String::as_str), Some("block"));
    // altes Format pii: "mask" + pii_kinds
    let n = normalize(&json!({"pii": "mask", "pii_kinds": ["email", "ip"]}));
    let p = n.pii.expect("pii");
    assert_eq!(p.len(), 2);
    assert_eq!(p.get("email").map(String::as_str), Some("mask"));
    assert_eq!(p.get("ip").map(String::as_str), Some("mask"));
    clear_guardrails();
}

#[tokio::test]
async fn test_check_input_moderation() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    clear_guardrails();
    let st = &env.app.state;
    let us = u(env.user);
    store::save("global", &json!({"moderation": "block"}), true, Some(env.admin));
    let n0 = mod_len();
    let (_, e) = check_input(st, Some(&us), None, json!({"model": "x", "messages": [{"role": "user", "content": "alles gut"}]}), "openai", "chat").await;
    assert!(e.is_none());
    assert_eq!(mod_len(), n0 + 1);
    assert_eq!(mod_last().body["input"], json!(["alles gut"]));
    let (_, e) = check_input(st, Some(&us), None, json!({"model": "x", "messages": [{"role": "user", "content": "das ist BÖSE"}]}), "openai", "chat").await;
    let e = e.expect("markiert");
    assert_eq!(e.status, 400);
    assert!(e.message.contains("violence"), "{}", e.message);
    assert_eq!(db::q1("SELECT kind, action, detail FROM guardrail_events ORDER BY id DESC LIMIT 1", &[]).expect("event").str("detail"), "violence");
    // Bilder gehen nicht an die Moderation
    let body = json!({"model": "x", "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:x"}}, {"type": "text", "text": "nur text"}]}]});
    check_input(st, Some(&us), None, body, "openai", "chat").await;
    assert_eq!(mod_last().body["input"], json!(["nur text"]));
    // kein Provider → fail closed (503) – S4: dazu den Test-Host vor der Auto-Erkennung entfernen
    remove_openai_host("127.0.0.1/gwoa/");
    db::set_setting("gw_moderation_provider", "");
    let (_, e) = check_input(st, Some(&us), None, json!({"model": "x", "messages": [{"role": "user", "content": "x"}]}), "openai", "chat").await;
    assert_eq!(e.expect("503").status, 503);
    add_openai_host("127.0.0.1/gwoa/");
    db::set_setting("gw_moderation_provider", "gw-openai");
    clear_guardrails();
}
