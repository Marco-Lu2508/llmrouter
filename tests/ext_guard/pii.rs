//! test_scan_detectors, test_walker_all_formats
use llmrouter::ext::gw_guard::pii::{KINDS, scan};
use llmrouter::ext::gw_guard::walk;
use serde_json::{Value, json};

fn counts(f: &std::collections::BTreeMap<String, usize>) -> Vec<(String, usize)> {
    f.iter().map(|(k, v)| (k.clone(), *v)).collect()
}

fn pair(k: &str, n: usize) -> Vec<(String, usize)> {
    vec![(k.to_string(), n)]
}

#[test]
fn test_scan_detectors() {
    let allk: Vec<&str> = KINDS.to_vec();
    let (t, f) = scan("Mail an max.mustermann@example.de bitte", &allk);
    assert_eq!(t, "Mail an [EMAIL] bitte");
    assert_eq!(counts(&f), pair("email", 1));
    for ph in ["+49 171 1234567", "0171/1234567", "+49 (0)30 1234567", "0049 30 12345678", "+1 415 555 2671"] {
        let (t, f) = scan(&format!("Ruf an: {ph}."), &allk);
        assert_eq!(f.get("phone"), Some(&1), "{ph} {t}");
        assert!(t.contains("[TELEFON]"), "{ph} {t}");
    }
    let (t, f) = scan("IBAN DE89 3704 0044 0532 0130 00 und DE89370400440532013000", &allk);
    assert_eq!(counts(&f), pair("iban", 2));
    assert_eq!(t.matches("[IBAN]").count(), 2);
    assert!(scan("DE00 1234 5678 9012 3456 78", &["iban"]).1.is_empty()); // falsche Prüfziffer
    let (t, f) = scan("Karte 4111 1111 1111 1111, ungültig 4111 1111 1111 1112", &allk);
    assert_eq!(f.get("card"), Some(&1));
    assert!(t.contains("[KARTE]") && t.contains("1112"));
    let (t, f) = scan("Server 192.168.1.10 und 2001:db8::1, Zeit 12:30:45", &allk);
    assert_eq!(counts(&f), pair("ip", 2));
    assert!(t.contains("12:30:45"));
    let sec = format!(
        "key sk-{} aws {} gh ghp_{} -----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY----- ende",
        "proj-abcdefghijklmnopqrstuvwxyz123456", "AKIAIOSFODNN7EXAMPLE", "abcdefghijklmnopqrstuvwxyz0123456789"
    );
    let (t, f) = scan(&sec, &allk);
    assert_eq!(counts(&f), pair("secret", 4));
    assert!(!t.contains("MIIEow") && !t.contains("AKIA") && t.ends_with("ende"), "{t}");
    // keine Fehlalarme bei üblichem Text
    for ok in ["Version 1.2.3 vom 24.11.2026", "Preis 12,50 € am 2026-11-24", "Seite 42 von 100", "Bestellnummer 123456", "ISBN 978-3-16-148410-0", "um 10:30 Uhr"] {
        assert!(scan(ok, &allk).1.is_empty(), "{ok}");
    }
    // nur gewählte Kategorien
    assert_eq!(counts(&scan("a@b.de 192.168.0.1", &["ip"]).1), pair("ip", 1));
}

fn mask_body(b: &Value) -> Value {
    let mut mask = |s: &str| scan(s, &["email"]).0;
    walk::body(b, &mut mask)
}

#[test]
fn test_walker_all_formats() {
    let img = json!({"type": "image_url", "image_url": {"url": "data:image/png;base64,QUJDRA=="}});
    let oa = json!({"model": "x", "messages": [
        {"role": "system", "content": "sys a@b.de"},
        {"role": "user", "content": [{"type": "text", "text": "hallo a@b.de"}, img]},
        {"role": "assistant", "content": null, "tool_calls": [{"id": "1", "type": "function", "function": {"name": "f", "arguments": "{\"m\":\"x@y.de\"}"}}]},
        {"role": "tool", "tool_call_id": "1", "content": "ergebnis c@d.de"}]});
    let out = mask_body(&oa);
    assert_eq!(out["messages"][0]["content"], "sys [EMAIL]");
    assert_eq!(out["messages"][1]["content"][0]["text"], "hallo [EMAIL]");
    assert_eq!(out["messages"][1]["content"][1], img);
    assert_eq!(out["messages"][2]["tool_calls"][0]["function"]["arguments"], "{\"m\":\"[EMAIL]\"}"); // Tool-Argumente werden seit v2.8.2 ebenfalls geprüft/maskiert
    assert_eq!(out["messages"][3]["content"], "ergebnis [EMAIL]");
    assert_eq!(oa["messages"][0]["content"], "sys a@b.de"); // Original unverändert

    let an = json!({"model": "x", "system": [{"type": "text", "text": "S a@b.de", "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "QUJD"}}, {"type": "text", "text": "T a@b.de"}]},
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "a@b.de", "signature": "sig"}, {"type": "tool_use", "id": "t1", "name": "f", "input": {"m": "a@b.de"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "R a@b.de"}]},
                                         {"type": "tool_result", "tool_use_id": "t2", "content": "R2 a@b.de"}]}]});
    let out = mask_body(&an);
    assert_eq!(out["system"][0], json!({"type": "text", "text": "S [EMAIL]", "cache_control": {"type": "ephemeral"}}));
    assert_eq!(out["messages"][0]["content"][0]["source"]["data"], "QUJD");
    assert_eq!(out["messages"][0]["content"][1]["text"], "T [EMAIL]");
    assert_eq!(out["messages"][1]["content"][0]["thinking"], "a@b.de");
    assert_eq!(out["messages"][1]["content"][1]["input"], json!({"m": "[EMAIL]"}));
    assert_eq!(out["messages"][2]["content"][0]["content"][0]["text"], "R [EMAIL]");
    assert_eq!(out["messages"][2]["content"][1]["content"], "R2 [EMAIL]");
    let out = mask_body(&json!({"model": "x", "system": "Sys a@b.de", "messages": [{"role": "user", "content": "u a@b.de"}]}));
    assert_eq!(out["system"], "Sys [EMAIL]");
    assert_eq!(out["messages"][0]["content"], "u [EMAIL]");

    let rs = json!({"model": "x", "instructions": "I a@b.de", "input": [
        {"role": "user", "content": [{"type": "input_text", "text": "U a@b.de"}, {"type": "input_image", "image_url": "data:image/png;base64,QQ=="}]},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "A a@b.de"}]},
        {"type": "function_call", "call_id": "c", "name": "f", "arguments": "{\"x\":\"a@b.de\"}"},
        {"type": "function_call_output", "call_id": "c", "output": "O a@b.de"},
        {"type": "reasoning", "encrypted_content": "a@b.de"}]});
    let out = mask_body(&rs);
    assert_eq!(out["instructions"], "I [EMAIL]");
    assert_eq!(out["input"][0]["content"][0]["text"], "U [EMAIL]");
    assert!(out["input"][0]["content"][1]["image_url"].as_str().unwrap_or("").starts_with("data:image"));
    assert_eq!(out["input"][1]["content"][0]["text"], "A [EMAIL]");
    assert_eq!(out["input"][2]["arguments"], "{\"x\":\"[EMAIL]\"}");
    assert_eq!(out["input"][3]["output"], "O [EMAIL]");
    assert_eq!(out["input"][4]["encrypted_content"], "a@b.de");
    assert_eq!(mask_body(&json!({"model": "x", "input": "S a@b.de"}))["input"], "S [EMAIL]");
    assert_eq!(mask_body(&json!({"model": "e", "input": ["e a@b.de", [1, 2]]}))["input"], json!(["e [EMAIL]", [1, 2]]));
}

/// R5-7: pathologischer Text darf die Detektoren nicht in Backtracking-DoS ziehen (< 1 s).
#[test]
fn test_scan_pathological_fast() {
    let allk: Vec<&str> = KINDS.to_vec();
    let t0 = std::time::Instant::now();
    // Fast-Miss-Folgen für IBAN/Phone/E-Mail/Secret (1 MB wie im Befund, gekappt auf MAX_SCAN_CHARS)
    let evil_iban = "DE00 ".repeat(200_000);
    let _ = scan(&evil_iban, &allk);
    let evil_phone = "0".repeat(1_000_000);
    let _ = scan(&evil_phone, &allk);
    let evil_mail = format!("{}@-", "a".repeat(200_000));
    let _ = scan(&evil_mail, &allk);
    let evil_key = format!("-----BEGIN X PRIVATE KEY-----{}", "A".repeat(200_000));
    let _ = scan(&evil_key, &allk);
    let d = t0.elapsed();
    assert!(d < std::time::Duration::from_secs(1), "Scan zu langsam: {d:?}");
    // Korrekte Treffer bleiben erkennbar
    let (t, f) = scan("IBAN DE89370400440532013000 Ende", &allk);
    assert_eq!(f.get("iban"), Some(&1));
    assert!(t.contains("[IBAN]"));
}
