//! Gesperrte Begriffe in Antworten: derselbe Begriff aus den Guardrails über jeden Ausgang, je global, Nutzer und Key.
mod common;

use axum::Router;
use axum::body::Bytes;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use common::{FakeUpstream, TestApp, init_env};
use llmrouter::db;
use llmrouter::ext::gw_guard::{Terms, store};
use llmrouter::ext::v3::output_guard;
use llmrouter::security;
use serde_json::{Value, json};

/// Antwortet mit dem Text hinter `sag:` in der letzten Nachricht, im Stream an `|` zerteilt (rückwärts geschrieben, damit
/// die Prüfung der Eingabe den Begriff nicht schon sieht).
async fn upstream(raw: Bytes) -> Response {
    let body: Value = serde_json::from_slice(&raw).unwrap_or_default();
    let ask = body["messages"].as_array().and_then(|m| m.last()).map(|m| m["content"].to_string()).unwrap_or_default();
    // „denk:“ schreibt dasselbe ins Denkfeld
    let field = if ask.contains("denk:") { "reasoning" } else { "content" };
    let text: String = ask.replace("denk:", "sag:").split("sag:").nth(1).unwrap_or("").trim_matches(['"', ']', '}']).chars().rev().collect();
    let usage = json!({"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20});
    if body["stream"] != json!(true) {
        let mut msg = json!({"role": "assistant", "content": "ok"});
        msg[field] = json!(text.replace('|', ""));
        return axum::Json(json!({"id": "x", "object": "chat.completion", "model": "up", "choices": [{"index": 0, "finish_reason": "stop", "message": msg}], "usage": usage})).into_response();
    }
    let chunk = |d: Value, fin: Value| format!("data: {}\n\n", json!({"id": "x", "object": "chat.completion.chunk", "model": "up", "choices": [{"index": 0, "delta": d, "finish_reason": fin}], "usage": null}));
    let mut out: String = text.split('|').map(|t| chunk(json!({field: t}), Value::Null)).collect();
    out += &chunk(json!({}), json!("stop"));
    out += &format!("data: {}\n\ndata: [DONE]\n\n", json!({"id": "x", "object": "chat.completion.chunk", "model": "up", "choices": [], "usage": usage}));
    ([("content-type", "text/event-stream")], out).into_response()
}

fn mkuser(email: &str) -> (i64, i64, String) {
    let uid = db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,'x','user',1,1,?)",
        &[&email, &db::now()],
    );
    let raw = security::new_api_key();
    let kid = db::ex("INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,'t','test',?,1,?)", &[&uid, &security::hash_key(&raw), &db::now()]);
    (uid, kid, raw)
}

#[tokio::test]
async fn blocked_terms_apply_to_every_answer() {
    init_env();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(Router::new().fallback(post(upstream))).await;
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES('terms','terms','openai',?,?,1,?,1)",
        &[&up.base, &security::encrypt("sk-up"), &db::now()],
    );
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('terms/m','m','t',1,?)", &[&db::now()]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'up',1.0,1.0,1)", &[&mid, &pid]);
    let (_, kid, key) = mkuser("terms@example.org");
    let (_, _, other) = mkuser("terms-frei@example.org");
    store::save("global", &json!({"blocked_terms": ["Projekt Phönix"]}), true, None);
    store::save(&format!("key:{kid}"), &json!({"blocked_terms": ["Kranich"]}), false, None);

    let cl = reqwest::Client::new();
    // → (Status, Antwort)
    let ask = async |path: &str, key: &str, say: &str, stream: bool| {
        let (tag, say) = say.strip_prefix("denk:").map_or(("sag", say), |t| ("denk", t));
        let text = format!("{tag}:{}", say.chars().rev().collect::<String>());
        let mut b = json!({"model": "terms/m", "stream": stream, "max_tokens": 100});
        match path {
            "/v1/responses" => b["input"] = json!(text),
            _ => b["messages"] = json!([{"role": "user", "content": text}]),
        }
        let r = cl.post(app.url(path)).bearer_auth(key).json(&b).send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let paths = ["/v1/chat/completions", "/v1/messages", "/v1/responses"];
    // Aus: Begriffe gelten nur für Eingaben
    for p in paths {
        let (st, t) = ask(p, &key, "das Pro|jekt Phönix", false).await;
        assert!(st == 200 && t.contains("Phönix"), "{p}: {st} {t}");
    }
    db::set_setting("output_guardrails_on", "1");
    for p in paths {
        for say in ["das Pro|jekt Phö|nix lebt", "das Projekt Phönix", "ein |Kranich", "ein KRANICH|, ja"] {
            let (st, t) = ask(p, &key, say, false).await;
            assert!(st >= 400 && !t.to_lowercase().contains("kranich") && !t.contains("Phönix"), "{p} {say}: {st} {t}");
            let (_, t) = ask(p, &key, say, true).await;
            assert!(t.contains("output guardrail") && !t.to_lowercase().contains("kranich") && !t.contains("nix"), "{p} {say}: {t}");
        }
        // Auch im Denktext
        for stream in [false, true] {
            let (_, t) = ask(p, &key, "denk:ein Kra|nich fliegt", stream).await;
            assert!(!t.contains("nich fliegt"), "{p} {stream}: {t}");
            // Die anderen Formate lassen Denktext weg, den niemand angefordert hat
            assert!(p != paths[0] || t.contains("uardrail"), "{p} {stream}: {t}");
        }
        // Nur ganze Wörter, und der Text kommt vollständig an
        for stream in [false, true] {
            let (st, t) = ask(p, &key, "Kranich|e fliegen", stream).await;
            assert!(st == 200 && t.contains("Kranich") && t.contains("e fliegen") && !t.contains("guardrail"), "{p}: {t}");
        }
        // Der Begriff des Keys gilt nicht für andere, der globale schon
        assert_eq!(ask(p, &other, "ein Kranich", false).await.0, 200, "{p}");
        assert!(ask(p, &other, "Projekt Phönix", false).await.0 >= 400, "{p}");
    }

    // Anthropic-Antwort ohne Stream: Denkblock und Tool-Argumente
    for part in [json!({"type": "thinking", "thinking": "ein Kranich"}), json!({"type": "tool_use", "name": "x", "input": {"a": ["ein Kranich"]}})] {
        let mut v = json!({"content": [part]});
        assert_eq!(output_guard::check_response_body(&mut v, None, &Terms::new(&["Kranich"]), true, false), Err("blocked_term".into()));
    }

    // A2A und Suche: über Events, parts und verschiedene Felder hinweg, in Kennungen und in Textdateien
    let terms = Terms::new(&["Projekt Phönix"]);
    let check = |mut v: Value| output_guard::check_json(&mut v, &terms).map(|()| v);
    assert_eq!(check(json!({"parts": [{"text": "Projekt "}, {"text": "Phönix"}]})), Err("blocked_term".into()));
    assert_eq!(check(json!({"text": "Projekt ", "delta": "Phönix"})), Err("blocked_term".into()));
    assert_eq!(check(json!({"file": {"bytes": B64.encode("Notiz: Projekt Phönix")}})), Err("blocked_term".into()));
    assert_eq!(check(json!({"text": "DE89 3704 ", "delta": "0044 0532 0130 00", "n": 1})).unwrap(), json!({"text": "[IBAN]", "delta": "", "n": 1}));
    assert_eq!(check(json!({"state": "Mail an a@example.org"})).unwrap(), json!({"state": "Mail an [EMAIL]"}));
    let masked = check(json!({"bytes": B64.encode("Mail an a@example.org")})).unwrap();
    assert_eq!(B64.decode(masked["bytes"].as_str().unwrap()).unwrap(), b"Mail an [EMAIL]");
    // Unverändert: kurze Kennungen, Binärdateien, getrennte Zahlen- und Namensfelder
    let mut bin: Vec<u8> = (0u8..=255).collect();
    bin.extend(b"a@example.org");
    let same = json!({"id": "a@example.org", "taskId": "0170-1234567", "kind": "text", "bytes": B64.encode(bin),
        "a": "0170 ", "b": "1234567", "c": "41111111", "d": "11111111", "name": "Peter", "handle": "@max", "site": "example.org",
        "names": ["Anna", "Ben"]});
    assert_eq!(check(same.clone()).unwrap(), same);
    assert_eq!(check(json!({"m": ["Anna", "b@example.org", "Carl"]})).unwrap(), json!({"m": ["Anna", "[EMAIL]", "Carl"]}));
    // MCP: Bilder bleiben heil, Textdateien werden geprüft, ein Satz ohne Satzzeichen ist keine Datei
    let img = json!({"content": [{"type": "image", "data": B64.encode((0u8..=255).collect::<Vec<_>>()), "mimeType": "image/png"}]});
    assert_eq!(check(img.clone()).unwrap(), img);
    assert_eq!(check(json!({"contents": [{"uri": "x:y", "blob": B64.encode("Notiz: Projekt Phönix")}]})), Err("blocked_term".into()));
    let plain = Terms::new(&["geheim"]);
    let words = json!({"data": format!("{} geheim", "wort ".repeat(15).trim_end())});
    assert_eq!(output_guard::check_json(&mut words.clone(), &plain), Err("blocked_term".into()));
    db::set_setting("output_guardrails_on", "0");
}
