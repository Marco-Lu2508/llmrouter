//! Externe Ausgabe-Regeln im Strom: Treffer über Stückgrenzen hinweg, Maskierung, Byte-Treue, wenige Aufrufe – in allen Formaten.
//! Der Prüfdienst ist ein Fake in Bedrock-Form: „evil“ ist ein Treffer und wird zu „MASKED“.
mod common;
#[path = "proxy/fix.rs"]
mod fix;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::response::IntoResponse;
use axum::routing::post;
use common::{FakeUpstream, TestApp};
use llmrouter::db::{self, Row};
use llmrouter::ext::v3::ext_output::{OutCheck, OutStream};
use serde_json::{Value, json};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static CALLS: AtomicUsize = AtomicUsize::new(0);

/// Fakes liegen auf 127.0.0.1; der Schalter wirkt nur in Debug-Builds.
fn init() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: einmalig, vor dem ersten Zugriff auf Konfiguration und Netz.
        unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
        common::init_env();
    });
}

async fn guard_fake() -> FakeUpstream {
    FakeUpstream::spawn(Router::new().fallback(post(|b: Bytes| async move {
        CALLS.fetch_add(1, Ordering::SeqCst);
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        let text = v.pointer("/content/0/text/text").and_then(Value::as_str).unwrap_or("");
        let out = if text.contains("evil") {
            json!({"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": text.replace("evil", "MASKED")}]})
        } else {
            json!({"action": "NONE", "outputs": []})
        };
        axum::Json(out).into_response()
    })))
    .await
}

fn rule(base: &str, action: &str) {
    db::ex("DELETE FROM external_guardrails", &[]);
    let cfg = json!({"guardrail_id": "g", "guardrail_version": "DRAFT", "access_key": "AKIATEST", "secret_key": "test-secret-key", "action": action});
    db::ex(
        "INSERT INTO external_guardrails(user_id,engine,url,secret_enc,on_error,enabled,geo,zdr,language,config,direction,timeout_ms) VALUES(NULL,'bedrock_guardrail',?,?,'block',1,'global',0,'en',?,'output',5000)",
        &[&base, &llmrouter::security::encrypt(""), &cfg.to_string()],
    );
}

fn who() -> (Row, Row, String) {
    let (u, k, raw) = fix::user_key("ext-output@example.org");
    let row = |t: &str, id: i64| db::q1(&format!("SELECT * FROM {t} WHERE id=?"), &[&id]).expect("Zeile");
    (row("users", u), row("api_keys", k), raw)
}

fn check() -> OutCheck {
    let (u, k, _) = who();
    OutCheck::new(&u, &k, &Value::Null).expect("Regel aktiv")
}

fn sse(events: &[Value]) -> Vec<u8> {
    let mut s: String = events.iter().map(|e| format!("data: {e}\n\n")).collect();
    s.push_str("data: [DONE]\n\n");
    s.into_bytes()
}

/// Text in Stücke zu `n` Zeichen teilen.
fn pieces(text: &str, n: usize) -> Vec<String> {
    text.chars().collect::<Vec<_>>().chunks(n).map(|c| c.iter().collect()).collect()
}

fn chat(i: usize, t: &str) -> Value {
    json!({"id": "c", "choices": [{"index": i, "delta": {"content": t}}]})
}

/// Zusammengesetzter Text einer Chat-Antwort.
fn chat_text(raw: &[u8], i: i64) -> String {
    let s = String::from_utf8(raw.to_vec()).expect("utf8");
    s.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.strip_prefix("data: ")?).ok())
        .flat_map(|v| v["choices"].as_array().cloned().unwrap_or_default())
        .filter(|c| c["index"].as_i64().unwrap_or(0) == i)
        .map(|c| c["delta"]["content"].as_str().unwrap_or("").to_string())
        .collect()
}

/// Durch den Strom schicken; Rückgabe: Ausgabe und wie viel davon vor dem Ende kam.
async fn run(raw: &[u8], step: usize) -> Result<(Vec<u8>, usize), (Vec<u8>, String)> {
    let mut g = OutStream::new(check());
    let mut out = Vec::new();
    for c in raw.chunks(step) {
        match g.push(c).await {
            Ok(b) => out.extend(b),
            Err(why) => return Err((out, why)),
        }
    }
    let early = out.len();
    match g.finish().await {
        Ok(b) => out.extend(b),
        Err(why) => return Err((out, why)),
    }
    Ok((out, early))
}

#[tokio::test]
async fn clean_stream_stays_byte_exact_with_few_calls() {
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    let text = "Schöne Grüße aus Köln. ".repeat(130); // rund 3.000 Zeichen
    let mut raw = b": hallo\n\n".to_vec();
    raw.extend(sse(&pieces(&text, 4).iter().map(|t| chat(0, t)).collect::<Vec<_>>()));
    for action in ["block", "mask"] {
        rule(&fake.base, action);
        for step in [1, 7, 64, 1000, raw.len()] {
            CALLS.store(0, Ordering::SeqCst);
            let (out, early) = run(&raw, step).await.expect("sauber");
            assert!(out == raw, "{action}, Stück {step}: Bytes verändert");
            let calls = CALLS.load(Ordering::SeqCst);
            assert!(calls <= 12, "{action}, Stück {step}: {calls} Aufrufe für 750 Stücke");
            assert!(step == raw.len() || early * 2 > raw.len(), "{action}, Stück {step}: Text muss vor dem Ende fließen ({early}/{})", raw.len());
        }
    }
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Treffer an jeder Lage, auch über Stück- und Abschnittsgrenzen: vollständig ersetzt, der übrige Text unverändert.
#[tokio::test]
async fn masks_across_chunk_and_section_borders() {
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    rule(&fake.base, "mask");
    for gap in [30, 137, 200, 396, 399, 401, 777] {
        for size in [1, 3, 5, 50] {
            let text: String = (0..1600 / gap + 2).map(|i| format!("{}evil", "ä".repeat(gap + i % 3))).collect();
            let raw = sse(&pieces(&text, size).iter().map(|t| chat(0, t)).collect::<Vec<_>>());
            let (out, _) = run(&raw, 90).await.expect("maskiert");
            assert_eq!(chat_text(&out, 0), text.replace("evil", "MASKED"), "Abstand {gap}, Stück {size}");
            assert!(out.ends_with(b"data: [DONE]\n\n"));
        }
    }
    db::ex("DELETE FROM external_guardrails", &[]);
}

#[tokio::test]
async fn parallel_answers_do_not_mix() {
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    rule(&fake.base, "mask");
    let (a, b) = (format!("{}evil Ende", "a".repeat(500)), format!("ev{}il", "b".repeat(700)));
    let (pa, pb) = (pieces(&a, 5), pieces(&b, 5));
    let mut ev = Vec::new();
    for i in 0..pa.len().max(pb.len()) {
        ev.extend(pa.get(i).map(|t| chat(0, t)));
        ev.extend(pb.get(i).map(|t| chat(1, t)));
    }
    let (out, _) = run(&sse(&ev), 33).await.expect("ok");
    assert_eq!(chat_text(&out, 0), a.replace("evil", "MASKED"));
    assert_eq!(chat_text(&out, 1), b, "„ev“ und „il“ gehören hier nicht zusammen");
    db::ex("DELETE FROM external_guardrails", &[]);
}

#[tokio::test]
async fn block_never_leaks_the_start_of_a_hit() {
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    rule(&fake.base, "block");
    let text = format!("{}evil{}", "x".repeat(900), "y".repeat(500));
    let raw = sse(&pieces(&text, 3).iter().map(|t| chat(0, t)).collect::<Vec<_>>());
    let (out, why) = run(&raw, 50).await.expect_err("muss sperren");
    assert!(why.contains("bedrock_guardrail"), "{why}");
    let sent = chat_text(&out, 0);
    assert!(!sent.is_empty() && sent.chars().all(|c| c == 'x'), "nur Sauberes ist raus: {}", &sent[sent.len().saturating_sub(20)..]);
    // Unlesbares Ereignis: nicht ungeprüft durchreichen.
    assert!(run(b"data: {kaputt evil\n\n", 5).await.is_err());
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Responses wiederholt den Text in den Abschluss-Ereignissen: überall maskiert, aber nur einmal geprüft.
#[tokio::test]
async fn responses_final_events_are_masked_too() {
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    rule(&fake.base, "mask");
    let mut ev: Vec<Value> = ["Das ist ev", "il und mehr"].iter().map(|t| json!({"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": t})).collect();
    let part = json!({"type": "output_text", "text": "Das ist evil und mehr"});
    ev.push(json!({"type": "response.output_text.done", "item_id": "m1", "text": part["text"]}));
    ev.push(json!({"type": "response.content_part.done", "item_id": "m1", "part": part}));
    ev.push(json!({"type": "response.output_item.done", "item": {"type": "message", "content": [part]}}));
    ev.push(json!({"type": "response.completed", "response": {"output": [{"type": "message", "content": [part]}]}}));
    CALLS.store(0, Ordering::SeqCst);
    let (out, _) = run(&sse(&ev), 40).await.expect("ok");
    let s = String::from_utf8(out).expect("utf8");
    assert!(!s.contains("evil") && !s.contains("ist ev\"") && s.matches("MASKED").count() == 5, "{s}");
    assert!(CALLS.load(Ordering::SeqCst) <= 6, "{} Aufrufe", CALLS.load(Ordering::SeqCst));
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Alle drei Formate über echtes HTTP, gestreamt und nicht gestreamt: maskieren, sperren, nur melden.
#[tokio::test]
async fn all_http_formats_are_guarded() {
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    let app = TestApp::spawn().await;
    let (_, _, key) = who();
    let up = FakeUpstream::spawn(Router::new().fallback(post(|b: Bytes| async move {
        let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
        if v["stream"] == json!(true) {
            let mut ev: Vec<Value> = ["Hallo ev", "il Wel", "t"].iter().map(|t| chat(0, t)).collect();
            ev.push(json!({"id": "c", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 3, "completion_tokens": 3}}));
            return ([("content-type", "text/event-stream")], sse(&ev)).into_response();
        }
        axum::Json(json!({"id": "c", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hallo evil Welt"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 3, "completion_tokens": 3}})).into_response()
    })))
    .await;
    db::ex("DELETE FROM providers WHERE name='extout'", &[]);
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES('extout','x','openai',?,?,1,?,1)",
        &[&format!("{}/v1", up.base), &llmrouter::security::encrypt("test-token"), &db::now()],
    );
    let mid = fix::model("test/ext-output", "Ext", "test");
    fix::route(mid, pid, "up", 1.0, 1.0);
    llmrouter::core::reset_caches();
    let msgs = json!([{"role": "user", "content": "hi"}]);
    for action in ["mask", "block", "report"] {
        rule(&fake.base, action);
        for stream in [false, true] {
            for (path, mut body) in [
                ("/v1/chat/completions", json!({"messages": msgs})),
                ("/v1/messages", json!({"messages": msgs, "max_tokens": 50})),
                ("/v1/responses", json!({"input": "hi"})),
            ] {
                body["model"] = json!("test/ext-output");
                body["stream"] = json!(stream);
                CALLS.store(0, Ordering::SeqCst);
                let r = app.client.post(app.url(path)).bearer_auth(&key).json(&body).send().await.expect("http");
                let st = r.status().as_u16();
                let t = r.text().await.expect("text");
                let case = format!("{action} {path} stream={stream} {st}: {t}");
                match action {
                    "mask" => assert!(st == 200 && t.contains("MASKED") && !t.contains("evil") && !t.contains("Hallo ev"), "{case}"),
                    "block" => assert!((stream || st == 400) && t.contains("bedrock_guardrail") && !t.contains("Hallo"), "{case}"),
                    _ => {
                        assert!(st == 200 && t.contains("Hallo ev") && !t.contains("MASKED"), "{case}");
                        for _ in 0..50 {
                            if CALLS.load(Ordering::SeqCst) > 0 {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    }
                }
                assert!(CALLS.load(Ordering::SeqCst) > 0, "Regel lief nicht: {case}");
            }
        }
    }
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Ein Ereignis ohne Ende sperrt, Bilder hinter wartendem Text stauen sich nicht unbegrenzt.
#[tokio::test]
async fn held_data_is_limited() {
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    rule(&fake.base, "block");
    let mut g = OutStream::new(check());
    let mut end = Ok(Vec::new());
    for _ in 0..40 {
        end = g.push(&vec![b'x'; 1 << 20]).await;
        if end.is_err() {
            break;
        }
    }
    assert!(end.expect_err("muss sperren").contains("zu groß"));
    let mut g = OutStream::new(check());
    let mut out = g.push(&sse(&[chat(0, "Hallo")])).await.expect("ok").len();
    let image = format!("data: {}\n\n", json!({"type": "response.image_generation_call.partial_image", "partial_image_b64": "A".repeat(3 << 20)}));
    for _ in 0..12 {
        out += g.push(image.as_bytes()).await.expect("ok").len();
    }
    assert!(out > 30 << 20, "{out}");
    db::ex("DELETE FROM external_guardrails", &[]);
}

/// Nur melden: Der Strom bleibt unverändert, gesammelt wird nur der Anfang, und das steht im Protokoll.
#[tokio::test]
async fn report_only_keeps_a_limited_copy() {
    use futures::StreamExt as _;
    let _g = LOCK.lock().await;
    init();
    let fake = guard_fake().await;
    rule(&fake.base, "report");
    db::ex("DELETE FROM guardrail_events", &[]);
    let part = Bytes::from(sse(&[chat(0, &"wort ".repeat(40_000))]));
    let parts: Vec<Result<Bytes, std::io::Error>> = (0..40).map(|_| Ok(part.clone())).collect();
    let got: Vec<_> = llmrouter::ext::v3::ext_output::guard(futures::stream::iter(parts), check(), "openai").collect().await;
    assert_eq!(got.iter().filter_map(|x| x.as_ref().ok()).map(Bytes::len).sum::<usize>(), part.len() * 40);
    assert!(db::q1("SELECT 1 FROM guardrail_events WHERE action='skipped' AND detail LIKE '%too large%'", &[]).is_some());
    db::ex("DELETE FROM external_guardrails", &[]);
}
