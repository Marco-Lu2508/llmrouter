//! S2-Sicherheitstests (sec-s2): Limits atomar (R5-1), Kostenschätzung (R5-2), Abbruch-Buchung (R5-4),
//! Medien-Reservierung (R5-5), Cache-Freigabe + Größe (R4-3, R5-8), input_tokens-Eigentum (R4-7), Peek-Puffer (R5-9).
use serde_json::{Map, Value, json};

use llmrouter::core::Route;
use llmrouter::core::limits::{self, est_request};
use llmrouter::db::{self, Row, RowExt};
use llmrouter::proxy::billing::bill_tokens;
use llmrouter::proxy::stream::peek;
use llmrouter::rcache;

use crate::common::init_env;

fn route(ptype: &str, pin: f64, pout: f64) -> Route {
    Route {
        route_id: 9001,
        provider_id: 7001,
        upstream_model: "m".into(),
        price_in: pin,
        price_out: pout,
        ptype: ptype.into(),
        pname: "p".into(),
        ..Default::default()
    }
}

fn user_row(id: i64, monthly: Option<f64>) -> Row {
    let mut r: Row = Map::new();
    r.insert("id".into(), json!(id));
    r.insert("role".into(), json!("user"));
    r.insert("monthly_cost_limit".into(), monthly.map(Value::from).unwrap_or(Value::Null));
    r.insert("monthly_token_limit".into(), Value::Null);
    r
}

/// R5-2: Schätzung muss n/best_of, String-/Float-max_* und max_output_tokens kennen (n>16 → 400-Signal über Reserve-Clamp).
#[test]
fn est_request_counts_n_and_all_max_fields() {
    let rt = route("openai", 1.0, 2.0);
    let (c1, t1) = est_request(&json!({"messages": "abcd", "max_tokens": 100}), Some(&rt));
    // n=4 vervierfacht Output (Prompt einmal)
    let (c4, t4) = est_request(&json!({"messages": "abcd", "max_tokens": 100, "n": 4}), Some(&rt));
    assert!(c4 > c1 * 3.0, "n muss multiplizieren: {c1} -> {c4}");
    assert!(t4 > t1 + 250, "Tokens mit n: {t1} -> {t4}");
    // best_of zählt wie n (Obergrenze ist das Maximum)
    let (cb, _) = est_request(&json!({"messages": "abcd", "max_tokens": 100, "best_of": 3}), Some(&rt));
    assert!(cb > c1 * 2.0, "best_of: {c1} -> {cb}");
    // String- und Float-max_tokens wie Zahlen
    let (cs, ts) = est_request(&json!({"messages": "abcd", "max_tokens": "100"}), Some(&rt));
    assert!((cs - c1).abs() < 1e-12 && ts == t1, "String-max: {cs}/{ts} vs {c1}/{t1}");
    let (cf, _) = est_request(&json!({"messages": "abcd", "max_tokens": 100.0}), Some(&rt));
    assert!((cf - c1).abs() < 1e-12, "Float-max: {cf} vs {c1}");
    // max_completion_tokens und max_output_tokens
    let (cc, _) = est_request(&json!({"messages": "abcd", "max_completion_tokens": 100}), Some(&rt));
    assert!((cc - c1).abs() < 1e-12, "max_completion_tokens: {cc} vs {c1}");
    let (co, to) = est_request(&json!({"messages": "abcd", "max_output_tokens": 100}), Some(&rt));
    assert!((co - c1).abs() < 1e-12 && to == t1, "max_output_tokens: {co}/{to} vs {c1}/{t1}");
    // n über 16 → Schätzung darf nicht mehr mit gedeckeltem n laufen; Reserve muss ablehnen (Clamp in est über
    // den Vertrag `n_counts` sichtbar gemacht: hier nur: n=17 schätzt nicht kleiner als n=16)
    let (c16, _) = est_request(&json!({"messages": "abcd", "max_tokens": 100, "n": 16}), Some(&rt));
    let (c17, _) = est_request(&json!({"messages": "abcd", "max_tokens": 100, "n": 17}), Some(&rt));
    assert!(c17 >= c16, "n-Cap darf Schätzung nicht senken");
    // Responses: input + instructions zählen zum Prompt
    let (cr, tr) = est_request(&json!({"input": "ein langer prompt text hier", "instructions": "sei kurz und praezise", "max_output_tokens": 50}), Some(&rt));
    let (cn, tn) = est_request(&json!({"input": [], "max_output_tokens": 50}), Some(&rt));
    assert!(tr > tn + 5 && cr > cn, "Responses-Input muss mitschätzen: {cr}/{tr} vs {cn}/{tn}");
}

/// R5-1: 20 parallele Reservierungen à 10 % Limit – Summe der Tickets ≤ Limit + 1 Request.
#[test]
fn reserve_parallel_never_exceeds_monthly_limit() {
    init_env();
    let uid = -9101;
    let _ = db::q1("SELECT 1", &[]);
    let u = user_row(uid, Some(1.0));
    let rt = route("openai", 1.0, 1.0);
    // ein Request schätzt ~0.1 $: Prompt leer, max_tokens 100_000 → 0.1 $
    let body = json!({"messages": [], "max_tokens": 100_000});
    let (c, _) = est_request(&body, Some(&rt));
    assert!(c > 0.09 && c < 0.11, "Schätzung {c}");
    let tickets = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut hs = Vec::new();
    for _ in 0..20 {
        let (u, body, rt, tickets) = (u.clone(), body.clone(), rt.clone(), tickets.clone());
        hs.push(std::thread::spawn(move || {
            let (ok, _why, t) = limits::reserve(&u, &body, Some(&rt), None);
            if ok {
                tickets.lock().push(t);
            }
        }));
    }
    for h in hs {
        h.join().expect("Thread");
    }
    let got = tickets.lock();
    let sum: f64 = got.iter().flatten().map(|t| t.cost).sum();
    let n_ok = got.len();
    for t in got.iter().flatten() {
        limits::release(Some(t.clone()));
    }
    assert!(sum <= 1.0 + c + 1e-9, "gebucht {sum} über Limit 1.0 bei {n_ok} Tickets");
    assert!(n_ok <= 11, "zu viele Tickets: {n_ok}");
}

/// R5-4 (bill_tokens): pending/pending_day/est nie mit pt=0 bei vorhandenem Prompt; Fehler ohne Generierung bleibt 0.
#[test]
fn bill_tokens_never_zero_prompt_on_abort() {
    init_env();
    let im = json!([{"role": "user", "content": "ein ausreichend langer prompt text zum schaetzen"}]);
    let or_rt = route("openrouter", 1.0, 2.0);
    let (pt, _ct, src) = bill_tokens(&or_rt, false, 0, 0, 400, 499, Some("gen-x"), Some(&im));
    assert!(pt > 0 && src == "pending", "pending pt={pt} src={src}");
    let di = route("openai", 1.0, 2.0);
    di_route_clear_cache();
    let (pt2, _ct2, src2) = bill_tokens(&di, false, 0, 0, 400, 499, None, Some(&im));
    // direkter Anbieter ohne Tagesabgleich (kein provider-Eintrag) → est mit pt>0; mit Abgleich → pending_day mit pt>0
    assert!(pt2 > 0, "direkt pt={pt2} src={src2}");
    // Fehler vor jeder Generierung → weiterhin 0 (keine falschen Buchungen)
    assert_eq!(bill_tokens(&di, false, 0, 0, 0, 502, None, Some(&im)), (0, 0, "none"));
}

fn di_route_clear_cache() {
    llmrouter::billing_sync::clear_kind_cache();
    let _ = db::ex("DELETE FROM providers WHERE id=7001", &[]);
}

/// R5-8: Cache speichert keine Einträge über 256 KB (Größe der serialisierten Antwort).
#[test]
fn rcache_put_rejects_oversized_entries() {
    init_env();
    let big = "x".repeat(300_000);
    let data = json!({"id": "gen-big", "usage": {"prompt_tokens": 1, "completion_tokens": 2, "cost": 0.1}, "choices": [{"message": {"content": big}}]});
    let (k, scope, _) = rcache::keys(424242, "openai", &json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}));
    db::ex("DELETE FROM response_cache WHERE k=?", &[&k]);
    rcache::put(rcache::Entry { k: &k, scope: &scope, user_id: 424242, slug: "m", in_fmt: "openai", ttl: 3600, emb: None, route_geo: None, namespace: "" }, &data);
    let r = db::q1("SELECT COUNT(*) n FROM response_cache WHERE k=?", &[&k]);
    assert_eq!(r.map(|x| x.i64("n")).unwrap_or(-1), 0, "übergroßer Eintrag darf nicht gespeichert werden");
    // kleiner Eintrag geht
    let small = json!({"id": "gen-small", "usage": {"prompt_tokens": 1, "completion_tokens": 2, "cost": 0.1}, "choices": [{"message": {"content": "ok"}}]});
    rcache::put(rcache::Entry { k: &k, scope: &scope, user_id: 424242, slug: "m", in_fmt: "openai", ttl: 3600, emb: None, route_geo: None, namespace: "" }, &small);
    let r = db::q1("SELECT COUNT(*) n FROM response_cache WHERE k=?", &[&k]);
    assert_eq!(r.map(|x| x.i64("n")).unwrap_or(-1), 1);
    db::ex("DELETE FROM response_cache WHERE k=?", &[&k]);
}

/// R5-9 Echtpfad: Fake-Upstream sendet 6 MB ohne `\n\n`; peek muss abbrechen und Stream trotzdem liefern (ok).
/// Die Puffergrenze selbst wird hier über die Dauer geprüft (Cap ≪ 20 s Timeout).
#[tokio::test]
async fn peek_caps_seen_via_fake_upstream() {
    init_env();
    let router = {
        use axum::body::Body;
        use axum::response::Response;
        use axum::routing::post;
        axum::Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                let s = async_stream::stream! {
                    // 6 MB ohne Event-Grenze, in 1-MB-Häppchen (x ohne \n\n)
                    for _ in 0..6 {
                        yield Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(vec![b'x'; 1_000_000]));
                    }
                    yield Ok(bytes::Bytes::from_static(b"\n\ndata: not-json\n\n"));
                };
                Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap_or_default()
            }),
        )
    };
    let up = crate::common::FakeUpstream::spawn(router).await;
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let resp = client.post(format!("{}/v1/chat/completions", up.base)).body("{}").send().await.expect("post");
    let t0 = std::time::Instant::now();
    let mut pk = peek(resp).await;
    assert!(pk.ok, "ohne erstes Event nach Cap trotzdem streamen");
    assert!(t0.elapsed() < std::time::Duration::from_secs(15), "peek muss am Cap enden, nicht am Timeout: {:?}", t0.elapsed());
    // Restliche Bytes sind noch da (Cap verwirft nichts – es wird nur nicht mehr gepuffert)
    let mut total = 0usize;
    while let Some(c) = futures::StreamExt::next(&mut pk.src).await {
        if let Ok(b) = c {
            total += b.len();
        }
    }
    assert!(total >= 6_000_000, "Stream muss vollständig bleiben: {total}");
}

/// R5-5: Medien-reserve zählt laufende Medien-Requests mit (INFLIGHT) – Summe ≤ Limit.
#[test]
fn media_reserve_counts_inflight() {
    init_env();
    let uid = -9201;
    let mut u: Row = Map::new();
    u.insert("id".into(), json!(uid));
    u.insert("role".into(), json!("user"));
    u.insert("monthly_cost_limit".into(), json!(1.0));
    let mut k: Row = Map::new();
    k.insert("id".into(), json!(-9202));
    k.insert("limit_cost".into(), Value::Null);
    db::ex("DELETE FROM usage WHERE user_id=?", &[&uid]);
    db::ex("DELETE FROM videos WHERE user_id=?", &[&uid]);
    let mut guards = Vec::new();
    for _ in 0..20 {
        let (ok, _why, g) = llmrouter::media_api::reserve(&u, &k, 0.1);
        if ok {
            guards.push(g);
        }
    }
    assert!(guards.len() <= 11, "zu viele Medien-Tickets: {}", guards.len());
    let total: f64 = guards.len() as f64 * 0.1;
    assert!(total <= 1.0 + 0.1 + 1e-9, "Medien gebucht {total} über Limit");
    drop(guards);
    assert!(limits::media_inflight_cost(uid) < 1e-9, "INFLIGHT muss leer sein: {}", limits::media_inflight_cost(uid));
}

/// R4-3: Cache-Treffer darf allowed_models (Key) nicht umgehen – HTTP-Ebene (eigener Fake wie endpoints-Test).
#[tokio::test]
async fn cache_hit_respects_key_allowed_models() {
    let _g = crate::fix::serial().await;
    let app = crate::common::TestApp::spawn().await;
    let _sc = crate::fix::scenario().await;
    let (uid, _kid, key_a) = crate::formats::paid_user("rcache-a@example.org", true);
    // Key B desselben Nutzers, nur billiges Modell erlaubt
    let raw_b = llmrouter::security::new_api_key();
    let kid_b = db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at,allowed_models) VALUES(?,?,?,?,1,?,?)",
        &[&uid, &"b", &&raw_b[raw_b.len() - 4..], &llmrouter::security::hash_key(&raw_b), &crate::fix::now(), &json!(["openai/gpt-x"]).to_string()],
    );
    let _ = kid_b;
    db::ex("DELETE FROM response_cache WHERE user_id=?", &[&uid]);
    let b = json!({"model": "anthropic/claude-sonnet-4.5", "messages": [{"role": "user", "content": "cache gate test"}]});
    let send = |key: String, b: Value| {
        let app = &app;
        let app_url = app.url("/v1/chat/completions");
        let client = app.client.clone();
        async move {
            client
                .post(app_url)
                .header("Authorization", format!("Bearer {key}"))
                .header("x-llmrouter-cache", "true")
                .json(&b)
                .send()
                .await
                .unwrap()
        }
    };
    // Key A primt den Cache
    let r1 = send(key_a.clone(), b.clone()).await;
    assert_eq!(r1.status(), 200);
    let _ = r1.text().await;
    // Key B (ohne claude-Freigabe) bekommt keinen Treffer für das teure Modell
    let r2 = send(raw_b.clone(), b.clone()).await;
    assert_eq!(r2.status(), 403, "Cache-Hit muss allowed_models respektieren");
}

/// R4-7: fremde previous_response_id an input_tokens → 404, Modell nicht freigegeben → 403.
#[tokio::test]
async fn input_tokens_foreign_prev_and_model_gate() {
    let _g = crate::fix::serial().await;
    let app = crate::common::TestApp::spawn().await;
    let _sc = crate::fix::scenario().await;
    let (_uid, kid, key) = crate::formats::paid_user("inp-tok@example.org", true);
    // natives OpenAI-Modell anlegen (input_tokens würde sonst nur schätzen – Gate greift trotzdem)
    let post = |b: Value| {
        let client = app.client.clone();
        let url = app.url("/v1/responses/input_tokens");
        let key = key.clone();
        async move {
            client
                .post(url)
                .header("Authorization", format!("Bearer {key}"))
                .json(&b)
                .send()
                .await
                .unwrap()
        }
    };
    let r = post(json!({"model": "openai/gpt-x", "input": "Hallo", "previous_response_id": "resp_fremd123"})).await;
    assert_eq!(r.status(), 404);
    // allowed_models am Key: nur hx/oa-model → openai/gpt-x verboten (403 vor Upstream)
    db::ex("UPDATE api_keys SET allowed_models=? WHERE id=?", &[&json!(["hx/oa-model"]).to_string(), &kid]);
    let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('hx/oa-model','HX OA','hx',1,?)", &[&crate::fix::now()]);
    let _ = mid;
    let r = post(json!({"model": "openai/gpt-x", "input": "Hallo"})).await;
    assert_eq!(r.status(), 403);
    db::ex("UPDATE api_keys SET allowed_models=NULL WHERE id=?", &[&kid]);
}

/// R5-4 E2E: Client bricht vor dem ersten Byte ab, Upstream hat aber schon ein Event geliefert (peek)
/// → es muss trotzdem eine usage-Zeile mit Prompt-Schätzung geben (nie 0 Buchung).
#[tokio::test]
async fn stream_abort_before_first_byte_books_estimate() {
    let _g = crate::fix::serial().await;
    let app = crate::common::TestApp::spawn().await;
    let _sc = crate::fix::scenario().await;
    let (uid, _kid, key) = crate::formats::paid_user("abort-first@example.org", true);
    // OpenAI-Route (gpt-x über offenen Provider): peek liest erstes Event vor Client-Bytes.
    // Wir senden einen Stream-Request und brechen sofort ab (Client-Drop vor erstem Byte).
    let before = db::q1("SELECT COUNT(*) n FROM usage WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
    let url = app.url("/v1/chat/completions");
    let body = json!({"model": "openai/gpt-x", "stream": true, "messages": [{"role": "user", "content": "ein ausreichend langer prompt text zum schaetzen und pruefen"}]});
    {
        let client = reqwest::Client::builder().no_proxy().build().expect("client");
        let resp = client
            .post(&url)
            .header("Authorization", format!("Bearer {key}"))
            .json(&body)
            .send()
            .await
            .expect("post");
        // sofort abbrechen: Response droppen, ohne zu lesen
        drop(resp);
    }
    // Guard-Buchung läuft asynchron (spawn_blocking) – kurz polln
    let mut found = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let n = db::q1("SELECT COUNT(*) n FROM usage WHERE user_id=?", &[&uid]).map(|r| r.i64("n")).unwrap_or(0);
        if n > before {
            found = true;
            break;
        }
    }
    assert!(found, "Abbruch vor erstem Byte mit peek-Event muss buchen (usage-Zeile)");
    let row = db::q1("SELECT * FROM usage WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&uid]).expect("usage");
    assert!(row.i64("prompt_tokens") > 0, "Prompt muss geschätzt gebucht sein: pt={}", row.i64("prompt_tokens"));
}
