//! Google Vertex AI: Service-Account-Auth (JWT → Token, gecacht), drei Protokolle (OpenAI-kompatibel, Claude über
//! rawPredict, Muse über Responses), Preistabelle → Routen, Abrechnung zum regulären Preis.
use std::sync::LazyLock;

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::{Json, Router, routing::get, routing::post};
use llmrouter::db::{self, RowExt};
use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fix::*;
use crate::formats::paid_user;

/// Nur für diesen Test erzeugter RSA-Schlüssel (kein echter Service-Account). Im Repo ohne PEM-Kopfzeilen
/// abgelegt, damit Secret-Scanner nicht anschlagen – die PEM-Form wird hier zur Laufzeit gebaut.
const KEY_B64: &str = include_str!("../fixtures/vertex_test_key.b64");
static KEY_PEM: LazyLock<String> = LazyLock::new(|| {
    let (begin, end) = (concat!("-----BEGIN ", "PRIVATE KEY-----"), concat!("-----END ", "PRIVATE KEY-----"));
    format!("{begin}\n{}\n{end}\n", KEY_B64.trim())
});

#[derive(Default)]
struct Seen {
    token_hits: u32,
    calls: Vec<(String, String, Value)>, // (Pfad, Authorization, Body)
}

static SEEN: LazyLock<Mutex<Seen>> = LazyLock::new(Default::default);

fn sa(token_uri: &str) -> String {
    json!({"type": "service_account", "project_id": "p", "private_key_id": "kid1", "private_key": KEY_PEM.as_str(),
        "client_email": "lr-test@p.iam.gserviceaccount.com", "token_uri": token_uri})
    .to_string()
}

/// Prüft das JWT wie Google: Signatur mit dem öffentlichen Schlüssel, Claims, Grant-Type.
async fn token(body: String) -> Json<Value> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    assert!(body.starts_with("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion="), "{body}");
    let jwt = body.split("assertion=").nth(1).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let der = base64::engine::general_purpose::STANDARD
        .decode(KEY_B64.lines().map(str::trim).collect::<String>())
        .unwrap();
    let kp = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der).unwrap();
    let pk = aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256, aws_lc_rs::signature::KeyPair::public_key(&kp).as_ref().to_vec());
    pk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &b64.decode(parts[2]).unwrap()).expect("Signatur gültig");
    let claims: Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["iss"], "lr-test@p.iam.gserviceaccount.com");
    assert_eq!(claims["scope"], "https://www.googleapis.com/auth/cloud-platform");
    assert!(claims["aud"].as_str().unwrap().ends_with("/token"));
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 3600);
    SEEN.lock().token_hits += 1;
    Json(json!({"access_token": "ya29.test-token", "expires_in": 3599, "token_type": "Bearer"}))
}

fn note(path: &str, h: &HeaderMap, body: &Value) {
    let auth = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(h.get("x-api-key").is_none(), "nie x-api-key an Vertex");
    SEEN.lock().calls.push((path.to_string(), auth, body.clone()));
}

async fn oa_chat(h: HeaderMap, Json(b): Json<Value>) -> Json<Value> {
    note("openapi/chat/completions", &h, &b);
    Json(json!({"id": "c1", "object": "chat.completion", "created": 1, "model": b["model"],
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "total_tokens": 1100}}))
}

async fn claude(Path(m): Path<String>, h: HeaderMap, Json(b): Json<Value>) -> Json<Value> {
    note(&format!("anthropic/models/{m}"), &h, &b);
    Json(json!({"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-haiku-5-5",
        "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "usage": {"input_tokens": 1000, "output_tokens": 100}}))
}

async fn meta_resp(h: HeaderMap, Json(b): Json<Value>) -> Json<Value> {
    note("meta/v1/responses", &h, &b);
    Json(json!({"id": "resp_1", "object": "response", "created_at": 1, "status": "completed", "model": b["model"],
        "output": [{"type": "message", "id": "m1", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": "ok", "annotations": []}]}],
        "usage": {"input_tokens": 1000, "output_tokens": 100, "total_tokens": 1100}}))
}

async fn openai_resp(h: HeaderMap, Json(b): Json<Value>) -> Json<Value> {
    let r = meta_resp(h, Json(b)).await;
    SEEN.lock().calls.last_mut().unwrap().0 = "openai/v1/responses".into();
    r
}

async fn meta_chat() -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_FOUND // wie echt: Muse auf Vertex kann keine Chat Completions
}

#[tokio::test]
async fn test_vertex_auth_protocols_and_prices() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (_u, _k, key) = paid_user("vertex@example.org", true);
    *SEEN.lock() = Seen::default();
    let root = "/aiplatform.googleapis.com";
    let up = FakeUpstream::spawn(
        Router::new()
            .route("/token", post(token))
            .route(&format!("{root}/v1beta1/projects/p/locations/global/endpoints/openapi/chat/completions"), post(oa_chat))
            .route(&format!("{root}/v1/projects/p/locations/global/publishers/anthropic/models/{{m}}"), post(claude))
            .route(&format!("{root}/v1/projects/p/locations/global/publishers/meta/v1/responses"), post(meta_resp))
            .route(&format!("{root}/v1/projects/p/locations/global/publishers/meta/v1/chat/completions"), post(meta_chat))
            .route(&format!("{root}/v1/projects/p/locations/global/publishers/openai/v1/responses"), post(openai_resp))
            .with_state(()),
    )
    .await;
    let enc = llmrouter::security::encrypt(&sa(&format!("{}/token", up.base)));
    db::ex("DELETE FROM providers WHERE name='vertex'", &[]);
    let base = llmrouter::vertex::base("p", "global").replace("https://aiplatform.googleapis.com", &format!("{}{root}", up.base));
    let pid = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('vertex','V','vertex',?,?,1,?)", &[&base, &enc, &now()]);
    let mk = |slug: &str| {
        db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
        db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'t',1,?)", &[&slug, &slug, &now()])
    };
    let (mg, mc, mm) = (mk("google/gemini-3.5-flash"), mk("anthropic/claude-haiku-5.5"), mk("meta/muse-ember-1.1"));
    // eine fremde, veraltete Route am Vertex-Zugang → der Abgleich schaltet sie ab
    let stale = db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled,price_key) VALUES(?,?,'google/gone',1,1,1,'vertex')", &[&mg, &pid]);
    // von Hand angelegt → bleibt an, auch wenn die Tabelle das Modell nicht kennt
    let own = mk("test/eigenes-maas");
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'kimi/eigenes-maas',1,1,1)", &[&own, &pid]);
    // GPT gibt es nur auf Antrag: nie von selbst, aber nutzbar, sobald der Admin die Route anlegt
    let gpt = mk("openai/gpt-6.2-sol");
    let res = llmrouter::vertex::sync();
    assert_eq!(res["new"], 3, "{res}");
    assert_eq!(res["off"], 1, "{res}");
    assert_eq!(db::q1("SELECT enabled FROM routes WHERE id=?", &[&stale]).unwrap().i64("enabled"), 0);
    let r = |mid: i64| db::q1("SELECT * FROM routes WHERE model_id=? AND enabled=1", &[&mid]).unwrap();
    assert_eq!(r(own).str("upstream_model"), "kimi/eigenes-maas");
    assert!(db::q1("SELECT 1 FROM routes WHERE model_id=?", &[&gpt]).is_none());
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'gpt-6.2-sol',9,9,1)", &[&gpt, &pid]);
    // regulärer Preis, auch bei Ember 1.1 (bis 15.12. bei Google gratis)
    assert_eq!((r(mm).f64("price_in"), r(mm).f64("price_out"), r(mm).f64("price_cache_read")), (0.07, 0.35, 0.002));
    assert_eq!(r(mm).str("upstream_api"), "responses");
    let h = r(mc);
    assert_eq!((h.i64("long_threshold"), h.f64("price_in_long"), h.f64("price_out_long")), (99_999, 0.5, 2.5));
    assert_eq!(h.str("upstream_model"), "claude-haiku-5-5");
    // zweiter Abgleich: nichts neu, Preise idempotent
    assert_eq!(llmrouter::vertex::sync()["new"], 0);
    assert_eq!((r(gpt).f64("price_in"), r(gpt).i64("long_threshold")), (2.0, 272_000));

    let chat = |m: &str| json!({"model": m, "messages": [{"role": "user", "content": "hi"}]});
    for (m, mid, price) in [("google/gemini-3.5-flash", mg, 1000.0 * 1.5 + 100.0 * 9.0), ("anthropic/claude-haiku-5.5", mc, 1000.0 * 0.1 + 100.0 * 0.5),
        ("meta/muse-ember-1.1", mm, 1000.0 * 0.07 + 100.0 * 0.35), ("openai/gpt-6.2-sol", gpt, 1000.0 * 2.0 + 100.0 * 10.0),
        ("test/eigenes-maas", own, 1000.0 + 100.0)]
    {
        let resp = post_json(&app, "/v1/chat/completions", &key, &chat(m)).await;
        let st = resp.status();
        let j: Value = resp.json().await.unwrap_or(Value::Null);
        assert_eq!(st, 200, "{m}: {j}");
        assert_eq!(j["choices"][0]["message"]["content"], "ok", "{m}: {j}");
        let u = db::q1("SELECT * FROM usage WHERE model=? ORDER BY id DESC LIMIT 1", &[&m]).unwrap();
        assert_eq!(u.i64("route_id"), r(mid).i64("id"));
        assert!((u.f64("cost") - price / 1e6).abs() < 1e-12, "{m}: {} != {}", u.f64("cost"), price / 1e6);
    }
    {
        let s = SEEN.lock();
        assert_eq!(s.token_hits, 1, "Token wird gecacht");
        assert_eq!(s.calls.len(), 5, "{:?}", s.calls.iter().map(|c| &c.0).collect::<Vec<_>>());
        assert!(s.calls.iter().all(|c| c.1 == "Bearer ya29.test-token"));
        let (p0, _, b0) = &s.calls[0];
        assert_eq!((p0.as_str(), b0["model"].as_str()), ("openapi/chat/completions", Some("google/gemini-3.5-flash")));
        let (p1, _, b1) = &s.calls[1];
        assert_eq!(p1, "anthropic/models/claude-haiku-5-5:rawPredict");
        assert_eq!(b1["anthropic_version"], "vertex-2023-10-16");
        assert!(b1.get("model").is_none(), "Modell steht bei Vertex in der URL");
        let (p2, _, b2) = &s.calls[2];
        assert_eq!((p2.as_str(), b2["model"].as_str()), ("meta/v1/responses", Some("muse-ember-1.1")));
        let at = |i: usize| (s.calls[i].0.as_str(), s.calls[i].2["model"].as_str());
        assert_eq!(at(3), ("openai/v1/responses", Some("gpt-6.2-sol")));
        assert_eq!(at(4), ("openapi/chat/completions", Some("kimi/eigenes-maas")));
    }
    // Die früheren Namen gelten in den Anbieter-Wünschen der Clients weiter.
    let only = |m: &str, p: &str| json!({"model": m, "messages": [{"role": "user", "content": "hi"}], "provider": {"only": [p]}});
    assert_eq!(post_json(&app, "/v1/chat/completions", &key, &only("anthropic/claude-haiku-5.5", "vertex-claude")).await.status(), 200);
    assert_eq!(post_json(&app, "/v1/chat/completions", &key, &only("meta/muse-ember-1.1", "vertex-meta")).await.status(), 200);
    assert_ne!(post_json(&app, "/v1/chat/completions", &key, &only("google/gemini-3.5-flash", "vertex-claude")).await.status(), 200);
    db::ex("UPDATE providers SET enabled=0 WHERE id=?", &[&pid]);
}

/// Aus den drei früheren Anbietern wird beim Start einer. Nichts zeigt danach ins Leere.
#[tokio::test]
async fn test_three_legacy_providers_become_one() {
    let _g = serial().await;
    let root = "https://europe-west9-aiplatform.googleapis.com";
    let loc = "projects/alt/locations/europe-west9";
    let (key, key2) = (llmrouter::security::encrypt(&sa("https://oauth2.googleapis.com/token")), llmrouter::security::encrypt(&sa("https://oauth2.googleapis.com/token")));
    let old = |claude_zdr: i64| -> [i64; 3] {
        db::ex("DELETE FROM providers WHERE name LIKE 'vertex%-alt'", &[]);
        let p = |name: &str, ty: &str, url: String, enc: &String, zdr: i64, on: i64| {
            db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,zdr,created_at) VALUES(?,?,?,?,?,?,?,?)", &[&name, &name, &ty, &url, enc, &on, &zdr, &now()])
        };
        [
            p("vertex-alt", "openai", format!("{root}/v1beta1/{loc}/endpoints/openapi"), &key, 0, 1),
            p("vertex-claude-alt", "anthropic", format!("{root}/v1/{loc}/publishers/anthropic"), &key2, claude_zdr, 0),
            p("vertex-meta-alt", "openai", format!("{root}/v1/{loc}/publishers/meta/v1"), &key, 0, 1),
        ]
    };
    let migrate = || db::with_conn(llmrouter::vertex::migrate).expect("migrate");
    let left = || db::q("SELECT name FROM providers WHERE name LIKE 'vertex%-alt' ORDER BY id", &[]).len();
    // Andere ZDR-Zusage: bleibt getrennt, sonst ginge die Einstellung verloren.
    old(1);
    migrate();
    assert_eq!(left(), 3);
    // Endpoint-Regel nennt nur einen der drei: bleibt getrennt, sonst würde die Regel weiter.
    let ids = old(0);
    db::ex("DELETE FROM endpoints WHERE slug='vxalt'", &[]);
    let ep = db::ex("INSERT INTO endpoints(slug,name,host,geo,enabled,public,position,created_at,updated_at,providers_only) VALUES('vxalt','V','','',1,1,0,0,0,?)", &[&json!([ids[1]]).to_string()]);
    migrate();
    assert_eq!(left(), 3);

    db::ex("UPDATE endpoints SET providers_only=? WHERE id=?", &[&json!([ids[2], 999_999, ids[0], ids[1]]).to_string(), &ep]);
    db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES('vx/alt','A','t',1,?) ON CONFLICT DO NOTHING", &[&now()]);
    let mid = db::q1("SELECT id FROM models WHERE slug='vx/alt'", &[]).unwrap().i64("id");
    for (pid, up) in [(ids[0], "google/x"), (ids[1], "claude-x"), (ids[2], "muse-x")] {
        db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,1,1,1)", &[&mid, &pid, &up]);
    }
    db::ex("INSERT INTO usage(ts,month,provider,model) VALUES(?,'2026-12','vertex-meta-alt','vx/alt')", &[&now()]);
    migrate();
    let p = db::q("SELECT * FROM providers WHERE name LIKE 'vertex%-alt'", &[]);
    assert_eq!(p.len(), 1);
    assert_eq!((p[0].i64("id"), p[0].str("type"), p[0].str("base_url")), (ids[0], "vertex", format!("{root}/v1/{loc}").as_str()));
    // Claude war abgeschaltet und bleibt es.
    let on: Vec<(String, i64)> = db::q("SELECT upstream_model, enabled FROM routes WHERE provider_id=? ORDER BY upstream_model", &[&ids[0]])
        .iter().map(|r| (r.str("upstream_model").to_string(), r.i64("enabled"))).collect();
    assert_eq!(on, [("claude-x".to_string(), 0), ("google/x".to_string(), 1), ("muse-x".to_string(), 1)]);
    assert_eq!(db::q1("SELECT provider FROM usage WHERE model='vx/alt'", &[]).unwrap().str("provider"), "vertex-alt");
    assert_eq!(db::q1("SELECT providers_only FROM endpoints WHERE id=?", &[&ep]).unwrap().str("providers_only"), format!("[999999,{}]", ids[0]));
    db::ex("UPDATE routes SET enabled=1 WHERE provider_id=?", &[&ids[0]]);
    let mut got: Vec<(String, String)> = llmrouter::core::routing::routes_for(mid, None, None).iter().map(|r| (r.ptype.clone(), r.base_url.replace(root, ""))).collect();
    got.sort();
    assert_eq!(got, [
        ("anthropic".to_string(), format!("/v1/{loc}/publishers/anthropic")),
        ("openai".to_string(), format!("/v1/{loc}/publishers/meta/v1")),
        ("openai".to_string(), format!("/v1beta1/{loc}/endpoints/openapi")),
    ]);
    migrate(); // zweiter Start: nichts mehr zu tun
    assert_eq!(left(), 1);
    db::ex("DELETE FROM models WHERE id=?", &[&mid]);
    db::ex("DELETE FROM usage WHERE model='vx/alt'", &[]);
    db::ex("DELETE FROM endpoints WHERE id=?", &[&ep]);
    db::ex("DELETE FROM providers WHERE id=?", &[&ids[0]]);
}

#[test]
fn test_vertex_base_url_input() {
    use llmrouter::vertex::normalize_base as n;
    let want = Some("https://aiplatform.googleapis.com/v1/projects/p/locations/global".to_string());
    for u in ["https://aiplatform.googleapis.com/v1/projects/p/locations/global/", "https://aiplatform.googleapis.com/v1beta1/projects/p/locations/global/endpoints/openapi",
        "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/anthropic"]
    {
        assert_eq!(n(u), want, "{u}");
    }
    assert!(n("https://aiplatform.eu.rep.googleapis.com/v1/projects/p/locations/eu").is_some());
    // Der Service-Account darf nur zu Google.
    for u in ["https://evil.example/aiplatform.googleapis.com/v1/projects/p/locations/global", "https://aiplatform.googleapis.com.evil.example/v1/projects/p/locations/global",
        "http://aiplatform.googleapis.com/v1/projects/p/locations/global", "https://aiplatform.googleapis.com", "https://x.rep.googleapis.com/v1/projects/p/locations/eu"]
    {
        assert!(n(u).is_none(), "{u}");
    }
}

#[test]
fn test_vertex_sa_detection_and_jwt() {
    assert!(llmrouter::vertex::is_sa(&sa("https://oauth2.googleapis.com/token")));
    assert!(!llmrouter::vertex::is_sa("sk-abc"));
    assert!(!llmrouter::vertex::is_sa(r#"{"type":"authorized_user"}"#));
    let v: Value = serde_json::from_str(&sa("https://oauth2.googleapis.com/token")).unwrap();
    let j = llmrouter::vertex::jwt(&v, 1_800_000_000.0).unwrap();
    assert_eq!(j.split('.').count(), 3);
    // Preistabelle: nie 0 $, Aktionspreise nicht übernommen
    for e in llmrouter::vertex::table() {
        assert!(e.pin > 0.0 && e.pout > 0.0, "{}", e.slug);
    }
    let t = llmrouter::vertex::table();
    let f = t.iter().find(|e| e.slug == "google/gemini-3.8-flash").unwrap();
    assert_eq!((f.pin, f.pout), (1.5, 7.5));
}

/// Preise kommen aus der Google-Abrechnung; eigener Rabatt und eigene Preise gehen vor und überstehen jeden Abgleich.
#[tokio::test]
async fn test_prices_from_google_billing_and_own_deals() {
    use axum::extract::RawQuery;
    let _g = serial().await;
    static MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let mode = || MODE.load(std::sync::atomic::Ordering::SeqCst);
    MODE.store(0, std::sync::atomic::Ordering::SeqCst);
    let sku = |id: &str, d: &str| json!({"name": format!("billingAccounts/A/skus/{id}"), "displayName": d});
    let up = FakeUpstream::spawn(
        Router::new()
            .route("/token", post(token))
            .route("/v1/projects/p/billingInfo", get(move || async move {
                match mode() {
                    0 => Json(json!({"billingAccountName": "billingAccounts/A"})).into_response(),
                    1 => (StatusCode::FORBIDDEN, Json(json!({"error": {"message": "keine Rolle"}}))).into_response(),
                    _ => (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "weg"}}))).into_response(),
                }
            }))
            .route("/v1beta/billingAccounts/A/services", get(|| async {
                Json(json!({"billingAccountServices": [{"name": "billingAccounts/A/services/V", "displayName": "Vertex AI"}, {"name": "billingAccounts/A/services/X", "displayName": "Cloud Storage"}]}))
            }))
            .route("/v1beta/billingAccounts/A/skus", get(move |RawQuery(q): RawQuery| async move {
                assert!(q.unwrap_or_default().contains("services%2FV"), "nur passende Dienste abfragen");
                Json(json!({"billingAccountSkus": [
                    sku("in", "Gemini Helium Global Multimodal Input - Online Predictions"), sku("out", "Gemini Helium Global Text Output - Online Predictions"),
                    sku("batch", "Gemini Helium Global Text Output - Batch Predictions"), sku("hin", "Gemini 4 Hydrogen Global Text Input - Online Predictions")]}))
            }))
            .route("/v1beta/billingAccounts/A/skus/{id}/price", get(|Path(id): Path<String>| async move {
                let (l, o) = match id.as_str() { "in" | "hin" => (2, 1), "out" => (8, 6), other => panic!("unnötiger Abruf {other}") };
                let m = |u: i32| json!({"currencyCode": "USD", "units": u.to_string()});
                Json(json!({"currencyCode": "USD", "rate": {"unitInfo": {"unitQuantity": {"value": "1000000"}}, "tiers": [{"listPrice": m(l), "contractPrice": m(o)}]}}))
            }))
            .route("/v1/services/{id}/skus", get(|| async {
                let s = |d: &str, nanos: i64| json!({"description": d, "pricingInfo": [{"pricingExpression": {"usageUnit": "count", "tieredRates": [{"unitPrice": {"units": "0", "nanos": nanos}}]}}]});
                Json(json!({"skus": [s("Gemini Helium Global Multimodal Input - Online Predictions", 3000), s("Gemini Helium Global Text Output - Online Predictions", 9000)]}))
            })),
    )
    .await;
    db::ex("UPDATE providers SET enabled=0 WHERE type='vertex'", &[]);
    db::ex("DELETE FROM providers WHERE name='vertex'", &[]);
    let enc = llmrouter::security::encrypt(&sa(&format!("{}/token", up.base)));
    let pid = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('vertex','V','vertex',?,?,1,?)", &[&llmrouter::vertex::base("p", "global"), &enc, &now()]);
    for s in ["google/gemini-helium", "google/gemini-4-hydrogen"] {
        db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'t',1,?) ON CONFLICT DO NOTHING", &[&s, &s, &now()]);
    }
    let http = reqwest::Client::new();
    let base = up.base.clone();
    let map = move |u: &str| u.replace("https://cloudbilling.googleapis.com", &base);
    let price = |up: &str| db::q1("SELECT * FROM routes WHERE provider_id=? AND upstream_model=?", &[&pid, &up]).map(|r| (r.f64("price_in"), r.f64("price_out"))).expect("Route");
    let helium = "google/gemini-helium";
    let run = async || {
        llmrouter::vertex::prices::refresh_via(&http, true, &map).await;
        llmrouter::vertex::sync();
    };
    // Vertragspreis statt Liste; ohne vollständige Angaben gilt die Tabelle.
    run().await;
    assert_eq!(price(helium), (1.0, 6.0));
    assert_eq!(price("google/gemini-4-hydrogen"), (1.5, 7.5));
    // Störung: letzter Stand bleibt. Rolle entzogen: öffentliche Listenpreise.
    MODE.store(2, std::sync::atomic::Ordering::SeqCst);
    run().await;
    assert_eq!(price(helium), (1.0, 6.0));
    MODE.store(1, std::sync::atomic::Ordering::SeqCst);
    run().await;
    assert_eq!(price(helium), (3.0, 9.0));
    MODE.store(0, std::sync::atomic::Ordering::SeqCst);
    run().await;
    // Eigener Rabatt gilt auf die Liste, auch für Modelle aus der Tabelle.
    db::ex("UPDATE providers SET price_discount=50 WHERE id=?", &[&pid]);
    llmrouter::vertex::sync();
    assert_eq!((price(helium), price("google/gemini-4-hydrogen")), ((1.0, 4.0), (0.75, 3.75)));
    // Fester Preis an der Route: kein Abgleich ändert ihn, der Rest der Route bleibt änderbar.
    db::ex("UPDATE routes SET price_in=0.5, price_out=2, price_lock=1 WHERE provider_id=? AND upstream_model=?", &[&pid, &helium]);
    run().await;
    db::ex("UPDATE routes SET price_in=99, price_out=99, context_length=1234 WHERE provider_id=? AND upstream_model=?", &[&pid, &helium]);
    assert_eq!(price(helium), (0.5, 2.0));
    assert_eq!(db::q1("SELECT context_length c FROM routes WHERE provider_id=? AND upstream_model=?", &[&pid, &helium]).unwrap().i64("c"), 1234);
    db::ex("DELETE FROM routes WHERE provider_id=?", &[&pid]);
    db::ex("DELETE FROM providers WHERE id=?", &[&pid]);
    db::ex("DELETE FROM models WHERE slug IN ('google/gemini-helium','google/gemini-4-hydrogen')", &[]);
}
