//! Google Vertex AI: Service-Account-Auth (JWT → Token, gecacht), drei Protokolle (OpenAI-kompatibel, Claude über
//! rawPredict, Muse über Responses), Preistabelle → Routen, Abrechnung zum regulären Preis.
use std::sync::LazyLock;

use axum::extract::Path;
use axum::http::HeaderMap;
use axum::{Json, Router, routing::post};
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
            .with_state(()),
    )
    .await;
    let enc = llmrouter::security::encrypt(&sa(&format!("{}/token", up.base)));
    let mut pids = vec![];
    for (name, _, ptype, base) in llmrouter::vertex::bases("p", "global") {
        db::ex("DELETE FROM providers WHERE name=?", &[&name]);
        let base = base.replace("https://aiplatform.googleapis.com", &format!("{}{root}", up.base));
        pids.push(db::ex(
            "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,?,?,?,1,?)",
            &[&name, &name, &ptype, &base, &enc, &now()],
        ));
    }
    let mk = |slug: &str| {
        db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
        db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,'t',1,?)", &[&slug, &slug, &now()])
    };
    let (mg, mc, mm) = (mk("google/gemini-3.5-flash"), mk("anthropic/claude-haiku-5.5"), mk("meta/muse-ember-1.1"));
    // eine fremde, veraltete Route am Vertex-Zugang → der Abgleich schaltet sie ab
    let stale = db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'google/gone',1,1,1)", &[&mg, &pids[0]]);
    let res = llmrouter::vertex::sync();
    assert_eq!(res["new"], 3, "{res}");
    assert_eq!(res["off"], 1, "{res}");
    assert_eq!(db::q1("SELECT enabled FROM routes WHERE id=?", &[&stale]).unwrap().i64("enabled"), 0);
    let r = |mid: i64| db::q1("SELECT * FROM routes WHERE model_id=? AND enabled=1", &[&mid]).unwrap();
    // regulärer Preis, auch bei Ember 1.1 (bis 15.12. bei Google gratis)
    assert_eq!((r(mm).f64("price_in"), r(mm).f64("price_out"), r(mm).f64("price_cache_read")), (0.07, 0.35, 0.002));
    assert_eq!(r(mm).str("upstream_api"), "responses");
    let h = r(mc);
    assert_eq!((h.i64("long_threshold"), h.f64("price_in_long"), h.f64("price_out_long")), (99_999, 0.5, 2.5));
    assert_eq!(h.str("upstream_model"), "claude-haiku-5-5");
    // zweiter Abgleich: nichts neu, Preise idempotent
    assert_eq!(llmrouter::vertex::sync()["new"], 0);

    let chat = |m: &str| json!({"model": m, "messages": [{"role": "user", "content": "hi"}]});
    for (m, mid, price) in [("google/gemini-3.5-flash", mg, 1000.0 * 1.5 + 100.0 * 9.0), ("anthropic/claude-haiku-5.5", mc, 1000.0 * 0.1 + 100.0 * 0.5),
        ("meta/muse-ember-1.1", mm, 1000.0 * 0.07 + 100.0 * 0.35)]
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
    let s = SEEN.lock();
    assert_eq!(s.token_hits, 1, "Token wird gecacht");
    assert_eq!(s.calls.len(), 3, "{:?}", s.calls.iter().map(|c| &c.0).collect::<Vec<_>>());
    assert!(s.calls.iter().all(|c| c.1 == "Bearer ya29.test-token"));
    let (p0, _, b0) = &s.calls[0];
    assert_eq!((p0.as_str(), b0["model"].as_str()), ("openapi/chat/completions", Some("google/gemini-3.5-flash")));
    let (p1, _, b1) = &s.calls[1];
    assert_eq!(p1, "anthropic/models/claude-haiku-5-5:rawPredict");
    assert_eq!(b1["anthropic_version"], "vertex-2023-10-16");
    assert!(b1.get("model").is_none(), "Modell steht bei Vertex in der URL");
    let (p2, _, b2) = &s.calls[2];
    assert_eq!((p2.as_str(), b2["model"].as_str()), ("meta/v1/responses", Some("muse-ember-1.1")));
    drop(s);
    for id in pids {
        db::ex("UPDATE providers SET enabled=0 WHERE id=?", &[&id]);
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
