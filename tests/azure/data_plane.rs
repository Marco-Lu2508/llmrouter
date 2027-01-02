//! Datenebene (§2.8-1/2): Pfade, Deployment-Name als `model`, Header je Dialekt/Auth, Stream.
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::TestApp;
use crate::fakes::*;

fn chat_body(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "hi"}]})
}

#[tokio::test]
async fn test_azure_openai_key_and_entra_paths_and_headers() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (up, st) = spawn().await;
    unsafe { std::env::set_var("LR_AZURE_TOKEN_BASE", &up.base) };
    let (_u, _k, key) = user_key("az-dp@example.org");

    // API-Key: OpenAI-Dialekt auf /openai/v1, Header api-key, model = Deployment-Name.
    let pid = entra_provider("az-key", &up.base, "germanywestcentral", AZ_KEY);
    let mid = model("openai/gpt-4o");
    route(mid, pid, "gpt-main", None, Some("global"), 2.5, 10.0);
    let r = post_json(&app, "/v1/chat/completions", &key, &chat_body("openai/gpt-4o")).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let s = st.data_calls_on("/openai/v1/");
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!(s[0].path, "/openai/v1/chat/completions");
    assert_eq!(s[0].body["model"], "gpt-main");
    let h = &s[0].headers;
    assert_eq!(h.get("api-key").map(String::as_str), Some(AZ_KEY));
    assert!(!h.contains_key("authorization"), "Key nie als Bearer: {h:?}");
    assert!(!h.contains_key("x-api-key"));
    st.clear();

    // Key-Provider deaktivieren, damit der Entra-Zugang allein antwortet.
    db::ex("UPDATE providers SET enabled=0 WHERE name='az-key'", &[]);
    // Entra: Bearer aus dem Token-Endpunkt (scope data), Cache (ein Fetch).
    let entra = entra_json("az-tenant", "aztest-client", "s3cret", "");
    let pid2 = entra_provider("az-entra", &up.base, "germanywestcentral", &entra);
    route(mid, pid2, "gpt-main", None, Some("global"), 2.5, 10.0);
    let r = post_json(&app, "/v1/chat/completions", &key, &chat_body("openai/gpt-4o")).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let r = post_json(&app, "/v1/chat/completions", &key, &chat_body("openai/gpt-4o")).await;
    assert_eq!(r.status(), 200);
    let s = st.data_calls_on("/openai/v1/");
    assert_eq!(s.len(), 2);
    assert!(s.iter().all(|c| c.headers.get("authorization").map(String::as_str) == Some("Bearer entra-token-1")), "{s:?}");
    assert!(s.iter().all(|c| c.body["model"] == "gpt-main"));
    let hits = st.authority_hits();
    assert_eq!(hits.len(), 1, "Token gecacht: {hits:?}");
    assert_eq!(hits[0], "https://ai.azure.com/.default");
    st.clear();

    db::ex("UPDATE providers SET enabled=1 WHERE name='az-key'", &[]);
    // Claude: /anthropic/v1/messages, x-api-key, NIE api-key/Bearer-mit-Key, anthropic-version gesetzt.
    let midc = model("anthropic/claude-sonnet-4.5");
    route(midc, pid, "claude-main", None, Some("global"), 3.0, 15.0);
    let r = post_an(
        &app,
        "/v1/messages",
        &key,
        &json!({"model": "anthropic/claude-sonnet-4.5", "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]}),
    )
    .await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let s = st.data_calls_on("/anthropic/");
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].path, "/anthropic/v1/messages");
    assert_eq!(s[0].body["model"], "claude-main");
    assert_eq!(s[0].headers.get("x-api-key").map(String::as_str), Some(AZ_KEY));
    assert!(!s[0].headers.contains_key("api-key"), "Messages nie mit api-key: {:?}", s[0].headers);
    assert!(!s[0].headers.contains_key("authorization"));
    assert!(s[0].headers.contains_key("anthropic-version"));
    st.clear();

    // Stream (OpenAI-Dialekt, finish_reason stop) geht durch + Abrechnung.
    let body = json!({"model": "openai/gpt-4o", "stream": true, "messages": [{"role": "user", "content": "hi"}]});
    let r = post_json(&app, "/v1/chat/completions", &key, &body).await;
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap_or_default();
    assert!(text.contains("\"ok\""), "{text}");
    let s = st.data_calls_on("/openai/");
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].headers.get("api-key").map(String::as_str), Some(AZ_KEY));
    let u = db::q1("SELECT * FROM usage WHERE model='openai/gpt-4o' ORDER BY id DESC LIMIT 1", &[]).unwrap();
    assert!((u.f64("cost") - (1000.0 * 2.5 + 100.0 * 10.0) / 1e6).abs() < 1e-12, "cost {}", u.f64("cost"));

    // Embeddings über /openai/v1/embeddings mit Deployment-Name.
    let mide = model("openai/text-embedding-3-small");
    route(mide, pid, "emb-dep", None, Some("global"), 0.02, 0.0);
    let r = post_json(&app, "/v1/embeddings", &key, &json!({"model": "openai/text-embedding-3-small", "input": "hi"})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let s = st.data_calls_on("/openai/v1/embeddings");
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].body["model"], "emb-dep");
    assert_eq!(s[0].headers.get("api-key").map(String::as_str), Some(AZ_KEY));
    st.clear();

    // Responses-Pfad (§2.8-2): upstream_api='responses' → /openai/v1/responses mit Deployment-Name.
    let midr = model("openai/gpt-5-reasoning");
    route(midr, pid, "gpt-reason", Some("azure-responses"), Some("global"), 1.25, 10.0);
    let r = post_json(
        &app,
        "/v1/responses",
        &key,
        &json!({"model": "openai/gpt-5-reasoning", "input": "hi"}),
    )
    .await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let s = st.data_calls_on("/openai/v1/responses");
    assert_eq!(s.len(), 1, "Responses muss über /openai/v1/responses gehen: {:?}", st.calls());
    assert_eq!(s[0].body["model"], "gpt-reason");
    assert_eq!(s[0].headers.get("api-key").map(String::as_str), Some(AZ_KEY));

    db::ex("UPDATE providers SET enabled=0 WHERE name IN ('az-key','az-entra')", &[]);
}

#[tokio::test]
async fn test_azure_cred_form_detection() {
    let _g = serial().await;
    #[allow(unused_imports)]
    use llmrouter::azure as az;
    // Forms: reiner Key vs. Entra-JSON; Secret nie im Klartext.
    assert!(!az::Creds::parse(AZ_KEY).is_entra(), "reiner Key ist kein Entra");
    assert_eq!(az::Creds::parse(AZ_KEY).key(), Some(AZ_KEY));
    let entra = az::Creds::parse(&entra_json("t1", "c1", "s1", r#","subscription_id":"sub1","resource_group":"rg1","account_name":"acc1""#));
    assert!(entra.is_entra());
    assert_eq!(entra.tenant_id(), Some("t1"));
    assert_eq!(entra.client_id(), Some("c1"));
    assert_eq!(entra.arm().map(|a| (a.subscription_id.as_str(), a.resource_group.as_str(), a.account_name.as_str())), Some(("sub1", "rg1", "acc1")));
    assert!(!format!("{entra:?}").contains("s1"), "Secret darf nicht im Debug landen");
    // Key mit SUBSCRIPTION_id-Schema aus ARM-FORM-Feldern? – Form-Erkennung bleibt: nur Entra-JSON.
    let key_lookalike = az::Creds::parse(r#"{"tenant_id":"x"}"#);
    assert!(!key_lookalike.is_entra(), "unvollständiges JSON kein Entra");
}

/// Der Deployment-Name ist frei wählbar: Denkstufe, Token-Feld und Tools richten sich nach dem echten Modell.
#[tokio::test]
async fn test_azure_uses_the_real_model_not_the_deployment_name() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let (up, st) = spawn().await;
    let (_u, _k, key) = user_key("az-real@example.org");
    let pid = entra_provider("az-real", &up.base, "swedencentral", AZ_KEY);
    for (slug, dep) in [("openai/gpt-6.2-sol", "team-a"), ("openai/gpt-5.6-luna", "team-b"), ("openai/gpt-oss-120b", "team-c")] {
        route(model(slug), pid, dep, None, Some("global"), 2.0, 10.0);
    }
    let tools = json!([{"type": "function", "function": {"name": "f", "parameters": {"type": "object", "properties": {}}}}]);
    let call = async |m: &str, extra: Value| {
        st.clear();
        let mut b = chat_body(m);
        b.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let r = post_json(&app, "/v1/chat/completions", &key, &b).await;
        assert_eq!(r.status(), 200, "{m}: {}", r.text().await.unwrap_or_default());
        st.data_calls_on("/openai/v1/").remove(0)
    };
    // Denkstufe kommt an, max_tokens wird übersetzt (GPT-5 und neuer lehnen es ab).
    let c = call("openai/gpt-5.6-luna", json!({"reasoning_effort": "high", "max_tokens": 500})).await;
    assert_eq!((c.path.as_str(), &c.body["model"], &c.body["reasoning_effort"], &c.body["max_completion_tokens"]), ("/openai/v1/chat/completions", &json!("team-b"), &json!("high"), &json!(500)));
    assert!(c.body.get("max_tokens").is_none());
    // Tools mit Denken gibt es bei diesen Modellen nur über Responses.
    let c = call("openai/gpt-6.2-sol", json!({"tools": tools})).await;
    assert_eq!((c.path.as_str(), &c.body["model"]), ("/openai/v1/responses", &json!("team-a")));
    let c = call("openai/gpt-5.6-luna", json!({"tools": tools, "reasoning_effort": "low"})).await;
    assert_eq!(c.path, "/openai/v1/responses");
    let c = call("openai/gpt-5.6-luna", json!({"tools": tools})).await;
    assert_eq!(c.path, "/openai/v1/chat/completions");
    // Offene Modelle behalten max_tokens.
    let c = call("openai/gpt-oss-120b", json!({"max_tokens": 50})).await;
    assert_eq!(c.body["max_tokens"], 50);
    db::ex("UPDATE providers SET enabled=0 WHERE id=?", &[&pid]);
}
