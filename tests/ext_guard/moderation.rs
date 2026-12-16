//! test_moderations_endpoint
use crate::{LOCK, mod_last, setup, u};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::gw_guard::{add_openai_host, moderation_provider, remove_openai_host, store};
use serde_json::{Value, json};

async fn post_mod(env: &crate::Env, path: &str, key: Option<&str>, body: &Value, extra: &[(&str, &str)]) -> reqwest::Response {
    let mut r = env.app.client.post(env.app.url(path)).json(body);
    if let Some(k) = key {
        r = r.header("Authorization", format!("Bearer {k}"));
    }
    for (a, b) in extra {
        r = r.header(*a, *b);
    }
    r.send().await.expect("POST")
}

#[tokio::test]
async fn test_moderations_endpoint() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let k = Some(env.ukey.as_str());
    assert_eq!(post_mod(&env, "/v1/moderations", None, &json!({"input": "x"}), &[]).await.status().as_u16(), 401);
    assert_eq!(post_mod(&env, "/v1/moderations", k, &json!({"model": "x"}), &[]).await.status().as_u16(), 400);
    assert_eq!(post_mod(&env, "/v1/moderations", k, &json!({"input": "x", "model": "gpt-4o"}), &[]).await.status().as_u16(), 400);
    assert_eq!(post_mod(&env, "/v1/moderations", k, &json!({"input": 5}), &[]).await.status().as_u16(), 400);
    let r = post_mod(&env, "/api/v1/moderations", k, &json!({"input": ["hallo", "BÖSE"], "store": true}), &[("X-Title", "t")]).await;
    assert_eq!(r.status().as_u16(), 200);
    let d: Value = r.json().await.expect("json");
    assert_eq!(d["results"][1]["flagged"], true);
    assert_eq!(d["results"][0]["flagged"], false);
    let up = mod_last();
    assert_eq!(up.body, json!({"model": "omni-moderation-latest", "input": ["hallo", "BÖSE"]})); // nur model + input
    assert_eq!(up.headers.get("authorization").map(String::as_str), Some("Bearer sk-gw-oa"));
    assert!(!serde_json::to_string(&up.headers).unwrap_or_default().contains(&env.ukey));
    let last = db::q1("SELECT * FROM usage WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&env.user]).expect("usage");
    assert_eq!(last.str("model"), "openai/omni-moderation-latest");
    assert_eq!(last.str("provider"), "gw-openai");
    assert_eq!(last.f64("cost"), 0.0);
    assert_eq!(last.i64("status"), 200);
    assert_eq!(last.str("api_format"), "moderation");
    assert_eq!(last.str("gen_id"), "modr-123");
    // multimodal + Modell mit Präfix
    let body = json!({"model": "openai/omni-moderation-2024-09-26",
        "input": [{"type": "text", "text": "hi"}, {"type": "image_url", "image_url": {"url": "https://x/y.png"}}]});
    let r = post_mod(&env, "/v1/moderations", k, &body, &[]).await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(mod_last().body["model"], "omni-moderation-2024-09-26");
    // Upstream lehnt Key ab → 502 ohne Details
    db::set_setting("gw_moderation_provider", "gw-bad");
    add_openai_host("127.0.0.1/gwbad/");
    let r = post_mod(&env, "/v1/moderations", k, &json!({"input": "x"}), &[]).await;
    let st = r.status().as_u16();
    let txt = r.text().await.unwrap_or_default();
    remove_openai_host("127.0.0.1/gwbad/");
    assert!(st == 502 && !txt.contains("sk-"), "{st} {txt}");
    // kein OpenAI-Provider → 503 mit klarer Meldung (S4: Test-Host vorher aus der Auto-Erkennung nehmen)
    remove_openai_host("127.0.0.1/gwoa/");
    db::set_setting("gw_moderation_provider", "");
    let r = post_mod(&env, "/v1/moderations", k, &json!({"input": "x"}), &[]).await;
    assert_eq!(r.status().as_u16(), 503);
    let j: Value = r.json().await.expect("json");
    assert!(j["error"]["message"].as_str().unwrap_or("").contains("OpenAI-Provider"));
    // Auto-Erkennung über die Base-URL – private Provider anderer Nutzer nie
    add_openai_host("127.0.0.1/gwoa/");
    let us = u(env.user);
    assert_eq!(moderation_provider(Some(&us)).map(|p| p.str("name").to_string()).as_deref(), Some("gw-openai"));
    db::ex("UPDATE providers SET enabled=0 WHERE name='gw-openai'", &[]);
    assert!(moderation_provider(Some(&us)).is_none());
    assert_eq!(moderation_provider(Some(&u(env.other))).map(|p| p.str("name").to_string()).as_deref(), Some("gw-privat"));
    db::ex("UPDATE providers SET enabled=1 WHERE name='gw-openai'", &[]);
    remove_openai_host("127.0.0.1/gwoa/");
    db::set_setting("gw_moderation_provider", "gw-openai");
    store::invalidate();
}

/// R4-8: Moderation zaehlt gegen das Key-RPM-Limit wie Inferenz.
#[tokio::test]
async fn test_moderations_rpm_limit() {
    let _g = LOCK.lock().await;
    let env = setup().await;
    let (kid, kraw) = crate::mkkey(env.user, "mod-rpm-sec");
    db::ex("UPDATE api_keys SET rpm=1 WHERE id=?", &[&kid]);
    let k = Some(kraw.as_str());
    let r1 = post_mod(&env, "/v1/moderations", k, &json!({"input": "x"}), &[]).await;
    assert_eq!(r1.status().as_u16(), 200);
    let r2 = post_mod(&env, "/v1/moderations", k, &json!({"input": "x"}), &[]).await;
    assert_eq!(r2.status().as_u16(), 429);
    db::ex("DELETE FROM api_keys WHERE id=?", &[&kid]);
}
