//! HTTP-Tests gegen die App mit Fake-Upstreams (Gegenstücke zu tests/test_app.py und tests/test_compat_harness.py).
//! Alle Tests teilen Temp-DB und prozessweite Caches → serialisiert über `serial()`.
use llmrouter::db::{self, Row, RowExt};
use llmrouter::{core, security};
use serde_json::{Value, json};

use crate::common::{FakeUpstream, TestApp};
use crate::fake::{self, AN, HX_AN, HX_OA, RESP};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub struct Env {
    pub app: TestApp,
    _up: FakeUpstream,
    pub key: String,
    pub uid: i64,
    _g: tokio::sync::MutexGuard<'static, ()>,
}

fn now() -> f64 {
    core::now_ts()
}

fn provider(name: &str, ty: &str, base: &str) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,stream_usage) VALUES(?,?,?,?,?,1,?,1)",
        &[&name, &name.to_uppercase(), &ty, &base, &security::encrypt("sk-test"), &now()],
    )
}

fn model(slug: &str, pid: i64, up: &str, max_output: Option<i64>) -> i64 {
    let mid = match db::q1("SELECT id FROM models WHERE slug=?", &[&slug]) {
        Some(m) => m.i64("id"),
        None => {
            let (author, name) = slug.split_once('/').unwrap_or(("x", slug));
            db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)", &[&slug, &name, &author, &now()])
        }
    };
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,max_output,enabled) VALUES(?,?,?,?,?,?,1)", &[&mid, &pid, &up, &1.0f64, &2.0f64, &max_output]);
    mid
}

pub async fn env() -> Env {
    common_init();
    let g = SERIAL.lock().await;
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    llmrouter::proxy::upstream::RATE_COOL.lock().clear();
    llmrouter::proxy::upstream::ACCOUNT_DOWN.lock().clear();
    fake::clear();
    let app = TestApp::spawn().await;
    let up = FakeUpstream::spawn(fake::router()).await;
    let oa = provider("openai", "openai", &format!("{}/oa/v1", up.base));
    let an = provider("anthropic", "anthropic", &format!("{}/an/v1", up.base));
    let hx_oa = provider("hx-oa", "openai", &format!("{}/hx-oa/v1", up.base));
    let hx_an = provider("hx-an", "anthropic", &format!("{}/hx-an/v1", up.base));
    model("openai/gpt-x", oa, "gpt-x", None);
    model("openai/gpt-hx", oa, "gpt-hx", Some(4000));
    model("anthropic/claude-sonnet-4.5", an, "claude-sonnet-4-5", None);
    model("hx/oa-model", hx_oa, "oa-up", Some(1000));
    model("hx/an-model", hx_an, "claude-sonnet-4-5", Some(2000));
    let email = "resp@example.org";
    let uid = match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &security::hash_password("geheim1234"), &"user", &now()],
        ),
    };
    let key = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id,name,prefix,key_hash,active,created_at) VALUES(?,?,?,?,1,?)",
        &[&uid, &"t", &&key[key.len() - 4..], &security::hash_key(&key), &now()],
    );
    Env { app, _up: up, key, uid, _g: g }
}

fn common_init() {
    crate::common::init_env();
}

impl Env {
    pub async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.app.client.post(self.app.url(path)).header("Authorization", format!("Bearer {}", self.key)).json(body).send().await.expect("POST")
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.app.client.get(self.app.url(path)).header("Authorization", format!("Bearer {}", self.key)).send().await.expect("GET")
    }
}

fn events(txt: &str) -> Vec<Value> {
    txt.lines().filter_map(|l| l.strip_prefix("data: ")).filter(|d| d.trim() != "[DONE]").filter_map(|d| serde_json::from_str(d).ok()).collect()
}

fn msgs() -> Value {
    json!([{"role": "user", "content": "x"}])
}

// ------------------------------------------------------------------------------------------------ test_app.py
#[tokio::test]
async fn test_responses_native_openai() {
    let e = env().await;
    let r = e
        .post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "Hallo", "reasoning": {"effort": "high"},
            "tools": [{"type": "function", "name": "wetter", "parameters": {"type": "object"}}], "metadata": {"a": "b"}, "max_output_tokens": 999_999}))
        .await;
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    assert!(d["object"] == "response" && d["model"] == "openai/gpt-x" && d["output"].as_array().unwrap().last().unwrap()["type"] == "function_call");
    let sent = fake::last(&RESP).body;
    assert!(sent["model"] == "gpt-x" && sent["store"] == false && sent["max_output_tokens"].as_i64().unwrap() <= 128_000);
    assert!(d["usage"]["cost"].as_f64().unwrap() > 0.0 && d["usage"].get("cost_details").is_some());
    // neueste Zeile zur gen_id: der Fake vergibt feste IDs, die auch andere Tests derselben Binary buchen
    let u = db::q1("SELECT * FROM usage WHERE gen_id=? ORDER BY id DESC LIMIT 1", &[&d["id"].as_str().unwrap()]).unwrap();
    assert!(u.str("api_format") == "responses>responses" && u.i64("prompt_tokens") == 1000 && u.i64("completion_tokens") == 500 && u.i64("cached_tokens") == 200);
    // ent-fees: Web-Suche ist auf der OpenAI-nativen Route freigeschaltet (Gebühr aus der Antwort
    // gezählt) – sie geht zum Upstream durch, kein Drop-Header mehr. Nicht gezählte Tools bleiben 400.
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x", "tools": [{"type": "web_search"}]})).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("x-llmrouter-dropped-tools").is_none(), "gezählte Tools werden nicht gedroppt");
    assert!(fake::last(&RESP).body["tools"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == "web_search")));
    let n = RESP.lock().len();
    // ent-vs: file_search läuft nur nativ mit EIGENER Store-ID (Ownership-Tabelle).
    // "vs_1" gehört niemandem → 400 vor dem Upstream, nie gesendet.
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x", "tools": [{"type": "file_search", "vector_store_ids": ["vs_1"]}]})).await;
    assert_eq!(r.status(), 400);
    let txt = r.text().await.unwrap_or_default();
    let n_now = RESP.lock().len();
    assert!(txt.contains("vector_store_ids") && n_now == n, "fremde Store-ID muss vor Upstream 400 sein: {txt} (calls {n} -> {n_now})");
    // Background nativ auf OpenAI (Job-Buchung erfolgt beim Poll; hier nur kein 400 mehr)
    assert_eq!(e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x", "background": true})).await.status(), 200);
    // Stream nativ
    let txt = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "Hallo", "stream": true})).await.text().await.unwrap();
    assert!(txt.contains("response.output_text.delta") && txt.contains("response.completed") && txt.replace(' ', "").contains("\"model\":\"openai/gpt-x\""));
    let rid = regex::Regex::new(r#""id":\s*"(resp_up\d+)""#).unwrap().captures(&txt).unwrap()[1].to_string();
    let u = db::q1("SELECT * FROM usage WHERE gen_id=?", &[&rid]).unwrap();
    assert!(u.i64("status") == 200 && u.i64("completion_tokens") == 500);
}

#[tokio::test]
async fn test_responses_store_and_ownership() {
    let e = env().await;
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "merk dir", "store": true})).await;
    let rid = r.json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(e.get(&format!("/v1/responses/{rid}")).await.json::<Value>().await.unwrap()["id"], rid.as_str());
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "weiter", "previous_response_id": rid})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(fake::last(&RESP).body["previous_response_id"], rid.as_str());
    // fremde / erfundene ID
    assert_eq!(e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "x", "previous_response_id": "resp_fremd"})).await.status(), 404);
    assert_eq!(e.get("/v1/responses/resp_fremd").await.status(), 404);
    // previous_response_id geht nur über OpenAI-Routen → Anthropic-Modell ohne OpenAI-Route: 400
    let r = e.post("/v1/responses", &json!({"model": "anthropic/claude-sonnet-4.5", "input": "x", "previous_response_id": rid})).await;
    assert!([200, 400].contains(&r.status().as_u16()));
}

#[tokio::test]
async fn test_responses_translated_to_anthropic() {
    let e = env().await;
    let r = e
        .post("/v1/responses", &json!({"model": "anthropic/claude-sonnet-4.5", "instructions": "Sei kurz.",
            "input": [{"role": "user", "content": [{"type": "input_text", "text": "Hi"}]}], "provider": {"only": ["anthropic"]}}))
        .await;
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    assert!(d["object"] == "response" && d["output"].as_array().unwrap().last().unwrap()["content"][0]["text"] == "ok-an");
    assert_eq!(fake::last(&AN).body["system"][0]["text"], "Sei kurz.");
    assert_eq!(db::q1("SELECT api_format FROM usage ORDER BY id DESC LIMIT 1", &[]).unwrap().str("api_format"), "responses>anthropic");
    // Function-Call-Verlauf übersetzt
    let r = e
        .post("/v1/responses", &json!({"model": "anthropic/claude-sonnet-4.5", "provider": {"only": ["anthropic"]},
            "input": [{"role": "user", "content": "Wetter?"}, {"type": "function_call", "call_id": "c1", "name": "wetter", "arguments": "{}"},
                      {"type": "function_call_output", "call_id": "c1", "output": "sonnig"}],
            "tools": [{"type": "function", "name": "wetter", "parameters": {"type": "object"}}]}))
        .await;
    assert_eq!(r.status(), 200);
    let m = fake::last(&AN).body["messages"].clone();
    assert!(m[1]["content"][0]["type"] == "tool_use" && m[2]["content"][0]["type"] == "tool_result");
    // Stream übersetzt → Responses-Events
    let txt = e.post("/v1/responses", &json!({"model": "anthropic/claude-sonnet-4.5", "input": "Hi", "stream": true, "provider": {"only": ["anthropic"]}})).await.text().await.unwrap();
    assert!(txt.contains("event: response.created") && txt.contains("response.output_text.delta") && txt.contains("event: response.completed"), "{txt}");
    assert!(txt.contains("ok-an"));
}

// ------------------------------------------------------------------------------------------------ test_compat_harness.py
#[tokio::test]
async fn test_responses_translated_accepts_codex_reasoning_and_store() {
    let e = env().await;
    let body = json!({"model": "hx/an-model", "store": false, "include": ["reasoning.encrypted_content"], "stream": false,
        "input": [{"role": "user", "content": [{"type": "input_text", "text": "Hallo"}]},
            {"type": "reasoning", "id": "rs_x", "summary": [{"type": "summary_text", "text": "dachte"}], "encrypted_content": "gAAAA-fremd"},
            {"type": "reasoning", "id": "rs_y", "summary": []},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Hi"}]},
            {"role": "user", "content": "weiter"}]});
    let r = e.post("/v1/responses", &body).await;
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    assert!(d["object"] == "response" && d["store"] == false && d["output"].as_array().unwrap().last().unwrap()["content"][0]["text"] == "an-ok");
    let sent = fake::last(&HX_AN).body;
    let sj = sent.to_string();
    assert!(!sj.contains("encrypted") && !sj.contains("dachte"));
    let roles: Vec<&str> = sent["messages"].as_array().unwrap().iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["user", "assistant", "user"]);
    // store: true geht übersetzt nicht → ignoriert (Antwort meldet store: false), Abruf/Fortsetzen mit klarer Meldung
    let r = e.post("/v1/responses", &json!({"model": "hx/an-model", "input": "x", "store": true})).await;
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    assert_eq!(d["store"], false);
    let rid = d["id"].as_str().unwrap().to_string();
    let g = e.get(&format!("/v1/responses/{rid}")).await;
    assert_eq!(g.status(), 404);
    assert!(g.text().await.unwrap().contains("nicht gespeichert"));
    let r = e.post("/v1/responses", &json!({"model": "hx/an-model", "input": "x", "previous_response_id": rid})).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("statefulResponses"));
    // Stream übersetzt mit include → ok
    let mut sb = body.clone();
    sb["stream"] = json!(true);
    let r = e.post("/v1/responses", &sb).await;
    assert_eq!(r.status(), 200);
    let txt = r.text().await.unwrap();
    assert!(txt.contains("response.completed") && txt.contains("an-ok"));
    // nativ: Denkspur-Items ohne encrypted_content würde OpenAI ohne store nicht finden → raus, verschlüsselte bleiben
    RESP.lock().clear();
    let r = e
        .post("/v1/responses", &json!({"model": "openai/gpt-hx", "store": false, "include": ["reasoning.encrypted_content"],
            "input": [{"type": "reasoning", "id": "rs_a", "summary": []}, {"type": "reasoning", "id": "rs_b", "summary": [], "encrypted_content": "enc"},
                      {"role": "user", "content": "x"}]}))
        .await;
    assert_eq!(r.status(), 200);
    let seen = fake::last(&RESP).body;
    let ids: Vec<&str> = seen["input"].as_array().unwrap().iter().filter(|i| i["type"] == "reasoning").map(|i| i["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["rs_b"]);
    assert_eq!(seen["include"], json!(["reasoning.encrypted_content"]));
}

fn ns_tools() -> Value {
    json!([{"type": "namespace", "name": "multi_agent_v1", "description": "Subagenten starten",
        "tools": [{"type": "function", "name": "spawn_agent", "description": "Startet einen Agenten",
                   "parameters": {"type": "object", "properties": {"task": {"type": "string"}}}, "defer_loading": true}]},
        {"type": "mystery_tool_xyz"}])
}

#[tokio::test]
async fn test_codex_namespace_flattened_and_hosted_tools_dropped() {
    let e = env().await;
    let r = e.post("/v1/responses", &json!({"model": "hx/oa-model", "input": "Los", "tools": ns_tools()})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-llmrouter-dropped-tools"], "mystery_tool_xyz");
    let d: Value = r.json().await.unwrap();
    let tools = fake::last(&HX_OA).body["tools"].clone();
    let names: Vec<&str> = tools.as_array().unwrap().iter().map(|t| t["function"]["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["spawn_agent"]);
    assert!(tools[0]["function"]["description"].as_str().unwrap().contains("multi_agent_v1"));
    assert!(!tools.to_string().contains("defer_loading"));
    let fc = d["output"].as_array().unwrap().iter().find(|o| o["type"] == "function_call").unwrap().clone();
    assert!(fc["name"] == "spawn_agent" && fc["namespace"] == "multi_agent_v1" && fc["call_id"] == "call_hx");
    // Stream: Tool-Call kommt mit namespace zurück
    let r = e.post("/v1/responses", &json!({"model": "hx/oa-model", "input": "Los", "tools": ns_tools(), "stream": true})).await;
    assert_eq!(r.headers()["x-llmrouter-dropped-tools"], "mystery_tool_xyz");
    let evs = events(&r.text().await.unwrap());
    let added = evs.iter().find(|x| x["type"] == "response.output_item.added" && x["item"]["type"] == "function_call").unwrap();
    assert!(added["item"]["namespace"] == "multi_agent_v1" && added["item"]["name"] == "spawn_agent");
    let done = evs.iter().find(|x| x["type"] == "response.completed").unwrap()["response"]["output"].clone();
    assert!(done.as_array().unwrap().iter().any(|o| o["namespace"] == "multi_agent_v1"));
    // Runde 2: function_call mit namespace im Verlauf → flacher Name; Kollision mit Top-Level-Funktion → <ns>__<fn>
    let mut tools2 = ns_tools();
    tools2.as_array_mut().unwrap().push(json!({"type": "function", "name": "spawn_agent", "parameters": {"type": "object"}}));
    let r = e
        .post("/v1/responses", &json!({"model": "hx/oa-model", "tools": tools2, "input": [{"role": "user", "content": "Los"},
            {"type": "function_call", "call_id": "c1", "name": "spawn_agent", "namespace": "multi_agent_v1", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c1", "output": "fertig"}]}))
        .await;
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    let sent = fake::last(&HX_OA).body;
    let mut nm: Vec<&str> = sent["tools"].as_array().unwrap().iter().map(|t| t["function"]["name"].as_str().unwrap()).collect();
    nm.sort_unstable();
    assert_eq!(nm, ["multi_agent_v1__spawn_agent", "spawn_agent"]);
    assert_eq!(sent["messages"][1]["tool_calls"][0]["function"]["name"], "multi_agent_v1__spawn_agent");
    let fc = d["output"].as_array().unwrap().iter().find(|o| o["type"] == "function_call").unwrap().clone();
    assert!(fc["name"] == "spawn_agent" && fc["namespace"] == "multi_agent_v1"); // erstes Upstream-Tool war das flachgeklopfte
    // nativ (OpenAI): namespace geht unverändert durch; unbekanntes Hosted-Tool wird gedroppt.
    // (ent-fees: web_search wäre jetzt nativ erlaubt+gezählt – hier bewusst ein unbekannter Typ.)
    RESP.lock().clear();
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-hx", "input": "Los", "tools": ns_tools()})).await;
    assert!(r.status() == 200 && r.headers()["x-llmrouter-dropped-tools"] == "mystery_tool_xyz");
    assert_eq!(fake::last(&RESP).body["tools"], json!([ns_tools()[0]]));
    // erzwungenes Hosted Tool → 400, nichts geht raus
    let n = HX_OA.lock().len();
    let r = e.post("/v1/responses", &json!({"model": "hx/oa-model", "input": "x", "tools": ns_tools(), "tool_choice": {"type": "mystery_tool_xyz"}})).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("mystery_tool_xyz") && HX_OA.lock().len() == n);
    // Chat (Cline hängt image_generation an): still raus + Header; nur Hosted + required → 400
    let r = e
        .post("/v1/chat/completions", &json!({"model": "hx/oa-model", "messages": msgs(),
            "tools": [{"type": "function", "function": {"name": "lesen", "parameters": {"type": "object"}}}, {"type": "image_generation"}]}))
        .await;
    assert!(r.status() == 200 && r.headers()["x-llmrouter-dropped-tools"] == "image_generation");
    let types: Vec<String> = fake::last(&HX_OA).body["tools"].as_array().unwrap().iter().map(|t| t["type"].as_str().unwrap().to_string()).collect();
    assert_eq!(types, ["function"]);
    let r = e.post("/v1/chat/completions", &json!({"model": "hx/oa-model", "messages": msgs(), "tools": [{"type": "image_generation"}], "tool_choice": "required"})).await;
    assert_eq!(r.status(), 400);
    let r = e.post("/v1/chat/completions", &json!({"model": "hx/oa-model", "messages": msgs(), "tools": [{"type": "web_search"}], "tool_choice": "auto"})).await;
    let sent = fake::last(&HX_OA).body;
    assert!(r.status() == 200 && sent.get("tools").is_none() && sent.get("tool_choice").is_none());
}

#[tokio::test]
async fn test_max_tokens_capped_on_every_route_type() {
    let e = env().await;
    e.post("/v1/chat/completions", &json!({"model": "hx/oa-model", "messages": msgs(), "max_tokens": 999_999})).await;
    assert_eq!(fake::last(&HX_OA).body["max_tokens"], 1000);
    let r = e.post("/v1/responses", &json!({"model": "hx/oa-model", "input": "x", "max_output_tokens": 77_777})).await;
    assert!(r.status() == 200 && fake::last(&HX_OA).body["max_tokens"] == 1000); // Responses → Chat
}

#[tokio::test]
async fn test_structured_output_translation() {
    let e = env().await;
    let schema = json!({"type": "object", "properties": {"name": {"type": "string", "minLength": 2}}, "required": ["name"]});
    // Responses text.format → Anthropic Structured Outputs
    let r = e.post("/v1/responses", &json!({"model": "hx/an-model", "input": "x", "text": {"format": {"type": "json_schema", "name": "p", "schema": schema, "strict": true}}})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(fake::last(&HX_AN).body["output_config"]["format"]["type"], "json_schema");
    // unbekanntes Format → 400 statt still Freitext
    let r = e.post("/v1/responses", &json!({"model": "hx/an-model", "input": "x", "text": {"format": {"type": "xml"}}})).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("text.format 'xml' wird nicht unterstützt"));
}

#[tokio::test]
async fn test_reasoning_emitted_once() {
    let e = env().await;
    // Denkspur geht trotzdem in den Responses-Stream (Codex) – einmal
    let txt = e.post("/v1/responses", &json!({"model": "hx/oa-model", "input": "DENK", "stream": true})).await.text().await.unwrap();
    let got: String = events(&txt).iter().filter(|x| x["type"] == "response.reasoning_summary_text.delta").map(|x| x["delta"].as_str().unwrap_or("").to_string()).collect();
    assert_eq!(got, "ich denke");
}

#[tokio::test]
async fn test_unknown_api_paths_json_and_tolerant_paths() {
    let e = env().await;
    let an = |b: reqwest::RequestBuilder| b.header("Authorization", format!("Bearer {}", e.key)).header("anthropic-version", "2023-06-01");
    let r = e.post("/v1/gibtsnicht", &json!({})).await;
    assert!(r.status() == 404 && r.headers()["content-type"].to_str().unwrap().starts_with("application/json"));
    assert!(r.json::<Value>().await.unwrap()["error"]["message"].as_str().unwrap().contains("Unbekannter API-Pfad"));
    let r = e.post("/api/v1/foo/messages", &json!({})).await;
    assert_eq!(r.status(), 404);
    let j: Value = r.json().await.unwrap();
    assert!(j["type"] == "error" && j["error"]["type"] == "not_found_error");
    let r = an(e.app.client.get(e.app.url("/v1/irgendwas"))).send().await.unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(r.json::<Value>().await.unwrap()["type"], "error");
    let r = e.post("/v1/chat/completion", &json!({})).await;
    assert_eq!(r.status(), 404);
    assert!(r.json::<Value>().await.unwrap()["error"]["message"].as_str().unwrap().contains("Meintest du /v1/chat/completions"));
    let r = e.post("/v1/v1/gibtsnicht", &json!({})).await;
    assert_eq!(r.status(), 404);
    assert!(r.json::<Value>().await.unwrap()["error"]["message"].as_str().unwrap().contains("Base-URL ohne /v1 eintragen"));
    let r = e.get("/v1/chat/completions").await; // Pfad bekannt, Methode falsch
    assert_eq!(r.status(), 405);
    let j: Value = r.json().await.unwrap();
    assert!(j["error"]["message"].as_str().unwrap().contains("POST"));
    assert_eq!(j["error"]["type"], "method_not_allowed");
    for path in ["/api/v1//chat/completions", "/api/v1/v1/chat/completions", "/v1/chat/completions/", "/chat/completions"] {
        let r = e.post(path, &json!({"model": "hx/oa-model", "messages": msgs()})).await;
        assert_eq!(r.status(), 200, "{path}");
        let used = r.headers()["x-llmrouter-path"].to_str().unwrap().to_string();
        assert!(["/api/v1/chat/completions", "/v1/chat/completions"].contains(&used.as_str()), "{used}");
        assert_eq!(r.json::<Value>().await.unwrap()["choices"][0]["message"]["content"], "hx-ok", "{path}");
    }
    let b = json!({"model": "hx/an-model", "max_tokens": 20, "messages": msgs()});
    let r = an(e.app.client.post(e.app.url("/v1/v1/messages"))).json(&b).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["content"][0]["text"], "an-ok");
    let r = an(e.app.client.post(e.app.url("/anthropic/v1/v1/messages"))).json(&b).send().await.unwrap();
    assert_eq!(r.status(), 200);
    // UI bleibt unberührt
    let r = e.app.get("/gibts/nicht").await;
    assert_eq!(r.status(), 404);
    assert!(r.headers()["content-type"].to_str().unwrap().contains("text/html"));
}

#[tokio::test]
async fn test_legacy_and_fim_completions() {
    let e = env().await;
    let r = e.post("/v1/completions", &json!({"model": "hx/oa-model", "prompt": "Es war einmal", "max_tokens": 64, "temperature": 0.2, "stop": ["\n\n"]})).await;
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    assert!(d["object"] == "text_completion" && d["choices"][0]["text"] == "hx-ok" && d["choices"][0]["finish_reason"] == "stop");
    assert!(d["usage"]["prompt_tokens"] == 100 && d["usage"]["cost"].as_f64().unwrap() > 0.0);
    let sent = fake::last(&HX_OA).body;
    assert!(sent["messages"][1]["content"] == "Es war einmal" && sent["stop"] == json!(["\n\n"]) && sent["max_tokens"] == 64);
    let u = db::q1("SELECT * FROM usage WHERE gen_id=?", &[&d["id"].as_str().unwrap()]).unwrap();
    assert!(u.str("api_format") == "completions>openai" && u.f64("cost") > 0.0 && u.i64("user_id") == e.uid);
    // suffix → FIM-Aufgabe, Code-Rahmen ``` wird entfernt; echo
    let r = e.post("/api/v1/completions", &json!({"model": "hx/oa-model", "prompt": ["def add(a, b):\n"], "suffix": "\n\nprint(add(1, 2))", "echo": true})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["choices"][0]["text"], "def add(a, b):\n    return a + b");
    let sent = fake::last(&HX_OA).body;
    assert!(sent["messages"][0]["content"].as_str().unwrap().contains("Fill-in-the-Middle"));
    assert!(sent["messages"][1]["content"].as_str().unwrap().contains("<suffix>\n\nprint(add(1, 2))</suffix>"));
    // Stream im text_completion-Format
    let txt = e.post("/v1/completions", &json!({"model": "hx/oa-model", "prompt": "x", "stream": true, "stream_options": {"include_usage": true}})).await.text().await.unwrap();
    let evs = events(&txt);
    assert!(txt.trim_end().ends_with("data: [DONE]") && evs.iter().all(|x| x["object"] == "text_completion"));
    let all: String = evs.iter().flat_map(|x| x["choices"].as_array().cloned().unwrap_or_default()).map(|c| c["text"].as_str().unwrap_or("").to_string()).collect();
    assert_eq!(all, "hx-ok");
    assert_eq!(evs.last().unwrap()["usage"]["prompt_tokens"], 100);
    // mehrere Prompts / n>1 → 400, ohne Key → 401
    assert_eq!(e.post("/v1/completions", &json!({"model": "hx/oa-model", "prompt": ["a", "b"]})).await.status(), 400);
    assert_eq!(e.post("/v1/completions", &json!({"model": "hx/oa-model", "prompt": "a", "n": 3})).await.status(), 400);
    let r = e.app.client.post(e.app.url("/v1/completions")).json(&json!({"model": "hx/oa-model", "prompt": "a"})).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // Mistral-FIM: Antwort im Chat-Format
    let r = e.post("/v1/fim/completions", &json!({"model": "hx/oa-model", "prompt": "def add(a, b):\n", "suffix": "\n", "random_seed": 7})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["choices"][0]["message"]["content"], "    return a + b");
    assert_eq!(fake::last(&HX_OA).body["seed"], 7);
    let u = db::q1("SELECT api_format FROM usage WHERE user_id=? ORDER BY id DESC LIMIT 1", &[&e.uid]).unwrap();
    assert_eq!(u.str("api_format"), "fim>openai");
    let txt = e.post("/v1/fim/completions", &json!({"model": "hx/oa-model", "prompt": "a", "suffix": "b", "stream": true})).await.text().await.unwrap();
    let all: String = events(&txt).iter().flat_map(|x| x["choices"].as_array().cloned().unwrap_or_default()).map(|c| c["delta"]["content"].as_str().unwrap_or("").to_string()).collect();
    assert_eq!(all, "hx-ok");
}

// ------------------------------------------------------------------------------------------------ übrige Routen
#[tokio::test]
async fn test_responses_input_tokens_and_delete_routes() {
    let e = env().await;
    // OpenAI-Modell → durchgereicht
    let r = e.post("/v1/responses/input_tokens", &json!({"model": "openai/gpt-x", "input": "Hallo"})).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["input_tokens"], 4242);
    // Nicht-OpenAI → Schätzung
    let r = e.post("/api/v1/responses/input_tokens", &json!({"model": "hx/an-model", "input": "Hallo Welt", "instructions": "Sei kurz."})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert!(j["object"] == "response.input_tokens" && j["input_tokens"].as_i64().unwrap() > 0);
    // model fehlt → 400, ohne Key → 401
    assert_eq!(e.post("/v1/responses/input_tokens", &json!({"input": "x"})).await.status(), 400);
    let r = e.app.client.post(e.app.url("/v1/responses/input_tokens")).json(&json!({"model": "x"})).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // input_items / DELETE auf fremde ID → 404
    assert_eq!(e.get("/v1/responses/resp_fremd/input_items").await.status(), 404);
    let r = e.app.client.delete(e.app.url("/api/v1/responses/resp_fremd")).header("Authorization", format!("Bearer {}", e.key)).send().await.unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(r.json::<Value>().await.unwrap()["error"]["type"], "invalid_request_error");
    // Fehlerfälle von POST /v1/responses
    assert_eq!(e.post("/v1/responses", &json!({"input": "x"})).await.status(), 400);
    assert_eq!(e.post("/v1/responses", &json!({"model": "openai/gpt-x"})).await.status(), 400);
    let r = e.app.client.post(e.app.url("/v1/responses")).header("Authorization", format!("Bearer {}", e.key)).body("kein json").send().await.unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(e.post("/v1/responses", &json!({"model": "openai/gibtsnicht", "input": "x"})).await.status(), 404);
    // custom-Tool (nur OpenAI) bei Nicht-OpenAI-Modell → 400
    let r = e.post("/v1/responses", &json!({"model": "hx/an-model", "input": "x", "tools": [{"type": "custom", "name": "c"}]})).await;
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("custom-Tools"));
}

// --- fix-rt: H2 Abbruch-Gebuehren in cost / ACCESS M1 input_tokens Geo ---

#[tokio::test]
async fn test_stream_abort_fees_in_cost() {
    let e = env().await;
    fake::clear();
    fake::set_stream_abort_ws(true);
    let r = e.post("/v1/responses", &json!({"model": "openai/gpt-x", "input": "Wetter?", "stream": true,
        "tools": [{"type": "web_search"}]})).await;
    assert_eq!(r.status(), 200);
    let txt = r.text().await.unwrap();
    assert!(txt.contains("web_search_call"), "{txt}");
    let mut row_found: Option<Row> = None;
    for _ in 0..100 {
        let rows = db::q("SELECT * FROM usage WHERE user_id=? AND api_format='responses>responses' ORDER BY id DESC LIMIT 3", &[&e.uid]);
        if let Some(rw) = rows.iter().find(|r| r.f64("fee_cost") > 0.0) {
            row_found = Some(rw.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let u = row_found.expect("Abbruch-Buchung mit Gebuehren");
    assert!(u.f64("fee_cost") > 0.0, "fee_cost={}", u.f64("fee_cost"));
    assert!(u.f64("cost") >= u.f64("fee_cost") - 1e-9,
        "cost {} muss Gebuehren {} enthalten", u.f64("cost"), u.f64("fee_cost"));
    let mu = core::month_usage(e.uid, None);
    assert!(mu.f64("cost") >= u.f64("fee_cost") - 1e-9, "Monatsverbrauch: {}", mu.f64("cost"));
    fake::set_stream_abort_ws(false);
}

#[tokio::test]
async fn test_input_tokens_eu_never_us_route() {
    let e = env().await;
    // EU- + US-Route fuer dasselbe Modell; US zuerst (billig). Key mit EU-Pflicht.
    let eu = db::q1("SELECT id FROM providers WHERE name='openai'", &[]).expect("openai");
    db::ex("UPDATE providers SET region='eu-west-1', geo='eu' WHERE id=?", &[&eu.i64("id")]);
    let us = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,region,geo,enabled,created_at,stream_usage) VALUES('fixrt-us','FIXRT-US','openai','http://127.0.0.1:1/oa/v1',?,'us-east-1','us',1,?,1)",
        &[&security::encrypt("sk-us"), &now()]);
    let mid = db::q1("SELECT id FROM models WHERE slug='openai/gpt-x'", &[]).expect("modell").i64("id");
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,priority,enabled) VALUES(?,?,?,?,?,1,1)",
        &[&mid, &us, &"gpt-x", &0.1f64, &0.1f64]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,priority,enabled) VALUES(?,?,?,?,?,5,1)",
        &[&mid, &eu.i64("id"), &"gpt-x", &5.0f64, &10.0f64]);
    // EU-Pflicht am vorhandenen Key setzen (kein Duplikat-Key mit gleichem Hash).
    db::ex("UPDATE api_keys SET required_geo='eu' WHERE key_hash=?", &[&security::hash_key(&e.key)]);
    core::reset_caches();
    llmrouter::proxy::models::invalidate();
    fake::clear();
    let r = e.post("/v1/responses/input_tokens", &json!({"model": "openai/gpt-x", "input": "Geheim EU Prompt"})).await;
    assert_eq!(r.status(), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["input_tokens"], 4242, "EU-Route muss getroffen werden (Geo-Filter): {j}");
}
