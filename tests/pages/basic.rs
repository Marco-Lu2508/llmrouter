//! Port der Seiten-Tests aus tests/test_app.py / tests/test_docs_clients.py (gleiche Namen). Jeder Test hält `serial()`
//! und baut seinen Zustand selbst auf (Szenario + Nutzer), da alle Tests eine DB teilen.
use llmrouter::db::{self, RowExt};
use serde_json::{Value, json};

use crate::common::{PW, TestApp};
use crate::fix::{self, scenario};

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

fn loc(r: &reqwest::Response) -> String {
    r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

/// Frischer Client (ohne Cookies), eingeloggt als `email`.
async fn client_for(app: &TestApp, email: &str) -> reqwest::Client {
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", email), ("password", PW)]).send().await.expect("login");
    assert_eq!(st(&r), 303, "Login {email}: {}", loc(&r));
    c
}

async fn text(c: &reqwest::Client, app: &TestApp, path: &str) -> String {
    c.get(app.url(path)).send().await.expect("GET").text().await.unwrap_or_default()
}

async fn status(c: &reqwest::Client, app: &TestApp, path: &str) -> u16 {
    c.get(app.url(path)).send().await.expect("GET").status().as_u16()
}

/// Nutzer anlegen (Admin zuerst, falls noch keiner da) – Passwort `geheim1234`, aktiv + freigegeben.
fn mkuser(email: &str, role: &str) -> i64 {
    match db::q1("SELECT id FROM users WHERE email=?", &[&email]) {
        Some(u) => u.i64("id"),
        None => db::ex(
            "INSERT INTO users(email,pw_hash,role,active,exempt,created_at) VALUES(?,?,?,1,1,?)",
            &[&email, &llmrouter::security::hash_password(PW), &role, &fix::now()],
        ),
    }
}

fn setup_users() {
    mkuser("chef@example.org", "admin");
    mkuser("kumpel@example.org", "user");
    db::set_setting("registration_open", "1");
}

async fn world() -> (TestApp, fix::Scenario) {
    let app = TestApp::spawn().await;
    let sc = scenario().await;
    setup_users();
    // Labels wie im Python-Test (Admin legt „Anthropic“/„OpenAI“ an)
    db::ex("UPDATE providers SET label='Anthropic' WHERE name='anthropic'", &[]);
    db::ex("UPDATE providers SET label='OpenAI' WHERE name='openai'", &[]);
    llmrouter::pages::invalidate();
    (app, sc)
}

fn csrf(html: &str) -> String {
    TestApp::csrf_of(html).unwrap_or_default()
}

/// Verbrauchszeilen für ein Modell (damit Statistik/Rankings/Live Daten haben).
fn usage(uid: i64, model: &str, provider: &str, n: i64, app_name: Option<&str>) {
    let mid = db::q1("SELECT id FROM models WHERE slug=?", &[&model]).map(|r| r.i64("id")).unwrap_or(0);
    let rid = db::q1("SELECT r.id FROM routes r JOIN providers p ON p.id=r.provider_id WHERE r.model_id=? AND p.name=?", &[&mid, &provider]).map(|r| r.i64("id")).unwrap_or(0);
    for k in 0..n {
        let ts = fix::now() - 600.0 - k as f64 * 60.0;
        let month = llmrouter::core::month_of(Some(ts));
        db::ex(
            "INSERT INTO usage(ts, month, user_id, model, route_id, provider, prompt_tokens, completion_tokens, cost, status, latency_ms, ttft_ms, tps, stream, app_name, gen_id) \
             VALUES(?,?,?,?,?,?,?,?,?,200,900,300,60.0,1,?,?)",
            &[&ts, &month, &uid, &model, &rid, &provider, &1000i64, &500i64, &0.01, &app_name, &format!("gen-{model}-{k}-{ts}")],
        );
    }
}

#[tokio::test]
async fn test_first_user_becomes_admin() {
    let _g = fix::serial().await;
    let app = TestApp::spawn().await;
    db::ex("DELETE FROM users", &[]);
    llmrouter::pages::invalidate();
    let c = app.new_client(false);
    let r = c.get(app.url("/")).send().await.unwrap();
    assert_eq!(loc(&r), "/signup");
    assert!(text(&c, &app, "/signup").await.contains("Admin-Account"));
    let r = c.post(app.url("/signup")).form(&[("email", "Chef@Example.org"), ("password", PW), ("password2", PW)]).send().await.unwrap();
    assert!(st(&r) == 303 && loc(&r).starts_with("/admin"), "{} {}", st(&r), loc(&r));
    let u = db::q1("SELECT * FROM users WHERE email='chef@example.org'", &[]).expect("Nutzer");
    assert!(u.str("role") == "admin" && !u.str("pw_hash").contains("geheim"));
    assert_eq!(status(&c, &app, "/admin").await, 200);
}

#[tokio::test]
async fn test_second_user_is_normal() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    db::ex("DELETE FROM users WHERE email='kumpel2@example.org'", &[]);
    let c = app.new_client(false);
    let r = c.post(app.url("/signup")).form(&[("email", "kumpel2@example.org"), ("password", PW), ("password2", PW)]).send().await.unwrap();
    assert!(loc(&r).starts_with("/settings/keys"), "{}", loc(&r));
    assert_eq!(db::q1("SELECT role FROM users WHERE email='kumpel2@example.org'", &[]).unwrap().str("role"), "user");
    assert_eq!(status(&c, &app, "/admin").await, 403);
    let r = c.post(app.url("/signup")).form(&[("email", "KUMPEL2@example.org"), ("password", "xxxxxxxxx"), ("password2", "xxxxxxxxx")]).send().await.unwrap();
    assert!(loc(&r).contains("err="));
}

#[tokio::test]
async fn test_login_logout() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", "kumpel@example.org"), ("password", "falsch123")]).send().await.unwrap();
    assert!(loc(&r).contains("err="));
    let r = c.post(app.url("/login")).form(&[("email", "kumpel@example.org"), ("password", PW)]).send().await.unwrap();
    assert!(st(&r) == 303 && r.headers().get_all("set-cookie").iter().any(|v| v.to_str().unwrap_or("").starts_with("lr_s=")));
    let t = csrf(&text(&c, &app, "/settings/account").await);
    let r = c.post(app.url("/logout")).form(&[("csrf", t.as_str())]).send().await.unwrap();
    assert!(st(&r) == 303 && loc(&r) == "/");
    assert_eq!(st(&c.get(app.url("/settings/keys")).send().await.unwrap()), 303);
}

#[tokio::test]
async fn test_catalog_public() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = app.new_client(false);
    let t = text(&c, &app, "/models").await;
    assert!(t.contains("Claude Sonnet 4.5") && t.contains("Anthropic") && t.contains("OpenAI"));
    let q = text(&c, &app, "/models?q=gpt").await;
    assert!(q.contains("GPT-X") && !q.contains("Claude"));
    assert!(!text(&c, &app, "/models?provider=Anthropic").await.contains("GPT-X"));
    for srt in ["popular", "newest", "price_low", "price_high", "context", "throughput", "latency", "name"] {
        assert_eq!(status(&c, &app, &format!("/models?sort={srt}")).await, 200);
    }
    let mp = c.get(app.url("/anthropic/claude-sonnet-4.5")).send().await.unwrap();
    assert_eq!(st(&mp), 200);
    let mp = mp.text().await.unwrap();
    assert!(mp.contains("id=\"providers\"") && mp.contains("Anthropic-API") && mp.contains("OpenAI-kompatibel"));
    for sec in ["pricing", "performance", "uptime", "apps", "activity", "api", "faq"] {
        assert!(mp.contains(&format!("id=\"{sec}\"")), "{sec}");
    }
    assert_eq!(status(&c, &app, "/anthropic/claude-sonnet-4.5?pct=p90").await, 200);
    let old = c.get(app.url("/models/anthropic/claude-sonnet-4.5/providers")).send().await.unwrap();
    assert!(st(&old) == 301 && loc(&old) == "/anthropic/claude-sonnet-4.5");
    assert_eq!(status(&c, &app, "/gibts/nicht").await, 404);
    assert!([303, 404].contains(&status(&c, &app, "/admin/xyz").await));
    let t = text(&c, &app, "/models?input=image").await;
    assert!(!t.contains("GPT-X") && t.contains("Claude Sonnet 4.5"));
    assert!(text(&c, &app, "/models?view=table").await.contains("GPT-X"));
    assert!(!text(&c, &app, "/models?ctx=1000000&author=openai").await.contains("Claude Sonnet 4.5"));
    for page in ["/", "/rankings", "/rankings?by=author&range=month", "/compare", "/compare?m=openai/gpt-x&m=anthropic/claude-sonnet-4.5", "/docs"] {
        assert_eq!(status(&c, &app, page).await, 200, "{page}");
    }
    let fe: Value = c.get(app.url("/api/frontend/models")).send().await.unwrap().json().await.unwrap();
    assert!(fe["data"].as_array().unwrap().iter().any(|x| x["slug"] == "openai/gpt-x"));
}

#[tokio::test]
async fn test_models_kind_filter() {
    let _g = fix::serial().await;
    let (app, sc) = world().await;
    let mid = db::ex("INSERT OR IGNORE INTO models(slug,name,author,enabled,created_at,output_modalities) VALUES('x/emb-test','Emb Test','x',1,?,'embeddings')", &[&fix::now()]);
    let mid = if mid == 0 { db::q1("SELECT id FROM models WHERE slug='x/emb-test'", &[]).unwrap().i64("id") } else { mid };
    db::ex("DELETE FROM routes WHERE model_id=?", &[&mid]);
    db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,'emb-test',0.01,0,1)", &[&mid, &sc.oa]);
    llmrouter::pages::invalidate();
    let c = app.new_client(false);
    assert!(!text(&c, &app, "/models").await.contains("x/emb-test")); // Standard: nur Chat
    assert!(text(&c, &app, "/models?kind=embed").await.contains("x/emb-test"));
    assert!(text(&c, &app, "/models?kind=all").await.contains("x/emb-test"));
    assert!(!text(&c, &app, "/models?kind=embed").await.contains("anthropic/claude-sonnet-4.5"));
    let d: Value = c.get(app.url("/api/frontend/models")).send().await.unwrap().json().await.unwrap();
    assert!(d["data"].as_array().unwrap().iter().any(|m| m["slug"] == "x/emb-test" && m["kind"] == "embed"));
}

#[tokio::test]
async fn test_bad_query_params_no_500() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = app.new_client(false);
    for p in ["/models?ctx=abc&tps=x&pmax=y", "/models?ctx=1e9"] {
        assert_eq!(status(&c, &app, p).await, 200, "{p}");
    }
}

#[tokio::test]
async fn test_stats_and_live() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let uid = mkuser("kumpel@example.org", "user");
    usage(uid, "anthropic/claude-sonnet-4.5", "anthropic", 5, None);
    llmrouter::core::reset_caches();
    let c = app.new_client(false);
    let d: Value = c.get(app.url("/api/live/model/anthropic/claude-sonnet-4.5")).send().await.unwrap().json().await.unwrap();
    assert!(d["providers"].as_array().unwrap().iter().any(|p| !p["tps"].is_null()));
    assert_eq!(d["perf"]["labels"].as_array().unwrap().len(), 28);
    let all: Value = c.get(app.url("/api/live")).send().await.unwrap().json().await.unwrap();
    assert!(all["recent"].as_array().unwrap().iter().all(|g| g.get("user").is_none()));
    assert_eq!(st(&c.get(app.url("/api/live/model/nope/nix")).send().await.unwrap()), 404);
}

#[tokio::test]
async fn test_app_attribution_and_rankings() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let uid = mkuser("kumpel@example.org", "user");
    usage(uid, "openai/gpt-x", "openai", 4, Some("Meine App"));
    usage(uid, "anthropic/claude-sonnet-4.5", "anthropic", 3, None);
    llmrouter::core::reset_caches();
    // App-Namen (frei wählbarer X-Title) nur für angemeldete Nutzer, anonym nur die Modelle
    let anon = app.new_client(false);
    let rk = text(&anon, &app, "/rankings").await;
    assert!(rk.contains("GPT-X") && !rk.contains("Meine App"));
    let c = app.new_client(false);
    let r = c.post(app.url("/login")).form(&[("email", "kumpel@example.org"), ("password", PW)]).send().await.unwrap();
    assert_eq!(r.status(), 303);
    let rk = text(&c, &app, "/rankings").await;
    assert!(rk.contains("Meine App") && rk.contains("GPT-X"));
    assert!(text(&c, &app, "/openai/gpt-x").await.contains("Meine App"));
    let lv: Value = c.get(app.url("/api/live/model/anthropic/claude-sonnet-4.5?days=1")).send().await.unwrap().json().await.unwrap();
    assert_eq!(lv["perf"]["labels"].as_array().unwrap().len(), 28);
}

#[tokio::test]
async fn test_open_redirects_blocked() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    for bad in ["//evil.tld", "/\\evil.tld", "https://evil.tld", "/x\n"] {
        assert_eq!(llmrouter::ui::safe_next(Some(bad)), "/", "{bad:?}");
    }
    assert_eq!(llmrouter::ui::safe_next(Some("/settings/keys?x=1")), "/settings/keys?x=1");
    let c = app.new_client(false);
    let r = c.get(app.url("/models//evil.tld")).send().await.unwrap();
    assert!(!loc(&r).starts_with("//"));
}

#[tokio::test]
async fn test_xss_inputs_are_neutralised() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    assert!(!llmrouter::ui::email_ok("<svg/onload=alert(1)>@x.de") && llmrouter::ui::email_ok("a.b+c@x-y.de"));
    let c = app.new_client(false);
    let r = c.post(app.url("/signup")).form(&[("email", "<b>x</b>@example.org"), ("password", PW), ("password2", PW)]).send().await.unwrap();
    assert!(loc(&r).contains("err="));
}

#[tokio::test]
async fn test_logout_everywhere() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = client_for(&app, "kumpel@example.org").await;
    let cookie = c.get(app.url("/settings/keys")).send().await.unwrap();
    assert_eq!(st(&cookie), 200);
    let t = csrf(&text(&c, &app, "/settings/account").await);
    // gleiche Sitzung in einem zweiten Client (altes Cookie)
    let c2 = client_for(&app, "kumpel@example.org").await;
    c.post(app.url("/logout")).form(&[("csrf", t.as_str()), ("all", "1")]).send().await.unwrap();
    let r = c2.get(app.url("/settings/keys")).send().await.unwrap();
    assert!([302, 303].contains(&st(&r)), "alte Sitzung muss ungültig sein");
}

#[tokio::test]
async fn test_password_change_kills_sessions() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    mkuser("pwchange@example.org", "user");
    let c = client_for(&app, "pwchange@example.org").await;
    let old = client_for(&app, "pwchange@example.org").await;
    let t = csrf(&text(&c, &app, "/settings/account").await);
    let r = c.post(app.url("/settings/password")).form(&[("csrf", t.as_str()), ("old", PW), ("new", "neuesPW999"), ("new2", "neuesPW999")]).send().await.unwrap();
    assert!(loc(&r).contains("msg="), "{}", loc(&r));
    assert_eq!(st(&old.get(app.url("/settings/keys")).send().await.unwrap()), 303); // alte Session ungültig
    assert_eq!(status(&c, &app, "/settings/keys").await, 200); // aktuelle Session bleibt
    db::ex("UPDATE users SET pw_hash=? WHERE email='pwchange@example.org'", &[&llmrouter::security::hash_password(PW)]);
}

#[tokio::test]
async fn test_user_pages_and_limits() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let uid = mkuser("kumpel@example.org", "user");
    usage(uid, "anthropic/claude-sonnet-4.5", "anthropic", 2, None);
    let c = client_for(&app, "kumpel@example.org").await;
    let a = text(&c, &app, "/settings/activity").await;
    assert!(a.contains("anthropic/claude-sonnet-4.5") && a.contains("pill ok\">aktiv"));
    for p in ["/settings/keys", "/settings/credits", "/settings/activity", "/settings/activity?days=7", "/settings/account", "/chat", "/", "/models"] {
        assert_eq!(status(&c, &app, p).await, 200, "{p}");
    }
    assert_eq!(loc(&c.get(app.url("/keys")).send().await.unwrap()), "/settings/keys");
    // Favoriten
    let t = csrf(&text(&c, &app, "/settings/keys").await);
    let fav = |c: &reqwest::Client| {
        let (c, t, url) = (c.clone(), t.clone(), app.url("/api/favorite"));
        async move { c.post(url).header("x-csrf-token", t).json(&json!({"slug": "openai/gpt-x"})).send().await.unwrap().json::<Value>().await.unwrap() }
    };
    assert_eq!(fav(&c).await["on"], true);
    let p = text(&c, &app, "/models?pinned=1").await;
    assert!(p.contains("GPT-X") && !p.contains("Claude Sonnet 4.5"));
    assert_eq!(fav(&c).await["on"], false);
    // Playground über Session
    let chat = |c: &reqwest::Client, tok: Option<&str>| {
        let mut rb = c.post(app.url("/api/chat")).json(&json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}]}));
        if let Some(t) = tok {
            rb = rb.header("x-csrf-token", t);
        }
        rb.send()
    };
    let r = chat(&c, Some(&t)).await.unwrap();
    assert_eq!(st(&r), 200);
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["choices"][0]["message"]["content"], "ok-oa");
    assert_eq!(st(&chat(&c, None).await.unwrap()), 403); // ohne CSRF
    let pk = db::q1("SELECT id FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid]).expect("Playground-Key").i64("id");
    assert!(db::q1("SELECT count(*) n FROM usage WHERE key_id=? AND status=200", &[&pk]).unwrap().i64("n") >= 1);
}

/// R8-6: Web-Playground (/api/chat) laeuft ueber dieselbe zentrale Key-Pruefung –
/// erschoepftes Abteilungsbudget → 402, kein Upstream-Call.
#[tokio::test]
async fn test_chat_playground_dept_budget_gate() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let uid = mkuser("kumpel@example.org", "user");
    let c = client_for(&app, "kumpel@example.org").await;
    let t = csrf(&text(&c, &app, "/settings/keys").await);
    let did = db::ex("INSERT INTO departments(name,slug,monthly_cost_limit,created_at) VALUES('SecAbt','sec-abt-chat',0.01,?)", &[&fix::now()]);
    db::ex("UPDATE users SET department_id=? WHERE id=?", &[&did, &uid]);
    db::ex(
        "INSERT INTO usage(ts,month,user_id,department_id,model,provider,prompt_tokens,completion_tokens,cost,status) VALUES(?,?,?,?, 'openai/gpt-x','x',100,10,5.0,200)",
        &[&fix::now(), &llmrouter::core::month_of(None), &uid, &did],
    );
    llmrouter::ext::org::budget::invalidate();
    let n0 = fix::SEEN.lock().len();
    let r = c.post(app.url("/api/chat")).header("x-csrf-token", &t)
        .json(&json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": "hi"}]})).send().await.unwrap();
    assert_eq!(st(&r), 402, "Abteilungsbudget");
    assert_eq!(fix::SEEN.lock().len(), n0, "kein Upstream-Call");
    db::ex("UPDATE users SET department_id=NULL WHERE id=?", &[&uid]);
    db::ex("DELETE FROM usage WHERE department_id=?", &[&did]);
    db::ex("DELETE FROM departments WHERE id=?", &[&did]);
    llmrouter::ext::org::budget::invalidate();
}

/// Layout-Vertrag des Web-Chats: Strukturelemente nutzen eigene Klassen statt generischer Komponenten
/// (refine.css `.bar` ist ein 8-px-Fortschrittsbalken mit overflow:hidden, `.empty` ein Leerzustand mit Padding),
/// und die eingeklappte Seitenleiste legt die Chatfläche über die volle Breite (eine Spalte statt `0 1fr`).
#[tokio::test]
async fn test_chat_layout_contract() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    mkuser("layout@example.org", "user");
    let c = client_for(&app, "layout@example.org").await;
    let html = text(&c, &app, "/chat").await;
    assert!(html.contains("class=\"cbar\""), "Composer-Leiste mit eigener Klasse");
    assert!(!html.contains("class=\"bar\""), "generische .bar (Fortschrittsbalken) darf nicht im Chat landen");
    let app_css = text(&c, &app, "/static/app.css").await;
    let refine = text(&c, &app, "/static/refine.css").await;
    let js = text(&c, &app, "/static/chat.js").await;
    assert!(js.contains("'chatcols cempty'") && !js.contains("'chatcols empty'"), "Leerzustand mit eigener Klasse");
    let rule = app_css.split(".chatwrap.collapsed{").nth(1).and_then(|s| s.split('}').next()).expect("collapsed-Regel");
    let cols = rule.split("grid-template-columns:").nth(1).map(|s| s.split(';').next().unwrap_or("").trim()).expect("Spalten");
    assert!(!cols.contains(' '), "eingeklappt genau eine Spalte, sonst rutscht der Chat in die 0-px-Spalte: {cols}");
    // Die generischen Regeln existieren weiter – genau deshalb darf der Chat diese Namen nicht für Struktur nutzen
    assert!(refine.contains("\n.bar{") && app_css.contains("\n.empty{"), "Annahme zu den generischen Komponenten");
    for generic in ["bar", "empty"] {
        for pat in [format!("class=\"{generic}\""), format!("class=\"{generic} "), format!(" {generic}\"")] {
            assert!(!html.contains(&pat), "Chat-Markup nutzt generische Klasse .{generic}: {pat}");
        }
    }
}

/// Layout-Verträge außerhalb des Chats: Doku-Tabellen brechen lange Befehle um (sonst wird die ganze Seite breiter
/// als das Fenster), und die Sticky-Leiste der Modellseite ist versteckt nicht fokussierbar und passt mobil in die Breite.
#[tokio::test]
async fn test_docs_and_model_sticky_layout_contract() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    mkuser("layout2@example.org", "user");
    let c = client_for(&app, "layout2@example.org").await;
    let refine = text(&c, &app, "/static/refine.css").await;
    let app_css = text(&c, &app, "/static/app.css").await;
    let kv = refine.split(".prose .hx-kv code{").nth(1).and_then(|s| s.split('}').next()).expect(".prose .hx-kv code-Regel");
    assert!(!kv.contains("nowrap"), "Code in Doku-Tabellen muss umbrechen dürfen: {kv}");
    assert!(kv.contains("overflow-wrap:anywhere"), "lange Tokens ohne Leerzeichen umbrechen: {kv}");
    let mob = app_css.split("@media(max-width:640px){.sticky-sub").nth(1).and_then(|s| s.split("}}").next()).expect("mobile Sticky-Regel");
    assert!(mob.contains(".sticky-sub .btn:not(.pri){display:none}"), "mobil nur der Hauptknopf: {mob}");
    let html = text(&c, &app, "/anthropic/claude-sonnet-4.5").await;
    let bar = html.split("<div class=\"sticky-sub\"").nth(1).and_then(|s| s.split("</div></div>").next()).expect("Sticky-Leiste");
    assert!(bar.contains("aria-hidden=\"true\""), "Leiste ist eine versteckte Kopie der Kopfzeilen-Knöpfe");
    let links = bar.matches("<a ").count();
    assert!(links >= 3 && bar.matches("tabindex=\"-1\"").count() == links, "versteckte Links nicht per Tab erreichbar: {bar}");
}

/// Web-Chat: Picker nur mit Chat-Modellen (keine Embedding-/Bildmodelle), Bild-Flag je Modell, Modellnamen sicher
/// im Script-JSON; /api/chat ohne Sitzung → 401-JSON statt Login-Redirect; /api/chat/generation liefert Kosten nur
/// für eigene Antworten (fremde → 404, ungültige ID → 400, ohne Sitzung → 401).
#[tokio::test]
async fn test_chat_page_models_and_generation() {
    let _g = fix::serial().await;
    let (app, sc) = world().await;
    let uid = mkuser("kumpel@example.org", "user");
    let other = mkuser("chef@example.org", "admin");
    let pix = fix::model("acme/pixel-gen", "Pixel Gen", "acme");
    db::ex("UPDATE models SET output_modalities='image' WHERE id=?", &[&pix]);
    let evil = fix::model("acme/evil-name", "Evil </script><img src=x onerror=alert(1)>", "acme");
    let rp = fix::route(pix, sc.oa, "pixel-gen", 1.0, 1.0);
    let re = fix::route(evil, sc.oa, "evil-name", 1.0, 1.0);
    llmrouter::pages::invalidate();
    let c = client_for(&app, "kumpel@example.org").await;
    let html = text(&c, &app, "/chat").await;
    assert!(!html.contains("</script><img"), "Modellname muss im Script-JSON escaped sein");
    let raw = html.split("id=\"chat-data\">").nth(1).and_then(|s| s.split("</script>").next()).expect("chat-data");
    let cd: Value = serde_json::from_str(raw).expect("chat-data ist JSON");
    let models = cd["models"].as_array().expect("models");
    let slugs: Vec<&str> = models.iter().filter_map(|m| m["slug"].as_str()).collect();
    assert!(slugs.contains(&"openai/gpt-x") && slugs.contains(&"anthropic/claude-sonnet-4.5"), "{slugs:?}");
    assert!(!slugs.contains(&"openai/text-embedding-3-small") && !slugs.contains(&"acme/pixel-gen"), "nur Chat-Modelle: {slugs:?}");
    let by = |s: &str| models.iter().find(|m| m["slug"] == s).cloned().unwrap_or(Value::Null);
    assert_eq!(by("anthropic/claude-sonnet-4.5")["img"], true, "Bild-Eingabe laut Modalitäten");
    assert_eq!(by("openai/gpt-x")["img"], false);
    assert_eq!(by("acme/evil-name")["name"], "Evil </script><img src=x onerror=alert(1)>");
    assert_eq!(cd["uid"], uid);
    // /api/chat ohne Sitzung: JSON-Fehler statt Redirect auf /login
    let anon = app.new_client(false);
    let r = anon.post(app.url("/api/chat")).json(&json!({"model": "openai/gpt-x", "messages": []})).send().await.unwrap();
    assert_eq!(st(&r), 401);
    let j: Value = r.json().await.unwrap_or_default();
    assert!(j["error"]["message"].as_str().unwrap_or("").contains("angemeldet"), "{j}");
    // Bildnachricht über /api/chat: Bild-Teil kommt beim bildfähigen Upstream an, Abrechnung auf dem Playground-Key
    let t = csrf(&text(&c, &app, "/settings/keys").await);
    let n0 = fix::SEEN.lock().len();
    let png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
    let r = c.post(app.url("/api/chat")).header("x-csrf-token", &t)
        .json(&json!({"model": "anthropic/claude-sonnet-4.5", "messages": [{"role": "user", "content": [
            {"type": "text", "text": "Was ist das?"}, {"type": "image_url", "image_url": {"url": png}}]}]}))
        .send().await.unwrap();
    assert_eq!(st(&r), 200, "{}", r.text().await.unwrap_or_default());
    {
        let seen = fix::SEEN.lock();
        assert!(seen.len() > n0, "Upstream-Call erwartet");
        let body = seen.last().map(|s| s.body.to_string()).unwrap_or_default();
        assert!(body.contains("iVBORw0KGgo") && body.contains("Was ist das?"), "Bild + Text upstream: {body:.300}");
    }
    let pk = db::q1("SELECT id FROM api_keys WHERE user_id=? AND name='Playground'", &[&uid]).expect("Playground-Key").i64("id");
    assert!(db::q1("SELECT count(*) n FROM usage WHERE key_id=? AND model='anthropic/claude-sonnet-4.5'", &[&pk]).unwrap().i64("n") >= 1);
    // Generation: eigene Zeile → Kosten + Anbieter-Label; fremde/ungültige/anonyme → Fehler
    let ins = |u: i64, gid: &str, cost: f64| {
        db::ex(
            "INSERT INTO usage(ts,month,user_id,model,provider,prompt_tokens,completion_tokens,cost,status,gen_id,ttft_ms,tps) VALUES(?,?,?,'openai/gpt-x','openai',12,34,?,200,?,250,80.0)",
            &[&fix::now(), &llmrouter::core::month_of(None), &u, &cost, &gid],
        )
    };
    let own = ins(uid, "gen-chat-own-1", 0.0123);
    let foreign = ins(other, "gen-chat-foreign-1", 9.0);
    let r = c.get(app.url("/api/chat/generation?id=gen-chat-own-1")).send().await.unwrap();
    assert_eq!(st(&r), 200);
    let g: Value = r.json().await.unwrap();
    assert_eq!(g["cost"], 0.0123);
    assert_eq!(g["provider"], "OpenAI");
    assert_eq!((g["prompt_tokens"].as_i64(), g["completion_tokens"].as_i64()), (Some(12), Some(34)));
    assert_eq!(st(&c.get(app.url("/api/chat/generation?id=gen-chat-foreign-1")).send().await.unwrap()), 404, "fremde Generation");
    assert_eq!(st(&c.get(app.url("/api/chat/generation?id=bad%20id%3B")).send().await.unwrap()), 400);
    assert_eq!(st(&c.get(app.url("/api/chat/generation")).send().await.unwrap()), 400);
    assert_eq!(st(&anon.get(app.url("/api/chat/generation?id=gen-chat-own-1")).send().await.unwrap()), 401);
    db::ex("DELETE FROM usage WHERE id IN (?,?)", &[&own, &foreign]);
    db::ex("DELETE FROM routes WHERE id IN (?,?)", &[&rp, &re]);
    db::ex("DELETE FROM models WHERE id IN (?,?)", &[&pix, &evil]);
    llmrouter::pages::invalidate();
}

#[tokio::test]
async fn test_home_board_and_account_panel() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = client_for(&app, "chef@example.org").await;
    let h = text(&c, &app, "/").await;
    assert!(h.contains("class=\"board-t\"") && h.contains("id=\"board-live\"") && h.contains("id=\"verbinden\""));
    assert!(!h.contains("built-in method") && !h.contains("&lt;built-in"));
    let anon = text(&app.new_client(false), &app, "/").await;
    assert!(anon.contains("href=\"/signup\""));
    assert!(!anon.split("class=\"board\"").next().unwrap_or("").contains("Rechnung"));
}

#[tokio::test]
async fn test_home_shows_only_own_providers() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = client_for(&app, "chef@example.org").await;
    let h = text(&c, &app, "/").await;
    assert!(!h.to_lowercase().replace("llmrouter", "").contains("openrouter"));
    assert!(!h.contains("LibreChat") && !h.contains("Agentisches Coding"));
}

#[tokio::test]
async fn test_price_notes_on_cards() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let oid = db::q1("SELECT id FROM providers WHERE name='openai'", &[]).unwrap().i64("id");
    let tp = json!({"tz": "Asia/Shanghai", "factor": 2.0, "label": "Peak", "windows": [{"days": [0, 1, 2, 3, 4, 5, 6], "from": "00:00", "to": "23:59"}]}).to_string();
    db::ex("UPDATE providers SET time_pricing=? WHERE id=?", &[&tp, &oid]);
    db::ex("UPDATE routes SET long_threshold=200000, price_in_long=9, price_out_long=9, price_change_at=?, price_in_next=9", &[&(fix::now() + 86400.0 * 10.0)]);
    llmrouter::pages::invalidate();
    let c = app.new_client(false);
    let h = text(&c, &app, "/models").await;
    let mp = text(&c, &app, "/openai/gpt-x").await;
    db::ex("UPDATE providers SET time_pricing=NULL WHERE id=?", &[&oid]);
    db::ex("UPDATE routes SET long_threshold=NULL, price_in_long=NULL, price_out_long=NULL, price_change_at=NULL, price_in_next=NULL", &[]);
    llmrouter::pages::invalidate();
    assert!(h.contains("ab 200K teurer") && (h.contains("Peak-Zeiten") || h.contains("jetzt Peak")) && h.contains("Preis ändert sich"), "{}", h.len());
    assert!(mp.contains("ab 200K teurer") && mp.contains("neuer Preis ab"));
}

#[tokio::test]
async fn test_models_filters_sorts_efficiency() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let now = fix::now();
    db::ex("DELETE FROM providers WHERE name='effp'", &[]);
    let pv = db::ex("INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES('effp','EffP','openai','https://e','x',1,?)", &[&now]);
    let specs = [("x/eff-smart", 60.0, 2.0, 5.0, 20.0), ("x/eff-cheap", 30.0, 0.1, 0.1, 0.4), ("x/eff-bad", 25.0, 1.0, 3.0, 9.0), ("x/eff-mid", 45.0, 0.5, 0.5, 2.0)];
    for (slug, aa, task, pin, pout) in specs {
        db::ex("DELETE FROM models WHERE slug=?", &[&slug]);
        let sp = if slug.contains("smart") { "tools,structured_outputs" } else { "tools" };
        let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at,aa_intel,aa_cost_task,supported_params) VALUES(?,?,'x',1,?,?,?,?)", &[&slug, &slug.split('/').nth(1).unwrap_or(""), &now, &aa, &task, &sp]);
        db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)", &[&mid, &pv, &slug, &pin, &pout]);
    }
    llmrouter::pages::invalidate();
    let c = app.new_client(false);
    let cat = llmrouter::pages::cache::catalog_for(None);
    let rows: Vec<_> = cat.rows.iter().filter(|r| r.str("slug").starts_with("x/eff-")).cloned().collect();
    assert!(rows.iter().all(|r| !r["eff"].is_null() && r.f64("value") != 0.0));
    let front = llmrouter::pages::models::pareto_front(&rows);
    assert_eq!(front.into_iter().collect::<Vec<_>>(), vec!["x/eff-cheap", "x/eff-mid", "x/eff-smart"]); // eff-bad: dümmer und teurer als eff-mid
    let h = text(&c, &app, "/models?q=eff-&pareto=1&view=table").await;
    assert!(h.contains("eff-cheap") && h.contains("eff-smart") && !h.contains("eff-bad") && h.contains("effizient"));
    let h = text(&c, &app, "/models?q=eff-&aa=40&sort=intel").await;
    assert!(h.find("eff-smart").unwrap() < h.find("eff-mid").unwrap() && !h.contains("eff-cheap"));
    let h = text(&c, &app, "/models?q=eff-&emax=1&sort=eff_low").await;
    assert!(!h.contains("eff-smart") && h.find("eff-cheap").unwrap() < h.find("eff-mid").unwrap());
    let h = text(&c, &app, "/models?q=eff-&param=structured_outputs").await;
    assert!(h.contains("eff-smart") && !h.contains("eff-mid"));
    let h = text(&c, &app, "/models?q=eff-&tcmax=0.5&omax=5").await;
    assert!(h.contains("eff-cheap") && h.contains("eff-mid") && !h.contains("eff-smart") && !h.contains("eff-bad"));
    for (srt, _) in llmrouter::pages::models::SORTS {
        for v in ["list", "table"] {
            assert_eq!(status(&c, &app, &format!("/models?sort={srt}&view={v}&kind=all&tier=fast&latmax=2&outmin=32000&age=30")).await, 200);
        }
    }
    let h = text(&c, &app, "/models?view=table&author=x&author=openai&q=eff-").await;
    assert!(h.contains("author=x&amp;author=openai"));
    db::ex("DELETE FROM providers WHERE name='effp'", &[]);
    llmrouter::pages::invalidate();
}

#[tokio::test]
async fn test_live_user_view() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let anon = app.new_client(false);
    assert_eq!(status(&anon, &app, "/api/live/me").await, 401);
    let c = client_for(&app, "kumpel@example.org").await;
    let r = c.get(app.url("/api/live/me")).send().await.unwrap();
    assert!(st(&r) == 200 && r.headers()["cache-control"] == "no-store");
    let rev0 = r.json::<Value>().await.unwrap()["rev"].clone();
    let rev1 = c.get(app.url("/api/live/me")).send().await.unwrap().json::<Value>().await.unwrap()["rev"].clone();
    assert_eq!(rev0, rev1); // stabil ohne Änderung
    let uid = mkuser("kumpel@example.org", "user");
    usage(uid, "anthropic/claude-sonnet-4.5", "anthropic", 1, None);
    let rev2 = c.get(app.url("/api/live/me")).send().await.unwrap().json::<Value>().await.unwrap()["rev"].clone();
    assert_ne!(rev0, rev2); // neuer Request → neu laden
    for (path, sid) in [("/settings/credits", "sw-credits"), ("/settings/activity", "sw-activity"), ("/settings/keys", "sw-keys"), ("/settings/batches", "sw-batches")] {
        let h = text(&c, &app, path).await;
        assert!(h.contains(&format!("id=\"{sid}\" data-swap")) && h.contains("data-live-me") && h.contains("id=\"live-me\""), "{path}");
    }
    let h = text(&c, &app, "/settings/activity").await;
    assert!(h.find("name=\"model\"").unwrap() < h.find("id=\"sw-activity\"").unwrap());
}

#[tokio::test]
async fn test_docs_clients_page() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = app.new_client(false);
    let r = c.get(app.url("/docs/clients")).send().await.unwrap();
    assert_eq!(st(&r), 200);
    let t = r.text().await.unwrap();
    let hs = llmrouter::harnesses::harnesses();
    assert!(hs.len() >= 40);
    let ids: Vec<&str> = hs.iter().filter_map(|h| h.get("id").and_then(Value::as_str)).collect();
    assert_eq!(ids.len(), ids.iter().collect::<std::collections::HashSet<_>>().len());
    for h in hs {
        let id = h["id"].as_str().unwrap_or("");
        assert!(t.contains(&format!("id=\"h-{id}\"")), "{id}");
    }
    for bad in ["{BASE}", "{API}", "{KEY}", "{SITE}", "{{BASE}}", "***"] {
        assert!(!t.contains(bad), "{bad}");
    }
    assert!(text(&c, &app, "/docs").await.contains("/docs/clients"));
}

#[tokio::test]
async fn test_security_headers_and_csp() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let c = client_for(&app, "chef@example.org").await;
    let tag = regex::Regex::new(r"<script\b[^>]*>").expect("regex");
    let on = regex::Regex::new(r"\son(click|change|input|submit|load|error|keydown)=").expect("regex");
    for p in ["/", "/models", "/rankings", "/chat", "/compare", "/docs", "/settings/keys", "/settings/activity", "/settings/account", "/settings/credits", "/anthropic/claude-sonnet-4.5"] {
        let h = text(&c, &app, p).await;
        for m in tag.find_iter(&h) {
            assert!(m.as_str().contains(" src=") || m.as_str().contains("type=\"application/json\""), "{p}: {}", m.as_str());
        }
        assert!(!on.is_match(&h), "{p}");
    }
}

/// Zusammengeführtes Modell: alte Modellseite (Slug lebt als Alias weiter) leitet dauerhaft auf die neue um.
#[tokio::test]
async fn test_merged_model_page_redirects() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let a = db::ex("INSERT INTO models(slug, name, author, enabled, created_at, output_modalities) VALUES('acme/bild-3.0-pro','Bild','acme',1,0,'image')", &[]);
    let b = db::ex("INSERT INTO models(slug, name, author, enabled, created_at, output_modalities) VALUES('acme/bild-3-pro','Bild','acme',1,0,'image')", &[]);
    llmrouter::core::models::merge_models(a, b).expect("merge");
    let c = app.new_client(false);
    let r = c.get(app.url("/acme/bild-3.0-pro")).send().await.unwrap();
    assert_eq!((st(&r), loc(&r)), (301, "/acme/bild-3-pro".to_string()));
    let r = c.get(app.url("/acme/BILD-3.0-pro/api")).send().await.unwrap();
    assert_eq!((st(&r), loc(&r)), (301, "/acme/bild-3-pro/api".to_string()));
    assert_eq!(status(&c, &app, "/acme/gibts-nicht").await, 404);
    db::ex("DELETE FROM models WHERE id=?", &[&b]);
}

/// R4-4: /api/live ohne Login nur Aggregate; eingeloggte Fremde ohne IDs/private Provider; eigene voll.
#[tokio::test]
async fn test_live_privacy_no_foreign_metadata() {
    let _g = fix::serial().await;
    let (app, _sc) = world().await;
    let owner = mkuser("privat@example.org", "user");
    let other = mkuser("fremd@example.org", "user");
    // Privater Provider des Eigentümers
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at,owner_user_id) VALUES('privat-prov','Privat','openai','http://127.0.0.1:9/v1','x',1,?,?)",
        &[&fix::now(), &owner],
    );
    let _ = pid;
    let gen_priv = "gen-privat-123";
    let gen_pub = "gen-oeffentlich-456";
    let mk = |gid: &str, prov: &str, user: &str, uid: i64| {
        let mut r = llmrouter::db::Row::new();
        for (k, v) in [("model", json!("anthropic/claude-sonnet-4.5")), ("provider", json!(prov)), ("user", json!(user)), ("uid", json!(uid)), ("stream", json!(true))] {
            r.insert(k.into(), v);
        }
        llmrouter::core::live::live_start(gid, r);
        llmrouter::core::live::live_tick(gid, 400);
    };
    mk(gen_priv, "privat-prov", "privat@example.org", owner);
    mk(gen_pub, "anthropic", "fremd@example.org", other);

    let anon = app.new_client(false);
    let d: Value = anon.get(app.url("/api/live")).send().await.unwrap().json().await.unwrap();
    let text = d.to_string();
    assert!(!text.contains("privat-prov"), "anonym: privater Providername {text}");
    assert!(!text.contains(gen_priv), "anonym: Gen-ID privat");
    assert!(!text.contains(gen_pub), "anonym: Gen-ID öffentlich");
    assert!(d["active"].as_array().unwrap().is_empty(), "anonym: keine Einzel-Generierungen: {d}");
    assert!(d["summary"]["n"].as_i64().unwrap_or(0) >= 1, "anonym: Aggregat vorhanden: {d}");

    // Eingeloggt als Fremder: fremde private Gen unsichtbar, öffentliche fremde ohne ID, eigene (hier: keine) --
    let fremd = client_for(&app, "fremd@example.org").await;
    let d: Value = fremd.get(app.url("/api/live")).send().await.unwrap().json().await.unwrap();
    let text = d.to_string();
    assert!(!text.contains("privat-prov"), "fremd: privater Providername {text}");
    assert!(!text.contains(gen_priv), "fremd: fremde Gen-ID");
    // eigene öffentliche Gen ist sichtbar (mit ID), fremde öffentliche ohne ID wäre hier dieselbe Person:
    // owner-Client sieht seine private Gen voll, ohne ID bei fremder öffentlicher
    let eig = client_for(&app, "privat@example.org").await;
    let d: Value = eig.get(app.url("/api/live")).send().await.unwrap().json().await.unwrap();
    let text = d.to_string();
    assert!(text.contains(gen_priv), "eigene private Gen sichtbar: {text}");
    assert!(!text.contains(gen_pub), "gilt auch umgekehrt ohne fremde ID: {text}");
    assert!(!text.contains("fremd@example.org"), "keine fremde E-Mail: {text}");

    // Aufräumen der Live-Einträge
    llmrouter::core::live::live_end(gen_priv, llmrouter::db::Row::new());
    llmrouter::core::live::live_end(gen_pub, llmrouter::db::Row::new());
}
