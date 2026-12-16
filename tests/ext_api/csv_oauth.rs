//! Port von test_activity_csv, test_admin_logs_csv, test_oauth_login_redirect_and_validation, test_oauth_s256_flow,
//! test_oauth_plain_localhost_and_expiry, test_check_helpers. Der /login-POST-Teil (pages) ist bis W6 zurückgestellt.
use crate::common::TestApp;
use crate::keys::rq;
use crate::{A, ADM, B, LOCK, login, logout, mkkey, mkuser, world};
use llmrouter::core;
use llmrouter::db::{self, RowExt};
use llmrouter::ext::api_extra::csv::CSV_COLS;
use llmrouter::ext::api_extra::CODE_TTL as CODE_TTL_PUB;
use llmrouter::ext::api_extra::oauth::{check_callback, check_challenge, code_id, s256};
use llmrouter::security::hash_key;
use reqwest::Method;
use serde_json::{Value, json};

fn st(r: &reqwest::Response) -> u16 {
    r.status().as_u16()
}

fn quote(s: &str) -> String {
    llmrouter::ui::quote(s).replace('/', "%2F")
}

/// usage-Zeile mit Zusatzspalten.
fn usage(uid: i64, ts: f64, cost: f64, status: i64, ct: i64, extra: &[(&str, Value)]) {
    let mut cols: Vec<(&str, Value)> = vec![
        ("ts", ts.into()),
        ("month", core::month_of(Some(ts)).into()),
        ("user_id", uid.into()),
        ("model", "apxtest/chat-1".into()),
        ("provider", "apx-pub".into()),
        ("status", status.into()),
        ("prompt_tokens", 100.into()),
        ("completion_tokens", ct.into()),
        ("cost", cost.into()),
    ];
    for (k, v) in extra {
        cols.retain(|(c, _)| c != k);
        cols.push((k, v.clone()));
    }
    crate::ins("usage", &cols);
}

/// CSV (mit BOM) → Zeilen (kleiner RFC-4180-Parser; Anführungszeichen, Komma, CRLF).
async fn read_csv(r: reqwest::Response) -> Vec<Vec<String>> {
    let b = r.bytes().await.expect("Body");
    assert!(b.starts_with("\u{feff}".as_bytes()));
    let text = String::from_utf8_lossy(&b[3..]).into_owned();
    let (mut rows, mut row, mut cur, mut q) = (vec![], vec![], String::new(), false);
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match (c, q) {
            ('"', true) if it.peek() == Some(&'"') => {
                cur.push('"');
                it.next();
            }
            ('"', _) => q = !q,
            (',', false) => row.push(std::mem::take(&mut cur)),
            ('\r', false) => {}
            ('\n', false) => {
                row.push(std::mem::take(&mut cur));
                rows.push(std::mem::take(&mut row));
            }
            (c, _) => cur.push(c),
        }
    }
    if !cur.is_empty() || !row.is_empty() {
        row.push(cur);
        rows.push(row);
    }
    rows
}

fn last_col(rows: &[Vec<String>]) -> Vec<String> {
    rows[1..].iter().map(|x| x.last().cloned().unwrap_or_default()).collect()
}

#[tokio::test]
async fn test_activity_csv() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let w = world();
    let uid = mkuser("apx-csv@example.org", "user");
    login(&mut app, "apx-csv@example.org");
    let (kid, _) = mkkey(uid, "t", false);
    db::ex("DELETE FROM usage WHERE user_id=?", &[&uid]); // Tests teilen den Nutzer (Reihenfolge egal)
    let now = db::now();
    usage(uid, now - 60.0, 0.0000123, 200, 10, &[
        ("key_id", kid.into()),
        ("app_name", "=HYPERLINK(\"http://x\")".into()),
        ("gen_id", "gen-1".into()),
        ("tps", 41.257.into()),
        ("ttft_ms", 300.into()),
        ("latency_ms", 900.into()),
        ("cached_tokens", 40.into()),
        ("cache_write_tokens", 5.into()),
        ("reasoning_tokens", 3.into()),
        ("route_why", "price".into()),
        ("route_note", "günstigster Anbieter".into()),
    ]);
    usage(uid, now - 30.0, 0.5, 200, 10, &[("model", "apxtest/other".into()), ("gen_id", "gen-2".into())]);
    usage(uid, now - 40.0 * 86400.0, 1.0, 200, 10, &[("gen_id", "gen-old".into())]);
    let r = app.get("/settings/activity.csv").await;
    assert_eq!(st(&r), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/csv"));
    let cd = r.headers()["content-disposition"].to_str().unwrap().to_string();
    assert!(regex::Regex::new(r#"filename="llmrouter-aktivitaet-\d{4}-\d{2}-\d{2}\.csv""#).unwrap().is_match(&cd));
    let rows = read_csv(r).await;
    let want = ["zeit", "modell", "provider", "app", "status", "prompt_tokens", "cached_tokens", "cache_write_tokens", "completion_tokens",
        "reasoning_tokens", "kosten_usd", "tps", "ttft_ms", "latenz_ms", "route_why", "route_note", "gen_id"];
    assert_eq!(rows[0], want);
    assert_eq!(CSV_COLS, &want[..]);
    assert_eq!(last_col(&rows), ["gen-2", "gen-1"]); // neueste zuerst, 40 Tage alt fehlt (30 Tage)
    let g1: std::collections::HashMap<&str, &str> = rows[0].iter().map(String::as_str).zip(rows[2].iter().map(String::as_str)).collect();
    assert!(regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+0[12]:00$").unwrap().is_match(g1["zeit"]));
    assert!(g1["app"].starts_with("'=")); // keine Formel-Injection
    assert!(g1["kosten_usd"] == "0.0000123" && g1["tps"] == "41.26" && g1["cached_tokens"] == "40");
    assert!(g1["ttft_ms"] == "300" && g1["latenz_ms"] == "900" && g1["route_note"] == "günstigster Anbieter");
    assert_eq!(last_col(&read_csv(app.get("/settings/activity.csv?days=90").await).await), ["gen-old", "gen-2", "gen-1"]);
    assert_eq!(last_col(&read_csv(app.get("/settings/activity.csv?model=apxtest/other").await).await), ["gen-2"]);
    assert_eq!(last_col(&read_csv(app.get(&format!("/settings/activity.csv?key={kid}&days=90")).await).await), ["gen-1"]);
    login(&mut app, A);
    assert!(!app.get_text("/settings/activity.csv?days=90").await.contains("gen-1"));
    logout(&mut app);
    let r = app.get("/settings/activity.csv").await;
    assert!(st(&r) == 303 && r.headers()["location"].to_str().unwrap().starts_with("/login"));
    let _ = w;
}

#[tokio::test]
async fn test_admin_logs_csv() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let _ = world();
    let uid = mkuser("apx-csv@example.org", "user");
    {
        db::ex("DELETE FROM usage WHERE user_id=?", &[&uid]);
        let now = db::now();
        usage(uid, now - 60.0, 0.1, 200, 10, &[("gen_id", "gen-1".into())]);
        usage(uid, now - 30.0, 0.5, 200, 10, &[("model", "apxtest/other".into()), ("gen_id", "gen-2".into())]);
        usage(uid, now - 40.0 * 86400.0, 1.0, 200, 10, &[("gen_id", "gen-old".into())]);
    }
    login(&mut app, B);
    assert_eq!(st(&app.get("/admin/logs.csv").await), 403);
    login(&mut app, ADM);
    let r = app.get(&format!("/admin/logs.csv?user={uid}")).await;
    assert_eq!(st(&r), 200);
    assert!(r.headers()["content-disposition"].to_str().unwrap().contains("llmrouter-logs-"));
    let rows = read_csv(r).await;
    assert!(rows[0][..2] == ["zeit", "nutzer"] && rows[0][2..] == CSV_COLS[1..]);
    assert!(rows.len() > 1 && rows[1..].iter().all(|x| x[1] == "apx-csv@example.org"));
    let gens: std::collections::HashSet<String> = last_col(&rows).into_iter().collect();
    assert!(["gen-1", "gen-2", "gen-old"].iter().all(|g| gens.contains(*g)));
    let only = read_csv(app.get(&format!("/admin/logs.csv?user={uid}&model=apxtest/other")).await).await;
    assert_eq!(last_col(&only), ["gen-2"]);
    usage(uid, db::now(), 0.0, 502, 0, &[("gen_id", "gen-err".into()), ("provider", "apx-pub2".into())]);
    // Fehlversuch, nach dem ein anderer Anbieter dieselbe Anfrage (gen-1) beantwortet hat → kein Fehler
    usage(uid, db::now() - 61.0, 0.0, 429, 0, &[("gen_id", "gen-1".into()), ("provider", "apx-free".into())]);
    let errs = read_csv(app.get(&format!("/admin/logs.csv?user={uid}&errors=1")).await).await;
    assert_eq!(last_col(&errs), ["gen-err"]);
    let html = app.get_text(&format!("/admin/logs?user={uid}")).await;
    assert!(html.contains("429 → umgeleitet") && html.contains("weiter über"), "Fallback-Versuch markiert");
    let html = app.get_text(&format!("/admin/logs?user={uid}&errors=1")).await;
    assert!(!html.contains("429 → umgeleitet") && html.contains(">502<"), "nur echte Ausfälle");
    let prov = read_csv(app.get(&format!("/admin/logs.csv?user={uid}&provider=apx-pub2")).await).await;
    assert_eq!(last_col(&prov), ["gen-err"]);
}

/// Verifier + S256-Challenge wie im Python-Test.
fn pkce() -> (String, String) {
    use base64::Engine;
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let v = format!("{}-._~abc", e.encode([b'x'; 40]));
    let ch = e.encode(<sha2::Sha256 as sha2::Digest>::digest(v.as_bytes()));
    (v, ch)
}

fn code_of(loc: &str) -> String {
    let u = url::Url::parse(loc).expect("Location-URL");
    u.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.into_owned()).expect("code")
}

/// GET /auth + POST /auth → (Location, Seiten-HTML)
async fn approve(app: &TestApp, cb: &str, ch: &str, method: &str, limit: &str) -> (String, String) {
    let mut q = format!("/auth?callback_url={}", quote(cb));
    if !ch.is_empty() {
        q.push_str(&format!("&code_challenge={ch}&code_challenge_method={method}"));
    }
    let page = app.get(&q).await;
    assert_eq!(st(&page), 200);
    let html = page.text().await.unwrap_or_default();
    let t = TestApp::csrf_of(&html).unwrap_or_default();
    let r = app.post_form("/auth", &[("csrf", &t), ("callback_url", cb), ("code_challenge", ch), ("code_challenge_method", method), ("limit", limit)]).await;
    assert_eq!(st(&r), 303, "POST /auth");
    (r.headers()["location"].to_str().unwrap().to_string(), html)
}

#[tokio::test]
async fn test_oauth_login_redirect_and_validation() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let w = world();
    logout(&mut app);
    let (_, ch) = pkce();
    let url = format!("/auth?callback_url={}&code_challenge={ch}&code_challenge_method=S256", quote("https://app.example.com/cb"));
    let r = app.get(&url).await;
    assert_eq!(st(&r), 303);
    assert_eq!(r.headers()["location"].to_str().unwrap(), format!("/login?next={}", quote(&url)));
    // POST /login mit next=<auth-URL> führt zurück auf die Zustimmungsseite (pages)
    let r = app.post_form("/login", &[("email", A), ("password", crate::common::PW), ("next", url.as_str())]).await;
    assert_eq!(r.headers()["location"].to_str().unwrap(), url);
    login(&mut app, A);
    for (bad, frag) in [("http://evil.example.com/cb", "localhost"), ("ftp://x.example.com/", "https"), ("https://user:pw@app.example.com/", "Zugangsdaten"),
        ("https://app.example.com/#x", "Fragment"), ("", "fehlt"), ("javascript:alert(1)", "https")] {
        let r = app.get(&format!("/auth?callback_url={}", quote(bad))).await;
        assert_eq!(st(&r), 400, "{bad}");
        assert!(r.text().await.unwrap_or_default().contains(frag), "{bad}");
    }
    let r = app.get(&format!("/auth?callback_url={}&code_challenge=kurz&code_challenge_method=S256", quote("https://a.example.com"))).await;
    assert_eq!(st(&r), 400);
    assert!(r.text().await.unwrap_or_default().contains("43 Zeichen"));
    let r = app.get(&format!("/auth?callback_url={}&code_challenge={ch}&code_challenge_method=MD5", quote("https://a.example.com"))).await;
    assert_eq!(st(&r), 400);
    assert!(r.text().await.unwrap_or_default().contains("muss S256 sein"));
    // Zustimmungsseite: Host groß, Hinweis, CSP erlaubt den Redirect zur App
    let page = app.get(&url).await;
    assert_eq!(st(&page), 200);
    let csp = page.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.contains("form-action 'self' https://app.example.com"));
    let html = page.text().await.unwrap_or_default();
    assert!(html.contains("class=\"oax-host\">app.example.com<"));
    assert!(html.contains("bekommt einen eigenen API-Key für deinen Account"));
    crate::no_inline(&html);
    // ohne CSRF kein Key
    let cnt = || db::q1("SELECT COUNT(*) n FROM api_keys WHERE user_id=?", &[&w.ua]).unwrap().i64("n");
    let n = cnt();
    assert_eq!(st(&app.post_form("/auth", &[("callback_url", "https://app.example.com/cb")]).await), 403);
    let t = TestApp::csrf_of(&html).unwrap_or_default();
    assert_eq!(st(&app.post_form("/auth", &[("csrf", &t), ("callback_url", "http://evil.example.com/")]).await), 400);
    assert_eq!(cnt(), n);
}

fn msg(j: &Value) -> String {
    j["error"]["message"].as_str().unwrap_or("").to_string()
}

async fn exch(app: &TestApp, body: Value) -> reqwest::Response {
    rq(app, Method::POST, "/api/v1/auth/keys", None, Some(body)).await
}

#[tokio::test]
async fn test_oauth_s256_flow() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let w = world();
    login(&mut app, A);
    let (v, ch) = pkce();
    let (loc, _) = approve(&app, "https://app.example.com/cb", &ch, "S256", "3,5").await;
    assert!(loc.starts_with("https://app.example.com/cb?code="));
    let code = code_of(&loc);
    let row = db::q1("SELECT * FROM oauth_codes WHERE code=?", &[&code_id(&code)]).expect("Code-Zeile");
    assert!(row.str("method") == "S256" && row.str("challenge") == ch && row.opt_str("key_enc").is_some() && row.opt_f64("used_at").is_none());
    let k = db::q1("SELECT * FROM api_keys WHERE id=?", &[&row.i64("key_id")]).expect("Key");
    assert!(k.str("name") == "App: app.example.com" && k.f64("limit_cost") == 3.5 && k.i64("user_id") == w.ua && k.i64("is_mgmt") == 0);
    assert!(!row.str("key_enc").contains("sk-lr-") && db::q1("SELECT 1 FROM oauth_codes WHERE code=?", &[&code]).is_none());
    // Fehlerfälle
    let e = exch(&app, json!({"code": code, "code_verifier": format!("{v}x"), "code_challenge_method": "S256"})).await;
    assert_eq!(st(&e), 400);
    assert!(msg(&e.json().await.unwrap()).contains("code_verifier"));
    assert_eq!(st(&exch(&app, json!({"code": code})).await), 400); // Verifier fehlt
    assert_eq!(st(&exch(&app, json!({"code": code, "code_verifier": v, "code_challenge_method": "plain"})).await), 400);
    assert_eq!(st(&exch(&app, json!({"code": "gibtsnicht", "code_verifier": v})).await), 400);
    assert_eq!(st(&exch(&app, json!({})).await), 400);
    // richtig
    logout(&mut app);
    let r = exch(&app, json!({"code": code, "code_verifier": v, "code_challenge_method": "S256"})).await;
    assert_eq!(st(&r), 200);
    let j: Value = r.json().await.unwrap();
    assert!(j["user_id"] == w.ua.to_string().as_str() && hash_key(j["key"].as_str().unwrap()) == k.str("key_hash"));
    assert_eq!(st(&crate::get_k(&app, "/api/v1/key", j["key"].as_str()).await), 200);
    let row = db::q1("SELECT * FROM oauth_codes WHERE code=?", &[&code_id(&code)]).expect("Zeile");
    assert!(row.opt_str("key_enc").is_none() && row.opt_f64("used_at").is_some());
    // einmalig
    let r = exch(&app, json!({"code": code, "code_verifier": v, "code_challenge_method": "S256"})).await;
    assert_eq!(st(&r), 400);
    assert!(msg(&r.json().await.unwrap()).contains("schon eingelöst"));
}

#[tokio::test]
async fn test_oauth_plain_localhost_and_expiry() {
    let _g = LOCK.lock().await;
    let mut app = TestApp::spawn().await;
    let _ = world();
    login(&mut app, A);
    // PKCE ist Pflicht (S256): plain und fehlende Challenge werden abgelehnt (R1-5)
    let v_plain = "a".repeat(50);
    let r = app.get(&format!("/auth?callback_url={}&code_challenge={}&code_challenge_method=plain", quote("http://localhost:3000/cb?x=1"), v_plain)).await;
    assert_eq!(st(&r), 400);
    assert!(r.text().await.unwrap_or_default().contains("plain"));
    let r = app.get(&format!("/auth?callback_url={}", quote("http://127.0.0.1:8765/"))).await;
    assert_eq!(st(&r), 400);
    assert!(r.text().await.unwrap_or_default().contains("PKCE"));
    // localhost mit S256 geht weiter; ohne Limit-Angabe gilt das Standard-Limit 10 $
    let (v, ch) = pkce();
    let (loc, page) = approve(&app, "http://localhost:3000/cb?x=1", &ch, "S256", "").await;
    assert!(page.contains("lokale App"));
    assert!(!page.contains("Unbekannte App"));
    assert!(loc.starts_with("http://localhost:3000/cb?x=1&code="));
    let code = code_of(&loc);
    let krow = db::q1("SELECT limit_cost FROM api_keys WHERE name='App: localhost' ORDER BY id DESC LIMIT 1", &[]).expect("Key");
    assert_eq!(krow.f64("limit_cost"), 10.0);
    assert_eq!(st(&exch(&app, json!({"code": code, "code_verifier": "b".repeat(50)})).await), 400);
    let r = exch(&app, json!({"code": code, "code_verifier": v, "code_challenge_method": "plain"})).await;
    assert_eq!(st(&r), 400);
    let r = exch(&app, json!({"code": code, "code_verifier": v, "code_challenge_method": "S256"})).await;
    assert_eq!(st(&r), 200);
    assert!(r.json::<Value>().await.unwrap()["key"].as_str().unwrap().starts_with("sk-lr-v1-"));
    // fremder Host: Zustimmungsseite zeigt die Warnung (R1-5)
    let (_, chf) = pkce();
    let page = app.get_text(&format!("/auth?callback_url={}&code_challenge={}&code_challenge_method=S256", quote("https://fremd.example.com/cb"), chf)).await;
    assert!(page.contains("Unbekannte App") && page.contains("fremd.example.com"));
    // abgelaufen: Code > 10 min alt → 400, und der nie ausgelieferte Key wird wieder gelöscht
    let (v2, ch2) = pkce();
    let (loc, _) = approve(&app, "https://late.example.com/cb", &ch2, "S256", "").await;
    let code = code_of(&loc);
    let row = db::q1("SELECT * FROM oauth_codes WHERE code=?", &[&code_id(&code)]).expect("Zeile");
    db::ex("UPDATE oauth_codes SET created_at=created_at-? WHERE code=?", &[&(CODE_TTL_PUB + 5.0), &row.str("code")]);
    let r = exch(&app, json!({"code": code, "code_verifier": v2, "code_challenge_method": "S256"})).await;
    assert_eq!(st(&r), 400);
    assert!(msg(&r.json().await.unwrap()).contains("abgelaufen"));
    assert!(db::q1("SELECT 1 FROM api_keys WHERE id=?", &[&row.i64("key_id")]).is_none());
    assert!(db::q1("SELECT key_enc FROM oauth_codes WHERE code=?", &[&row.str("code")]).unwrap().opt_str("key_enc").is_none());
    // Key vor dem Tausch gelöscht → kein Key
    let (v3, ch3) = pkce();
    let (loc, _) = approve(&app, "https://gone.example.com/cb", &ch3, "S256", "").await;
    db::ex("DELETE FROM api_keys WHERE name='App: gone.example.com'", &[]);
    let r = exch(&app, json!({"code": code_of(&loc), "code_verifier": v3})).await;
    assert_eq!(st(&r), 400);
    assert!(msg(&r.json().await.unwrap()).contains("gelöscht"));
}

#[test]
fn test_check_helpers() {
    assert_eq!(s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"); // RFC 7636 B
    assert!(check_callback("https://exa mple.com/").is_err());
    assert!(check_callback("http://localhost.evil.com/").is_err());
    assert_eq!(check_callback("https://app.example.com:8443/x?y=1").unwrap().2, "https://app.example.com:8443");
    assert!(check_challenge("", "").is_err());
    assert!(check_challenge("", "S256").is_err());
    assert!(check_challenge("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "plain").is_err());
}
