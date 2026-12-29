//! Live-Pentest (PT-A/PT-B): Befunde als Regressionstests.
mod common;

use std::io::{Read, Write};

use common::{PW, TestApp};
use llmrouter::db::{self, RowExt};
use llmrouter::security;
use serde_json::Value;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

fn mkuser(email: &str, role: &str) -> i64 {
    db::ex("DELETE FROM users WHERE email=?", &[&email]);
    db::ex(
        "INSERT INTO users(email, pw_hash, name, role, active, exempt, created_at) VALUES(?,?,?,?,1,1,?)",
        &[&email, &security::hash_password(PW), &"PT", &role, &db::now()],
    )
}

fn loc(r: &reqwest::Response) -> String {
    r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

/// PT-A B1: Die kontoweite Drossel (60 Fehlversuche) muss überhaupt erreichbar sein.
#[test]
fn account_throttle_reachable() {
    let b = "login:mail:pt-throttle@example.org";
    for _ in 0..61 {
        llmrouter::ui::hit(b);
    }
    assert!(llmrouter::ui::throttled(b, 60, 900.0), "Bucket wird unter dem Limit gekappt");
}

/// PT-A B2: Logout widerruft die Session serverseitig – ein kopiertes Cookie gilt danach nicht mehr.
#[tokio::test]
async fn logout_revokes_copied_cookie() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    mkuser("pt-logout@example.org", "user");
    let r = app.post_form("/login", &[("email", "pt-logout@example.org"), ("password", PW)]).await;
    assert_eq!(r.status(), 303);
    let cookie = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("lr_s="))
        .and_then(|v| v.split(';').next())
        .expect("Session-Cookie")
        .to_string();
    let raw = app.new_client(false);
    let ok = raw.get(app.url("/settings/keys")).header("cookie", &cookie).send().await.expect("GET");
    assert_eq!(ok.status(), 200, "kopiertes Cookie vor dem Logout gültig");
    let html = app.get_text("/settings/account").await;
    let tok = TestApp::csrf_of(&html).expect("csrf");
    let r = app.post_form("/logout", &[("csrf", &tok)]).await;
    assert_eq!(r.status(), 303);
    let after = raw.get(app.url("/settings/keys")).header("cookie", &cookie).send().await.expect("GET");
    assert_eq!(after.status(), 303, "kopiertes Cookie nach dem Logout abgelehnt");
    assert!(loc(&after).starts_with("/login"), "{}", loc(&after));
}

/// PT-A B4: Größenlimit gilt auch für chunked Bodies ohne Content-Length.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunked_body_limit() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let hostport = app.base_url.trim_start_matches("http://").trim_end_matches('/').to_string();
    let mut s = std::net::TcpStream::connect(&hostport).expect("connect");
    s.set_read_timeout(Some(std::time::Duration::from_secs(20))).ok();
    let mut w = s.try_clone().expect("clone");
    let head = format!(
        "POST /login HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    // Schreiben in eigenem Thread: der Server darf schon antworten, während wir noch senden
    let writer = std::thread::spawn(move || {
        let _ = w.write_all(head.as_bytes());
        let chunk = vec![b'a'; 64 * 1024];
        for _ in 0..24 {
            // 1,5 MB > FORM_MAX
            if w.write_all(format!("{:x}\r\n", chunk.len()).as_bytes()).is_err() || w.write_all(&chunk).is_err() || w.write_all(b"\r\n").is_err() {
                return;
            }
        }
        let _ = w.write_all(b"0\r\n\r\n");
    });
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while let Ok(n) = s.read(&mut tmp) {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|x| x == b"\r\n\r\n") {
            break; // Statuszeile + Header reichen
        }
    }
    let _ = writer.join();
    let resp = String::from_utf8_lossy(&buf);
    let status = resp.split_whitespace().nth(1).unwrap_or("");
    assert_eq!(status, "413", "chunked 1,5 MB muss abgelehnt werden: {}", resp.lines().next().unwrap_or(""));
}

/// PT-A B5/B6: Slash-Redirect ohne Host-Header; Security-Header auch auf frühen 403.
#[tokio::test]
async fn relative_slash_redirect_and_headers_on_early_errors() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let r = app.client.get(app.url("/pt-nichtda")).header("host", "evil.example").send().await.expect("GET");
    if r.status() == 307 {
        assert_eq!(loc(&r), "/pt-nichtda/", "Location relativ");
    }
    let r = app.client.post(app.url("/login")).header("origin", "https://evil.example").form(&[("email", "x"), ("password", "y")]).send().await.expect("POST");
    assert_eq!(r.status(), 403);
    for h in ["x-content-type-options", "x-frame-options", "referrer-policy"] {
        assert!(r.headers().contains_key(h), "{h} fehlt auf früher 403");
    }
}

/// PT-A B3: neue Passwörter mit Mindestlänge 10 und ohne offensichtliche Werte.
#[test]
fn password_policy() {
    use llmrouter::ui::session::password_problem;
    assert!(password_problem("kurz12345", "a@b.de").is_some(), "9 Zeichen");
    assert!(password_problem("1234567890", "a@b.de").is_some(), "häufig");
    assert!(password_problem("aaaaaaaaaaaa", "a@b.de").is_some(), "ein Zeichen");
    assert!(password_problem("max.muster", "max.muster@firma.de").is_some(), "= E-Mail-Name");
    assert!(password_problem("Pferd-Batterie-Heft", "a@b.de").is_none());
    assert!(password_problem(&"x".repeat(300), "a@b.de").is_some(), "zu lang");
}

/// PT-B B-02: /v1/models zeigt nur die Modelle, die der Key nutzen darf.
#[tokio::test]
async fn models_list_respects_key_allowed_models() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let now = db::now();
    let pid = db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,enabled,created_at) VALUES(?,?,?,?,?,1,?)",
        &[&"pt-prov", &"PT", &"openai", &"http://127.0.0.1:9/v1", &"", &now],
    );
    for slug in ["pt/eins", "pt/zwei"] {
        let mid = db::ex("INSERT INTO models(slug,name,author,enabled,created_at) VALUES(?,?,?,1,?)", &[&slug, &slug, &"pt", &now]);
        db::ex("INSERT INTO routes(model_id,provider_id,upstream_model,price_in,price_out,enabled) VALUES(?,?,?,?,?,1)", &[&mid, &pid, &slug, &1.0, &2.0]);
    }
    llmrouter::pages::invalidate();
    let uid = mkuser("pt-models@example.org", "user");
    let raw = security::new_api_key();
    db::ex(
        "INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at, allowed_models) VALUES(?,?,?,?,1,?,?)",
        &[&uid, &"pt", &&raw[raw.len() - 4..], &security::hash_key(&raw), &now, &"[\"pt/eins\"]"],
    );
    let j: Value = app.client.get(app.url("/v1/models")).header("authorization", format!("Bearer {raw}")).send().await.expect("GET").json().await.expect("json");
    let ids: Vec<&str> = j["data"].as_array().expect("data").iter().filter_map(|m| m["id"].as_str()).collect();
    assert!(ids.contains(&"pt/eins"), "{ids:?}");
    assert!(!ids.contains(&"pt/zwei"), "nicht freigegebenes Modell gelistet: {ids:?}");
    // Ein gesperrter Key ist überall tot, auch für die eigene Statusabfrage – der Grund steht in der Antwort
    db::ex("UPDATE api_keys SET org_disabled=1 WHERE key_hash=?", &[&security::hash_key(&raw)]);
    let r = app.client.get(app.url("/v1/key")).header("authorization", format!("Bearer {raw}")).send().await.expect("GET");
    assert_eq!(r.status().as_u16(), 403);
    let k: Value = r.json().await.expect("json");
    assert_eq!(k["error"]["type"], "key_disabled", "{k}");
}

/// PT-B B-03 + Login-Pflicht: App-Namen nur für Angemeldete; „Nur für angemeldete Nutzer“ sperrt Seiten, nicht die API.
#[tokio::test]
async fn anonymous_views_and_login_wall() {
    let _g = serial().await;
    let app = TestApp::spawn().await;
    let uid = mkuser("pt-wall@example.org", "user");
    db::ex(
        "INSERT INTO usage(ts, month, user_id, model, provider, prompt_tokens, completion_tokens, cost, status, app_name) VALUES(?,?,?,?,?,?,?,?,?,?)",
        &[&db::now(), &llmrouter::core::month_of(None), &uid, &"pt/eins", &"pt-prov", &10, &5, &0.001, &200, &"PT-Geheim-App"],
    );
    if db::q1("SELECT 1 x FROM users WHERE role='admin'", &[]).is_none() {
        mkuser("pt-admin@example.org", "admin");
    }
    llmrouter::pages::invalidate();
    llmrouter::web::pagecache::clear();
    let anon = app.new_client(false);
    let html = anon.get(app.url("/rankings")).send().await.expect("GET").text().await.unwrap_or_default();
    assert!(!html.contains("PT-Geheim-App"), "App-Name anonym sichtbar");

    db::set_setting("login_required", "1");
    llmrouter::web::pagecache::clear();
    let r = anon.get(app.url("/models")).send().await.expect("GET");
    assert_eq!(r.status(), 303);
    assert!(loc(&r).starts_with("/login?next="), "{}", loc(&r));
    assert_eq!(anon.get(app.url("/api/live")).send().await.expect("GET").status(), 401);
    assert_eq!(anon.get(app.url("/login")).send().await.expect("GET").status(), 200);
    assert_ne!(anon.get(app.url("/metrics")).send().await.expect("GET").status(), 303, "/metrics darf nicht auf /login umleiten");
    assert_eq!(anon.get(app.url("/v1/models")).send().await.expect("GET").status(), 401, "bei login_required=1 sind auch Katalog-Endpunkte geschützt");
    let me = app.new_client(false);
    let r = me.post(app.url("/login")).form(&[("email", "pt-wall@example.org"), ("password", PW)]).send().await.expect("login");
    assert_eq!(r.status(), 303);
    let html = me.get(app.url("/rankings")).send().await.expect("GET").text().await.unwrap_or_default();
    assert!(html.contains("PT-Geheim-App"), "angemeldet sichtbar");
    db::set_setting("login_required", "0");
    llmrouter::web::pagecache::clear();
    let _ = db::q1("SELECT 1 x", &[]).map(|r| r.i64("x"));
}

/// Hosted Shell (Container bei OpenAI) kostet eine Container-Gebühr pro Session, die nicht in `usage` steht.
/// Seit ent-fees zählt der Router sie aus der Antwort (core::fees) – deshalb nur nativ bei OpenAI direkt erlaubt,
/// auf Azure bzw. nicht-nativen Routen klare 400. Lokale Shell ist ein Client-Tool; ohne environment wird lokal
/// erzwungen (native_payload).
#[test]
fn hosted_shell_billed_native_only_local_shell_ok() {
    use llmrouter::proxy::tools::{is_fee_hosted_tool, is_hosted_shell};
    use llmrouter::responses::native::native_only_field_hit;
    use serde_json::json;
    let hosted = json!({"type": "shell", "environment": {"type": "container_auto"}});
    let reference = json!({"type": "shell", "environment": {"type": "container_reference", "container_id": "cntr_x"}});
    let local = json!({"type": "shell", "environment": {"type": "local"}});
    let bare = json!({"type": "shell"});
    assert!(is_hosted_shell(&hosted) && is_hosted_shell(&reference));
    assert!(!is_hosted_shell(&local) && !is_hosted_shell(&bare));
    assert!(is_fee_hosted_tool(&hosted) && !is_fee_hosted_tool(&local) && !is_fee_hosted_tool(&bare));
    let body = |t: &Value| json!({"model": "openai/gpt-6.3-astra", "input": "ls", "tools": [t]});
    // nativ-only: OpenAI direkt markiert, Azure → Fehlermeldung, lokale Shell ist kein natives Feld
    assert_eq!(native_only_field_hit(&body(&hosted), false).as_deref(), Some("shell"));
    assert!(native_only_field_hit(&body(&hosted), true).is_some(), "Azure: Hosted Shell nicht belegt → 400");
    assert!(native_only_field_hit(&body(&local), false).is_none(), "lokale Shell ist ein Client-Tool");
    assert!(native_only_field_hit(&body(&bare), false).is_none(), "Shell ohne environment (wird lokal)");
}

/// Abschluss-Prüfung: rohe Datei-IDs im Chat-Format gehen nie an den Anbieter (Betreiber-Konto enthält Dateien
/// anderer Nutzer aus der Datei-Brücke); Inline-Inhalte bleiben erlaubt.
#[test]
fn chat_file_id_rejected_inline_ok() {
    use llmrouter::proxy::fields::reject_chat_file_ids;
    use serde_json::json;
    let by_id = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": [
        {"type": "text", "text": "lies"}, {"type": "file", "file": {"file_id": "file-AbCdEf123"}}]}]});
    assert!(reject_chat_file_ids(&by_id).is_some());
    let inline = json!({"model": "openai/gpt-x", "messages": [{"role": "user", "content": [
        {"type": "file", "file": {"filename": "a.pdf", "file_data": "data:application/pdf;base64,AAAA"}}]}]});
    assert!(reject_chat_file_ids(&inline).is_none());
    assert!(reject_chat_file_ids(&json!({"messages": [{"role": "user", "content": "x"}]})).is_none());
}

/// Batch-Zeilen (/v1/responses): Verweise auf fremde gespeicherte Objekte und Datei-IDs → abgelehnt.
#[test]
fn batch_responses_ownership_lines() {
    use llmrouter::batch::responses::check_responses_ownership;
    use serde_json::json;
    assert!(check_responses_ownership(999_999, &json!({"input": "x", "previous_response_id": "resp_fremd"})).is_err());
    assert!(check_responses_ownership(999_999, &json!({"input": "x", "conversation": "conv_fremd"})).is_err());
    assert!(check_responses_ownership(999_999, &json!({"input": "x", "conversation": {"id": "conv_fremd"}})).is_err());
    assert!(check_responses_ownership(999_999, &json!({"input": [{"role": "user", "content": [{"type": "input_file", "file_id": "file-x"}]}]})).is_err());
    assert!(check_responses_ownership(999_999, &json!({"input": "x", "tools": [{"type": "code_interpreter", "container": "cntr_fremd"}]})).is_err());
    assert!(check_responses_ownership(999_999, &json!({"input": "x"})).is_ok());
}
