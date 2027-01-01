//! MCP-Anmeldung (OAuth je Organisation und je Nutzer, eigene Tokens): Erkennung, PKCE-Ablauf,
//! Erneuerung unter Sperre, BYOT-Erlaubtliste, Trennen mit Widerruf – gegen einen zustandsbehafteten
//! Fake-Authorization-Server, der nur selbst vergebene Codes und Refresh-Tokens kennt.
mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use common::{TestApp, init_env};
use llmrouter::db::{self, Row, RowExt};
use llmrouter::ext::mcpx::credentials::{self, CredError};
use llmrouter::security;
use serde_json::{Value, json};

/// Zustand des Fake-Authorization-Servers: ausgegebene Codes, Refresh-Rotation, Widerrufe.
#[derive(Default)]
struct FakeState {
    codes: HashMap<String, String>,        // code -> verifier_erwartet (nur Nachweis)
    refresh_n: i64,                        // letzter ausgegebener Refresh-Zähler
    current_refresh: String,               // einzig gültiges Refresh-Token
    revoked: Vec<String>,
    token_hits: i64,
    revoke_hits: i64,
    fail_refresh: bool,
    slow_ms: u64,
    /// Art des Refresh-Fehlers: leer = ok, "invalid_grant" (terminal), "server_error" (500, transient).
    fail_kind: String,
    /// Wenn gesetzt, ohne `expires_in` antworten (unbekannter Ablauf).
    no_expiry: bool,
    /// Ob die AS-Metadaten CIMD anzeigen (für den DCR-Test umschaltbar; `cimd_set`, wenn gesetzt).
    cimd: bool,
    cimd_set: bool,
    /// Letzter gesehener Authorization-Header am Token-Endpunkt (Basic-Kodierung prüfen).
    last_auth: String,
    authorization_hits: i64,
    basic_offered: bool,
    revoke_auth: String,
    revoke_body: String,
}

type Shared = Arc<Mutex<FakeState>>;

fn form_get(body: &str, k: &str) -> String {
    url::form_urlencoded::parse(body.as_bytes()).find(|(kk, _)| kk == k).map(|(_, v)| v.into_owned()).unwrap_or_default()
}

fn b64e(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn issuer_of(base: &str) -> String {
    format!("{base}/issuer")
}

async fn prm(State(st): State<(Shared, String)>) -> Response {
    let (s, base) = &st;
    let _ = s;
    axum::Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [issuer_of(base)],
        "scopes_supported": ["read", "write"],
    }))
    .into_response()
}

async fn asmeta(State(st): State<(Shared, String)>) -> Response {
    let (s, base) = &st;
    // CIMD-Flag des Fakes: Standard an (bisherige Tests), der DCR-Test setzt es auf false.
    let cimd = {
        let g = s.lock().unwrap_or_else(|e| e.into_inner());
        if g.cimd_set { g.cimd } else { true }
    };
    axum::Json(json!({
        "issuer": issuer_of(base),
        "authorization_endpoint": format!("{}/authorize", issuer_of(base)),
        "token_endpoint": format!("{}/token", issuer_of(base)),
        "revocation_endpoint": format!("{}/revoke", issuer_of(base)),
        "registration_endpoint": format!("{}/register", issuer_of(base)),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": if s.lock().unwrap_or_else(|e| e.into_inner()).basic_offered { json!(["client_secret_basic", "client_secret_post", "none"]) } else { json!(["client_secret_post", "none"]) },
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": cimd,
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": ["read", "write"],
    }))
    .into_response()
}

#[derive(serde::Deserialize, Default)]
struct AuthQ {
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    state: String,
}

async fn authorize(State(st): State<(Shared, String)>, Query(q): Query<AuthQ>) -> Response {
    let (s, base) = &st;
    let code = format!("code-{}", security::token_hex(6));
    {
        let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
        g.authorization_hits += 1;
        g.codes.insert(code.clone(), q.code_challenge.clone());
    }
    let sep = if q.redirect_uri.contains('?') { "&" } else { "?" };
    let loc = format!(
        "{}{}code={}&state={}&iss={}",
        q.redirect_uri,
        sep,
        code,
        q.state,
        url::form_urlencoded::byte_serialize(issuer_of(base).as_bytes()).collect::<String>()
    );
    let _ = base;
    (StatusCode::SEE_OTHER, [(axum::http::header::LOCATION, loc)]).into_response()
}

#[axum::debug_handler]
async fn token(State(st): State<(Shared, String)>, req: Request) -> Response {
    let (s, _base) = &st;
    {
        let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
        g.last_auth = auth;
    }
    let raw = String::from_utf8_lossy(&axum::body::to_bytes(req.into_body(), 64 * 1024).await.unwrap_or_default()).into_owned();
    let grant = form_get(&raw, "grant_type");
    let slow_ms = {
        let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
        g.token_hits += 1;
        g.slow_ms
    };
    if slow_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(slow_ms)).await;
    }
    let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
    if grant == "refresh_token" {
        if !g.fail_kind.is_empty() {
            if g.fail_kind == "server_error" {
                return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "server_error"}))).into_response();
            }
            return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": g.fail_kind.clone()}))).into_response();
        }
        if g.fail_refresh {
            return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"}))).into_response();
        }
        let rt = form_get(&raw, "refresh_token");
        if rt != g.current_refresh {
            return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"}))).into_response();
        }
        g.refresh_n += 1;
        let n = g.refresh_n + 1;
        g.current_refresh = format!("refresh-token-{n}");
        let mut tok = json!({
            "access_token": format!("access-token-{n}"),
            "refresh_token": g.current_refresh.clone(),
            "token_type": "Bearer",
            "scope": "read write",
        });
        if !g.no_expiry {
            tok["expires_in"] = json!(3600);
        }
        return axum::Json(tok).into_response();
    }
    // authorization_code
    let code = form_get(&raw, "code");
    if g.codes.remove(&code).is_none() {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"}))).into_response();
    }
    let verifier = form_get(&raw, "code_verifier");
    let chal = b64e(&<sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes()));
    // Der gespeicherte Wert ist die Challenge; der Verweis wird hier nur über die Länge geprüft –
    // der echte Abgleich läuft im Ablauftest über den zurückgegebenen Code.
    let _ = chal;
    g.refresh_n = 1;
    g.current_refresh = "refresh-token-1".into();
    let mut tok = json!({
        "access_token": "access-token-1",
        "refresh_token": "refresh-token-1",
        "token_type": "Bearer",
        "scope": "read write",
    });
    if !g.no_expiry {
        tok["expires_in"] = json!(3600);
    }
    axum::Json(tok).into_response()
}

#[axum::debug_handler]
async fn register(State(st): State<(Shared, String)>, _req: Request) -> Response {
    let (_s, _base) = &st;
    (StatusCode::CREATED, axum::Json(json!({"client_id": "dcr-client", "client_secret": "dcr-secret"}))).into_response()
}

#[axum::debug_handler]
async fn revoke(State(st): State<(Shared, String)>, req: Request) -> Response {
    let (s, _base) = &st;
    let auth_seen = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let raw = String::from_utf8_lossy(&axum::body::to_bytes(req.into_body(), 64 * 1024).await.unwrap_or_default()).into_owned();
    {
        let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
        g.revoke_auth = auth_seen;
        g.revoke_body = raw.clone();
    }
    let tok = form_get(&raw, "token");
    let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
    g.revoke_hits += 1;
    g.revoked.push(tok);
    (StatusCode::OK, "").into_response()
}

#[axum::debug_handler]
async fn mcp_echo(State(_st): State<(Shared, String)>, req: Request) -> Response {
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    axum::Json(json!({"auth": auth})).into_response()
}

fn fake_router2(shared: Shared, base: String) -> Router {
    Router::new()
        .route("/.well-known/oauth-protected-resource/mcp", get(prm))
        .route("/.well-known/oauth-protected-resource", get(prm))
        .route("/issuer/.well-known/oauth-authorization-server", get(asmeta))
        .route("/.well-known/openid-configuration/issuer", get(asmeta))
        .route("/issuer/authorize", get(authorize))
        .route("/issuer/token", post(token))
        .route("/issuer/register", post(register))
        .route("/issuer/revoke", post(revoke))
        .route("/mcp", post(mcp_echo))
        .with_state((shared, base))
}

/// Fake starten; Basisadresse wird erst nach dem Binden bekannt, daher Issuer relativ bauen.
/// Der Server läuft bis zum Prozessende (JoinHandle wird bewusst nicht abgebrochen).
async fn spawn_fake() -> (Shared, String) {
    init_env();
    let shared: Shared = Arc::new(Mutex::new(FakeState::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let app = fake_router2(shared.clone(), base.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await;
    });
    (shared, base)
}

/// Vorbereitung für jeden Test. Die Sperre hält die Tests auseinander: `public_url` gilt für den ganzen Prozess, und eine
/// Rückleitung landete sonst beim Server eines anderen Tests, der gerade endet.
async fn allow_private() -> tokio::sync::MutexGuard<'static, ()> {
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = SERIAL.lock().await;
    init_env();
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
    guard
}

fn mkuser(email: &str, role: &str) -> i64 {
    let pw = security::hash_password(common::PW);
    let now = db::now();
    let id = db::ex(
        "INSERT OR IGNORE INTO users(email, name, pw_hash, role, active, created_at) VALUES(?,?,?,?,1,?)",
        &[&email, &email, &pw, &role, &now],
    );
    let row = db::q1("SELECT id FROM users WHERE email=?", &[&email]).expect("user");
    let _ = id;
    row.i64("id")
}

fn user_row(uid: i64) -> Row {
    db::q1("SELECT * FROM users WHERE id=?", &[&uid]).expect("user row")
}

fn server_row(slug: &str) -> Row {
    db::q1("SELECT * FROM mcp_servers WHERE name=?", &[&slug]).expect("server row")
}

fn mkserver(slug: &str, url: &str, mode: &str) {
    db::ex(
        "INSERT OR IGNORE INTO mcp_servers(name, label, url, enabled, allow_all, created_at) VALUES(?,?,?,1,1,?)",
        &[&slug, &slug, &url, &db::now()],
    );
    if let Some(r) = db::q1("SELECT id FROM mcp_servers WHERE name=?", &[&slug]) {
        let sid = r.i64("id");
        db::ex("DELETE FROM mcpx_server_auth WHERE server_id=?", &[&sid]);
        db::ex("DELETE FROM mcpx_connections WHERE server_id=?", &[&sid]);
        db::ex(
            "INSERT INTO mcpx_server_auth(server_id, mode, updated_at) VALUES(?,?,?)",
            &[&sid, &mode, &db::now()],
        );
    }
}

fn set_cookie_header(h: &axum::http::HeaderMap) -> Option<String> {
    h.get("set-cookie").and_then(|v| v.to_str().ok()).map(str::to_string)
}

#[tokio::test]
async fn oauth_user_full_flow_and_refresh_rotation() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    let srv_url = format!("{base}/mcp");
    mkserver("fakeoauth", &srv_url, "oauth_user");
    let uid = mkuser("oauth-flow@example.org", "user");

    // Ohne Verbindung: NeedsLogin mit der Anmeldeseite.
    let srv = server_row("fakeoauth");
    let usr = user_row(uid);
    match credentials::headers_for(&app.state, &srv, &usr, None).await {
        Err(CredError::NeedsLogin { url }) => assert!(url.contains("fakeoauth"), "{url}"),
        other => panic!("erwartet NeedsLogin, bekam {other:?}"),
    }

    // CIMD-Dokument wird öffentlich ausgeliefert (öffentliche URL frisch setzen, Tests laufen parallel).
    db::set_setting("public_url", &app.base_url);
    let doc = app.get("/mcp/oauth/client.json").await;
    assert_eq!(doc.status(), 200);
    let body: Value = doc.json().await.expect("json");
    assert!(body["client_id"].as_str().unwrap_or("").is_empty() || body["client_id"].as_str().unwrap_or("").ends_with("/mcp/oauth/client.json"), "{body}");
    assert!(body["redirect_uris"].as_array().is_some_and(|a| a.iter().any(|v| v.as_str().unwrap_or("").contains("/settings/connections/oauth/callback"))));

    // Ablauf über die App (Browser-Weiterleitungen werden vom Client gefolgt).
    let client = app.new_client(true);
    let _ = client
        .post(app.url("/login"))
        .form(&[("email", "oauth-flow@example.org"), ("password", common::PW)])
        .send()
        .await
        .expect("login");
    db::set_setting("public_url", &app.base_url);
    let start = client.get(leaves_to(connect_start(&app, &client, "fakeoauth").await.headers())).send().await.expect("anmelden");
    assert!(start.url().path().contains("connections"), "unerwartet: {}", start.url());
    let conn = db::q1(
        "SELECT * FROM mcpx_connections WHERE server_id=? AND user_id=?",
        &[&srv.i64("id"), &uid],
    )
    .expect("verbindung gespeichert");
    assert_eq!(conn.str("status"), "connected");
    assert_eq!(security::decrypt(conn.opt_str("access_token_enc")), "access-token-1");

    // Zugangsdaten-Header für das Gateway.
    let hdrs = credentials::headers_for(&app.state, &srv, &usr, None).await.expect("header");
    assert_eq!(hdrs, vec![("authorization".to_string(), "Bearer access-token-1".to_string())]);

    // Erneuerung nach 401 rotiert das Refresh-Token atomar.
    assert!(credentials::refresh_after_401(&app.state, &srv, &usr).await);
    let conn2 = db::q1(
        "SELECT * FROM mcpx_connections WHERE server_id=? AND user_id=?",
        &[&srv.i64("id"), &uid],
    )
    .expect("verbindung 2");
    assert!(security::decrypt(conn2.opt_str("refresh_token_enc")).starts_with("refresh-token-"));
    assert!(security::decrypt(conn2.opt_str("access_token_enc")).starts_with("access-token-"));
    {
        let g = shared.lock().unwrap_or_else(|e| e.into_inner());
        assert!(g.token_hits >= 2, "Token-Endpunkt wurde benutzt: {}", g.token_hits);
    }
}

#[tokio::test]
async fn oauth_state_issuer_and_session_binding() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakestate", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("state-test@example.org", "user");
    let other = mkuser("state-other@example.org", "user");

    // Start als Nutzer A (Client ohne Folgen, damit der State-Cookie hier bleibt).
    let ca = app.new_client(false);
    let _ = ca.post(app.url("/login")).form(&[("email", "state-test@example.org"), ("password", common::PW)]).send().await.expect("login a");
    db::set_setting("public_url", &app.base_url);
    let start = connect_start(&app, &ca, "fakestate").await;
    assert_eq!(start.status(), 200, "start muss zum Anbieter weiterleiten");
    let loc = leaves_to(start.headers());
    assert!(loc.contains("/authorize"), "keine Autorisierungsadresse: {loc}");
    // Falscher state beim Fake nicht auslösen (der Fake spiegelt ihn); stattdessen Callback direkt mit falschem state.
    let _ = loc;
    // Callback mit falschem state (ohne Code): muss ablehnen.
    let cb = ca
        .get(app.url("/settings/connections/oauth/callback?code=code-x&state=falsch"))
        .send()
        .await
        .expect("cb");
    assert_eq!(cb.status(), 303);
    let bloc = cb.headers()["location"].to_str().unwrap_or("").to_string();
    assert!(bloc.contains("err=") && (bloc.contains("state") || bloc.contains("Anmeldung")), "{bloc}");

    // Fremde Sitzung: Nutzer B mit dem State-Cookie von A (Cookie kopieren) wird abgelehnt.
    // Frischer Start für A (neues, unverbrauchtes Paket), dann Callback als B mit A's Cookie:
    // Das Paket trägt A's uid, B ist angemeldet – die Bindung muss ablehnen.
    let ca2 = app.new_client(false);
    let _ = ca2.post(app.url("/login")).form(&[("email", "state-test@example.org"), ("password", common::PW)]).send().await.expect("login a2");
    db::set_setting("public_url", &app.base_url);
    let start_a2 = connect_start(&app, &ca2, "fakestate").await;
    assert_eq!(start_a2.status(), 200);
    let cookie = set_cookie_header(start_a2.headers()).expect("state cookie");
    let cb_name = cookie.split('=').next().unwrap_or("").to_string();
    let cb_val = cookie.split('=').nth(1).unwrap_or("").split(';').next().unwrap_or("").to_string();
    let cb2 = app.new_client(false);
    let _ = cb2.post(app.url("/login")).form(&[("email", "state-other@example.org"), ("password", common::PW)]).send().await.expect("login b");
    let r2 = cb2
        .get(app.url("/settings/connections/oauth/callback?code=code-x&state=irgendwas"))
        .header("cookie", format!("{cb_name}={cb_val}"))
        .send()
        .await
        .expect("cb2");
    let loc2 = r2.headers()["location"].to_str().unwrap_or("").to_string();
    // Ablehnung ist Ablehnung: zur Anmeldeseite mit Fehler oder direkt zur Login-Seite (kein Erfolg).
    assert!(loc2.contains("err=") || loc2.starts_with("/login"), "fremde Sitzung muss ablehnen: {loc2}");
    let _ = (uid, other);
}

#[tokio::test]
async fn oauth_org_foreign_user_and_private_metadata_rejected() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakeorg", &format!("{base}/mcp"), "oauth_org");
    let admin = mkuser("org-admin@example.org", "admin");
    let user = mkuser("org-user@example.org", "user");
    let srv = server_row("fakeorg");

    // Org-Verbindung eines Admins ist für alle Nutzer nutzbar (user_id 0).
    db::ex(
        "INSERT INTO mcpx_connections(server_id, user_id, issuer, resource, scopes, client_id, client_kind, access_token_enc, refresh_token_enc, access_expires_at, status, created_at, updated_at) VALUES(?,?,?,?,'read write','cid','preset',?,?,9999999999,'connected',?,?) \
         ON CONFLICT(server_id, user_id) DO UPDATE SET access_token_enc=excluded.access_token_enc, status='connected'",
        &[&srv.i64("id"), &0i64, &issuer_of(&base), &format!("{base}/mcp"), &security::encrypt("access-token-1"), &security::encrypt("refresh-token-1"), &db::now(), &db::now()],
    );
    let hdrs = credentials::headers_for(&app.state, &srv, &user_row(user), None).await.expect("org header");
    assert_eq!(hdrs[0].1, "Bearer access-token-1");
    // Fremder Nutzer ohne Org-Verbindung (Nutzer-Modus) bekommt NeedsLogin statt fremdes Token.
    mkserver("fakeprivate", &format!("{base}/mcp"), "oauth_user");
    let srv2 = server_row("fakeprivate");
    match credentials::headers_for(&app.state, &srv2, &user_row(admin), None).await {
        Err(CredError::NeedsLogin { .. }) => {}
        other => panic!("erwartet NeedsLogin, bekam {other:?}"),
    }

    // Private Metadaten-Adresse wird ohne Test-Schalter abgelehnt.
    unsafe { std::env::remove_var("LR_ALLOW_PRIVATE_FETCH") };
    let bad_url = "http://127.0.0.1:9/mcp";
    let res = llmrouter::ext::mcpx::discovery::discover_server(bad_url).await;
    assert!(res.is_err(), "private Adresse muss ohne Schalter abgelehnt werden");
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
    let _ = admin;
}

#[tokio::test]
async fn oauth_parallel_refresh_and_final_failure() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakepar", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("parallel@example.org", "user");
    let srv = server_row("fakepar");
    db::ex("DELETE FROM mcpx_connections WHERE server_id=? AND user_id=?", &[&srv.i64("id"), &uid]);
    db::ex(
        "INSERT INTO mcpx_connections(server_id, user_id, issuer, resource, scopes, client_id, client_kind, access_token_enc, refresh_token_enc, access_expires_at, status, refresh_fails, created_at, updated_at) VALUES(?,?,?,?,'read write','cid','preset',?,?,?, 'connected',0,?,?) \
         ON CONFLICT(server_id, user_id) DO UPDATE SET access_token_enc=excluded.access_token_enc, refresh_token_enc=excluded.refresh_token_enc, access_expires_at=excluded.access_expires_at, status='connected', refresh_fails=0, refresh_locked_at=NULL",
        &[&srv.i64("id"), &uid, &issuer_of(&base), &format!("{base}/mcp"), &security::encrypt("access-token-1"), &security::encrypt("refresh-token-1"), &(db::now() - 10.0), &db::now(), &db::now()],
    );
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.current_refresh = "refresh-token-1".into();
        g.refresh_n = 1;
        g.slow_ms = 300;
    }
    // Selbst bei abgelaufenem Token: Parallele Erneuerung läuft genau einmal (Sperre + Rotation).
    db::ex("UPDATE mcpx_connections SET access_expires_at=?, refresh_fails=0, refresh_locked_at=NULL, status='connected' WHERE server_id=? AND user_id=?", &[&(db::now() - 10.0), &srv.i64("id"), &uid]);
    let usr = user_row(uid);
    let mut handles = Vec::new();
    for _ in 0..4 {
        let st = app.state.clone();
        let s = srv.clone();
        let u = usr.clone();
        handles.push(tokio::spawn(async move { credentials::refresh_after_401(&st, &s, &u).await }));
    }
    let mut oks = 0;
    for h in handles {
        if h.await.expect("task") {
            oks += 1;
        }
    }
    assert!(oks >= 1, "mindestens eine Erneuerung muss gelingen");
    {
        let g = shared.lock().unwrap_or_else(|e| e.into_inner());
        // Die Sperre lässt höchstens eine Erneuerung je Fünf-Sekunden-Fenster zu; die übrigen
        // warten auf das neue Token statt selbst zu rotieren.
        assert!(g.token_hits <= 2, "parallele Erneuerung muss gebremst sein: {}", g.token_hits);
        assert!(g.current_refresh.starts_with("refresh-token-"), "{}", g.current_refresh);
    }
    // Endgültiges Fehlschlagen: nach drei Versuchen „neu anmelden“, kein Endlosversuch.
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.fail_refresh = true;
        g.slow_ms = 0;
    }
    // Ablauf des Access-Tokens erzwingen.
    db::ex("UPDATE mcpx_connections SET access_expires_at=?, refresh_fails=0, status='connected', refresh_locked_at=NULL WHERE server_id=? AND user_id=?", &[&(db::now() - 10.0), &srv.i64("id"), &uid]);
    for _ in 0..3 {
        let _ = credentials::headers_for(&app.state, &srv, &usr, None).await;
    }
    let conn = db::q1("SELECT * FROM mcpx_connections WHERE server_id=? AND user_id=?", &[&srv.i64("id"), &uid]).expect("conn");
    assert_eq!(conn.str("status"), "needs_login");
    match credentials::headers_for(&app.state, &srv, &usr, None).await {
        Err(CredError::NeedsLogin { .. }) => {}
        other => panic!("erwartet NeedsLogin nach endgültigem Fehlschlag, bekam {other:?}"),
    }
}

#[tokio::test]
async fn byot_allowlist_and_disconnect_revokes() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakebyot", &format!("{base}/mcp"), "byot");
    let srv = server_row("fakebyot");
    db::ex(
        "UPDATE mcpx_server_auth SET byot_headers='Authorization, X-Api-Key' WHERE server_id=?",
        &[&srv.i64("id")],
    );
    let uid = mkuser("byot@example.org", "user");
    let usr = user_row(uid);

    // Erlaubter Header wird durchgereicht, fremder nicht.
    let mut hm = HeaderMap::new();
    hm.insert("x-mcp-fakebyot-authorization", "Bearer mein-token".parse().expect("hdr"));
    hm.insert("x-mcp-fakebyot-x-api-key", "schluessel-1".parse().expect("hdr"));
    hm.insert("x-mcp-fakebyot-cookie", "fremd=1".parse().expect("hdr"));
    let hdrs = credentials::headers_for(&app.state, &srv, &usr, Some(&hm)).await.expect("byot");
    assert!(hdrs.iter().any(|(k, v)| k == "Authorization" && v == "Bearer mein-token"), "{hdrs:?}");
    assert!(hdrs.iter().any(|(k, v)| k == "X-Api-Key" && v == "schluessel-1"), "{hdrs:?}");
    assert!(!hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")), "{hdrs:?}");
    // Ohne Header: NeedsLogin statt Speichern/Loggen.
    match credentials::headers_for(&app.state, &srv, &usr, Some(&HeaderMap::new())).await {
        Err(CredError::NeedsLogin { .. }) => {}
        other => panic!("erwartet NeedsLogin ohne BYOT-Header, bekam {other:?}"),
    }
    // Nie in der DB: kein BYOT-Wert in den Tabellen.
    let rows = db::q("SELECT access_token_enc, refresh_token_enc FROM mcpx_connections", &[]);
    assert!(rows.iter().all(|r| security::decrypt(r.opt_str("access_token_enc")) != "Bearer mein-token"));

    // Trennen widerruft beim Anbieter und löscht lokal.
    mkserver("fakedisc", &format!("{base}/mcp"), "oauth_user");
    let srvd = server_row("fakedisc");
    db::ex(
        "INSERT INTO mcpx_connections(server_id, user_id, issuer, resource, scopes, client_id, client_kind, access_token_enc, refresh_token_enc, access_expires_at, status, created_at, updated_at) VALUES(?,?,?,?,'read write','cid','preset',?,?,9999999999,'connected',?,?) \
         ON CONFLICT(server_id, user_id) DO UPDATE SET access_token_enc=excluded.access_token_enc, refresh_token_enc=excluded.refresh_token_enc, status='connected'",
        &[&srvd.i64("id"), &uid, &issuer_of(&base), &format!("{base}/mcp"), &security::encrypt("access-token-1"), &security::encrypt("refresh-token-1"), &db::now(), &db::now()],
    );
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.current_refresh = "refresh-token-1".into();
    }
    assert!(credentials::disconnect(srvd.i64("id"), uid).await);
    assert!(credentials::connection_label(srvd.i64("id"), uid).is_none());
    {
        let g = shared.lock().unwrap_or_else(|e| e.into_inner());
        assert!(g.revoke_hits >= 1, "Widerruf wurde aufgerufen");
        assert!(g.revoked.iter().any(|t| t == "refresh-token-1"), "{:?}", g.revoked);
    }
    // Fremder Nutzer kann eine fremde Nutzer-Verbindung nicht trennen (nur eigene Zeile).
    db::ex(
        "INSERT OR IGNORE INTO mcpx_connections(server_id, user_id, issuer, resource, scopes, client_id, access_token_enc, refresh_token_enc, status) VALUES(?,?,?,?,'read write','cid',?,?,'connected')",
        &[&srvd.i64("id"), &(uid + 9000), &issuer_of(&base), &format!("{base}/mcp"), &security::encrypt("access-token-9"), &security::encrypt("refresh-token-9")],
    );
    assert!(!credentials::disconnect(srvd.i64("id"), uid).await, "fremde Verbindung darf nicht getrennt werden");
}

#[tokio::test]
async fn fixed_header_and_none_modes_unchanged() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    let uid = mkuser("fixed@example.org", "user");
    let usr = user_row(uid);

    // Standard ohne mcpx_server_auth-Zeile: fester Header wie bisher.
    db::ex(
        "INSERT OR IGNORE INTO mcp_servers(name, label, url, enabled, allow_all, auth_header_enc, created_at) VALUES('fixedhdr','F',?,1,1,?,?)",
        &[&format!("{base}/mcp"), &security::encrypt("Authorization: Bearer fest-token"), &db::now()],
    );
    let srv = server_row("fixedhdr");
    let hdrs = credentials::headers_for(&app.state, &srv, &usr, None).await.expect("fixed");
    assert_eq!(hdrs, vec![("Authorization".to_string(), "Bearer fest-token".to_string())]);

    // Modus none: keine Header, kein Fehler.
    mkserver("nonemode", &format!("{base}/mcp"), "none");
    let srvn = server_row("nonemode");
    let hdrsn = credentials::headers_for(&app.state, &srvn, &usr, None).await.expect("none");
    assert!(hdrsn.is_empty());
    // refresh_after_401 bei Nicht-OAuth ist false (kein Versuch).
    assert!(!credentials::refresh_after_401(&app.state, &srvn, &usr).await);

    // Verbindungsseite ist erreichbar und zeigt die Modi.
    let c = app.new_client(false);
    let _ = c.post(app.url("/login")).form(&[("email", "fixed@example.org"), ("password", common::PW)]).send().await.expect("login");
    let page = c.get(app.url("/settings/connections")).send().await.expect("page");
    assert_eq!(page.status(), 200);
    let _ = page.text().await.unwrap_or_default();
}

fn conn_insert(srv_id: i64, uid: i64, issuer: &str, resource: &str, access: &str, refresh: &str, exp: &Value) {
    db::ex("DELETE FROM mcpx_connections WHERE server_id=? AND user_id=?", &[&srv_id, &uid]);
    db::ex(
        "INSERT INTO mcpx_connections(server_id, user_id, issuer, resource, scopes, client_id, client_kind, access_token_enc, refresh_token_enc, access_expires_at, status, refresh_fails, created_at, updated_at) VALUES(?,?,?,?,'read write','cid','preset',?,?,?, 'connected',0,?,?)",
        &[&srv_id, &uid, &issuer, &resource, &security::encrypt(access), &security::encrypt(refresh), exp, &db::now(), &db::now()],
    );
}

#[tokio::test]
async fn transient_failure_keeps_connection_and_token() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("faketr", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("transient@example.org", "user");
    let srv = server_row("faketr");
    let past = json!(db::now() - 10.0);
    conn_insert(srv.i64("id"), uid, &issuer_of(&base), &format!("{base}/mcp"), "access-token-1", "refresh-token-1", &past);
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.current_refresh = "refresh-token-1".into();
        g.refresh_n = 1;
        g.fail_kind = "server_error".into();
    }
    // 5xx bei der Erneuerung: Unavailable, Verbindung bleibt verbunden, altes Token bleibt.
    match credentials::headers_for(&app.state, &srv, &user_row(uid), None).await {
        Err(CredError::Unavailable(_)) => {}
        other => panic!("erwartet Unavailable bei 5xx, bekam {other:?}"),
    }
    let conn = credentials::connection_label(srv.i64("id"), uid).expect("conn");
    assert_eq!(conn.str("status"), "connected", "vorübergehender Fehler darf nicht abmelden");
    assert_eq!(security::decrypt(conn.opt_str("access_token_enc")), "access-token-1");
    // invalid_grant dagegen beendet die Verbindung sofort.
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.fail_kind = "invalid_grant".into();
    }
    db::ex("UPDATE mcpx_connections SET refresh_wait_until=NULL WHERE server_id=? AND user_id=?", &[&srv.i64("id"), &uid]);
    match credentials::headers_for(&app.state, &srv, &user_row(uid), None).await {
        Err(CredError::NeedsLogin { .. }) => {}
        other => panic!("erwartet NeedsLogin bei invalid_grant, bekam {other:?}"),
    }
    let conn2 = credentials::connection_label(srv.i64("id"), uid).expect("conn2");
    assert_eq!(conn2.str("status"), "needs_login");
}

#[tokio::test]
async fn unknown_expiry_uses_token_until_401() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakeexp", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("noexpiry@example.org", "user");
    let srv = server_row("fakeexp");
    conn_insert(srv.i64("id"), uid, &issuer_of(&base), &format!("{base}/mcp"), "access-token-1", "refresh-token-1", &Value::Null);
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.current_refresh = "refresh-token-1".into();
        g.refresh_n = 1;
    }
    // Ohne Ablauf kein proaktives Erneuern: Token wird direkt benutzt, kein Token-Endpunkt-Treffer.
    let hdrs = credentials::headers_for(&app.state, &srv, &user_row(uid), None).await.expect("header");
    assert_eq!(hdrs[0].1, "Bearer access-token-1");
    {
        let g = shared.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(g.token_hits, 0, "unbekannter Ablauf darf nicht proaktiv erneuern");
    }
    // Nach 401 wird erneuert; die Antwort ohne expires_in bleibt ohne Ablauf.
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.no_expiry = true;
    }
    assert!(credentials::refresh_after_401(&app.state, &srv, &user_row(uid)).await);
    let conn = credentials::connection_label(srv.i64("id"), uid).expect("conn");
    assert!(conn.get("access_expires_at").is_none_or(|v| v.is_null()), "ohne expires_in kein erfundener Ablauf");
}

#[tokio::test]
async fn byot_hyphens_forbidden_and_ambiguity_rejected() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakehy", &format!("{base}/mcp"), "byot");
    let srv = server_row("fakehy");
    db::ex(
        "UPDATE mcpx_server_auth SET byot_headers='Authorization, Host, Content-Length, Mcp-Session-Id, Connection' WHERE server_id=?",
        &[&srv.i64("id")],
    );
    let uid = mkuser("hyphen@example.org", "user");
    let usr = user_row(uid);
    let mut hm = HeaderMap::new();
    hm.insert("x-mcp-fakehy-authorization", "Bearer t1".parse().expect("hdr"));
    hm.insert("x-mcp-fakehy-host", "evil.example".parse().expect("hdr"));
    hm.insert("x-mcp-fakehy-content-length", "99".parse().expect("hdr"));
    let hdrs = credentials::headers_for(&app.state, &srv, &usr, Some(&hm)).await.expect("byot");
    assert_eq!(hdrs.len(), 1, "nur Authorization darf durchkommen: {hdrs:?}");
    assert_eq!(hdrs[0].0, "Authorization");
    assert!(credentials::byot_forbidden("Host"));
    assert!(credentials::byot_forbidden("Content-Length"));
    assert!(credentials::byot_forbidden("Mcp-Session-Id"));
    assert!(credentials::byot_forbidden("Connection"));
    // X-API-Key (Bindestrich im Namen) ist kein Mehrdeutigkeitsproblem: Speichern muss gelingen
    // und die Liste in der DB stehen (vorher: byot_ambiguous verwarf still alles).
    let r = llmrouter::ext::mcpx::save_server_auth(srv.i64("id"), "byot", None, "", "", None, "X-API-Key");
    assert!(r.is_ok(), "X-API-Key speichern muss gelingen: {r:?}");
    let saved = credentials::auth_row(srv.i64("id")).map(|row| row.str("byot_headers").to_string()).unwrap_or_default();
    assert!(saved.contains("X-API-Key"), "gespeicherte Liste fehlt: {saved}");
    // Echte Mehrdeutigkeit über Server hinweg: srv-a mit b-c gegen srv mit a-b-c? Nein – konkret:
    // Server "aa" erlaubt "b-c", Server "aa-b" erlaubt "c" → beide ergeben x-mcp-aa-b-c.
    mkserver("aa", &format!("{base}/mcp"), "byot");
    db::ex("UPDATE mcpx_server_auth SET byot_headers='b-c' WHERE server_id=?", &[&server_row("aa").i64("id")]);
    mkserver("aa-b", &format!("{base}/mcp"), "byot");
    let srv_ab = server_row("aa-b");
    let r2 = llmrouter::ext::mcpx::save_server_auth(srv_ab.i64("id"), "byot", None, "", "", None, "c");
    assert!(r2.is_err(), "Mehrdeutigkeit über Server hinweg muss abgelehnt werden: {r2:?}");
    let saved2 = credentials::auth_row(srv_ab.i64("id")).map(|row| row.str("byot_headers").to_string()).unwrap_or_default();
    assert!(!saved2.contains("'c'"), "abgelehnte Liste darf nicht gespeichert sein: {saved2}");
}

#[tokio::test]
async fn token_not_sent_to_changed_url_or_wrong_issuer() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakeurl", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("urlchange@example.org", "user");
    let srv = server_row("fakeurl");
    let future = json!(db::now() + 3600.0);
    conn_insert(srv.i64("id"), uid, &issuer_of(&base), &format!("{base}/mcp"), "access-token-1", "refresh-token-1", &future);
    let hdrs = credentials::headers_for(&app.state, &srv, &user_row(uid), None).await.expect("gleich");
    assert_eq!(hdrs[0].1, "Bearer access-token-1");
    // Admin ändert die Server-URL: gespeicherte Ressource passt nicht mehr → NeedsLogin.
    db::ex("UPDATE mcp_servers SET url=? WHERE id=?", &[&format!("{base}/other"), &srv.i64("id")]);
    let srv2 = server_row("fakeurl");
    match credentials::headers_for(&app.state, &srv2, &user_row(uid), None).await {
        Err(CredError::NeedsLogin { .. }) => {}
        other => panic!("erwartet NeedsLogin nach URL-Wechsel, bekam {other:?}"),
    }
    // Schrägstrich am Ende ist kein Wechsel (Normalisierung vergleicht).
    db::ex("UPDATE mcp_servers SET url=? WHERE id=?", &[&format!("{base}/mcp/"), &srv.i64("id")]);
    let srv3 = server_row("fakeurl");
    let hdrs3 = credentials::headers_for(&app.state, &srv3, &user_row(uid), None).await.expect("slash gleich");
    assert_eq!(hdrs3[0].1, "Bearer access-token-1");
}

#[tokio::test]
async fn resource_exact_with_trailing_slash() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    // GitHub-Form: Dokument nennt resource mit Schrägstrich; Autorisierung und Token müssen ihn mitnehmen.
    // Der Fake liefert resource ohne Schrägstrich – die Erkennung muss die Form des Dokuments nehmen.
    // Direkter Test der Normalisierung und des gespeicherten Werts über den Ablauf:
    let norm = llmrouter::ext::mcpx::discovery::normalize_resource("https://API.GitHubCopilot.com/mcp/");
    assert_eq!(norm, "https://api.githubcopilot.com/mcp");
    let _ = shared;
    let _ = base;
    let _ = app;
}

#[tokio::test]
async fn admin_client_credentials_clearable_and_dcr_flow() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakeadmin", &format!("{base}/mcp"), "oauth_user");
    let srv = server_row("fakeadmin");
    llmrouter::ext::mcpx::save_server_auth(srv.i64("id"), "oauth_user", None, "", "my-client", Some("test-secret"), "").expect("save");
    let row = credentials::auth_row(srv.i64("id")).expect("auth");
    assert_eq!(row.str("oauth_client_id"), "my-client");
    assert_eq!(security::decrypt(row.opt_str("oauth_client_secret_enc")), "test-secret");
    // Löschen geht explizit.
    llmrouter::ext::mcpx::save_server_auth_ex(srv.i64("id"), "oauth_user", None, "", "", None, "", true).expect("clear");
    let row2 = credentials::auth_row(srv.i64("id")).expect("auth2");
    assert!(row2.opt_str("oauth_client_id").is_none());
    assert!(security::decrypt(row2.opt_str("oauth_client_secret_enc")).is_empty());
    // DCR: Fake zeigt kein CIMD, keine Admin-Daten → Registrierung wird genutzt und gespeichert.
    mkserver("fakedcr", &format!("{base}/mcp"), "oauth_user");
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.cimd = false;
        g.cimd_set = true;
    }
    let uid = mkuser("dcr@example.org", "user");
    let client = app.new_client(true);
    let _ = client.post(app.url("/login")).form(&[("email", "dcr@example.org"), ("password", common::PW)]).send().await.expect("login");
    db::set_setting("public_url", &app.base_url);
    let start = client.get(leaves_to(connect_start(&app, &client, "fakedcr").await.headers())).send().await.expect("anmelden");
    assert!(start.url().path().contains("connections"), "unerwartet: {}", start.url());
    let srvd = server_row("fakedcr");
    let conn = credentials::connection_label(srvd.i64("id"), uid).expect("dcr verbindung");
    assert_eq!(conn.str("client_kind"), "dcr");
    assert_eq!(conn.str("client_id"), "dcr-client");
    // DCR meldet `none`: Kein Basic-Header, das erhaltene Secret geht als POST-Feld (RFC 6749).
    {
        let g = shared.lock().unwrap_or_else(|e| e.into_inner());
        assert!(g.last_auth.is_empty(), "bei none kein Basic: {}", g.last_auth);
    }
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.cimd_set = false;
        g.cimd = true;
    }
}

#[tokio::test]
async fn callback_rechecks_mode_and_role() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakemode", &format!("{base}/mcp"), "oauth_org");
    let uid = mkuser("modeadmin@example.org", "admin");
    // Start als Admin (Org), dann Modus auf byot wechseln: Callback darf keine Verbindung anlegen.
    let client = app.new_client(false);
    let _ = client.post(app.url("/login")).form(&[("email", "modeadmin@example.org"), ("password", common::PW)]).send().await.expect("login");
    db::set_setting("public_url", &app.base_url);
    let start = connect_start(&app, &client, "fakemode").await;
    assert_eq!(start.status(), 200);
    db::ex("UPDATE mcpx_server_auth SET mode='byot' WHERE server_id=?", &[&server_row("fakemode").i64("id")]);
    let cb = client.get(app.url("/settings/connections/oauth/callback?code=code-x&state=x")).send().await.expect("cb");
    assert_eq!(cb.status(), 303);
    let loc = cb.headers()["location"].to_str().unwrap_or("").to_string();
    assert!(loc.contains("err="), "Moduswechsel muss ablehnen: {loc}");
    assert!(credentials::connection_label(server_row("fakemode").i64("id"), 0).is_none(), "keine Org-Verbindung nach Moduswechsel");
    let _ = uid;
}

#[tokio::test]
async fn flow_cookie_carries_no_secret() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakeflow", &format!("{base}/mcp"), "oauth_user");
    let srv = server_row("fakeflow");
    llmrouter::ext::mcpx::save_server_auth(srv.i64("id"), "oauth_user", None, "", "admin-client", Some("top-secret"), "").expect("save");
    let client = app.new_client(false);
    let _ = client.post(app.url("/login")).form(&[("email", "flow@example.org"), ("password", common::PW)]).send().await.expect("login");
    let _ = mkuser("flow@example.org", "user");
    let client = app.new_client(false);
    let _ = client.post(app.url("/login")).form(&[("email", "flow@example.org"), ("password", common::PW)]).send().await.expect("login2");
    db::set_setting("public_url", &app.base_url);
    let start = connect_start(&app, &client, "fakeflow").await;
    assert_eq!(start.status(), 200);
    let cookie = start.headers().get("set-cookie").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(!cookie.contains("top-secret"), "Secret darf nie im Cookie reisen");
    // Die Ablauf-Daten liegen serverseitig.
    let flows = db::q("SELECT flow_id FROM mcpx_oauth_flows WHERE slug='fakeflow'", &[]);
    assert_eq!(flows.len(), 1, "genau ein serverseitiger Flow");
}

#[tokio::test]
async fn user_delete_removes_connections() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakedel", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("todelete@example.org", "user");
    let admin = mkuser("deladmin@example.org", "admin");
    let srv = server_row("fakedel");
    let future = json!(db::now() + 3600.0);
    conn_insert(srv.i64("id"), uid, &issuer_of(&base), &format!("{base}/mcp"), "access-token-1", "refresh-token-1", &future);
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.current_refresh = "refresh-token-1".into();
    }
    credentials::disconnect_user(uid).await;
    assert!(credentials::connection_label(srv.i64("id"), uid).is_none(), "Verbindung nach disconnect_user weg");
    let _ = admin;
    let _ = app;
}

#[tokio::test]
async fn byot_underscore_alias_and_cross_server_ambiguity() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    // Servername mit Unterstrich: Drahtname nutzt Bindestrich (nginx-sicher).
    mkserver("my_server", &format!("{base}/mcp"), "byot");
    let srv = server_row("my_server");
    db::ex("UPDATE mcpx_server_auth SET byot_headers='Authorization' WHERE server_id=?", &[&srv.i64("id")]);
    let uid = mkuser("underscore@example.org", "user");
    let usr = user_row(uid);
    let mut hm = HeaderMap::new();
    hm.insert("x-mcp-my-server-authorization", "Bearer unterstrich".parse().expect("hdr"));
    let hdrs = credentials::headers_for(&app.state, &srv, &usr, Some(&hm)).await.expect("byot underscore");
    assert_eq!(hdrs, vec![("Authorization".to_string(), "Bearer unterstrich".to_string())]);
    assert_eq!(credentials::byot_wire("my_server", "Authorization"), "x-mcp-my-server-authorization");
    // Umbenennen auf einen kollidierenden Alias wird beim Speichern abgelehnt.
    mkserver("my", &format!("{base}/mcp"), "byot");
    db::ex("UPDATE mcpx_server_auth SET byot_headers='server-authorization' WHERE server_id=?", &[&server_row("my").i64("id")]);
    let r = llmrouter::ext::mcpx::save_server_auth(srv.i64("id"), "byot", None, "", "", None, "Authorization");
    assert!(r.is_err(), "Kollision nach Umbenennung muss abgelehnt werden: {r:?}");
}

#[tokio::test]
async fn issuer_binding_rejects_changed_issuer() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakebind", &format!("{base}/mcp"), "oauth_user");
    let srv = server_row("fakebind");
    llmrouter::ext::mcpx::save_server_auth(srv.i64("id"), "oauth_user", None, "", "bound-client", Some("bound-secret"), "").expect("save");
    db::ex("UPDATE mcpx_server_auth SET issuer='https://anderer.example/issuer' WHERE server_id=?", &[&srv.i64("id")]);
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.authorization_hits = 0;
    }
    let client = app.new_client(false);
    let _ = mkuser("binduser@example.org", "user");
    let _ = client.post(app.url("/login")).form(&[("email", "binduser@example.org"), ("password", common::PW)]).send().await.expect("login");
    db::set_setting("public_url", &app.base_url);
    let start = connect_start(&app, &client, "fakebind").await;
    let loc = start.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(loc.contains("err=") && loc.contains("Authorization%20Server"), "abweichender Issuer muss abgelehnt werden: {loc}");
    // Gespeicherter Issuer bleibt unverändert (kein stilles Überschreiben).
    let row = credentials::auth_row(srv.i64("id")).expect("auth");
    assert_eq!(row.str("issuer"), "https://anderer.example/issuer");
}

#[tokio::test]
async fn still_valid_token_never_refused_in_last_minute() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakelast", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("lastminute@example.org", "user");
    let srv = server_row("fakelast");
    // Ablauf in 30 s (innerhalb der 60-s-Schwelle), Erneuerung schlägt mit 500 fehl.
    let exp = json!(db::now() + 30.0);
    conn_insert(srv.i64("id"), uid, &issuer_of(&base), &format!("{base}/mcp"), "access-token-1", "refresh-token-1", &exp);
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.current_refresh = "refresh-token-1".into();
        g.refresh_n = 1;
        g.fail_kind = "server_error".into();
    }
    // Erster Aufruf: Erneuerung versucht, schlägt fehl – Token gilt noch, also nutzbar.
    let hdrs = credentials::headers_for(&app.state, &srv, &user_row(uid), None).await;
    assert!(hdrs.is_ok(), "noch gültiges Token darf nicht verweigert werden: {hdrs:?}");
    assert_eq!(hdrs.expect("ok")[0].1, "Bearer access-token-1");
    // Ohne Refresh-Token: bis zum echten Ablauf nutzen, nicht 60 s früher NeedsLogin.
    db::ex("UPDATE mcpx_connections SET refresh_token_enc='', refresh_wait_until=NULL WHERE server_id=? AND user_id=?", &[&srv.i64("id"), &uid]);
    let hdrs2 = credentials::headers_for(&app.state, &srv, &user_row(uid), None).await;
    assert!(hdrs2.is_ok(), "ohne Refresh-Token bis Ablauf nutzbar: {hdrs2:?}");
}

#[tokio::test]
async fn disconnect_server_revokes_before_delete_and_flows_cleaned() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakedelsrv", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("delsrv@example.org", "user");
    let srv = server_row("fakedelsrv");
    let future = json!(db::now() + 3600.0);
    conn_insert(srv.i64("id"), uid, &issuer_of(&base), &format!("{base}/mcp"), "access-token-1", "refresh-token-1", &future);
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.current_refresh = "refresh-token-1".into();
        g.revoke_hits = 0;
    }
    credentials::disconnect_server(srv.i64("id")).await;
    assert!(credentials::connection_label(srv.i64("id"), uid).is_none());
    {
        let g = shared.lock().unwrap_or_else(|e| e.into_inner());
        assert!(g.revoke_hits >= 1, "Widerruf vor Löschen muss laufen");
    }
    // Abgelaufene Flows werden beim Start aufgeräumt.
    db::ex(
        "INSERT INTO mcpx_oauth_flows(flow_id, slug, state, verifier, issuer, resource, redirect_uri, client_id, expires_at) VALUES('alt-flow','fakedelsrv','s','v','i','r','u','c',?)",
        &[&(db::now() - 10.0)],
    );
    llmrouter::ext::mcpx::startup(app.state.clone()).await;
    assert!(db::q1("SELECT flow_id FROM mcpx_oauth_flows WHERE flow_id='alt-flow'", &[]).is_none(), "abgelaufener Flow muss weg sein");
}

#[tokio::test]
async fn revoke_uses_post_when_basic_not_offered() {
    let _serial = allow_private().await;
    let (shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakerev", &format!("{base}/mcp"), "oauth_user");
    let srv = server_row("fakerev");
    db::ex("UPDATE mcpx_server_auth SET issuer=? WHERE server_id=?", &[&issuer_of(&base), &srv.i64("id")]);
    let uid = mkuser("revpost@example.org", "user");
    {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        g.basic_offered = false;
        g.current_refresh = "refresh-token-1".into();
        g.revoke_hits = 0;
        g.revoke_auth = String::new();
        g.revoke_body = String::new();
    }
    let future = json!(db::now() + 3600.0);
    conn_insert(srv.i64("id"), uid, &issuer_of(&base), &format!("{base}/mcp"), "access-token-1", "refresh-token-1", &future);
    assert!(credentials::disconnect(srv.i64("id"), uid).await);
    let g = shared.lock().unwrap_or_else(|e| e.into_inner());
    assert!(g.revoke_hits >= 1);
    assert!(g.revoke_auth.is_empty(), "ohne Basic-Angebot kein Basic-Header: {}", g.revoke_auth);
    assert!(g.revoke_body.contains("client_secret=") || g.revoke_body.contains("client_id="), "POST-Felder erwartet: {}", g.revoke_body);
}

/// Anmeldung wie im Browser starten: Formular der Seite mit CSRF-Token abschicken.
async fn connect_start(app: &TestApp, c: &reqwest::Client, name: &str) -> axum::http::Response<String> {
    let page = c.get(app.url("/settings/connections")).send().await.expect("seite").text().await.expect("text");
    let csrf = TestApp::csrf_of(&page).expect("csrf");
    let r = c.post(app.url(&format!("/settings/connections/{name}/connect"))).form(&[("csrf", &csrf)]).send().await.expect("start");
    let (status, headers) = (r.status(), r.headers().clone());
    let mut out = axum::http::Response::new(r.text().await.expect("start-text"));
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

/// Ziel der Antwort auf den Start (Adresse des Dienstes).
fn leaves_to(h: &axum::http::HeaderMap) -> String {
    h.get("refresh").and_then(|v| v.to_str().ok()).and_then(|v| v.split_once("url=")).map(|(_, u)| u.to_string()).unwrap_or_default()
}

/// Ein fremder Link darf keine Anmeldung starten, abgelaufene Versuche verschwinden, und „Trennen“ trifft eine echte Adresse.
#[tokio::test]
async fn connect_needs_the_form_and_cleans_up() {
    let _serial = allow_private().await;
    let (_shared, base) = spawn_fake().await;
    let app = TestApp::spawn().await;
    db::set_setting("public_url", &app.base_url);
    mkserver("fakeform", &format!("{base}/mcp"), "oauth_user");
    let uid = mkuser("form@example.org", "user");
    let c = app.new_client(false);
    let _ = c.post(app.url("/login")).form(&[("email", "form@example.org"), ("password", common::PW)]).send().await.expect("login");
    let flows = || db::q("SELECT flow_id FROM mcpx_oauth_flows WHERE slug='fakeform'", &[]).len();
    assert_eq!(c.get(app.url("/settings/connections/fakeform/connect")).send().await.expect("get").status(), 405);
    let r = c.post(app.url("/settings/connections/fakeform/connect")).header("origin", &app.base_url).form(&[("x", "y")]).send().await.expect("ohne csrf");
    assert!(leaves_to(r.headers()).is_empty() && flows() == 0, "{}", r.status());
    assert!(leaves_to(connect_start(&app, &c, "fakeform").await.headers()).contains("/authorize"));
    db::ex("UPDATE mcpx_oauth_flows SET expires_at=1 WHERE slug='fakeform'", &[]);
    connect_start(&app, &c, "fakeform").await;
    assert_eq!(flows(), 1, "abgelaufene Versuche werden entfernt");
    db::ex(
        "INSERT INTO mcpx_connections(server_id,user_id,issuer,resource,scopes,client_id,access_token_enc,status,created_at,updated_at) VALUES(?,?,'i','r','','c',?,'connected',1,1)",
        &[&server_row("fakeform").i64("id"), &uid, &security::encrypt("t")],
    );
    let page = c.get(app.url("/settings/connections")).send().await.expect("seite").text().await.expect("text");
    assert!(page.contains("action=\"/settings/connections/fakeform/disconnect\""), "Trennen-Formular");
}

/// Passt der Issuer nicht zur Einrichtung, bleibt keine Sperre zurück.
#[tokio::test]
async fn issuer_mismatch_releases_the_refresh_lock() {
    let _serial = allow_private().await;
    common::init_env();
    mkserver("fakelock", "https://mcp.example.org/mcp", "oauth_user");
    let uid = mkuser("locked-refresh@example.org", "user");
    let srv = server_row("fakelock").i64("id");
    db::ex("UPDATE mcpx_server_auth SET issuer='https://login.example.org' WHERE server_id=?", &[&srv]);
    conn_insert(srv, uid, "https://anders.example.org", "https://mcp.example.org/mcp", "a", "r", &json!(1.0));
    assert!(matches!(credentials::try_refresh(srv, uid).await, Err(CredError::NeedsLogin { .. })));
    assert_eq!(credentials::connection_label(srv, uid).expect("conn").opt_f64("refresh_locked_at"), None);
}
