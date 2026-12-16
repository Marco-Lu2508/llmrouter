//! Test-Harness: App auf zufälligem Port mit Temp-DB, Fake-Upstreams, Helfer wie in tests/test_app.py.
//!
//! Der DB-Pool ist prozessweit (wie die Python-Suite eine DB pro Lauf): Jede Testdatei ist ein eigener Prozess mit
//! eigener Temp-DB; Tests innerhalb einer Datei teilen sie.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Once, OnceLock};

use axum::Router;
use llmrouter::state::AppState;

pub const TEST_SECRET: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // 40 Zeichen wie in tests/test_app.py
pub const PW: &str = "geheim1234";

static INIT: Once = Once::new();
static DB_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

/// Umgebung + DB einmal pro Prozess vorbereiten (vor dem ersten `config::get()`).
pub fn init_env() {
    INIT.call_once(|| {
        let dir = tempfile::Builder::new().prefix("lr-test-").tempdir().expect("tempdir").keep();
        let db = dir.join("t.db");
        // SAFETY: läuft einmalig vor jeder Konfigurationsnutzung, bevor Tests Threads starten, die die Umgebung lesen.
        unsafe {
            std::env::set_var("LR_DB_PATH", &db);
            std::env::set_var("LR_SECRET_KEY", TEST_SECRET);
            std::env::set_var("LR_SECURE_COOKIES", "0");
            std::env::set_var("LR_NO_BACKGROUND", "1");
        }
        let _ = tracing_subscriber::fmt().with_env_filter("warn").with_test_writer().try_init();
        DB_DIR.set(dir).ok();
        let cfg = llmrouter::config::get();
        llmrouter::db::init(&cfg.db_path).expect("db init");
        llmrouter::db::init_db().expect("init_db");
    });
}

pub fn db_dir() -> std::path::PathBuf {
    init_env();
    DB_DIR.get().cloned().unwrap_or_default()
}

/// Lokaler HTTP-Server (Fake-Upstream oder die App selbst).
pub struct FakeUpstream {
    pub addr: SocketAddr,
    pub base: String,
    task: tokio::task::JoinHandle<()>,
}

impl FakeUpstream {
    pub async fn spawn(router: Router) -> FakeUpstream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await;
        });
        FakeUpstream { addr, base: format!("http://{addr}"), task }
    }
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct TestApp {
    pub base_url: String,
    pub state: AppState,
    /// Client mit Cookie-Store, ohne automatisches Folgen von Redirects (wie `follow_redirects=False`)
    pub client: reqwest::Client,
    server: FakeUpstream,
}

fn mk_client(redirects: bool) -> reqwest::Client {
    let mut b = reqwest::Client::builder().cookie_store(true).no_proxy();
    if !redirects {
        b = b.redirect(reqwest::redirect::Policy::none());
    }
    b.build().expect("client")
}

impl TestApp {
    pub async fn spawn() -> TestApp {
        init_env();
        let state = AppState::new(llmrouter::config::get().clone());
        llmrouter::lifespan::startup(&state).await; // LR_NO_BACKGROUND → nur or_icons::apply()
        let server = FakeUpstream::spawn(llmrouter::app(state.clone())).await;
        TestApp { base_url: server.base.clone(), state, client: mk_client(false), server }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// Frischer Client (leerer Cookie-Store), optional mit Redirect-Folgen.
    pub fn new_client(&self, follow_redirects: bool) -> reqwest::Client {
        mk_client(follow_redirects)
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.client.get(self.url(path)).send().await.expect("GET")
    }

    pub async fn get_text(&self, path: &str) -> String {
        self.get(path).await.text().await.unwrap_or_default()
    }

    pub async fn post_form(&self, path: &str, form: &[(&str, &str)]) -> reqwest::Response {
        self.client.post(self.url(path)).form(form).send().await.expect("POST")
    }

    /// `csrf_of(html)`: Token aus `name="csrf" value="…"`.
    pub fn csrf_of(html: &str) -> Option<String> {
        let key = "name=\"csrf\" value=\"";
        let i = html.find(key)? + key.len();
        html[i..].split('"').next().map(String::from)
    }

    /// `signup(c, email)`: Cookies leeren, POST /signup.
    pub async fn signup(&self, email: &str, pw: &str) -> reqwest::Response {
        self.post_form("/signup", &[("email", email), ("password", pw), ("password2", pw)]).await
    }

    /// `login(c, email)` mit dem Standard-Passwort.
    pub async fn login(&self, email: &str) -> reqwest::Response {
        self.post_form("/login", &[("email", email), ("password", PW)]).await
    }

    /// `new_key(c)`: Key über /settings/keys anlegen → Roh-Key aus `<code id="nk">…</code>`.
    pub async fn new_key(&self) -> Option<String> {
        let t = Self::csrf_of(&self.get_text("/settings/keys").await)?;
        let html = self.post_form("/settings/keys", &[("csrf", &t), ("name", "t")]).await.text().await.ok()?;
        let key = "<code id=\"nk\">";
        let i = html.find(key)? + key.len();
        html[i..].split('<').next().map(String::from)
    }

    /// Authorization-Header für einen API-Key.
    pub fn bearer(key: &str) -> String {
        format!("Bearer {key}")
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        let _ = &self.server;
    }
}
