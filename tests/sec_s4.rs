//! Sicherheits-Tests S4 (R2-1, R2-3, R2-4, R2-7, R3-3, R3-6): serverseitig geladene URLs aus
//! Upstream-Antworten, Host-Erkennung per URL-Parsing, SVG-Icons, Bild-Ergebnis-Validierung.
//! Fake-Server laufen nur auf 127.0.0.1 (TLS mit eigener Test-CA, wo der alte Code https verlangte).
mod common;
#[path = "media_api/fix.rs"]
mod fix;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Json;
use axum::Router;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use common::FakeUpstream;
use llmrouter::db::{self};
use llmrouter::{billing_sync as bs, funds, security};
use serde_json::{Value, json};

/// Tests teilen DB + Env (LR_ALLOW_PRIVATE_FETCH) → seriell.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

static HITS: AtomicUsize = AtomicUsize::new(0);

/// Erste PEM-Sektion als DER (für rcgen-Ausgaben in Tests).
fn pem_first_der(pem: &str) -> Vec<u8> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect();
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).expect("base64")
}

/// Test-CA + Serverzertifikat (SAN 127.0.0.1) → (CA-PEM, Acceptor).
fn make_tls() -> (String, tokio_rustls::TlsAcceptor) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_kp = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name.push(DnType::CommonName, "Test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_kp).expect("ca cert");

    let leaf_kp = KeyPair::generate().expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("leaf params");
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.distinguished_name.push(DnType::CommonName, "127.0.0.1");
    let leaf = leaf_params.signed_by(&leaf_kp, &ca).expect("leaf cert");

    let cert = CertificateDer::from(pem_first_der(leaf.pem().as_str()));
    let pk8 = PrivatePkcs8KeyDer::from(pem_first_der(leaf_kp.serialize_pem().as_str()));
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(pk8))
        .expect("server cert");
    (ca.pem(), tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)))
}

/// TLS-Listener für axum::serve (Io = TLS-Stream).
struct TlsListener {
    inner: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((tcp, addr)) => match self.acceptor.accept(tcp).await {
                    Ok(stream) => return (stream, addr),
                    Err(_) => continue,
                },
                Err(_) => continue,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// HTTPS-Fake-Server auf 127.0.0.1 → (Basis-URL, JoinHandle).
async fn spawn_tls(router: Router, acceptor: tokio_rustls::TlsAcceptor) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        let _ = axum::serve(TlsListener { inner: listener, acceptor }, router).await;
    });
    (format!("https://127.0.0.1:{port}"), task)
}

// --- R2-1: fetch_bytes darf Loopback-Ergebnis-URLs aus Upstream-Antworten nicht laden ---------------

#[tokio::test]
async fn r2_1_fetch_bytes_blocks_loopback() {
    let _g = LOCK.lock().await;
    let (_ca, acceptor) = make_tls();
    let router = Router::new().route(
        "/secret",
        get(|| async {
            HITS.fetch_add(1, Ordering::SeqCst);
            "geheim"
        }),
    );
    let (base, _task) = spawn_tls(router, acceptor).await;
    HITS.store(0, Ordering::SeqCst);
    // Client, der das Test-Zertifikat akzeptiert (alter Code hat ihn benutzt).
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let got = llmrouter::media_direct::fetch_bytes(&client, &format!("{base}/secret"), 10_000).await;
    assert!(got.is_none(), "Loopback-Ergebnis-URL wurde geladen: {got:?}");
    assert_eq!(HITS.load(Ordering::SeqCst), 0, "Fake-Server wurde getroffen");
}

// --- R2-7: Host-Erkennung per URL-Parsing statt contains (billing_sync, funds) ---------------------

fn provider_row(name: &str, ty: &str, base: &str, billing: bool) -> i64 {
    db::ex("DELETE FROM providers WHERE name=?", &[&name]);
    let bill = billing.then(|| security::encrypt("sk-bill-s4"));
    db::ex(
        "INSERT INTO providers(name,label,type,base_url,api_key_enc,key_hint,enabled,created_at,billing_key_enc) VALUES(?,?,?,?,?,?,1,?,?)",
        &[&name, &name, &ty, &base, &security::encrypt("sk-s4"), &"…s4", &db::now(), &bill],
    )
}

#[tokio::test]
async fn r2_7_kind_evil_host_none() {
    let _g = LOCK.lock().await;
    common::init_env();
    let id = provider_row("s4-evil-oai", "openai", "https://evil.example/api.openai.com", true);
    let p = db::q1("SELECT * FROM providers WHERE id=?", &[&id]).expect("provider");
    assert!(bs::kind(Some(&p)).is_none(), "kind() darf evil.example nicht als OpenAI erkennen");
    // Echter OpenAI-Host bleibt erkannt.
    let id2 = provider_row("s4-real-oai", "openai", "https://api.openai.com/v1", true);
    let p2 = db::q1("SELECT * FROM providers WHERE id=?", &[&id2]).expect("provider");
    assert_eq!(bs::kind(Some(&p2)), Some(bs::Kind::OpenAi));
}

#[tokio::test]
async fn r2_7_funds_has_api_lookalike_false() {
    let _g = LOCK.lock().await;
    common::init_env();
    let id = provider_row("s4-evil-di", "openai", "https://deepinfra.com.evil.example/v1", false);
    let p = db::q1("SELECT * FROM providers WHERE id=?", &[&id]).expect("provider");
    assert!(!funds::has_api(&p), "funds::has_api darf deepinfra.com.evil.example nicht erkennen");
    let id2 = provider_row("s4-real-di", "openai", "https://api.deepinfra.com/v1", false);
    let p2 = db::q1("SELECT * FROM providers WHERE id=?", &[&id2]).expect("provider");
    assert!(funds::has_api(&p2));
}

// --- R2-4: Moderations-Provider nur bei echtem OpenAI-Host ----------------------------------------

#[tokio::test]
async fn r2_4_moderation_provider_evil_admin_wahl_none() {
    let _g = LOCK.lock().await;
    common::init_env();
    db::ex("DELETE FROM providers", &[]);
    provider_row("s4-evil-mod", "openai", "https://evil.example/api.openai.com", false);
    db::set_setting("gw_moderation_provider", "s4-evil-mod");
    let got = llmrouter::ext::gw_guard::moderation_provider(None);
    db::set_setting("gw_moderation_provider", "");
    assert!(got.is_none(), "Admin-Wahl mit evil-Host darf nicht als Moderations-Provider taugen");
}

// --- R3-3: SVG-Icons (Entity-Umgehung der Regex-Sperrliste) + Sandbox-CSP für /static/logos/orx ---

const PAGE_GUT: &str = r#"<div class="overflow-hidden rounded-full"><picture class="x"><img alt="Favicon for gutautor" src="/images/icons/Gut.svg"/></picture></div>"#;
const PAGE_BOESE: &str = r#"<div class="overflow-hidden rounded-full"><picture class="x"><img alt="Favicon for boeseautor" src="/images/icons/Boese.svg"/></picture></div>"#;
const SVG_OK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#123"/></svg>"##;
/// Umgehung der alten Regex-Sperrliste: javascript: per HTML-Entity geschrieben.
const SVG_BOESE_ENTITY: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"><a xlink:href="java&#115;cript:alert(1)"><text>x</text></a></svg>"#;

#[tokio::test]
async fn r3_3_or_icons_rejects_entity_svg() {
    let _g = LOCK.lock().await;
    common::init_env();
    // Test-Schalter: Fake-Icon-Server auf 127.0.0.1 darf benutzt werden.
    // SAFETY: nur in diesem Test (LOCK), wird unten wieder entfernt.
    unsafe { std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1") };
    let up = FakeUpstream::spawn(
        Router::new()
            .route("/gutautor", get(|| async { axum::response::Html(PAGE_GUT) }))
            .route("/boeseautor", get(|| async { axum::response::Html(PAGE_BOESE) }))
            .route("/images/icons/Gut.svg", get(|| async { ([(axum::http::header::CONTENT_TYPE, "image/svg+xml")], SVG_OK) }))
            .route("/images/icons/Boese.svg", get(|| async { ([(axum::http::header::CONTENT_TYPE, "image/svg+xml")], SVG_BOESE_ENTITY) })),
    )
    .await;
    *llmrouter::or_icons::OR_BASE.lock() = up.base.clone();
    *llmrouter::or_icons::PAGE_PAUSE.lock() = 0.0;
    db::ex("DELETE FROM models WHERE slug IN ('gutautor/m1','boeseautor/m1')", &[]);
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities) VALUES('gutautor/m1','Gut','gutautor',1,?,'text')",
        &[&db::now()],
    );
    db::ex(
        "INSERT INTO models(slug,name,author,enabled,created_at,output_modalities) VALUES('boeseautor/m1','Boese','boeseautor',1,?,'text')",
        &[&db::now()],
    );
    let client = reqwest::Client::builder().no_proxy().build().expect("client");
    let res = llmrouter::or_icons::refresh(&client).await;
    assert!(llmrouter::logos::logo_file(Some("gutautor"), true).is_some(), "gutes SVG muss gespeichert werden: {res:?}");
    assert!(llmrouter::logos::logo_file(Some("boeseautor"), true).is_none(), "Entity-SVG muss verworfen werden");
    unsafe { std::env::remove_var("LR_ALLOW_PRIVATE_FETCH") };
    *llmrouter::or_icons::OR_BASE.lock() = "https://openrouter.ai".into();
    *llmrouter::or_icons::PAGE_PAUSE.lock() = 1.0;
}

#[tokio::test]
async fn r3_3_orx_sandbox_csp() {
    let _g = LOCK.lock().await;
    let app = common::TestApp::spawn().await;
    let dir = llmrouter::or_icons::dir();
    std::fs::create_dir_all(&dir).expect("dir");
    // Nur {20 Hex}.{endung} wird ausgeliefert (H2) – SHA-Name wie beim Speichern.
    let probe = "a87cba1d08bc5397e7f4.svg";
    std::fs::write(dir.join(probe), b"<svg xmlns='http://www.w3.org/2000/svg'/>").expect("write");
    let r = app.get(&format!("/static/logos/orx/{probe}")).await;
    assert_eq!(r.status(), 200);
    let csp = r.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(csp.contains("sandbox") && csp.contains("default-src 'none'"), "CSP fehlt oder zu weich: {csp}");
    let nosniff = r.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert_eq!(nosniff, "nosniff");
}

// --- R3-6: Bild-Ergebnisse validieren (url nur https, media_type nur Allowlist) ---------------------

#[tokio::test]
async fn r3_6_images_validates_url_and_media_type() {
    let _g = LOCK.lock().await;
    fix::clean();
    let fake = FakeUpstream::spawn(Router::new().route(
        "/or/api/v1/images",
        post(|_h: HeaderMap, Json(_b): Json<Value>| async move {
            axum::Json(json!({
                "data": [{"b64_json": "aGVsbG8=", "url": "javascript:alert(1)", "media_type": "x\";base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="}],
                "usage": {"cost": 0.01}
            }))
        }),
    ))
    .await;
    let pid = fix::provider("s4-or", "OpenRouter", "openrouter", &format!("{}/or/api/v1", fake.base), "sk-s4", Some(5.5));
    let mid = fix::model("acme/img-gen", "image");
    fix::mroute(mid, pid, "acme/img-gen@together", &json!({"kind": "image", "items": [{"billable": "output_image", "unit": "image", "variant": null, "price": 0.0211}]}));
    let env = fix::Env::new("s4-img@example.org").await;
    let r = env.post("/v1/images", &json!({"model": "acme/img-gen", "prompt": "Fuchs"})).await;
    assert_eq!(r.status().as_u16(), 200);
    let j: Value = r.json().await.expect("json");
    let d = &j["data"][0];
    let url = d["url"].as_str().unwrap_or("");
    assert!(!url.contains("javascript:"), "javascript-url durchgereicht: {url}");
    let mt = d["media_type"].as_str().unwrap_or("");
    assert!(["image/png", "image/jpeg", "image/webp", "image/gif"].contains(&mt), "media_type aus Allowlist: {mt}");
}

// --- R2-1 (Fortsetzung): Redirect-Hop, Erfolgsfall, Streaming-Limit --------------------------------

fn set_fetch_env(ca_pem: &str) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().expect("tempfile");
    use std::io::Write;
    let _ = f.write_all(ca_pem.as_bytes());
    let _ = f.flush();
    // SAFETY: nur in diesem Test (LOCK), wird unten wieder entfernt.
    unsafe {
        std::env::set_var("LR_ALLOW_PRIVATE_FETCH", "1");
        std::env::set_var("LR_FETCH_CA", f.path());
    }
    f
}

fn clear_fetch_env() {
    // SAFETY: nur in diesem Test (LOCK).
    unsafe {
        std::env::remove_var("LR_ALLOW_PRIVATE_FETCH");
        std::env::remove_var("LR_FETCH_CA");
    }
}

#[tokio::test]
async fn r2_1_fetch_redirect_to_private_blocked() {
    let _g = LOCK.lock().await;
    let (ca, acceptor) = make_tls();
    let router = Router::new()
        .route(
            "/red",
            get(|| async {
                HITS.fetch_add(1, Ordering::SeqCst);
                (
                    [(
                        axum::http::header::LOCATION,
                        "https://169.254.169.254/latest/meta-data/",
                    )],
                    axum::http::StatusCode::FOUND,
                )
            }),
        )
        .route(
            "/img",
            get(|| async {
                HITS.fetch_add(1, Ordering::SeqCst);
                ([(axum::http::header::CONTENT_TYPE, "image/png")], "PNGDATA")
            }),
        )
        .route(
            "/big",
            get(|| async { "x".repeat(100_000) }),
        );
    let (base, _task) = spawn_tls(router, acceptor).await;
    let _caf = set_fetch_env(&ca);
    let client = reqwest::Client::new();
    // Redirect auf die Metadaten-IP muss je Hop abgelehnt werden.
    HITS.store(0, Ordering::SeqCst);
    let got = llmrouter::media_direct::fetch_bytes(&client, &format!("{base}/red"), 10_000).await;
    assert!(got.is_none(), "Redirect auf 169.254.169.254 wurde gefolgt: {got:?}");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "nur der erste Hop darf getroffen werden");
    // Erfolgsfall: https-Fake mit Test-CA lädt.
    let got = llmrouter::media_direct::fetch_bytes(&client, &format!("{base}/img"), 10_000).await;
    assert_eq!(got.map(|(b, ct)| (String::from_utf8_lossy(&b).into_owned(), ct)), Some(("PNGDATA".into(), "image/png".into())));
    // Streaming-Limit: 100 kB bei Limit 1000 → None (Abbruch beim Lesen, nicht danach).
    let got = llmrouter::media_direct::fetch_bytes(&client, &format!("{base}/big"), 1_000).await;
    assert!(got.is_none(), "überlange Antwort muss verworfen werden");
    clear_fetch_env();
}

// --- R2-3: Video-Content – keine Provider-Header an fremden Host, private Ziele gesperrt -----------

static VID_AUTH: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static VID_HITS: AtomicUsize = AtomicUsize::new(0);

#[tokio::test]
async fn r2_3_video_content_headers_only_to_provider_host() {
    let _g = LOCK.lock().await;
    let (ca, acceptor) = make_tls();
    let fake = spawn_tls(
        Router::new().route(
            "/vid",
            get(|h: HeaderMap| async move {
                VID_HITS.fetch_add(1, Ordering::SeqCst);
                *VID_AUTH.lock().unwrap() = h.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
                "VIDEOBYTES"
            }),
        ),
        acceptor,
    )
    .await;
    let base = fake.0.clone();

    fix::clean();
    let pid = fix::provider("s4-di", "DeepInfra", "openai", "https://api.deepinfra.com/v1", "sk-di-s4", None);
    let mid = fix::model("acme/vid", "video");
    let rid = fix::mroute(mid, pid, "acme/vid", &json!({"api": "deepinfra", "kind": "video"}));
    let env = fix::Env::new("s4-vid@example.org").await;
    db::ex(
        "INSERT INTO videos(id,user_id,model,route_id,upstream_id,status,result_url,created_at,booked) VALUES('vid_s4',?,'acme/vid',?,'di-s4x','completed',?, ?,0)",
        &[&env.uid, &rid, &format!("{base}/vid"), &db::now()],
    );

    // Ohne Test-Schalter: Loopback-Ergebnis-URL wird gar nicht erst geladen.
    VID_HITS.store(0, Ordering::SeqCst);
    let r = env.http.get(env.app.url("/v1/videos/vid_s4/content")).bearer_auth(&env.key).send().await.expect("GET");
    assert_eq!(r.status().as_u16(), 410);
    assert_eq!(VID_HITS.load(Ordering::SeqCst), 0, "Fake-Server darf nicht getroffen werden");

    // Mit Test-Schalter (Fake-Server): Inhalt kommt, aber OHNE Provider-Header (fremder Host).
    let _caf = set_fetch_env(&ca);
    *VID_AUTH.lock().unwrap() = Some("UNSET".into());
    let r = env.http.get(env.app.url("/v1/videos/vid_s4/content")).bearer_auth(&env.key).send().await.expect("GET");
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().await.unwrap_or_default(), "VIDEOBYTES");
    assert_eq!(VID_AUTH.lock().unwrap().as_deref(), None, "Provider-Authorization darf nicht an fremden Host gehen");
    clear_fetch_env();
}
