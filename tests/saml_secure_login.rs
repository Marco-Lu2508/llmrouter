//! Vollständiger SP-initiierter SAML-Login mit `LR_SECURE_COOKIES=1` (Produktionsmodus) und echter RSA-Signatur.
//! Eigene Testdatei, weil die Cookie-Einstellung prozessweit gilt.
use std::io::Read;
use std::net::SocketAddr;
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use llmrouter::db;
use sha2::{Digest, Sha256};

const ACS: &str = "https://sp.example.org/auth/saml/acs";
const SP: &str = "https://sp.example.org/auth/saml/metadata";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Cookie so annehmen, wie es ein Browser täte (RFC 6265bis, `__Host-`-Regeln). Liefert `name=wert`.
fn browser_accepts(set_cookie: &str) -> Option<String> {
    let mut it = set_cookie.split(';').map(str::trim);
    let pair = it.next()?.to_string();
    let attrs: Vec<String> = it.map(str::to_ascii_lowercase).collect();
    let has = |a: &str| attrs.iter().any(|x| x == a);
    if pair.starts_with("__Host-") && !(has("secure") && has("path=/") && !attrs.iter().any(|a| a.starts_with("domain="))) {
        return None;
    }
    Some(pair)
}

fn cookies(r: &reqwest::Response) -> Vec<String> {
    r.headers().get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_string()).collect()
}

/// Signierte Antwort; das XML steht bereits in Exclusive-C14N-Form, daher sind Text und Digest-Eingabe gleich.
fn response(kp: &aws_lc_rs::signature::RsaKeyPair, irt: &str, id: &str, email: &str) -> String {
    let t = |s: i64| (chrono::Utc::now() + chrono::Duration::seconds(s)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let head = format!(r#"<saml:Assertion xmlns:saml="{SAML}" ID="{id}" IssueInstant="{}" Version="2.0"><saml:Issuer>https://idp.example.org</saml:Issuer>"#, t(0));
    let tail = format!(
        r#"<saml:Subject><saml:NameID>{email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{irt}" NotOnOrAfter="{exp}" Recipient="{ACS}"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{nb}" NotOnOrAfter="{exp}"><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>"#,
        exp = t(300),
        nb = t(-60)
    );
    let digest = B64.encode(Sha256::digest(format!("{head}{tail}")));
    let si = format!(
        r##"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
    );
    let canon = format!(r#"<ds:SignedInfo xmlns:ds="{DS}">{si}"#);
    let mut sig = vec![0; kp.public_modulus_len()];
    kp.sign(&aws_lc_rs::signature::RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), canon.as_bytes(), &mut sig).unwrap();
    let xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{ACS}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{head}<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo>{si}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>{tail}</samlp:Response>"#,
        B64.encode(sig)
    );
    B64.encode(xml)
}

#[tokio::test]
async fn login_works_with_host_prefixed_cookies() {
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: einziger Test dieses Prozesses, vor jeder Konfigurationsnutzung.
    unsafe {
        std::env::set_var("LR_DB_PATH", dir.path().join("t.db"));
        std::env::set_var("LR_SECRET_KEY", "x".repeat(40));
        std::env::set_var("LR_SECURE_COOKIES", "1");
        std::env::set_var("LR_NO_BACKGROUND", "1");
    }
    let cfg = llmrouter::config::get();
    db::init(&cfg.db_path).unwrap();
    db::init_db().unwrap();

    let (key, crt) = (dir.path().join("k.pem"), dir.path().join("c.pem"));
    let ok = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=idp", "-keyout"])
        .arg(&key).arg("-out").arg(&crt).output().unwrap().status.success();
    assert!(ok, "openssl");
    let pem = std::fs::read_to_string(&key).unwrap();
    let der = B64.decode(pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>()).unwrap();
    let kp = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = llmrouter::app(llmrouter::state::AppState::new(cfg.clone()));
    tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await });
    let cl = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).no_proxy().build().unwrap();

    let uid = db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES('saml@example.org',?,'admin',1,1,?)",
        &[&llmrouter::security::hash_password("geheim1234"), &db::now()],
    );

    // Einrichtung über das Admin-Formular, inklusive Zertifikat als PEM
    let r = cl.post(format!("{base}/login")).form(&[("email", "saml@example.org"), ("password", "geheim1234")]).send().await.unwrap();
    let sess = cookies(&r).iter().find_map(|c| browser_accepts(c)).expect("Session-Cookie");
    let html = cl.get(format!("{base}/admin/enterprise")).header("cookie", &sess).send().await.unwrap().text().await.unwrap();
    let csrf = html.split("name=\"csrf\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let cert = std::fs::read_to_string(&crt).unwrap();
    let save = async |cert: &str| {
        cl.post(format!("{base}/admin/enterprise"))
            .header("cookie", &sess)
            .form(&[("csrf", csrf.as_str()), ("saml_sp_entity_id", SP), ("saml_acs_url", ACS), ("saml_idp_sso_url", "https://idp.example.org/sso"),
                    ("saml_idp_entity_id", "https://idp.example.org"), ("saml_idp_cert", cert), ("stripe_webhook_secret", "whsec-geheim")])
            .send().await.unwrap()
    };
    assert_eq!(save("kein zertifikat").await.status().as_u16(), 400);
    let r = save(&cert).await;
    assert_eq!(r.status().as_u16(), 200);
    assert!(!r.text().await.unwrap().contains("whsec-geheim"), "Geheimnisse nie zurückgeben");
    let enc = db::get_setting("stripe_webhook_secret_enc");
    assert_ne!(enc, "whsec-geheim");
    assert_eq!(llmrouter::security::decrypt(Some(&enc)), "whsec-geheim");

    // Login starten: das Cookie muss die Browser-Regeln überstehen
    let start = async || {
        let r = cl.get(format!("{base}/auth/saml/login")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 307);
        let bind = cookies(&r).iter().find_map(|c| browser_accepts(c)).expect("Browser verwirft das SAML-Cookie");
        let loc = url::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        let req = loc.query_pairs().find(|(k, _)| k == "SAMLRequest").unwrap().1.into_owned();
        let mut xml = String::new();
        flate2::read::DeflateDecoder::new(&B64.decode(req).unwrap()[..]).read_to_string(&mut xml).unwrap();
        (bind, xml.split(" ID=\"").nth(1).unwrap().split('"').next().unwrap().to_string())
    };
    let finish = async |cookie: Option<&str>, resp: &str| {
        let mut rb = cl.post(format!("{base}/auth/saml/acs")).header("origin", "https://idp.example.org").form(&[("SAMLResponse", resp), ("RelayState", "/models")]);
        if let Some(c) = cookie {
            rb = rb.header("cookie", c);
        }
        rb.send().await.unwrap()
    };

    let (bind, irt) = start().await;
    let resp = response(&kp, &irt, "_a1", "saml@example.org");
    assert_eq!(finish(None, &resp).await.status().as_u16(), 401, "ohne Browser-Bindung kein Login");
    let r = finish(Some(&bind), &resp).await;
    let (st, set) = (r.status().as_u16(), cookies(&r));
    assert_eq!(st, 303, "{}", r.text().await.unwrap());
    assert!(set.iter().any(|c| c.starts_with("__Host-lr_s=") && browser_accepts(c).is_some()), "{set:?}");
    assert!(set.iter().any(|c| c.contains("saml") && c.contains("Max-Age=0") && browser_accepts(c).is_some()), "Bindungs-Cookie wird gelöscht: {set:?}");
    assert_eq!(finish(Some(&bind), &resp).await.status().as_u16(), 401, "Replay");

    // Mit 2FA: Challenge statt Session, Bindungs-Cookie trotzdem weg
    db::ex("INSERT INTO user_totp(user_id, secret_enc, enabled, created_at) VALUES(?,?,1,?)", &[&uid, &llmrouter::security::encrypt("JBSWY3DPEHPK3PXP"), &db::now()]);
    let (bind, irt) = start().await;
    let r = finish(Some(&bind), &response(&kp, &irt, "_a2", "saml@example.org")).await;
    assert_eq!(r.headers()["location"], "/login/2fa");
    assert!(cookies(&r).iter().any(|c| c.contains("saml") && c.contains("Max-Age=0")));
    assert!(!cookies(&r).iter().any(|c| c.starts_with("__Host-lr_s=")));
}
