//! Regressionstests: Zahlungen, Weiterleitungen, SAML-Varianten, Einmal-Kennungen, MCP-Besitz, PII-Tresor, Oberfläche.
mod common;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use common::{TestApp, init_env};
use hmac::{Hmac, KeyInit, Mac};
use llmrouter::db::{self, RowExt};
use llmrouter::ext::v3::{a2a, once, output_guard, passkeys, pii_vault, saml, wasm_sandbox};
use llmrouter::security;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384, Sha512};

fn mkuser(email: &str, role: &str) -> i64 {
    db::ex(
        "INSERT INTO users(email, pw_hash, role, active, exempt, created_at) VALUES(?,?,?,1,1,?)",
        &[&email, &security::hash_password(common::PW), &role, &db::now()],
    )
}

// ---- Zahlungen ----

async fn sepa(app: &TestApp, xml: &str) -> (u16, Value) {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(b"hard-sepa").unwrap();
    mac.update(xml.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    let r = reqwest::Client::new().post(app.url("/api/v1/webhooks/sepa")).header("x-lr-signature", sig).body(xml.to_string()).send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}

#[tokio::test]
async fn sepa_redelivery_and_partial_files_never_double_credit() {
    init_env();
    let app = TestApp::spawn().await;
    db::set_setting("sepa_webhook_secret_enc", &security::encrypt("hard-sepa"));
    db::set_setting("webhook_require_timestamp", "0");
    let uid = mkuser("sepa@example.org", "user");
    let ntry = |amt: &str, note: &str| {
        format!(
            "<Ntry><Amt Ccy=\"USD\">{amt}</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-12-01</Dt></BookgDt><AddtlNtryInf>{note}</AddtlNtryInf>\
             <NtryDtls><TxDtls><RmtInf><Ustrd>LR-UID-{uid}</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry>"
        )
    };
    let doc = |e: &[String]| format!("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.02\"><BkToCstmrStmt><Stmt>{}</Stmt></BkToCstmrStmt></Document>", e.concat());
    let sum = || db::q1("SELECT COUNT(*) n, COALESCE(SUM(amount_usd),0) s FROM payment_events WHERE user_id=?", &[&uid]).map(|r| (r.i64("n"), r.f64("s"))).unwrap();

    // Ohne jede Bankreferenz, zwei davon völlig gleich: alle drei zählen, jede genau einmal
    let file = doc(&[ntry("5.00", "a"), ntry("5.00", "a"), ntry("7.00", "b")]);
    let (st, j) = sepa(&app, &file).await;
    assert_eq!((st, &j["entries"]), (200, &json!(3)), "{j}");
    for _ in 0..2 {
        let (st, j) = sepa(&app, &file).await;
        assert_eq!((st, &j["entries"], &j["duplicates"]), (200, &json!(0), &json!(3)), "{j}");
    }
    assert_eq!(sum(), (3, 17.0));
    // Andere Datei mit einer schon gebuchten Zahlung davor
    let (_, j) = sepa(&app, &doc(&[ntry("9.00", "c"), ntry("7.00", "b")])).await;
    assert_eq!((&j["entries"], &j["duplicates"]), (&json!(1), &json!(1)), "{j}");
    assert_eq!(sum(), (4, 26.0));
    // Dritter Eintrag unzulässig: Die ganze Datei wird abgelehnt, auch die gültigen davor
    let (st, _) = sepa(&app, &doc(&[ntry("1.00", "d"), ntry("2.00", "e"), ntry("999999.00", "f")])).await;
    assert_eq!((st, sum()), (400, (4, 26.0)));
}

/// Eine echte Referenz hinter einem NOTPROVIDED zählt, und Buchungen unter der früheren Kennung werden wiedererkannt.
#[tokio::test]
async fn sepa_uses_the_first_real_reference() {
    init_env();
    let app = TestApp::spawn().await;
    db::set_setting("sepa_webhook_secret_enc", &security::encrypt("hard-sepa"));
    db::set_setting("webhook_require_timestamp", "0");
    let uid = mkuser("sepa-ref@example.org", "user");
    let doc = |acct: &str, tx: &str, day: &str| {
        format!(
            "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.02\"><BkToCstmrStmt><Stmt><Ntry><Amt Ccy=\"USD\">5.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>{day}</Dt></BookgDt>\
             <AcctSvcrRef>{acct}</AcctSvcrRef><NtryDtls><TxDtls><Refs>{tx}</Refs><RmtInf><Ustrd>LR-UID-{uid}</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Stmt></BkToCstmrStmt></Document>"
        )
    };
    let n = |j: &Value| (j["entries"].as_i64(), j["duplicates"].as_i64());
    for acct in ["NOTPROVIDED", "", " notprovided "] {
        let id = format!("<TxId>hard-tx-{}</TxId>", acct.len());
        assert_eq!(n(&sepa(&app, &doc(acct, &id, "2026-12-02")).await.1), (Some(1), Some(0)), "{acct:?}");
        // gleiche Zahlung, anderer Auszug
        assert_eq!(n(&sepa(&app, &doc(acct, &id, "2026-12-03")).await.1), (Some(0), Some(1)), "{acct:?}");
    }
    assert!(db::q1("SELECT 1 FROM payment_events WHERE event_id='sepa:hard-tx-11'", &[]).is_some());
    // Bisher unter der Inhalts-Kennung gebucht (ohne TxId entsteht genau diese)
    assert_eq!(n(&sepa(&app, &doc("NOTPROVIDED", "", "2026-12-04")).await.1), (Some(1), Some(0)));
    assert_eq!(n(&sepa(&app, &doc("NOTPROVIDED", "<TxId>hard-tx-neu</TxId>", "2026-12-04")).await.1), (Some(0), Some(1)));
}

// ---- A2A-Streams ----

#[test]
fn agent_streams_are_checked_across_events() {
    init_env();
    let guard = |t: &str| a2a::guard_events(t, &Default::default());
    // Ausgeschaltet: unverändert
    db::set_setting("output_guardrails_on", "0");
    let raw = ": hi\r\ndata: \"hello\"\r\n\r\n";
    assert_eq!(guard(raw).unwrap(), raw);
    db::set_setting("output_guardrails_on", "1");
    let ev = |t: &str| format!("data: {}\n\n", json!({"kind": "text", "text": t}));
    let texts = |s: &str| -> Vec<String> {
        s.lines().filter_map(|l| l.strip_prefix("data: ")).map(|d| serde_json::from_str::<Value>(d).unwrap()["text"].as_str().unwrap().to_string()).collect()
    };

    // JSON bleibt gültig und unverändert, auch Zeichenketten und Zahlenformat
    let same = "event: message\nid: 7\ndata: \"hello\"\n\ndata: {\"b\":1.0,  \"a\":\"x\"}\n\ndata: [DONE]\n\n";
    assert_eq!(guard(same).unwrap(), same);
    assert_eq!(guard("data: \"a@example.org\"\n\n").unwrap(), "data: \"[EMAIL]\"\n\n");

    // Verteilt auf zwei und auf viele Events
    let out = guard(&(ev("Konto DE89 3704 ") + &ev("0044 0532 0130 00 danke"))).unwrap();
    assert_eq!(texts(&out), ["Konto [IBAN]", " danke"]);
    let chars: String = "x a.b@example.org y".chars().map(|c| ev(&c.to_string())).collect();
    let out = texts(&guard(&chars).unwrap()).concat();
    assert!(out.starts_with("x [EMAIL]") && out.ends_with(" y") && !out.contains("a.b@"), "{out}");
    // Vollständige Adresse am Ende eines Events: Das nächste Wort bleibt stehen
    assert_eq!(texts(&guard(&(ev("an a@example.org") + &ev("Danke"))).unwrap()), ["an [EMAIL]", "Danke"]);
    // Reiner Text, mehrere data-Zeilen und \r als Zeilenende
    let out = guard("data: DE89 3704 \r\rdata: 0044 0532 0130 00\r\r").unwrap();
    assert!(out.contains("[IBAN]") && !out.contains("0532"), "{out}");

    // Kommentare, unbekannte Felder und auffällige Kennungen kommen nicht durch
    let out = guard(": a@example.org\nfoo: a@example.org\nid: a@example.org\nevent: a b\nretry: 500\ndata: 1\n\n").unwrap();
    assert_eq!(out, "retry: 500\ndata: 1\n\n");

    // Auch in einer einzelnen JSON-Antwort, und hinter der ersten Million Zeichen
    let mut v = json!({"parts": [{"text": "DE89 3704 "}, {"text": "0044 0532 0130 00"}], "id": "a@example.org"});
    output_guard::check_json(&mut v, &Default::default()).unwrap();
    assert_eq!(v, json!({"parts": [{"text": "[IBAN]"}, {"text": ""}], "id": "a@example.org"}));
    let mut v = json!({"text": format!("{} a@example.org", "ä ".repeat(600_000))});
    output_guard::check_json(&mut v, &Default::default()).unwrap();
    assert!(v["text"].as_str().unwrap().ends_with("ä  [EMAIL]"));

    // Modus „sperren“
    db::set_setting("output_guardrails_pii_mode", "block");
    let blocked = guard(&(ev("DE89 3704 ") + &ev("0044 0532 0130 00")));
    db::set_setting("output_guardrails_pii_mode", "");
    db::set_setting("output_guardrails_on", "0");
    assert_eq!(blocked, Err("pii_output".to_string()));
}

// ---- Weiterleitungen und Formulare ----

#[tokio::test]
async fn redirects_stay_on_site_and_forms_need_a_token() {
    init_env();
    let app = TestApp::spawn().await;
    // Rohe Anfrage: HTTP-Bibliotheken würden den Backslash selbst umschreiben
    let raw = async |path: &str| {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(app.url("").trim_start_matches("http://").trim_end_matches('/')).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut b = Vec::new();
        s.read_to_end(&mut b).await.unwrap();
        String::from_utf8_lossy(&b).to_ascii_lowercase()
    };
    for p in ["/\\evil.example", "//evil.example", "/\\\\evil.example", "/%5Cevil.example"] {
        let r = raw(p).await;
        let loc = r.lines().find(|l| l.starts_with("location:")).unwrap_or("");
        assert!(!loc.contains('\\') && !loc.contains("//"), "{p}: {loc}");
    }
    assert!(raw("/someone").await.contains("location: /someone/"));

    mkuser("form@example.org", "admin");
    assert_eq!(app.login("form@example.org").await.status().as_u16(), 303);
    // Weder Origin noch Sec-Fetch-Site noch Token
    let r = app.client.post(app.url("/settings/account")).form(&[("name", "x")]).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    // Login-Pflicht gilt für jede Methode
    db::set_setting("login_required", "1");
    let r = app.new_client(false).post(app.url("/nirgends/x")).body("x").send().await.unwrap();
    db::set_setting("login_required", "0");
    assert_eq!((r.status().as_u16(), r.headers()["location"].to_str().unwrap()), (303, "/login"));
}

// ---- SAML ----

const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const MORE: &str = "http://www.w3.org/2001/04/xmldsig-more#";
const ACS: &str = "https://sp.example.org/auth/saml/acs";

type Sign<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;

/// Signiert `head` + `tail` (bereits kanonisch) und setzt die Signatur dazwischen.
fn sign_xml(head: &str, tail: &str, id: &str, alg: &str, sha: u32, sign: Sign) -> String {
    let body = format!("{head}{tail}");
    let (dalg, digest) = match sha {
        256 => ("http://www.w3.org/2001/04/xmlenc#sha256".to_string(), Sha256::digest(&body).to_vec()),
        384 => (format!("{MORE}sha384"), Sha384::digest(&body).to_vec()),
        _ => ("http://www.w3.org/2001/04/xmlenc#sha512".to_string(), Sha512::digest(&body).to_vec()),
    };
    let c14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
    let si = format!(
        r##"<ds:CanonicalizationMethod Algorithm="{c14n}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="{MORE}{alg}"></ds:SignatureMethod><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="{DS}enveloped-signature"></ds:Transform><ds:Transform Algorithm="{c14n}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="{dalg}"></ds:DigestMethod><ds:DigestValue>{}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##,
        B64.encode(digest)
    );
    let sig = sign(format!(r#"<ds:SignedInfo xmlns:ds="{DS}">{si}"#).as_bytes());
    format!(r#"{head}<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo>{si}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>{tail}"#, B64.encode(sig))
}

fn stamp(s: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(s)).format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn assertion_parts(email: &str) -> (String, String) {
    (
        format!(r#"<saml:Assertion xmlns:saml="{SAML}" ID="as1" IssueInstant="{}" Version="2.0"><saml:Issuer>https://idp.example.org</saml:Issuer>"#, stamp(0)),
        format!(
            r#"<saml:Subject><saml:NameID>{email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="rq1" NotOnOrAfter="{e}" Recipient="{ACS}"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{nb}" NotOnOrAfter="{e}"><saml:AudienceRestriction><saml:Audience>sp</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion>"#,
            e = stamp(300),
            nb = stamp(-60)
        ),
    )
}

/// Response, bei der nur die Antwort selbst signiert ist (Attribute und Namensräume in kanonischer Reihenfolge).
fn signed_response(email: &str, alg: &str, sha: u32, sign: Sign) -> String {
    let (h, t) = assertion_parts(email);
    let head = format!(r#"<samlp:Response xmlns:samlp="{SAMLP}" Destination="{ACS}" ID="rs1">"#);
    let tail = format!(r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>{h}{t}</samlp:Response>"#);
    sign_xml(&head, &tail, "rs1", alg, sha, sign)
}

fn rsa() -> &'static signature::RsaKeyPair {
    static K: std::sync::OnceLock<signature::RsaKeyPair> = std::sync::OnceLock::new();
    K.get_or_init(|| signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap())
}

fn rsa_sign(alg: &'static dyn signature::RsaEncoding, m: &[u8]) -> Vec<u8> {
    let mut sig = vec![0; rsa().public_modulus_len()];
    rsa().sign(alg, &SystemRandom::new(), m, &mut sig).unwrap();
    sig
}

/// `SubjectPublicKeyInfo` für P-256.
fn p256_spki(point: &[u8]) -> Vec<u8> {
    let mut d = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    d.extend_from_slice(point);
    d
}

#[test]
fn saml_accepts_signed_responses_and_modern_algorithms() {
    init_env();
    let key = rsa().public_key().as_ref();
    let ok = |xml: &str, key: &[u8]| saml::verify_assertion(xml, key, "sp", ACS, db::now());
    let s256: Sign = &|m| rsa_sign(&signature::RSA_PKCS1_SHA256, m);
    let s384: Sign = &|m| rsa_sign(&signature::RSA_PKCS1_SHA384, m);
    let s512: Sign = &|m| rsa_sign(&signature::RSA_PKCS1_SHA512, m);
    for (alg, sha, s) in [("rsa-sha256", 256, s256), ("rsa-sha384", 384, s384), ("rsa-sha512", 512, s512)] {
        let xml = signed_response("a@example.org", alg, sha, s);
        let v = ok(&xml, key).unwrap_or_else(|e| panic!("{alg}: {e}"));
        assert_eq!((v.name_id.as_str(), v.issuer.as_deref()), ("a@example.org", Some("https://idp.example.org")));
        assert!(ok(&xml.replace("a@example.org", "admin@example.org"), key).is_err(), "{alg}: veränderte Antwort");
    }
    let ec = signature::EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let spki = p256_spki(ec.public_key().as_ref());
    assert!(saml::normalize_idp_key(&B64.encode(&spki)).is_ok());
    let xml = signed_response("a@example.org", "ecdsa-sha256", 256, &|m| ec.sign(&SystemRandom::new(), m).unwrap().as_ref().to_vec());
    assert!(ok(&xml, &spki).is_ok(), "{:?}", ok(&xml, &spki).err());
    assert!(ok(&xml, key).is_err(), "falsche Schlüsselart");

    // Eine zweite, unsignierte Assertion oder eine ungültig signierte innere Assertion hilft nicht
    let (h, t) = assertion_parts("evil@example.org");
    let good = signed_response("a@example.org", "rsa-sha256", 256, s256);
    assert!(ok(&good.replace("</samlp:Response>", &format!("{h}{t}</samlp:Response>")), key).is_err());
    let inner = sign_xml(&h, &t, "as1", "rsa-sha256", 256, &|_| vec![7; 256]);
    let head = format!(r#"<samlp:Response xmlns:samlp="{SAMLP}" Destination="{ACS}" ID="rs1">"#);
    let status = r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>"#;
    assert!(ok(&format!("{head}{status}{inner}</samlp:Response>"), key).is_err());
    assert!(ok(&format!("{head}{status}{h}{t}</samlp:Response>"), key).is_err(), "ganz ohne Signatur");
}

#[test]
fn saml_logout_needs_destination_and_a_recent_timestamp() {
    init_env();
    const SLO: &str = "https://sp.example.org/auth/saml/slo";
    let key = rsa().public_key().as_ref();
    let check = |attrs: &str| {
        let head = format!(r#"<samlp:LogoutRequest xmlns:samlp="{SAMLP}" {attrs}><saml:Issuer xmlns:saml="{SAML}">idp</saml:Issuer>"#);
        let tail = format!(r#"<saml:NameID xmlns:saml="{SAML}">a@example.org</saml:NameID></samlp:LogoutRequest>"#);
        let xml = sign_xml(&head, &tail, "lr1", "rsa-sha256", 256, &|m| rsa_sign(&signature::RSA_PKCS1_SHA256, m));
        saml::verify_logout_request(&xml, key, "idp", Some(SLO), db::now()).map(|r| r.1)
    };
    let (now, soon, old) = (stamp(0), stamp(120), stamp(-3600));
    assert_eq!(check(&format!(r#"Destination="{SLO}" ID="lr1" IssueInstant="{now}" NotOnOrAfter="{soon}""#)).as_deref(), Ok("a@example.org"));
    assert!(check(&format!(r#"Destination="{SLO}" ID="lr1" IssueInstant="{now}""#)).is_ok(), "NotOnOrAfter ist optional");
    assert!(check(&format!(r#"ID="lr1" IssueInstant="{now}" NotOnOrAfter="{soon}""#)).is_err(), "ohne Destination");
    assert!(check(&format!(r#"Destination="https://other.example.org/slo" ID="lr1" IssueInstant="{now}""#)).is_err());
    assert!(check(&format!(r#"Destination="{SLO}" ID="lr1" IssueInstant="{old}""#)).is_err(), "alte Abmeldung");
    assert!(check(&format!(r#"Destination="{SLO}" ID="lr1""#)).is_err(), "ohne Zeitangabe");
}

// ---- IdP-JWT ----

#[test]
fn idp_jwt_accepts_common_algorithms_and_a_trailing_slash() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
    use llmrouter::ext::v3::idp_jwt;
    init_env();
    let ec = signature::EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let point = ec.public_key().as_ref();
    let claims = json!({"iss": "https://idp.example.org", "aud": "router", "exp": db::now() + 60.0, "email": "a@example.org", "email_verified": true});
    let token = |alg: &str, kid: &str, sign: Sign| {
        let msg = format!("{}.{}", B64U.encode(json!({"alg": alg, "kid": kid}).to_string()), B64U.encode(claims.to_string()));
        format!("{msg}.{}", B64U.encode(sign(msg.as_bytes())))
    };
    // RSA-Schlüssel aus PKCS#1 zerlegen: SEQUENCE { INTEGER n (257 Bytes mit führender 0), INTEGER e }
    let der = rsa().public_key().as_ref();
    let jwks = json!({"keys": [
        {"kty": "EC", "crv": "P-256", "kid": "ec", "x": B64U.encode(&point[1..33]), "y": B64U.encode(&point[33..])},
        {"kty": "RSA", "kid": "rsa", "n": B64U.encode(&der[9..265]), "e": B64U.encode(&der[267..])},
        {"kty": "RSA", "kid": "nur256", "alg": "RS256", "n": B64U.encode(&der[9..265]), "e": B64U.encode(&der[267..])},
    ]});
    let es: Sign = &|m| ec.sign(&SystemRandom::new(), m).unwrap().as_ref().to_vec();
    let s256: Sign = &|m| rsa_sign(&signature::RSA_PKCS1_SHA256, m);
    let s384: Sign = &|m| rsa_sign(&signature::RSA_PKCS1_SHA384, m);
    let s512: Sign = &|m| rsa_sign(&signature::RSA_PKCS1_SHA512, m);
    for (alg, kid, s) in [("ES256", "ec", es), ("RS256", "rsa", s256), ("RS384", "rsa", s384), ("RS512", "rsa", s512), ("RS256", "nur256", s256)] {
        assert_eq!(idp_jwt::verify_with_jwks(&token(alg, kid, s), &jwks).as_ref(), Ok(&claims), "{alg}/{kid}");
    }
    for (alg, kid, s) in [("RS384", "nur256", s384), ("ES256", "rsa", es), ("RS256", "ec", s256), ("HS256", "rsa", s256), ("none", "rsa", s256)] {
        assert!(idp_jwt::verify_with_jwks(&token(alg, kid, s), &jwks).is_err(), "{alg}/{kid}");
    }
    let now = db::now();
    for iss in ["https://idp.example.org", "https://idp.example.org/", " https://idp.example.org/ "] {
        assert!(idp_jwt::validate_claims(&claims, iss, "router", now).is_ok(), "{iss}");
    }
    for iss in ["https://idp.example.org/x", "https://idp.example.or", "/"] {
        assert!(idp_jwt::validate_claims(&claims, iss, "router", now).is_err(), "{iss}");
    }
}

#[test]
fn cache_threshold_ignores_nan() {
    for (raw, want) in [(json!("NaN"), 0.95), (json!("inf"), 0.95), (json!(0.9), 0.9), (json!(5), 0.9999)] {
        let o = llmrouter::rcache::wanted_with("optin", &Default::default(), &json!({"cache": {"semantic": true, "threshold": raw}}), "chat").unwrap();
        assert_eq!(o.threshold, want, "{raw}");
    }
}

// ---- Einmal-Kennungen, Passkeys, MCP, WASM ----

#[test]
fn one_time_tokens_survive_and_never_evict_live_ones() {
    init_env();
    let now = db::now();
    assert!(once::consume("t", "a", now + 60.0) && !once::consume("t", "a", now + 60.0) && once::consume("t2", "a", now + 60.0));
    assert!(once::is_used("t", "a") && !once::is_used("t", "b"));
    // Von einem anderen Knoten gemeldet
    once::consumed_remote(&json!({"kind": "t", "k": security::hash_key("c"), "exp": now + 60.0}).to_string());
    assert!(!once::consume("t", "c", now + 60.0));

    // Beliebig viele Challenges sperren niemanden aus
    let first = passkeys::issue_challenge("example.org", now);
    for _ in 0..25_000 {
        assert!(!passkeys::issue_challenge("example.org", now).is_empty());
    }
    assert!(!passkeys::consume_challenge(&first, "other.example.org", now), "andere Domain");
    assert!(!passkeys::consume_challenge(&first, "example.org", now + 121.0), "abgelaufen");
    assert!(passkeys::consume_challenge(&first, "example.org", now) && !passkeys::consume_challenge(&first, "example.org", now));

    // RS256 (Windows Hello)
    let ch = passkeys::issue_challenge("example.org", now);
    let cd = serde_json::to_vec(&json!({"type": "webauthn.get", "challenge": ch, "origin": "https://example.org"})).unwrap();
    let mut ad = Sha256::digest(b"example.org").to_vec();
    ad.extend([0x05, 0, 0, 0, 1]);
    let sig = rsa_sign(&signature::RSA_PKCS1_SHA256, &[ad.as_slice(), &Sha256::digest(&cd)].concat());
    let verify = |sig: &[u8]| passkeys::verify_assertion("example.org", "https://example.org", &ch, -257, rsa().public_key().as_ref(), 0, &cd, &ad, sig);
    assert_eq!(verify(&sig), Ok(1));
    assert!(verify(&vec![1; 256]).is_err());
}

#[test]
fn mcp_sessions_stay_with_their_owner() {
    use llmrouter::ext::gw_mcp::sessions;
    init_env();
    assert!(sessions::bind(1, "s", 10, "") && sessions::bind(1, "s", 10, ""));
    assert!(!sessions::bind(1, "s", 11, ""), "fremde Session");
    assert!(sessions::bind(2, "s", 11, ""), "anderer Server");
    assert!(db::q1("SELECT 1 FROM mcp_sessions WHERE sid_hash='s'", &[]).is_none(), "Session-ID nicht im Klartext");
    // Meldung eines anderen Knotens übernimmt keine vorhandene Session
    sessions::apply_remote(&json!({"srv": 1, "h": security::hash_key("s"), "uid": 11, "at": db::now()}).to_string());
    assert_eq!(sessions::owner(1, "s", ""), Some(10));
    sessions::unbind(1, "s", "");
    assert_eq!(sessions::owner(1, "s", ""), None);
}

#[test]
fn wasm_slots_are_limited_per_user() {
    let (a, b) = (wasm_sandbox::user_slot(77), wasm_sandbox::user_slot(77));
    assert!(a.is_some() && b.is_some() && wasm_sandbox::user_slot(77).is_none() && wasm_sandbox::user_slot(78).is_some());
    drop(a);
    assert!(wasm_sandbox::user_slot(77).is_some());
}

// ---- PII-Tresor und Oberfläche ----

#[tokio::test]
async fn pii_vault_covers_all_kinds_and_enterprise_page_shows_names() {
    init_env();
    let app = TestApp::spawn().await;
    db::set_setting("pii_vault_terms", "Erika Mustermann, Email");
    let now = db::now();
    // ausgedachter Schlüssel, zusammengesetzt, damit Secret-Scanner nicht anschlagen
    let text = format!("Erika Mustermann, erika@example.org, IBAN DE89370400440532013000, Karte 4111 1111 1111 1111, Key sk-{}", "proj-AbCdEf0123456789AbCdEf0123456789");
    let (out, n) = pii_vault::tokenize(5, "c", &text, now);
    for t in ["<TERM_1>", "<EMAIL_1>", "<IBAN_1>", "<CARD_1>", "<SECRET_1>"] {
        assert!(out.contains(t), "{t} fehlt: {out}");
    }
    assert!(n >= 5 && !out.contains("4111") && !out.contains("sk-proj"), "{out}");
    assert_eq!(pii_vault::detokenize(5, "c", &out, now), text);
    // Falsche Prüfziffer ist keine IBAN, IP-Adressen bleiben ohne Einstellung stehen
    let keep = "DE00370400440532013000 und 192.168.1.10";
    assert_eq!(pii_vault::tokenize(5, "d", keep, now).0, keep);
    db::set_setting("pii_vault_kinds", "ip");
    assert_eq!(pii_vault::tokenize(5, "e", "a@example.org 192.168.1.10", now).0, "a@example.org <IP_1>");
    db::set_setting("pii_vault_kinds", "");
    db::set_setting("pii_vault_terms", "");

    let uid = mkuser("ent-names@example.org", "admin");
    let kid = db::ex("INSERT INTO api_keys(user_id, name, prefix, key_hash, active, created_at) VALUES(?,'Laptop','sk-x','h-ent',1,?)", &[&uid, &now]);
    db::ex("INSERT INTO model_budgets(key_id, model_slug, max_daily_cost) VALUES(?, 'x/y', 1.0)", &[&kid]);
    assert_eq!(app.login("ent-names@example.org").await.status().as_u16(), 303);
    let r = app.client.get(app.url("/admin/enterprise")).send().await.unwrap();
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    let html = r.text().await.unwrap();
    assert!(csp.contains("style-src 'self';") && !csp.contains("unsafe-inline"), "{csp}");
    assert!(html.contains(&format!("<option value=\"key:{kid}\">Laptop · ent-names@example.org")) && html.contains(&format!("<option value=\"user:{uid}\">ent-names@example.org")));
    assert!(html.contains(&format!("<td>Laptop · ent-names@example.org (#{kid})</td>")), "Tabelle zeigt den Namen");
}

/// Die CSP verbietet style-Attribute: Weder Vorlagen noch Skripte dürfen welche erzeugen, und jede Hilfsklasse muss es geben.
#[test]
fn templates_use_existing_classes_instead_of_inline_styles() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("app");
    let css = std::fs::read_to_string(root.join("static/util.css")).unwrap();
    let mut dirs = vec![root];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                // Fremdbibliotheken laufen nur in der abgeschotteten Vorschau mit eigener CSP.
                if !p.ends_with("static/vendor") {
                    dirs.push(p);
                }
            } else if p.extension().is_some_and(|x| x == "html" || x == "js") {
                let s = std::fs::read_to_string(&p).unwrap();
                assert!(!s.contains(" style=\"") && !s.contains(" style='"), "style-Attribut in {}", p.display());
                for c in s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).filter(|c| c.starts_with("u-") && c.len() > 4 && c[2..].contains('-')) {
                    assert!(css.contains(&format!("\n.{c}{{")) || c.ends_with('-'), "{c} fehlt in util.css ({})", p.display());
                }
            }
        }
    }
}
