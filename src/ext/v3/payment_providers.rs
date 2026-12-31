//! Echte Payment-Provider-Webhook-Adapter: **Stripe**, **PayPal** und **SEPA (ISO-20022 camt.053)**.
//!
//! Strikte Prüfungen:
//! - IP-Rate-Limit auf jedem Webhook-Endpunkt
//! - Nicht-leere rohe Event-ID (verhindert `"stripe:"`/`"paypal:"`/`"sepa:"`!)
//! - User-Existenz in `users`
//! - Event-Typ, Status (`paid`/`COMPLETED`/`CRDT`) und Währung (`usd`/`USD`/`EUR`)
//! - PayPal über `net::public::client()` (`GuardResolver`, `.no_proxy()`, `Policy::none()`)
//! - Atomare Idempotenz über `payment_events` + `payments` (`BEGIN IMMEDIATE`).


use std::sync::LazyLock;

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::proxy::util::read_limited;
use crate::ui::ReqInfo;
use crate::{db, net, security, ui};

type HmacSha256 = Hmac<Sha256>;

/// Verifiziert `Stripe-Signature: t=<unix>,v1=<hex>[,v1=<hex>]` (±300 s Replay-Fenster).
pub fn verify_stripe_signature(secret: &str, sig_hdr: &str, body: &[u8], now: f64) -> bool {
    let mut ts_s: Option<&str> = None;
    let mut sigs = Vec::new();
    for part in sig_hdr.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else { continue };
        match k.trim() {
            "t" => ts_s = Some(v.trim()),
            "v1" => sigs.push(v.trim()),
            _ => {}
        }
    }
    let Some(t_str) = ts_s else { return false };
    let Ok(t_val) = t_str.parse::<f64>() else { return false };
    if !t_val.is_finite() || (now - t_val).abs() > 300.0 || sigs.is_empty() {
        return false;
    }
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else { return false };
    mac.update(t_str.as_bytes());
    mac.update(b".");
    mac.update(body);
    let expected = hex::encode(mac.finalize().into_bytes());
    sigs.iter().any(|s| security::compare_digest(expected.as_bytes(), s.as_bytes()))
}

// --- PayPal: lokale Vorprüfung (H5), damit anonyme POSTs keine ausgehenden Calls auslösen ---
// PayPal wiederholt Webhooks bis zu 3 Tage (25 Versuche); ob `transmission_time` dabei neu
// gesetzt wird, ist in den offiziellen Docs unsicher. Deshalb weites Fenster (4 Tage):
/// Fenster für `paypal-transmission-time` (PayPal-Retries bis 3 Tage; Doku unsicher → 4 Tage).
pub const PAYPAL_TIME_WINDOW_S: f64 = 4.0 * 86400.0;
/// Zertifikat-Hosts je Umgebung (Dok-Beispiele: api.paypal.com / api.sandbox.paypal.com).
pub const PAYPAL_LIVE_HOSTS: &[&str] = &["api.paypal.com", "api-m.paypal.com"];
pub const PAYPAL_SANDBOX_HOSTS: &[&str] = &["api.sandbox.paypal.com", "api-m.sandbox.paypal.com"];

pub struct PpHdr {
    pub auth_algo: String,
    pub cert_url: String,
    pub transmission_id: String,
    pub transmission_sig: String,
    pub transmission_time: String,
}

/// Alle fünf paypal-*-Header vorhanden und sane Länge (+ Algo exakt)? true = darf weiter outbound.
pub fn paypal_headers_sane(h: &PpHdr) -> bool {
    h.auth_algo == "SHA256withRSA"
        && (1..=128).contains(&h.transmission_id.len())
        && (1..=2048).contains(&h.cert_url.len())
        && (1..=4096).contains(&h.transmission_sig.len())
        && (1..=64).contains(&h.transmission_time.len())
}

/// `transmission_time` parst (RFC3339) und liegt im Retry-Fenster (4 Tage, ±5 min Zukunft)? 
pub fn paypal_time_ok(s: &str, now: f64) -> bool {
    let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s.trim()) else { return false };
    let t = dt.timestamp() as f64;
    t >= now - PAYPAL_TIME_WINDOW_S && t <= now + 300.0
}

/// Nur die Adressform, die PayPal dokumentiert: `https://<Host der Umgebung>/v1/notifications/certs/<Kennung>`. Ohne Query,
/// Fragment, Port und Zugangsdaten – sonst wäre jede Variante ein eigener Abruf und ein eigener Cache-Eintrag.
pub fn paypal_cert_ok(cert_url: &str, sandbox: bool) -> bool {
    let Ok(u) = url::Url::parse(cert_url) else { return false };
    let hosts: &[&str] = if sandbox { PAYPAL_SANDBOX_HOSTS } else { PAYPAL_LIVE_HOSTS };
    let Some(host) = u.host_str().filter(|h| hosts.contains(h)) else { return false };
    let Some(id) = cert_url.strip_prefix(&format!("https://{host}/v1/notifications/certs/")) else { return false };
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

/// Umgebung aus der konfigurierten Verify-/OAuth-URL (`sandbox` im Host → Sandbox).
pub fn paypal_is_sandbox() -> bool {
    let v = format!("{} {}", db::get_setting("paypal_verify_url"), db::get_setting("paypal_oauth_url"));
    v.to_lowercase().contains("sandbox")
}

/// Nur fehlgeschlagene Verifikationen zählen (echte Webhooks nie wegen Angreifer sperren):
/// global 120/60 s + je IP 20/60 s.
fn paypal_fail_limited(parts: &axum::http::request::Parts) -> bool {
    let info = ReqInfo::from_parts(parts);
    let ip = ui::session::rate_key_ip(&ui::client_ip(&info));
    ui::throttled("wh:paypal-fail-global", 120, 60.0) || ui::throttled(&format!("wh:paypal-fail:{ip}"), 20, 60.0)
}
fn paypal_note_fail(parts: &axum::http::request::Parts) {
    let info = ReqInfo::from_parts(parts);
    let ip = ui::session::rate_key_ip(&ui::client_ip(&info));
    ui::hit("wh:paypal-fail-global");
    ui::hit(&format!("wh:paypal-fail:{ip}"));
}

/// Kleine Concurrency-Decke für ausgehende PayPal-Verifikate (zusätzlich zum Fail-Limit).
static PAYPAL_GATE: LazyLock<tokio::sync::Semaphore> = LazyLock::new(|| tokio::sync::Semaphore::new(4));

/// PEM-Zertifikat → SPKI-DER-Bytes (SubjectPublicKeyInfo) für aws-lc-rs.
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let b64: String = pem.lines().filter(|l| !l.trim().starts_with("---")).collect::<String>().chars().filter(|c| !c.is_whitespace()).collect();
    base64_decode(&b64)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s.as_bytes()).ok()
}

/// Lokale PayPal-Signaturprüfung (Alternative zum Verify-Call): message = id|time|webhook_id|crc32(raw).
/// `cert_spki_der` = SubjectPublicKeyInfo-DER des cert_url-Zertifikats. None/Fehler → false (fail-closed).
pub fn verify_paypal_local(cert_spki_der: &[u8], h: &PpHdr, webhook_id: &str, raw: &[u8]) -> bool {
    use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    // crc32fast ist Transitiver-Dep (gzip); hier eigene CRC32-Tabelle (IEEE, wie Python zlib.crc32).
    let crc = {
        static TAB: LazyLock<[u32; 256]> = LazyLock::new(|| {
            let mut tab = [0u32; 256];
            for (n, e) in tab.iter_mut().enumerate() {
                let mut c = n as u32;
                for _ in 0..8 {
                    c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
                }
                *e = c;
            }
            tab
        });
        let mut c = 0xFFFF_FFFFu32;
        for &b in raw {
            c = TAB[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
        c ^ 0xFFFF_FFFF
    };
    let msg = format!("{}|{}|{}|{}", h.transmission_id, h.transmission_time, webhook_id, crc);
    let Some(sig) = base64_decode(h.transmission_sig.trim()) else { return false };
    let key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, cert_spki_der);
    key.verify(msg.as_bytes(), &sig).is_ok()
}

/// SPKI-DER aus einem X.509-Zertifikat (DER) extrahieren (TBSCertificate.subjectPublicKeyInfo).
pub fn spki_from_x509_der(der: &[u8]) -> Option<Vec<u8>> {
    fn read_len(b: &[u8], i: &mut usize) -> Option<usize> {
        let first = *b.get(*i)?;
        *i += 1;
        if first < 0x80 {
            return Some(first as usize);
        }
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | (*b.get(*i)? as usize);
            *i += 1;
        }
        Some(v)
    }
    fn read_tlv(b: &[u8], i: &mut usize) -> Option<(u8, usize, usize)> {
        let tag = *b.get(*i)?;
        *i += 1;
        let len = read_len(b, i)?;
        let content = *i;
        *i += len;
        if *i > b.len() {
            return None;
        }
        Some((tag, content, len))
    }
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?, serial, sigAlg, issuer, validity, subject, spki, ... } }
    let mut i = 0;
    let (_, cert_start, _) = read_tlv(der, &mut i)?;
    let mut j = cert_start;
    let (_, tbs_start, _) = read_tlv(der, &mut j)?;
    let mut k = tbs_start;
    let mut fields = 0;
    loop {
        let field_start = k;
        let (tag, _cs, _cl) = read_tlv(der, &mut k)?;
        let is_version = tag == 0xa0;
        if !is_version {
            fields += 1;
            if fields == 6 {
                // subjectPublicKeyInfo: von field_start bis k (komplettes TLV).
                return Some(der[field_start..k].to_vec());
            }
        }
        if k >= der.len() {
            return None;
        }
    }
}

/// Öffentlicher Schlüssel samt Gültigkeit (Unix-Sekunden, von–bis).
#[derive(Clone)]
pub struct PaypalCert {
    pub spki: Vec<u8>,
    pub valid: (i64, i64),
}

impl PaypalCert {
    pub fn from_pem(pem: &str) -> Option<Self> {
        let der = pem_to_der(pem)?;
        Some(Self { spki: spki_from_x509_der(&der)?, valid: super::saml::cert_validity(&der)? })
    }

    pub fn valid_at(&self, now: f64) -> bool {
        (self.valid.0..=self.valid.1).contains(&(now as i64))
    }
}

const CERT_TTL_S: f64 = 12.0 * 3600.0;
static CERT_CACHE: LazyLock<crate::bounded::Bounded<String, PaypalCert>> = LazyLock::new(|| crate::bounded::Bounded::new(32));

/// Zertifikat unter `cert_url` (vorher mit `paypal_cert_ok` geprüft). `None`: nicht ladbar, dann entscheidet PayPals eigene
/// Prüf-API. Ob es noch gilt, prüft der Aufrufer – ein abgelaufenes ist eine Ablehnung, kein Grund nachzufragen.
async fn paypal_cert(cert_url: &str, now: f64) -> Option<PaypalCert> {
    if let Some(c) = CERT_CACHE.fresh(cert_url, CERT_TTL_S, now) {
        return Some(c);
    }
    let u = url::Url::parse(cert_url).ok()?;
    net::public::check_url(&u).ok()?;
    let resp = net::public::client().get(u).timeout(std::time::Duration::from_secs(15)).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let raw = read_limited(resp, 64 * 1024).await.ok()?;
    let c = PaypalCert::from_pem(&String::from_utf8_lossy(&raw))?;
    CERT_CACHE.put(cert_url.to_string(), c.clone(), now);
    Some(c)
}

/// Legt ein Zertifikat in den Cache, als wäre es geladen worden.
#[doc(hidden)]
pub fn cache_cert_for_test(cert_url: &str, cert: PaypalCert) {
    CERT_CACHE.put(cert_url.to_string(), cert, db::now());
}

fn rate_limit_webhook(parts: &axum::http::request::Parts, name: &str) -> bool {
    let info = ReqInfo::from_parts(parts);
    let ip = ui::session::rate_key_ip(&ui::client_ip(&info));
    let bucket = format!("wh:{name}:{ip}");
    if ui::throttled(&bucket, 60, 60.0) {
        return false;
    }
    ui::hit(&bucket);
    true
}

enum Booked {
    New,
    Duplicate,
    UnknownUser,
}

fn valid_booking(eid: &str, user_id: i64, amount_usd: f64) -> bool {
    !eid.is_empty() && eid.len() <= 110 && user_id > 0 && amount_usd.is_finite() && amount_usd > 0.0 && amount_usd <= 100_000.0
}

/// Gutschrift in einer laufenden Transaktion. `aliases`: weitere Kennungen, unter denen dieselbe Zahlung schon gebucht sein kann.
fn book_on(t: &rusqlite::Connection, eid: &str, aliases: &[String], user_id: i64, amount_usd: f64, provider: &str) -> rusqlite::Result<Booked> {
    let event_id = format!("{provider}:{eid}");
    let now = db::now();
    if db::q1_on(t, "SELECT 1 FROM users WHERE id=?", &[&user_id])?.is_none() {
        return Ok(Booked::UnknownUser);
    }
    for a in aliases {
        if db::q1_on(t, "SELECT 1 FROM payment_events WHERE event_id=?", &[&format!("{provider}:{a}")])?.is_some() {
            return Ok(Booked::Duplicate);
        }
    }
    let ins = db::ex_count_on(
        t,
        "INSERT OR IGNORE INTO payment_events(event_id, user_id, amount_usd, provider, created_at) VALUES(?,?,?,?,?)",
        &[&event_id, &user_id, &amount_usd, &provider, &now],
    )?;
    if ins == 0 {
        return Ok(Booked::Duplicate);
    }
    db::ex_count_on(
        t,
        "INSERT INTO payments(user_id, month, amount, note, created_at) VALUES(?,?,?,?,?) \
         ON CONFLICT(user_id, month) DO UPDATE SET amount = amount + excluded.amount, note = excluded.note",
        &[&user_id, &crate::core::month_of(None), &amount_usd, &format!("{provider} ({event_id})"), &now],
    )?;
    Ok(Booked::New)
}

fn credit_idempotent(raw_eid: &str, user_id: i64, amount_usd: f64, provider: &str) -> Result<bool, String> {
    let eid = raw_eid.trim();
    if !valid_booking(eid, user_id, amount_usd) {
        return Err("Ungültige Buchungsparameter".into());
    }
    match db::tx(|t| book_on(t, eid, &[], user_id, amount_usd, provider)).map_err(|e| e.to_string())? {
        Booked::New => Ok(true),
        Booked::Duplicate => Ok(false),
        Booked::UnknownUser => Err("Unbekannter Nutzer".into()),
    }
}

/// Wie `credit_idempotent` mit mehreren Kennungen derselben Zahlung: Gebucht wird unter der ersten, geprüft werden alle.
/// So zählt ein zweites Event zur selben Session nicht doppelt, auch wenn das erste noch unter seiner Event-ID gebucht ist.
fn credit_idempotent_alias(ids: &[String], user_id: i64, amount_usd: f64, provider: &str) -> Result<bool, String> {
    let ids: Vec<String> = ids.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let Some(first) = ids.first().cloned() else {
        return Err("Ungültige Buchungsparameter".into());
    };
    if !valid_booking(&first, user_id, amount_usd) {
        return Err("Ungültige Buchungsparameter".into());
    }
    let aliases: Vec<String> = ids[1..].to_vec();
    match db::tx(|t| book_on(t, &first, &aliases, user_id, amount_usd, provider)).map_err(|e| e.to_string())? {
        Booked::New => Ok(true),
        Booked::Duplicate => Ok(false),
        Booked::UnknownUser => Err("Unbekannter Nutzer".into()),
    }
}

/// Buchung ohne Bankreferenz: Kennung aus dem Inhalt und der laufenden Nummer unter inhaltsgleichen Buchungen der Datei.
/// Damit bleibt sie bei jeder Zustellung gleich, egal was davor schon gebucht war.
fn content_key(content: &str, nth: usize) -> String {
    use sha2::Digest;
    format!("n-{}", hex::encode(&Sha256::digest(format!("{content}|{nth}").as_bytes())[..16]))
}

/// Kennung bis v2.9.44 (Position in der Datei). Wird nur noch erkannt, damit alte Dateien nicht erneut gutgeschrieben werden.
fn legacy_key(content: &str, booked: usize, ignored: usize) -> String {
    use sha2::Digest;
    format!("h-{}", hex::encode(&Sha256::digest(format!("{content}|{booked}|{ignored}").as_bytes())[..16]))
}

struct Entry {
    key: String,
    aliases: Vec<String>,
    uid: i64,
    usd: f64,
}

/// POST /api/v1/webhooks/stripe — `checkout.session.completed` und
/// `checkout.session.async_payment_succeeded` mit `payment_status=paid` + `currency=usd`.
/// Idempotenz pro Zahlung (Checkout-Session), Event-ID nur als Alias: ein zweites Event
/// zur selben Session (completed → async_payment_succeeded) schreibt genau einmal gut,
/// eine Buchung der alten Version unter der Event-ID bleibt Duplikat.
pub async fn stripe_webhook(req: Request) -> Response {
    let secret = match security::try_decrypt(Some(&db::get_setting("stripe_webhook_secret_enc"))) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("Stripe-Webhook-Secret: {e}");
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "stripe webhook not configured"}))).into_response();
        }
    };
    if secret.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "stripe webhook not configured"}))).into_response();
    }
    let (parts, body) = req.into_parts();
    if !rate_limit_webhook(&parts, "stripe") {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let sig = parts.headers.get("stripe-signature").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let raw = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    if !verify_stripe_signature(&secret, &sig, &raw, db::now()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid stripe signature"}))).into_response();
    }
    let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid json"}))).into_response();
    };
    let ev_type = v.get("type").and_then(Value::as_str).unwrap_or("");
    if !matches!(ev_type, "checkout.session.completed" | "checkout.session.async_payment_succeeded") {
        return (StatusCode::OK, Json(json!({"ok": true, "ignored": true}))).into_response();
    }
    let Some(obj) = v.pointer("/data/object") else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "missing data.object"}))).into_response();
    };
    if obj.get("payment_status").and_then(Value::as_str) != Some("paid") {
        return (StatusCode::OK, Json(json!({"ok": true, "ignored": "not_paid"}))).into_response();
    }
    if !obj.get("currency").and_then(Value::as_str).is_some_and(|c| c.eq_ignore_ascii_case("usd")) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "unsupported currency (expected usd)"}))).into_response();
    }
    // Zahlung = Checkout-Session (Fallback payment_intent, dann Event-ID der alten Version).
    let session_id = obj.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let intent_id = obj.get("payment_intent").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let evt_id = v.get("id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let mut ids: Vec<String> = Vec::new();
    for cand in [session_id, intent_id, evt_id] {
        if !cand.is_empty() && !ids.iter().any(|x| x == &cand) {
            ids.push(cand);
        }
    }
    if ids.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "Ungültige Buchungsparameter"}))).into_response();
    }
    let uid = obj.pointer("/metadata/user_id").and_then(|x| x.as_i64().or_else(|| x.as_str()?.parse().ok())).unwrap_or(0);
    let cents = obj.get("amount_total").and_then(Value::as_f64).unwrap_or(0.0);
    let amount_usd = cents / 100.0;
    match credit_idempotent_alias(&ids, uid, amount_usd, "stripe") {
        Ok(true) => (StatusCode::OK, Json(json!({"ok": true, "credited": amount_usd}))).into_response(),
        Ok(false) => (StatusCode::OK, Json(json!({"ok": true, "duplicate": true}))).into_response(),
        Err(m) => (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response(),
    }
}

/// POST /api/v1/webhooks/paypal — lokal vorprüfen (H5), dann lokale RSA-Prüfung;
/// Fallback Verify-API nur, wenn kein lokales Zertifikat ladbar ist (`net::public::client()`).
pub async fn paypal_webhook(req: Request) -> Response {
    let webhook_id = db::get_setting("paypal_webhook_id");
    if webhook_id.trim().is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "paypal webhook not configured"}))).into_response();
    }
    let (parts, body) = req.into_parts();
    if !rate_limit_webhook(&parts, "paypal") {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    // H5: vor JEDEM ausgehenden Call lokal fail-closed prüfen (Header, Zeit, cert-Host, Body).
    let hdr = |k: &str| parts.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
    let h = PpHdr {
        auth_algo: hdr("paypal-auth-algo"),
        cert_url: hdr("paypal-cert-url"),
        transmission_id: hdr("paypal-transmission-id"),
        transmission_sig: hdr("paypal-transmission-sig"),
        transmission_time: hdr("paypal-transmission-time"),
    };
    let sandbox = paypal_is_sandbox();
    if !paypal_headers_sane(&h) || !paypal_time_ok(&h.transmission_time, db::now()) || !paypal_cert_ok(&h.cert_url, sandbox) {
        paypal_note_fail(&parts);
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "paypal headers invalid"}))).into_response();
    }
    let raw = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let Ok(evt) = serde_json::from_slice::<Value>(&raw) else {
        paypal_note_fail(&parts);
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid json"}))).into_response();
    };
    if evt.get("event_type").and_then(Value::as_str) != Some("PAYMENT.CAPTURE.COMPLETED") {
        return (StatusCode::OK, Json(json!({"ok": true, "ignored": true}))).into_response();
    }
    if evt.pointer("/resource/status").and_then(Value::as_str) != Some("COMPLETED") {
        return (StatusCode::OK, Json(json!({"ok": true, "ignored": "not_completed"}))).into_response();
    }
    if !evt.pointer("/resource/amount/currency_code").and_then(Value::as_str).is_some_and(|c| c.eq_ignore_ascii_case("USD")) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "unsupported currency (expected USD)"}))).into_response();
    }
    if paypal_fail_limited(&parts) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "paypal verification rate limited"}))).into_response();
    }
    let _permit = PAYPAL_GATE.acquire().await;
    // Lokale Prüfung zuerst (kein OAuth/Verify-Call bei jedem Treffer).
    let now = db::now();
    let local_ok = paypal_cert(&h.cert_url, now).await.map(|c| {
        if !c.valid_at(now) {
            tracing::warn!("PayPal-Zertifikat ist nicht (mehr) gültig: {}", h.cert_url);
        }
        c.valid_at(now) && verify_paypal_local(&c.spki, &h, &webhook_id, &raw)
    });
    let verified = match local_ok {
        Some(true) => true,
        Some(false) => {
            paypal_note_fail(&parts);
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "paypal signature invalid"}))).into_response();
        }
        None => {
            // Zertifikat nicht ladbar → bisheriger Verify-API-Weg (OAuth-Token ist gecacht, s. oauth_mint).
            let verify_url = db::get_setting("paypal_verify_url");
            let target_owned;
            let target = if verify_url.trim().is_empty() {
                target_owned = "https://api-m.paypal.com/v1/notifications/verify-webhook-signature".to_string();
                &target_owned
            } else {
                target_owned = verify_url.trim().to_string();
                &target_owned
            };
            let Ok(u) = url::Url::parse(target) else {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid verify url"}))).into_response();
            };
            if net::public::check_url(&u).is_err() {
                return (StatusCode::FORBIDDEN, Json(json!({"error": "verify url blocked"}))).into_response();
            }
            let pp_cid = db::get_setting("paypal_client_id");
            let pp_sec = security::decrypt(Some(&db::get_setting("paypal_client_secret_enc")));
            let token = if !pp_cid.trim().is_empty() && !pp_sec.is_empty() {
                let tok_url = db::get_setting("paypal_oauth_url");
                let t_target = if tok_url.trim().is_empty() {
                    "https://api-m.paypal.com/v1/oauth2/token".to_string()
                } else {
                    tok_url.trim().to_string()
                };
                match super::oauth_mint::mint_client_credentials(&t_target, pp_cid.trim(), &pp_sec, "").await {
                    Ok(t) => t,
                    Err(_) => {
                        return (StatusCode::BAD_GATEWAY, Json(json!({"error": "paypal oauth token refresh failed"}))).into_response();
                    }
                }
            } else {
                security::decrypt(Some(&db::get_setting("paypal_access_token_enc")))
            };
            if token.is_empty() {
                return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "paypal webhook not configured"}))).into_response();
            }
            let verify_body = json!({
                "auth_algo": h.auth_algo,
                "cert_url": h.cert_url,
                "transmission_id": h.transmission_id,
                "transmission_sig": h.transmission_sig,
                "transmission_time": h.transmission_time,
                "webhook_id": webhook_id,
                "webhook_event": evt,
            });
            let client = net::public::client();
            let Ok(resp) = client.post(target).timeout(std::time::Duration::from_secs(15)).bearer_auth(&token).json(&verify_body).send().await else {
                return (StatusCode::BAD_GATEWAY, Json(json!({"error": "paypal verify unreachable"}))).into_response();
            };
            if !resp.status().is_success() {
                return (StatusCode::BAD_GATEWAY, Json(json!({"error": "paypal verify returned non-2xx"}))).into_response();
            }
            let Ok(vb) = read_limited(resp, 64 * 1024).await else {
                return (StatusCode::BAD_GATEWAY, Json(json!({"error": "paypal verify bad response"}))).into_response();
            };
            let vj: Value = serde_json::from_slice(&vb).unwrap_or(json!({}));
            if vj.get("verification_status").and_then(Value::as_str) != Some("SUCCESS") {
                paypal_note_fail(&parts);
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "paypal signature invalid"}))).into_response();
            }
            true
        }
    };
    debug_assert!(verified);
    let eid = evt.get("id").and_then(Value::as_str).unwrap_or("");
    let uid = evt.pointer("/resource/custom_id").and_then(|x| x.as_i64().or_else(|| x.as_str()?.parse().ok())).unwrap_or(0);
    let amount_usd = evt.pointer("/resource/amount/value").and_then(|x| x.as_f64().or_else(|| x.as_str()?.parse().ok())).unwrap_or(0.0);
    match credit_idempotent(eid, uid, amount_usd, "paypal") {
        Ok(true) => (StatusCode::OK, Json(json!({"ok": true, "credited": amount_usd}))).into_response(),
        Ok(false) => (StatusCode::OK, Json(json!({"ok": true, "duplicate": true}))).into_response(),
        Err(m) => (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response(),
    }
}

/// POST /api/v1/webhooks/sepa — ISO-20022/camt.053 XML via `roxmltree` (liest ausschließlich `<Stmt>/<Ntry>`,
/// niemals Konto-Salden `<Bal><Amt>`; `CRDT`-Pflicht, strikte Währungsprüfung, HMAC, Idempotenz).
pub async fn sepa_webhook(req: Request) -> Response {
    let secret = match security::try_decrypt(Some(&db::get_setting("sepa_webhook_secret_enc"))) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("SEPA-Webhook-Secret: {e}");
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "sepa webhook not configured"}))).into_response();
        }
    };
    if secret.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "sepa webhook not configured"}))).into_response();
    }
    let (parts, body) = req.into_parts();
    if !rate_limit_webhook(&parts, "sepa") {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let raw = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    if let Err(why) = super::subscriptions::verify_webhook(&secret, &parts.headers, &raw, db::now()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": why}))).into_response();
    }
    let Ok(xml) = std::str::from_utf8(&raw) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid utf8"}))).into_response();
    };
    if let Err(m) = super::ext_auth_guards::saml_xml_safe(xml) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response();
    }
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid camt.053 xml"}))).into_response();
    };
    let eur_rate: f64 = db::get_setting("sepa_eur_to_usd_rate").parse::<f64>().ok().filter(|r| r.is_finite() && *r > 0.0).unwrap_or(0.0);
    fn child_named<'a, 'b>(n: roxmltree::Node<'a, 'b>, name: &str) -> Option<roxmltree::Node<'a, 'b>> {
        n.children().find(|c| c.is_element() && c.tag_name().name() == name)
    }
    // Erst die ganze Datei lesen, dann alles in einer Transaktion buchen: Ein Formatfehler bucht nichts.
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut ignored = 0usize;
    // Strikter Pfad Document/BkToCstmrStmt/Stmt (camt.053), nur direkte Kinder; Namespace
    // urn:iso:std:iso:20022:tech:xsd:camt.053.* (Versionssuffix erlaubt, fremde/leere NS nicht).
    let is_camt053 = |n: roxmltree::Node| {
        n.tag_name().namespace().map(|ns| ns.starts_with("urn:iso:std:iso:20022:tech:xsd:camt.053.")).unwrap_or(false)
    };
    let mut stmts: Vec<roxmltree::Node> = Vec::new();
    if doc.root_element().tag_name().name() == "Document" && is_camt053(doc.root_element()) {
        for bk in doc.root_element().children().filter(|n| n.is_element() && n.tag_name().name() == "BkToCstmrStmt" && is_camt053(*n)) {
            for st in bk.children().filter(|n| n.is_element() && n.tag_name().name() == "Stmt" && is_camt053(*n)) {
                stmts.push(st);
            }
        }
    }
    for &stmt in stmts.iter() {
        for ntry in stmt.children().filter(|n| n.is_element() && n.tag_name().name() == "Ntry") {
            // Nur direkte Kind-Elemente dieser <Ntry> lesen (niemals Konto-Saldo <Bal><Amt>!).
            let ind = child_named(ntry, "CdtDbtInd").and_then(|n| n.text()).map(str::trim).unwrap_or("");
            if ind != "CRDT" {
                ignored += 1;
                continue;
            }
            let Some(amt_node) = child_named(ntry, "Amt") else {
                ignored += 1;
                continue;
            };
            let ccy = amt_node.attribute("Ccy").unwrap_or("").trim();
            let raw_amt = amt_node.text().and_then(|t| t.trim().parse::<f64>().ok()).unwrap_or(0.0);
            if !raw_amt.is_finite() || raw_amt <= 0.0 {
                ignored += 1;
                continue;
            }
            let usd_amt = if ccy.eq_ignore_ascii_case("USD") {
                raw_amt
            } else if ccy.eq_ignore_ascii_case("EUR") && eur_rate > 0.0 {
                raw_amt * eur_rate
            } else {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": "unsupported or missing SEPA currency (set sepa_eur_to_usd_rate for EUR)"}))).into_response();
            };
            // Status Fail-Closed prüfen: <Sts> MUSS vorhanden und BOOK sein (nie fehlend/PDNG/INFO buchen!).
            let Some(sts_node) = child_named(ntry, "Sts") else {
                ignored += 1;
                continue;
            };
            let sts = child_named(sts_node, "Cd").and_then(|n| n.text()).or_else(|| sts_node.text()).map(str::trim).unwrap_or("");
            if sts != "BOOK" {
                ignored += 1;
                continue;
            }
            // Sammelbuchungs-Schutz: mehr als 1 <TxDtls> pro <Ntry> ablehnen (sonst würde Gesamtbetrag falsch zugeordnet!).
            let tx_list: Vec<_> = ntry
                .children()
                .filter(|d| d.is_element() && d.tag_name().name() == "NtryDtls")
                .flat_map(|d| d.children().filter(|t| t.is_element() && t.tag_name().name() == "TxDtls"))
                .collect();
            if tx_list.len() > 1 {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": "SEPA batch entry (multiple TxDtls) requires split camt.053 entries"}))).into_response();
            }
            let tx_dtls = tx_list.into_iter().next();
            let e2e = tx_dtls
                .and_then(|t| child_named(t, "Refs"))
                .and_then(|r| child_named(r, "EndToEndId"))
                .and_then(|n| n.text())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            let ustrd = tx_dtls
                .and_then(|t| child_named(t, "RmtInf"))
                .and_then(|r| child_named(r, "Ustrd"))
                .and_then(|n| n.text())
                .map(str::trim)
                .unwrap_or("");
            let uid: i64 = ustrd.strip_prefix("LR-UID-").and_then(|n| n.parse().ok()).unwrap_or(0);
            // "NOTPROVIDED" ist der SEPA-Standard-Platzhalter für fehlende E2E-IDs und darf
            // niemals als globale Idempotenz-ID dienen (würde ab der 2. Zahlung echte Eingänge verwerfen!).
            let real = |s: &&str| !s.is_empty() && !s.eq_ignore_ascii_case("NOTPROVIDED");
            let text_of = |n: Option<roxmltree::Node>| n.and_then(|n| n.text().map(|t| t.trim().to_string())).unwrap_or_default();
            let refs = tx_dtls.and_then(|t| child_named(t, "Refs"));
            let bank_refs: Vec<String> = [
                child_named(ntry, "AcctSvcrRef"),
                child_named(ntry, "NtryRef"),
                refs.and_then(|r| child_named(r, "TxId")),
                refs.and_then(|r| child_named(r, "InstrId")),
                refs.and_then(|r| child_named(r, "MsgId")),
            ]
            .into_iter()
            .flatten()
            .map(|n| text_of(Some(n)))
            .collect();
            // Erste echte Referenz: Banken füllen einzelne Felder mit NOTPROVIDED und nennen die richtige erst dahinter.
            let bank_ref = bank_refs.iter().find(|r| real(&r.as_str())).cloned();
            if uid <= 0 {
                ignored += 1;
                continue;
            }
            let (key, aliases) = if real(&e2e.as_str()) {
                (e2e, vec![])
            } else if let Some(r) = bank_refs.first().filter(|r| real(&r.as_str())) {
                (r.clone(), vec![])
            } else {
                let date = |name: &str| text_of(child_named(ntry, name).and_then(|n| child_named(n, "Dt").or_else(|| child_named(n, "DtTm"))));
                let addtl = text_of(child_named(ntry, "AddtlNtryInf"));
                let content = format!("{}|{}|{ccy}|{raw_amt:.4}|{ustrd}|{addtl}", date("BookgDt"), date("ValDt"));
                let old = legacy_key(&content, entries.len(), ignored);
                let nth = seen.entry(content.clone()).or_insert(0);
                *nth += 1;
                let by_content = content_key(&content, *nth);
                match bank_ref {
                    // Früher zählte hier nur das erste Feld: Eine damals gebuchte Zahlung steht noch unter der Inhalts-Kennung.
                    Some(r) => (r, vec![old, by_content]),
                    None => (by_content, vec![old]),
                }
            };
            if !valid_booking(&key, uid, usd_amt) {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": "Ungültige Buchungsparameter"}))).into_response();
            }
            entries.push(Entry { key, aliases, uid, usd: usd_amt });
        }
    }
    let booked = db::tx(|t| entries.iter().map(|e| book_on(t, &e.key, &e.aliases, e.uid, e.usd, "sepa")).collect::<rusqlite::Result<Vec<_>>>());
    let booked = match booked {
        Ok(b) => b,
        Err(e) => {
            // 5xx: Die Bank bzw. der Zubringer stellt die Datei erneut zu, gebucht ist nichts.
            tracing::error!("SEPA-Datei nicht gebucht: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "booking failed, nothing was credited"}))).into_response();
        }
    };
    let (mut credited, mut count, mut duplicates) = (0.0f64, 0usize, 0usize);
    let mut unknown_users: Vec<i64> = Vec::new();
    for (e, b) in entries.iter().zip(&booked) {
        match b {
            Booked::New => {
                credited += e.usd;
                count += 1;
            }
            Booked::Duplicate => duplicates += 1,
            // Tippfehler im Verwendungszweck: Die übrigen Zahlungen der Datei zählen trotzdem.
            Booked::UnknownUser => {
                tracing::warn!("SEPA-Eingang ohne passenden Nutzer: LR-UID-{} über {:.2} USD", e.uid, e.usd);
                unknown_users.push(e.uid);
            }
        }
    }
    if !unknown_users.is_empty() {
        db::audit("sepa_unknown_user", json!({"user_ids": unknown_users}), None);
    }
    if count == 0 && duplicates == 0 && unknown_users.is_empty() {
        return (StatusCode::OK, Json(json!({"ok": true, "ignored": "not_credit", "ignored_entries": ignored}))).into_response();
    }
    (StatusCode::OK, Json(json!({"ok": true, "credited": credited, "entries": count, "duplicates": duplicates, "ignored_entries": ignored, "unknown_users": unknown_users}))).into_response()
}
