//! Echte Payment-Provider-Webhook-Adapter: **Stripe**, **PayPal** und **SEPA (ISO-20022 camt.053)**.
//!
//! Strikte Prüfungen:
//! - IP-Rate-Limit auf jedem Webhook-Endpunkt
//! - Nicht-leere rohe Event-ID (verhindert `"stripe:"`/`"paypal:"`/`"sepa:"`!)
//! - User-Existenz in `users`
//! - Event-Typ, Status (`paid`/`COMPLETED`/`CRDT`) und Währung (`usd`/`USD`/`EUR`)
//! - PayPal über `net::public::client()` (`GuardResolver`, `.no_proxy()`, `Policy::none()`)
//! - Atomare Idempotenz über `payment_events` + `payments` (`BEGIN IMMEDIATE`).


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

/// POST /api/v1/webhooks/stripe — nur `checkout.session.completed` + `payment_status=paid` + `currency=usd`.
pub async fn stripe_webhook(req: Request) -> Response {
    let secret = security::decrypt(Some(&db::get_setting("stripe_webhook_secret_enc")));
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
    if v.get("type").and_then(Value::as_str) != Some("checkout.session.completed") {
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
    let eid = v.get("id").and_then(Value::as_str).unwrap_or("");
    let uid = obj.pointer("/metadata/user_id").and_then(|x| x.as_i64().or_else(|| x.as_str()?.parse().ok())).unwrap_or(0);
    let cents = obj.get("amount_total").and_then(Value::as_f64).unwrap_or(0.0);
    let amount_usd = cents / 100.0;
    match credit_idempotent(eid, uid, amount_usd, "stripe") {
        Ok(true) => (StatusCode::OK, Json(json!({"ok": true, "credited": amount_usd}))).into_response(),
        Ok(false) => (StatusCode::OK, Json(json!({"ok": true, "duplicate": true}))).into_response(),
        Err(m) => (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response(),
    }
}

/// POST /api/v1/webhooks/paypal — verifiziert über PayPal REST API (`net::public::client()`).
pub async fn paypal_webhook(req: Request) -> Response {
    let webhook_id = db::get_setting("paypal_webhook_id");
    let verify_url = db::get_setting("paypal_verify_url");
    let target = if verify_url.trim().is_empty() {
        "https://api-m.paypal.com/v1/notifications/verify-webhook-signature"
    } else {
        verify_url.trim()
    };
    if webhook_id.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "paypal webhook not configured"}))).into_response();
    }
    let (parts, body) = req.into_parts();
    if !rate_limit_webhook(&parts, "paypal") {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "rate limited"}))).into_response();
    }
    let Ok(u) = url::Url::parse(target) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid verify url"}))).into_response();
    };
    if net::public::check_url(&u).is_err() {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "verify url blocked"}))).into_response();
    }
    let raw = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({"error": "body too large"}))).into_response(),
    };
    let Ok(evt) = serde_json::from_slice::<Value>(&raw) else {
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
    // Bevorzugt PayPal OAuth client_credentials mit automatischem Pre-Expiry-Refresh (kein 9h-Ablauf!).
    let pp_cid = db::get_setting("paypal_client_id");
    let pp_sec = security::decrypt(Some(&db::get_setting("paypal_client_secret_enc")));
    let token = if !pp_cid.trim().is_empty() && !pp_sec.is_empty() {
        let tok_url = db::get_setting("paypal_oauth_url");
        let t_target = if tok_url.trim().is_empty() {
            "https://api-m.paypal.com/v1/oauth2/token"
        } else {
            tok_url.trim()
        };
        match super::oauth_mint::mint_client_credentials(t_target, pp_cid.trim(), &pp_sec, "").await {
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
    let hdr = |k: &str| parts.headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let verify_body = json!({
        "auth_algo": hdr("paypal-auth-algo"),
        "cert_url": hdr("paypal-cert-url"),
        "transmission_id": hdr("paypal-transmission-id"),
        "transmission_sig": hdr("paypal-transmission-sig"),
        "transmission_time": hdr("paypal-transmission-time"),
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
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "paypal signature invalid"}))).into_response();
    }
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
    let secret = security::decrypt(Some(&db::get_setting("sepa_webhook_secret_enc")));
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
    for stmt in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "Stmt") {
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
