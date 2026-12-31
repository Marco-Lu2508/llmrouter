//! Sessions, CSRF, Rate-Limits, Redirects – aus app/ui.py.
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use regex::Regex;

use super::req::ReqInfo;
use crate::config;
use crate::db::{self, Row, RowExt};
use crate::security::{self, Session, compare_digest};

pub const COOKIE: &str = config::COOKIE;

pub fn secure_cookies() -> bool {
    config::get().secure_cookies
}

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\z").expect("regex")
});

pub fn email_ok(s: &str) -> bool {
    EMAIL_RE.is_match(s)
}

// --- Rate-Limits ---------------------------------------------------------------------------------------------------
struct Fails {
    map: HashMap<String, Vec<f64>>,
    last_gc: f64,
}

static FAILS: LazyLock<Mutex<Fails>> = LazyLock::new(|| Mutex::new(Fails { map: HashMap::new(), last_gc: 0.0 }));

fn gc(f: &mut Fails, now: f64) {
    // Speicher begrenzen: alte Buckets regelmäßig wegwerfen. Bei der harten Grenze NICHT alles
    // leeren (das würde alle laufenden Drosseln – auch die eines Angreifers – auf einmal
    // zurücksetzen), sondern nur veraltete Buckets entfernen; bleibt die Map trotzdem zu groß,
    // die ältesten Buckets (nach letztem Zeitstempel) verwerfen.
    if now - f.last_gc < 300.0 && f.map.len() < 50_000 {
        return;
    }
    f.last_gc = now;
    f.map.retain(|_, v| !(v.is_empty() || now - v[v.len() - 1] > 3600.0));
    if f.map.len() >= 50_000 {
        let mut times: Vec<(f64, String)> = f.map.iter().filter_map(|(k, v)| v.last().map(|t| (*t, k.clone()))).collect();
        times.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let excess = f.map.len() - 25_000;
        for (_, k) in times.into_iter().take(excess) {
            f.map.remove(&k);
        }
    }
}

/// Normalisiert IPv6-Adressen für Rate-Limits auf `/64`; IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
/// wird zuerst zu IPv4 entpackt, damit Dual-Stack-IPv4-Clients nicht im selben `/64`-Bucket landen.
pub fn rate_key_ip(ip: &str) -> String {
    if let Ok(std::net::IpAddr::V6(v6)) = ip.parse::<std::net::IpAddr>() {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return v4.to_string();
        }
        let segs = v6.segments();
        return format!("{:x}:{:x}:{:x}:{:x}::/64", segs[0], segs[1], segs[2], segs[3]);
    }
    ip.to_string()
}

/// Account-gebundene Rate-Limit-Buckets bleiben getrennt von anonymen IP-Buckets,
/// damit IPv6-Spam nie laufende Account-Sperren verdrängt.
fn is_account_bucket(bucket: &str) -> bool {
    bucket.starts_with("login:mail:")
        || bucket.starts_with("2fa:")
        || bucket.starts_with("pwchange:")
        || bucket.starts_with("ldap:user:")
        || bucket.starts_with("2fa-disable:")
        || bucket.starts_with("2fa-setup:")
        || bucket.starts_with("oauth:code:")
        || bucket.starts_with("redeem:")
}

static ACCOUNT_FAILS: LazyLock<Mutex<Fails>> = LazyLock::new(|| Mutex::new(Fails { map: HashMap::new(), last_gc: 0.0 }));

/// `throttled(bucket, limit, window)`
pub fn throttled(bucket: &str, limit: usize, window: f64) -> bool {
    let now = db::now();
    let store = if is_account_bucket(bucket) { &ACCOUNT_FAILS } else { &FAILS };
    let mut f = store.lock().unwrap_or_else(|e| e.into_inner());
    gc(&mut f, now);
    let lst: Vec<f64> = f.map.get(bucket).map(|v| v.iter().copied().filter(|t| now - t < window).collect()).unwrap_or_default();
    let n = lst.len();
    if lst.is_empty() {
        f.map.remove(bucket);
    } else {
        f.map.insert(bucket.to_string(), lst);
    }
    n >= limit
}

/// Standard-Parameter von Python (limit=10, window=900).
pub fn throttled_default(bucket: &str) -> bool {
    throttled(bucket, 10, 900.0)
}

const HIT_CAP: usize = 256;

pub fn hit(bucket: &str) {
    record_hits(bucket, db::now(), 1);
    crate::ext::v3::pg_cluster::note_hit(|| bucket.to_string());
}

/// Fehlversuche, die ein anderer Cluster-Knoten gezählt hat (ohne erneute Weitergabe).
pub fn hit_remote(bucket: &str, ts: f64, n: u32) {
    record_hits(bucket, ts.min(db::now()), n);
}

fn record_hits(bucket: &str, ts: f64, n: u32) {
    let store = if is_account_bucket(bucket) { &ACCOUNT_FAILS } else { &FAILS };
    let mut f = store.lock().unwrap_or_else(|e| e.into_inner());
    let lst = f.map.entry(bucket.to_string()).or_default();
    lst.extend(std::iter::repeat_n(ts, (n as usize).min(HIT_CAP)));
    // Obergrenze pro Bucket muss über dem größten Limit liegen (Konto-Drossel 60) – sonst greift sie nie
    if lst.len() > HIT_CAP {
        let d = lst.len() - HIT_CAP;
        lst.drain(..d);
    }
}

// --- Client-IP / Proxy ---------------------------------------------------------------------------------------------
/// Kommt der Request nachweislich vom eigenen nginx (Shared Secret)?
pub fn via_proxy(req: &ReqInfo) -> bool {
    let secret = &config::get().proxy_secret;
    !secret.is_empty() && compare_digest(req.header("x-lr-proxy").unwrap_or("").as_bytes(), secret.as_bytes())
}

/// X-Real-IP nur vertrauen, wenn der Request vom eigenen nginx kommt; sonst Fallback auf req.peer.
pub fn client_ip(req: &ReqInfo) -> String {
    if via_proxy(req)
        && let Some(v) = req.header("x-real-ip")
        && !v.is_empty()
    {
        return v.to_string();
    }
    req.peer.map(|p| p.ip().to_string()).unwrap_or_else(|| "?".into())
}

/// Darf der Host-Header dieses Requests in eine Client-Konfiguration? Nur wenn `public_url` gesetzt ist
/// (dann zählt sie, nicht der Header) oder der Host nachweislich zu diesem Request gehört:
/// Loopback, eine im `lan_allowlist`-Setting/env freigegebene Adresse oder die IP des direkten Peers.
/// Fremde Host-Namen werden so nie reflektiert (Host-Header-Vergiftung).
pub fn host_reflection_ok(req: &ReqInfo) -> bool {
    let pu = db::get_setting("public_url");
    if !pu.trim().is_empty() {
        return true;
    }
    let host = req.netloc.split('@').next_back().unwrap_or("").trim();
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host).trim_end_matches('.');
    if bare.is_empty() {
        return false;
    }
    if crate::net::public::is_loopback_host(bare) {
        return true;
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if crate::net::public::host_allowed(bare) {
            return true;
        }
        // Direkte Verbindung ohne Proxy: Host-IP == Peer-IP heißt „wirklich von hier".
        return req.peer.is_some_and(|p| p.ip() == ip);
    }
    crate::net::public::host_allowed(bare)
}

/// Wie `public_base`, aber `None`, wenn weder `public_url` noch ein vertrauenswürdiger Host vorliegt.
/// Discovery-Endpunkte antworten dann mit einer klaren Fehlermeldung statt einer vergifteten URL.
pub fn public_base_checked(req: &ReqInfo) -> Option<String> {
    let pu = db::get_setting("public_url");
    let pu = pu.trim().trim_end_matches('/');
    if !pu.is_empty() {
        return Some(pu.to_string());
    }
    if !host_reflection_ok(req) {
        return None;
    }
    Some(public_base(req))
}

/// Öffentliche Basis-URL für Doku/Client-Konfigs (Einstellung `public_url`, sonst Host + Schema des Reverse Proxys).
/// `X-Forwarded-Proto` wird nur bei nachgewiesenem Reverse-Proxy (`via_proxy`) akzeptiert.
pub fn public_base(req: &ReqInfo) -> String {
    let pu = db::get_setting("public_url");
    let pu = pu.trim().trim_end_matches('/');
    if !pu.is_empty() {
        return pu.to_string();
    }
    let scheme = if via_proxy(req) {
        let fwd = req.header("x-forwarded-proto").unwrap_or("").split(',').next().unwrap_or("").trim().to_lowercase();
        if fwd == "http" || fwd == "https" { fwd } else { req.scheme.clone() }
    } else {
        req.scheme.clone()
    };
    format!("{scheme}://{}", req.netloc)
}

// --- Sessions ------------------------------------------------------------------------------------------------------
/// Abgemeldete Sessions: Logout widerruft das Cookie serverseitig (sonst bliebe ein kopiertes Cookie bis zum Ablauf
/// gültig). Kennung = SHA-256 des pro Session zufälligen CSRF-Werts; Einträge verfallen mit der Session-Laufzeit.
static REVOKED: LazyLock<Mutex<Option<std::collections::HashSet<String>>>> = LazyLock::new(|| Mutex::new(None));

fn sid_of(s: &Session) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(s.csrf.as_bytes()))
}

fn with_revoked<T>(f: impl FnOnce(&mut std::collections::HashSet<String>) -> T) -> T {
    let mut g = REVOKED.lock().unwrap_or_else(|e| e.into_inner());
    let set = g.get_or_insert_with(|| {
        db::try_q("SELECT sid FROM session_revoked WHERE exp > ?", &[&db::now()])
            .map(|rows| rows.iter().map(|r| r.str("sid").to_string()).collect())
            .unwrap_or_default()
    });
    f(set)
}

/// Diese Session ab sofort ablehnen (Logout).
pub fn revoke(s: &Session) {
    let sid = sid_of(s);
    let exp = db::now() + security::SESSION_TTL as f64;
    remember_revoked(sid.clone(), exp);
    // Andere Knoten halten ihre eigene Liste im RAM – ohne Meldung bliebe das Cookie dort gültig.
    crate::ext::v3::pg_cluster::broadcast_event("session_revoked", &serde_json::json!({"sid": sid, "exp": exp}).to_string());
}

/// Auf einem anderen Knoten abgemeldete Session auch hier ablehnen.
pub fn revoke_remote(payload: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else { return };
    if let (Some(sid), Some(exp)) = (v["sid"].as_str(), v["exp"].as_f64().filter(|e| *e > db::now())) {
        remember_revoked(sid.to_string(), exp);
    }
}

/// Liste im RAM verwerfen; der nächste Zugriff lädt sie aus der DB (nach einer Trennung vom Cluster).
pub fn reload_revoked() {
    *REVOKED.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn remember_revoked(sid: String, exp: f64) {
    let now = db::now();
    db::ex("INSERT OR IGNORE INTO session_revoked(sid, exp) VALUES(?,?)", &[&sid, &exp]);
    db::ex("DELETE FROM session_revoked WHERE exp < ?", &[&now]);
    let mut g = REVOKED.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().is_some_and(|set| set.len() > 200_000) {
        // Notbremse: In-Memory-Menge verwerfen UND auf None zurücksetzen, damit der nächste Zugriff
        // die DB neu lädt (die DB bleibt maßgeblich). Vorher blieb die geleerte Menge Some – widerrufene
        // Sessions aus der DB wurden nie wieder gesehen („Auferstehung“ gelöschter Sitzungen).
        *g = None;
    }
    let set = g.get_or_insert_with(|| {
        db::try_q("SELECT sid FROM session_revoked WHERE exp > ?", &[&db::now()])
            .map(|rows| rows.iter().map(|r| r.str("sid").to_string()).collect())
            .unwrap_or_default()
    });
    set.insert(sid);
}

fn is_revoked(s: &Session) -> bool {
    let sid = sid_of(s);
    with_revoked(|set| set.contains(&sid))
}

/// Passwortregel für neue Passwörter (Registrierung, Änderung): 10–256 Zeichen, nicht offensichtlich
/// (häufige Passwörter, nur ein Zeichen, gleich dem E-Mail-Namen). Bestehende Passwörter bleiben gültig.
pub fn password_problem(pw: &str, email: &str) -> Option<String> {
    const COMMON: &[&str] = &[
        "1234567890", "12345678910", "0123456789", "9876543210", "qwertz1234", "qwerty1234", "qwertzuiop", "qwertyuiop",
        "passwort123", "password123", "passwort1234", "password1234", "hallo12345", "geheim12345", "1q2w3e4r5t",
        "asdfghjkl1", "iloveyou12", "letmein123", "administrator", "willkommen1", "welcome123", "abcdefghij",
    ];
    let n = pw.chars().count();
    if n < 10 {
        return Some("Passwort braucht mindestens 10 Zeichen".into());
    }
    if n > 256 {
        return Some("Passwort zu lang".into());
    }
    let low = pw.to_lowercase();
    let local = email.split('@').next().unwrap_or("").to_lowercase();
    let first = pw.chars().next();
    let one_char = pw.chars().all(|c| Some(c) == first);
    if one_char || COMMON.contains(&low.as_str()) || (!local.is_empty() && low == local) {
        return Some("Passwort ist zu leicht zu erraten – bitte ein anderes wählen".into());
    }
    None
}

pub fn read_session_cookie(req: &ReqInfo) -> Option<String> {
    let pref = crate::config::cookie_name(COOKIE);
    // Bei LR_SECURE_COOKIES=1 strikt nur das __Host--Cookie akzeptieren (Cookie-Tossing-Schutz).
    req.cookie(&pref)
}

/// → (user_row, session) oder None.
pub fn current(req: &ReqInfo) -> Option<(Row, Session)> {
    let tok = read_session_cookie(req);
    let s = security::read_session(tok.as_deref())?;
    if is_revoked(&s) {
        return None;
    }
    // feat-security (Sessions): Einzelwiderruf über `user_sessions.revoked_at` (zusätzlich zu
    // `session_revoked` oben). Fehlende Zeile = vor Einführung ausgestellte Session → erlaubt.
    let jti = crate::ext::security_ext::sessions::jti_of(&s);
    if crate::ext::security_ext::sessions::is_revoked(&jti) {
        return None;
    }
    crate::ext::security_ext::sessions::touch(&jti);
    let u = db::q1("SELECT * FROM users WHERE id=?", &[&s.uid])?;
    if !u.bool("active") || !compare_digest(security::pw_version(u.str("pw_hash"), u.i64("session_epoch")).as_bytes(), s.pwv.as_bytes()) {
        return None;
    }
    Some((u, s))
}

/// Prüft ohne `touch`, ob ein roher Session-Cookie-Wert zu einer aktiven, nicht widerrufenen Session gehört.
/// Genutzt vom Seiten-Cache, damit abgemeldete oder gesperrte Sessions nie noch aus dem Cache bedient werden.
pub fn valid_session_token(tok: &str) -> bool {
    let Some(s) = security::read_session(Some(tok)) else { return false };
    if is_revoked(&s) {
        return false;
    }
    let jti = crate::ext::security_ext::sessions::jti_of(&s);
    if crate::ext::security_ext::sessions::is_revoked(&jti) {
        return false;
    }
    let Some(u) = db::q1("SELECT active, pw_hash, session_epoch FROM users WHERE id=?", &[&s.uid]) else { return false };
    u.bool("active") && compare_digest(security::pw_version(u.str("pw_hash"), u.i64("session_epoch")).as_bytes(), s.pwv.as_bytes())
}

/// Nur lokale Pfade – kein //host, /\host, Schema oder Steuerzeichen (auch nicht nach Prozent-Dekodierung, R1-2).
pub fn safe_next(n: Option<&str>) -> String {
    let Some(n) = n else { return "/".into() };
    if !n.starts_with('/') || n.starts_with("//") {
        return "/".into();
    }
    // Prüfung auf beiden Fassungen: Original und einmalig prozent-dekodiert (gegen %2F/%5C-Tricks)
    let decoded = pct_decode(n);
    for v in [n, decoded.as_str()] {
        if v.starts_with("//")
            || v.contains('\\')
            || v.chars().any(|c| (c as u32) < 32 || (c as u32) == 0x7f)
            || leading_scheme(v)
        {
            return "/".into();
        }
    }
    n.to_string()
}

/// `%XX` einmal dekodieren (nur für die Prüfung in `safe_next`); ungültige Sequenzen bleiben roh.
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16)
        {
            o.push(v);
            i += 3;
            continue;
        }
        o.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// Schema vor dem ersten `/` (z. B. `https:...` oder `javascript:...`) → true.
fn leading_scheme(v: &str) -> bool {
    // nur prüfen, wenn kein `/` vor dem `:` steht (relativer Pfad darf `:` später enthalten, z. B. in der Query)
    match v.find(':') {
        Some(p) => {
            let first_slash = v.find('/').unwrap_or(usize::MAX);
            p < first_slash
        }
        None => false,
    }
}

fn pct_encode(s: &str, safe: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) || safe.as_bytes().contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// `urllib.parse.quote(s)` (safe="/")
pub fn quote(s: &str) -> String {
    pct_encode(s, "/")
}

/// `urllib.parse.quote_plus(s)`
pub fn quote_plus(s: &str) -> String {
    pct_encode(s, "").replace("%20", "+")
}

/// 303-Redirect wie `go(url, msg, err)`; Location wie Starlettes RedirectResponse kodiert.
pub fn go(url: &str, msg: Option<&str>, err: Option<&str>) -> Response {
    let sep = if url.contains('?') { "&" } else { "?" };
    let mut u = url.to_string();
    if let Some(m) = msg.filter(|m| !m.is_empty()) {
        u.push_str(&format!("{sep}msg={}", quote(m)));
    } else if let Some(e) = err.filter(|e| !e.is_empty()) {
        u.push_str(&format!("{sep}err={}", quote(e)));
    }
    redirect(&u, StatusCode::SEE_OTHER)
}

pub fn redirect(url: &str, status: StatusCode) -> Response {
    let loc = pct_encode(url, ":/%#?=@[]!$&'()*+,;");
    let mut r = Response::new(axum::body::Body::empty());
    *r.status_mut() = status;
    if let Ok(v) = HeaderValue::from_str(&loc) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

pub fn html_response(text: &str, status: StatusCode) -> Response {
    (status, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], text.to_string()).into_response()
}

/// Login + CSRF (bei POST) – synchron. `form_csrf` = Feld `csrf` des bereits geparsten Formulars (nur nötig, wenn kein
/// `x-csrf-token`-Header gesetzt ist). → Ok((user, session)) oder Err(fertige Antwort).
pub fn need_user(req: &ReqInfo, admin: bool, form_csrf: Option<&str>) -> Result<(Row, Session), Response> {
    let Some((u, s)) = current(req) else {
        return Err(go(&format!("/login?next={}", quote(&req.path)), None, None));
    };
    if admin && u.str("role") != "admin" {
        return Err(html_response("Nur für Admins.", StatusCode::FORBIDDEN));
    }
    if !matches!(req.method, axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS) {
        let token = match req.header("x-csrf-token") {
            Some(t) if !t.is_empty() => t,
            _ => form_csrf.unwrap_or(""),
        };
        if !compare_digest(token.as_bytes(), s.csrf.as_bytes()) {
            return Err(html_response("CSRF-Token ungültig – Seite neu laden.", StatusCode::FORBIDDEN));
        }
    }
    Ok((u, s))
}
