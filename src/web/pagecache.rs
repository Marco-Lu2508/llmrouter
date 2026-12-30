//! Seiten-Cache (Antwort-Bytes samt vorab komprimierter gzip-/br-Variante) für die teuren GET-Seiten und die Modell-APIs.
//!
//! Gilt nur, solange (a) der Schreib-Zähler der DB (`db::gen_all` bzw. `gen_catalog`, zählt jede Schreib-Abfrage über die
//! DB-Helfer) unverändert ist und (b) die TTL nicht abgelaufen ist (zeitabhängige Teile: „vor x min“, Zeittarife).
//! Schlüssel: Pfad+Query, Host, X-Forwarded-Proto, Session-Cookie, Sprache, Authorization/X-API-Key, anthropic-version → Nutzer-/Session-
//! spezifische Seiten (CSRF-Token, Menü) werden nie vermischt. Nur 200er ohne Set-Cookie. `LR_PAGE_CACHE=0` schaltet ab.
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use parking_lot::Mutex;

use crate::db::{self, RowExt};

/// Fremde Requests können beliebig viele Schlüssel erzeugen (`/models?x=1…`, erfundener Host). Sie bekommen einen eigenen
/// kleinen Bereich und verdrängen dort nur sich selbst – nie die Startansicht oder Seiten angemeldeter Nutzer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Zone {
    /// Angemeldet bzw. gültiger Key, oder anonym ohne Query auf einem bekannten Host
    Main,
    Open,
}

impl Zone {
    /// (Einträge, Bytes)
    fn limits(self) -> (usize, usize) {
        match self {
            Zone::Main => (192, 144 * 1024 * 1024),
            Zone::Open => (64, 48 * 1024 * 1024),
        }
    }
}

/// Anteil eines einzelnen Nutzers (Session oder API-Key) an `Zone::Main`: Mit immer neuen Queries oder Headern verdrängt
/// er nur seine eigenen Einträge.
const PER_USER: (usize, usize) = (24, 24 * 1024 * 1024);

/// Body-Größe beim Cachen begrenzen (R5-11): größere Antworten werden nicht gespeichert.
const MAX_BODY: usize = 5 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Rule {
    ttl: Duration,
    /// true: nur Katalog-Zähler (Modell-APIs, anonyme Modellliste), false: jeder Schreibzugriff
    catalog_only: bool,
}

fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("LR_PAGE_CACHE").map(|v| v != "0").unwrap_or(true))
}

/// `/v1/models`-Familie: frischer Katalog (Katalog-Zähler + kurze TTL).
/// `/models`, `/compare`, `/rankings`: anonym nur Katalog-Zähler; mit Anmeldung (Menü zeigt Monatsverbrauch)
/// zählt jeder Schreibzugriff – aber mit TTL, damit ein Dauerstrom an Buchungen die Seiten nicht
/// bei jedem Request neu rechnet.
/// `/admin*` und `/settings*` werden bewusst NICHT gecacht: sie enthalten CSRF-Tokens, Flash-Meldungen
/// und sicherheitskritische Zustände, die nach Logout/Sperrung sofort verworfen sein müssen.
fn rule(path: &str, h: &HeaderMap) -> Option<Rule> {
    let secs = |s: u64, c: bool| Some(Rule { ttl: Duration::from_secs(s), catalog_only: c });
    let signed_in = !session_cookies(h).is_empty();
    match path {
        "/v1/models" | "/api/v1/models" | "/v1/embeddings/models" | "/api/v1/embeddings/models" => secs(20, true),
        "/models" | "/compare" | "/rankings" if signed_in => secs(10, false),
        "/models" | "/compare" => secs(30, true),
        "/rankings" => secs(10, true),
        _ => None,
    }
}

struct Entry {
    zone: Zone,
    /// Nutzer-ID, 0 = anonym
    owner: i64,
    gen_: u64,
    at: Instant,
    ttl: Duration,
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    compressible: bool,
    gz: OnceLock<Bytes>,
    br: OnceLock<Bytes>,
}

type Store = HashMap<String, Arc<Entry>>;
static CACHE: LazyLock<Mutex<Store>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Eintrag ablegen; ist der Anteil des Nutzers oder der Bereich voll, gehen dort die ältesten.
fn store(c: &mut Store, key: String, e: Arc<Entry>) {
    c.remove(&key);
    if e.owner != 0 {
        make_room(c, &e, PER_USER, |v| v.owner == e.owner);
    }
    make_room(c, &e, e.zone.limits(), |v| v.zone == e.zone);
    c.insert(key, e);
}

/// Älteste Einträge aus `group` entfernen, bis `e` dazupasst.
fn make_room(c: &mut Store, e: &Entry, (max_n, max_bytes): (usize, usize), group: impl Fn(&Entry) -> bool) {
    // Größen neu bestimmen: Die komprimierten Varianten entstehen erst beim ersten Abruf.
    let (mut n, mut bytes) = c.values().filter(|v| group(v)).fold((0, 0), |(n, b), v| (n + 1, b + entry_bytes(v)));
    while n >= max_n || bytes + entry_bytes(e) > max_bytes {
        let Some((k, sz)) = c.iter().filter(|(_, v)| group(v)).min_by_key(|(_, v)| v.at).map(|(k, v)| (k.clone(), entry_bytes(v))) else { break };
        c.remove(&k);
        n -= 1;
        bytes -= sz;
    }
}

fn zone_of(req: &Request, is_anon: bool) -> Zone {
    if !is_anon {
        return Zone::Main;
    }
    let host = hv(req.headers(), "host");
    let public = db::get_setting("public_url");
    let known = url::Url::parse(public.trim()).ok().is_some_and(|u| {
        let name = u.host_str().unwrap_or("");
        host.eq_ignore_ascii_case(name) || u.port().is_some_and(|p| host.eq_ignore_ascii_case(&format!("{name}:{p}")))
    }) || crate::core::endpoints::current().is_some();
    if known && req.uri().query().is_none_or(str::is_empty) { Zone::Main } else { Zone::Open }
}

fn hv<'a>(h: &'a HeaderMap, n: &str) -> &'a str {
    h.get(n).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// Werte aller Session-Cookies (normal höchstens einer). Andere Cookies ändern die Antwort nicht – die Sprache steckt
/// schon in `detect_lang` – und zählen deshalb weder für den Schlüssel noch für „angemeldet“.
/// Bei `LR_SECURE_COOKIES=1` strikt nur `__Host-lr_s` (Cookie-Tossing-Schutz).
fn session_cookies(h: &HeaderMap) -> Vec<String> {
    let name = crate::config::cookie_name(crate::config::COOKIE);
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(k, _)| k.trim() == name)
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
        .collect()
}

/// Schlüssel aus Hash der relevanten Felder (R5-11): keine rohen Cookie-/Auth-Werte als Schlüssel.
/// Frei wählbare Header zählen nur mit dem, was die Antwort wirklich ändert: Bei `x-forwarded-proto` http/https, bei
/// `anthropic-version` nur, ob er gesetzt ist; `x-lr-geo` und `x-forwarded-host` bei anonymen Requests gar nicht.
fn key_of(req: &Request, is_anon: bool) -> String {
    let h = req.headers();
    let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("");
    let lang = crate::ui::i18n::detect_lang(h);
    // Eigener Endpoint des Requests (Pfad `/<slug>/v1/models` → `/v1/models` oder eigener Host, auch hinter Proxy)
    let ep = crate::core::endpoints::current().map(|e| e.slug.clone()).unwrap_or_default();
    let cookies = session_cookies(h).join("; ");
    let xfh = if is_anon { "" } else { hv(h, "x-forwarded-host") };
    let geo = if is_anon { "" } else { hv(h, "x-lr-geo") };
    let fwd = hv(h, "x-forwarded-proto").split(',').next().unwrap_or("").trim();
    let proto = ["https", "http"].into_iter().find(|p| fwd.eq_ignore_ascii_case(p)).unwrap_or("");
    let ant = !hv(h, "anthropic-version").is_empty();
    let raw = format!(
        "{pq}\0{lang}\0{}\0{xfh}\0{geo}\0{}\0{cookies}\0{}\0{}\0{}\0{ep}",
        hv(h, "host"), proto,
        hv(h, "authorization"), hv(h, "x-api-key"), ant
    );
    crate::security::hash_key(&raw)
}

fn entry_bytes(e: &Entry) -> usize {
    e.body.len()
        + e.gz.get().map(|b| b.len()).unwrap_or(0)
        + e.br.get().map(|b| b.len()).unwrap_or(0)
}

/// Zu wem gehört der Request? `Some(0)` = anonym, `Some(id)` = gültige Session bzw. gültiger API-Key dieses Nutzers.
/// `None` bei unbekannten (willkürlichen) Session- oder Auth-Werten: nicht cachen (R5-11), sonst ließe sich der Cache mit
/// beliebig vielen Fake-Einträgen fluten.
fn owner_of(h: &HeaderMap) -> Option<i64> {
    let auth = hv(h, "authorization");
    let xapi = hv(h, "x-api-key");
    // Session-Cookies vorhanden: nur mit gültiger, nicht widerrufener Session eines aktiven Nutzers bekannt.
    let sessions = session_cookies(h);
    if let Some(tok) = sessions.first() {
        let valid = sessions.iter().all(|t| crate::ui::session::valid_session_token(t));
        return crate::security::read_session(Some(tok)).filter(|_| valid).map(|s| s.uid);
    }
    if auth.is_empty() && xapi.is_empty() {
        return Some(0);
    }
    // Authorization/X-API-Key ohne Session (Bearer case-insensitiv): nur cachen, wenn ein Key dazu existiert.
    let key = match auth.get(..7) {
        Some(p) if p.eq_ignore_ascii_case("bearer ") => &auth[7..],
        _ if !auth.is_empty() => auth,
        _ => xapi,
    };
    let (k, u) = crate::core::key::lookup_key(key.trim())?;
    crate::core::gate::gate(&k, &u, crate::core::gate::Use::Read, None, false).is_ok().then(|| u.i64("id"))
}

/// Gewünschte Kodierung wie tower-http: höchste q, bei Gleichstand br vor gzip; `q=0` schließt aus.
fn pick_encoding(ae: &str) -> Option<&'static str> {
    let (mut br, mut gz, mut star) = (None, None, None);
    for part in ae.split(',') {
        let mut it = part.trim().splitn(2, ';');
        let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = it.next().and_then(|p| p.trim().strip_prefix("q=").or_else(|| p.trim().strip_prefix("Q="))).and_then(|v| v.trim().parse::<f32>().ok()).unwrap_or(1.0);
        match name.as_str() {
            "br" => br = Some(q),
            "gzip" => gz = Some(q),
            "*" => star = Some(q),
            _ => {}
        }
    }
    let (b, g) = (br.or(star).unwrap_or(0.0), gz.or(star).unwrap_or(0.0));
    if b <= 0.0 && g <= 0.0 {
        None
    } else if b >= g {
        Some("br")
    } else {
        Some("gzip")
    }
}

fn gzip(b: &[u8]) -> Bytes {
    let mut e = flate2::write::GzEncoder::new(Vec::with_capacity(b.len() / 6 + 64), flate2::Compression::new(6));
    let _ = e.write_all(b);
    Bytes::from(e.finish().unwrap_or_default())
}

fn brotli(b: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(b.len() / 8 + 64);
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 8192, 5, 22);
        let _ = w.write_all(b);
    }
    Bytes::from(out)
}

async fn respond(e: Arc<Entry>, ae: &str) -> Response {
    let enc = if e.compressible && e.body.len() >= 32 { pick_encoding(ae) } else { None };
    let (body, enc) = match enc {
        None => (e.body.clone(), None),
        Some(kind) => {
            let cell = if kind == "br" { &e.br } else { &e.gz };
            let b = match cell.get() {
                Some(b) => b.clone(),
                None => {
                    let e2 = e.clone();
                    tokio::task::spawn_blocking(move || {
                        let c = if kind == "br" { &e2.br } else { &e2.gz };
                        c.get_or_init(|| if kind == "br" { brotli(&e2.body) } else { gzip(&e2.body) }).clone()
                    })
                    .await
                    .unwrap_or_else(|_| e.body.clone())
                }
            };
            (b, Some(kind))
        }
    };
    let mut r = Response::new(Body::from(body.clone()));
    *r.status_mut() = e.status;
    *r.headers_mut() = e.headers.clone();
    let h = r.headers_mut();
    if let Some(k) = enc {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static(k));
    }
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    r
}

pub async fn layer(req: Request, next: Next) -> Response {
    if req.method() != Method::GET || !enabled() {
        return next.run(req).await;
    }
    let Some(rule) = rule(req.uri().path(), req.headers()) else { return next.run(req).await };
    // Bei login_wall oder ungültigem/widerrufenem Cookie nicht aus dem Cache bedienen.
    let path = req.uri().path();
    let is_api_path = crate::web::is_api_path(path);
    let Some(owner) = owner_of(req.headers()) else { return next.run(req).await };
    if !is_api_path && db::get_setting("login_required") == "1" && session_cookies(req.headers()).is_empty() {
        return next.run(req).await;
    }
    let ae = hv(req.headers(), "accept-encoding").to_string();
    let is_anon = owner == 0;
    let key = key_of(&req, is_anon);
    let zone = zone_of(&req, is_anon);
    let gen_ = if rule.catalog_only { db::gen_catalog() } else { db::gen_all() };
    let hit = CACHE.lock().get(&key).cloned();
    if let Some(e) = hit
        && e.gen_ == gen_ && e.at.elapsed() < e.ttl
    {
        return respond(e, &ae).await;
    }
    // Miss: unkomprimiert rechnen lassen (der Cache hält die Varianten selbst)
    let mut req = req;
    req.headers_mut().remove(header::ACCEPT_ENCODING);
    let resp = next.run(req).await;
    let (mut parts, mut body) = resp.into_parts();
    // Body begrenzt lesen (R5-11): Antworten > MAX_BODY werden ungecached gestreamt durchgereicht (kein 500).
    let mut buf: Vec<u8> = Vec::new();
    let mut overflow = false;
    let mut extra_frame: Option<axum::body::Bytes> = None;
    loop {
        use http_body_util::BodyExt;
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if buf.len().saturating_add(data.len()) > MAX_BODY {
                        overflow = true;
                        extra_frame = Some(data);
                        break;
                    }
                    buf.extend_from_slice(&data);
                }
            }
            Some(Err(_)) => return Response::builder().status(StatusCode::BAD_GATEWAY).body(Body::empty()).unwrap_or_default(),
            None => break,
        }
    }
    if overflow {
        use futures::StreamExt;
        let mut prefix = Vec::with_capacity(2);
        if !buf.is_empty() {
            prefix.push(Ok::<_, axum::Error>(Bytes::from(buf)));
        }
        if let Some(d) = extra_frame {
            prefix.push(Ok::<_, axum::Error>(d));
        }
        let rest = body.into_data_stream();
        return Response::from_parts(parts, Body::from_stream(futures::stream::iter(prefix).chain(rest)));
    }
    let bytes = Bytes::from(buf);
    let ct = hv(&parts.headers, "content-type");
    let compressible = !parts.headers.contains_key(header::CONTENT_ENCODING) && (ct.starts_with("text/html") || ct.starts_with("application/json"));
    let cacheable = parts.status == StatusCode::OK && !parts.headers.contains_key(header::SET_COOKIE) && compressible && bytes.len() <= MAX_BODY;
    parts.headers.remove(header::CONTENT_LENGTH);
    let e = Arc::new(Entry {
        zone,
        owner,
        gen_,
        at: Instant::now(),
        ttl: rule.ttl,
        status: parts.status,
        headers: parts.headers,
        body: bytes,
        compressible,
        gz: OnceLock::new(),
        br: OnceLock::new(),
    });
    if cacheable {
        store(&mut CACHE.lock(), key, e.clone());
    }
    respond(e, &ae).await
}

/// Alles verwerfen (Tests).
pub fn clear() {
    CACHE.lock().clear();
}

/// Nur für Tests: (Einträge, Bytes) des Caches.
pub fn stats_for_test() -> (usize, usize) {
    let c = CACHE.lock();
    (c.len(), c.values().map(|e| entry_bytes(e)).sum())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(zone: Zone, owner: i64) -> Arc<Entry> {
        Arc::new(Entry {
            zone,
            owner,
            gen_: 0,
            at: Instant::now(),
            ttl: Duration::from_secs(30),
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"x"),
            compressible: true,
            gz: OnceLock::new(),
            br: OnceLock::new(),
        })
    }

    #[test]
    fn open_requests_never_evict_the_main_zone() {
        let mut c = Store::new();
        store(&mut c, "start".into(), entry(Zone::Main, 0));
        for i in 0..1000 {
            store(&mut c, format!("flut{i}"), entry(Zone::Open, 0));
        }
        assert!(c.contains_key("start"));
        assert_eq!(c.len(), 1 + Zone::Open.limits().0);
        assert!(c.contains_key("flut999") && !c.contains_key("flut0"));
    }
    #[test]
    fn a_user_only_evicts_own_entries() {
        let mut c = Store::new();
        store(&mut c, "start".into(), entry(Zone::Main, 0));
        store(&mut c, "andere".into(), entry(Zone::Main, 1));
        for i in 0..1000 {
            store(&mut c, format!("flut{i}"), entry(Zone::Main, 2));
        }
        assert!(c.contains_key("start") && c.contains_key("andere") && c.contains_key("flut999"));
        assert_eq!(c.len(), 2 + PER_USER.0);
    }
}
