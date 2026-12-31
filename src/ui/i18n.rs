//! Serverseitige Mehrsprachigkeit (DE / EN): Sprach-Erkennung aus Cookie `lr_lang` bzw. `Accept-Language`
//! (sonst Einstellung `default_lang`), Endpunkt `GET /lang/{code}?next=...` zum Umschalten und Template-Helfer
//! `tr(de, en)`. Für Texte aus Rust (API-Fehler, Formular-Meldungen) gilt die Sprache des laufenden Requests:
//! [`lang_layer`] legt sie als Task-Local ab, [`t`] und [`crate::tr!`] lesen sie.

use axum::extract::Path;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::req::ReqInfo;
use super::session::{safe_next, secure_cookies};

pub const LANG_COOKIE: &str = "lr_lang";

/// Liest den Wert eines bestimmten Cookies aus dem `Cookie`-Header.
fn cookie_val<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            return Some(v.trim());
        }
    }
    None
}

tokio::task_local! {
    static REQ_LANG: &'static str;
}

/// Standardsprache der Instanz (Admin → Einstellungen, `default_lang`): gilt, wenn weder Cookie noch
/// `Accept-Language` entscheiden – also für die meisten API-Clients und Bots. Ohne Einstellung `"de"`.
pub fn default_lang() -> &'static str {
    if crate::db::get_setting("default_lang").trim().eq_ignore_ascii_case("en") { "en" } else { "de" }
}

/// Sprache des laufenden Requests (von [`lang_layer`] gesetzt); außerhalb eines Requests die Standardsprache.
pub fn cur_lang() -> &'static str {
    REQ_LANG.try_with(|l| *l).unwrap_or_else(|_| default_lang())
}

/// `true`, wenn der laufende Request Englisch spricht.
pub fn is_en() -> bool {
    cur_lang() == "en"
}

/// Fester Text in der Sprache des laufenden Requests.
pub fn t(de: &'static str, en: &'static str) -> &'static str {
    if is_en() { en } else { de }
}

/// Führt `f` mit fester Sprache aus (Tests, Hintergrundjobs mit bekannter Sprache).
pub async fn with_lang<F: std::future::Future>(lang: &'static str, f: F) -> F::Output {
    REQ_LANG.scope(if lang == "en" { "en" } else { "de" }, f).await
}

/// Middleware: Sprache einmal pro Request erkennen und für alle Rust-Texte im Request bereitstellen.
/// Im EN-Modus werden JSON-Meldungen (Fehler aller Pfade, dazu Antworten der Oberflächen-APIs) über den
/// Meldungs-Katalog übersetzt ([`super::msgs`]) – die Logik dahinter arbeitet weiter mit den deutschen Texten.
pub async fn lang_layer(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let lang = detect_lang(req.headers());
    let path = req.uri().path().to_string();
    let resp = REQ_LANG.scope(lang, next.run(req)).await;
    if lang != "en" {
        return resp;
    }
    translate_json(resp, &path).await
}

/// Größte JSON-Antwort, die zum Übersetzen gepuffert wird.
const JSON_MAX: u64 = 512 * 1024;

async fn translate_json(resp: Response, path: &str) -> Response {
    use axum::body::{Body, HttpBody};
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json") || ct.contains("+json"));
    let ui_api = path.starts_with("/api/") && !path.starts_with("/api/v1/") || path.starts_with("/admin/") || path.starts_with("/settings/");
    if !is_json || !(resp.status().as_u16() >= 400 || ui_api) {
        return resp;
    }
    let small = resp.body().size_hint().exact().is_some_and(|n| n <= JSON_MAX);
    if !small {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, JSON_MAX as usize).await else {
        return Response::from_parts(parts, Body::empty());
    };
    let mut v: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return Response::from_parts(parts, Body::from(bytes)),
    };
    if !super::msgs::json_to_en(&mut v) {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let out = serde_json::to_vec(&v).unwrap_or_else(|_| bytes.to_vec());
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(out))
}

/// Formatierter Text in der Sprache des laufenden Requests: `tr!("Noch {n} frei", "{n} left", n = 3)`.
/// Beide Formatstrings müssen dieselben Platzhalter haben (wie bei `format!`).
#[macro_export]
macro_rules! tr {
    ($de:literal, $en:literal $(,)?) => {
        if $crate::ui::i18n::is_en() { format!($en) } else { format!($de) }
    };
    ($de:literal, $en:literal, $($arg:tt)+) => {
        if $crate::ui::i18n::is_en() { format!($en, $($arg)+) } else { format!($de, $($arg)+) }
    };
}

/// Erkennt `"de"` oder `"en"` aus Cookie `lr_lang` (Vorrang) oder `Accept-Language`.
/// Ohne beides (Tests, Bots, API-Clients) gilt die Standardsprache ([`default_lang`]).
pub fn detect_lang(headers: &HeaderMap) -> &'static str {
    if let Some(c) = cookie_val(headers, LANG_COOKIE) {
        if c.eq_ignore_ascii_case("en") {
            return "en";
        }
        if c.eq_ignore_ascii_case("de") {
            return "de";
        }
    }
    if let Some(al) = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()) {
        // Erste erkannte Sprache mit höchstem Gewicht (einfach: erster Eintrag mit de/en)
        let mut best: Option<(&'static str, f32)> = None;
        for item in al.split(',') {
            let mut parts = item.trim().split(';');
            let tag = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let q = parts
                .find_map(|p| p.trim().strip_prefix("q=").and_then(|s| s.parse::<f32>().ok()))
                .unwrap_or(1.0);
            let code = if tag == "en" || tag.starts_with("en-") {
                Some("en")
            } else if tag == "de" || tag.starts_with("de-") {
                Some("de")
            } else {
                None
            };
            if let Some(c) = code
                && best.map(|(_, bq)| q > bq).unwrap_or(true)
            {
                best = Some((c, q));
            }
        }
        if let Some((c, _)) = best {
            return c;
        }
    }
    default_lang()
}

/// GET /lang/{code}?next=/models – setzt den Sprach-Cookie und leitet sicher zurück.
pub async fn set_lang(req: ReqInfo, Path(code): Path<String>) -> Response {
    let lang = if code.eq_ignore_ascii_case("en") { "en" } else { "de" };
    let next = req
        .query_param("next")
        .map(|s| safe_next(Some(s)))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            // Fallback auf Referer-Pfad gleicher Herkunft
            let r = req.headers.get(header::REFERER)?.to_str().ok()?;
            let after = r.split_once("://").map(|(_, x)| x).unwrap_or(r);
            let p = after.find('/').map(|i| &after[i..])?;
            Some(safe_next(Some(p)))
        })
        .unwrap_or_else(|| "/".to_string());
    // HttpOnly: kein JS liest lr_lang (nur der Server) – Cookie nicht per Skript auslesbar machen.
    let mut cookie = format!("{LANG_COOKIE}={lang}; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly");
    if secure_cookies() {
        cookie.push_str("; Secure");
    }
    let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, next)]).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}
