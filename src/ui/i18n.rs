//! Serverseitige Mehrsprachigkeit (DE / EN): Sprach-Erkennung aus Cookie `lr_lang` bzw. `Accept-Language`,
//! Endpunkt `GET /lang/{code}?next=...` zum Umschalten und Template-Helfer `tr(de, en)`.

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

/// Erkennt `"de"` oder `"en"` aus Cookie `lr_lang` (Vorrang) oder `Accept-Language`.
/// Ohne Header (Tests, Bots) bleibt `"de"` der Standard.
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
    "de"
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
    let mut cookie = format!("{LANG_COOKIE}={lang}; Path=/; Max-Age=31536000; SameSite=Lax");
    if secure_cookies() {
        cookie.push_str("; Secure");
    }
    let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, next)]).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}
