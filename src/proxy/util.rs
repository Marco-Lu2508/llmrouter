//! Port von app/proxy.py: Antworttypen, Fehlerformate (OpenAI/Anthropic), Header-/Schlüssel-Helfer, kleine Formatierer.
use std::sync::LazyLock;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, request::Parts};
use axum::response::Response;
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::core::Route;
use crate::db::Row;

/// Request-Sicht (Header, Pfad, Query) – alles, was Python über `request` liest.
#[derive(Clone, Debug)]
pub struct Rq {
    pub headers: HeaderMap,
    pub path: String,
    pub query: Vec<(String, String)>,
}

impl Rq {
    pub fn from_parts(p: &Parts) -> Rq {
        Rq {
            headers: p.headers.clone(),
            path: p.uri.path().to_string(),
            query: crate::ui::req::parse_urlencoded(p.uri.query().unwrap_or("").as_bytes()),
        }
    }

    /// Header-Wert oder "" (Starlette `headers.get(k, "")`).
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
    }

    pub fn qp(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// JSON-Antwort mit Status und Zusatz-Headern (Python `JSONResponse`) – der Body bleibt als Wert lesbar
/// (Antwort-Cache, Modell-Fallback prüfen ihn).
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

/// Ergebnis der Pipeline: JSON-Antwort oder (unpufferter) Stream.
pub enum Rsp {
    Json(Reply),
    Stream(Response),
}

impl Rsp {
    pub fn json(status: u16, body: Value) -> Rsp {
        Rsp::Json(Reply { status, body, headers: Vec::new() })
    }

    pub fn status(&self) -> u16 {
        match self {
            Rsp::Json(r) => r.status,
            Rsp::Stream(r) => r.status().as_u16(),
        }
    }

    pub fn set_header(&mut self, k: &str, v: &str) {
        match self {
            Rsp::Json(r) => {
                r.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
                r.headers.push((k.to_string(), v.to_string()));
            }
            Rsp::Stream(r) => {
                if let (Ok(n), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                    r.headers_mut().insert(n, val);
                }
            }
        }
    }

    pub fn into_response(self) -> Response {
        match self {
            Rsp::Json(r) => json_response(r.status, &r.body, &r.headers),
            Rsp::Stream(r) => r,
        }
    }
}

/// Starlette `JSONResponse`: kompaktes JSON (ensure_ascii=False), content-type application/json.
pub fn json_response(status: u16, body: &Value, headers: &[(String, String)]) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"null".to_vec());
    let mut b = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header("content-type", "application/json")
        .header("content-length", bytes.len());
    for (k, v) in headers {
        if let (Ok(n), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            b = b.header(n, val);
        }
    }
    b.body(Body::from(bytes)).unwrap_or_default()
}

/// Anthropic-Fehlertypen je Status.
pub fn an_err_type(status: u16) -> &'static str {
    match status {
        400 => "invalid_request_error",
        401 => "authentication_error",
        402 => "billing_error",
        403 => "permission_error",
        404 => "not_found_error",
        413 => "request_too_large",
        429 => "rate_limit_error",
        529 => "overloaded_error",
        _ => "api_error",
    }
}

/// Fehler im Client-Format (`fmt` = anthropic | openai).
pub fn err(fmt: &str, status: u16, msg: &str, code: Option<&str>) -> Rsp {
    if fmt == "anthropic" {
        return Rsp::json(status, json!({"type": "error", "error": {"type": an_err_type(status), "message": msg}}));
    }
    Rsp::json(
        status,
        json!({"error": {"message": msg, "type": code.unwrap_or_else(|| an_err_type(status)), "code": status}}),
    )
}

/// API-Key aus Authorization (Bearer) bzw. x-api-key.
pub fn raw_key(rq: &Rq) -> String {
    let h = rq.header("authorization");
    if h.len() >= 7 && h[..7].eq_ignore_ascii_case("bearer ") {
        return h[7..].trim().to_string();
    }
    rq.header("x-api-key").trim().to_string()
}

/// `_rv` für Zeilen: Spalte oder None (fehlt / NULL).
pub fn rv<'a>(row: &'a Row, k: &str) -> Option<&'a Value> {
    row.get(k).filter(|v| !v.is_null())
}

/// Route als Zeile (für Module, die noch `Row` erwarten: funds, tiers.available, media).
pub fn route_row(r: &Route) -> Row {
    match serde_json::to_value(r) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

/// Anzeigename des Providers (`_plabel`).
pub fn plabel(r: &Route) -> String {
    match r.plabel.as_deref() {
        Some(l) if !l.is_empty() => l.to_string(),
        _ => r.pname.clone(),
    }
}

/// `f"${v:.6f}".rstrip("0").rstrip(".") if v < 0.01 else f"${v:.4f}"`.
pub fn fmt_usd(v: f64) -> String {
    if v < 0.01 {
        format!("${v:.6}").trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        format!("${v:.4}")
    }
}

/// `_ago`: Sekunden → „12 s“ / „5 min“ / „1.5 h“.
pub fn ago(sec: Option<f64>) -> String {
    match sec {
        None => "–".to_string(),
        Some(s) if s < 90.0 => format!("{} s", py_round0(s)),
        Some(s) if s < 5400.0 => format!("{} min", py_round0(s / 60.0)),
        Some(s) => format!("{:.1} h", s / 3600.0),
    }
}

/// Python `f"{x:.0f}"` (Rundung zur geraden Zahl wie `format`).
pub fn py_round0(x: f64) -> String {
    format!("{x:.0}")
}

static TITLE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\w .,:()+&'/-]").expect("konstantes Regex"));

/// App-Name aus X-Title: nur harmlose Zeichen, max. 40.
pub fn clean_title(v: Option<&str>) -> Option<String> {
    let v = v.filter(|s| !s.is_empty())?;
    let cleaned = TITLE_RE.replace_all(v, "");
    let t: String = cleaned.trim().chars().take(40).collect();
    let t = t.trim().to_string();
    (!t.is_empty()).then_some(t)
}

/// Nur Origin (Schema + Host) speichern, keine Pfade/Tokens.
pub fn clean_url(v: &str) -> Option<String> {
    let v: String = v.trim().chars().take(200).collect();
    let sp = url::Url::parse(&v).ok()?;
    if sp.scheme() != "http" && sp.scheme() != "https" {
        return None;
    }
    let host = sp.host_str()?;
    let netloc = match sp.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    Some(format!("{}://{}", sp.scheme(), netloc))
}

static SECRETISH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(sk-[A-Za-z0-9_\-]{4,}|key[-_]?[A-Za-z0-9]{12,}|Bearer\s+\S+|org-[A-Za-z0-9]{8,}|AIza[0-9A-Za-z_\-]{20,}|ksk_[A-Za-z0-9_\-]+|(?:AKIA|ASIA)[0-9A-Z]{16}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]+|hf_[A-Za-z0-9]{10,}|xox[bpas]-[A-Za-z0-9\-]+|eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+|(?:api[_-]?key|access[_-]?token|token|secret|password|key)\s*[:=]\s*\S+|(?:x-api-key|authorization)\s*[:=]\s*(?:Bearer\s+|Token\s+)?\S+|[0-9a-fA-F]{32,}|[A-Za-z0-9+/]{32,}={0,2})",
    )
    .expect("konstantes Regex")
});

/// Geheimnisähnliche Muster aus Fehlertexten entfernen.
pub fn redact(s: &str) -> String {
    SECRETISH.replace_all(s, "[…]").into_owned()
}

/// Fehlertext für Client/DB/Export: geschwärzt und auf `n` Zeichen gekürzt (nach dem Schwärzen).
pub fn redact_cut(s: &str, n: usize) -> String {
    redact(s).chars().take(n).collect()
}

/// Höchste Größe eines Fehlerbodys, der gelesen wird (1 MB, R5-9).
pub const ERR_BODY_MAX: usize = 1 << 20;

/// Fehlerbody größenbegrenzt lesen: streamend abbrechen statt `resp.bytes()`.
pub async fn err_body_bytes(resp: reqwest::Response) -> Vec<u8> {
    use futures::StreamExt;
    let mut s = resp.bytes_stream();
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = s.next().await {
        match chunk {
            Ok(b) => {
                let room = ERR_BODY_MAX.saturating_sub(out.len());
                out.extend_from_slice(&b[..b.len().min(room)]);
                if out.len() >= ERR_BODY_MAX {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    out
}

pub const UA_APPS: &[(&str, &str)] = &[
    ("claude-cli", "Claude Code"),
    ("claude-code", "Claude Code"),
    ("cline", "Cline"),
    ("roo", "Roo Code"),
    ("kilo", "Kilo Code"),
    ("cursor", "Cursor"),
    ("librechat", "LibreChat"),
    ("open-webui", "Open WebUI"),
    ("hermes", "Hermes"),
    ("aider", "Aider"),
    ("continue", "Continue"),
    ("sillytavern", "SillyTavern"),
    ("anthropic/python", "Anthropic SDK"),
    ("anthropic/js", "Anthropic SDK"),
    ("openai/python", "OpenAI SDK"),
    ("openai/js", "OpenAI SDK"),
    ("curl", "curl"),
    ("llmrouter-web", "Web-Chat"),
];

pub fn ua_app(ua: &str) -> Option<String> {
    let u = ua.to_lowercase();
    UA_APPS.iter().find(|(n, _)| u.contains(n)).map(|(_, name)| name.to_string())
}

/// Python `float(v)` auf JSON-Zahlen/-Strings, sonst None.
pub fn to_f(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
}

/// Python-Wahrheitswert.
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `str(x)` wie Python für JSON-Werte.
pub fn pystr(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        other => crate::pyjson::dumps(other),
    }
}

/// Zeit in Sekunden.
pub fn now() -> f64 {
    crate::core::now_ts()
}

/// Tausenderpunkt wie Python `f"{n:,}".replace(",", ".")`.
pub fn group(n: i64) -> String {
    let s = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

/// Query für den Anbieter: nur die dokumentierten Parameter `allowed`, Listen auch als `name[]`. Leer oder mit `?` davor.
pub fn forward_query(rq: &Rq, allowed: &[&str]) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.extend_pairs(rq.query.iter().filter(|(k, _)| allowed.contains(&k.strip_suffix("[]").unwrap_or(k))));
    let q = q.finish();
    if q.is_empty() { q } else { format!("?{q}") }
}

/// Liest eine Upstream-Antwort streaming bis maximal `max_bytes` Bytes (OOM-DoS-Schutz).
pub async fn read_limited(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
        return Err(format!("Antwort zu groß (> {max_bytes} Bytes)"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| redact_cut(&e.to_string(), 160))? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("Antwort zu groß (> {max_bytes} Bytes)"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// URL-Validierung für `public_url`: leer erlaubt; sonst strikt `http://` oder `https://`,
/// kein Userinfo, kein Query/Fragment und keine Steuerzeichen (verhindert YAML-/Header-Injection).
pub fn validate_public_url(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Öffentliche URL darf keine Leer- oder Steuerzeichen enthalten".into());
    }
    let u = url::Url::parse(s).map_err(|_| "Öffentliche URL ist ungültig".to_string())?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("Öffentliche URL muss mit http:// oder https:// beginnen".into());
    }
    if u.host_str().is_none_or(|h| h.is_empty()) {
        return Err("Öffentliche URL benötigt einen Host".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Öffentliche URL darf keinen Benutzernamen oder Passwort enthalten".into());
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("Öffentliche URL darf keine Query-Parameter oder Fragmente enthalten".into());
    }
    Ok(s.to_string())
}

/// Prüft, ob eine URL eine immer gesperrte Link-Local-, Metadata-, Unspecified- oder Multicast-Adresse nutzt.
/// Streift eckige Klammern bei IPv6-Literalen ab, löst IPv4-mapped IPv6 (`::ffff:...`) auf und sperrt `fd00:ec2::254`.
pub fn is_always_blocked_ip(host: &str) -> bool {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    match clean.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            let o = ip.octets();
            ip.is_unspecified() || ip.is_multicast() || (o[0] == 169 && o[1] == 254)
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                let o = v4.octets();
                return v4.is_unspecified() || v4.is_multicast() || (o[0] == 169 && o[1] == 254);
            }
            let seg = ip.segments();
            let aws_ec2_meta = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            ip.is_unspecified() || ip.is_multicast() || (seg[0] & 0xffc0) == 0xfe80 || aws_ec2_meta
        }
        Err(_) => false,
    }
}

/// Prüft `LR_PLAIN_UPSTREAMS` auf exakten Host (bzw. `host:port`) statt unsicherem URL-Substring.
pub fn plain_upstream_match(u: &url::Url) -> bool {
    let Some(host) = u.host_str() else { return false };
    let host_l = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    let hp = u.port().map(|p| format!("{host_l}:{p}"));
    std::env::var("LR_PLAIN_UPSTREAMS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .any(|p| p == host_l || hp.as_deref() == Some(p.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_and_clean() {
        assert_eq!(fmt_usd(0.0012), "$0.0012");
        assert_eq!(fmt_usd(0.5), "$0.5000");
        assert_eq!(ago(Some(30.0)), "30 s");
        assert_eq!(ago(Some(600.0)), "10 min");
        assert_eq!(ago(None), "–");
        assert_eq!(clean_title(Some("My <App>!")).as_deref(), Some("My App"));
        assert_eq!(clean_url("https://x.example.com/a/b?t=1").as_deref(), Some("https://x.example.com"));
        assert_eq!(clean_url("ftp://x"), None);
        assert_eq!(redact("bad sk-abcd1234 Bearer xyz"), "bad […] […]");
        assert_eq!(ua_app("Mozilla curl/8"), Some("curl".into()));
    }

    #[test]
    fn ssrf_and_public_url_hardening() {
        assert!(is_always_blocked_ip("[fe80::1]"));
        assert!(is_always_blocked_ip("fe80::1"));
        assert!(is_always_blocked_ip("[::ffff:169.254.169.254]"));
        assert!(is_always_blocked_ip("169.254.169.254"));
        assert!(is_always_blocked_ip("[fd00:ec2::254]"));
        assert!(is_always_blocked_ip("0.0.0.0"));
        assert!(!is_always_blocked_ip("8.8.8.8"));
        assert!(!is_always_blocked_ip("api.openai.com"));

        assert_eq!(validate_public_url("").unwrap(), "");
        assert_eq!(validate_public_url("https://router.example.org/").unwrap(), "https://router.example.org");
        assert!(validate_public_url("https://router.example.org\nfoo: bar").is_err());
        assert!(validate_public_url("javascript:alert(1)").is_err());
        assert!(validate_public_url("https://user:pw@router.example.org").is_err());
        assert!(validate_public_url("https://router.example.org?a=1").is_err());
        assert!(validate_public_url("https://router.example.org#frag").is_err());

        // IPv4-mapped IPv6 darf nicht in ::/64 kollidieren
        assert_eq!(crate::ui::session::rate_key_ip("::ffff:1.2.3.4"), "1.2.3.4");
        assert_eq!(crate::ui::session::rate_key_ip("2001:db8:1:2:aaaa::1"), "2001:db8:1:2::/64");
    }

    #[test]
    fn redact_extended() {
        let cases = [
            "fehler ?api_key=LEAKMARKER9&n=1",
            "api_key=LEAKMARKER9",
            "key=LEAKMARKER9",
            "access_token=LEAKMARKER9",
            "token=LEAKMARKER9",
            "secret=LEAKMARKER9",
            "password=LEAKMARKER9",
            "x-api-key: LEAKMARKER9",
            "Authorization: Token LEAKMARKER9",
            "ksk_LEAKMARKER9abcdef",
            concat!("AKIA", "IOSFODNN7EXAMPLE"),
            concat!("ASIA", "IOSFODNN7EXAMPLE"),
            "ghp_1234567890abcdefghij",
            "github_pat_11ABCDEFG0aBcDeFgHiJkL",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c",
            "ffffffffffffffffffffffffffffffffffffffff", // 40 Hex-Zeichen
        ];
        for c in cases {
            let out = redact(c);
            assert!(!out.contains("LEAKMARKER9") && !out.contains(concat!("AKIA", "IOSFODNN7EXAMPLE"))
                && !out.contains(concat!("ASIA", "IOSFODNN7EXAMPLE")) && !out.contains("ghp_1234567890")
                && !out.contains("github_pat_") && !out.contains("eyJhbGci") && !out.contains("ffff"),
                "nicht geschwärzt: {c:?} -> {out:?}");
        }
        // Harmlose Texte bleiben unverändert.
        assert_eq!(redact("alles ok, 42 Versuche"), "alles ok, 42 Versuche");
    }
}

