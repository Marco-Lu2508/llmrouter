//! Port von app/or_icons.py – Neue Autoren/Anbieter bekommen automatisch das Icon, das OpenRouter für sie zeigt.
//!
//! Mitgeliefert sind die Icons unter static/logos/or/. Täglich wird geprüft, welche aktiven Modell-Autoren oder
//! Provider noch keins haben; für die wird die OpenRouter-Seite gelesen und das dort gezeigte Icon nach
//! <DB-Verzeichnis>/or_icons geladen – persistent, damit es Deploys überlebt. Ausgeliefert unter /static/logos/orx/.
//! Kein Treffer → 7 Tage Ruhe. SVGs mit Skripten/Event-Handlern/externen Referenzen werden verworfen.
use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::db::{self, RowExt};
use crate::logos;
use crate::state::AppState;

/// s – Intervall der Prüfung
pub const EVERY: u64 = 24 * 3600;
/// s – Fehlschlag wird so lange nicht erneut versucht
pub const MISS_TTL: f64 = 7.0 * 24.0 * 3600.0;
/// max. Seiten-Abrufe je Lauf
pub const MAX_PAGES: usize = 30;
/// Sekunden zwischen zwei Fehlversuchen – OpenRouter nicht mit Seitenabrufen fluten
pub static PAGE_PAUSE: parking_lot::Mutex<f64> = parking_lot::Mutex::new(1.0);
const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140 Safari/537.36";
const MAX_ICON_BYTES: usize = 400_000;

static RX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<div class="([^"]*)"><picture[^>]*><img[^>]*alt="Favicon for ([^"]+)"[^>]*src="([^"]+)""#).expect("regex")
});
static NON_ALNUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9]+").expect("regex"));
/// Event-Attribute (`on…=`) in SVGs – Teil der Allowlist-Prüfung in `svg_ok`.
static ON_ATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)[\s/'\x22]on[a-z0-9]+\s*=").expect("regex"));
/// Verbotene SVG-Tagnamen inkl. optionalem XML-Namespace-Präfix (`<x:script`, `<svg:foreignObject`).
static BAD_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<\s*/?\s*(?:[a-z0-9_.-]+:)?(?:script|foreignobject|iframe|object|embed|form|input|button|math|animate|set|handler|listener|discard|a)(?:[\s/>]|$)").expect("regex")
});
/// href-/src-Werte eines SVG (quoted oder unquoted, für die Allowlist-Prüfung).
static HREF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:[a-z0-9_.-]+:)?(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s/>]+))"#).expect("regex"));

/// Erlaubt nur harmlose SVGs (Allowlist statt Sperrliste): keine Skript-/Animations-/Fremdobjekt-Tags,
/// keine Event-Attribute, href/src nur als Fragment (`#…`) oder `data:image/(png|jpeg|gif|webp)`.
/// HTML-Entities in href werden vor der Prüfung dekodiert (Entity-Umgehung wie `java&#115;cript:`).
pub fn svg_ok(b: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(b) else { return false };
    let lower = text.to_lowercase();
    if !lower.contains("<svg") {
        return false;
    }
    if BAD_TAG.is_match(text) {
        return false;
    }
    if ON_ATTR.is_match(&lower) {
        return false;
    }
    if lower.contains("javascript:") || lower.contains("vbscript:") || lower.contains("expression(") || lower.contains("<!entity") {
        return false;
    }
    for cap in HREF_RE.captures_iter(text) {
        let raw = cap.get(1).or_else(|| cap.get(2)).or_else(|| cap.get(3)).map(|m| m.as_str()).unwrap_or("");
        let v = html_escape::decode_html_entities(raw).trim().to_lowercase();
        let ok = v.starts_with('#')
            || v.starts_with("data:image/png")
            || v.starts_with("data:image/jpeg")
            || v.starts_with("data:image/gif")
            || v.starts_with("data:image/webp");
        if !ok {
            return false;
        }
    }
    true
}

/// Verzeichnis der nachgeladenen OpenRouter-Icons: <Verzeichnis der DB>/or_icons (or_icons.DIR).
pub fn dir() -> std::path::PathBuf {
    let db = std::path::PathBuf::from(crate::db::db_path());
    let abs = if db.is_absolute() { db } else { std::env::current_dir().unwrap_or_default().join(db) };
    abs.parent().map(|p| p.to_path_buf()).unwrap_or_default().join("or_icons")
}

fn index_path() -> std::path::PathBuf {
    dir().join("index.json")
}

/// Index-Datei lesen; fehlend/kaputt → leerer Index (wie Python).
pub fn load() -> Map<String, Value> {
    std::fs::read(index_path())
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default()
}

/// Index atomar schreiben (tmp + rename).
fn save(ix: &Map<String, Value>) {
    let _ = std::fs::create_dir_all(dir());
    let tmp = index_path().with_extension("json.tmp");
    if std::fs::write(&tmp, crate::pyjson::dumps_opts(&Value::Object(ix.clone()), false, true)).is_ok() {
        let _ = std::fs::rename(&tmp, index_path());
    }
}

/// or_icons.apply(): nachgeladene Icons in logos::set_extra einblenden (mitgelieferte haben Vorrang).
pub fn apply() {
    let extra: Map<String, Value> = load().into_iter().filter(|(_, v)| truthy_f(v)).collect();
    logos::set_extra(&extra);
}

/// Eintrag hat ein Icon-Feld `f` mit Python-Wahrheitswert.
fn truthy_f(v: &Value) -> bool {
    match v.get("f") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        _ => true,
    }
}

/// OpenRouter-Basis (Python: openrouter.ai). Tests setzen eine andere Basis (Fake-Upstream).
pub static OR_BASE: LazyLock<parking_lot::Mutex<String>> =
    LazyLock::new(|| parking_lot::Mutex::new("https://openrouter.ai".into()));

/// Ergebnis eines Laufs (Python: dict {checked, new}).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refresh {
    pub checked: usize,
    pub new: usize,
}

/// Dateiendung je Content-Type (Python: EXT).
fn ext_of(ct: &str) -> Option<&'static str> {
    Some(match ct {
        "image/svg+xml" => "svg",
        "image/png" => "png",
        "image/webp" => "webp",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/x-icon" | "image/vnd.microsoft.icon" => "ico",
        _ => return None,
    })
}

/// (art, schlüssel) aller aktiven Autoren ("a") und Provider ("p") ohne OpenRouter-Icon.
pub fn wanted() -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for r in db::q(
        "SELECT DISTINCT substr(slug, 1, instr(slug, '/') - 1) a FROM models WHERE enabled=1 AND instr(slug, '/') > 0",
        &[],
    ) {
        let a = r.str("a");
        if !a.is_empty() && logos::or_logo(Some(a)).is_none() {
            out.push(("a", a.to_lowercase()));
        }
    }
    for r in db::q("SELECT name FROM providers WHERE enabled=1", &[]) {
        let n = r.str("name").to_lowercase();
        if !n.is_empty() && logos::or_logo(Some(&n)).is_none() && logos::logo_file(Some(&n), true).is_none() {
            out.push(("p", n));
        }
    }
    out
}

/// GET mit Browser-UA und 30 s Timeout (Redirects folgt der übergebene Client).
async fn get(client: &reqwest::Client, url: &str) -> reqwest::Result<reqwest::Response> {
    client.get(url).header("User-Agent", UA).timeout(Duration::from_secs(30)).send().await
}

/// Icon-Bytes + Content-Type: data:-URLs inline, sonst per HTTP (relative Pfade an `base`).
/// Ok((None, _)) = kein Icon (Nicht-200); Err = Netz-/Parse-Fehler.
async fn icon_bytes(_client: &reqwest::Client, base: &str, src: &str) -> Result<(Option<Vec<u8>>, String), ()> {
    if let Some(rest) = src.strip_prefix("data:") {
        let (head, data) = rest.split_once(',').ok_or(())?;
        let bytes = if head.contains(";base64") {
            base64::engine::general_purpose::STANDARD.decode(data).map_err(|_| ())?
        } else {
            percent_encoding::percent_decode_str(data).collect()
        };
        let ct = head.split(';').next().unwrap_or("").to_string();
        return Ok((Some(bytes), ct));
    }
    let base_url = url::Url::parse(base).map_err(|_| ())?;
    let url = base_url.join(src).map_err(|_| ())?;
    // Icon-Downloads sind fremdgesteuerte URLs → öffentlicher Client mit DNS-Guard + Streaming-Limit.
    match crate::net::public::fetch_limited(crate::net::public::Source::Foreign, &url, &[("User-Agent".to_string(), UA.to_string())], MAX_ICON_BYTES).await {
        Some((b, ct)) => Ok((Some(b), ct.split(';').next().unwrap_or("").trim().to_string())),
        None => Ok((None, String::new())),
    }
}

/// Icon speichern (Dateiname = erste 20 Hex-Zeichen des SHA-256) → Dateiname oder None
/// (unbekannter Typ, leer, > 400 kB, bösartiges SVG).
fn store(b: &[u8], ct: &str) -> Option<String> {
    let ext = ext_of(ct).or_else(|| {
        let head = b.trim_ascii_start();
        (head.starts_with(b"<svg ") || head.starts_with(b"<?xml")).then_some("svg")
    })?;
    if b.is_empty() || b.len() > MAX_ICON_BYTES {
        return None;
    }
    if ext == "svg" && !svg_ok(b) {
        return None;
    }
    let digest = Sha256::digest(b);
    let fname = format!("{}.{ext}", hex::encode(&digest[..10]));
    let d = dir();
    std::fs::create_dir_all(&d).ok()?;
    std::fs::write(d.join(&fname), b).ok()?;
    Some(fname)
}

/// Prüft alle Autoren/Provider ohne Icon: OpenRouter-Seite lesen, Icon laden, speichern. Fehlschläge → 7 Tage Ruhe.
pub async fn refresh(client: &reqwest::Client) -> Refresh {
    let mut ix = load();
    let now = db::now();
    let todo: Vec<(&str, String)> = wanted()
        .into_iter()
        .filter(|(_, n)| {
            let miss = ix.get(n).and_then(|e| e.get("miss")).and_then(Value::as_f64).unwrap_or(0.0);
            miss <= now - MISS_TTL
        })
        .take(MAX_PAGES)
        .collect();
    let mut got = 0usize;
    let base = OR_BASE.lock().clone();
    for (kind, name) in &todo {
        let url = if *kind == "a" { format!("{base}/{name}") } else { format!("{base}/provider/{name}") };
        let want = NON_ALNUM.replace_all(name, "").into_owned();
        // Netz-/Parse-Fehler: beim nächsten Lauf erneut, ohne Miss-Vermerk und ohne Pause (wie Python `continue`)
        let Ok(r) = get(client, &url).await else { continue };
        let mut hit: Option<(String, bool)> = None;
        if r.status().as_u16() == 200 {
            let Ok(raw) = crate::proxy::util::read_limited(r, 4 * 1024 * 1024).await else { continue };
            let text = String::from_utf8_lossy(&raw).into_owned();
            for cap in RX.captures_iter(&text) {
                let alt = html_escape::decode_html_entities(&cap[2]).trim().to_lowercase();
                if NON_ALNUM.replace_all(&alt, "") == want {
                    let src = html_escape::decode_html_entities(&cap[3]).into_owned();
                    hit = Some((src, cap[1].contains("dark:invert")));
                    break;
                }
            }
        }
        if let Some((src, inv)) = hit {
            match icon_bytes(client, &base, &src).await {
                Ok((Some(b), ct)) => {
                    if let Some(f) = store(&b, &ct) {
                        let src_short: String = src.chars().take(300).collect();
                        ix.insert(name.clone(), json!({"f": f, "inv": inv, "src": src_short, "ts": now as i64}));
                        got += 1;
                        continue;
                    }
                }
                Ok((None, _)) => {}
                Err(_) => continue,
            }
        }
        ix.insert(name.clone(), json!({"miss": now as i64}));
        let pause = *PAGE_PAUSE.lock();
        tokio::time::sleep(Duration::from_secs_f64(pause)).await;
    }
    if !todo.is_empty() {
        save(&ix);
        apply();
    }
    Refresh { checked: todo.len(), new: got }
}

/// Hintergrund-Schleife (or_icons.loop): erst nach 5 min, dann täglich. Fehler nur protokollieren.
pub async fn run_loop(state: AppState) {
    apply();
    tokio::time::sleep(Duration::from_secs(300)).await;
    loop {
        let res = refresh(&state.client).await;
        if res.new > 0 {
            db::audit("or_icons", json!({"checked": res.checked, "new": res.new}), None);
        }
        tokio::time::sleep(Duration::from_secs(EVERY)).await;
    }
}

#[cfg(test)]
mod unit {
    use super::svg_ok;

    #[test]
    fn svg_allowlist() {
        // Harmlose Icons bleiben erlaubt.
        assert!(svg_ok(br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#123"/><path d="M0 0L10 10"/></svg>"##));
        assert!(svg_ok(br##"<svg xmlns="http://www.w3.org/2000/svg"><use href="#x"/><circle r="4"/></svg>"##));
        // R3-3-Payloads und Umgehungen der alten Regex-Sperrliste müssen abgelehnt werden.
        let bads: &[&[u8]] = &[
            br#"<svg onload="alert(1)"><rect width="10"/></svg>"#,
            br#"<svg><animate onbegin="alert(1)" attributeName="x"/></svg>"#,
            br#"<svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>"#,
            br#"<svg><a xlink:href="java&#115;cript:alert(1)"><text>x</text></a></svg>"#,
            br#"<svg><script href="x"/></svg>"#,
            br#"<svg><foreignObject><body xmlns="http://www.w3.org/1999/xhtml">x</body></foreignObject></svg>"#,
            br#"<svg><image href="data:image/svg+xml,<svg onload=alert(1)>"/></svg>"#,
            br#"<svg><use href="https://evil.example/x.svg#y"/></svg>"#,
            br#"<svg><set attributeName="x" to="y"/></svg>"#,
            br#"<svg><x:script xmlns:x="http://www.w3.org/2000/svg">alert(1)</x:script></svg>"#,
            br#"<svg><image href=https://evil.example/x.png/></svg>"#,
            br#"<svg/onload=alert(1)></svg>"#,
        ];
        for bad in bads {
            assert!(!svg_ok(bad), "muss abgelehnt werden: {}", String::from_utf8_lossy(bad));
        }
    }
}
