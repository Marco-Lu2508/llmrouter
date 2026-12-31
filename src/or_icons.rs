//! Port von app/or_icons.py – Neue Autoren/Anbieter bekommen automatisch das Icon, das OpenRouter für sie zeigt.
//!
//! Mitgelieferte OpenRouter-Icons (`static/logos/or/`) werden absichtlich nicht mitgeliefert (Lizenz:
//! nicht zur Weitergabe bestimmt); bei Bedarf lädt dieser Modul sie zur Laufzeit nach. Täglich wird geprüft,
//! welche aktiven Modell-Autoren oder Provider noch gar kein Logo haben (weder gebündelt noch nachgeladen);
//! für die wird die OpenRouter-Seite gelesen und das dort gezeigte Icon nach
//! <DB-Verzeichnis>/or_icons geladen – persistent, damit es Deploys überlebt. Ausgeliefert unter
//! /static/logos/orx/ (nur {20 Hex}.{svg|png|webp|jpg|gif|ico}, der Index bleibt unerreichbar).
//! Kein Treffer → 7 Tage Ruhe. SVGs werden strikt per Allowlist geprüft (siehe `svg_ok`).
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

/// Erlaubte SVG-Elemente (strikte Allowlist, lokale Namen ohne Namespace-Präfix).
const SVG_TAGS: &[&str] = &[
    "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "defs", "linearGradient",
    "radialGradient", "stop", "clipPath", "mask", "use", "title", "desc", "symbol", "image",
];
/// Erlaubte Attribut-Namen (lokal). `style` wird gesondert geprüft ([`style_attr_ok`]).
const SVG_ATTRS: &[&str] = &[
    "id", "class", "viewBox", "preserveAspectRatio", "width", "height", "x", "y", "x1", "y1", "x2", "y2", "cx", "cy",
    "r", "rx", "ry", "d", "points", "transform", "opacity", "fill", "fill-opacity", "fill-rule", "stroke",
    "stroke-width", "stroke-opacity", "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset",
    "clip-rule", "clip-path", "mask", "gradientUnits", "gradientTransform", "spreadMethod", "xlink:href", "href",
    "offset", "stop-color", "stop-opacity", "color", "visibility", "display", "overflow", "xmlns", "xmlns:xlink",
    "version", "baseProfile", "space", "lang", "enable-background", "stroke-miterlimit", "fx", "fy", "fr", "pathLength",
    "clipPathUnits", "maskUnits", "maskContentUnits", "mask-type", "shape-rendering", "vector-effect", "paint-order", "role", "focusable",
];
/// Eigenschaften, die in einem `style=`-Attribut erlaubt sind (Präsentation ohne url()/Ausdrücke).
const STYLE_PROPS: &[&str] = &[
    "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-opacity", "stroke-linecap",
    "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset", "opacity", "stop-color", "stop-opacity",
    "color", "clip-rule", "clip-path", "mask", "visibility", "display", "stroke-miterlimit", "mask-type", "mix-blend-mode",
    "isolation", "enable-background", "paint-order", "flex", "line-height", "width", "height", "shape-rendering",
];

/// Darf dieser `style=`-Wert durch? Nur `eigenschaft: wert; …` mit erlaubten Eigenschaften,
/// Werten ohne `url(` (außer `url(#id)`), `expression(`, `javascript:` usw.
fn style_attr_ok(v: &str) -> bool {
    // In CSS steht `\75rl(` für `url(` – Icons brauchen keine Escapes.
    if v.contains('\\') {
        return false;
    }
    let low = v.to_ascii_lowercase();
    if low.contains("expression(") || low.contains("javascript:") || low.contains("vbscript:")
        || low.contains("behavior") || low.contains("-moz-binding") || low.contains("@import")
    {
        return false;
    }
    // url() nur als url(#id)
    let mut rest = low.as_str();
    while let Some(i) = rest.find("url(") {
        let after = &rest[i + 4..];
        let Some(end) = after.find(')') else { return false };
        if !after[..end].trim().trim_matches(|c| c == '"' || c == '\'').starts_with('#') {
            return false;
        }
        rest = &after[end + 1..];
    }
    for decl in v.split(';') {
        let decl = decl.trim();
        if decl.is_empty() {
            continue;
        }
        let Some((prop, val)) = decl.split_once(':') else { return false };
        if !STYLE_PROPS.contains(&prop.trim().to_ascii_lowercase().as_str()) {
            return false;
        }
        if val.trim().is_empty() {
            return false;
        }
    }
    true
}

/// Attributwert-Prüfung: href/src nur als Fragment oder data:image/(png|jpeg|gif|webp);
/// überall sonst url() nur als url(#id), keine Skript-Schemata (Werte liefert der XML-Parser bereits dekodiert).
fn attr_value_ok(name: &str, v: &str) -> bool {
    let lname = name.to_ascii_lowercase();
    let val = v.trim();
    let low = val.to_ascii_lowercase();
    if lname == "href" || lname.ends_with(":href") || lname == "src" {
        return val.starts_with('#')
            || low.starts_with("data:image/png")
            || low.starts_with("data:image/jpeg")
            || low.starts_with("data:image/gif")
            || low.starts_with("data:image/webp");
    }
    if low.contains("javascript:") || low.contains("vbscript:") || val.contains('\\') {
        return false;
    }
    let mut rest = low.as_str();
    while let Some(i) = rest.find("url(") {
        let after = &rest[i + 4..];
        let Some(end) = after.find(')') else { return false };
        if !after[..end].trim().trim_matches(|c| c == '"' || c == '\'').starts_with('#') {
            return false;
        }
        rest = &after[end + 1..];
    }
    true
}

/// Erlaubt nur harmlose SVGs: echter Parse mit roxmltree (DTD aus, Knotenlimit), strikte
/// Element-/Attribut-Allowlist, keine Verarbeitungsanweisungen, `style=` nur als
/// harmlose Präsentation, href/src nur als Fragment oder data:image/(png|jpeg|gif|webp).
pub fn svg_ok(b: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(b) else { return false };
    // XML-Deklaration ist ok, <?xml-stylesheet …?> u. Ä. nicht: roxmltree meldet sie als PI-Knoten.
    let opts = roxmltree::ParsingOptions { allow_dtd: false, nodes_limit: 10_000, ..Default::default() };
    let Ok(doc) = roxmltree::Document::parse_with_options(text, opts) else { return false };
    let root = doc.root_element();
    if root.tag_name().name() != "svg" {
        return false;
    }
    // Verarbeitungsanweisungen wie <?xml-stylesheet?> laden Fremdes nach. Kommentare sind harmlos (jeder SVG-Editor schreibt welche).
    if doc.root().descendants().any(|n| n.is_pi()) {
        return false;
    }
    for n in root.descendants() {
        if n.node_type() != roxmltree::NodeType::Element {
            continue;
        }
        let tag = n.tag_name();
        if !SVG_TAGS.contains(&tag.name()) {
            return false;
        }
        // Fremde Namespaces (außer SVG/XLink) an Elementen nicht erlauben.
        if let Some(ns) = tag.namespace()
            && ns != "http://www.w3.org/2000/svg"
            && ns != "http://www.w3.org/1999/xlink"
        {
            return false;
        }
        for a in n.attributes() {
            if let Some(ns) = a.namespace()
                && ns != "http://www.w3.org/2000/svg"
                && ns != "http://www.w3.org/1999/xlink"
                && ns != "http://www.w3.org/XML/1998/namespace"
            {
                return false;
            }
            let aname = a.name();
            let lname = aname.to_ascii_lowercase();
            if lname.starts_with("on") {
                return false;
            }
            if lname == "style" {
                if !style_attr_ok(a.value()) {
                    return false;
                }
                continue;
            }
            let allowed = SVG_ATTRS.iter().any(|x| x.eq_ignore_ascii_case(aname))
                || lname.starts_with("data-")
                || lname.starts_with("aria-")
                || (a.namespace() == Some("http://www.w3.org/1999/xlink") && aname.eq_ignore_ascii_case("href"));
            if !allowed {
                return false;
            }
            if !attr_value_ok(aname, a.value()) {
                return false;
            }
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

/// Index beim Anwenden prüfen: nur Einträge mit wohlgeformtem Dateinamen (`{20 Hex}.{endung}`)
/// und – bei SVGs – bestandener `svg_ok`-Prüfung bleiben sichtbar. So fallen früher (vor der
/// strikten Prüfung) gespeicherte bösartige SVGs beim nächsten Start weg, statt ausgeliefert zu werden.
pub fn apply() {
    let extra: Map<String, Value> = load()
        .into_iter()
        .filter(|(_, v)| truthy_f(v) && stored_icon_ok(v))
        .collect();
    logos::set_extra(&extra);
}

/// Gehört `v` zu einer speicherbaren, erlaubten Icon-Datei im `or_icons`-Verzeichnis?
fn stored_icon_ok(v: &Value) -> bool {
    let Some(f) = v.get("f").and_then(Value::as_str) else { return false };
    if !orx_name_ok(f) {
        return false;
    }
    if f.ends_with(".svg") {
        return std::fs::read(dir().join(f)).map(|b| b.len() <= MAX_ICON_BYTES && svg_ok(&b)).unwrap_or(false);
    }
    std::fs::metadata(dir().join(f)).map(|m| m.is_file() && m.len() <= MAX_ICON_BYTES as u64).unwrap_or(false)
}

/// Gültiger Dateiname nachgeladener Icons: `{20 kleine Hex-Zeichen}.{svg|png|webp|jpg|gif|ico}`, bei älteren Installationen 10 Zeichen
/// (gleiche Form wie beim Speichern, kein Pfad/keine Traversierung).
pub fn orx_name_ok(f: &str) -> bool {
    let Some((stem, ext)) = f.rsplit_once('.') else { return false };
    matches!(stem.len(), 10 | 20)
        && stem.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && matches!(ext, "svg" | "png" | "webp" | "jpg" | "gif" | "ico")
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

/// (art, schlüssel) aller aktiven Autoren ("a") und Provider ("p") ganz ohne Logo:
/// weder gebündeltes LobeHub-Icon noch OpenRouter-Icon (gebündelt oder nachgeladen).
pub fn wanted() -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for r in db::q(
        "SELECT DISTINCT substr(slug, 1, instr(slug, '/') - 1) a FROM models WHERE enabled=1 AND instr(slug, '/') > 0",
        &[],
    ) {
        let a = r.str("a");
        if !a.is_empty() && logos::logo_file(Some(a), true).is_none() {
            out.push(("a", a.to_lowercase()));
        }
    }
    for r in db::q("SELECT name FROM providers WHERE enabled=1", &[]) {
        let n = r.str("name").to_lowercase();
        if !n.is_empty() && logos::logo_file(Some(&n), true).is_none() {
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
        // Größenlimit VOR dem Dekodieren: base64 wächst um ~4/3, Prozent-Kodierung nie schrumpfend behandeln.
        if data.len() > MAX_ICON_BYTES * 4 / 3 + 64 {
            return Err(());
        }
        let bytes = if head.contains(";base64") {
            base64::engine::general_purpose::STANDARD.decode(data).map_err(|_| ())?
        } else {
            percent_encoding::percent_decode_str(data).collect()
        };
        if bytes.len() > MAX_ICON_BYTES {
            return Err(());
        }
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
        assert!(svg_ok(br##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" xml:space="preserve" data-name="x"><!-- Editor --><path d="M0 0" style="fill-rule:evenodd;paint-order:stroke fill markers" stroke-miterlimit="10"/></svg>"##));
        // Harmloses style= (nur Präsentation) und url(#id) bleiben erlaubt.
        assert!(svg_ok(br##"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10" fill="url(#g)" style="fill:#123;opacity:.5"/></svg>"##));
        assert!(svg_ok(br##"<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"##));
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
            // H3: <style>, PI, DOCTYPE, bösartiges style=, url() auf fremde Quelle, unbekannte Tags/Attribute
            br#"<svg xmlns="http://www.w3.org/2000/svg"><style>rect{fill:red}</style><rect width="10" height="10"/></svg>"#,
            br#"<?xml-stylesheet type="text/css" href="evil.css"?><svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"#,
            br#"<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10" style="fill:url(https://evil.example/x)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10" style="background:url(javascript:alert(1))"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10" fill="url(https://evil.example/x.svg#y)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><text x="1" y="2">Hallo</text></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect style="fill:\75rl(https://evil.example/x)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect fill="\75rl(https://evil.example/x)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10" onclick="alert(1)"/></svg>"#,
        ];
        for bad in bads {
            assert!(!svg_ok(bad), "muss abgelehnt werden: {}", String::from_utf8_lossy(bad));
        }
    }
}
