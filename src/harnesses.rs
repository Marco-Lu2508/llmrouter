//! Port von app/harnesses.py – Harness-/Client-Katalog für /docs/clients: eine Karte pro Tool, Daten zentral.
//!
//! Felder pro Eintrag: id, name, cat (cli|ide|chat|sdk|auto), api, status (ok|doc|no), install, where (Konfig-Ort),
//! snippet (Code, Platzhalter siehe `render_snippet`), lang, model, reasoning, cert, test, limits, docs, verified.
//!
//! Die Einträge stehen als JSON in src/harnesses/*.json (aus den Python-Modulen erzeugt, siehe
//! tests/fixtures/gen_w4_small_vectors.py). Eintrag = `Map` (Spaltenreihenfolge wie im Python-dict).
use std::sync::LazyLock;

use serde_json::{Map, Value};

use crate::brand;

const AUTO: &str = include_str!("harnesses/auto.json");
const CHAT: &str = include_str!("harnesses/chat.json");
const CLI: &str = include_str!("harnesses/cli.json");
const IDE: &str = include_str!("harnesses/ide.json");
const SDK: &str = include_str!("harnesses/sdk.json");

pub type Harness = Map<String, Value>;

/// Felder, in denen Platzhalter ersetzt werden (Python: catalog()).
const RENDER_KEYS: &[&str] = &["snippet", "where", "test", "model", "reasoning", "limits", "install", "extra", "intro", "verified"];

static META: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("harnesses/meta.json")).expect("meta.json eingebettet"));

/// Englische Texte (deutscher Quelltext → Englisch) für Einträge, Snippet-Kommentare und Labels.
static EN: LazyLock<std::collections::HashMap<String, String>> = LazyLock::new(|| {
    let v: Value = serde_json::from_str(include_str!("harnesses/en.json")).expect("en.json eingebettet");
    v["text"].as_object().map(|m| m.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect()).unwrap_or_default()
});

/// Text in der Sprache des Requests (Englisch nur, wenn eine Übersetzung vorliegt).
fn tx(s: &str, en: bool) -> String {
    if en && let Some(e) = EN.get(s) {
        return e.clone();
    }
    s.to_string()
}

/// Snippets: nur Kommentarzeilen übersetzen, Code bleibt unverändert.
fn tx_snippet(s: &str, en: bool) -> String {
    if !en {
        return s.to_string();
    }
    s.split('\n').map(|l| EN.get(l).map(String::as_str).unwrap_or(l)).collect::<Vec<_>>().join("\n")
}

fn tx_map(m: &Map<String, Value>, en: bool) -> Map<String, Value> {
    m.iter().map(|(k, v)| (k.clone(), v.as_str().map(|s| Value::String(tx(s, en))).unwrap_or_else(|| v.clone()))).collect()
}

/// Alle Einträge in Python-Reihenfolge: cli, ide, chat, sdk, auto (HARNESSES).
static HARNESSES: LazyLock<Vec<Harness>> = LazyLock::new(|| {
    [CLI, IDE, CHAT, SDK, AUTO]
        .iter()
        .flat_map(|j| serde_json::from_str::<Vec<Harness>>(j).expect("harness-json eingebettet"))
        .collect()
});

/// Alle Einträge (HARNESSES).
pub fn harnesses() -> &'static [Harness] {
    &HARNESSES
}

/// Kategorien: (id, Anzeigename, Icon) – CATS (Anzeigename in der Sprache des Requests).
pub fn cats() -> Vec<(String, String, String)> {
    let en = crate::ui::i18n::is_en();
    META["cats"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let a = c.as_array()?;
            Some((a.first()?.as_str()?.into(), tx(a.get(1)?.as_str()?, en), a.get(2)?.as_str()?.into()))
        })
        .collect()
}

/// API-Bezeichnungen (API_LABEL), in der Sprache des Requests.
pub fn api_label() -> Map<String, Value> {
    tx_map(META["api_label"].as_object().expect("meta.json: api_label"), crate::ui::i18n::is_en())
}

/// Status-Bezeichnungen (STATUS_LABEL), in der Sprache des Requests.
pub fn status_label() -> Map<String, Value> {
    tx_map(META["status_label"].as_object().expect("meta.json: status_label"), crate::ui::i18n::is_en())
}

/// Zertifikat-Wege (CERTS): Schlüssel → [Label, Text].
pub fn certs() -> &'static Map<String, Value> {
    META["certs"].as_object().expect("meta.json: certs")
}

/// Ersetzt {BASE} {API} {SITE} {KEY} {ENV} {ENVP} {SLUG} {CA} {CA_BUNDLE} (render_snippet). API = BASE + "/api/v1".
/// Ohne eigene CA (`LR_CA_CERT`) fallen CA-Zeilen und reine CA-Absätze weg.
pub fn render_snippet(s: &str, base: &str, site: &str) -> String {
    let ca = brand::ca_name();
    let s = if ca.is_some() { s.to_string() } else { strip_ca(s) };
    let slug = brand::slug_of(site);
    let envp = slug.to_uppercase();
    s.replace("{BASE}", base)
        .replace("{API}", &format!("{base}/api/v1"))
        .replace("{SITE}", site)
        .replace("{KEY}", &format!("${envp}_API_KEY"))
        .replace("{ENV}", &format!("{envp}_API_KEY"))
        .replace("{ENVP}", &envp)
        .replace("{SLUG}", &slug)
        .replace("{CA_BUNDLE}", &format!("{slug}-ca-bundle.pem"))
        .replace("{CA}", ca.as_deref().unwrap_or(""))
}

fn is_ca_line(l: &str) -> bool {
    l.contains("{CA}") || l.contains("{CA_BUNDLE}") || l.contains("eigene CA") || l.contains("-trust.p12")
}

/// Entfernt Absätze, die mit einem CA-Kommentar beginnen, und alle übrigen Zeilen mit CA-Bezug.
fn strip_ca(s: &str) -> String {
    s.split("\n\n")
        .filter(|para| {
            let first = para.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            let t = first.trim_start();
            !((t.starts_with('#') || t.starts_with("//")) && is_ca_line(first))
        })
        .map(|para| para.lines().filter(|l| !is_ca_line(l)).collect::<Vec<_>>().join("\n"))
        .filter(|para| !para.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Katalog für die Seite: Platzhalter gerendert, Zertifikat-Label/-Text ergänzt (catalog()).
pub fn catalog(base: &str, site: &str) -> Vec<Harness> {
    let en = crate::ui::i18n::is_en();
    HARNESSES
        .iter()
        .map(|h| {
            let mut x = h.clone();
            for k in RENDER_KEYS {
                if let Some(Value::String(s)) = h.get(*k) {
                    let s = if *k == "snippet" { tx_snippet(s, en) } else { tx(s, en) };
                    x.insert((*k).to_string(), Value::String(render_snippet(&s, base, site)));
                }
            }
            // Zertifikat-Hinweise nur, wenn die Instanz eine eigene CA nutzt (LR_CA_CERT)
            let c = h.get("cert").and_then(Value::as_str).filter(|_| brand::ca_name().is_some());
            let (label, text) = match c.and_then(|k| certs().get(k)).and_then(Value::as_array) {
                Some(v) => (
                    tx(v.first().and_then(Value::as_str).unwrap_or(""), en),
                    render_snippet(&tx(v.get(1).and_then(Value::as_str).unwrap_or(""), en), base, site),
                ),
                None if c.is_some() => (crate::ui::i18n::t("Zertifikat", "Certificate").to_string(), render_snippet(&tx(c.unwrap_or(""), en), base, site)),
                None => (String::new(), String::new()),
            };
            if let Some(Value::String(raw)) = h.get("cert") {
                x.insert("cert".into(), Value::String(render_snippet(&tx(raw, en), base, site)));
            }
            x.insert("cert_label".into(), Value::String(label));
            x.insert("cert_text".into(), Value::String(text));
            x
        })
        .collect()
}
