//! Vorgefertigte Guardrail-Adapter (Presidio, AWS Bedrock, Azure AI Content Safety, Google Model Armor).
//!
//! Jeder Adapter baut Anfragen exakt nach der mitgelieferten Original-Doku, prüft die Antwort mit
//! `net::public`, salvat die Antwortgröße und liefert ein einheitliches Urteil: blockieren, maskieren
//! (nur Presidio Anonymize liefert einen veränderten Text) oder nur melden. Bei jedem Fehler entscheidet
//! die Zeile (`on_error`, Standard blockieren = fail-closed). Die Auswertung passiert hier getrennt von
//! `ext_guardrails`, damit neue Engines kein Duplikat brauchen.
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::db::{Row, RowExt};
use crate::proxy::util::read_limited;
use crate::{net, security};

/// Größtes Einzelstück an die externe Prüfung. Längere Texte werden in Abschnitte
/// mit Überlappung geteilt (nie einfach verworfen oder still gekürzt).
pub const MAX_TEXT: usize = 32_000;
/// Überlappung zwischen aufeinanderfolgenden Abschnitten (Zeichen), damit ein
/// Treffer an einer Nahtstelle nicht verloren geht.
pub const OVERLAP: usize = 512;
/// Azure nimmt höchstens 10.000 Zeichen je Aufruf an.
pub const AZURE_CHARS: usize = 10_000;
/// Prompt Shields: eigene Längengrenze der Doku (Eingabe-Abschnitt der Concepts-Seite:
/// je Feld eigene Aufrufe – wir teilen in Stücke à 4.000 Zeichen mit Überlappung,
/// `documents` bleibt je Stück unverändert).
pub const SHIELD_CHARS: usize = 4_000;
/// Maximal einsehbare Antwort eines Guardrail-Dienstes.
pub const MAX_RESP: usize = 512 * 1024;

/// Wie mit einer Beanstandung umzugehen ist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Anfrage stoppen.
    Block,
    /// Ersetzten Text weiterreichen (nur Presidio) bzw. als maskiert weiterreichen.
    Mask,
    /// Nur protokollieren, Anfrage läuft weiter.
    Report,
}

impl Action {
    /// Aus `config.action` (`block|mask|report`), leer = blockieren (sicherer Standard).
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mask" => Self::Mask,
            "report" => Self::Report,
            _ => Self::Block,
        }
    }
    /// Stabiler Name für Protokoll und Oberfläche.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Mask => "mask",
            Self::Report => "report",
        }
    }
}

/// Eingabe oder Ausgabe – bestimmt bei Bedrock/Model Armor den Endpunkt bzw. das Feld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Input,
    Output,
}

impl Direction {
    /// Aus der Spalte `direction`, alles andere = Eingabe.
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("output") { Self::Output } else { Self::Input }
    }
    /// Name für Bedrock (`INPUT|OUTPUT`).
    pub fn source(&self) -> &'static str {
        match self {
            Self::Input => "INPUT",
            Self::Output => "OUTPUT",
        }
    }
}

/// Urteil eines Adapters: `hits` = Namen der Treffer (Kategorien/Entitätstypen), `masked` = der von
/// Presidio ersetzte Text (nur bei `Action::Mask` befüllt).
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub hits: Vec<String>,
    pub masked: Option<String>,
}

impl Verdict {
    /// Treffer vorhanden?
    pub fn flagged(&self) -> bool {
        !self.hits.is_empty()
    }
}

/// Einstellungen einer Guardrail-Zeile, einmal aus der DB-Zeile gelesen.
#[derive(Debug, Clone)]
pub struct Cfg {
    pub engine: String,
    pub url: String,
    pub secret: String,
    pub action: Action,
    pub direction: Direction,
    pub threshold: Option<f64>,
    pub timeout_ms: i64,
    pub extra: Value,
    /// Rohe `config`-Spalte (engine-spezifische Felder).
    pub config: Value,
}

/// Zugangsdaten in `config`. Sie liegen verschlüsselt als `<name>_enc` in der Spalte `config_enc`, nie im Klartext in `config`.
pub const SECRETS: [&str; 4] = ["access_key", "secret_key", "session_token", "service_account"];

/// Trennt die Zugangsdaten ab: `config` ohne sie und die verschlüsselten Felder für `config_enc`. Ein Service-Account darf
/// als Text oder als JSON-Objekt kommen.
pub fn split_secrets(cfg: &Value) -> (Map<String, Value>, Map<String, Value>) {
    let mut clean = cfg.as_object().cloned().unwrap_or_default();
    let mut encs = Map::new();
    for name in SECRETS {
        // Altbestand: schon verschlüsselt, aber noch in `config`.
        let old = clean.remove(&format!("{name}_enc")).map(|v| security::decrypt(v.as_str()));
        let plain = match clean.remove(name) {
            Some(Value::String(s)) => s,
            Some(v @ Value::Object(_)) => v.to_string(),
            _ => old.unwrap_or_default(),
        };
        if !plain.trim().is_empty() {
            encs.insert(format!("{name}_enc"), json!(security::encrypt(&plain)));
        }
    }
    (clean, encs)
}

/// Aus einer DB-Zeile lesen (secret wird entschlüsselt, nie geloggt).
pub fn cfg_of(r: &Row) -> Cfg {
    let mut config: Map<String, Value> = serde_json::from_str(r.str("config")).unwrap_or_default();
    let stored: Map<String, Value> = serde_json::from_str(r.opt_str("config_enc").unwrap_or("")).unwrap_or_default();
    // `config_enc` zuerst. Altbestand trägt die Werte noch in `config`, verschlüsselt oder im Klartext.
    for name in SECRETS {
        let enc = format!("{name}_enc");
        let old = config.remove(&enc);
        let plain = [stored.get(&enc), old.as_ref()].into_iter().flatten().filter_map(Value::as_str).map(|e| security::decrypt(Some(e))).find(|p| !p.is_empty());
        if let Some(p) = plain {
            config.insert(name.into(), json!(p));
        }
    }
    let config = Value::Object(config);
    let extra: Value = serde_json::from_str(r.str("extra")).unwrap_or(json!({}));
    let action_raw = config.get("action").and_then(Value::as_str).unwrap_or("block").to_string();
    Cfg {
        engine: r.str("engine").to_string(),
        url: r.str("url").to_string(),
        secret: security::decrypt(r.opt_str("secret_enc")),
        action: Action::parse(&action_raw),
        direction: Direction::parse(r.str("direction")),
        threshold: r.opt_f64("threshold").or_else(|| config.get("threshold").and_then(Value::as_f64)),
        timeout_ms: {
            let t = r.i64("timeout_ms");
            if t > 0 { t } else { 5000 }
        },
        extra,
        config,
    }
}

/// Kommaliste zweistelliger Sprachcodes, z. B. `de, en`. None = ungültig oder leer (wie bisher).
pub fn parse_languages(raw: &str) -> Option<Vec<String>> {
    let l: Vec<String> = raw.split(',').map(|x| x.trim().to_ascii_lowercase()).filter(|x| !x.is_empty()).collect();
    let ok = (1..=5).contains(&l.len()) && l.iter().all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_lowercase()));
    ok.then_some(l)
}

/// Azure-Stücke à höchstens `AZURE_CHARS` Zeichen (Zeichen, nicht Bytes).
pub fn azure_chunks(text: &str) -> Vec<String> {
    chunk_text(text, AZURE_CHARS, OVERLAP)
}

/// Teilt Text in Abschnitte mit Überlappung (Zeichen statt Bytes, nie mitten im Zeichen).
/// Jeder Abschnitt ist höchstens `size` Zeichen lang; aufeinanderfolgende Abschnitte
/// überlappen um `overlap` Zeichen. Leerer Text → ein leerer Abschnitt.
pub fn chunk_text(text: &str, size: usize, overlap: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= size {
        return vec![text.to_string()];
    }
    let size = size.max(1);
    let overlap = overlap.min(size.saturating_sub(1));
    let step = size - overlap;
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let end = (start + size).min(chars.len());
        out.push(chars[start..end].iter().collect());
        if end >= chars.len() {
            break;
        }
        start += step;
    }
    out
}

/// Baut die Anfrage-Bodies einer Engine (Presidio je Sprache, Azure je Stück, Rest einer je Richtung).
pub fn payloads(cfg: &Cfg, languages: &str, text: &str) -> Vec<Value> {
    match cfg.engine.as_str() {
        "lakera" => vec![json!({"messages": [{"role": "user", "content": text}]})],
        "presidio" => parse_languages(languages).unwrap_or_default().iter().map(|l| {
            let mut b = json!({"text": text, "language": l});
            if let Some(t) = cfg.threshold {
                b["score_threshold"] = json!(t);
            }
            if let Some(ents) = cfg.config.get("entities") {
                b["entities"] = ents.clone();
            }
            b
        }).collect(),
        "azure_content_safety" => {
            let cats = cfg.config.get("categories").cloned().unwrap_or(json!(["Hate", "Sexual", "SelfHarm", "Violence"]));
            let lists = cfg.config.get("blocklist_names").cloned().unwrap_or(json!([]));
            azure_chunks(text).into_iter().map(|c| {
                json!({"text": c, "categories": cats, "blocklistNames": lists, "haltOnBlocklistHit": true, "outputType": "FourSeverityLevels"})
            }).collect()
        }
        "azure_prompt_shields" => {
            let docs = cfg.config.get("documents").cloned().unwrap_or(json!([]));
            chunk_text(text, SHIELD_CHARS, OVERLAP).into_iter().map(|c| json!({"userPrompt": c, "documents": docs})).collect()
        }
        "bedrock_guardrail" => vec![json!({
            "content": [{"text": {"text": text}}],
            "source": cfg.direction.source(),
            "outputScope": "FULL"
        })],
        "model_armor" => match cfg.direction {
            Direction::Input => vec![json!({"userPromptData": {"text": text}})],
            Direction::Output => vec![json!({"modelResponseData": {"text": text}})],
        },
        _ => vec![json!({"text": text})],
    }
}

/// Ziel-URL einer Engine: Azure braucht `?api-version=` an der Analyse (Doku), Bedrock/Model Armor
/// tragen Kennung und Version im Pfad in `url`/`extra` selbst; hier wird nur die Query ergänzt.
pub fn target_url(cfg: &Cfg) -> String {
    match cfg.engine.as_str() {
        "azure_content_safety" | "azure_prompt_shields" => {
            let u = cfg.url.trim_end_matches('/');
            if u.contains("api-version=") { u.to_string() } else { format!("{u}?api-version=2024-09-01") }
        }
        _ => cfg.url.clone(),
    }
}

/// Header einer Anfrage (ohne das Secret selbst zu loggen): Azure per Abo-Key, andere per Bearer.
pub fn auth_header(cfg: &Cfg) -> Option<(&'static str, String)> {
    if cfg.secret.is_empty() {
        return None;
    }
    match cfg.engine.as_str() {
        "azure_content_safety" | "azure_prompt_shields" => Some(("Ocp-Apim-Subscription-Key", cfg.secret.clone())),
        _ => Some(("Authorization", format!("Bearer {}", cfg.secret))),
    }
}

/// AWS-SigV4 für Bedrock Runtime über den zentralen Signierer (`crate::bedrock::sigv4`):
/// Zugangsdaten aus `config` (`access_key`, `secret_key`, optional `session_token` – die
/// `*_enc`-Felder werden in `cfg_of` entschlüsselt und hier als Klartext in `config` bereitgestellt).
/// `content-type` und `x-amz-security-token` sind mitsigniert und werden vom Client nicht erneut gesetzt.
pub fn bedrock_sigv4(cfg: &Cfg, method: &str, url: &str, body: &[u8], now: chrono::DateTime<chrono::Utc>) -> Result<Vec<(String, String)>, &'static str> {
    let access = cfg.config.get("access_key").and_then(Value::as_str).unwrap_or("");
    let secret = cfg.config.get("secret_key").and_then(Value::as_str).unwrap_or("");
    if access.is_empty() || secret.is_empty() {
        return Err("aws_credentials_missing");
    }
    let region = cfg.extra.get("region").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string)
        .or_else(|| crate::bedrock::region_of_base(url).filter(|x| !x.is_empty()))
        .unwrap_or_else(|| "eu-central-1".to_string());
    let token = cfg.config.get("session_token").and_then(Value::as_str).filter(|x| !x.is_empty());
    crate::bedrock::sigv4::sigv4_headers(method, url, &region, "bedrock", access, secret, token, Some("application/json"), body, now).map_err(|_| "invalid_url")
}

/// Bedrock-Ziel aus `url` (Basis-Host) + `config.guardrail_id`/`guardrail_version` + `extra.region`.
/// `url` darf schon der volle Pfad sein (dann unverändert); sonst wird `https://bedrock-runtime.<region>.amazonaws.com/guardrail/<id>/version/<v>/apply` gebaut.
pub fn bedrock_url(cfg: &Cfg) -> String {
    let base = cfg.url.trim();
    if base.contains("/guardrail/") && base.contains("/apply") {
        return base.to_string();
    }
    let id = cfg.config.get("guardrail_id").and_then(Value::as_str).unwrap_or("");
    let ver = cfg.config.get("guardrail_version").and_then(Value::as_str).unwrap_or("DRAFT");
    let region = cfg.extra.get("region").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
        .or_else(|| crate::bedrock::region_of_base(base).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "eu-central-1".to_string());
    let host = if base.is_empty() { format!("https://bedrock-runtime.{region}.amazonaws.com") } else { base.trim_end_matches('/').to_string() };
    format!("{host}/guardrail/{id}/version/{ver}/apply")
}

/// Model-Armor-Ziel: `url` = Basis (z. B. `https://modelarmor.eu.rep.googleapis.com`), Pfad aus
/// `config.project_id/location/template_id` + Richtung. Ist `url` schon die volle `:sanitize…`-URL, unverändert.
pub fn model_armor_url(cfg: &Cfg) -> String {
    let base = cfg.url.trim().trim_end_matches('/');
    if base.contains(":sanitize") {
        return base.to_string();
    }
    let p = cfg.config.get("project_id").and_then(Value::as_str).unwrap_or("");
    let loc = cfg.config.get("location").and_then(Value::as_str).unwrap_or("");
    let tpl = cfg.config.get("template_id").and_then(Value::as_str).unwrap_or("");
    let host = if base.is_empty() && !loc.is_empty() { format!("https://modelarmor.{loc}.rep.googleapis.com") } else { base.to_string() };
    let verb = match cfg.direction {
        Direction::Input => "sanitizeUserPrompt",
        Direction::Output => "sanitizeModelResponse",
    };
    format!("{host}/v1/projects/{p}/locations/{loc}/templates/{tpl}:{verb}")
}

/// Presidio-Anonymize-Body aus der Analyse (Doku: `text` + `analyzer_results` + `anonymizers`),
/// Default-Ersatz `ANONYMIZED` je Entitätstyp über `config.anonymizers` überschreibbar.
pub fn anonymize_body(cfg: &Cfg, text: &str, results: &Value) -> Value {
    let anonymizers = cfg.config.get("anonymizers").cloned().unwrap_or_else(|| json!({"DEFAULT": {"type": "replace", "new_value": "ANONYMIZED"}}));
    json!({"text": text, "anonymizers": anonymizers, "analyzer_results": results})
}

/// Presidio-Anonymizer-Basishost: `url` kann Analyzer- oder Anonymizer-Host sein; für Anonymize wird
/// `/anonymize` am Anonymizer-Host gebraucht. Enthält `url` schon `/analyze` oder `/anonymize`, wird der Pfad ersetzt.
pub fn presidio_anonymize_url(cfg: &Cfg) -> String {
    if let Some(a) = cfg.config.get("anonymizer_url").and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()) {
        let a = a.trim_end_matches('/');
        return if a.contains("/anonymize") { a.to_string() } else { format!("{a}/anonymize") };
    }
    let u = cfg.url.trim().trim_end_matches('/');
    if let Some(i) = u.find("/analyze") { return format!("{}/anonymize", &u[..i]); }
    if u.contains("/anonymize") { return u.to_string(); }
    format!("{u}/anonymize")
}

/// Urteil aus der Anbieter-Antwort je Engine (reine Funktion, testbar ohne Netz).
/// `threshold` = Mindest-Score/Severity; None = Engine-Standard (Azure ≥4 von 4 bzw. ≥2 von 8 aggregiert als «hoch»).
pub fn verdict(engine: &str, cfg: &Cfg, v: &Value) -> Verdict {
    let thr = cfg.threshold;
    let mut hits: Vec<String> = Vec::new();
    let sev_to_block = |sev: i64, out_type: &str| -> bool {
        // Vier Stufen: 0,2,4,6 → ab 4. Acht Stufen: 0..7 → ab 6 (3/8 ≈ hoch). Explizite Schwelle schlägt beides.
        if let Some(t) = thr { return (sev as f64) >= t; }
        if out_type.eq_ignore_ascii_case("EightSeverityLevels") { sev >= 6 } else { sev >= 4 }
    };
    match engine {
        "presidio" => {
            let arr = v.as_array().cloned().unwrap_or_default();
            for e in &arr {
                let score = e.get("score").and_then(Value::as_f64).unwrap_or(0.0);
                if thr.is_some_and(|t| score < t) { continue; }
                let ty = e.get("entity_type").and_then(Value::as_str).unwrap_or("PII").to_string();
                if !hits.contains(&ty) { hits.push(ty); }
            }
        }
        "azure_content_safety" => {
            let out_type = v.get("outputType").and_then(Value::as_str).unwrap_or("FourSeverityLevels");
            if let Some(bl) = v.get("blocklistsMatch").and_then(Value::as_array) {
                for b in bl {
                    let n = b.get("blocklistName").and_then(Value::as_str).unwrap_or("blocklist").to_string();
                    if !hits.contains(&n) { hits.push(n); }
                }
            }
            if let Some(cats) = v.get("categoriesAnalysis").and_then(Value::as_array) {
                for c in cats {
                    let sev = c.get("severity").and_then(Value::as_i64).unwrap_or(0);
                    if sev_to_block(sev, out_type) {
                        let cat = c.get("category").and_then(Value::as_str).unwrap_or("category").to_string();
                        if !hits.contains(&cat) { hits.push(cat); }
                    }
                }
            }
        }
        "azure_prompt_shields" => {
            let atk = |k: &str| v.get(k).and_then(|x| x.get("attackDetected")).and_then(Value::as_bool).unwrap_or(false);
            if atk("userPromptAnalysis") { hits.push("userPromptAttack".into()); }
            if let Some(docs) = v.get("documentsAnalysis").and_then(Value::as_array)
                && docs.iter().any(|d| d.get("attackDetected").and_then(Value::as_bool).unwrap_or(false)) { hits.push("documentAttack".into()); }
        }
        "bedrock_guardrail" => {
            let action = v.get("action").and_then(Value::as_str).unwrap_or("");
            // `outputs[].text` ist der (ggf. maskierte) Text der Doku – für Aktion Mask direkt nutzbar.
            let masked_text = v.get("outputs").and_then(Value::as_array).and_then(|o| {
                o.iter().filter_map(|x| x.get("text").and_then(Value::as_str)).next().map(str::to_string)
            });
            if action.eq_ignore_ascii_case("GUARDRAIL_INTERVENED") {
                hits.push("guardrail_intervened".into());
                // Assessments mitliefern, damit der Grund im Protokoll steht.
                if let Some(ass) = v.get("assessments").and_then(Value::as_array) {
                    for a in ass {
                        collect_bedrock_hits(a, &mut hits);
                    }
                }
            } else if action.eq_ignore_ascii_case("NONE") {
                // Ohne Eingriff nicht sperren: nur echte `detected`-Treffer (z. B. für report/mask) zählen.
                if let Some(ass) = v.get("assessments").and_then(Value::as_array) {
                    for a in ass {
                        collect_bedrock_hits(a, &mut hits);
                    }
                }
            }
            // Mask-Kontext wird in `check()` aus `outputs` gefüllt (s. u.).
            let _ = masked_text;
        }
        "model_armor" => {
            let sr = v.get("sanitizationResult").unwrap_or(v);
            // Nicht SUCCESS = Prüfung nicht möglich (kein "sauber") – `check()` macht daraus on_error.
            let inv = sr.get("invocationResult").and_then(Value::as_str).unwrap_or("");
            if !inv.is_empty() && !inv.eq_ignore_ascii_case("SUCCESS") {
                hits.push("__invocation_failed__".into());
                return Verdict { hits, masked: None };
            }
            let state = sr.get("filterMatchState").and_then(Value::as_str).unwrap_or("");
            if state.eq_ignore_ascii_case("MATCH_FOUND") {
                hits.push("match".into());
            }
            if let Some(fr) = sr.get("filterResults").and_then(Value::as_object) {
                for (k, sub) in fr {
                    let inner = sub.as_object().and_then(|o| o.values().next()).cloned().unwrap_or(Value::Null);
                    if inner.get("matchState").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("MATCH_FOUND")) && !hits.contains(k) {
                        hits.push(k.clone());
                    }
                }
            }
        }
        "lakera" => {
            if v.get("flagged").and_then(Value::as_bool).unwrap_or(false) { hits.push("flagged".into()); }
        }
        _ => {
            if v.get("flagged").and_then(Value::as_bool).unwrap_or(false)
                || v.get("blocked").and_then(Value::as_bool).unwrap_or(false)
            {
                hits.push("flagged".into());
            }
        }
    }
    // Generisch (Webhook & Co.): {"action":"block"} zählt immer als Treffer.
    if hits.is_empty()
        && v.get("action").and_then(Value::as_str).is_some_and(|a| a.eq_ignore_ascii_case("block"))
    {
        hits.push("block".into());
    }
    Verdict { hits, masked: None }
}

/// Bedrock-Bewertungen (FULL) auf Treffer prüfen: contentPolicy/sensitiveInformation/word/topic mit detected=true.
fn collect_bedrock_hits(a: &Value, hits: &mut Vec<String>) {
    let push = |name: &str, hits: &mut Vec<String>| {
        if !hits.iter().any(|x| x == name) { hits.push(name.to_string()); }
    };
    if let Some(filters) = a.pointer("/contentPolicy/filters").and_then(Value::as_array) {
        for f in filters {
            if f.get("detected").and_then(Value::as_bool).unwrap_or(false) {
                push(f.get("type").and_then(Value::as_str).unwrap_or("content"), hits);
            }
        }
    }
    if let Some(pii) = a.pointer("/sensitiveInformationPolicy/piiEntities").and_then(Value::as_array) {
        for f in pii {
            if f.get("detected").and_then(Value::as_bool).unwrap_or(false) {
                push(f.get("type").and_then(Value::as_str).unwrap_or("PII"), hits);
            }
        }
    }
    if let Some(w) = a.pointer("/wordPolicy/customWords").and_then(Value::as_array)
        && w.iter().any(|x| x.get("detected").and_then(Value::as_bool).unwrap_or(false)) { push("word", hits); }
    if let Some(t) = a.pointer("/topicPolicy/topics").and_then(Value::as_array) {
        for f in t {
            if f.get("detected").and_then(Value::as_bool).unwrap_or(false) {
                push(f.get("name").and_then(Value::as_str).unwrap_or("topic"), hits);
            }
        }
    }
    if let Some(r) = a.pointer("/sensitiveInformationPolicy/regexes").and_then(Value::as_array) {
        for f in r {
            if f.get("detected").and_then(Value::as_bool).unwrap_or(false) {
                push(f.get("name").and_then(Value::as_str).unwrap_or("regex"), hits);
            }
        }
    }
}

/// Führt eine Prüfung aus. Langer Text läuft in Abschnitten.
/// Ok(Verdict) = Prüfung lief (Treffer in `hits`), Err statischer Grund = Prüfung nicht möglich (Aufrufer: on_error).
pub async fn check(cfg: &Cfg, languages: &str, text: &str) -> Result<Verdict, &'static str> {
    let mut hits: Vec<String> = Vec::new();
    let mut add = |new: Vec<String>| {
        for h in new {
            if !hits.contains(&h) {
                hits.push(h);
            }
        }
    };
    if cfg.action != Action::Mask {
        for piece in chunk_text(text, MAX_TEXT, OVERLAP) {
            add(check_piece(cfg, languages, &piece).await?.hits);
        }
        return Ok(Verdict { hits, masked: None });
    }
    // Maskieren: Das unveränderte Ende eines Abschnitts wird mit dem nächsten noch einmal geprüft, damit ein Treffer auf der
    // Grenze ganz gesehen wird. Berührt eine Ersetzung die Grenze, ist der Treffer vielleicht zerschnitten: früher teilen.
    let chars: Vec<char> = text.chars().collect();
    let (mut out, mut masked, mut start) = (String::new(), false, 0);
    loop {
        let mut end = (start + MAX_TEXT).min(chars.len());
        let (piece, new, same) = loop {
            let piece: String = chars[start..end].iter().collect();
            let v = check_piece(cfg, languages, &piece).await?;
            add(v.hits);
            masked |= v.masked.is_some();
            let new = v.masked.unwrap_or_else(|| piece.clone());
            let same = piece.chars().rev().zip(new.chars().rev()).take_while(|(a, b)| a == b).count();
            if same > 0 || end == chars.len() || end - start <= MAX_TEXT / 2 {
                break (piece, new, same);
            }
            end -= OVERLAP;
        };
        if end == chars.len() {
            out.push_str(&new);
            return Ok(Verdict { hits, masked: masked.then_some(out) });
        }
        let keep = same.min(OVERLAP).min(piece.chars().count() - 1);
        out.extend(new.chars().take(new.chars().count() - keep));
        start = end - keep;
    }
}

/// Ein Abschnitt: POSTs nach `payloads` (Presidio: je Sprache einer), bei Presidio+Mask danach Anonymize mit allen Treffern.
async fn check_piece(cfg: &Cfg, languages: &str, text: &str) -> Result<Verdict, &'static str> {
    let line = match cfg.engine.as_str() {
        "bedrock_guardrail" => bedrock_url(cfg),
        "model_armor" => model_armor_url(cfg),
        _ => target_url(cfg),
    };
    let client = net::public::client();
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(100, 30_000) as u64);
    let bodies = payloads(cfg, languages, text);
    if bodies.is_empty() {
        return Err("invalid_language");
    }
    let mut hits: Vec<String> = Vec::new();
    let mut found: Vec<Value> = Vec::new();
    let mut masked: Option<String> = None;
    for body in &bodies {
        let raw = post_json(&client, cfg, &line, body, timeout).await?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| "invalid_json")?;
        // Model Armor: invocationResult != SUCCESS ist ein Fehler (on_error), kein "sauber".
        if cfg.engine == "model_armor" {
            let inv = v.pointer("/sanitizationResult/invocationResult").and_then(Value::as_str).unwrap_or("");
            if !inv.is_empty() && !inv.eq_ignore_ascii_case("SUCCESS") {
                return Err("invocation_failed");
            }
        }
        if cfg.engine == "bedrock_guardrail"
            && let Some(t) = v.pointer("/outputs/0/text").and_then(Value::as_str)
        {
            masked = Some(t.to_string());
        }
        for h in parse_verdict(cfg, &v).hits {
            if h == "__invocation_failed__" {
                return Err("invocation_failed");
            }
            if !hits.contains(&h) {
                hits.push(h);
            }
        }
        found.extend(v.as_array().cloned().unwrap_or_default());
    }
    if cfg.engine == "presidio" && cfg.action == Action::Mask && !hits.is_empty() {
        let raw = post_json(&client, cfg, &presidio_anonymize_url(cfg), &anonymize_body(cfg, text, &Value::Array(found)), timeout).await?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| "invalid_json")?;
        masked = Some(v.get("text").and_then(Value::as_str).ok_or("invalid_json")?.to_string());
    }
    Ok(Verdict { hits, masked })
}

/// Urteil je Antwort (Wrapper für `verdict`, damit Tests beide Pfade sehen).
fn parse_verdict(cfg: &Cfg, v: &Value) -> Verdict {
    verdict(&cfg.engine, cfg, v)
}

/// Ein POST mit Engine-Auth (Bedrock SigV4 statt Bearer), begrenzter Antwort.
async fn post_json(client: &reqwest::Client, cfg: &Cfg, url: &str, body: &Value, timeout: Duration) -> Result<Vec<u8>, &'static str> {
    // Hier, damit keine Adresse daran vorbeikommt – auch nicht die des Presidio-Anonymizers aus `config`.
    let target = url::Url::parse(url).map_err(|_| "invalid_url")?;
    net::public::check_url(&target).map_err(|_| "ssrf_blocked")?;
    let bytes = serde_json::to_vec(body).map_err(|_| "serialize")?;
    let mut rb = client.post(url).timeout(timeout);
    let mut ct_set = false;
    if cfg.engine == "bedrock_guardrail" {
        // Signierer liefert content-type genau einmal mit – danach NICHT erneut setzen
        // (reqwest wuerde einen zweiten Wert anhaengen und die Signatur ungueltig machen).
        let hdrs = bedrock_sigv4(cfg, "POST", url, &bytes, chrono::Utc::now())?;
        for (k, val) in hdrs {
            if k.eq_ignore_ascii_case("content-type") {
                ct_set = true;
            }
            rb = rb.header(k, val);
        }
    } else if cfg.engine == "model_armor" {
        // Service-Account (vertex::bearer, Token-Cache mit Ablauf) statt festem Token:
        // config.service_account (+ service_account_enc wurde in cfg_of entschluesselt).
        let sa = cfg.config.get("service_account").and_then(Value::as_str).unwrap_or("");
        let tok = if !sa.is_empty() {
            crate::vertex::bearer(sa).map_err(|_| "google_token_failed")?
        } else {
            cfg.secret.clone()
        };
        if !tok.is_empty() {
            rb = rb.bearer_auth(tok);
        }
    } else if let Some((k, val)) = auth_header(cfg) {
        rb = rb.header(k, val);
    }
    if !ct_set {
        rb = rb.header("content-type", "application/json");
    }
    let resp = rb.body(bytes).send().await.map_err(|_| "unreachable")?;
    if !resp.status().is_success() {
        return Err("http_error");
    }
    read_limited(resp, MAX_RESP).await.map_err(|_| "response_too_large")
}

/// Verbindungstest (für die Oberfläche): kleinster harmloser Check je Engine, ohne Nutzdaten.
/// Ok = erreichbar und Antwort lesbar.
pub async fn ping(cfg: &Cfg, languages: &str) -> Result<(), &'static str> {
    match cfg.engine.as_str() {
        "presidio" => {
            // GET /health am Analyzer-Host (Doku: 200 text/plain). Basis bis zum Pfadanfang nutzen.
            let base = cfg.url.trim().trim_end_matches('/');
            let base = base.split("/analyze").next().unwrap_or(base).trim_end_matches('/');
            let health = format!("{base}/health");
            ping_get(&health, cfg).await
        }
        "bedrock_guardrail" => {
            let vd = check(cfg, languages, "ping").await?;
            let _ = vd;
            Ok(())
        }
        "model_armor" => {
            let vd = check(cfg, languages, "ping").await?;
            let _ = vd;
            Ok(())
        }
        _ => {
            let vd = check(cfg, languages, "ping").await?;
            let _ = vd;
            Ok(())
        }
    }
}

async fn ping_get(url: &str, cfg: &Cfg) -> Result<(), &'static str> {
    let u = url::Url::parse(url).map_err(|_| "invalid_url")?;
    net::public::check_url(&u).map_err(|_| "ssrf_blocked")?;
    let client = net::public::client();
    let mut rb = client.get(url).timeout(Duration::from_millis(cfg.timeout_ms.clamp(100, 30_000) as u64));
    if let Some((k, val)) = auth_header(cfg) {
        rb = rb.header(k, val);
    }
    let resp = rb.send().await.map_err(|_| "unreachable")?;
    if !resp.status().is_success() {
        return Err("http_error");
    }
    let _ = read_limited(resp, 64 * 1024).await.map_err(|_| "response_too_large")?;
    Ok(())
}

#[cfg(test)]
#[path = "guardrail_adapters/tests.rs"]
mod tests;
