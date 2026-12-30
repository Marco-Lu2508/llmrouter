//! check_input (Guardrails auf einen Request), Moderation über OpenAI und Modell-Auswahl – Port aus gw_guard.py.
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use super::config::{active, effective};
use super::pii::{KINDS, kind_label, scan};
use super::store;
use super::walk;
use crate::bounded::Bounded;
use crate::db::{self, Row, RowExt};
use crate::proxy::hooks::GuardError;
use crate::state::AppState;

pub const MOD_MODELS: [&str; 2] = ["omni-moderation-", "text-moderation-"];
pub const DEFAULT_MOD_MODEL: &str = "omni-moderation-latest";

// Hosts, die als OpenAI gelten (Auto-Erkennung). Tests ergänzen hier den Fake-Host.
static OPENAI_HOSTS: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(vec!["api.openai.com".to_string()]));

pub fn add_openai_host(h: &str) {
    if let Ok(mut v) = OPENAI_HOSTS.lock() {
        v.push(h.to_string());
    }
}

pub fn remove_openai_host(h: &str) {
    if let Ok(mut v) = OPENAI_HOSTS.lock() {
        v.retain(|x| x != h);
    }
}

/// Host-Vergleich per geparster URL (exakt, kein Substring auf der ganzen Base-URL).
/// Einträge sind Hostnamen (`api.openai.com`); für Tests ist auch die Form `<host>/<pfad-präfix>`
/// erlaubt (Fake-Provider auf einer IP unterscheidbar halten).
fn is_openai_base(base: &str) -> bool {
    let Ok(u) = url::Url::parse(base) else { return false };
    let Some(host) = u.host_str() else { return false };
    let path = u.path();
    OPENAI_HOSTS.lock().map(|v| {
        v.iter().any(|e| {
            let (h, p) = match e.split_once('/') {
                Some((h, p)) => (h, Some(p)),
                None => (e.as_str(), None),
            };
            h.eq_ignore_ascii_case(host) && p.is_none_or(|pre| path.starts_with(&format!("/{pre}")))
        })
    }).unwrap_or(false)
}

/// Blockierung wie Python `_block`.
fn block(msg: String) -> GuardError {
    GuardError { status: 400, message: msg, kind: Some("guardrail".into()) }
}

fn log(user: Option<&Row>, key: Option<&Row>, kind: &str, action: &str, detail: &str) {
    store::log_event(user.map(|u| u.i64("id")), key.map(|k| k.i64("id")), kind, action, detail);
}

/// Wortgrenzen wie Python `_term_re`: Ganzwort-Match nur, wenn der Begriff mit einem Wortzeichen beginnt/endet.
/// Läuft über `regex` (lineare Zeit, R5-7); die Lookarounds werden als Code-Check auf den Nachbarn abgebildet.
/// Kompilierte Muster werden pro Begriff zwischengespeichert (OnceLock-Map, kein Re-Kompilieren pro Request).
fn term_re_cached(t: &str) -> Option<regex::Regex> {
    static CACHE: LazyLock<Bounded<String, Option<regex::Regex>>> = LazyLock::new(|| Bounded::new(2000));
    if let Some((_, r)) = CACHE.get(t) {
        return r;
    }
    let r = term_re(t);
    CACHE.put(t.to_string(), r.clone(), db::now());
    r
}

fn term_re(t: &str) -> Option<regex::Regex> {
    regex::Regex::new(&format!("(?i){}", regex::escape(t))).ok()
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Ergebnis der Begriffssuche.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum TermHit {
    No,
    /// Der Begriff steht ganz am Ende eines noch laufenden Textes: „cat“ kann noch „category“ werden.
    Open,
    Yes,
}

/// Gesperrte Begriffe, fertig zum Suchen: ganze Wörter, Groß-/Kleinschreibung egal. Gilt für Eingaben und Antworten.
#[derive(Clone, Default)]
pub struct Terms {
    list: Vec<(regex::Regex, bool, bool)>,
    max_len: usize,
}

impl Terms {
    pub fn new<S: AsRef<str>>(terms: &[S]) -> Self {
        let terms: Vec<&str> = terms.iter().map(|t| t.as_ref().trim()).filter(|t| !t.is_empty()).collect();
        let edge = |c: Option<char>| c.is_some_and(is_word_char);
        Self {
            list: terms.iter().filter_map(|t| Some((term_re_cached(t)?, edge(t.chars().next()), edge(t.chars().last())))).collect(),
            max_len: terms.iter().map(|t| t.len()).max().unwrap_or(0),
        }
    }

    /// Länge des längsten Begriffs in Bytes.
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// Zahl der Begriffe, die in `text` vorkommen.
    fn count(&self, text: &str) -> usize {
        let norm = normalized(text);
        self.list.iter().filter(|t| find_term(t, text, false) == TermHit::Yes || norm.as_deref().is_some_and(|n| find_term(t, n, false) == TermHit::Yes)).count()
    }

    pub fn hit(&self, text: &str) -> bool {
        self.find(text, false) == TermHit::Yes
    }

    /// `open`: Der Text geht noch weiter (Stream).
    pub fn find(&self, text: &str, open: bool) -> TermHit {
        if self.list.is_empty() {
            return TermHit::No;
        }
        let norm = normalized(text);
        self.list.iter().flat_map(|t| [Some(text), norm.as_deref()].into_iter().flatten().map(move |x| find_term(t, x, open))).max().unwrap_or(TermHit::No)
    }
}

/// Text ohne unsichtbare Zeichen und Fullwidth-Tricks; `None`, wenn es nichts zu ändern gibt.
fn normalized(text: &str) -> Option<String> {
    if text.is_ascii() { None } else { Some(super::pii::normalize_for_scan(text)) }
}

/// Begriff mit Wortgrenzen prüfen (Code statt Lookaround, R5-7).
fn find_term((r, pre_word, post_word): &(regex::Regex, bool, bool), text: &str, open: bool) -> TermHit {
    let mut best = TermHit::No;
    for m in r.find_iter(text) {
        if *pre_word && text[..m.start()].chars().next_back().is_some_and(is_word_char) {
            continue;
        }
        if *post_word {
            match text[m.end()..].chars().next() {
                Some(c) if is_word_char(c) => continue,
                None if open => {
                    best = TermHit::Open;
                    continue;
                }
                _ => {}
            }
        }
        return TermHit::Yes;
    }
    best
}

/// Guardrails auf einen Request anwenden → (Body, None) unverändert/maskiert, oder (Body, Fehler).
/// 503 = Prüfung nicht möglich (Moderation), sonst 400.
pub async fn check_input(
    st: &AppState,
    user: Option<&Row>,
    key: Option<&Row>,
    body: Value,
    _in_fmt: &str,
    _endpoint: &str,
) -> (Value, Option<GuardError>) {
    if store::rows().is_empty() {
        return (body, None); // Null-Overhead ohne jede Konfiguration
    }
    let cfg = effective(user, key);
    if !active(&cfg) || !body.is_object() {
        return (body, None);
    }
    let mut body = body;
    let mut tx = walk::texts(&body);

    if let Some(max) = cfg.max_input_chars {
        let n: usize = tx.iter().map(|t| t.chars().count()).sum();
        if n as i64 > max {
            log(user, key, "length", "block", &format!("{n} > {max}"));
            return (body, Some(block(format!("Guardrail: Eingabe zu lang ({n} Zeichen, erlaubt sind {max})."))));
        }
    }

    if !cfg.blocked_terms.is_empty() {
        let hits = Terms::new(&cfg.blocked_terms).count(&tx.join("\n"));
        if hits > 0 {
            log(user, key, "terms", "block", &format!("{hits} Begriff(e)"));
            return (body, Some(block("Guardrail: Eingabe enthält einen gesperrten Begriff – Request blockiert.".into())));
        }
    }

    let blk: Vec<&str> = cfg.pii.iter().filter(|(_, v)| v.as_str() == "block").map(|(k, _)| k.as_str()).collect();
    let msk: Vec<&str> = cfg.pii.iter().filter(|(_, v)| v.as_str() == "mask").map(|(k, _)| k.as_str()).collect();
    if !blk.is_empty() {
        let mut found: BTreeMap<String, usize> = BTreeMap::new();
        for t in &tx {
            // Fail-closed: übergroße Eingaben bei aktiver PII-Block-Regel nicht still abschneiden.
            if t.chars().count() > super::pii::MAX_SCAN_CHARS {
                log(user, key, "pii", "block", "oversized");
                return (body, Some(block("Guardrail: Eingabe zu groß für PII-Prüfung – Request blockiert.".into())));
            }
            for (k, n) in scan(t, &blk).1 {
                *found.entry(k).or_insert(0) += n;
            }
            let norm = super::pii::normalize_for_scan(t);
            if norm != *t {
                for (k, n) in scan(&norm, &blk).1 {
                    *found.entry(k).or_insert(0) += n;
                }
            }
        }
        if !found.is_empty() {
            let det = found.iter().map(|(k, n)| format!("{k}:{n}")).collect::<Vec<_>>().join(",");
            log(user, key, "pii", "block", &det);
            let names = KINDS.iter().filter(|k| found.contains_key(**k)).map(|k| kind_label(k)).collect::<Vec<_>>().join(", ");
            return (body, Some(block(format!("Guardrail: Eingabe enthält sensible Daten ({names}) – Request blockiert."))));
        }
    }
    if !msk.is_empty() {
        if tx.iter().any(|t| t.chars().count() > super::pii::MAX_SCAN_CHARS) {
            log(user, key, "pii", "block", "oversized");
            return (body, Some(block("Guardrail: Eingabe zu groß für PII-Prüfung – Request blockiert.".into())));
        }
        let mut total: BTreeMap<String, usize> = BTreeMap::new();
        let nb = {
            let mut mask = |s: &str| -> String {
                if s.is_empty() {
                    return s.to_string();
                }
                let (out, f) = scan(s, &msk);
                for (k, n) in f {
                    *total.entry(k).or_insert(0) += n;
                }
                // Evasion-Schutz: IMMER auch normalisiert nachscannen, damit eine harmlose Decoy-PII
                // (z. B. a@b.de) verschleierte Secrets (Zero-Width/Fullwidth) in derselben Nachricht nicht durchlässt.
                let norm = super::pii::normalize_for_scan(&out);
                if norm != out {
                    let (nout, nf) = scan(&norm, &msk);
                    if !nf.is_empty() {
                        for (k, n) in nf {
                            *total.entry(k).or_insert(0) += n;
                        }
                        return nout;
                    }
                }
                out
            };
            walk::body(&body, &mut mask)
        };
        if !total.is_empty() {
            let det = total.iter().map(|(k, n)| format!("{k}:{n}")).collect::<Vec<_>>().join(",");
            log(user, key, "pii", "mask", &det);
            body = nb;
            tx = walk::texts(&body);
        }
    }

    if cfg.moderation == "block" && !tx.is_empty() {
        let guard_host = body.get("_lr_host").and_then(Value::as_str).unwrap_or("").to_string();
        let guard_wish = crate::proxy::prepare::body_wish(&body);
        let (_, zdr) = crate::proxy::prepare::body_duties(user, key, &body);
        // Mit aktivem PII-Tresor verlassen E-Mail und IBAN den Router auch zur Moderation nicht im Klartext.
        let shown: Vec<String> = tx.iter().map(|t| crate::ext::v3::pii_vault::mask_if_on(t)).collect();
        match moderate_geo_wish(st, &shown, user, key, &guard_host, guard_wish.as_deref(), zdr).await {
            Err(ex) => {
                log(user, key, "moderation", "error", &ex.0.chars().take(120).collect::<String>());
                return (
                    body,
                    Some(GuardError {
                        status: 503,
                        message: format!("Guardrail: Moderation nicht möglich ({}) – Request nicht ausgeführt.", ex.0),
                        kind: Some("guardrail".into()),
                    }),
                );
            }
            Ok(res) if res.flagged => {
                let all = res.categories.join(",");
                log(user, key, "moderation", "block", &all.chars().take(200).collect::<String>());
                let cats = res.categories.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                let cats = if cats.is_empty() { "unbekannt".to_string() } else { cats };
                return (body, Some(block(format!("Guardrail: Inhalt von der Moderation markiert ({cats}) – Request blockiert."))));
            }
            Ok(_) => {}
        }
    }
    (body, None)
}

/// Aktivierter OpenAI-Provider für /moderations. Admin-Wahl vor Auto-Erkennung über die Base-URL.
/// Private Provider (owner_user_id) nur für ihren Besitzer.
pub fn moderation_provider(user: Option<&Row>) -> Option<Row> {
    moderation_provider_geo_wish(user, None, "", None, false)
}

/// Wie `moderation_provider`, mit Datenresidenz (P1-3): der Moderations-Provider muss die
/// Pflicht von Nutzer/Key erfüllen – sonst kein Provider (fail-closed, Text geht nie über die Grenze).
pub fn moderation_provider_geo(user: Option<&Row>, key: Option<&Row>, host: &str) -> Option<Row> {
    moderation_provider_geo_wish(user, key, host, None, false)
}

/// Wie `moderation_provider_geo`, inkl. Geo-Wunsch, Endpoint-Provider-Regeln und `zdr` = Zero Data Retention verlangt.
pub fn moderation_provider_geo_wish(user: Option<&Row>, key: Option<&Row>, host: &str, wish: Option<&str>, zdr: bool) -> Option<Row> {
    let uid = user.map(|u| u.i64("id")).unwrap_or(-1);
    let base = "SELECT * FROM providers WHERE type='openai' AND enabled=1 AND via_id IS NULL AND api_key_enc IS NOT NULL \
                AND (owner_user_id IS NULL OR owner_user_id=?)";
    let want = db::get_setting("gw_moderation_provider");
    let want = want.trim();
    let duties = crate::proxy::prepare::effective_with_host_duties(user, key, wish, host);
    let ep = crate::core::endpoints::current();
    let ok_p = |p: &Row| -> bool {
        if !is_openai_base(p.str("base_url")) {
            return false;
        }
        if let Some(ep) = &ep && !ep.provider_ok(p.i64("id"), p.opt_i64("zdr").unwrap_or(0)) {
            return false;
        }
        if zdr && p.opt_i64("zdr").unwrap_or(0) == 0 {
            return false;
        }
        crate::core::geo::provider_satisfies(p, &duties)
    };
    if !want.is_empty()
        && let Some(p) = db::q1(&format!("{base} AND name=?"), &[&uid, &want])
        && ok_p(&p)
    {
        return Some(p);
    }
    db::q(&format!("{base} ORDER BY owner_user_id IS NOT NULL, id"), &[&uid])
        .into_iter()
        .find(ok_p)
}

/// OpenAI begrenzt Einträge je Request: Texte in Stücke zu 20.000 Zeichen teilen, höchstens 32 Stück.
pub fn mod_input(tx: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tx {
        let chars: Vec<char> = t.chars().collect();
        for chunk in chars.chunks(20_000) {
            out.push(chunk.iter().collect());
        }
    }
    out.truncate(32);
    out
}

/// Fail-closed-Variante: bricht mit Fehler ab, wenn mehr als 32 Chunks (> 640.000 Zeichen) anfallen.
pub fn mod_input_checked(tx: &[String]) -> Result<Vec<String>, ModerationError> {
    let mut out: Vec<String> = Vec::new();
    for t in tx {
        let chars: Vec<char> = t.chars().collect();
        for chunk in chars.chunks(20_000) {
            if out.len() >= 32 {
                return Err(ModerationError("Eingabe zu groß für Moderation (> 640.000 Zeichen)".into()));
            }
            out.push(chunk.iter().collect());
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct ModerationError(pub String);

#[derive(Debug, Clone, PartialEq)]
pub struct ModResult {
    pub flagged: bool,
    pub categories: Vec<String>,
}

/// Netzfehler-Bezeichnung (Python: Name der Ausnahme).
fn net_name(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "ReadTimeout"
    } else if e.is_connect() {
        "ConnectError"
    } else {
        "RequestError"
    }
}

/// Moderation über den OpenAI-Provider. Fehler → `ModerationError` mit Python-Meldungstext.
pub async fn moderate(st: &AppState, tx: &[String], user: Option<&Row>) -> Result<ModResult, ModerationError> {
    moderate_geo(st, tx, user, None, "").await
}

/// Wie `moderate`, mit Key/Host-Datenresidenz (P1-3, fail-closed).
pub async fn moderate_geo(st: &AppState, tx: &[String], user: Option<&Row>, key: Option<&Row>, host: &str) -> Result<ModResult, ModerationError> {
    moderate_geo_wish(st, tx, user, key, host, None, false).await
}

/// Wie `moderate_geo`, zusätzlich mit `X-LR-Geo`-Wunsch, Endpoint-Prüfung und Fail-Closed-Chunk-Limit.
pub async fn moderate_geo_wish(st: &AppState, tx: &[String], user: Option<&Row>, key: Option<&Row>, host: &str, wish: Option<&str>, zdr: bool) -> Result<ModResult, ModerationError> {
    let Some(p) = moderation_provider_geo_wish(user, key, host, wish, zdr) else {
        return Err(ModerationError("kein OpenAI-Provider eingerichtet".into()));
    };
    let input = mod_input_checked(tx)?;
    let url = format!("{}/moderations", p.str("base_url").trim_end_matches('/'));
    let payload = json!({"model": DEFAULT_MOD_MODEL, "input": input});
    let mut req = st.client.post(url).timeout(Duration::from_secs(30)).json(&payload);
    for (k, v) in crate::proxy::credentials::fixed_provider_headers(&p).await {
        req = req.header(k, v);
    }
    let r = req.send().await.map_err(|e| ModerationError(format!("Netzfehler {}", net_name(&e))))?;
    if r.status().as_u16() != 200 {
        return Err(ModerationError(format!("Upstream {}", r.status().as_u16())));
    }
    let bytes = crate::proxy::util::read_limited(r, 4 * 1024 * 1024).await.map_err(|_| ModerationError("Antwort zu groß oder fehlerhaft".into()))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| ModerationError("ungültige Antwort".into()))?;
    let res = v.get("results").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut cats: Vec<String> = res
        .iter()
        .filter_map(|x| x.get("categories").and_then(Value::as_object))
        .flat_map(|o| o.iter().filter(|(_, v)| crate::proxy::util::truthy(Some(v))).map(|(k, _)| k.clone()))
        .collect();
    cats.sort();
    cats.dedup();
    let flagged = res.iter().any(|x| crate::proxy::util::truthy(x.get("flagged")));
    Ok(ModResult { flagged, categories: cats })
}
