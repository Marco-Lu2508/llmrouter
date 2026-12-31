//! Externe Guardrails (Presidio, AWS Bedrock, Azure AI Content Safety inkl. Prompt Shields,
//! Google Model Armor, Lakera, eigener Webhook) – SSRF-sicher und mit begrenzter Antwortgröße.
//!
//! Der Text geht an Dritte, noch bevor eine Route feststeht. Deshalb sagt jede Regel zu, wo sie ihn
//! verarbeitet (`geo`) und ob sie ihn speichert (`zdr`). Passt das nicht zu den Pflichten des Requests,
//! wird nichts gesendet. Was dann (und bei jedem anderen Fehler) gilt, entscheidet `on_error`:
//! `block` (Vorgabe) sperrt, `allow` lässt ungeprüft durch. Die Engine-Aufrufe selbst stehen in
//! `guardrail_adapters`; hier liegt nur die Verdrahtung mit Pflichten, Tresor und Protokoll.
use std::collections::HashMap;

use serde_json::Value;

use crate::db::{self, Row, RowExt};
use crate::proxy::hooks::GuardError;
use crate::{ext::gw_guard::walk, ext::v3::guardrail_adapters as adapters};

pub use adapters::parse_languages;

/// Alle unterstützten Engines (für Admin-API und Oberfläche).
pub const ENGINES: [&str; 7] = [
    "webhook",
    "presidio",
    "lakera",
    "azure_content_safety",
    "azure_prompt_shields",
    "bedrock_guardrail",
    "model_armor",
];

/// Engine-Name gültig?
pub fn engine_ok(engine: &str) -> bool {
    ENGINES.contains(&engine)
}

/// Alle aktiven Eingabe-Regeln der Reihe nach prüfen. Err = Request sperren.
/// `body` wird bei einer Maskier-Regel (Presidio) mit den ersetzten Texten überschrieben.
pub async fn check_all(user: &Row, key: &Row, body: &mut Value) -> Result<(), GuardError> {
    let rules = db::q(
        "SELECT * FROM external_guardrails WHERE enabled=1 AND direction='input' AND (user_id IS NULL OR user_id=?) ORDER BY id",
        &[&user.i64("id")],
    );
    if rules.is_empty() {
        return Ok(());
    }
    let (duties, zdr) = crate::proxy::prepare::body_duties(Some(user), Some(key), body);
    check_rules(user, key, body, &rules, &walk::texts(body), (&duties, zdr), false).await
}

/// Alle aktiven Ausgabe-Regeln auf eine fertige (nicht gestreamte) Antwort anwenden.
/// Err = Antwort sperren (der Aufrufer entscheidet über die Fehlermeldung an den Client).
pub async fn check_output(user: &Row, key: &Row, body: &mut Value) -> Result<(), GuardError> {
    let Some(chk) = super::ext_output::OutCheck::new(user, key, &Value::Null) else { return Ok(()) };
    chk.json(body).await.map_err(|message| GuardError { status: 400, message, kind: Some("guardrail".into()) })
}

/// Regeln der Reihe nach auf `texts` anwenden (`duties` = Datenresidenz und ZDR der Anfrage). Maskierte Texte landen in
/// `body` und sind die Grundlage der nächsten Regel.
pub(super) async fn check_rules(user: &Row, key: &Row, body: &mut Value, rules: &[Row], texts: &[String], (duties, zdr): (&crate::core::geo::Duties, bool), output: bool) -> Result<(), GuardError> {
    let block = |status: i64, message: String| Err(GuardError { status, message, kind: Some("guardrail".into()) });
    if texts.is_empty() {
        return Ok(());
    }
    // `check()` teilt lange Texte in Abschnitte mit Überlappung. Was an Dritte geht, läuft vorher durch den PII-Tresor:
    // Ist er an, sehen die Engines nur `<EMAIL>` & Co. statt der Klarwerte.
    let mut texts = texts.to_vec();
    for r in rules {
        let cfg = adapters::cfg_of(r);
        let engine = cfg.engine.clone();
        let fits = crate::core::geo::service_satisfies(duties, r.str("geo")) && (!zdr || r.bool("zdr"));
        let failed: Option<(i64, String, &'static str)> = if !fits {
            let what = if output { "Antwort" } else { "Request" };
            Some((
                403,
                format!("Externes Guardrail ({engine}) erfüllt die Datenresidenz- oder ZDR-Pflicht dieses {what} nicht"),
                "residency_mismatch",
            ))
        } else if cfg.action == adapters::Action::Mask && (engine == "presidio" || engine == "bedrock_guardrail") {
            // Maskieren braucht je Textstück einen eigenen Aufruf, damit der ersetzte Text
            // der jeweiligen Stelle im Body zugeordnet werden kann (bei aktivem Tresor enthält
            // das Ergebnis die Tresor-Platzhalter und ersetzt die Stelle endgültig).
            match mask_texts(&cfg, r.str("language"), &texts).await {
                Ok(pairs) => {
                    if !pairs.is_empty() {
                        let n = pairs.len();
                        apply_mask(body, &pairs, output);
                        for t in &mut texts {
                            if let Some((_, new)) = pairs.iter().find(|(old, _)| old == t) {
                                *t = new.clone();
                            }
                        }
                        crate::ext::gw_guard::store::log_event(
                            Some(user.i64("id")),
                            Some(key.i64("id")),
                            "external",
                            "mask",
                            &format!("{engine}: masked {n}"),
                        );
                    }
                    None
                }
                Err(why) => Some((400, format!("Externes Guardrail blockiert (external_guardrail_error:{why})"), "check_failed")),
            }
        } else {
            let sent = super::pii_vault::mask_if_on(&texts.join("\n"));
            match adapters::check(&cfg, r.str("language"), &sent).await {
                Ok(vd) if !vd.flagged() => None,
                Ok(vd) => {
                    let hits = vd.hits.join(",");
                    match cfg.action {
                        adapters::Action::Block => {
                            return block(400, format!("Externes Guardrail blockiert (external_guardrail:{engine}:{hits})"));
                        }
                        adapters::Action::Report => {
                            crate::ext::gw_guard::store::log_event(
                                Some(user.i64("id")),
                                Some(key.i64("id")),
                                "external",
                                "log",
                                &format!("{engine}: {hits}"),
                            );
                            None
                        }
                        // Maskieren ohne ersetzten Text lässt NICHT durch: als Fehler werten
                        // (on_error entscheidet, Standard blockieren). Beim Speichern wird
                        // diese Kombination zusätzlich abgelehnt (s. Admin-API).
                        adapters::Action::Mask => {
                            return block(400, format!("Externes Guardrail blockiert (external_guardrail_error:mask_without_text:{engine}:{hits})"));
                        }
                    }
                }
                Err(why) => Some((400, format!("Externes Guardrail blockiert (external_guardrail_error:{why})"), "check_failed")),
            }
        };
        if let Some((status, message, why)) = failed {
            tracing::warn!("Externes Guardrail {} ({engine}): {message}", r.i64("id"));
            // Auch wenn `allow` durchlässt: Eine ausgelassene Prüfung muss im Protokoll stehen.
            let blocks = r.str("on_error") != "allow";
            crate::ext::gw_guard::store::log_event(
                Some(user.i64("id")),
                Some(key.i64("id")),
                "external",
                if blocks { "block" } else { "skipped" },
                &format!("{engine}: {why}"),
            );
            if blocks {
                return block(status, message);
            }
        }
    }
    Ok(())
}

/// Presidio-Maskierung je Textstück: liefert (Originaltext → ersetzter Text) für veränderte Stellen.
async fn mask_texts(cfg: &adapters::Cfg, languages: &str, texts: &[String]) -> Result<Vec<(String, String)>, &'static str> {
    let mut pairs = Vec::new();
    for t in texts {
        let sent = super::pii_vault::mask_if_on(t);
        let vd = adapters::check(cfg, languages, &sent).await?;
        if let Some(m) = vd.masked
            && m != sent
        {
            pairs.push((t.clone(), m));
        }
    }
    Ok(pairs)
}

/// Ersetzte Texte in den Body schreiben: Eingabe über den Walk (nur Textstellen), Ausgabe über
/// exakten String-Vergleich (Antwortformen kennen keine gemeinsame Walk-Struktur).
fn apply_mask(body: &mut Value, pairs: &[(String, String)], output: bool) {
    let map: HashMap<&str, &str> = pairs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    if output {
        replace_exact(body, &map);
    } else {
        let walked = walk::body(body, &mut |s: &str| map.get(s).map(|x| x.to_string()).unwrap_or_else(|| s.to_string()));
        *body = walked;
    }
}

fn replace_exact(v: &mut Value, map: &HashMap<&str, &str>) {
    match v {
        Value::String(s) => {
            if let Some(repl) = map.get(s.as_str()) {
                *s = repl.to_string();
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| replace_exact(x, map)),
        Value::Object(o) => o.values_mut().for_each(|x| replace_exact(x, map)),
        _ => {}
    }
}

#[cfg(test)]
#[path = "ext_guardrails/tests.rs"]
mod tests;

/// Regeln aus der Konfigurationsdatei standen mit vertauschten Spalten in der Tabelle (`direction` = 1, die Richtung in
/// `managed`) und griffen deshalb nie.
pub fn migrate(c: &rusqlite::Connection) -> rusqlite::Result<()> {
    c.execute("UPDATE external_guardrails SET direction=managed, managed=1 WHERE direction='1' AND managed IN ('input','output')", [])?;
    Ok(())
}

/// Zerlegt einen SSE-Strom in vollständige Ereignisse samt Leerzeile (`\n` oder `\r\n`), Byte für Byte unverändert.
/// Stücke dürfen überall enden, auch mitten in einem Umlaut.
#[derive(Default)]
pub struct SseEvents {
    buf: Vec<u8>,
    /// So weit ist `buf` schon ohne Ergebnis durchsucht. Ein großes Ereignis in vielen Stücken kostete sonst quadratisch viel.
    scanned: usize,
}

impl SseEvents {
    /// Neue Ereignis-Sammlung.
    pub fn new() -> Self {
        Self::default()
    }

    /// Fügt Bytes hinzu und gibt vollständige Ereignisse (inkl. Leerzeile) zurück.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let (mut start, mut from) = (0, self.scanned.saturating_sub(2));
        while let Some(n) = event_end(&self.buf[from..]) {
            from += n;
            out.push(self.buf[start..from].to_vec());
            start = from;
        }
        self.buf.drain(..start);
        self.scanned = self.buf.len();
        out
    }

    /// Bytes des noch unvollständigen Ereignisses. Wer den Strom aufhebt, begrenzt sie.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// Rest beim Streamende (unvollständiges letztes Ereignis unverändert mitgeben).
    pub fn finish(&mut self) -> Vec<u8> {
        self.scanned = 0;
        std::mem::take(&mut self.buf)
    }
}

/// Länge bis einschließlich der ersten Leerzeile.
fn event_end(b: &[u8]) -> Option<usize> {
    (0..b.len()).filter(|i| b[*i] == b'\n').find_map(|i| match b.get(i + 1..) {
        Some([b'\n', ..]) => Some(i + 2),
        Some([b'\r', b'\n', ..]) => Some(i + 3),
        _ => None,
    })
}

/// Gibt es aktive Ausgabe-Regeln für diesen Nutzer? (für Pfade ohne Stream-Hülle)
pub fn has_output_rules(user_id: i64) -> bool {
    db::q1(
        "SELECT 1 FROM external_guardrails WHERE enabled=1 AND direction='output' AND (user_id IS NULL OR user_id=?)",
        &[&user_id],
    )
    .is_some()
}
