//! Modal-Treiber: Es gibt KEINE öffentliche REST-API zum Starten/Stoppen einer App.
//!
//! Quelle: mitgelieferte Doku (`modal/`). Der dokumentierte Weg ist die Python-SDK/CLI:
//! Eine App wird einmal mit `modal deploy` ausgerollt; ihre Web-Funktionen laufen dann unter
//! `https://<workspace>--<label>.modal.run` (siehe `docs_guide_webhook_urls.md`: URL aus
//! Workspace + Environment-Suffix + App/Funktions-Label, normalisiert, ggf. gehasht-abgeschnitten).
//! Abrechnung: nur genutzte/beauftragte GPU-Sekunden, keine Mindestlaufzeit, monatlich
//! (`docs_guide_billing.md`); GPU-Bezeichnungen wie `A100`, `H100:8`, `L40S` (`docs_guide_gpu.md`),
//! Skalierung über `min_containers`/`scaledown_window` (`docs_guide_scale.md`).
//!
//! Dieser Treiber bildet genau das ab, ohne etwas zu erfinden:
//! - `offers`: GPU-Bezeichnung aus der Vorlage mit dem in der Vorlage hinterlegten Preis (kein Preis → kein Angebot,
//!   Start wird abgelehnt – „unbekannter Preis = ablehnen“).
//! - `start`: Es wird NICHTS Neues ausgerollt. Geprüft wird nur, ob die ausgerollte App-Adresse (aus der Vorlage,
//!   Feld `image` bzw. `extra.endpoint`) erreichbar ist – der Proxy macht den eigentlichen Health-Check.
//!   Die „Instanz“ ist die ausgerollte Adresse; `stop` ist ein No-op mit Bestätigung, weil Modal von selbst
//!   auf 0 skaliert und der Admin die App per `modal app stop` entfernt (im Bericht vermerkt).
//! - `status`: Health-Abfrage an die Adresse (200 = running, sonst provisioning/error).
//! - `list`: nur die eine ausgerollte Adresse (Modal liefert keine Konto-Liste per REST).

use super::super::driver::{Driver, DriverError, Fut, FutOpt, InstanceInfo, InstState, Offer, StartSpec, Started};
use super::super::http;
use super::Creds;

pub struct ModalDriver {
    pub creds: Creds,
    pub client: reqwest::Client,
}

impl ModalDriver {
    pub fn new(creds: Creds, client: reqwest::Client) -> Self {
        ModalDriver { creds, client }
    }
    /// Ausgerollte Endpunkt-Adresse aus der Vorlage (`image`) oder aus den Einstellungen (`endpoint`).
    fn deployed_url(&self, spec: &StartSpec) -> String {
        let from_spec = spec.image.trim();
        if !from_spec.is_empty() {
            return from_spec.to_string();
        }
        self.creds.extra.get("endpoint").cloned().unwrap_or_default()
    }
    /// Preis aus der Vorlage (`extra.price_per_hour`); ohne Preis kein Angebot.
    fn template_price(&self, spec: &StartSpec) -> Option<f64> {
        let raw = spec.extra.get("price_per_hour").cloned().unwrap_or_default();
        raw.parse::<f64>().ok().filter(|p| *p > 0.0 && p.is_finite())
    }
    async fn probe(&self, url: &str) -> InstState {
        if url.is_empty() {
            return InstState::Error;
        }
        let Some(health) = http::checked_url(&format!("{}/health", url.trim_end_matches('/'))) else {
            return InstState::Error;
        };
        match self.client.get(&health).timeout(self.timeout()).send().await {
            Ok(r) if r.status().is_success() => InstState::Running,
            Ok(r) if r.status().as_u16() == 404 => InstState::Starting,
            _ => InstState::Provisioning,
        }
    }
}

impl Driver for ModalDriver {
    fn name(&self) -> &'static str {
        "modal"
    }

    fn offers<'a>(&'a self, gpu: &'a str, _region: &'a str, max_price: f64) -> Fut<'a, Vec<Offer>> {
        Box::pin(async move {
            // Modal veröffentlicht keine API-Preisliste je GPU; der Preis kommt aus der Vorlage des Admins.
            let price = self.creds.extra.get("price_per_hour").and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
            if price <= 0.0 || (max_price > 0.0 && price > max_price) {
                return Ok(Vec::new());
            }
            let g = if gpu.is_empty() { self.creds.extra.get("gpu").cloned().unwrap_or_default() } else { gpu.to_string() };
            Ok(vec![Offer {
                gpu: g.clone(),
                label: g,
                price_per_hour: price,
                storage_per_hour: 0.0,
                traffic_per_gb: 0.0,
                region: String::new(),
                vram_gb: None,
                rank: 0,
            }])
        })
    }

    fn start<'a>(&'a self, spec: &'a StartSpec) -> Fut<'a, Started> {
        Box::pin(async move {
            let price = self.template_price(spec);
            if price.is_none() {
                return Err(DriverError::new("unknown_price", "Modal: kein Preis in der Vorlage – Start abgelehnt"));
            }
            let url = self.deployed_url(spec);
            if url.is_empty() {
                return Err(DriverError::new("unsupported", "Modal: keine ausgerollte App-Adresse in der Vorlage (kein REST-Start möglich)"));
            }
            if http::checked_url(&url).is_none() {
                return Err(DriverError::new("client", "Modal-Adresse ist keine erlaubte URL"));
            }
            // Kein Rollout von hier: die App ist bereits deployed; der Health-Check des Proxies entscheidet.
            Ok(Started { upstream_id: url, price_per_hour: price, storage_per_hour: Some(0.0), traffic_per_gb: Some(0.0), unknown: false, ruleset_id: String::new() })
        })
    }

    fn status<'a>(&'a self, upstream_id: &'a str) -> Fut<'a, InstanceInfo> {
        Box::pin(async move {
            let url = upstream_id.to_string();
            let state = self.probe(&url).await;
            Ok(InstanceInfo {
                upstream_id: url.clone(),
                state,
                mark: url,
                price_per_hour: None,
                storage_per_hour: None,
                traffic_per_gb: None,
                gpu_name: String::new(),
                started_at: None,
                raw_status: format!("probe:{}", state.as_str()),
            })
        })
    }

    fn stop<'a>(&'a self, _upstream_id: &'a str) -> Fut<'a, ()> {
        Box::pin(async move {
            // Modal skaliert von selbst auf 0; ein REST-Stopp existiert nicht (siehe Modul-Doku).
            Ok(())
        })
    }

    fn list<'a>(&'a self) -> Fut<'a, Vec<InstanceInfo>> {
        Box::pin(async move {
            let url = self.creds.extra.get("endpoint").cloned().unwrap_or_default();
            if url.is_empty() {
                return Ok(Vec::new());
            }
            let state = self.probe(&url).await;
            Ok(vec![InstanceInfo {
                upstream_id: url.clone(),
                state,
                mark: url,
                price_per_hour: None,
                storage_per_hour: None,
                traffic_per_gb: None,
                gpu_name: String::new(),
                started_at: None,
                raw_status: "deployed".to_string(),
            }])
        })
    }

    fn endpoint<'a>(&'a self, info: &'a InstanceInfo, _spec: &'a StartSpec) -> FutOpt<'a> {
        Box::pin(async move { http::checked_url(&info.upstream_id) })
    }
}

/// Modal-URL aus Workspace/App/Funktion nach der dokumentierten Regel bauen (für Admin-Hilfe im UI).
/// `https://<source>--<label>.modal.run`, Teil klein, nur a–z/0–9/-.
pub fn modal_url(source: &str, label: &str) -> String {
    fn slug(s: &str) -> String {
        s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect::<String>().trim_matches('-').to_string()
    }
    let src = slug(source);
    let lab = slug(label);
    let full = format!("{src}--{lab}");
    if full.len() <= 63 {
        format!("https://{full}.modal.run")
    } else {
        // Truncation-Regel der Doku: SHA-256-Präfix (6) + „-“ + 56 Zeichen = 63.
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(full.as_bytes());
        let hex = hex::encode(h.finalize());
        format!("https://{}-{}.modal.run", &full[..56], &hex[..6])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_rule_matches_doc_example() {
        // Beispiel aus docs_guide_webhook_urls.md: ECorp/prod + text_to_speech/flask-app
        assert_eq!(modal_url("ECorp-prod", "text_to_speech-flask_app"), "https://ecorp-prod--text-to-speech-flask-app.modal.run");
        assert_eq!(modal_url("ws", "speechify"), "https://ws--speechify.modal.run");
        modal_url("a", &"x".repeat(80)); // kein Panic bei Überlänge
    }
}
