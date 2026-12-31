//! Die fünf Anbieter-Treiber: Runpod (Pods + Serverless-vLLM), Vast.ai, Lambda, Modal, Cloud Run.
//! Genau nach der mitgelieferten Original-Doku gebaut; Feldnamen und Wege stehen in den Kommentaren je Treiber.

pub mod runpod;
pub mod vast;
pub mod lambda;
pub mod modal;
pub mod cloudrun;

use std::sync::Arc;

use crate::db::RowExt;

use super::driver::Driver;
use super::http;

/// Zugangsdaten eines Anbieters: API-Key (_Model_) und optional Zusatzwerte (Projekt, Workspace, Image).
#[derive(Debug, Clone, Default)]
pub struct Creds {
    /// API-Key des Anbieters (entschlüsselt, nur in diesem Prozess).
    pub api_key: String,
    /// Basis-URL (Admin-Einstellung oder Standard).
    pub base: String,
    /// Zusätzliche Werte je Anbieter (Cloud Run: `project`, `region`; Lambda: `workspace_id`, `ssh_key_name`;
    /// Modal: `workspace`, `app`, `function`, `label`; Runpod Serverless: `endpoint_id`).
    pub extra: std::collections::HashMap<String, String>,
}

/// Treiber zu einem Anbieter bauen. `NoopDriver` meldet ehrlich „nicht verfügbar“, statt etwas vorzutäuschen.
pub fn build(name: &str, creds: Creds, client: reqwest::Client) -> Arc<dyn Driver> {
    match name {
        "runpod" => {
            if creds.extra.contains_key("endpoint_id") {
                Arc::new(runpod::ServerlessDriver::new(creds, client))
            } else {
                Arc::new(runpod::PodDriver::new(creds, client))
            }
        }
        "vast" => Arc::new(vast::VastDriver::new(creds, client)),
        "lambda" => Arc::new(lambda::LambdaDriver::new(creds, client)),
        "modal" => Arc::new(modal::ModalDriver::new(creds, client)),
        "cloudrun" => Arc::new(cloudrun::CloudRunDriver::new(creds, client)),
        _ => Arc::new(NoopDriver { name: name.to_string() }),
    }
}

/// Treiber für eine gespeicherte Vorlage bauen (Schlüssel kommt aus den Einstellungen, nie aus dem Request).
pub fn for_template(t: &crate::db::Row, client: reqwest::Client) -> Arc<dyn Driver> {
    let provider = t.str("provider").to_string();
    let mut creds = Creds { api_key: api_key_of(&provider), base: http::base(&provider), extra: Default::default() };
    let extra_raw = t.str("extra").to_string();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&extra_raw)
        && let Some(o) = v.as_object()
    {
        for (k, val) in o {
            if let Some(s) = val.as_str() {
                creds.extra.insert(k.clone(), s.to_string());
            } else {
                creds.extra.insert(k.clone(), val.to_string());
            }
        }
    }
    // Anbieter-spezifische Einstellungen (Admin) ergänzen, Vorlage gewinnt.
    for key in ["project", "region", "workspace_id", "ssh_key_name", "workspace", "app", "function", "label", "endpoint_id"] {
        if !creds.extra.contains_key(key) {
            let v = crate::db::get_setting(&format!("compute_{provider}_{key}"));
            if !v.trim().is_empty() {
                creds.extra.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    build(&provider, creds, client)
}

/// Verschlüsselten Anbieter-Schlüssel aus den Einstellungen lesen und entschlüsseln (nie loggen, nie zurückgeben).
pub fn api_key_of(provider: &str) -> String {
    let key = format!("compute_{provider}_api_key_enc");
    let stored = crate::db::get_setting(&key);
    if stored.trim().is_empty() {
        return String::new();
    }
    crate::security::decrypt(Some(&stored))
}

/// Treiber, der jeden Aufruf ehrlich ablehnt (unbekannter Anbieter oder fehlender Schlüssel).
pub struct NoopDriver {
    pub name: String,
}

impl super::driver::Driver for NoopDriver {
    fn name(&self) -> &'static str {
        // statischer Name ist hier nur Anzeige; der echte steht in der Fehlermeldung.
        if self.name == "runpod" { "runpod" } else if self.name == "vast" { "vast" } else if self.name == "lambda" { "lambda" } else if self.name == "modal" { "modal" } else if self.name == "cloudrun" { "cloudrun" } else { "unknown" }
    }
    fn offers<'a>(&'a self, _gpu: &'a str, _region: &'a str, _max_price_per_hour: f64) -> super::driver::Fut<'a, Vec<super::driver::Offer>> {
        let n = self.name.clone();
        Box::pin(async move { Err(super::driver::DriverError::new("unsupported", format!("Unbekannter Anbieter {n}"))) })
    }
    fn start<'a>(&'a self, _spec: &'a super::driver::StartSpec) -> super::driver::Fut<'a, super::driver::Started> {
        let n = self.name.clone();
        Box::pin(async move { Err(super::driver::DriverError::new("unsupported", format!("Unbekannter Anbieter {n}"))) })
    }
    fn status<'a>(&'a self, _id: &'a str) -> super::driver::Fut<'a, super::driver::InstanceInfo> {
        let n = self.name.clone();
        Box::pin(async move { Err(super::driver::DriverError::new("unsupported", format!("Unbekannter Anbieter {n}"))) })
    }
    fn stop<'a>(&'a self, _id: &'a str) -> super::driver::Fut<'a, ()> {
        let n = self.name.clone();
        Box::pin(async move { Err(super::driver::DriverError::new("unsupported", format!("Unbekannter Anbieter {n}"))) })
    }
    fn list<'a>(&'a self) -> super::driver::Fut<'a, Vec<super::driver::InstanceInfo>> {
        let n = self.name.clone();
        Box::pin(async move { Err(super::driver::DriverError::new("unsupported", format!("Unbekannter Anbieter {n}"))) })
    }
}
