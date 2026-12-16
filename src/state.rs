//! AppState: geteilter Zustand (HTTP-Client wie proxy.client, Startzeit, Caches).
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde_json::Value;

use crate::config::Config;

pub struct Inner {
    pub config: Config,
    pub client: reqwest::Client,
    pub started: Instant,
    pub started_ts: f64,
    /// Allgemeiner In-Memory-Cache (Katalog, Modell-Liste, Statistiken …); Schlüssel frei wählbar, Invalidierung über `bump`.
    pub cache: DashMap<String, Value>,
    /// Versionszähler für Cache-Invalidierung (siehe `rev`/`bump`).
    pub revs: DashMap<String, u64>,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

/// HTTP-Client wie proxy.client: connect 15 s, read 900 s, kein Redirect-Folgen, HTTP/2 über ALPN. Egress-Relays:
/// Ziele auf Port 443 werden auf die Relay-Adresse aufgelöst (SNI/Zertifikat bleiben die echte Domain).
pub fn build_client(cfg: &Config) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(900))
        .pool_idle_timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::none());
    for (host, (ip, port)) in &cfg.egress_relays {
        if let Ok(ip) = ip.parse::<std::net::IpAddr>() {
            b = b.resolve(host, std::net::SocketAddr::new(ip, *port));
        } else {
            tracing::warn!("LR_EGRESS_RELAYS: ungültige IP für {host}: {ip}");
        }
    }
    b.build().unwrap_or_else(|e| {
        tracing::error!("HTTP-Client: {e}");
        // Kein Redirect-folgender Fallback-Client (der reqwest-Default würde fremden Zielen folgen).
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(900))
            .pool_idle_timeout(Duration::from_secs(90))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("HTTP-Client ohne Redirects bauen")
    })
}

impl AppState {
    pub fn new(config: Config) -> AppState {
        let client = build_client(&config);
        AppState(Arc::new(Inner {
            config,
            client,
            started: Instant::now(),
            started_ts: crate::db::now(),
            cache: DashMap::new(),
            revs: DashMap::new(),
        }))
    }

    /// Aktueller Versionszähler eines Cache-Bereichs.
    pub fn rev(&self, name: &str) -> u64 {
        self.revs.get(name).map(|v| *v).unwrap_or(0)
    }

    /// Cache-Bereich ungültig machen (nach Schreibzugriffen).
    pub fn bump(&self, name: &str) {
        *self.revs.entry(name.to_string()).or_insert(0) += 1;
    }
}
