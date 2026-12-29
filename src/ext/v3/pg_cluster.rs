//! Optionales PostgreSQL Active-Active-Clustering Backend (`tokio-postgres`).
//!
//! SQLite bleibt immer der Zero-Dependency-Default. Ist `LR_PG_URL` gesetzt, synchronisiert
//! dieses Backend Knoten-Heartbeats, Cache-/Loop-Breaker-Invalidierungen und atomare
//! Multi-Node-Rate-Limits über PostgreSQL — inklusive nativem `rustls`-TLS für AWS RDS,
//! Azure Postgres und Google Cloud SQL (ohne neue Abhängigkeiten).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static EVENT_TX: std::sync::OnceLock<tokio::sync::mpsc::Sender<(String, String)>> = std::sync::OnceLock::new();

/// Signalisiert allen Cluster- & Hintergrund-Loops das geordnete Herunterfahren.
pub fn signal_shutdown() {
    SHUTDOWN.store(true, Ordering::Release);
}

/// Prüft, ob das System gerade herunterfährt.
pub fn is_shutting_down() -> bool {
    SHUTDOWN.load(Ordering::Acquire)
}

/// Sendet ein Invalidierungs-Event non-blocking an den PG-Cluster-Bus (No-Op ohne `LR_PG_URL`).
pub fn broadcast_event(event_type: &str, payload: &str) {
    if let Some(tx) = EVENT_TX.get() {
        let _ = tx.try_send((event_type.to_string(), payload.to_string()));
    }
}

/// Startet den internen Event-Publisher-Task für den übergebenen PG-Client.
pub fn start_publisher(client: Client, own_node_id: String) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(String, String)>(256);
    if EVENT_TX.set(tx).is_err() {
        return;
    }
    tokio::spawn(async move {
        while !is_shutting_down() {
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await {
                Ok(Some((ev, payload))) => {
                    let _ = publish_event(&client, &own_node_id, &ev, &payload, crate::db::now()).await;
                }
                Ok(None) => break,
                Err(_) => {}
            }
        }
    });
}

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Client, NoTls};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as RustlsStream;

/// Eigener `rustls`-TLS-Stream-Wrapper für `tokio-postgres` (0 zusätzliche Crates).
pub struct PgTlsStream<S>(RustlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PgTlsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PgTlsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> TlsStream for PgTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

pub struct PgTlsConnect {
    cfg: Arc<ClientConfig>,
    domain: String,
}

impl<S> TlsConnect<S> for PgTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let server = ServerName::try_from(self.domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
            let connector = TlsConnector::from(self.cfg);
            let tls = connector.connect(server, stream).await?;
            Ok(PgTlsStream(tls))
        })
    }
}

#[derive(Clone)]
pub struct PgMakeTlsConnect(Arc<ClientConfig>);

impl PgMakeTlsConnect {
    fn with_native_roots() -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err("Keine System-Root-Zertifikate für PostgreSQL-TLS gefunden".into());
        }
        let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls Protokoll-Setup fehlgeschlagen: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self(Arc::new(cfg)))
    }
}

impl<S> MakeTlsConnect<S> for PgMakeTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type TlsConnect = PgTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, hostname: &str) -> Result<Self::TlsConnect, Self::Error> {
        Ok(PgTlsConnect { cfg: self.0.clone(), domain: hostname.to_string() })
    }
}

pub const PG_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS lr_cluster_nodes(
  node_id TEXT PRIMARY KEY,
  last_seen DOUBLE PRECISION NOT NULL,
  version TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lr_cluster_events(
  id BIGSERIAL PRIMARY KEY,
  ts DOUBLE PRECISION NOT NULL,
  origin_node TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS lr_shared_rate_limits(
  bucket TEXT PRIMARY KEY,
  window_start DOUBLE PRECISION NOT NULL,
  hits BIGINT NOT NULL DEFAULT 0
);
"#;

/// Verbindet sich mit PostgreSQL (`LR_PG_URL`) und startet den Background-Connection-Task.
/// Nutzt echtes `rustls`-TLS bei `LR_PG_TLS=1`, `sslmode=require|verify-ca|verify-full` oder auf
/// nicht-lokalen Hosts (außer wenn `LR_PG_ALLOW_PLAINTEXT=1` explizit für VPN/Tunnel gesetzt ist).
pub async fn connect(url: &str) -> Result<Client, String> {
    let parsed = url::Url::parse(url).ok();
    let is_local = parsed.as_ref().is_some_and(|u| matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "::1")));
    let ssl_req = parsed.as_ref().is_some_and(|u| {
        u.query_pairs().any(|(k, v)| k == "sslmode" && matches!(v.as_ref(), "require" | "verify-ca" | "verify-full"))
    });
    let use_tls = ssl_req || std::env::var("LR_PG_TLS").as_deref() == Ok("1")
        || (!is_local && std::env::var("LR_PG_ALLOW_PLAINTEXT").as_deref() != Ok("1"));
    if use_tls {
        let tls = PgMakeTlsConnect::with_native_roots()?;
        let (client, conn) = tokio_postgres::connect(url, tls)
            .await
            .map_err(|e| format!("PostgreSQL-TLS-Verbindung fehlgeschlagen: {e}"))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::error!("PostgreSQL-TLS-Verbindung getrennt: {e}");
            }
        });
        return Ok(client);
    }
    let (client, conn) = tokio_postgres::connect(url, NoTls).await.map_err(|e| format!("PostgreSQL-Verbindung fehlgeschlagen: {e}"))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::error!("PostgreSQL-Verbindung getrennt: {e}");
        }
    });
    Ok(client)
}

/// Legt die Active-Active-Cluster-Tabellen idempotent an.
pub async fn ensure_schema(client: &Client) -> Result<(), String> {
    client.batch_execute(PG_SCHEMA).await.map_err(|e| format!("PostgreSQL-Schema fehlgeschlagen: {e}"))
}

/// Aktualisiert den Heartbeat dieses Knotens.
pub async fn heartbeat(client: &Client, node_id: &str, now: f64) -> Result<(), String> {
    client
        .execute(
            "INSERT INTO lr_cluster_nodes(node_id, last_seen, version) VALUES($1, $2, $3) \
             ON CONFLICT(node_id) DO UPDATE SET last_seen=EXCLUDED.last_seen, version=EXCLUDED.version",
            &[&node_id, &now, &crate::config::VERSION],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Veröffentlicht ein Cluster-Invalidierungs-Event für alle anderen Knoten.
pub async fn publish_event(client: &Client, origin_node: &str, event_type: &str, payload: &str, now: f64) -> Result<i64, String> {
    let row = client
        .query_one(
            "INSERT INTO lr_cluster_events(ts, origin_node, event_type, payload) VALUES($1, $2, $3, $4) RETURNING id",
            &[&now, &origin_node, &event_type, &payload],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.get::<_, i64>(0))
}

/// Holt alle neuen Events seit `last_id`.
pub async fn fetch_events_since(client: &Client, last_id: i64) -> Result<Vec<(i64, String, String, String)>, String> {
    let rows = client
        .query(
            "SELECT id, origin_node, event_type, payload FROM lr_cluster_events WHERE id > $1 ORDER BY id ASC LIMIT 200",
            &[&last_id],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(|r| (r.get(0), r.get(1), r.get(2), r.get(3))).collect())
}

/// Startet einen Hintergrund-Subscriber, der Cluster-Invalidierungs-Events anderer Knoten anwendet.
pub async fn run_subscriber_loop(client: Client, own_node_id: String) {
    let mut last_id = client
        .query_opt("SELECT COALESCE(MAX(id), 0) FROM lr_cluster_events", &[])
        .await
        .ok()
        .flatten()
        .map(|r| r.get::<_, i64>(0))
        .unwrap_or(0);
    let mut iv = tokio::time::interval(std::time::Duration::from_secs(5));
    while !is_shutting_down() {
        iv.tick().await;
        if let Ok(events) = fetch_events_since(&client, last_id).await {
            for (id, origin, ev_type, _payload) in events {
                last_id = last_id.max(id);
                if origin == own_node_id {
                    continue;
                }
                match ev_type.as_str() {
                    "settings_changed" | "cache_clear" | "provider_changed" => {
                        crate::db::bump_local(true);
                        crate::web::pagecache::clear();
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Atomares Cluster-weites Rate-Limit-Fenster (`Ok(true)` = erlaubt, `Ok(false)` = limitiert).
pub async fn atomic_rate_limit(client: &Client, bucket: &str, limit: i64, window_s: f64, now: f64) -> Result<bool, String> {
    let row = client
        .query_one(
            "INSERT INTO lr_shared_rate_limits(bucket, window_start, hits) VALUES($1, $2, 1) \
             ON CONFLICT(bucket) DO UPDATE SET \
               window_start = CASE WHEN $2 - lr_shared_rate_limits.window_start > $3 THEN $2 ELSE lr_shared_rate_limits.window_start END, \
               hits = CASE WHEN $2 - lr_shared_rate_limits.window_start > $3 THEN 1 ELSE lr_shared_rate_limits.hits + 1 END \
             RETURNING hits",
            &[&bucket, &now, &window_s],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.get::<_, i64>(0) <= limit)
}
