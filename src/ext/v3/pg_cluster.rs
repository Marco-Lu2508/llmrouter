//! Optionales PostgreSQL Active-Active-Clustering Backend (`tokio-postgres`).
//!
//! SQLite bleibt immer der Zero-Dependency-Default. Ist `LR_PG_URL` gesetzt, synchronisiert
//! dieses Backend Knoten-Heartbeats, Cache-Invalidierungen, Abmeldungen, gestörte Routen sowie die
//! Zähler von Rate-Limits und Loop-Breaker (alle 2 s) über PostgreSQL — inklusive nativem `rustls`-TLS für AWS RDS,
//! Azure Postgres und Google Cloud SQL (ohne neue Abhängigkeiten).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static EVENT_TX: OnceLock<tokio::sync::mpsc::Sender<(String, String)>> = OnceLock::new();
/// Rate-Limit-Treffer dieses Knotens seit dem letzten Abgleich (Bucket → Anzahl).
static HITS: LazyLock<Mutex<HashMap<String, u32>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

const POLL: Duration = Duration::from_secs(2);
const HEARTBEAT: Duration = Duration::from_secs(30);
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Events älter als das werden gelöscht; wer länger weg war, leert beim Wiederverbinden ohnehin alle Caches.
/// Sicherheits-Events leben länger: Abmeldungen so lange wie eine Session (`security::SESSION_TTL`),
/// Einmal-Tokens bis zu ihrem Ablauf (gedeckelt auf dem Maximum aller Token-Leben), Rest wie bisher 1 h.
const EVENT_TTL_S: f64 = 3600.0;
const TOKEN_TTL_S: f64 = 14.0 * 86_400.0;
/// So viele IDs wird zurückgeschaut: `BIGSERIAL` vergibt IDs vor dem Commit, eine kleinere kann später sichtbar werden.
const ID_OVERLAP: i64 = 50;
const MAX_BUCKETS: usize = 10_000;

/// Signalisiert allen Cluster- & Hintergrund-Loops das geordnete Herunterfahren.
pub fn signal_shutdown() {
    SHUTDOWN.store(true, Ordering::Release);
}

/// Prüft, ob das System gerade herunterfährt.
pub fn is_shutting_down() -> bool {
    SHUTDOWN.load(Ordering::Acquire)
}

/// Events, für die im Kanal kein Platz war (Schreibwelle oder getrennte Datenbank); der nächste Abgleich holt sie nach.
static OVERFLOW: LazyLock<Mutex<VecDeque<(String, String)>>> = LazyLock::new(|| Mutex::new(VecDeque::new()));
const MAX_OVERFLOW: usize = 100_000;

/// Darf dieses Event fehlen, wenn schon eines wartet? Nur Cache-Invalidierungen: Sie gelten für alles davor mit.
fn is_repeatable(event_type: &str) -> bool {
    matches!(event_type, "settings_changed" | "cache_clear" | "provider_changed")
}

/// Anmeldung, Abmeldung und Einmal-Kennungen: sofort senden statt beim nächsten Abgleich. Sonst wäre ein Einmal-Code ein paar
/// Sekunden lang auf einem anderen Knoten noch gültig oder die Anmeldung dort noch unbekannt.
fn is_urgent(event_type: &str) -> bool {
    matches!(event_type, "session_revoked" | "token_used" | "mcp_session" | "idp_pending")
}

/// Läuft der Cluster-Dienst? Dann kann ein Eintrag eines anderen Knotens noch unterwegs sein.
pub fn is_active() -> bool {
    EVENT_TX.get().is_some()
}

/// Sendet ein Event non-blocking an den PG-Cluster-Bus (No-Op ohne `LR_PG_URL`).
pub fn broadcast_event(event_type: &str, payload: &str) {
    if let Some(tx) = EVENT_TX.get()
        && tx.try_send((event_type.to_string(), payload.to_string())).is_err()
        && !is_repeatable(event_type)
    {
        let mut q = OVERFLOW.lock();
        if q.len() < MAX_OVERFLOW {
            q.push_back((event_type.to_string(), payload.to_string()));
        } else {
            tracing::error!("PG-Cluster: Warteschlange voll, Event {event_type} erreicht die anderen Knoten nicht");
        }
    }
}

/// Meldet einen lokalen Rate-Limit-Treffer an die anderen Knoten (No-Op ohne `LR_PG_URL`).
/// Der Abgleich läuft alle 2 s: Limits gelten clusterweit, dürfen in diesem Fenster aber kurz überschritten werden.
pub fn note_hit(bucket: impl FnOnce() -> String) {
    note_hits(1, MAX_BUCKETS, bucket);
}

/// Beobachtung des Loop-Breakers an die anderen Knoten (`loop:<key>:<fingerprint>` oder `spend:<key>` in Mikro-Dollar).
/// Belegt höchstens die halbe Liste, damit für die Rate-Limits immer Platz bleibt.
pub fn note_loop(n: u32, bucket: impl FnOnce() -> String) {
    note_hits(n, MAX_BUCKETS / 2, bucket);
}

fn note_hits(n: u32, cap: usize, bucket: impl FnOnce() -> String) {
    if EVENT_TX.get().is_none() {
        return;
    }
    let mut g = HITS.lock();
    let b = bucket();
    if g.len() < cap || g.contains_key(&b) {
        let e = g.entry(b).or_insert(0);
        *e = e.saturating_add(n);
    }
}

/// Startet den Cluster-Dienst: genau eine überwachte Verbindung für Heartbeat, Senden und Empfangen.
pub fn start(url: String, node_id: String) {
    let (tx, rx) = tokio::sync::mpsc::channel(256);
    if EVENT_TX.set(tx).is_ok() {
        tokio::spawn(run(url, node_id, rx));
    }
}

/// Zustand, der einen Verbindungsabbruch überlebt.
#[derive(Default)]
struct Session {
    /// Höchste verarbeitete Event-ID (`None` = noch nie verbunden).
    last_id: Option<i64>,
    /// Kürzlich verarbeitete IDs innerhalb von `ID_OVERLAP`.
    seen: BTreeSet<i64>,
    /// Noch nicht bestätigte eigene Events.
    pending: VecDeque<(String, String)>,
}

async fn run(url: String, node_id: String, mut rx: tokio::sync::mpsc::Receiver<(String, String)>) {
    let mut st = Session::default();
    let mut backoff = Duration::from_secs(1);
    while !is_shutting_down() {
        let started = std::time::Instant::now();
        let Err(e) = serve(&url, &node_id, &mut rx, &mut st).await else { return };
        // Lief die Verbindung stabil, beginnt das Warten wieder von vorn.
        if started.elapsed() > BACKOFF_MAX {
            backoff = Duration::from_secs(1);
        }
        tracing::warn!("PG-Cluster getrennt, neuer Versuch in {} s: {e}", backoff.as_secs());
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Jede Abfrage mit Zeitlimit – eine halb tote TCP-Verbindung darf die Schleife nicht einfrieren.
async fn timed<T>(f: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    tokio::time::timeout(QUERY_TIMEOUT, f).await.map_err(|_| "Zeitüberschreitung".to_string())?
}

/// Eine Verbindungslebensdauer. `Ok` = Herunterfahren, `Err` = Verbindung verloren.
async fn serve(url: &str, node_id: &str, rx: &mut tokio::sync::mpsc::Receiver<(String, String)>, st: &mut Session) -> Result<(), String> {
    let client = timed(connect(url)).await?;
    timed(ensure_schema(&client)).await?;
    match st.last_id {
        None => {
            st.last_id = Some(timed(max_event_id(&client)).await?);
            // Abmeldungen und verbrauchte Kennungen aus der Zeit, in der dieser Knoten aus war
            for ev in timed(fetch_security_events(&client)).await? {
                if ev.origin != node_id {
                    apply_security(&ev);
                }
            }
        }
        // Während der Trennung können Events verpasst oder schon gelöscht worden sein.
        Some(last) => {
            // Datenbank neu aufgesetzt: IDs beginnen wieder von vorn.
            let max = timed(max_event_id(&client)).await?;
            if max < last - ID_OVERLAP {
                st.last_id = Some(max);
                st.seen.clear();
            }
            apply_invalidation();
            crate::ui::session::reload_revoked(); // im Betrieb kommt jede Abmeldung als eigenes Event
            // Auch nach einer Trennung die Sicherheits-Events nachladen: Abmeldungen und Einmal-Tokens,
            // die in der Zwischenzeit entstanden sind, dürfen nicht verloren gehen.
            for ev in timed(fetch_security_events(&client)).await? {
                if ev.origin != node_id {
                    apply_security(&ev);
                }
            }
        }
    }
    tracing::info!("PG-Cluster verbunden (Knoten {node_id})");
    let mut beat = tokio::time::interval(HEARTBEAT);
    let mut poll = tokio::time::interval(POLL);
    loop {
        tokio::select! {
            _ = beat.tick() => {
                let now = crate::db::now();
                timed(heartbeat(&client, node_id, now)).await?;
                timed(prune(&client, now)).await?;
            }
            _ = poll.tick() => {
                queue_hits(&mut st.pending);
                st.pending.extend(std::mem::take(&mut *OVERFLOW.lock()));
                flush(&client, node_id, &mut st.pending).await?;
                receive(&client, node_id, st).await?;
                if is_shutting_down() {
                    return Ok(());
                }
            }
            ev = rx.recv() => {
                let Some(ev) = ev else { return Ok(()) };
                // Viele Schreibzugriffe hintereinander ergeben dasselbe Event – einmal senden reicht.
                push_unique(&mut st.pending, ev);
                while let Ok(ev) = rx.try_recv() {
                    push_unique(&mut st.pending, ev);
                }
                if st.pending.iter().any(|e| is_urgent(&e.0)) {
                    flush(&client, node_id, &mut st.pending).await?;
                }
            }
        }
    }
}

fn push_unique(q: &mut VecDeque<(String, String)>, ev: (String, String)) {
    if !is_repeatable(&ev.0) || !q.contains(&ev) {
        q.push_back(ev);
    }
}

/// Aufgelaufene Rate-Limit-Treffer als ein Event einreihen.
fn queue_hits(q: &mut VecDeque<(String, String)>) {
    let hits = std::mem::take(&mut *HITS.lock());
    if !hits.is_empty() {
        q.push_back(("hits".into(), serde_json::json!(hits).to_string()));
    }
}

/// Sendet alle wartenden Events; erst nach der Bestätigung verlassen sie die Warteschlange.
async fn flush(client: &Client, node_id: &str, q: &mut VecDeque<(String, String)>) -> Result<(), String> {
    while let Some((ev, payload)) = q.front() {
        timed(publish_event(client, node_id, ev, payload, crate::db::now())).await?;
        q.pop_front();
    }
    Ok(())
}

async fn receive(client: &Client, node_id: &str, st: &mut Session) -> Result<(), String> {
    let last = st.last_id.unwrap_or(0);
    let events = timed(fetch_events_since(client, last - ID_OVERLAP)).await?;
    // Beim ersten Mal liegen im Rückblick alte Events, die vor unserem Start galten.
    let first = st.seen.is_empty();
    let mut invalidate = false;
    for ev in events {
        if !st.seen.insert(ev.id) || (first && ev.id <= last) {
            continue;
        }
        st.last_id = Some(st.last_id.unwrap_or(0).max(ev.id));
        if ev.origin == node_id {
            continue;
        }
        match ev.kind.as_str() {
            "settings_changed" | "cache_clear" | "provider_changed" => invalidate = true,
            "hits" => apply_hits(&ev.payload, ev.ts),
            // Adaptive Verteilung: seltener, zusammengefasster Schnappschuss eines Knotens.
            "adaptive_stats" => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.payload) {
                    crate::core::adaptive::apply_remote(&v, crate::db::now(), &crate::core::adaptive::params());
                }
            }
            "route_down" => {
                if let Ok(rid) = ev.payload.parse() {
                    super::channel_health::disable_until(rid, ev.ts + 60.0, crate::db::now());
                }
            }
            _ => apply_security(&ev),
        }
    }
    let keep_from = st.last_id.unwrap_or(0) - ID_OVERLAP;
    st.seen = st.seen.split_off(&keep_from);
    if invalidate {
        apply_invalidation();
    }
    Ok(())
}

/// Sicherheitsrelevante Events, die nie verloren gehen dürfen.
fn apply_security(ev: &Event) {
    match ev.kind.as_str() {
        "session_revoked" => crate::ui::session::revoke_remote(&ev.payload),
        "token_used" => super::once::consumed_remote(&ev.payload),
        "mcp_session" => crate::ext::gw_mcp::sessions::apply_remote(&ev.payload),
        "idp_pending" => crate::ext::security_ext::pending_sync::apply_remote(&ev.payload),
        _ => {}
    }
}

/// Alle lokalen Caches verwerfen, die an Einstellungen oder Katalog hängen (ohne erneuten Broadcast).
fn apply_invalidation() {
    crate::db::clear_settings_cache();
    crate::db::bump_local(true);
    crate::core::endpoints::invalidate();
    crate::ext::gw_guard::store::invalidate();
    crate::web::pagecache::clear();
}

fn apply_hits(payload: &str, ts: f64) {
    let Ok(hits) = serde_json::from_str::<HashMap<String, u32>>(payload) else { return };
    for (bucket, n) in hits {
        let (kind, rest) = bucket.split_once(':').unwrap_or((&bucket, ""));
        let (id, fp) = rest.split_once(':').unwrap_or((rest, ""));
        match (kind, id.parse::<i64>()) {
            ("rpm", Ok(key_id)) => crate::core::limits::rpm_remote(key_id, ts, n),
            ("loop", Ok(key_id)) => super::loop_breaker::seen_remote(key_id, fp, n, ts),
            ("spend", Ok(key_id)) => super::loop_breaker::spend_remote(key_id, f64::from(n) / 1e6, ts),
            _ => crate::ui::session::hit_remote(&bucket, ts, n),
        }
    }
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
"#;

/// Baut die Verbindungskonfiguration und entscheidet über TLS.
///
/// TLS gilt bei `LR_PG_TLS=1`, `sslmode=require|verify-ca|verify-full` und auf jedem nicht-lokalen Host (außer mit
/// `LR_PG_ALLOW_PLAINTEXT=1` für VPN/Tunnel). `tokio-postgres` kennt `verify-*` nicht und würde die URL ablehnen;
/// Zertifikat und Hostname prüft unser rustls-Connector ohnehin immer, deshalb wird daraus `require`.
fn pg_config(url: &str, force_tls: bool, allow_plaintext: bool) -> Result<(tokio_postgres::Config, bool), String> {
    use tokio_postgres::config::{Host, SslMode};
    let url = url.trim().replace("sslmode=verify-full", "sslmode=require").replace("sslmode=verify-ca", "sslmode=require");
    // Fehlertext bewusst ohne URL (enthält das Passwort).
    let mut cfg: tokio_postgres::Config = url.parse().map_err(|e| format!("LR_PG_URL ungültig: {e}"))?;
    let is_local = cfg.get_hosts().iter().all(|h| match h {
        Host::Tcp(n) => matches!(n.trim_matches(['[', ']']), "localhost" | "127.0.0.1" | "::1"),
        #[cfg(unix)]
        Host::Unix(_) => true,
    });
    let use_tls = cfg.get_ssl_mode() == SslMode::Require || force_tls || (!is_local && !allow_plaintext);
    // Ohne `Require` fiele der Treiber still auf Klartext zurück, wenn der Server TLS verneint.
    cfg.ssl_mode(if use_tls { SslMode::Require } else { SslMode::Disable });
    cfg.connect_timeout(Duration::from_secs(10));
    Ok((cfg, use_tls))
}

/// Verbindet sich mit PostgreSQL (`LR_PG_URL`) und startet den Background-Connection-Task.
pub async fn connect(url: &str) -> Result<Client, String> {
    let env_on = |k: &str| std::env::var(k).as_deref() == Ok("1");
    let (cfg, use_tls) = pg_config(url, env_on("LR_PG_TLS"), env_on("LR_PG_ALLOW_PLAINTEXT"))?;
    fn drive<F>(conn: F)
    where
        F: Future<Output = Result<(), tokio_postgres::Error>> + Send + 'static,
    {
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::warn!("PostgreSQL-Verbindung getrennt: {e}");
            }
        });
    }
    if use_tls {
        let (client, conn) =
            cfg.connect(PgMakeTlsConnect::with_native_roots()?).await.map_err(|e| format!("PostgreSQL-TLS-Verbindung fehlgeschlagen: {e}"))?;
        drive(conn);
        return Ok(client);
    }
    let (client, conn) = cfg.connect(NoTls).await.map_err(|e| format!("PostgreSQL-Verbindung fehlgeschlagen: {e}"))?;
    drive(conn);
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

/// Ein Event vom Cluster-Bus.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub id: i64,
    pub ts: f64,
    pub origin: String,
    pub kind: String,
    pub payload: String,
}

/// Holt alle neuen Events seit `last_id`.
pub async fn fetch_events_since(client: &Client, last_id: i64) -> Result<Vec<Event>, String> {
    let rows = client
        .query("SELECT id, ts, origin_node, event_type, payload FROM lr_cluster_events WHERE id > $1 ORDER BY id ASC LIMIT 500", &[&last_id])
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(|r| Event { id: r.get(0), ts: r.get(1), origin: r.get(2), kind: r.get(3), payload: r.get(4) }).collect())
}

async fn fetch_security_events(client: &Client) -> Result<Vec<Event>, String> {
    fetch_security_events_since(client, 0).await
}

/// Nur Sicherheits-Events, seitenweise. Ohne Obergrenze: Die neuesten Abmeldungen stehen am Ende. Mehrfach anwenden schadet nicht.
async fn fetch_security_events_since(client: &Client, after_id: i64) -> Result<Vec<Event>, String> {
    let mut out: Vec<Event> = Vec::new();
    let mut cur = after_id;
    loop {
        let rows = client
            .query(
                "SELECT id, ts, origin_node, event_type, payload FROM lr_cluster_events \
                 WHERE event_type IN ('session_revoked', 'token_used', 'mcp_session', 'idp_pending') AND id > $1 ORDER BY id ASC LIMIT 500",
                &[&cur],
            )
            .await
            .map_err(|e| e.to_string())?;
        if rows.is_empty() {
            break;
        }
        cur = rows.last().map(|r| r.get::<_, i64>(0)).unwrap_or(cur);
        out.extend(rows.into_iter().map(|r| Event { id: r.get(0), ts: r.get(1), origin: r.get(2), kind: r.get(3), payload: r.get(4) }));
    }
    Ok(out)
}

async fn max_event_id(client: &Client) -> Result<i64, String> {
    let row = client.query_one("SELECT COALESCE(MAX(id), 0) FROM lr_cluster_events", &[]).await.map_err(|e| e.to_string())?;
    Ok(row.get(0))
}

/// Alte Events und lange stille Knoten entfernen (sonst wächst die Tabelle unbegrenzt).
/// `session_revoked` bleibt für die volle Session-Laufzeit (14 Tage), `token_used` bis zum Token-Ablauf
/// (Payload-`exp`, gedeckelt auf `TOKEN_TTL_S`), alles andere 1 h.
async fn prune(client: &Client, now: f64) -> Result<(), String> {
    let sess = now - crate::security::SESSION_TTL as f64;
    client
        .execute("DELETE FROM lr_cluster_events WHERE ts < $1 AND event_type NOT IN ('session_revoked', 'token_used')", &[&(now - EVENT_TTL_S)])
        .await
        .map_err(|e| e.to_string())?;
    client
        .execute("DELETE FROM lr_cluster_events WHERE event_type='session_revoked' AND ts < $1", &[&sess])
        .await
        .map_err(|e| e.to_string())?;
    // `exp` per Muster statt JSON-Cast: Ein kaputter Eintrag ließe sonst das ganze Aufräumen scheitern.
    client
        .execute(
            "DELETE FROM lr_cluster_events WHERE event_type='token_used' \
             AND LEAST(COALESCE(substring(payload from '\"exp\":([0-9]+[.]?[0-9]*)')::double precision, ts + $1), ts + $1) <= $2",
            &[&TOKEN_TTL_S, &now],
        )
        .await
        .map_err(|e| e.to_string())?;
    client.execute("DELETE FROM lr_cluster_nodes WHERE last_seen < $1", &[&(now - 86_400.0)]).await.map_err(|e| e.to_string())?;
    Ok(())
}

/// Dieselbe Regel wie im `DELETE` von `prune`, hier ohne Postgres prüfbar.
pub fn token_event_expired(payload: &str, ts: f64, now: f64) -> bool {
    let exp = serde_json::from_str::<serde_json::Value>(payload).ok().and_then(|v| v["exp"].as_f64()).filter(|e| e.is_finite()).unwrap_or(ts + TOKEN_TTL_S);
    exp.min(ts + TOKEN_TTL_S) <= now
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_postgres::config::SslMode;

    #[test]
    fn tls_decision() {
        let tls = |url: &str, force: bool, plain: bool| {
            let (cfg, on) = pg_config(url, force, plain).expect(url);
            assert_eq!(cfg.get_ssl_mode() == SslMode::Require, on, "TLS an ⇒ nie Klartext-Rückfall: {url}");
            on
        };
        assert!(!tls("postgres://u:p@localhost/db", false, false));
        assert!(!tls("postgres://u:p@[::1]/db", false, false));
        assert!(tls("postgres://u:p@localhost/db", true, false));
        assert!(tls("postgres://u:p@db.example.org/db", false, false));
        assert!(!tls("postgres://u:p@10.0.0.5/db", false, true));
        assert!(tls("postgres://u:p@10.0.0.5/db?sslmode=verify-full", false, true));
        assert!(tls("postgres://u:p@localhost/db?sslmode=verify-ca", false, false));
        assert!(tls("host=db.example.org user=u dbname=d", false, false));
    }

    #[test]
    fn loop_breaker_counts_hits_of_other_nodes() {
        use super::super::loop_breaker::{Policy, check_before};
        let pol = Policy { enabled: true, max_identical_calls: 3, loop_window_s: 60.0, max_cost_per_min: 1.0, max_consecutive_errors: 5 };
        let now = 1_000.0;
        assert!(check_before(990_001, "fp", 0.0, &pol, now).is_ok());
        apply_hits(r#"{"loop:990001:fp":2}"#, now);
        assert_eq!(check_before(990_001, "fp", 0.0, &pol, now), Err("agent_loop_detected"));
        assert!(check_before(990_001, "anderer", 0.0, &pol, now).is_ok());
        apply_hits(r#"{"spend:990002:x":5,"spend:990002":1500000}"#, now);
        assert_eq!(check_before(990_002, "fp", 0.0, &pol, now), Err("spend_velocity_exceeded"));
    }

    #[test]
    fn same_invalidation_is_queued_once() {
        let mut q = VecDeque::new();
        for _ in 0..5 {
            push_unique(&mut q, ("settings_changed".into(), "{}".into()));
        }
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn full_channel_keeps_security_events() {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        assert!(EVENT_TX.set(tx).is_ok(), "nur dieser Test startet den Kanal");
        for i in 0..5 {
            broadcast_event("session_revoked", &i.to_string());
            broadcast_event("settings_changed", "{}");
        }
        let kept: Vec<_> = OVERFLOW.lock().iter().filter(|e| e.0 == "session_revoked").map(|e| e.1.clone()).collect();
        assert_eq!(kept, ["1", "2", "3", "4"]);
        assert!(!OVERFLOW.lock().iter().any(|e| e.0 == "settings_changed"));
    }
}
