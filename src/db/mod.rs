//! Port von app/db.py: SQLite-Schicht. r2d2-Pool, WAL, Foreign Keys, bis 30 s Warten auf den Schreib-Lock.
//!
//! Die Helfer `q`/`q1`/`ex`/`ex_count` sind synchron und kurz (prepare_cached) und werfen nie: ein SQL-Fehler wird
//! geloggt und liefert leer/None/0. Wo Python eine Exception fängt (z. B. IntegrityError bei UNIQUE), `try_q`/
//! `try_q1`/`try_ex`/`try_ex_count` nehmen, die `rusqlite::Error` zurückgeben.
pub mod ids;
mod init;
mod row;
pub mod schema;

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{Connection, ToSql, TransactionBehavior};
use serde_json::Value;

pub use init::{add_missing_columns as init_add_missing_columns, init_db, init_db_conn};
pub use row::{Row, RowExt, value_of};
pub use schema::DEFAULT_SETTINGS;

pub type Pool = r2d2::Pool<SqliteConnectionManager>;
pub type Pooled = r2d2::PooledConnection<SqliteConnectionManager>;
pub type Params<'a> = &'a [&'a dyn ToSql];

fn pool_size() -> u32 {
    std::env::var("LR_DB_POOL_SIZE")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map(|n| n.clamp(2, 64))
        .unwrap_or(12)
}

/// Führt einen kurzen Schreib-Closure auf dem Tokio-Blocking-Pool aus, ohne Async-Worker zu blockieren.
pub async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| format!("DB blocking task failed: {e}"))
}

static WRITE_TX: std::sync::OnceLock<tokio::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>> = std::sync::OnceLock::new();
static WRITE_PENDING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn ensure_writer() -> Option<&'static tokio::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>> {
    if let Some(tx) = WRITE_TX.get() {
        return Some(tx);
    }
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>(512);
    if WRITE_TX.set(tx).is_err() {
        return WRITE_TX.get();
    }
    handle.spawn(async move {
        while let Some(job) = rx.recv().await {
            let _ = tokio::task::spawn_blocking(job).await;
            WRITE_PENDING.fetch_sub(1, std::sync::atomic::Ordering::Release);
        }
    });
    WRITE_TX.get()
}

/// Reiht einen nicht-kritischen Schreibjob (z. B. Telemetrie/Logs) non-blocking in den dedizierten DB-Writer ein.
pub fn enqueue_write<F: FnOnce() + Send + 'static>(f: F) {
    if let Some(tx) = ensure_writer() {
        WRITE_PENDING.fetch_add(1, std::sync::atomic::Ordering::Release);
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(job) | tokio::sync::mpsc::error::TrySendError::Closed(job)) = tx.try_send(Box::new(f)) {
            WRITE_PENDING.fetch_sub(1, std::sync::atomic::Ordering::Release);
            job();
        }
    } else {
        f();
    }
}

/// Wartet beim Shutdown kurz, bis eingereihte Async-DB-Writes abgearbeitet sind (max. 3 s).
pub async fn flush_writes() {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while WRITE_PENDING.load(std::sync::atomic::Ordering::Acquire) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

// --- Schreib-Zähler (Cache-Invalidierung) --------------------------------------------------------------------------
// Jeder Schreibzugriff über die Helfer zählt hoch; In-Memory-Caches (Seiten, /v1/models) gelten nur, solange der Zähler
// unverändert ist. Rauschen (Key-Zeitstempel, Sticky, Antwort-Cache, Meter, MCP-Log) zählt nicht.
static GEN_ALL: AtomicU64 = AtomicU64::new(1);
static GEN_CATALOG: AtomicU64 = AtomicU64::new(1);

/// Zähler über alle relevanten Schreibzugriffe.
pub fn gen_all() -> u64 {
    GEN_ALL.load(Ordering::Acquire)
}

/// Zähler nur für Katalog-Tabellen (models, routes, providers, settings).
pub fn gen_catalog() -> u64 {
    GEN_CATALOG.load(Ordering::Acquire)
}

/// Manuell lokal als „etwas hat sich geändert“ markieren (ohne Cluster-Broadcast).
pub fn bump_local(catalog: bool) {
    GEN_ALL.fetch_add(1, Ordering::AcqRel);
    if catalog {
        GEN_CATALOG.fetch_add(1, Ordering::AcqRel);
    }
}

/// Manuell als „etwas hat sich geändert“ markieren (inkl. optionalem PG-Cluster-Broadcast).
pub fn bump(catalog: bool) {
    bump_local(catalog);
    if catalog {
        crate::ext::v3::pg_cluster::broadcast_event("settings_changed", "{}");
    }
}

/// Zieltabelle eines Schreib-Statements (klein geschrieben), None bei unbekannter Form.
fn write_table(l: &str) -> Option<&str> {
    let mut it = l.split_whitespace();
    let first = it.next()?;
    let t = match first {
        "insert" | "replace" => it.find(|w| *w == "into").and_then(|_| it.next())?,
        "update" => {
            let mut n = it.next()?;
            if n == "or" {
                it.next()?;
                n = it.next()?;
            }
            n
        }
        "delete" => it.find(|w| *w == "from").and_then(|_| it.next())?,
        _ => return None,
    };
    Some(t.split('(').next().unwrap_or(t).trim_matches('"'))
}

fn note_write(sql: &str) {
    let l: String = sql.trim_start().chars().take(160).collect::<String>().to_ascii_lowercase();
    match write_table(&l) {
        // reines Rauschen: kein Cache hängt davon ab
        Some("sticky" | "response_cache" | "provider_meter" | "mcp_log" | "mcp_sessions" | "once_tokens" | "session_revoked" | "saml_seen_assertions" | "saml_pending_requests" | "pending_idp_sync") => {}
        // Verbrauch/Abrechnung/Protokolle: ändern Nutzer- und Admin-Seiten, nicht den Katalog
        Some(
            "usage" | "audit" | "payments" | "batches" | "batch_items" | "batch_jobs" | "files" | "videos" | "cost_checks" | "provider_days"
            | "guardrail_events" | "thoughts" | "user_subscriptions" | "tag_budgets" | "project_spend" | "ephemeral_keys" | "audit_chain"
            | "usage_receipts" | "a2a_logs" | "mcp_tool_logs" | "shadow_results" | "live_sessions" | "user_sessions" | "payment_events",
        ) => bump(false),
        // nur „zuletzt benutzt“ (bei jedem API-Request): zählt nicht – Seiten zeigen es höchstens eine TTL zu spät
        Some("api_keys") if l.contains("set last_used_at=") && !l.contains("active") => {}
        // Direkte SQL-Schreibzugriffe auf settings (Tests, Migrationen, Admin-Skripte) → Cache leeren!
        Some("settings") => {
            SETTINGS_CACHE.clear();
            bump(true);
        }
        _ => bump(true),
    }
}

/// Blockierendes Warten aus async-Code heraus: gibt den Tokio-Worker für andere Tasks frei, solange `f` wartet.
/// Außerhalb der Multi-Thread-Runtime (Tests, CLI) läuft `f` einfach direkt.
fn off_worker<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// Wie SQLites `busy_timeout` von 30 s (gleiche Staffelung), aber das Warten auf den Schreib-Lock hält keinen
/// Tokio-Worker fest – laufende Streams bleiben auch unter Schreiblast flüssig.
fn on_busy(attempt: i32) -> bool {
    const STEPS: [u64; 12] = [1, 2, 5, 10, 15, 20, 25, 25, 25, 50, 50, 100];
    const FIRST: u64 = 328; // Summe der Stufen; danach je 100 ms
    let n = usize::try_from(attempt).unwrap_or(0);
    let waited = if n < STEPS.len() { 0 } else { FIRST + (n - STEPS.len()) as u64 * 100 };
    if waited >= 30_000 {
        return false;
    }
    let ms = STEPS.get(n).copied().unwrap_or(100);
    off_worker(|| std::thread::sleep(std::time::Duration::from_millis(ms)));
    true
}

static POOL: LazyLock<RwLock<Option<Pool>>> = LazyLock::new(|| RwLock::new(None));
static PATH: LazyLock<RwLock<String>> = LazyLock::new(|| RwLock::new(String::new()));

/// Wie Python `connect()`: PRAGMAs pro Verbindung.
/// `synchronous=FULL` bleibt explizit gesetzt (Betreiber-Regel): Abrechnungszeilen (`usage`) dürfen auch
/// bei Stromausfall nie verloren gehen – usage wird ohnehin erst nach dem letzten Chunk geschrieben,
/// der fsync kostet also keine TTFT. Die übrigen Pragmas sind reine Lese-/Temp-Beschleuniger.
pub fn setup_conn(c: &mut Connection) -> rusqlite::Result<()> {
    c.busy_handler(Some(on_busy))?;
    c.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; \
         PRAGMA cache_size=-64000; PRAGMA mmap_size=268435456; PRAGMA temp_store=MEMORY; \
         PRAGMA journal_size_limit=67108864;",
    )?;
    c.set_prepared_statement_cache_capacity(256);
    Ok(())
}

/// Öffnet den globalen Pool für `path` (legt das Verzeichnis an). Ein erneuter Aufruf ersetzt den Pool.
pub fn init(path: &str) -> Result<(), String> {
    if let Some(d) = std::path::Path::new(path).parent()
        && !d.as_os_str().is_empty() {
            std::fs::create_dir_all(d).map_err(|e| format!("DB-Verzeichnis: {e}"))?;
        }
    let mgr = SqliteConnectionManager::file(path).with_init(setup_conn);
    let pool = r2d2::Pool::builder()
        .max_size(pool_size())
        .min_idle(Some(2))
        .connection_timeout(std::time::Duration::from_secs(30))
        .idle_timeout(Some(std::time::Duration::from_secs(60)))
        .max_lifetime(Some(std::time::Duration::from_secs(30 * 60)))
        .build(mgr)
        .map_err(|e| format!("DB-Pool: {e}"))?;
    *PATH.write() = path.to_string();
    *POOL.write() = Some(pool);
    SETTINGS_CACHE.clear(); // neuer Pool (andere DB/Test) darf keine alten Einstellungswerte zeigen
    Ok(())
}

pub fn db_path() -> String {
    PATH.read().clone()
}

pub fn pool() -> Option<Pool> {
    POOL.read().clone()
}

/// Verbindung aus dem Pool (Python: `with db() as c`).
pub fn conn() -> Result<Pooled, rusqlite::Error> {
    let p = pool().ok_or_else(|| rusqlite::Error::InvalidParameterName("db::init wurde nicht aufgerufen".into()))?;
    if let Some(c) = p.try_get() {
        return Ok(c);
    }
    // Alle Verbindungen belegt (oder der Pool wächst gerade): warten, ohne den Worker zu blockieren.
    off_worker(|| p.get()).map_err(|e| rusqlite::Error::InvalidParameterName(format!("DB-Pool: {e}")))
}

/// Eigene Abfragen auf einer Pool-Verbindung (Python: `with db() as c: …`).
pub fn with_conn<T>(f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    let c = conn()?;
    f(&c)
}

/// Transaktion (BEGIN IMMEDIATE … COMMIT; Fehler → ROLLBACK).
pub fn tx<T, F>(f: F) -> rusqlite::Result<T>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
{
    let mut c = conn()?;
    let t = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let r = f(&t);
    let r = r?;
    // Einmal nach dem Commit als „etwas hat sich geändert“ zählen (Inhalt der Transaktion ist dem Zähler
    // sonst unbekannt). Vorher wurde doppelt gezählt (vor UND nach dem Commit) – das blähte den Zähler
    // nur auf, ohne Zusatznutzen: Caches werden ohnehin erst nach dem Commit mit neuem Stand gesehen.
    t.commit()?;
    bump(true);
    Ok(r)
}

/// Blockierende DB-Arbeit aus async-Code auslagern (für längere Abfragen/Bulk).
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    // Task-Local des eigenen Endpoints mitnehmen (spawn_blocking läuft in einem anderen Thread)
    match tokio::task::spawn_blocking(crate::core::endpoints::bind(f)).await {
        Ok(v) => v,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

// --- Helfer auf einer gegebenen Verbindung (auch innerhalb `tx`) ---------------------------------------------------
pub fn q_on(c: &Connection, sql: &str, args: Params<'_>) -> rusqlite::Result<Vec<Row>> {
    let mut st = c.prepare_cached(sql)?;
    let names: Vec<String> = st.column_names().map(String::from).collect();
    let mut rows = st.query(rusqlite::params_from_iter(args.iter().copied()))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let mut m = Row::with_capacity(names.len());
        for (i, n) in names.iter().enumerate() {
            m.insert(n.clone(), value_of(r.get_ref(i)?));
        }
        out.push(m);
    }
    Ok(out)
}

pub fn q1_on(c: &Connection, sql: &str, args: Params<'_>) -> rusqlite::Result<Option<Row>> {
    let mut st = c.prepare_cached(sql)?;
    let names: Vec<String> = st.column_names().map(String::from).collect();
    let mut rows = st.query(rusqlite::params_from_iter(args.iter().copied()))?;
    match rows.next()? {
        Some(r) => {
            let mut m = Row::with_capacity(names.len());
            for (i, n) in names.iter().enumerate() {
                m.insert(n.clone(), value_of(r.get_ref(i)?));
            }
            Ok(Some(m))
        }
        None => Ok(None),
    }
}

pub fn ex_count_on(c: &Connection, sql: &str, args: Params<'_>) -> rusqlite::Result<usize> {
    let mut st = c.prepare_cached(sql)?;
    let r = st.execute(rusqlite::params_from_iter(args.iter().copied()));
    note_write(sql);
    r
}

/// lastrowid wie Python: nur nach INSERT/REPLACE (sonst 0, auch bei ignoriertem INSERT).
pub fn ex_on(c: &Connection, sql: &str, args: Params<'_>) -> rusqlite::Result<i64> {
    let n = ex_count_on(c, sql, args)?;
    let head = sql.trim_start().get(..7).unwrap_or("").to_ascii_lowercase();
    if n > 0 && (head.starts_with("insert") || head.starts_with("replace")) {
        Ok(c.last_insert_rowid())
    } else {
        Ok(0)
    }
}

// --- Öffentliche Helfer -------------------------------------------------------------------------------------------
pub fn try_q(sql: &str, args: Params<'_>) -> rusqlite::Result<Vec<Row>> {
    q_on(&*conn()?, sql, args)
}
pub fn try_q1(sql: &str, args: Params<'_>) -> rusqlite::Result<Option<Row>> {
    q1_on(&*conn()?, sql, args)
}
pub fn try_ex(sql: &str, args: Params<'_>) -> rusqlite::Result<i64> {
    ex_on(&*conn()?, sql, args)
}
pub fn try_ex_count(sql: &str, args: Params<'_>) -> rusqlite::Result<usize> {
    ex_count_on(&*conn()?, sql, args)
}

fn logged<T: Default>(sql: &str, r: rusqlite::Result<T>) -> T {
    r.unwrap_or_else(|e| {
        tracing::error!("SQL-Fehler: {e} – {}", sql.chars().take(160).collect::<String>());
        T::default()
    })
}

/// Schneller Lesepfad für große Scans: Zeilen direkt typisiert abbilden (ohne `Row`-Map je Zeile). Fehler → geloggt, leer.
pub fn scan<T>(sql: &str, args: Params<'_>, mut f: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>) -> Vec<T> {
    let mut run = || -> rusqlite::Result<Vec<T>> {
        let c = conn()?;
        let mut st = c.prepare_cached(sql)?;
        let mut rows = st.query(rusqlite::params_from_iter(args.iter().copied()))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(f(r)?);
        }
        Ok(out)
    };
    logged(sql, run())
}

/// Alle Zeilen (leer bei Fehler).
pub fn q(sql: &str, args: Params<'_>) -> Vec<Row> {
    logged(sql, try_q(sql, args))
}
/// Erste Zeile oder None.
pub fn q1(sql: &str, args: Params<'_>) -> Option<Row> {
    logged(sql, try_q1(sql, args))
}
/// Ausführen → lastrowid (0 bei Fehler / ohne INSERT).
pub fn ex(sql: &str, args: Params<'_>) -> i64 {
    logged(sql, try_ex(sql, args))
}
/// Ausführen → rowcount.
pub fn ex_count(sql: &str, args: Params<'_>) -> usize {
    logged(sql, try_ex_count(sql, args))
}

/// In-Memory-Cache der Einstellungen: `get_setting` läuft auf praktisch jedem Request (Billing-Modus,
/// Gebühren, Sortierung, Limits) – ein DB-Round-Trip je Aufruf war der reine Overhead. `set_setting`
/// invalidiert den Eintrag; direkte SQL-Schreibzugriffe auf `settings` (z. B. IdP-Migration in
/// `init_db`) umgehen den Cache und sind daher nur zum Start bzw. in Tests relevant – zur Sicherheit
/// wird der Cache bei jedem `db::init` komplett geleert.
static SETTINGS_CACHE: LazyLock<dashmap::DashMap<String, String>> = LazyLock::new(dashmap::DashMap::new);

/// Settings-Cache leeren (Pool-Neuinitialisierung, Tests).
pub fn clear_settings_cache() {
    SETTINGS_CACHE.clear();
}

pub fn get_setting(k: &str) -> String {
    if let Some(v) = SETTINGS_CACHE.get(k) {
        return v.clone();
    }
    let v = match q1("SELECT v FROM settings WHERE k=?", &[&k]) {
        Some(r) => r.str("v").to_string(),
        None => DEFAULT_SETTINGS.iter().find(|(dk, _)| *dk == k).map(|(_, v)| v.to_string()).unwrap_or_default(),
    };
    SETTINGS_CACHE.insert(k.to_string(), v.clone());
    v
}

pub fn set_setting(k: &str, v: &str) {
    ex("INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", &[&k, &v]);
    SETTINGS_CACHE.insert(k.to_string(), v.to_string());
}

/// Detail für `audit`: Text oder JSON (wird wie `json.dumps(…, ensure_ascii=False)` gespeichert).
pub trait AuditDetail {
    fn into_detail(self) -> String;
}
impl AuditDetail for &str {
    fn into_detail(self) -> String {
        self.to_string()
    }
}
impl AuditDetail for String {
    fn into_detail(self) -> String {
        self
    }
}
impl AuditDetail for &String {
    fn into_detail(self) -> String {
        self.clone()
    }
}
impl AuditDetail for Value {
    fn into_detail(self) -> String {
        crate::pyjson::dumps(&self)
    }
}
impl AuditDetail for &Value {
    fn into_detail(self) -> String {
        crate::pyjson::dumps(self)
    }
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn audit(action: &str, detail: impl AuditDetail, user_id: Option<i64>) {
    let d = detail.into_detail();
    crate::ext::v3::audit_chain::insert_chained_audit(now(), user_id, action, &d);
}
