//! Optionales PostgreSQL Active-Active-Clustering Backend (`tokio-postgres`).
//!
//! SQLite bleibt immer der Zero-Dependency-Default. Ist `LR_PG_URL` gesetzt, synchronisiert
//! dieses Backend Knoten-Heartbeats, Cache-/Loop-Breaker-Invalidierungen und atomare
//! Multi-Node-Rate-Limits über PostgreSQL.

use tokio_postgres::{Client, NoTls};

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
/// Verweigert `NoTls` auf nicht-lokalen Hosts oder nicht-URL libpq-Strings ohne explizites `LR_PG_ALLOW_PLAINTEXT=1`.
pub async fn connect(url: &str) -> Result<Client, String> {
    let is_local = match url::Url::parse(url) {
        Ok(u) => matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "::1")),
        Err(_) => false,
    };
    if !is_local && std::env::var("LR_PG_ALLOW_PLAINTEXT").as_deref() != Ok("1") {
        return Err("PostgreSQL NoTls auf nicht-lokalem oder nicht-URL Host blockiert (setze LR_PG_ALLOW_PLAINTEXT=1 für TLS-Tunnel/WireGuard)".into());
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
    loop {
        iv.tick().await;
        if let Ok(events) = fetch_events_since(&client, last_id).await {
            for (id, origin, ev_type, _payload) in events {
                last_id = last_id.max(id);
                if origin == own_node_id {
                    continue;
                }
                match ev_type.as_str() {
                    "settings_changed" | "cache_clear" | "provider_changed" => {
                        crate::db::bump(true);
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
