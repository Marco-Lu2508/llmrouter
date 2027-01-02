//! init_db(): Schema anlegen + additive Migrationen + Einmal-Datenkorrekturen – 1:1 aus app/db.py.
use rusqlite::Connection;

use super::schema::*;

/// Zusätzliche Indizes (Namen mit `lr_`), reine Beschleuniger für Aktivität/Admin/Rankings. Kein Schema-Eingriff in Daten.
/// - `lr_usage_user_id`: `WHERE user_id=? ORDER BY id DESC LIMIT` ohne Sortierung (Aktivität, 40 → 1 ms)
/// - `lr_usage_user_model`: `SELECT DISTINCT model … WHERE user_id=?` als Covering-Scan
/// - `lr_usage_user_month_cost`: `open_months` (`user_id, month<?, cost>0 GROUP BY month`) als Covering-Scan
/// - `lr_usage_ts_cov`: Zeitfenster-Auswertungen (Rankings, Tagesreihen, Provider-Gesundheit) ohne Zeilenzugriff
/// - `lr_usage_user_ts_cov`: alle Aggregate der Aktivitätsseite (je Nutzer + Zeitfenster) als Covering-Scan
/// - `lr_usage_month_cov`: Monatssummen der Admin-Übersicht ohne Zeilenzugriff
/// - `lr_cost_checks_pending`: offene Kosten-Nachprüfungen (`WHERE done=0 … ORDER BY created_at`)
/// - `lr_models_slug_nocase`: Slug-Lookups ohne Rücksicht auf Großschreibung
pub const LR_INDEXES: &str = "\
CREATE INDEX IF NOT EXISTS lr_usage_user_id ON usage(user_id, id);
CREATE INDEX IF NOT EXISTS lr_usage_user_model ON usage(user_id, model);
CREATE INDEX IF NOT EXISTS lr_usage_user_month_cost ON usage(user_id, month, cost);
CREATE INDEX IF NOT EXISTS lr_usage_ts_cov ON usage(ts, status, model, provider, app_name, prompt_tokens, completion_tokens, cost, tps, ttft_ms, tool_calls);
CREATE INDEX IF NOT EXISTS lr_usage_user_ts_cov ON usage(user_id, ts, status, completion_tokens, prompt_tokens, cost, cached_tokens, cache_write_tokens, cost_input, cost_cache_read, cost_cache_write, cost_output, model, tps, route_why, est_route, est_best, route_note, route_id);
CREATE INDEX IF NOT EXISTS lr_usage_month_cov ON usage(month, status, model, user_id, cost, prompt_tokens, completion_tokens);
CREATE INDEX IF NOT EXISTS lr_cost_checks_pending ON cost_checks(done, created_at);
CREATE INDEX IF NOT EXISTS lr_models_slug_nocase ON models(slug COLLATE NOCASE);
";

/// Fehlende Spalten additiv ergänzen (nie bestehende Daten ändern).
pub fn add_missing_columns(c: &Connection, migrations: &[(&str, &str, &str)]) -> rusqlite::Result<()> {
    for (table, col, decl) in migrations {
        let mut st = c.prepare(&format!("PRAGMA table_info({table})"))?;
        let mut have = false;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            if r.get::<_, String>("name")? == *col {
                have = true;
                break;
            }
        }
        drop(rows);
        drop(st);
        if !have {
            c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {decl}"))?;
        }
    }
    Ok(())
}

pub fn init_db_conn(c: &Connection) -> rusqlite::Result<()> {
    c.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
    c.execute_batch(SCHEMA)?;
    add_missing_columns(c, MIGRATIONS)?;
    c.execute_batch(EXTRA_SCHEMA)?;
    c.execute_batch("CREATE INDEX IF NOT EXISTS idx_usage_conv ON usage(conv_key, ts)")?;
    c.execute_batch(LR_INDEXES)?; // nur Geschwindigkeit: additive lr_-Indizes (Python kennt sie nicht, ignoriert sie)
    add_missing_columns(c, EXTRA_MIGRATIONS)?;
    add_missing_columns(c, super::schema::GEO_MIGRATIONS)?;
    // Eigene Preise an einer Stelle schützen statt in jedem der vielen Abgleiche. Wer sie ändern will, nimmt erst price_lock weg.
    c.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS route_price_lock AFTER UPDATE OF price_in, price_out, price_cache_read, price_cache_write, long_threshold, \
         price_in_long, price_out_long, price_cache_read_long, price_cache_write_long, discount ON routes \
         WHEN OLD.price_lock=1 AND NEW.price_lock=1 BEGIN \
         UPDATE routes SET price_in=OLD.price_in, price_out=OLD.price_out, price_cache_read=OLD.price_cache_read, price_cache_write=OLD.price_cache_write, long_threshold=OLD.long_threshold, \
         price_in_long=OLD.price_in_long, price_out_long=OLD.price_out_long, price_cache_read_long=OLD.price_cache_read_long, price_cache_write_long=OLD.price_cache_write_long, discount=OLD.discount WHERE id=NEW.id; END",
    )?;
    // Nutzung je Endpoint (Admin → Endpoints); nur Zeilen mit Endpoint, damit normale Requests nichts kosten
    c.execute_batch("CREATE INDEX IF NOT EXISTS lr_usage_endpoint_ts ON usage(endpoint, ts) WHERE endpoint IS NOT NULL")?;
    add_missing_columns(c, super::schema::FEES_MIGRATIONS)?;
    c.execute_batch(
        "UPDATE providers SET data_collection='deny' WHERE data_collection IS NULL AND type!='openrouter' AND (\
         base_url LIKE '%api.anthropic.com%' OR base_url LIKE '%api.openai.com%' OR base_url LIKE '%bedrock-runtime%'\
         OR base_url LIKE '%aiplatform.googleapis.com%' OR base_url LIKE '%openai.azure.com%')",
    )?;
    crate::ext::apply_schema(c)?; // Erweiterungs-Module: eigene Tabellen/Spalten
    for (k, v) in DEFAULT_SETTINGS {
        c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES(?, ?)", [k, v])?;
    }
    crate::core::features::migrate(c)?; // altes `org_mode` einmalig in die Einzel-Schalter übernehmen
    crate::vertex::migrate(c)?; // drei frühere Vertex-Anbieter → einer
    crate::core::endpoints::migrate_geo_hosts(c)?; // alte Geo-Hosts → eigene Endpoints
    // MwSt erst ab dem Monat, in dem sie eingeführt wurde – schon gestellte Rechnungen bleiben unverändert
    let ym = chrono::Local::now().format("%Y-%m").to_string();
    c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES('vat_from', ?)", [ym])?;
    Ok(())
}

/// Wie `db.init_db()` auf dem globalen Pool; setzt auf Unix restriktive `0600`-Rechte auf DB/-wal/-shm.
pub fn init_db() -> rusqlite::Result<()> {
    let c = super::conn()?;
    init_db_conn(&c)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::config::get().db_path.clone();
        for p in [base.clone(), format!("{base}-wal"), format!("{base}-shm")] {
            if let Ok(meta) = std::fs::metadata(&p)
                && meta.is_file()
            {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    Ok(())
}
